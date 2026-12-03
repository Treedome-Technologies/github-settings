"""A fake GitHub for the requirement tests.

FakeGitHub answers api(method, path, body) calls and records them. Unrouted
reads answer "nothing configured". Shim lets the real make_api run against it.
"""

import io
import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

import wanted

from github_settings.github import ApiError

ME = "octo-user"
ORG = "acme"
# The private repo a --ci run runs in (GITHUB_REPOSITORY); every FakeGitHub
# answers for a repo of that name under any owner.
CI_NAME = "settings-ci"
CI_REPO = f"{ME}/{CI_NAME}"

Call = tuple[str, str, Any]
Route = Any  # a response, or a callable(method, path, body) -> response


GOOD_USER = {
    "login": ME,
    "type": "User",
    "two_factor_authentication": True,
    "name": "N",
    "company": "C",
    "bio": "B",
    "blog": "https://example.com",
    "hireable": True,
}  # an account whose readable checks all pass


def is_mutation(body: Any) -> bool:
    """Whether a GraphQL body could change something (anything but a plain query)."""
    query = body.get("query", "") if isinstance(body, dict) else ""
    return not isinstance(query, str) or bool(
        re.search(r"\b(mutation|subscription)\b", query)
    )


def read_only(requests: list[tuple[str, str, dict[str, str], bytes | None]]) -> bool:
    """Whether wire requests are all GETs or GraphQL queries (no mutation)."""
    for url, method, _, data in requests:
        if method == "GET":
            continue
        body = json.loads(data) if data else None
        if not (
            method == "POST" and url.endswith("/graphql") and not is_mutation(body)
        ):
            return False
    return True


def repo(
    full: str, private: bool = False, fork: bool = False, archived: bool = False
) -> dict[str, Any]:
    """One repo object as GitHub lists it."""
    owner, name = full.split("/")
    return {
        "full_name": full,
        "name": name,
        "node_id": f"R_{full}",
        "owner": {"login": owner, "type": "User" if owner == ME else "Organization"},
        "private": private,
        "visibility": "private" if private else "public",
        "fork": fork,
        "archived": archived,
        "default_branch": "main",
        "description": "d",
        "has_issues": True,
        "permissions": {"admin": True},
    }


def default_repos() -> dict[str, list[dict[str, Any]]]:
    """A world with every kind of repo, personal and org."""
    return {
        ME: [
            repo("octo-user/pub"),
            repo("octo-user/priv", private=True),
            repo("octo-user/.github"),
            repo("octo-user/repo-template"),
            repo("octo-user/notes", private=True),
            repo("octo-user/forked", fork=True),
            repo("octo-user/old", archived=True),
        ],
        ORG: [
            repo("acme/orgpub"),
            repo("acme/orgpriv", private=True),
            repo("acme/orgfork", fork=True),
            repo("acme/orgold", archived=True),
        ],
    }


def all_names() -> set[str]:
    """Every owner and repo name in the default world."""
    return {ME, ORG} | {r["full_name"] for rs in default_repos().values() for r in rs}


class FakeGitHub:
    """Callable api(method, path, body=None); only page=1 of a list has items."""

    def __init__(
        self,
        repos: dict[str, list[dict[str, Any]]] | None = None,
        orgs: tuple[str, ...] = (ORG,),
        member_orgs: tuple[str, ...] = (),
        routes: dict[str, Route] | None = None,
        fail: list[tuple[str | None, str]] | None = None,
        installation: str | None = None,
        stateful_rulesets: bool = False,
        gql: dict[str, Any] | None = None,
        budgets: list[dict[str, Any]] | None = None,
    ) -> None:
        self.calls: list[Call] = []
        self.repos = default_repos() if repos is None else repos
        self.orgs = orgs
        self.member_orgs = member_orgs
        self.routes = routes or {}
        self.fail = fail or []  # (method or None for any, path regex) -> HTTP 500
        self.installation = installation
        self.rulesets: dict[str, dict[int, Any]] | None = (
            {} if stateful_rulesets else None
        )
        self.next_id = 100
        self.gql = gql or {}  # what a GraphQL repository query answers
        self.budgets = budgets or []

    def writes(self) -> list[Call]:
        """Every call that isn't a GET."""
        return [c for c in self.calls if c[0] != "GET"]

    def __call__(self, method: str, path: str, body: Any = None) -> Any:
        self.calls.append((method, path, body))
        for meth, rx in self.fail:
            if meth in (None, method) and re.search(rx, path):
                raise ApiError(500, "boom")
        for rx, val in self.routes.items():
            if re.search(rx, path):
                if isinstance(val, ApiError):
                    raise val
                return val(method, path, body) if callable(val) else val
        if path == "/graphql":
            return self.graphql(body)
        found = self.ruleset_call(method, path, body)
        if found is not None:
            return found
        if method != "GET":
            return {}
        return self.read(path)

    def graphql(self, body: Any) -> Any:
        """Answers a GraphQL query with self.gql, and a mutation with its repo id."""
        if is_mutation(body):
            repo_id = body["variables"]["input"]["repositoryId"]
            return {"data": {"updateRepository": {"repository": {"id": repo_id}}}}
        return {"data": {"repository": dict(self.gql), "node": dict(self.gql)}}

    def mutations(self) -> list[Call]:
        """Every GraphQL mutation sent."""
        return [c for c in self.calls if c[1] == "/graphql" and is_mutation(c[2])]

    def changes(self) -> list[Call]:
        """Every call that can change something: non-GETs but GraphQL queries."""
        return [c for c in self.writes() if c[1] != "/graphql" or is_mutation(c[2])]

    def ruleset_call(self, method: str, path: str, body: Any) -> Any:
        """Keeps rulesets between calls when stateful_rulesets is set."""
        m = re.match(r"(/repos/[^/]+/[^/]+/rulesets)(?:/(\d+))?$", path)
        if self.rulesets is None or not m:
            return None
        rs = self.rulesets.setdefault(m.group(1), {})
        if method == "POST":
            self.next_id += 1
            rs[self.next_id] = dict(body, id=self.next_id)
            return rs[self.next_id]
        if m.group(2):
            if method == "PUT":
                rs[int(m.group(2))] = dict(body, id=int(m.group(2)))
            return rs[int(m.group(2))]
        return [
            {"id": i, "name": r["name"], "target": r["target"]} for i, r in rs.items()
        ]

    def read(self, path: str) -> Any:
        """Default answers for GETs."""
        if re.search(r"[?&]page=([2-9]|\d\d)", path):
            return []
        if path.startswith("/installation/repositories"):
            rs = self.repos.get(self.installation or "", [])
            return {"total_count": len(rs), "repositories": list(rs)}
        if path == "/user":
            return {"login": ME, "two_factor_authentication": True, "type": "User"}
        m = re.match(r"/users/([^/?]+)$", path)
        if m:
            kind = "User" if m.group(1) == ME else "Organization"
            return {"login": m.group(1), "type": kind}
        if path.startswith("/user/memberships/orgs"):
            return [
                {"organization": {"login": o}, "role": role, "state": "active"}
                for orgs, role in ((self.orgs, "admin"), (self.member_orgs, "member"))
                for o in orgs
            ]
        if path.startswith("/user/repos"):
            return list(self.repos.get(ME, []))
        m = re.match(r"/orgs/([^/?]+)/repos", path)
        if m:
            return list(self.repos.get(m.group(1), []))
        m = re.match(r"/repos/([^/]+/[^/?]+)$", path)
        if m and m.group(1).endswith(f"/{CI_NAME}"):
            return repo(m.group(1), private=True)
        if m:
            for r in (r for rs in self.repos.values() for r in rs):
                if r["full_name"] == m.group(1):
                    return dict(r)
            raise ApiError(404, "Not Found")
        if re.match(r"/organizations/[^/]+/settings/billing/budgets", path):
            return {"budgets": list(self.budgets)}
        for rx, key in (
            (r"/(actions|dependabot|codespaces)/secrets", "secrets"),
            (r"/actions/variables", "variables"),
            (r"/environments$", "environments"),
            (r"/installations", "installations"),
        ):
            if re.search(rx, path):
                return {"total_count": 0, key: []}
        return [] if "per_page" in path else {}


def populated(installation: str | None = None) -> FakeGitHub:
    """A world already set up: settings at policy values, rulesets, environments."""
    repos = default_repos()
    for rs in repos.values():
        for r in rs:
            r.update(wanted.REPO_SETTINGS(), has_discussions=not r["private"])
    perms = "/actions/permissions"
    rulesets = [
        {
            "id": 7,
            "name": "default-branch",
            "target": "branch",
            "enforcement": "active",
        },
        {"id": 8, "name": "tags", "target": "tag", "enforcement": "active"},
    ]
    routes: dict[str, Route] = {
        rf"^/repos/[^/]+/[^/]+{perms}$": dict(wanted.SELECTED_ACTIONS()),
        rf"^/repos/[^/]+/[^/]+{perms}/workflow$": dict(wanted.WORKFLOW_PERMISSIONS()),
        rf"{perms}/artifact-and-log-retention$": {"days": wanted.RETENTION_DAYS()},
        rf"{perms}/fork-pr-contributor-approval$": dict(wanted.FORK_PR_APPROVAL()),
        r"^/repos/[^/]+/[^/]+/rulesets$": rulesets,
        r"^/repos/[^/]+/[^/]+/environments$": {
            "total_count": 1,
            "environments": [{"id": 1, "name": "prod"}],
        },
        r"^/orgs/acme$": {"login": ORG, **wanted.ORG_SETTINGS()},
        r"^/orgs/acme/code-security/configurations": [
            {"id": 3, "name": "GitHub recommended", "target_type": "global"}
        ],
    }
    return FakeGitHub(repos=repos, routes=routes, installation=installation)


class Resp:
    """A minimal urlopen response."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.status = self.code = 200
        self.headers: dict[str, str] = {}

    def read(self, *args: Any) -> bytes:
        """The body."""
        return self.data

    def getheader(self, name: str, default: str | None = None) -> str | None:
        """No headers."""
        return default

    def __enter__(self) -> Resp:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class Raw(bytes):
    """A route answer the Shim sends as-is (not JSON-encoded)."""


class Shim:
    """Stands in for urllib.request.urlopen, answering from FakeGitHubs by token."""

    def __init__(self, pick: Callable[[str], FakeGitHub]) -> None:
        self.pick = pick
        self.requests: list[tuple[str, str, dict[str, str], bytes | None]] = []

    def __call__(self, req: urllib.request.Request, *args: Any, **kw: Any) -> Resp:
        url = req.full_url
        headers = dict(req.header_items())
        data = req.data if isinstance(req.data, bytes) else None
        self.requests.append((url, req.get_method(), headers, data))
        api = "https://api.github.com"
        assert url.startswith(api + "/"), url
        fake = self.pick(headers.get("Authorization", "").split()[-1])
        try:
            out = fake(
                req.get_method(), url[len(api) :], json.loads(data) if data else None
            )
        except ApiError as e:
            body = io.BytesIO(b'{"message": "boom"}')
            raise urllib.error.HTTPError(url, e.status, "err", None, body) from e  # type: ignore[arg-type]
        if isinstance(out, BaseException):
            raise out
        if isinstance(out, Raw):
            return Resp(bytes(out))
        return Resp(b"" if out is None else json.dumps(out).encode())


KINDS = "personal account|organization|public|private|fork|API snapshot"
ENTITY = re.compile(rf"^(\S.*) \(({KINDS})\)$")
SECTION = re.compile(r"^\s+(Managed|Reported|By hand|Preferences)$")
ITEM = re.compile(r"^\s+\[(✔|✘| |-)\] (.*)$")

Item = tuple[str | None, str, str, list[str]]  # section, mark, text, details


def parse(text: str) -> dict[str, list[Item]]:
    """Parses checklist output into {entity: [(section, mark, text, details)]}."""
    out: dict[str, list[Item]] = {}
    ent: str | None = None
    sec: str | None = None
    for line in text.splitlines():
        if line.startswith("Summary"):
            break
        if m := ENTITY.match(line):
            ent, sec = m.group(1), None
            out.setdefault(ent, [])
        elif ent is None:
            continue
        elif m := SECTION.match(line):
            sec = m.group(1)
        elif m := ITEM.match(line):
            out[ent].append((sec, m.group(1), m.group(2), []))
        elif line.strip() and out[ent]:
            out[ent][-1][3].append(line.strip())
    return out


class Run:
    """The result of one cli.main run."""

    def __init__(self, rc: int, text: str) -> None:
        self.rc = rc
        self.text = text
        self.lines = parse(text)

    def one(self, entity: str, text: str) -> Item:
        """The single item of an entity whose text starts with text."""
        found = [i for i in self.lines.get(entity, []) if i[2].startswith(text)]
        assert len(found) == 1, f"{entity}: {text!r} found {len(found)} times"
        return found[0]

    def marks(self, entity: str) -> set[str]:
        """The marks an entity's items carry."""
        return {i[1] for i in self.lines.get(entity, [])}
