"""Requirement tests REQ-001..REQ-010: coverage, exit code, inventory, plan
limits, preferences, allowlists."""

import json
import re
from pathlib import Path
from typing import Any

import pytest
import wanted
from conftest import Harness
from fakegh import (
    GOOD_USER,
    ME,
    ORG,
    FakeGitHub,
    all_names,
    default_repos,
    gql_fields,
    repo,
)
from test_req_policy import policy_data, use

from github_settings.github import ApiError

SETTINGS_MD = Path(__file__).parent.parent / "SETTINGS.md"
SECTIONS = {"managed": "Managed", "reported": "Reported", "preference": "Preferences"}


def test_covers_account_admin_orgs_and_every_repo(gs: Harness) -> None:
    """REQ-001: the account, each org it administers and all their repos."""
    repos = dict(default_repos(), other=[repo("other/x")])
    r = gs.run([], FakeGitHub(repos=repos, member_orgs=("other",)))
    assert all_names() <= set(r.lines), all_names() - set(r.lines)
    assert "other" not in r.lines
    assert "other/x" not in r.lines


def test_covers_repos_past_the_first_page(gs: Harness) -> None:
    """REQ-001: repos on the second page of 100 are covered too."""
    many = [repo(f"octo-user/a{i}", archived=True) for i in range(100)]
    late = repo("octo-user/late", private=True)
    fake = FakeGitHub(
        repos={ME: [*many, late]},
        orgs=(),
        routes={
            r"^/user/repos\?.*[?&]page=1(&|$)": many,
            r"^/user/repos\?.*[?&]page=2(&|$)": [late],
        },
    )
    assert "octo-user/late" in gs.run([], fake).lines


def test_exit_0_when_nothing_fails(gs: Harness) -> None:
    """REQ-002: an account whose every line passes or is skipped exits 0."""
    r = gs.run([], FakeGitHub(repos={ME: []}, orgs=(), routes={r"^/user$": GOOD_USER}))
    assert "✔" in r.marks(ME)
    assert r.marks(ME) <= {"✔", "-"}
    assert r.rc == 0


def test_exit_1_when_only_a_reported_check_fails(gs: Harness) -> None:
    """REQ-002: one failing reported check (an unlisted key) is enough to exit 1."""
    keys = [{"id": 1, "title": "evil", "key": "k"}]
    routes = {r"^/user$": GOOD_USER, r"^/user/keys": keys}
    r = gs.run([], FakeGitHub(repos={ME: []}, orgs=(), routes=routes))
    assert [i[2] for i in r.lines[ME] if i[1] == "✘"] == [
        "SSH authentication keys: only allowed_ssh_keys"
    ]
    assert r.rc == 1


def test_exit_0_with_only_skipped_checks(gs: Harness) -> None:
    """REQ-002: a skipped check doesn't fail the run (--ci, account with no repos)."""
    make = gs.ci("octo-user tok-a")
    make("tok-a").repos = {}
    r = gs.run(["--ci"], make_api=make)
    assert r.marks(ME) == {"-"}
    assert r.rc == 0


def test_exit_1_when_a_check_fails_or_cant_read(gs: Harness) -> None:
    """REQ-002: a failed check, or one that errors, exits 1."""
    fake = FakeGitHub(repos={ME: []}, orgs=(), fail=[("GET", r"^/user/keys")])
    r = gs.run([], fake)
    assert r.one(ME, "SSH authentication keys")[1] == "✘"
    assert r.rc == 1


Row = list[str]  # area, setting, category, applies to, what it does, plan


def inventory() -> list[Row]:
    """SETTINGS.md's checked settings: area, setting, category, applies to,
    what it does, plan."""
    rows = []
    with SETTINGS_MD.open(encoding="utf-8") as f:
        for line in f:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) == 6 and cells[2] in SECTIONS:
                rows.append(cells)
    return rows


def not_readable() -> list[str]:
    """The "Page → setting" cells of SETTINGS.md's Not readable by any API section."""
    text = SETTINGS_MD.read_text(encoding="utf-8")
    section = text.split("\n## Not readable by any API\n", 1)[1].split("\n## ", 1)[0]
    found = []
    for line in section.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        header = cells[0] == "Page → setting" or set(cells[0]) <= set("-")
        if line.startswith("|") and len(cells) == 3 and not header:
            found.append(cells[0])
    return found


def entities() -> list[tuple[str, dict[str, Any]]]:
    """Every entity in the default world with what 'Applies to' looks at."""
    out: list[tuple[str, dict[str, Any]]] = [
        (ME, {"kind": "account"}),
        (ORG, {"kind": "org"}),
    ]
    for owner, rs in default_repos().items():
        for x in rs:
            a = {
                "kind": "repo",
                "owner": "personal" if owner == ME else "org",
                "vis": "private" if x["private"] else "public",
            }
            out.append((x["full_name"], a))
    return out


def scope_match(scope: str, a: dict[str, Any]) -> bool:
    """Whether one 'Applies to' scope covers a repo (forks and archived alike)."""
    personal, org = a["owner"] == "personal", a["owner"] == "org"
    pub, priv = a["vis"] == "public", a["vis"] == "private"
    ok: bool = {
        "all repos": True,
        "public repos": pub,
        "private repos": priv,
        "personal repos": personal,
        "org repos": org,
        "personal public": personal and pub,
        "personal private": personal and priv,
        "org public": org and pub,
        "org private": org and priv,
    }[scope]
    return ok


def applies(text: str, a: dict[str, Any]) -> bool:
    """Whether a SETTINGS.md 'Applies to' cell covers an entity."""
    if text in ("account", "org") or a["kind"] != "repo":
        return text == {"account": "account", "org": "org"}.get(a["kind"])
    return any(scope_match(s, a) for s in text.split(", "))


def matches(row: Row, text: str) -> bool:
    """Whether a printed line is a SETTINGS.md row (skip lines add a reason)."""
    return text == row[1] or text.startswith(f"{row[1]}: ")


def without_preferences(gs: Harness) -> None:
    """Makes the run's policy set check_preferences to false."""
    data = policy_data()
    data["check_preferences"] = False
    use(gs, data)


@pytest.mark.parametrize("prefs", [True, False], ids=["prefs", "no-prefs"])
@pytest.mark.parametrize("argv", [[], ["--apply"], ["--apply", "octo-user/pub"]])
def test_every_setting_printed_once_in_its_section(
    gs: Harness, argv: list[str], prefs: bool
) -> None:
    """REQ-003, REQ-004, REQ-007: each checked SETTINGS.md setting prints once,
    in its section; with check_preferences false, no preference prints."""
    if not prefs:
        without_preferences(gs)
    r = gs.run(argv, FakeGitHub())
    problems = []
    for row in inventory():
        for name, a in entities():
            if applies(row[3], a) and (len(argv) < 2 or name == argv[1]):
                found = [i for i in r.lines[name] if matches(row, i[2])]
                left_out = row[2] == "preference" and not prefs
                want = [] if left_out else [SECTIONS[row[2]]]
                if [f[0] for f in found] != want:
                    problems.append(f"{name}: {row[1]!r} -> {[f[:2] for f in found]}")
    assert not problems, "\n".join(problems)


def test_settings_not_printed_where_they_dont_apply(gs: Harness) -> None:
    """REQ-003: a setting prints only for the account, org and repos it applies to."""
    r = gs.run([], FakeGitHub())
    rows = inventory()
    problems = []
    for name, a in entities():
        for _, _, text, _ in r.lines[name]:
            mine = [row for row in rows if matches(row, text)]
            if mine and not any(applies(row[3], a) for row in mine):
                problems.append((name, text))
    assert not problems


def test_every_line_is_in_a_section(gs: Harness) -> None:
    """REQ-003: no checked line prints outside Managed, Reported and Preferences."""
    r = gs.run([], FakeGitHub())
    stray = [
        (n, i[2])
        for n, items in r.lines.items()
        for i in items
        if i[0] is None and i[1] != "-"
    ]
    assert not stray
    assert "By hand" not in r.text


def test_settings_on_paid_plans_are_checked(gs: Harness) -> None:
    """REQ-004: settings a paid plan offers are checked when GitHub answers them.

    The fake GitHub answers as a plan that has them; whatever the owner's
    plan, the run reads them, passing or failing, never skipping them.
    """
    r = gs.run([], FakeGitHub())
    paid = [row for row in inventory() if not row[5].startswith("Free")]
    assert len(paid) >= 10
    problems = []
    for row in paid:
        for name, a in entities():
            if applies(row[3], a):
                found = [i[1] for i in r.lines[name] if matches(row, i[2])]
                if found not in (["✔"], ["✘"]):
                    problems.append((name, row[1], found))
    assert not problems


@pytest.mark.parametrize("argv", [[], ["--apply"]])
def test_settings_no_api_reads_are_listed_apart_and_not_printed(
    gs: Harness, argv: list[str]
) -> None:
    """REQ-006: SETTINGS.md lists them in their own section; no run prints one."""
    cells = not_readable()
    assert len(cells) > 20
    r = gs.run(argv, FakeGitHub())
    assert [c for c in cells if c in r.text] == []
    printed = {i[2] for items in r.lines.values() for i in items}
    assert not [t for t in printed if t.startswith("Settings → ")]


# REQ-005 ---------------------------------------------------------------------

PAYMENT = (
    "Please ensure your account has a valid payment method on file to access "
    "this service."
)
# entity, path regex, status, message, the line, the plan SETTINGS.md names
PLAN_LIMITS = [
    (
        ORG,
        r"^/orgs/acme/rulesets",
        403,
        "Upgrade to GitHub Team to enable this feature.",
        "org rulesets: only allowed_org_rulesets",
        "Team",
    ),
    (
        "octo-user/pub",
        r"^/repos/octo-user/pub/actions/cache/(retention|storage)-limit",
        402,
        PAYMENT,
        "Actions cache retention and storage limits",
        "payment method",
    ),
    (
        "acme/orgpriv",
        r"^/repos/acme/orgpriv/actions/cache/(retention|storage)-limit",
        402,
        PAYMENT,
        "Actions cache retention and storage limits",
        "payment method",
    ),
    (
        "octo-user/priv",
        r"^/repos/octo-user/priv/secret-scanning/custom-patterns",
        404,
        "Feature not available in this repository.",
        "custom secret patterns: only allowed_secret_patterns",
        "Secret Protection",
    ),
    (
        "acme/orgpub",
        r"^/repos/acme/orgpub/secret-scanning/custom-patterns",
        404,
        "Feature not available in this repository.",
        "custom secret patterns: only allowed_secret_patterns",
        "Secret Protection",
    ),
]
COPILOT_REVIEW = {
    "policies": "Copilot code review policies are unavailable for this organization.",
    "settings": "Copilot code review settings are unavailable for this organization.",
}


def refusing(status: int, message: str) -> Any:
    """A route that refuses with GitHub's status and message."""

    def answer(method: str, path: str, body: Any) -> Any:
        raise ApiError(status, message)

    return answer


def copilot_review_refused(method: str, path: str, body: Any) -> Any:
    """An org without Copilot Business: GitHub's 403 on code review settings."""
    kind = "policies" if "/policies/" in path else "settings"
    raise ApiError(403, COPILOT_REVIEW[kind])


def names_limit(item: Any, plan: str, message: str) -> bool:
    """Whether a line names the plan limit: the plan, or GitHub's own words."""
    blob = " ".join([item[2], *item[3]]).lower()
    return plan.lower() in blob or message.lower() in blob


@pytest.mark.parametrize("argv", [[], ["--apply"]])
@pytest.mark.parametrize(
    ("entity", "rx", "status", "message", "label", "plan"), PLAN_LIMITS
)
def test_plan_refusal_is_a_skip_naming_the_limit(
    gs: Harness,
    argv: list[str],
    entity: str,
    rx: str,
    status: int,
    message: str,
    label: str,
    plan: str,
) -> None:
    """REQ-005: a listed plan refusal prints a skip line naming setting and limit."""
    r = gs.run(argv, FakeGitHub(routes={rx: refusing(status, message)}))
    item = r.one(entity, label)
    assert item[1] == "-", item
    assert names_limit(item, plan, message), item


@pytest.mark.parametrize("argv", [[], ["--apply"]])
def test_copilot_review_plan_refusal_is_a_skip(gs: Harness, argv: list[str]) -> None:
    """REQ-005: an org without Copilot Business gets a skip line, not a failure."""
    rx = r"^/orgs/acme/copilot/(policies/code-review|code-review/)"
    r = gs.run(argv, FakeGitHub(routes={rx: copilot_review_refused}))
    item = r.one(ORG, "Copilot code review policy")
    assert item[1] == "-", item
    assert names_limit(item, "Copilot Business", COPILOT_REVIEW["policies"]) or (
        names_limit(item, "Copilot Business", COPILOT_REVIEW["settings"])
    ), item


@pytest.mark.parametrize(
    ("entity", "rx", "status", "message", "label"),
    [
        (ORG, r"^/orgs/acme/rulesets", 404, "Not Found", "org rulesets"),
        (
            "octo-user/pub",
            r"^/repos/octo-user/pub/secret-scanning/custom-patterns",
            404,
            "Not Found",
            "custom secret patterns",
        ),
        (
            "octo-user/pub",
            r"^/repos/octo-user/pub/actions/cache/",
            403,
            "Resource not accessible by personal access token",
            "Actions cache retention and storage limits",
        ),
        (
            ORG,
            r"^/orgs/acme/rulesets",
            402,
            PAYMENT,
            "org rulesets",
        ),
        (
            "octo-user/pub",
            r"^/repos/octo-user/pub/hooks",
            403,
            "Upgrade to GitHub Team to enable this feature.",
            "webhooks",
        ),
    ],
    ids=[
        "bare-404-rulesets",
        "bare-404-patterns",
        "other-403-cache",
        "other-endpoints-limit",
        "plan-words-elsewhere",
    ],
)
def test_unlisted_refusal_still_fails(
    gs: Harness, entity: str, rx: str, status: int, message: str, label: str
) -> None:
    """REQ-005, REQ-002: a refusal not listed for its endpoint fails its line."""
    r = gs.run([], FakeGitHub(routes={rx: refusing(status, message)}))
    assert r.one(entity, label)[1] == "✘"
    assert r.rc == 1


def test_private_repo_creation_cap_405_is_no_failure(gs: Harness) -> None:
    """REQ-005: GitHub's 405 on a private repo's pull request cap fails nothing."""
    r = gs.run([], FakeGitHub())  # the fake answers 405 there, as GitHub does
    for name in ("octo-user/priv", "octo-user/notes", "acme/orgpriv"):
        bad = [
            i
            for i in r.lines[name]
            if i[1] == "✘" and ("405" in " ".join(i[3]) or "creation cap" in i[2])
        ]
        assert not bad, (name, bad)


# REQ-007 ---------------------------------------------------------------------

# Endpoints only preferences read (SETTINGS.md → preference rows).
PREFERENCE_ONLY = [
    r"/actions/cache/(retention|storage)-limit",
    r"/code-quality/setup",
    r"/issue-(types|fields)",
    r"^/orgs/[^/]+/properties/schema",
    r"^/users?/([^/]+/)?social_accounts",
]
PREFERENCE_GRAPHQL = {
    "pronouns",
    "status",
    "pinnedItems",
    "savedReplies",
    "usesCustomOpenGraphImage",
    "announcementBanner",
}


@pytest.mark.parametrize("argv", [[], ["--apply"]])
def test_preferences_off_reads_none_and_says_so_once(
    gs: Harness, argv: list[str]
) -> None:
    """REQ-007: check_preferences false: no preference line or read, one skip line
    per account, org and repo."""
    without_preferences(gs)
    fake = FakeGitHub()
    r = gs.run(argv, fake)
    names = {row[1] for row in inventory() if row[2] == "preference"}
    for name, _ in entities():
        items = r.lines[name]
        assert not [i for i in items if i[0] == "Preferences" and i[1] != "-"], name
        assert not [i for i in items if i[2].split(": ")[0] in names], name
        said = [i for i in items if "preference" in i[2].lower()]
        assert len(said) == 1, (name, said)
        assert said[0][1] == "-"
    paths = [p for _, p, _ in fake.calls if p != "/graphql"]
    assert [p for p in paths if any(re.search(rx, p) for rx in PREFERENCE_ONLY)] == []
    queries = [b["query"] for _, p, b in fake.calls if p == "/graphql"]
    assert [q for q in queries if gql_fields(q) & PREFERENCE_GRAPHQL] == []


def test_preferences_on_are_read(gs: Harness) -> None:
    """REQ-007: with check_preferences true (the example), preferences are read."""
    fake = FakeGitHub()
    r = gs.run([], fake)
    paths = [p for _, p, _ in fake.calls]
    for rx in PREFERENCE_ONLY:
        assert [p for p in paths if re.search(rx, p)], rx
    assert r.one(ME, "social accounts")[0] == "Preferences"


# REQ-008 ---------------------------------------------------------------------

ACCESS = [
    "collaborators and invites",
    "self-hosted runners",
    "webhooks",
    "deploy keys: only allowed_deploy_keys",
    "repo secrets",
    "repo variables",
]
FINDING = [
    {"id": 1, "title": "t", "name": "web", "slug": "s", "login": "x", "config": {}}
]


@pytest.mark.parametrize(
    ("name", "found"),
    [
        ("octo-user/forked", ("hooks", "webhooks")),
        ("octo-user/old", ("keys", "deploy keys: only allowed_deploy_keys")),
        ("acme/orgfork", ("collaborators", "collaborators and invites")),
        ("acme/orgold", ("teams", "teams with access")),
    ],
)
def test_forks_and_archived_get_access_checks(
    gs: Harness, name: str, found: tuple[str, str]
) -> None:
    """REQ-008: forks and archived repos get every access check, and they fail."""
    r = gs.run([], FakeGitHub(routes={f"^/repos/{name}/{found[0]}": FINDING}))
    for label in ACCESS + (["teams with access"] if name.startswith(ORG) else []):
        r.one(name, label)
    assert r.one(name, found[1])[1] == "✘"


def changes_to(fake: FakeGitHub, name: str) -> list[tuple[str, str, str]]:
    """The changes sent to one repo, its name, ids and node id taken out."""
    found = []
    for method, path, body in fake.changes():
        if path == "/graphql":
            given = dict(body["variables"]["input"])
            if given.pop("repositoryId") != f"R_{name}":
                continue
            body = given
        elif not (path == f"/repos/{name}" or path.startswith(f"/repos/{name}/")):
            continue
        text = json.dumps(body, sort_keys=True).replace(name, "NAME")
        found.append((method, path.replace(name, "NAME"), text))
    return sorted(found)


@pytest.mark.parametrize(
    ("fork", "twin"),
    [("octo-user/forked", "octo-user/pub"), ("acme/orgfork", "acme/orgpub")],
)
def test_forks_treated_like_any_repo(gs: Harness, fork: str, twin: str) -> None:
    """REQ-008: a fork gets the lines, results and --apply values of a like repo."""
    off = {rf"^/repos/({fork}|{twin})/actions/permissions$": {"enabled": False}}
    r = gs.run([], FakeGitHub(routes=off))
    assert [i[:3] for i in r.lines[fork]] == [i[:3] for i in r.lines[twin]]
    assert r.one(fork, "Actions permissions")[1] == "✘"
    fake = FakeGitHub()
    gs.run(["--apply"], fake)
    assert changes_to(fake, fork)
    assert changes_to(fake, fork) == changes_to(fake, twin)


def test_named_fork_gets_its_own_value(gs: Harness) -> None:
    """REQ-008: a [repos."OWNER/REPO"] value reaches that fork alone."""
    path = gs.tmp / "policy.toml"
    path.write_text(
        path.read_text(encoding="utf-8")
        + '\n[repos."octo-user/forked"]\nactions = { enabled = false }\n',
        encoding="utf-8",
    )
    fake = FakeGitHub()
    gs.run(["--apply"], fake)
    sent = {p: b for m, p, b in fake.writes() if p.endswith("/actions/permissions")}
    assert sent["/repos/octo-user/forked/actions/permissions"]["enabled"] is False
    for other in ("octo-user/pub", "acme/orgfork", "octo-user/repo-template"):
        assert sent[f"/repos/{other}/actions/permissions"]["enabled"] is True


# REQ-009 ---------------------------------------------------------------------

SECRET = {"total_count": 1, "secrets": [{"name": "EVIL"}]}
VARIABLE = {
    "total_count": 1,
    "variables": [{"name": "EVIL", "value": "VALUE-SENTINEL"}],
}
APP = {"total_count": 1, "installations": [{"id": 1, "app_slug": "evil", "app_id": 9}]}
PACKAGE = [{"name": "evil", "package_type": "npm", "visibility": "public"}]
GIST = [{"id": "g", "public": True, "files": {"evil.txt": {"filename": "evil.txt"}}}]
SECRET_GIST = [
    {"id": "s", "public": False, "files": {"evil.txt": {"filename": "evil.txt"}}}
]
BLOCKED = [{"login": "troll", "id": 9, "type": "User"}]


@pytest.mark.parametrize(
    ("entity", "route", "value", "label"),
    [
        (
            "octo-user/pub",
            "/repos/octo-user/pub/collaborators",
            [{"login": "x"}],
            "collab",
        ),
        (ORG, "/orgs/acme/members", [{"login": "x"}], "members: only allowed_members"),
        (
            ME,
            "/user/keys",
            [{"id": 1, "title": "evil", "key": "k"}],
            "SSH authentication",
        ),
        (ME, "/user/gpg_keys", [{"id": 1, "name": "evil", "key_id": "A"}], "GPG keys"),
        (
            "octo-user/pub",
            "/repos/octo-user/pub/dependabot/secrets",
            SECRET,
            "repo secrets",
        ),
        (
            "octo-user/pub",
            "/repos/octo-user/pub/agents/secrets",
            SECRET,
            "repo secrets",
        ),
        (ORG, "/orgs/acme/actions/secrets", SECRET, "secrets ("),
        (ORG, "/orgs/acme/agents/secrets", SECRET, "secrets ("),
        (
            "octo-user/pub",
            "/repos/octo-user/pub/actions/variables",
            VARIABLE,
            "repo variables",
        ),
        (
            "octo-user/pub",
            "/repos/octo-user/pub/agents/variables",
            VARIABLE,
            "repo variables",
        ),
        (ORG, "/orgs/acme/agents/variables", VARIABLE, "variables ("),
        (ORG, "/orgs/acme/installations", APP, "installed GitHub Apps"),
        (ORG, r"/orgs/acme/packages\?package_type=npm", PACKAGE, "packages"),
        (ME, r"/user/packages\?package_type=npm", PACKAGE, "packages"),
        (ME, "/users/octo-user/gists", GIST, "public gists"),
        (ME, "/gists", SECRET_GIST, "secret gists"),
        (ME, "/user/blocks", BLOCKED, "blocked users"),
        (ORG, "/orgs/acme/blocks", BLOCKED, "blocked users"),
        (ME, "/user/codespaces/secrets", SECRET, "Codespaces secrets"),
        (
            ME,
            "/users?/(octo-user/)?social_accounts",
            [{"provider": "generic", "url": "https://evil.example"}],
            "social accounts",
        ),
    ],
)
def test_unlisted_items_fail(
    gs: Harness, entity: str, route: str, value: Any, label: str
) -> None:
    """REQ-009: any unlisted person, key, secret, variable, app, package, gist fails."""
    assert gs.run([], FakeGitHub()).one(entity, label)[1] == "✔"
    app = {"slug": "evil", "owner": {"login": "someone"}}
    r = gs.run([], FakeGitHub(routes={f"^{route}": value, "^/apps/": app}))
    assert r.one(entity, label)[1] == "✘"
    assert "VALUE-SENTINEL" not in r.text


def test_allowlisted_items_pass(gs: Harness) -> None:
    """REQ-009: a name on its policy allowlist passes."""
    key = sorted(wanted.ALLOWED_SSH_KEYS())[0]
    keys = [{"id": 1, "title": key, "key": "k"}]
    r = gs.run([], FakeGitHub(routes={r"^/user/keys": keys}))
    assert r.one(ME, "SSH authentication keys")[1] == "✔"


HOOK_URL = "https://hooks.example/x"


def hook(insecure_ssl: str) -> list[dict[str, Any]]:
    """One webhook as GitHub lists it, to HOOK_URL."""
    config = {"url": HOOK_URL, "content_type": "json", "insecure_ssl": insecure_ssl}
    found = {"id": 1, "name": "web", "active": True, "events": ["push"]}
    return [{**found, "config": config}]


@pytest.mark.parametrize(
    ("entity", "route", "label"),
    [
        ("octo-user/pub", r"^/repos/octo-user/pub/hooks", "webhooks"),
        (ORG, r"^/orgs/acme/hooks", "org webhooks"),
    ],
)
def test_allowed_webhook_fails_without_tls_verification(
    gs: Harness, entity: str, route: str, label: str
) -> None:
    """REQ-009: an allowlisted webhook passes only while it verifies TLS."""
    data = policy_data()
    data["repo"]["allowed_webhooks"] = [HOOK_URL]
    data["org"]["allowed_webhooks"] = [HOOK_URL]
    use(gs, data)
    r = gs.run([], FakeGitHub(routes={route: hook("0")}))
    assert r.one(entity, label)[1] == "✔"
    r = gs.run([], FakeGitHub(routes={route: hook("1")}))
    assert r.one(entity, label)[1] == "✘"


# REQ-010 ---------------------------------------------------------------------


def test_writes_use_policy_values(gs: Harness) -> None:
    """REQ-010: --apply sends the policy file's values."""
    fake = FakeGitHub()
    gs.run(["--apply"], fake)
    w: dict[tuple[str, str], Any] = {}
    for m, p, b in fake.writes():
        if isinstance(w.get((m, p)), dict) and isinstance(b, dict):
            b = {**w[m, p], **b}  # e.g. the two PATCHes of /orgs/acme
        w[m, p] = b
    priv, pub = "/repos/octo-user/priv", "/repos/octo-user/pub"
    perms = "/actions/permissions"
    assert w["PUT", f"{priv}{perms}/workflow"] == wanted.WORKFLOW_PERMISSIONS()
    assert w["PUT", f"{priv}{perms}"] == wanted.PRIVATE_ACTIONS()
    assert w["PUT", f"{pub}{perms}"] == wanted.SELECTED_ACTIONS()
    assert (
        w["PUT", f"{priv}{perms}/fork-pr-workflows-private-repos"]
        == wanted.FORK_PR_PRIVATE()
    )
    assert (
        w["PUT", f"{pub}{perms}/fork-pr-contributor-approval"]
        == wanted.FORK_PR_APPROVAL()
    )
    days = {"days": wanted.RETENTION_DAYS()}
    assert w["PUT", f"{priv}{perms}/artifact-and-log-retention"] == days
    org, patch = w["PATCH", "/orgs/acme"], w["PATCH", priv]
    assert {k: org.get(k) for k in wanted.ORG_SETTINGS()} == wanted.ORG_SETTINGS()
    assert {k: patch.get(k) for k in wanted.REPO_SETTINGS()} == wanted.REPO_SETTINGS()
    assert {k: org[k] for k in wanted.ORG_PUSH_LINK()} == wanted.ORG_PUSH_LINK()
    budgets = "/organizations/acme/settings/billing/budgets"
    posted = [b for m, p, b in fake.writes() if (m, p) == ("POST", budgets)]
    want = {**wanted.BUDGET_NEW(), **wanted.BUDGET()}
    assert [{k: b[k] for k in want} for b in posted] == [want] * len(
        wanted.BUDGET_PRODUCTS()
    )
    assert sorted(b["budget_product_sku"] for b in posted) == sorted(
        wanted.BUDGET_PRODUCTS()
    )
    inputs = {
        (i["repositoryId"], k): v
        for _, _, b in fake.mutations()
        for i in [b["variables"]["input"]]
        for k, v in i.items()
        if k != "repositoryId"
    }
    for name, vis in (("pub", "public"), ("priv", "private")):
        node = f"R_octo-user/{name}"
        for k, v in {**wanted.SPONSORSHIPS(), **wanted.DISCUSSIONS()[vis]}.items():
            assert inputs[node, k] == v
    for field, value in wanted.ISSUE_CREATION().items():
        assert inputs["R_octo-user/pub", field] == value
    assert ("PUT", "/orgs/acme/public_members/octo-user") in w


def test_checks_use_policy_values(gs: Harness) -> None:
    """REQ-010: a check passes at the policy's value and fails off it."""
    path = r"^/repos/octo-user/priv/actions/permissions/workflow$"
    good = dict(wanted.WORKFLOW_PERMISSIONS())
    bad = dict(good, default_workflow_permissions="write")
    label = "Actions token permissions"
    assert (
        gs.run([], FakeGitHub(routes={path: good})).one("octo-user/priv", label)[1]
        == "✔"
    )
    r = gs.run([], FakeGitHub(routes={path: bad}))
    assert r.one("octo-user/priv", label)[1] == "✘"
