"""Requirement tests REQ-001..REQ-007: coverage, exit code, inventory, allowlists."""

import json
from pathlib import Path
from typing import Any

import pytest
import wanted
from conftest import Harness
from fakegh import GOOD_USER, ME, ORG, FakeGitHub, all_names, default_repos, repo

SETTINGS_MD = Path(__file__).parent.parent / "SETTINGS.md"
SECTIONS = {
    "managed": "Managed",
    "reported": "Reported",
    "by hand": "By hand",
    "preference": "Preferences",
}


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
            r"^/user/repos.*[?&]page=1(&|$)": many,
            r"^/user/repos.*[?&]page=2(&|$)": [late],
        },
    )
    assert "octo-user/late" in gs.run([], fake).lines


def test_exit_0_when_nothing_fails(gs: Harness) -> None:
    """REQ-002: by-hand lines alone don't fail the run."""
    r = gs.run([], FakeGitHub(repos={ME: []}, orgs=(), routes={r"^/user$": GOOD_USER}))
    assert r.marks(ME) == {"✔", " "}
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


def inventory() -> list[list[str]]:
    """SETTINGS.md table rows: area, setting, category, applies to, purpose."""
    rows = []
    with SETTINGS_MD.open(encoding="utf-8") as f:
        for line in f:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) == 5 and cells[2] in SECTIONS:
                rows.append(cells)
    return rows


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
                "fork": x["fork"],
                "archived": x["archived"],
                "name": x["name"],
                "vault": False,
            }
            out.append((x["full_name"], a))
    return out


def scope_match(scope: str, a: dict[str, Any]) -> bool:
    """Whether one 'Applies to' scope covers a regular repo."""
    scope, _, exc = scope.partition(" except ")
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
        "vault repos": bool(a["vault"]),
    }[scope]
    if exc == ".github":
        return ok and bool(a["name"] != ".github")
    if exc == "vault repos":
        return ok and not a["vault"]
    assert not exc, exc
    return ok


def applies(text: str, a: dict[str, Any]) -> bool:
    """Whether a SETTINGS.md 'Applies to' cell covers an entity."""
    if text in ("account", "org") or a["kind"] != "repo":
        return text == {"account": "account", "org": "org"}.get(a["kind"])
    suffix = ", forks and archived repos"
    plus, text = text.endswith(suffix), text.removesuffix(suffix)
    if text == "forks":
        return bool(a["fork"])
    if a["fork"] or a["archived"]:
        same_owner = [
            {**a, "vis": v, "name": "x", "vault": False} for v in ("public", "private")
        ]
        return plus and any(
            scope_match(s, b) for s in text.split(", ") for b in same_owner
        )
    return any(scope_match(s, a) for s in text.split(", "))


def matches(row: list[str], text: str) -> bool:
    """Whether a printed line is a SETTINGS.md row."""
    if text == row[1] or text.startswith(f"{row[1]}: "):  # skip lines add a reason
        return True
    return row[2] in ("by hand", "preference") and text.startswith(
        f"Settings → {row[1]}: "
    )


@pytest.mark.parametrize("argv", [[], ["--apply"], ["--apply", "octo-user/pub"]])
def test_every_setting_printed_once_in_its_section(
    gs: Harness, argv: list[str]
) -> None:
    """REQ-003, REQ-004: each SETTINGS.md setting prints once, in its section."""
    r = gs.run(argv, FakeGitHub())
    problems = []
    for row in inventory():
        for name, a in entities():
            if applies(row[3], a) and (len(argv) < 2 or name == argv[1]):
                found = [i for i in r.lines[name] if matches(row, i[2])]
                if [f[0] for f in found] != [SECTIONS[row[2]]]:
                    problems.append(f"{name}: {row[1]!r} -> {[f[:2] for f in found]}")
    assert not problems, "\n".join(problems)


def test_every_line_is_in_a_section(gs: Harness) -> None:
    """REQ-003: no checked line prints outside the four sections."""
    r = gs.run([], FakeGitHub())
    stray = [
        (n, i[2])
        for n, items in r.lines.items()
        for i in items
        if i[0] is None and i[1] != "-"
    ]
    assert not stray


def test_by_hand_settings_listed_and_the_rest_checked(gs: Harness) -> None:
    """REQ-004: in a full run, settings no API reads print as by-hand lines.

    Every other SETTINGS.md setting is checked: passed, failed or skipped,
    never left for the owner. SETTINGS.md is the inventory of what GitHub
    Free offers.
    """
    r = gs.run([], FakeGitHub())
    problems = []
    for row in inventory():
        for name, a in entities():
            if not applies(row[3], a):
                continue
            for _, mark, text, _ in (i for i in r.lines[name] if matches(row, i[2])):
                by_hand = row[2] == "by hand"
                if by_hand and (mark != " " or not text.startswith("Settings → ")):
                    problems.append((name, row[1], mark))
                if row[2] in ("managed", "reported") and mark == " ":
                    problems.append((name, row[1], mark))
    assert not problems
    assert any(row[2] == "by hand" for row in inventory())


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
    """REQ-005: forks and archived repos get every access check, and they fail."""
    r = gs.run([], FakeGitHub(routes={f"^/repos/{name}/{found[0]}": FINDING}))
    for label in ACCESS + (["teams with access"] if name.startswith(ORG) else []):
        r.one(name, label)
    assert r.one(name, found[1])[1] == "✘"


def changes_to(fake: FakeGitHub, name: str) -> list[tuple[str, str, str]]:
    """The changes sent to one repo, its name and node id taken out."""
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
    """REQ-005: a fork gets the lines, results and --apply values of a like repo."""
    off = {rf"^/repos/({fork}|{twin})/actions/permissions$": {"enabled": False}}
    r = gs.run([], FakeGitHub(routes=off))
    assert [i[:3] for i in r.lines[fork]] == [i[:3] for i in r.lines[twin]]
    assert r.one(fork, "Actions permissions")[1] == "✘"
    fake = FakeGitHub()
    gs.run(["--apply"], fake)
    assert changes_to(fake, fork)
    assert changes_to(fake, fork) == changes_to(fake, twin)


def test_named_fork_gets_its_own_value(gs: Harness) -> None:
    """REQ-005: a [repos."OWNER/REPO"] value reaches that fork alone."""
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


SECRET = {"total_count": 1, "secrets": [{"name": "EVIL"}]}
VARIABLE = {
    "total_count": 1,
    "variables": [{"name": "EVIL", "value": "VALUE-SENTINEL"}],
}
APP = {"total_count": 1, "installations": [{"id": 1, "app_slug": "evil", "app_id": 9}]}
PACKAGE = [{"name": "evil", "package_type": "npm", "visibility": "public"}]
GIST = [{"id": "g", "public": True, "files": {"evil.txt": {"filename": "evil.txt"}}}]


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
        (ORG, "/orgs/acme/actions/secrets", SECRET, "secrets ("),
        (
            "octo-user/pub",
            "/repos/octo-user/pub/actions/variables",
            VARIABLE,
            "repo variables",
        ),
        (ORG, "/orgs/acme/installations", APP, "installed GitHub Apps"),
        (ORG, r"/orgs/acme/packages\?package_type=npm", PACKAGE, "packages"),
        (ME, r"/user/packages\?package_type=npm", PACKAGE, "packages"),
        (ME, "/users/octo-user/gists", GIST, "public gists"),
    ],
)
def test_unlisted_items_fail(
    gs: Harness, entity: str, route: str, value: Any, label: str
) -> None:
    """REQ-006: any unlisted person, key, secret, variable, app, package, gist fails."""
    assert gs.run([], FakeGitHub()).one(entity, label)[1] == "✔"
    app = {"slug": "evil", "owner": {"login": "someone"}}
    r = gs.run([], FakeGitHub(routes={f"^{route}": value, "^/apps/": app}))
    assert r.one(entity, label)[1] == "✘"
    assert "VALUE-SENTINEL" not in r.text


def test_allowlisted_items_pass(gs: Harness) -> None:
    """REQ-006: a name on its policy allowlist passes."""
    key = sorted(wanted.ALLOWED_SSH_KEYS())[0]
    keys = [{"id": 1, "title": key, "key": "k"}]
    r = gs.run([], FakeGitHub(routes={r"^/user/keys": keys}))
    assert r.one(ME, "SSH authentication keys")[1] == "✔"


def test_writes_use_policy_values(gs: Harness) -> None:
    """REQ-007: --apply sends the policy file's values."""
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


def test_checks_and_by_hand_lines_use_policy_values(gs: Harness) -> None:
    """REQ-004, REQ-007: values pass or fail; by-hand lines show the policy's."""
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
    for entity, rows in ((ME, wanted.BY_HAND("account")), (ORG, wanted.BY_HAND("org"))):
        texts = {i[2] for i in r.lines[entity]}
        for setting, value in rows:
            assert f"Settings → {setting}: {value}" in texts
