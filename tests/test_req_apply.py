"""Requirement tests REQ-012..REQ-020: check by default, apply only on request."""

import http.client
import re
import urllib.error
from typing import Any

import pytest
import wanted
from conftest import Harness
from fakegh import ORG, FakeGitHub, Raw, Run, populated, read_only, repo_id

import github_settings.cli as cli
import github_settings.github as gh

WORKFLOW = r"^/repos/octo-user/priv/actions/permissions/workflow$"
ACCESS = [
    "collaborators and invites",
    "self-hosted runners",
    "webhooks",
    "deploy keys: only allowed_deploy_keys",
    "repo secrets",
    "repo variables",
]


def test_check_changes_nothing(gs: Harness) -> None:
    """REQ-012: without --apply only reads and GraphQL queries are sent."""
    fake = FakeGitHub()
    gs.run([], fake)
    assert [c for c in fake.writes() if c[1] == "/graphql"]
    assert fake.changes() == []
    gs.run(["--apply"], fake)
    assert fake.mutations()
    assert fake.changes()


def test_check_of_set_up_world_sends_only_gets(gs: Harness) -> None:
    """REQ-012: a check against a set-up world (rulesets, environments) only reads."""
    fake = populated()
    shim = gs.wire(lambda token: fake)
    gs.run([], make_api=gh.make_api)
    assert len(shim.requests) > 100
    assert any(r[0].endswith("/graphql") for r in shim.requests)
    assert read_only(shim.requests)
    assert gs.writes == [False]


PATH = "/repos/octo-user/pub/topics"  # a write REQ-034 allows with writes on


@pytest.mark.parametrize("method", ["PUT", "PATCH", "POST", "DELETE"])
def test_read_only_api_refuses_writes(gs: Harness, method: str) -> None:
    """REQ-012: make_api without writes=True refuses anything but GET, unsent."""
    shim = gs.wire(lambda token: FakeGitHub())
    with pytest.raises(ValueError, match="refusing"):
        gh.make_api("tok")(method, PATH, {"description": "x"})
    assert shim.requests == []
    gh.make_api("tok", writes=True)(method, PATH, {"description": "x"})
    assert [r[1] for r in shim.requests] == [method]


@pytest.mark.parametrize(
    "target", ["octo-user/pub", "acme/orgpriv", "octo-user/forked"]
)
def test_apply_one_repo_changes_only_it(gs: Harness, target: str) -> None:
    """REQ-014: --apply OWNER/REPO writes to and covers that repo alone.

    An org repo may be attached to the org's code security configuration
    (REQ-018), naming only that repo.
    """
    fake = FakeGitHub(attached={})
    r = gs.run(["--apply", target], fake)
    assert fake.changes()
    attach = rf"^/orgs/{ORG}/code-security/configurations/\d+/attach$"
    for method, path, body in fake.changes():
        if path == "/graphql":
            assert body["variables"]["input"]["repositoryId"] == f"R_{target}"
        elif re.match(attach, path):
            assert target.startswith(f"{ORG}/")
            assert (method, body["scope"]) == ("POST", "selected")
            assert body["selected_repository_ids"] == [repo_id(target)]
        else:
            assert path == f"/repos/{target}" or path.startswith(f"/repos/{target}/")
    assert set(r.lines) == {target}


@pytest.mark.parametrize(
    "bad",
    [
        "octo-user",
        "octo-user/",
        "/pub",
        "a/b/c",
        "octo-user/pub\n",
        " octo-user/pub",
        "https://github.com/octo-user/pub",
        "octo-user/pub?x=1",
        "octo-user/..",
        "octo-user/.",
        "own_er/pub",
        "../x",
        "",
        "octo-user/pub/",
        "-x/pub",
        "octo-user/pub name",
    ],
)
def test_bad_apply_value_rejected(gs: Harness, bad: str) -> None:
    """REQ-015: an --apply value that isn't OWNER/REPO stops before any API use."""
    used: list[str] = []
    gs.mp.setattr(cli, "make_api", lambda token: used.append(token))
    with pytest.raises(SystemExit) as e:
        cli.main(["--apply", bad])
    assert e.value.code not in (0, None)
    assert used == []


@pytest.mark.parametrize(
    "good", ["octo-user/pub", "acme/orgpriv", "Octo-User/Pub", "a/b.c_d-e", "x/.github"]
)
def test_valid_apply_value_starts(gs: Harness, good: str) -> None:
    """REQ-015: a valid OWNER/REPO value starts the run, covering that repo alone."""
    fake = FakeGitHub()
    r = gs.run(["--apply", good], fake)
    assert r.rc in (0, 1)
    assert ("GET", f"/repos/{good}", None) in fake.calls
    assert not [p for _, p, _ in fake.calls if p.startswith("/user/repos")]


def test_existing_rulesets_updated_by_name(gs: Harness) -> None:
    """REQ-016: rulesets with the managed names are PUT by id, never added again."""
    rulesets = [
        {"id": 7, "name": "default-branch", "target": "branch"},
        {"id": 8, "name": "tags", "target": "tag"},
    ]
    fake = FakeGitHub(routes={r"^/repos/octo-user/pub/rulesets$": rulesets})
    gs.run(["--apply", "octo-user/pub"], fake)
    rs = sorted((m, p) for m, p, _ in fake.writes() if "/rulesets" in p)
    base = "/repos/octo-user/pub/rulesets"
    assert rs == [("PUT", f"{base}/7"), ("PUT", f"{base}/8")]


@pytest.mark.parametrize("ids", [(7, 8), (8, 7)])
def test_each_ruleset_put_carries_its_own_ruleset(
    gs: Harness, ids: tuple[int, int]
) -> None:
    """REQ-016: each PUT to /rulesets/{id} carries the ruleset of that id's name."""
    branch, tag = ids
    rulesets = [
        {"id": tag, "name": "tags", "target": "tag"},
        {"id": branch, "name": "default-branch", "target": "branch"},
    ]
    fake = FakeGitHub(routes={r"^/repos/octo-user/pub/rulesets$": rulesets})
    gs.run(["--apply", "octo-user/pub"], fake)
    base = "/repos/octo-user/pub/rulesets"
    puts = {
        p: (b["name"], b["target"])
        for m, p, b in fake.writes()
        if m == "PUT" and p.startswith(f"{base}/")
    }
    assert puts == {
        f"{base}/{branch}": ("default-branch", "branch"),
        f"{base}/{tag}": ("tags", "tag"),
    }


def labelled(r: Run) -> dict[str, list[tuple[str, str, list[str]]]]:
    """Each entity's lines as (label, mark, details); the label drops any ": ..."."""
    return {
        n: [(i[2].split(": ")[0], i[1], i[3]) for i in v] for n, v in r.lines.items()
    }


@pytest.mark.parametrize(
    ("argv", "rx", "entity", "label"),
    [
        ([], WORKFLOW, "octo-user/priv", "Actions token permissions"),
        ([], r"^/repos/octo-user/pub/hooks", "octo-user/pub", "webhooks"),
        ([], r"^/repos/octo-user/pub/keys", "octo-user/pub", "deploy keys"),
        (
            ["--apply", "octo-user/pub"],
            r"^/repos/octo-user/pub/actions/workflows/ci\.yml/runs",
            "octo-user/pub",
            "ruleset on default branch",
        ),
        (
            ["--apply", "octo-user/pub"],
            r"^/repos/octo-user/pub/languages$",
            "octo-user/pub",
            "CodeQL default setup",
        ),
    ],
)
def test_failed_read_fails_only_its_check(
    gs: Harness, argv: list[str], rx: str, entity: str, label: str
) -> None:
    """REQ-020: a failed read fails only its line or step; later lines still print."""
    good = {WORKFLOW: dict(wanted.WORKFLOW_PERMISSIONS())}
    base = labelled(gs.run(argv, FakeGitHub(routes=good)))
    r = gs.run(argv, FakeGitHub(routes=good, fail=[("GET", rx)]))
    after = labelled(r)
    assert {n: [i[0] for i in v] for n, v in after.items()} == {
        n: [i[0] for i in v] for n, v in base.items()
    }
    changed = [
        (n, a[0])
        for n in base
        for a, b in zip(base[n], after[n], strict=True)
        if a != b
    ]
    assert changed == [(entity, label)]
    assert r.one(entity, label)[1] == "✘"
    assert r.rc == 1


def test_failed_org_write_next_step_still_applied(gs: Harness) -> None:
    """REQ-020: when one org write fails in --apply, the next org step still runs."""
    fake = FakeGitHub(fail=[("PATCH", r"^/orgs/acme$")])
    r = gs.run(["--apply"], fake)
    org_writes = [(m, p) for m, p, _ in fake.writes() if p.startswith("/orgs/acme")]
    assert org_writes[0] == ("PATCH", "/orgs/acme")
    assert ("PUT", "/orgs/acme/settings/immutable-releases") in org_writes[1:]
    assert r.one(ORG, "member and repository settings")[1] == "✘"
    assert r.one(ORG, "release immutability")[1] != "✘"


def test_fork_with_failed_actions_step_gets_its_other_checks(gs: Harness) -> None:
    """REQ-020, REQ-007: a fork whose Actions step fails still gets the rest."""
    perms = r"^/repos/octo-user/forked/actions/permissions$"
    r = gs.run(["--apply"], FakeGitHub(fail=[(None, perms)]))
    assert r.one("octo-user/forked", "Actions permissions")[1] == "✘"
    for label in ACCESS:
        assert r.one("octo-user/forked", label)[1] == "✔"
    assert r.one("octo-user/forked", "Actions token permissions")[1] == "✔"
    assert r.rc == 1


@pytest.mark.parametrize(
    ("rx", "later"),
    [
        (r"^/repos/octo-user/priv$", ["octo-user/pub", ORG, "acme/orgpub"]),
        (r"^/repos/octo-user/forked$", ["octo-user/old", ORG, "acme/orgpub"]),
        (r"^/repos/octo-user/priv/languages$", ["octo-user/pub", ORG]),
        (r"^/user/repos\?", [ORG, "acme/orgpub", "acme/orgfork"]),
        (r"^/orgs/acme/repos", [ORG]),
        (r"^/orgs/acme$", ["acme/orgpub"]),
        (r"^/user/memberships/orgs", ["octo-user/pub"]),
        (r"^/user/emails$", ["octo-user/pub", ORG]),
    ],
)
def test_failed_read_run_carries_on(gs: Harness, rx: str, later: list[str]) -> None:
    """REQ-020: whichever repo, fork, owner or list read fails, later ones still run."""
    r = gs.run([], FakeGitHub(fail=[("GET", rx)]))
    assert set(later) <= set(r.lines)
    assert "✘" in {i[1] for items in r.lines.values() for i in items}
    assert r.rc == 1


@pytest.mark.parametrize(
    ("method", "rx", "entity", "label"),
    [
        ("PUT", WORKFLOW, "octo-user/priv", "Actions token permissions"),
        ("PATCH", r"^/repos/octo-user/priv$", "octo-user/priv", "merge, branch"),
        ("PATCH", r"^/orgs/acme$", ORG, "member and repository settings"),
    ],
)
def test_failed_write_fails_only_its_step(
    gs: Harness, method: str, rx: str, entity: str, label: str
) -> None:
    """REQ-020: a failed write during --apply fails its line; the run carries on."""
    r = gs.run(["--apply"], FakeGitHub(fail=[(method, rx)]))
    assert r.one(entity, label)[1] == "✘"
    assert "acme/orgpub" in r.lines
    assert r.rc == 1


@pytest.mark.parametrize(
    "error",
    [
        urllib.error.URLError("no route"),
        TimeoutError("timed out"),
        http.client.RemoteDisconnected("closed"),
        http.client.IncompleteRead(b"{"),
        ConnectionResetError("reset"),
        Raw(b"<html>not json</html>"),
    ],
    ids=["url", "timeout", "disconnect", "incomplete", "reset", "not-json"],
)
def test_transport_error_fails_only_its_check(gs: Harness, error: Any) -> None:
    """REQ-020: a network error, timeout or non-JSON answer fails only its own line."""
    hooks = r"^/repos/octo-user/pub/hooks"
    fake = FakeGitHub()
    gs.wire(lambda token: fake)
    base = labelled(gs.run([], make_api=gh.make_api))
    fake = FakeGitHub(routes={hooks: error})
    r = gs.run([], make_api=gh.make_api)
    after = labelled(r)
    changed = [
        (n, a[0])
        for n in base
        for a, b in zip(base[n], after[n], strict=True)
        if a != b
    ]
    assert changed == [("octo-user/pub", "webhooks")]
    assert r.one("octo-user/pub", "webhooks")[1] == "✘"
    assert r.rc == 1


def test_unreadable_ruleset_without_ci_run_fails_the_step(gs: Harness) -> None:
    """REQ-020: no completed ci run and unreadable rulesets fail the ruleset step."""
    runs = r"^/repos/octo-user/pub/actions/workflows/ci\.yml/runs"
    fake = FakeGitHub(
        routes={runs: {"total_count": 0, "workflow_runs": []}},
        fail=[("GET", r"^/repos/octo-user/pub/rulesets")],
    )
    r = gs.run(["--apply", "octo-user/pub"], fake)
    assert r.one("octo-user/pub", "ruleset on default branch")[1] == "✘"
    assert not [c for c in fake.writes() if "/rulesets" in c[1]]
    assert r.one("octo-user/pub", "Dependabot alerts")[1] == "✔"
    assert r.rc == 1


@pytest.mark.parametrize(
    ("argv", "rx"),
    [([], r"^/user$"), (["--apply", "octo-user/pub"], r"^/repos/octo-user/pub$")],
)
def test_unreadable_start_fails_cleanly(gs: Harness, argv: list[str], rx: str) -> None:
    """REQ-020: an unreadable account or target repo fails a line, writes the report."""
    r = gs.run(argv, FakeGitHub(fail=[("GET", rx)]))
    assert "[✘]" in r.text
    assert gs.reports
    assert r.rc == 1


def test_failed_write_mid_repo_later_steps_still_applied(gs: Harness) -> None:
    """REQ-020: a write that fails early in a repo doesn't stop its later steps."""
    early = r"^/repos/octo-user/priv/immutable-releases$"
    fake = FakeGitHub(fail=[("PUT", early)])
    r = gs.run(["--apply", "octo-user/priv"], fake)
    assert r.one("octo-user/priv", "release immutability")[1] == "✘"
    sent = [p for m, p, _ in fake.writes()]
    base = "/repos/octo-user/priv"
    for later in ("/actions/permissions/workflow", "/vulnerability-alerts"):
        assert f"{base}{later}" in sent[sent.index(f"{base}/immutable-releases") :]
    assert r.one("octo-user/priv", "Dependabot alerts")[1] == "✔"
