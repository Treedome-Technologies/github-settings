"""Requirement tests REQ-018..REQ-020: the org's code security configuration."""

from typing import Any

import pytest
import wanted
from conftest import Harness
from fakegh import (
    CONFIG_ID,
    GLOBAL_CONFIG_ID,
    ORG,
    FakeGitHub,
    free_plan,
    global_config,
    policy_config,
    repo,
)

CONFIGS = f"/orgs/{ORG}/code-security/configurations"
ORG_REPOS = ["acme/orgpub", "acme/orgpriv", "acme/orgfork", "acme/orgold"]
LIVE_ORG_REPOS = ORG_REPOS[:3]  # not archived
LABEL = "code security configuration"


def mine(fake: FakeGitHub) -> list[dict[str, Any]]:
    """The org's configurations named as the policy names its own."""
    name = wanted.CODE_SECURITY_FIELDS()["name"]
    return [c for c in fake.configs if c["name"] == name]


def holds_policy(cfg: dict[str, Any]) -> bool:
    """Whether a configuration has every field at the policy's value, enforced."""
    fields = wanted.CODE_SECURITY_FIELDS()
    same = {k: cfg.get(k) for k in fields} == fields
    return same and cfg["enforcement"] == "enforced"


def missing() -> FakeGitHub:
    """An org with only GitHub's own configuration, nothing attached."""
    return FakeGitHub(configs=[global_config()], defaults={}, attached={})


def test_default_world_passes(gs: Harness) -> None:
    """REQ-018, REQ-019, REQ-020: the policy's configuration, enforced, default
    and attached to every org repo, passes on the org and each org repo that
    isn't archived; the archived one fails nothing."""
    r = gs.run([], FakeGitHub())
    assert r.one(ORG, LABEL)[1] == "✔"
    for name in LIVE_ORG_REPOS:
        assert r.one(name, LABEL)[1] == "✔", name
    old = [i for i in r.lines["acme/orgold"] if i[2].startswith(LABEL)]
    assert [i for i in old if i[1] == "✘"] == []


def test_missing_configuration_created_by_apply(gs: Harness) -> None:
    """REQ-018: --apply creates the configuration the policy names, as it says."""
    fake = missing()
    gs.run(["--apply"], fake)
    posts = [b for m, p, b in fake.writes() if (m, p) == ("POST", CONFIGS)]
    assert len(posts) == 1
    assert posts[0]["name"] == wanted.CODE_SECURITY_FIELDS()["name"]
    (cfg,) = mine(fake)
    assert holds_policy(cfg), cfg
    assert fake.config_by_id(GLOBAL_CONFIG_ID) == global_config()


@pytest.mark.parametrize(
    "drift",
    [
        {"secret_scanning": "disabled"},
        {"description": "something else"},
        {"private_vulnerability_reporting": "not_set", "dependabot_alerts": "disabled"},
    ],
    ids=["secret-scanning", "description", "two-fields"],
)
def test_drifted_fields_changed_in_place(gs: Harness, drift: dict[str, str]) -> None:
    """REQ-018: each field that differs is changed on the existing configuration,
    which a check fails until then."""
    fake = FakeGitHub(configs=[global_config(), policy_config(drift)])
    assert gs.run([], fake).one(ORG, LABEL)[1] == "✘"
    gs.run(["--apply"], fake)
    assert not [p for m, p, _ in fake.writes() if (m, p) == ("POST", CONFIGS)]
    mine_path = ("PATCH", f"{CONFIGS}/{CONFIG_ID}")
    patches = [b for m, p, b in fake.writes() if (m, p) == mine_path]
    assert patches
    sent = {k: v for b in patches for k, v in b.items()}
    fields = wanted.CODE_SECURITY_FIELDS()
    assert {k: sent.get(k) for k in drift} == {k: fields[k] for k in drift}
    (cfg,) = mine(fake)
    assert holds_policy(cfg), cfg


def test_configuration_kept_enforced(gs: Harness) -> None:
    """REQ-019: an unenforced configuration fails a check and --apply enforces it."""
    unenforced = policy_config({"enforcement": "unenforced"})
    fake = FakeGitHub(configs=[global_config(), unenforced])
    assert gs.run([], fake).one(ORG, LABEL)[1] == "✘"
    gs.run(["--apply"], fake)
    (cfg,) = mine(fake)
    assert cfg["enforcement"] == "enforced"


@pytest.mark.parametrize(
    "defaults",
    [{}, {GLOBAL_CONFIG_ID: "all"}, {CONFIG_ID: "public"}],
    ids=["none", "githubs-own", "other-scope"],
)
def test_configuration_kept_the_default_for_new_repos(
    gs: Harness, defaults: dict[int, str]
) -> None:
    """REQ-019: a check fails unless the configuration is the default for the
    policy's new repos; --apply makes it so."""
    fake = FakeGitHub(defaults=defaults)
    assert gs.run([], fake).one(ORG, LABEL)[1] == "✘"
    gs.run(["--apply"], fake)
    puts = [
        (p, b)
        for m, p, b in fake.writes()
        if m == "PUT" and p.startswith(f"{CONFIGS}/") and p.endswith("/defaults")
    ]
    want = {"default_for_new_repos": wanted.CODE_SECURITY_DEFAULT_FOR()}
    assert puts == [(f"{CONFIGS}/{CONFIG_ID}/defaults", want)]
    assert fake.defaults.get(CONFIG_ID) == wanted.CODE_SECURITY_DEFAULT_FOR()


@pytest.mark.parametrize(
    "attached",
    [
        {},
        {"acme/orgpriv": CONFIG_ID, "acme/orgfork": CONFIG_ID},
        dict.fromkeys(ORG_REPOS, GLOBAL_CONFIG_ID),
    ],
    ids=["none", "some", "githubs-own"],
)
def test_every_org_repo_attached(gs: Harness, attached: dict[str, int]) -> None:
    """REQ-019, REQ-020: an org repo without the configuration fails its line;
    --apply attaches the configuration to every org repo it covers."""
    fake = FakeGitHub(attached=dict(attached))
    r = gs.run([], fake)
    for name in LIVE_ORG_REPOS:
        mark = "✔" if attached.get(name) == CONFIG_ID else "✘"
        assert r.one(name, LABEL)[1] == mark, name
    gs.run(["--apply"], fake)
    attaches = [p for m, p, _ in fake.writes() if m == "POST" and p.endswith("/attach")]
    assert attaches
    assert set(attaches) == {f"{CONFIGS}/{CONFIG_ID}/attach"}
    for name in LIVE_ORG_REPOS:
        assert fake.attached.get(name) == CONFIG_ID, name


def test_created_configuration_made_default_and_attached(gs: Harness) -> None:
    """REQ-018, REQ-019: a configuration --apply creates is also made the default
    and attached, in the same run."""
    fake = missing()
    gs.run(["--apply"], fake)
    (cfg,) = mine(fake)
    assert fake.defaults.get(cfg["id"]) == wanted.CODE_SECURITY_DEFAULT_FOR()
    for name in LIVE_ORG_REPOS:
        assert fake.attached.get(name) == cfg["id"], name
    r = gs.run([], fake)
    assert r.one(ORG, LABEL)[1] == "✔"
    for name in LIVE_ORG_REPOS:
        assert r.one(name, LABEL)[1] == "✔", name


@pytest.mark.parametrize("ci", [False, True])
def test_nothing_changed_without_apply(gs: Harness, ci: bool) -> None:
    """REQ-013, REQ-018, REQ-019: without --apply nothing is created, changed,
    made default or attached; the lines fail instead."""
    if ci:
        make = gs.ci(world=lambda owner: missing_for(owner))
        r = gs.run(["--ci"], make_api=make)
        fakes = list(gs.fakes.values())
    else:
        fake = missing()
        r = gs.run([], fake)
        fakes = [fake]
    assert [c for f in fakes for c in f.changes()] == []
    want = ("✘", "-") if ci else ("✘",)  # the app may lack the permission
    assert r.one(ORG, LABEL)[1] in want
    for name in LIVE_ORG_REPOS:
        assert r.one(name, LABEL)[1] in want, name


def missing_for(owner: str) -> FakeGitHub:
    """missing(), as an installation of owner sees it."""
    fake = missing()
    fake.installation = owner
    return fake


# Repo endpoints the code security configuration sets on an org repo.
REPO_SECURITY = (
    "/vulnerability-alerts",
    "/automated-security-fixes",
    "/private-vulnerability-reporting",
    "/code-scanning/default-setup",
)


def off_world() -> FakeGitHub:
    """Every repo with its own security settings off; the org's configuration
    not attached anywhere."""
    repos = {
        owner: [
            {
                **r,
                "security_and_analysis": {
                    "secret_scanning": {"status": "disabled"},
                    "secret_scanning_push_protection": {"status": "disabled"},
                },
            }
            for r in rs
        ]
        for owner, rs in FakeGitHub().repos.items()
    }
    return FakeGitHub(repos=repos, attached={})


@pytest.mark.parametrize("argv", [["--apply"], ["--apply", "acme/orgpub"]])
def test_org_repo_security_not_changed_on_the_repo(
    gs: Harness, argv: list[str]
) -> None:
    """REQ-020: --apply changes no setting the configuration sets on an org repo
    itself; a personal repo keeps its own settings and gets them."""
    fake = off_world()
    gs.run(argv, fake)
    for method, path, body in fake.changes():
        if path.startswith(f"/repos/{ORG}/"):
            assert not path.endswith(REPO_SECURITY), (method, path)
            assert not (isinstance(body, dict) and "security_and_analysis" in body), (
                method,
                path,
            )
    if len(argv) == 1:
        sent = [p for _, p, _ in fake.changes() if p.startswith("/repos/octo-user/")]
        assert [p for p in sent if p.endswith("/vulnerability-alerts")]


def test_org_repo_checked_through_the_configuration(gs: Harness) -> None:
    """REQ-020: an org repo's security settings are checked through the
    configuration and its attachment, not as settings of the repo."""
    r = gs.run([], off_world())
    labels = ("Dependabot alerts", "Dependabot security updates", "CodeQL default")
    for name in ORG_REPOS:
        if name in LIVE_ORG_REPOS:
            assert r.one(name, LABEL)[1] == "✘", name
        found = [i[2] for i in r.lines[name] if i[2].startswith(labels)]
        assert found == [], name


def test_personal_repos_have_no_configuration_line(gs: Harness) -> None:
    """REQ-020: personal repos have no configurations; they keep their own lines."""
    r = gs.run([], FakeGitHub())
    for name in ("octo-user/pub", "octo-user/priv"):
        assert not [i for i in r.lines[name] if i[2].startswith(LABEL)], name
        assert r.one(name, "Dependabot alerts")


def test_repo_attached_elsewhere_fails(gs: Harness) -> None:
    """REQ-020: an org repo attached to another configuration fails its line."""
    fake = FakeGitHub()
    fake.attached["acme/orgpub"] = GLOBAL_CONFIG_ID
    r = gs.run([], fake)
    assert r.one("acme/orgpub", LABEL)[1] == "✘"
    assert r.one("acme/orgpriv", LABEL)[1] == "✔"


def test_new_org_repo_is_attached(gs: Harness) -> None:
    """REQ-019: a repo new to the org, not yet attached, is attached by --apply."""
    fake = FakeGitHub()
    fake.repos[ORG].append(repo("acme/fresh"))
    gs.run(["--apply"], fake)
    assert fake.attached.get("acme/fresh") == CONFIG_ID


def test_archived_org_repos_never_attached(gs: Harness) -> None:
    """REQ-019, REQ-012: --apply attaches the configuration to every org repo but
    the archived ones."""
    fake = FakeGitHub(attached={})
    gs.run(["--apply"], fake)
    assert "acme/orgold" not in fake.attached
    for name in LIVE_ORG_REPOS:
        assert fake.attached.get(name) == CONFIG_ID, name


def test_free_org_private_repo_not_attached_is_a_plan_skip(gs: Harness) -> None:
    """REQ-019, REQ-005: on a Free org, with a configuration that has paid
    features, a check run skips a private repo's missing attachment by plan; a
    public repo's still fails."""
    r = gs.run([], free_plan(attached={}))
    item = r.one("acme/orgpriv", LABEL)
    assert item[1] == "-", item
    blob = " ".join([item[2], *item[3]]).lower()
    assert "free" in blob or "not purchased" in blob, item
    for name in ("acme/orgpub", "acme/orgfork"):
        assert r.one(name, LABEL)[1] == "✘", name
    assert r.rc == 1


@pytest.mark.parametrize("argv", [[], ["--apply"]])
def test_free_org_private_repo_failed_attachment_is_a_plan_skip(
    gs: Harness, argv: list[str]
) -> None:
    """REQ-019, REQ-005: on a Free org, a private repo whose attachment reads back
    "failed" is a plan skip, not a failure; a public repo's still fails."""
    fake = free_plan(failed_attach=("acme/orgpriv", "acme/orgpub"))
    r = gs.run(argv, fake)
    item = r.one("acme/orgpriv", LABEL)
    assert item[1] == "-", item
    blob = " ".join([item[2], *item[3]]).lower()
    assert "free" in blob or "not purchased" in blob, item
    assert r.one("acme/orgpub", LABEL)[1] == "✘"


def test_paid_org_private_repo_not_attached_fails(gs: Harness) -> None:
    """REQ-019: off the Free plan, a private repo's missing attachment fails."""
    team = {"login": ORG, "plan": {"name": "team"}}
    fake = FakeGitHub(attached={}, routes={r"^/orgs/acme$": team})
    assert gs.run([], fake).one("acme/orgpriv", LABEL)[1] == "✘"


@pytest.mark.parametrize("argv", [[], ["--apply"]])
def test_failed_attachment_fails(gs: Harness, argv: list[str]) -> None:
    """REQ-019: an attachment GitHub reads back as "failed" fails its repo's line,
    in a check run and after --apply attaches it."""
    attached: dict[str, int] | None = {} if argv else None
    fake = FakeGitHub(attached=attached, failed_attach=("acme/orgpub",))
    r = gs.run(argv, fake)
    if argv:
        assert fake.attached.get("acme/orgpub") == CONFIG_ID
    assert r.one("acme/orgpub", LABEL)[1] == "✘"
    assert r.one("acme/orgpriv", LABEL)[1] == "✔"
    assert r.rc == 1


def test_attach_error_fails(gs: Harness) -> None:
    """REQ-005, REQ-021: a 500 on attach isn't a plan limit; the repos it was for
    fail and the run exits 1."""
    fake = FakeGitHub(attached={}, fail=[("POST", r"/attach$")])
    r = gs.run(["--apply"], fake)
    for name in LIVE_ORG_REPOS:
        assert r.one(name, LABEL)[1] == "✘", name
    assert r.rc == 1
