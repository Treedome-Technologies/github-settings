"""Requirement tests REQ-005..REQ-009, REQ-011 and REQ-027..REQ-029.

The policy file: strict checking, the example, and how its values, layers,
skips and switches take effect.
"""

import copy
import json
import re
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import REAL_GET_TOKEN, Harness
from fakegh import ME, ORG, FakeGitHub, Run, default_repos, repo
from wanted import TEST_POLICY

import github_settings.cli as cli

ROOT = Path(__file__).parent.parent
EXAMPLE_PATH = ROOT / "policy.example.toml"
EXAMPLE: dict[str, Any] = tomllib.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))
LAYERS = ("repo_for", "repos")  # optional layer tables, not keys of their own
MODES = [[], ["--apply"], ["--apply", "octo-user/pub"], ["--ci"]]
RETENTION = "/actions/permissions/artifact-and-log-retention"


def toml_value(value: Any) -> str:
    """One value as inline TOML (strings in JSON form are TOML basic strings)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float | str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(v) for v in value) + "]"
    pairs = (f"{json.dumps(k)} = {toml_value(v)}" for k, v in value.items())
    return "{" + ", ".join(pairs) + "}"


def toml(data: dict[str, Any]) -> str:
    """A policy as TOML text: one top-level key per line."""
    return "".join(f"{json.dumps(k)} = {toml_value(v)}\n" for k, v in data.items())


def policy_data() -> dict[str, Any]:
    """The test policy as data."""
    return tomllib.loads(TEST_POLICY)


def use(gs: Harness, data: dict[str, Any] | str) -> None:
    """Makes data the run's policy (./policy.toml)."""
    text = data if isinstance(data, str) else toml(data)
    (gs.tmp / "policy.toml").write_text(text, encoding="utf-8")


def leaves(
    data: dict[str, Any], path: tuple[str, ...] = ()
) -> Iterator[tuple[str, ...]]:
    """The path of every value that isn't a non-empty table."""
    for key, value in data.items():
        if isinstance(value, dict) and value:
            yield from leaves(value, (*path, key))
        else:
            yield (*path, key)


def key_pattern(path: tuple[str, ...]) -> re.Pattern[str]:
    """A dotted key, each part bare or quoted, as a whole name."""
    parts = [rf'"?{re.escape(p)}"?' for p in path]
    return re.compile(r"(?<![\w.\"])" + r"\.".join(parts) + r"(?![\w\"])")


def names(rx: re.Pattern[str], text: str) -> bool:
    """Whether a line of text names the key."""
    return any(rx.search(line) for line in text.splitlines())


def refused(
    gs: Harness, argv: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[str, list[str], list[str]]:
    """Runs argv expecting a refusal; its text, the tokens used and prompts shown."""
    used: list[str] = []
    prompts: list[str] = []
    if "--ci" in argv:
        make = gs.ci()

        def tracked(token: str, writes: bool = False) -> Any:
            used.append(token)
            return make(token)

        gs.mp.setattr(cli, "make_api", tracked)
    else:
        gs.mp.setattr(cli, "get_token", REAL_GET_TOKEN)
        prompts = gs.typed()
        gs.mp.setattr(cli, "make_api", lambda token, writes=False: used.append(token))
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code not in (0, None)
    out = capsys.readouterr()
    logs = "\n".join(r.getMessage() for r in gs.caplog.records)
    return "\n".join([str(e.value.code), out.out, out.err, logs]), used, prompts


# REQ-027 ---------------------------------------------------------------------


def many_offences() -> tuple[dict[str, Any], list[tuple[str, ...]]]:
    """A policy with one of each kind of offence, and the keys it must name."""
    data = policy_data()
    del data["skip_archived"]
    del data["org"]["settings"]["has_organization_projects"]
    data["zz_unknown"] = 1
    data["repo"]["settings"]["zz_unknown_setting"] = True
    data["account"]["by_hand"]["Nowhere → zz_page"] = "on"
    data["allow_ci_apply"] = "no"
    data["repo"]["retention_days"] = "90"
    data["org"]["allowed_members"] = [1]
    data["account"]["profile_filled"] = "name"
    data["repo"]["settings"]["has_wiki"] = 0
    data["repo_for"]["public"]["zz_unknown_layer_key"] = 1
    data["repos"] = {f"{ME}/pub": {"zz_unknown_override": 1, "retention_days": "x"}}
    named = [
        ("skip_archived",),
        ("org", "settings", "has_organization_projects"),
        ("zz_unknown",),
        ("repo", "settings", "zz_unknown_setting"),
        ("account", "by_hand", "Nowhere → zz_page"),
        ("allow_ci_apply",),
        ("repo", "retention_days"),
        ("org", "allowed_members"),
        ("account", "profile_filled"),
        ("repo", "settings", "has_wiki"),
        ("repo_for", "public", "zz_unknown_layer_key"),
        ("repos", f"{ME}/pub", "zz_unknown_override"),
        ("repos", f"{ME}/pub", "retention_days"),
    ]
    return data, named


@pytest.mark.parametrize("argv", MODES)
def test_every_offending_key_named_before_any_request(
    gs: Harness, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    """REQ-027: missing, unknown and mistyped keys are all named; nothing is sent."""
    data, named = many_offences()
    use(gs, data)
    text, used, prompts = refused(gs, argv, capsys)
    missing = [p for p in named if not names(key_pattern(p), text)]
    assert not missing, text
    assert used == []
    assert prompts == []
    assert gs.fakes == {}


@pytest.mark.parametrize(
    ("change", "key"),
    [
        (lambda d: d.pop("skip_forks"), ("skip_forks",)),
        (lambda d: d["repo"].pop("pull_request_rule"), ("repo", "pull_request_rule")),
        (lambda d: d["org"].update(zz_new=[]), ("org", "zz_new")),
        (lambda d: d["repo"]["by_hand"].update({"A → B": "x"}), ("repo", "by_hand")),
        (lambda d: d.update(skip_forks=0), ("skip_forks",)),
        (lambda d: d["org"].update(retention_days=True), ("org", "retention_days")),
        (lambda d: d["org"].update(retention_days=1.5), ("org", "retention_days")),
        (
            lambda d: d["repo"].update(required_checks=[True]),
            ("repo", "required_checks"),
        ),
        (lambda d: d["repo"].update(settings=[]), ("repo", "settings")),
        (lambda d: d["repo"].update(retention_days={}), ("repo", "retention_days")),
        (
            lambda d: d["account"].update(email_visibility=[]),
            ("account", "email_visibility"),
        ),
        (lambda d: d["org"].update(budget={"budget_amount": 0}), ("org", "budget")),
        (
            lambda d: d["repos"].update({"octo-user/pub": {"skip": "yes"}}),
            ("repos", "octo-user/pub", "skip"),
        ),
        (
            lambda d: d["repo_for"]["private"].update(retention_days="x"),
            ("repo_for", "private", "retention_days"),
        ),
    ],
    ids=[
        "missing-top",
        "missing-table",
        "unknown-in-table",
        "unknown-by-hand",
        "int-for-bool",
        "bool-for-int",
        "float-for-int",
        "bool-in-string-list",
        "array-for-table",
        "table-for-int",
        "array-for-string",
        "table-missing-key",
        "override-type",
        "layer-type",
    ],
)
def test_each_kind_of_offence_refused(
    gs: Harness, capsys: pytest.CaptureFixture[str], change: Any, key: tuple[str, ...]
) -> None:
    """REQ-027: each offence alone refuses the run and names its key."""
    data = policy_data()
    change(data)
    use(gs, data)
    text, used, prompts = refused(gs, [], capsys)
    assert names(key_pattern(key), text), text
    assert used == prompts == []


@pytest.mark.parametrize(
    "content",
    [None, "", "x = [", "skip_forks = = true", b"\xff\xfe", "[repo]\n[repo]\n"],
    ids=["missing", "empty", "unclosed", "bad-syntax", "not-utf8", "table-twice"],
)
@pytest.mark.parametrize("argv", MODES)
def test_missing_or_invalid_policy_refused(
    gs: Harness,
    capsys: pytest.CaptureFixture[str],
    content: str | bytes | None,
    argv: list[str],
) -> None:
    """REQ-027: a missing, empty or non-TOML ./policy.toml refuses every run."""
    path = gs.tmp / "policy.toml"
    if content is None:
        path.unlink()
    elif isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    text, used, prompts = refused(gs, argv, capsys)
    assert "policy" in text.lower()
    assert used == prompts == []
    assert gs.fakes == {}


def test_missing_policy_option_file_refused(
    gs: Harness, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-027: --policy PATH that doesn't exist refuses, even with ./policy.toml."""
    text, used, prompts = refused(
        gs, ["--policy", str(gs.tmp / "nowhere.toml")], capsys
    )
    assert "nowhere.toml" in text
    assert used == prompts == []


def test_policy_option_wins_over_the_current_directory(gs: Harness) -> None:
    """REQ-027: the file given with --policy is the one checked, not ./policy.toml."""
    use(gs, "not toml [")
    good = gs.tmp / "elsewhere.toml"
    good.write_text(TEST_POLICY, encoding="utf-8")
    r = gs.run(["--policy", str(good)], FakeGitHub())
    assert ME in r.lines
    bad = policy_data()
    del bad["skip_forks"]
    good.write_text(toml(bad), encoding="utf-8")
    use(gs, TEST_POLICY)
    with pytest.raises(SystemExit, match="skip_forks"):
        gs.run(["--policy", str(good)], FakeGitHub())


# REQ-028 ---------------------------------------------------------------------


def test_example_round_trips_through_the_test_writer() -> None:
    """REQ-027: the TOML writer the policy-checking tests use loses nothing."""
    assert tomllib.loads(toml(EXAMPLE)) == EXAMPLE


@pytest.mark.parametrize("argv", MODES)
def test_example_passes_as_it_is(gs: Harness, argv: list[str]) -> None:
    """REQ-028: policy.example.toml, unchanged, starts every kind of run."""
    if "--ci" in argv:
        make = gs.ci()
        r = gs.run([*argv, "--policy", str(EXAMPLE_PATH)], make_api=make)
    else:
        r = gs.run([*argv, "--policy", str(EXAMPLE_PATH)], FakeGitHub())
    assert r.rc in (0, 1)
    assert "octo-user/pub" in r.lines
    assert "Traceback" not in r.text


def test_example_holds_every_key_the_tool_uses(
    gs: Harness, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-028: leaving out any key of the example refuses the run, naming it.

    The optional layer tables (repo_for, repos) hold no keys of their own.
    """
    problems = []
    paths = [p for p in leaves(EXAMPLE) if p[0] not in LAYERS]
    assert len(paths) > 200
    for path in paths:
        data = copy.deepcopy(EXAMPLE)
        table = data
        for part in path[:-1]:
            table = table[part]
        del table[path[-1]]
        use(gs, data)
        text, used, _ = refused(gs, [], capsys)
        if not names(key_pattern(path), text) or used:
            problems.append(path)
    assert not problems


# REQ-029 ---------------------------------------------------------------------


def allowlists(data: Any, path: str = "") -> Iterator[tuple[str, Any]]:
    """Every allowed_* list, anywhere in the policy."""
    if isinstance(data, dict):
        for key, value in data.items():
            here = f"{path}.{key}" if path else key
            if key.startswith("allowed_") and isinstance(value, list):
                yield here, value
            yield from allowlists(value, here)


def test_example_publishes_nothing_of_the_owner() -> None:
    """REQ-029: empty allowlists and overrides, nothing skipped, no CI apply."""
    found = dict(allowlists(EXAMPLE))
    # GitHub's own ruleset parameter, the merge methods a PR may use; not a
    # list of entries found on GitHub.
    del found["repo.pull_request_rule.allowed_merge_methods"]
    assert len(found) > 30
    assert {k: v for k, v in found.items() if v != []} == {}
    assert EXAMPLE["repos"] == {}
    assert EXAMPLE["skip_forks"] is False
    assert EXAMPLE["skip_archived"] is False
    assert EXAMPLE["allow_ci_apply"] is False
    # The action-source patterns are placeholders, not anyone's names.
    patterns = EXAMPLE["repo"]["allowed_action_sources"]["patterns_allowed"]
    assert all(re.fullmatch(r"\{(owner|me)\}/\*", p) for p in patterns)


def test_example_checks_forks_and_archived_repos(gs: Harness) -> None:
    """REQ-029: run with the example, forks and archived repos are checked."""
    r = gs.run(["--policy", str(EXAMPLE_PATH)], FakeGitHub())
    for name in ("octo-user/forked", "octo-user/old", "acme/orgfork", "acme/orgold"):
        assert r.one(name, "Dependabot alerts")


# REQ-005 ---------------------------------------------------------------------


def retention_writes(fake: FakeGitHub) -> dict[str, int]:
    """The retention days --apply sent to each repo."""
    return {
        p.removeprefix("/repos/").removesuffix(RETENTION): b["days"]
        for m, p, b in fake.changes()
        if p.startswith("/repos/") and p.endswith(RETENTION)
    }


def test_layers_give_each_kind_of_repo_its_value(gs: Harness) -> None:
    """REQ-005: owner type, visibility, the pair and a named repo, later wins."""
    data = policy_data()
    data["repo"]["retention_days"] = 10
    data["repo_for"]["user"] = {"retention_days": 11}
    data["repo_for"]["organization"] = {"retention_days": 12}
    data["repo_for"]["private"]["retention_days"] = 13
    data["repo_for"]["organization_public"] = {"retention_days": 14}
    data["repos"] = {"Octo-User/Forked": {"retention_days": 15}}
    use(gs, data)
    fake = FakeGitHub()
    gs.run(["--apply"], fake)
    assert retention_writes(fake) == {
        "octo-user/pub": 11,
        "octo-user/.github": 11,
        "octo-user/repo-template": 11,
        "octo-user/priv": 13,
        "octo-user/notes": 13,
        "octo-user/forked": 15,
        "acme/orgpub": 14,
        "acme/orgfork": 14,
        "acme/orgpriv": 13,
    }
    org = [b for m, p, b in fake.changes() if p == f"/orgs/{ORG}{RETENTION}"]
    assert org == [{"days": EXAMPLE["org"]["retention_days"]}]


def test_without_layers_every_repo_gets_the_same_value(gs: Harness) -> None:
    """REQ-005: with only [repo], forks, templates and the rest are treated alike."""
    data = policy_data()
    data["repo"]["retention_days"] = 21
    data["repo_for"] = {}
    use(gs, data)
    fake = FakeGitHub()
    gs.run(["--apply"], fake)
    found = retention_writes(fake)
    live = {
        r["full_name"]
        for rs in default_repos().values()
        for r in rs
        if not r["archived"]
    }
    assert found == dict.fromkeys(live, 21)


def test_named_repo_value_is_checked_for_that_repo_only(gs: Harness) -> None:
    """REQ-005: a check holds a named repo to its own value, others to [repo]."""
    data = policy_data()
    data["repos"] = {f"{ME}/forked": {"retention_days": 15}}
    use(gs, data)
    days = {"days": 15}
    routes = {rf"^/repos/[^/]+/[^/]+{RETENTION}$": days}
    r = gs.run([], FakeGitHub(routes=routes))
    label = "Actions logs and artifacts retention"
    assert r.one(f"{ME}/forked", label)[1] == "✔"
    assert r.one(f"{ME}/pub", label)[1] == "✘"
    assert r.one(f"{ORG}/orgfork", label)[1] == "✘"


# REQ-006, REQ-007 -------------------------------------------------------------


def test_allowlist_from_the_policy_fails_only_other_entries(gs: Harness) -> None:
    """REQ-006: an entry the policy allows passes; one it doesn't fails, by name."""
    data = policy_data()
    data["repo"]["allowed_collaborators"] = ["friend"]
    use(gs, data)
    route = rf"^/repos/{ME}/pub/collaborators"
    label = "collaborators and invites"
    r = gs.run([], FakeGitHub(routes={route: [{"login": "friend"}]}))
    assert r.one(f"{ME}/pub", label)[1] == "✔"
    both = [{"login": "friend"}, {"login": "stranger"}]
    r = gs.run([], FakeGitHub(routes={route: both}))
    _, mark, _, details = r.one(f"{ME}/pub", label)
    assert mark == "✘"
    assert "stranger" in " ".join(details)
    assert "friend" not in " ".join(details)


def test_org_owner_passes_only_when_allowlisted(gs: Harness) -> None:
    """REQ-006: an org owner besides you fails unless allowed_owners names it."""

    def members(method: str, path: str, body: Any) -> Any:
        return [{"login": ME}, {"login": "boss"}] if "role=admin" in path else []

    routes = {rf"^/orgs/{ORG}/members\?": members}
    label = "owners: only you and allowed_owners"
    r = gs.run([], FakeGitHub(routes=routes))
    _, mark, _, details = r.one(ORG, label)
    assert mark == "✘"
    assert "boss" in " ".join(details)
    assert ME not in " ".join(details)
    data = policy_data()
    data["org"]["allowed_owners"] = ["boss"]
    use(gs, data)
    r = gs.run([], FakeGitHub(routes=routes))
    assert r.one(ORG, label)[1] == "✔"
    assert r.one(ORG, "members: only allowed_members")[1] == "✔"


def test_changed_policy_values_are_the_wanted_ones(gs: Harness) -> None:
    """REQ-007: values changed in the policy are what --apply sends and checks."""
    data = policy_data()
    data["repo"]["settings"]["has_wiki"] = True
    data["repo"]["workflow_permissions"]["default_workflow_permissions"] = "write"
    data["org"]["settings"]["default_repository_permission"] = "none"
    data["org"]["retention_days"] = 30
    data["account"]["by_hand"]["Repositories → default branch name"] = "trunk"
    use(gs, data)
    fake = FakeGitHub()
    r = gs.run(["--apply"], fake)
    sent: dict[tuple[str, str], Any] = {}
    for m, p, b in fake.changes():
        merged = sent.get((m, p))
        sent[m, p] = {**merged, **b} if isinstance(merged, dict) else b
    pub = f"/repos/{ME}/pub"
    assert sent["PATCH", pub]["has_wiki"] is True
    workflow = sent["PUT", f"{pub}/actions/permissions/workflow"]
    assert workflow["default_workflow_permissions"] == "write"
    org = {
        k: v for (m, p), b in sent.items() if p == f"/orgs/{ORG}" for k, v in b.items()
    }
    assert org["default_repository_permission"] == "none"
    assert sent["PUT", f"/orgs/{ORG}{RETENTION}"] == {"days": 30}
    texts = {i[2] for i in r.lines[ME]}
    assert "Settings → Repositories → default branch name: trunk" in texts
    path = rf"^{pub}/actions/permissions/workflow$"
    old = {
        "default_workflow_permissions": "read",
        "can_approve_pull_request_reviews": False,
    }
    r = gs.run([], FakeGitHub(routes={path: old}))
    assert r.one(f"{ME}/pub", "Actions token permissions")[1] == "✘"


# REQ-007 sweep ---------------------------------------------------------------

# A valid other value for each enum (by key, or by key and old value); other
# strings become a unique sentinel.
SWEEP_ENUMS: dict[str, Any] = {
    "email_visibility": "public",
    "immutable_releases": "none",
    "self_hosted_runners": "all",
    "default_configuration_for": "all",
    "default_repository_permission": "write",
    "enabled_repositories": "none",
    "allowed_actions": {"all": "local_only", "selected": "all"},
    "approval_policy": "first_time_contributors",
    "default_workflow_permissions": "write",
    "ruleset_enforcement": "evaluate",
    "issue_creation_policy": "COLLABORATORS_ONLY",
    "workflow_access": "user",
    "squash_merge_commit_title": "COMMIT_OR_PR_TITLE",
    "squash_merge_commit_message": "PR_BODY",
    "status": "disabled",
    "pull_request_creation_policy": "collaborators_only",
    "state": "not-configured",
    "query_suite": "extended",
    "alerts_threshold": "errors",
    "security_alerts_threshold": "high_or_higher",
}
# Values that switch other steps on or off: changed in a second run, so the
# first run sees every other value take effect.
SWEEP_GATES: set[tuple[str, ...]] = {
    ("skip_forks",),
    ("skip_archived",),
    ("org", "actions", "enabled_repositories"),
    ("repo", "actions", "enabled"),
    ("repo", "codeql_setup", "state"),
    ("repo_for", "public", "actions", "allowed_actions"),
}
SWEEP_UNOBSERVED: dict[tuple[str, ...], str] = {
    ("allow_ci_apply",): "read only by --ci --apply; see test_req_ci's REQ-019 tests",
}
# Values whose name differs where they show: (the check line's label, the key
# in its "KEY: want VALUE" details and in request bodies).
SWEEP_NAMES: dict[tuple[str, ...], tuple[str, str]] = {
    ("account", "email_visibility"): ("primary email visibility", "a@example.com"),
    ("org", "public_membership"): ("your public membership", "public"),
    ("org", "immutable_releases"): ("release immutability", "enforced_repositories"),
    ("org", "self_hosted_runners"): ("self-hosted runners", "enabled_repositories"),
    ("org", "push_protection_custom_link"): (
        "push protection resource link",
        "secret_scanning_push_protection_custom_link_enabled",
    ),
    ("org", "default_branch"): ("default branch name", "default_repository_branch"),
    ("org", "retention_days"): ("Actions logs", "days"),
    ("org", "actions", "enabled_repositories"): (
        "Actions permissions",
        "enabled_repositories",
    ),
    ("repo", "oidc_default_subject"): ("OIDC subject claim", "use_default"),
    ("repo", "pages_https_enforced"): ("Pages", "https_enforced"),
    ("repo", "ruleset_enforcement"): ("ruleset on", "enforcement"),
    ("repo", "release_immutability"): ("release immutability", "enabled"),
    ("repo", "dependabot_alerts"): ("Dependabot alerts", "enabled"),
    ("repo", "dependabot_security_updates"): ("Dependabot security updates", "enabled"),
    ("repo", "private_vulnerability_reporting"): (
        "private vulnerability reporting",
        "enabled",
    ),
    ("repo", "issue_creation_policy"): ("who can create issues", "issueCreationPolicy"),
    ("repo", "sponsor_button"): ("Sponsor button", "hasSponsorshipsEnabled"),
    ("repo", "discussions"): ("Discussions", "hasDiscussionsEnabled"),
    ("repo_for", "public", "discussions"): ("Discussions", "hasDiscussionsEnabled"),
    ("repo", "allow_private_forks"): ("private forks", "allow_forking"),
    ("repo", "workflow_access"): ("workflow access", "access_level"),
    ("repo", "retention_days"): ("Actions logs", "days"),
    ("repo", "required_approvals"): (
        "ruleset on default branch",
        "required_approving_review_count",
    ),
    ("repo", "strict_status_checks"): (
        "ruleset on default branch",
        "strict_required_status_checks_policy",
    ),
    ("repo", "actions", "enabled"): ("Actions permissions", "enabled"),
}
# Values sent as PUT (on) or DELETE (off) to a path ending so, with no body.
SWEEP_TOGGLES: dict[tuple[str, ...], str] = {
    ("org", "public_membership"): f"/public_members/{ME}",
    ("repo", "release_immutability"): "/immutable-releases",
    ("repo", "dependabot_alerts"): "/vulnerability-alerts",
    ("repo", "dependabot_security_updates"): "/automated-security-fixes",
    ("repo", "private_vulnerability_reporting"): "/private-vulnerability-reporting",
}
# Values a check shows only by passing: the line passes in a world holding the
# new values under the new policy, and fails there under the old one.
SWEEP_PASSES: dict[tuple[str, ...], str] = {
    ("org", "oidc_default_subject"): "OIDC subject claim",
    ("org", "default_security_configuration"): "default code security configuration",
    ("org", "default_configuration_for"): "default code security configuration",
}
# Values only --apply uses: a check doesn't compare them.
SWEEP_APPLY_ONLY: dict[tuple[str, ...], str] = {
    ("org", "budget_alerting", "will_alert"): "set only on a new budget",
}

Leaf = tuple[tuple[str, ...], Any, Any]  # path, old value, new value
Sent = tuple[str, str, str, tuple[str, ...], Any]  # entity, method, path, key, value


def sweep_flip(data: dict[str, Any], gates: bool) -> list[Leaf]:
    """Changes every scalar of data (gates, or every other one); what changed."""
    found: list[Leaf] = []
    for n, path in enumerate(leaves(data)):
        if path in SWEEP_UNOBSERVED or (path in SWEEP_GATES) != gates:
            continue
        *parents, key = path
        table = data
        for p in parents:
            table = table[p]
        old = table[key]
        if isinstance(old, bool):
            new: Any = not old
        elif isinstance(old, int):
            new = old - 7 if old > 7 else old + 7
        elif isinstance(old, str):
            alt = SWEEP_ENUMS.get(key, f"sweep-{n}")
            new = alt.get(old, f"sweep-{n}") if isinstance(alt, dict) else alt
        else:
            continue
        table[key] = new
        found.append((path, old, new))
    return found


def sweep_world(old: dict[str, Any], new: dict[str, Any], at: int) -> FakeGitHub:
    """A world that answers every check; old's code security configuration is
    id 3, new's id 9, and the default is id at, for at's policy's repos.

    Its repos leave out has_issues, so a check shows the value it wants.
    """
    configs = "^/orgs/acme/code-security/configurations"
    default = (old if at == 3 else new)["org"]
    repos = default_repos()
    for rs in repos.values():
        for r in rs:
            del r["has_issues"]
    return FakeGitHub(
        repos=repos,
        stateful_rulesets=True,
        routes={
            r"^/user/emails": [
                {"email": "a@example.com", "primary": True, "visibility": "private"}
            ],
            r"/actions/oidc/customization/sub$": {"use_default": True},
            r"/pages$": {"https_enforced": True, "html_url": "https://x.example"},
            rf"{configs}/defaults$": [
                {
                    "default_for_new_repos": default["default_configuration_for"],
                    "configuration": {
                        "id": at,
                        "name": default["default_security_configuration"],
                    },
                }
            ],
            rf"{configs}(\?|$)": [
                {
                    "id": i,
                    "name": p["org"]["default_security_configuration"],
                    "target_type": "organization",
                }
                for i, p in ((3, old), (9, new))
            ],
        },
    )


def flat(body: Any, key: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], Any]]:
    """Every (key path, value) in a body; list items keep their list's path."""
    if isinstance(body, dict):
        for k, v in body.items():
            yield from flat(v, (*key, k))
    elif isinstance(body, list):
        for v in body:
            yield from flat(v, key)
    yield key, body


def sent(fake: FakeGitHub) -> list[Sent]:
    """Every change a run sent, by entity (account, org or repo)."""
    found: list[Sent] = []
    for method, path, body in fake.changes():
        if path == "/graphql":
            entity = body["variables"]["input"]["repositoryId"][2:]
            body = body["variables"]["input"]
        elif m := re.match(r"/repos/([^/]+/[^/?]+)", path):
            entity = m.group(1)
        else:
            entity = ORG if re.match(r"/(orgs|organizations)/", path) else ME
        found += [(entity, method, path, k, v) for k, v in flat(body)]
    return found


def scope(leaf: tuple[str, ...], layers: dict[str, Any]) -> set[str]:
    """The entities a policy value applies to, unless a layer overrides it."""
    if leaf[0] in ("account", "org"):
        return {ME if leaf[0] == "account" else ORG}
    kinds = {
        r["full_name"]: "private" if r["private"] else "public"
        for rs in default_repos().values()
        for r in rs
        if not r["archived"]
    }
    if leaf[0] == "repo_for":
        return {n for n, kind in kinds.items() if kind == leaf[1]}
    return {n for n, kind in kinds.items() if leaf[1:] not in set(leaves(layers[kind]))}


def sends(
    found: list[Sent], leaf: tuple[str, ...], where: set[str], value: Any
) -> bool:
    """Whether a run sent value for a policy leaf to one of the entities."""
    if leaf in SWEEP_TOGGLES:
        method = "PUT" if value else "DELETE"
        return any(
            e in where and m == method and p.endswith(SWEEP_TOGGLES[leaf])
            for e, m, p, _, _ in found
        )
    label, name = SWEEP_NAMES.get(leaf, ("", leaf[-1]))
    tail = leaf[-2:] if name == "status" else (name,)
    return any(
        e in where
        and k[-len(tail) :] == tail
        and v == value
        and (label != "Actions permissions" or p.endswith("/actions/permissions"))
        and (label != "self-hosted runners" or p.endswith("/self-hosted-runners"))
        for e, _, p, k, v in found
    )


def wants(run: Run, leaf: tuple[str, ...], where: set[str], value: Any) -> bool:
    """Whether a check's lines for the entities show value as the wanted one."""
    label, name = SWEEP_NAMES.get(leaf, ("", leaf[-1]))
    if leaf[1] in ("by_hand", "preferences"):
        return any(
            i[2] == f"Settings → {leaf[-1]}: {value}"
            for e in where
            for i in run.lines.get(e, [])
        )
    for e in where:
        for _, _, text, details in run.lines.get(e, []):
            if not text.startswith(label):
                continue
            sentinel = isinstance(value, str) and value.startswith("sweep-")
            if sentinel and any(value in d for d in details):
                return True
            for d in details:
                key, _, want = d.partition(": want ")
                want = want.rsplit(", have ", 1)[0]
                last = key.split(": ")[-1]
                named = name in (last, last.split(".")[-1])
                if want and (
                    (named and want == repr(value)) or f"'{name}': {value!r}" in want
                ):
                    return True
    return False


def passes(run: Run, leaf: tuple[str, ...]) -> bool:
    """Whether the leaf's line passes."""
    return run.one(ORG, SWEEP_PASSES[leaf])[1] == "✔"


@pytest.mark.parametrize("gates", [False, True], ids=["values", "gates"])
def test_every_policy_value_takes_effect(gs: Harness, gates: bool) -> None:
    """REQ-007: change every scalar in the policy; checks and --apply use the new.

    A check of a world --apply left at the old values wants each new value and
    no old one. Each value --apply sends at the old policy, it sends at the new
    one as the new value, and no longer as the old. Gates (values that switch
    other steps on or off) change in a run of their own.
    """
    data = policy_data()
    layers = data["repo_for"]
    new = copy.deepcopy(data)
    changed = sweep_flip(new, gates)
    assert len(changed) > (5 if gates else 150)
    old_world = sweep_world(data, new, 9)
    use(gs, data)
    gs.run(["--apply"], old_world)
    old_sent = sent(old_world)
    old_world.budgets = [
        dict(b, id=f"b{i}")
        for i, (m, p, b) in enumerate(old_world.changes())
        if m == "POST" and p.endswith("/budgets")
    ]
    old_check = gs.run([], old_world)
    use(gs, new)
    check = gs.run([], old_world)
    new_world = sweep_world(data, new, 3)
    gs.run(["--apply"], new_world)
    new_sent = sent(new_world)
    misses: list[tuple[tuple[str, ...], str]] = []
    for leaf, old, value in changed:
        where = scope(leaf, layers) & (set(check.lines) | {ME, ORG})
        if leaf in SWEEP_PASSES:
            if not passes(check, leaf) or passes(old_check, leaf):
                misses.append((leaf, "check doesn't pass only at the new value"))
            defaults = {
                (p, v)
                for _, _, p, k, v in new_sent
                if "/code-security/" in p and k == ("default_for_new_repos",)
            }
            want = (
                f"/orgs/{ORG}/code-security/configurations/9/defaults",
                new["org"]["default_configuration_for"],
            )
            if leaf[1] != "oidc_default_subject" and defaults != {want}:
                misses.append((leaf, f"--apply sends {defaults}, not {want}"))
            continue
        if leaf in (("skip_forks",), ("skip_archived",)):
            kind = "fork" if leaf == ("skip_forks",) else "archived"
            gone = {
                r["full_name"] for rs in default_repos().values() for r in rs if r[kind]
            }
            if gone & set(check.lines) or not gone <= set(old_check.lines):
                misses.append((leaf, "repos not skipped"))
            continue
        if leaf in SWEEP_APPLY_ONLY:
            if not sends(new_sent, leaf, where, value) or sends(
                new_sent, leaf, where, old
            ):
                misses.append((leaf, f"--apply doesn't send just {value!r}"))
            continue
        if not wants(check, leaf, where, value):
            misses.append((leaf, f"check doesn't want {value!r}"))
        if wants(check, leaf, where, old):
            misses.append((leaf, f"check still wants {old!r}"))
        if sends(old_sent, leaf, where, old):
            if not sends(new_sent, leaf, where, value):
                misses.append((leaf, f"--apply doesn't send {value!r}"))
            if sends(new_sent, leaf, where, old):
                misses.append((leaf, f"--apply still sends {old!r}"))
    assert not misses, "\n".join(f"{'.'.join(k)}: {why}" for k, why in misses)


# REQ-008 ---------------------------------------------------------------------

BOTH = f"{ME}/both"  # a fork that is archived


def skip_world() -> FakeGitHub:
    """The default world plus a repo that is both a fork and archived."""
    repos = default_repos()
    repos[ME].append(repo(BOTH, fork=True, archived=True))
    return FakeGitHub(repos=repos)


def lines_naming(text: str, name: str) -> list[str]:
    """Output lines naming a repo (as a whole name)."""
    rx = re.compile(rf"(?<![\w.-]){re.escape(name)}(?![\w.-])")
    return [line for line in text.splitlines() if rx.search(line)]


def untouched(fakes: list[FakeGitHub], name: str) -> bool:
    """Whether no request went to a repo, by path or GraphQL node."""
    for fake in fakes:
        for _, path, body in fake.calls:
            if path == f"/repos/{name}" or path.startswith(f"/repos/{name}/"):
                return False
            if path == "/graphql" and f"R_{name}" in json.dumps(body):
                return False
    return True


def run_with(gs: Harness, argv: list[str]) -> tuple[Run, list[FakeGitHub]]:
    """Runs argv against the skip world; the run and every fake it used."""
    if "--ci" in argv:
        r = gs.run(argv, make_api=gs.ci(world=lambda owner: skip_world_for(owner)))
        return r, list(gs.fakes.values())
    fake = skip_world()
    return gs.run(argv, fake), [fake]


def skip_world_for(owner: str) -> FakeGitHub:
    """The skip world as an installation of owner sees it."""
    fake = skip_world()
    fake.installation = owner
    return fake


FORKS = [f"{ME}/forked", f"{ORG}/orgfork"]
ARCHIVED = [f"{ME}/old", f"{ORG}/orgold"]


@pytest.mark.parametrize(
    ("switches", "left_out", "kept"),
    [
        ({"skip_forks": True}, [*FORKS, BOTH], ARCHIVED),
        ({"skip_archived": True}, [*ARCHIVED, BOTH], FORKS),
        ({"skip_forks": True, "skip_archived": True}, [*FORKS, *ARCHIVED, BOTH], []),
    ],
    ids=["forks", "archived", "both"],
)
@pytest.mark.parametrize("argv", [[], ["--apply"], ["--ci"]])
def test_skipped_repos_get_one_line_and_no_request(
    gs: Harness,
    switches: dict[str, bool],
    left_out: list[str],
    kept: list[str],
    argv: list[str],
) -> None:
    """REQ-008: each switch leaves its repos out alone, with one line naming each."""
    data = policy_data()
    data.update(switches)
    use(gs, data)
    r, fakes = run_with(gs, argv)
    for name in left_out:
        assert name not in r.lines
        assert len(lines_naming(r.text, name)) == 1, lines_naming(r.text, name)
        assert untouched(fakes, name), name
    for name in kept:
        assert name in r.lines
    assert {f"{ME}/pub", f"{ORG}/orgpriv"} <= set(r.lines)


def test_skipped_repo_given_to_apply_is_left_out(gs: Harness) -> None:
    """REQ-008: --apply OWNER/REPO on a skipped fork sends nothing to it."""
    data = policy_data()
    data["skip_forks"] = True
    use(gs, data)
    fake = skip_world()
    r = gs.run(["--apply", f"{ME}/forked"], fake)
    assert f"{ME}/forked" not in r.lines
    assert lines_naming(r.text, f"{ME}/forked")
    assert fake.changes() == []
    # Reading the repo itself is how the tool learns it's a fork; nothing more.
    to_it = [(m, p) for m, p, _ in fake.calls if p.startswith(f"/repos/{ME}/forked")]
    assert set(to_it) <= {("GET", f"/repos/{ME}/forked")}
    assert fake.mutations() == []


def test_skipped_repo_given_to_apply_gets_one_line(gs: Harness) -> None:
    """REQ-008: --apply OWNER/REPO on a skipped fork prints one line naming it."""
    data = policy_data()
    data["skip_forks"] = True
    use(gs, data)
    r = gs.run(["--apply", f"{ME}/forked"], skip_world())
    assert len(lines_naming(r.text, f"{ME}/forked")) == 1, r.text


# REQ-009 ---------------------------------------------------------------------


def no_change_to(fakes: list[FakeGitHub], name: str) -> bool:
    """Whether no change (write or mutation) went to a repo."""
    for fake in fakes:
        for _, path, body in fake.changes():
            if path == f"/repos/{name}" or path.startswith(f"/repos/{name}/"):
                return False
            if path == "/graphql" and f"R_{name}" in json.dumps(body):
                return False
    return True


@pytest.mark.parametrize(
    "argv",
    [["--apply"], ["--apply", f"{ME}/old"], ["--apply", f"{ORG}/orgold"]],
)
def test_archived_repos_never_changed(gs: Harness, argv: list[str]) -> None:
    """REQ-009: --apply sends no write or mutation to archived repos; it checks them."""
    fake = FakeGitHub()
    r = gs.run(argv, fake)
    for name in ARCHIVED:
        assert no_change_to([fake], name), name
    if len(argv) == 2:
        assert fake.changes() == []
        assert set(r.lines) == {argv[1]}
    for name in ARCHIVED if len(argv) == 1 else argv[1:]:
        assert r.one(name, "Dependabot alerts")[1] in ("✔", "✘")


def test_archived_repos_never_changed_from_ci(gs: Harness) -> None:
    """REQ-009: --ci --apply, allowed by the policy, doesn't change archived repos."""
    data = policy_data()
    data["allow_ci_apply"] = True
    use(gs, data)
    r = gs.run(["--ci", "--apply"], make_api=gs.ci())
    fakes = list(gs.fakes.values())
    assert any(f.changes() for f in fakes)
    for name in ARCHIVED:
        assert name in r.lines
        assert no_change_to(fakes, name), name


# REQ-011 ---------------------------------------------------------------------


def test_apply_changes_what_differs_everywhere(gs: Harness) -> None:
    """REQ-011: bare --apply fixes every managed line that fails a check, everywhere.

    Archived repos are left as they are (REQ-009).
    """
    routes = {
        rf"^/orgs/{ORG}/code-security/configurations": [
            {"id": 3, "name": "GitHub recommended", "target_type": "global"}
        ]
    }
    before = gs.run([], FakeGitHub(routes=routes))
    fake = FakeGitHub(routes=routes)
    after = gs.run(["--apply"], fake)
    differs = {
        (n, i[2].split(": ")[0])
        for n, items in before.lines.items()
        for i in items
        if i[0] == "Managed" and i[1] == "✘" and n not in ARCHIVED
    }
    assert {n for n, _ in differs} >= {ORG, *FORKS, f"{ME}/pub", f"{ORG}/orgpriv"}
    still = [
        (n, i[2], i[3])
        for n, items in after.lines.items()
        for i in items
        if (n, i[2].split(": ")[0]) in differs and i[1] != "✔"
    ]
    assert not still
    for name in {n for n, _ in differs} - {ORG}:
        assert not no_change_to([fake], name), name
    assert any(p.startswith(f"/orgs/{ORG}") for _, p, _ in fake.changes())
