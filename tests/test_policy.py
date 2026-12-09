"""
test_policy

The policy file: loading, strict validation against policy.example.toml,
repo values in layers, skips, skip_checks and applying from CI.
"""

import tomllib
from pathlib import Path
from typing import Any

import pytest
from conftest import Harness
from fakegh import ME, ORG, FakeGitHub, repo
from wanted import TEST_POLICY

from github_settings import cli, github, policy

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = tomllib.loads(policy.EXAMPLE_PATH.read_text(encoding="utf-8"))


def write(tmp_path: Path, text: str) -> Path:
    """Writes a policy file and returns its path."""
    path = tmp_path / "policy.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_example_and_owner_policies_are_valid() -> None:
    """REQ-029: the example passes its own check, and so does the owner's file."""
    assert policy.validate(EXAMPLE, EXAMPLE) == []
    cli.load_policy(str(policy.EXAMPLE_PATH))
    if (ROOT / "policy.toml").exists():  # the owner's own, where there is one
        cli.load_policy(str(ROOT / "policy.toml"))


def test_example_is_generic() -> None:
    """REQ-030: empty allowlists and overrides, nothing skipped, no CI apply."""
    assert EXAMPLE["allow_ci_apply"] is False
    assert EXAMPLE["skip_forks"] is EXAMPLE["skip_archived"] is False
    assert EXAMPLE["repos"] == {}
    for area in ("account", "org", "repo"):
        for key, value in EXAMPLE[area].items():
            if key.startswith("allowed_") and isinstance(value, list):
                assert value == [], key


def test_every_offending_key_is_named() -> None:
    """REQ-028: missing, unknown and mistyped keys are all named at once."""
    data: dict[str, Any] = tomllib.loads(TEST_POLICY)
    del data["skip_forks"]
    data["extra"] = 1
    data["allow_ci_apply"] = 1  # an integer isn't a boolean
    data["org"]["retention_days"] = True  # nor a boolean an integer
    data["account"]["allowed_ssh_keys"] = ["ok", 3]
    data["repo"]["settings"]["unknown"] = True
    data["repo_for"]["nobody"] = {}
    data["repo_for"]["public"]["discussions"] = "yes"
    data["repos"] = {
        "me/a": {"skip": "yes"},
        "ME/A": {},
        "not a repo": {"settings": {"has_wiki": 1}},
    }
    found = policy.validate(data, EXAMPLE)
    assert sorted(found) == sorted(
        [
            "extra: unknown key",
            "skip_forks: missing",
            "account.allowed_ssh_keys[1]: want string, have integer",
            "allow_ci_apply: want boolean, have integer",
            "org.retention_days: want integer, have boolean",
            "repo.settings.unknown: unknown key",
            "repo_for.nobody: unknown key",
            "repo_for.public.discussions: want boolean, have string",
            'repos."me/a".skip: want boolean, have string',
            'repos."ME/A": given twice (names ignore case)',
            'repos."not a repo": not an OWNER/REPO name',
            'repos."not a repo".settings.has_wiki: want boolean, have integer',
        ]
    )


def test_layer_tables_must_be_tables() -> None:
    """REQ-028: repo_for and repos must be tables."""
    data: dict[str, Any] = dict(tomllib.loads(TEST_POLICY), repo_for=[], repos="x")
    assert policy.validate(data, EXAMPLE) == [
        "repo_for: want table, have array",
        "repos: want table, have string",
    ]
    assert policy.type_name(1.5) == "other"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (None, "can't read it"),
        ("x = [", "not valid TOML"),
        (b"\xff", "not valid TOML"),
        ("allow_ci_apply = false\n", "skip_forks: missing"),
    ],
)
def test_unreadable_or_invalid_policy_refused(
    tmp_path: Path, text: str | bytes | None, message: str
) -> None:
    """REQ-028: a missing, malformed or incomplete policy refuses to start."""
    path = tmp_path / "policy.toml"
    if isinstance(text, bytes):
        path.write_bytes(text)
    elif text is not None:
        path.write_text(text, encoding="utf-8")
    with pytest.raises(SystemExit, match=message):
        policy.load(path)


def test_unknown_skip_check_refused(tmp_path: Path) -> None:
    """REQ-028: skip_checks may only name a repo check's label."""
    text = TEST_POLICY + '\n[repos."o/r"]\nskip_checks = ["no such check"]\n'
    with pytest.raises(SystemExit, match="no check is labeled 'no such check'"):
        cli.load_policy(str(write(tmp_path, text)))


def test_repo_values_layer_in_order(tmp_path: Path) -> None:
    """REQ-007: [repo], kind layers, then the repo's own table, which wins."""
    text = TEST_POLICY + (
        "\n[repo_for.organization_public]\nretention_days = 30\n"
        '\n[repos."Acme/Pub"]\nretention_days = 7\nsettings = { has_wiki = true }\n'
    )
    policy.load(write(tmp_path, text))
    public_org = policy.for_repo("acme/other", True, True)
    assert public_org["retention_days"] == 30
    assert public_org["discussions"] is True
    assert policy.for_repo("acme/other", False, True)["retention_days"] == 90
    mine = policy.for_repo("acme/pub", True, True)
    assert mine["retention_days"] == 7
    assert mine["settings"]["has_wiki"] is True
    assert mine["settings"]["allow_squash_merge"] is True
    assert "skip" not in mine


def test_skipped_repos_print_one_line_each(gs: Harness) -> None:
    """REQ-010: skipped forks, archived and named repos get one line, nothing more."""
    text = TEST_POLICY.replace("skip_forks = false", "skip_forks = true").replace(
        "skip_archived = false", "skip_archived = true"
    )
    text += f'\n[repos."{ME}/PUB"]\nskip = true\n'
    write(gs.tmp, text)
    fake = FakeGitHub()
    r = gs.run(["--apply"], fake)
    for name in (f"{ME}/pub", f"{ME}/forked", f"{ME}/old", f"{ORG}/orgfork"):
        assert name not in r.lines
        assert r.text.count(f"{name}: left out by the policy") == 1
        assert not [c for c in fake.calls if c[1].startswith(f"/repos/{name}")]
    assert f"{ME}/priv" in r.lines
    r = gs.run(["--apply", f"{ME}/forked"], fake)
    assert r.rc == 0
    assert f"{ME}/forked: left out by the policy (fork, skip_forks)" in r.text


def test_skip_checks_prints_a_skip_line(gs: Harness) -> None:
    """REQ-007: a named repo's skip_checks leaves those checks out, with a line."""
    label = "webhooks: only allowed_webhooks, each verifying TLS"
    pref = "template repository (Settings → General)"
    text = TEST_POLICY + f'\n[repos."{ME}/pub"]\nskip_checks = ["{label}", "{pref}"]\n'
    write(gs.tmp, text)
    fake = FakeGitHub(routes={rf"^/repos/{ME}/pub/hooks": [{"name": "web"}]})
    r = gs.run([], fake)
    assert r.one(f"{ME}/pub", label)[1] == "-"
    assert r.one(f"{ME}/pub", pref)[1] == "-"
    assert not [c for c in fake.calls if c[1].startswith(f"/repos/{ME}/pub/hooks")]
    assert r.one(f"{ME}/priv", label)[1] == "✔"


def ci_apply_policy(gs: Harness) -> None:
    """Writes a policy that allows --ci --apply."""
    write(
        gs.tmp, TEST_POLICY.replace("allow_ci_apply = false", "allow_ci_apply = true")
    )


def test_ci_apply_warns_first_then_writes(gs: Harness) -> None:
    """REQ-022: allowed by the policy, --ci --apply warns, then applies."""
    ci_apply_policy(gs)
    make = gs.ci()
    r = gs.run(["--ci", "--apply"], make_api=make)
    first = r.text.splitlines()[0]
    assert first.startswith("WARNING: --ci --apply")
    assert gs.writes == [True, True]
    assert any(c[0] == "PATCH" for c in gs.fakes["tok-b"].writes())
    assert r.one(ORG, "member and repository settings")[2].endswith(": applied")


def test_ci_apply_one_repo_uses_its_owners_token(gs: Harness) -> None:
    """REQ-014 with --ci: only that repo changes, through its owner's token."""
    ci_apply_policy(gs)
    make = gs.ci()
    gs.run(["--ci", "--apply", f"{ORG}/orgpub"], make_api=make)
    assert not gs.fakes["tok-a"].writes()
    changed = {c[1] for c in gs.fakes["tok-b"].changes() if c[1] != "/graphql"}
    assert changed
    assert all(p.startswith(f"/repos/{ORG}/orgpub") for p in changed)


def test_ci_apply_one_repo_without_its_owners_token_fails(gs: Harness) -> None:
    """No token for the repo's owner: one failed line, nothing written."""
    ci_apply_policy(gs)
    make = gs.ci(tokens=f"{ME} tok-a")
    r = gs.run(["--ci", "--apply", "other/x"], make_api=make)
    assert r.rc == 1
    assert "other/x (unreadable)" in r.text
    assert "no token for other" in r.text
    assert not gs.fakes["tok-a"].writes()


def test_archived_and_forked_repos_are_covered_like_others(gs: Harness) -> None:
    """REQ-007, REQ-011: forks get every repo step; archived ones are never changed."""
    world = {ME: [repo(f"{ME}/forked", fork=True), repo(f"{ME}/old", archived=True)]}
    fake = FakeGitHub(repos=world, orgs=())
    r = gs.run(["--apply"], fake)
    assert r.one(f"{ME}/forked", "ruleset on default branch")[2].endswith(": applied")
    assert not [c for c in fake.changes() if c[1].startswith(f"/repos/{ME}/old")]
    assert r.one(f"{ME}/old", "archived: checked only")[1] == "-"
    assert r.one(f"{ME}/old", "Dependabot alerts")[1] in ("✔", "✘")


def test_no_by_hand_checklists_and_preferences_on() -> None:
    """REQ-005, REQ-030: no settings no API can read, and preferences checked."""
    for area in ("account", "org", "repo"):
        assert "by_hand" not in EXAMPLE[area]
        assert "preferences" not in EXAMPLE[area]
    assert EXAMPLE["check_preferences"] is True


def test_preferences_off_reads_none_and_says_so_once(gs: Harness) -> None:
    """REQ-006: check_preferences = false leaves every preference out, unread,
    with one line per account, org and repo."""
    write(
        gs.tmp,
        TEST_POLICY.replace("check_preferences = true", "check_preferences = false"),
    )
    fake = FakeGitHub(repos={ME: [repo(f"{ME}/pub")], ORG: [repo(f"{ORG}/r")]})
    r = gs.run(["--apply"], fake)
    assert r.text.count(github.PREFERENCES_OFF) == 4
    read = [c[1] for c in fake.calls]
    for path in ("/topics", "/actions/cache/", "/issue-types", "/social_accounts"):
        assert not [p for p in read if path in p], path
    queries = {c[2]["query"] for c in fake.calls if c[1] == "/graphql"}
    assert github.USER_PROFILE_QUERY not in queries
    assert github.REPO_SOCIAL_PREVIEW_QUERY not in queries
    assert "pronouns and status" not in r.text
    assert "Code quality" not in r.text


def test_allowed_action_sources_skip_without_an_allowlist(gs: Harness) -> None:
    """REQ-003: without "selected", the sources line still prints once, as a skip."""
    write(
        gs.tmp,
        TEST_POLICY.replace('allowed_actions = "selected"', 'allowed_actions = "all"'),
    )
    fake = FakeGitHub(repos={ME: [repo(f"{ME}/pub")]}, orgs=())
    r = gs.run(["--apply"], fake)
    assert r.one(f"{ME}/pub", "allowed action sources")[1] == "-"
    assert not [c for c in fake.calls if c[1].endswith("/selected-actions")]


def test_toggle_off_deletes_and_checks_off(gs: Harness) -> None:
    """A feature the policy turns off is deleted, and checked as off."""
    write(
        gs.tmp,
        TEST_POLICY.replace("dependabot_alerts = true", "dependabot_alerts = false")
        .replace(
            "dependabot_security_updates = true", "dependabot_security_updates = false"
        )
        .replace("public_membership = true", "public_membership = false"),
    )
    fake = FakeGitHub(repos={ME: [repo(f"{ME}/pub")]})
    gs.run(["--apply"], fake)
    assert ("DELETE", f"/repos/{ME}/pub/vulnerability-alerts", None) in fake.calls
    assert ("DELETE", f"/repos/{ME}/pub/automated-security-fixes", None) in fake.calls
    assert ("DELETE", f"/orgs/{ORG}/public_members/{ME}", None) in fake.calls
    off = FakeGitHub(
        repos={ME: [repo(f"{ME}/pub")]},
        routes={
            "/vulnerability-alerts$": github.ApiError(404, "Not Found"),
            "/automated-security-fixes$": {"enabled": False},
        },
    )
    r = gs.run([], off)
    assert r.one(f"{ME}/pub", "Dependabot alerts")[1] == "✔"
    assert r.one(f"{ME}/pub", "Dependabot security updates")[1] == "✔"


@pytest.mark.parametrize(
    ("runner", "answer", "message"),
    [
        (None, None, "needs GITHUB_REPOSITORY"),
        ("not-a-repo", None, "needs GITHUB_REPOSITORY"),
        (f"{ME}/..", None, "needs GITHUB_REPOSITORY"),
        ("someone/ci", None, "no app token for someone"),
        (f"{ME}/gone", github.ApiError(404, "Not Found"), "can't read"),
        (f"{ME}/open", {"private": False, "visibility": "public"}, "isn't private"),
        (f"{ME}/odd", {"visibility": "private"}, "isn't private"),
    ],
)
def test_ci_refuses_unless_its_repo_is_confirmed_private(
    gs: Harness, runner: str | None, answer: Any, message: str
) -> None:
    """REQ-037: --ci fails closed before any check unless its repo is private."""
    make = gs.ci()
    if runner is None:
        gs.mp.delenv("GITHUB_REPOSITORY")
    else:
        gs.mp.setenv("GITHUB_REPOSITORY", runner)
    if answer is not None:
        make("tok-a").routes = {f"^/repos/{runner}$": answer}
    with pytest.raises(SystemExit, match=message):
        gs.run(["--ci"], make_api=make)
    calls = [c[1] for fake in gs.fakes.values() for c in fake.calls]
    first = "/installation/repositories?per_page=1"
    assert all(c in (first, f"/repos/{runner}") for c in calls)


def test_bypass_actors_and_baseline_values_come_from_the_policy(gs: Harness) -> None:
    """REQ-009: bypass actors, Pages, OIDC and allowed limits are policy values."""
    text = TEST_POLICY.replace(
        "ruleset_bypass_actors = []",
        'ruleset_bypass_actors = ["OrganizationAdmin::always", "Team:7:pull_request"]',
    ).replace("oidc_default_subject = true", "oidc_default_subject = false")
    text = text.replace(
        "allowed_interaction_limits = []", 'allowed_interaction_limits = ["x"]'
    )
    write(gs.tmp, text)
    fake = FakeGitHub(
        repos={ME: [repo(f"{ME}/pub")]},
        routes={
            "/interaction-limits$": {"limit": "x", "expires_at": "soon"},
            f"^/orgs/{ORG}/actions/oidc/customization/sub$": {
                "include_claim_keys": ["repo"],
                "use_immutable_subject": True,
            },
        },
    )
    r = gs.run(["--apply"], fake)
    body = next(b for m, p, b in fake.writes() if p.endswith("/rulesets"))
    assert body["bypass_actors"] == [
        {"actor_id": None, "actor_type": "OrganizationAdmin", "bypass_mode": "always"},
        {"actor_id": 7, "actor_type": "Team", "bypass_mode": "pull_request"},
    ]
    assert r.one(ORG, "OIDC subject claim")[1] == "✔"
    assert r.one(ORG, "temporary interaction limits")[1] == "✔"
    assert r.one(f"{ME}/pub", "temporary interaction limits")[1] == "✔"
    assert r.one(f"{ME}/pub", "OIDC subject claim")[1] == "✘"
    write(gs.tmp, TEST_POLICY)
    r = gs.run([], fake)
    assert r.one(ORG, "OIDC subject claim")[1] == "✘"


def test_bad_bypass_actor_refused(tmp_path: Path) -> None:
    """REQ-028: a bypass actor must be ACTOR_TYPE:ACTOR_ID:BYPASS_MODE."""
    text = TEST_POLICY.replace(
        "ruleset_bypass_actors = []", 'ruleset_bypass_actors = ["admin"]'
    )
    with pytest.raises(SystemExit, match="ruleset_bypass_actors: not ACTOR_TYPE"):
        cli.load_policy(str(write(tmp_path, text)))


def test_apply_one_skip_line_reaches_the_report(gs: Harness) -> None:
    """REQ-010: --apply OWNER/REPO on a skipped repo records its line for the report."""
    write(gs.tmp, TEST_POLICY + f'\n[repos."{ME}/pub"]\nskip = true\n')
    gs.run(["--apply", f"{ME}/pub"], FakeGitHub())
    assert f"{ME}/pub: left out by the policy" in gs.report.read_text(encoding="utf-8")
