"""Requirement tests for answers a real check-only run met: REQ-005, REQ-010,
REQ-014."""

from typing import Any

import pytest
import wanted
from conftest import Harness
from fakegh import ME, ORG, FakeGitHub, no_oidc_template, populated

from github_settings.github import ApiError

MERGE = "merge, branch and feature settings"
SECRET_KEYS = ("secret_scanning", "secret_scanning_push_protection")
# What GitHub Free answers for a repo's security_and_analysis without them.
WITHOUT_SECRET_KEYS = {"dependabot_security_updates": {"status": "enabled"}}


def world(security: dict[str, Any]) -> FakeGitHub:
    """Personal repos at the policy's settings, with this security_and_analysis."""
    fake = populated()
    for r in fake.repos[ME]:
        r.update(wanted.REPO_SETTINGS(not r["private"]))
        r["security_and_analysis"] = dict(security)
    return fake


def blob(item: Any) -> str:
    """A line's text and details, lower case."""
    return " ".join([item[2], *item[3]]).lower()


def test_private_repo_without_secret_scanning_keys_is_a_plan_skip(
    gs: Harness,
) -> None:
    """REQ-005: a private repo whose answer lacks the secret scanning keys (as on
    GitHub Free) doesn't fail its settings line for them, and gets a skip line."""
    want = wanted.POLICY()["repo"]["security_and_analysis"]
    assert gs.run([], world(want)).one("octo-user/priv", MERGE)[1] == "✔"
    r = gs.run([], world(WITHOUT_SECRET_KEYS))
    item = r.one("octo-user/priv", MERGE)
    assert item[1] != "✘" or not any(k in blob(item) for k in SECRET_KEYS), item
    skips = [i for i in r.lines["octo-user/priv"] if i[1] == "-"]
    assert [i for i in skips if "secret" in blob(i).replace("_", " ")], skips


def test_private_repo_without_secret_scanning_keys_gets_no_write(
    gs: Harness,
) -> None:
    """REQ-005: --apply sends a private repo no secret scanning setting GitHub
    left out of its answer."""
    fake = world(WITHOUT_SECRET_KEYS)
    gs.run(["--apply"], fake)
    for _, path, body in fake.writes():
        if path.startswith("/repos/octo-user/priv") and isinstance(body, dict):
            sent = body.get("security_and_analysis") or {}
            assert not set(sent) & set(SECRET_KEYS), (path, body)


def test_public_repo_without_secret_scanning_keys_fails(gs: Harness) -> None:
    """REQ-010: a public repo whose answer lacks the secret scanning keys fails."""
    r = gs.run([], world(WITHOUT_SECRET_KEYS))
    item = r.one("octo-user/pub", MERGE)
    assert item[1] == "✘", item
    assert any(k in blob(item) for k in SECRET_KEYS), item


# Actions: "all" while the policy wants "selected" -------------------------------

PERMS = "/repos/octo-user/pub/actions/permissions"
SOURCES = f"{PERMS}/selected-actions"


def actions_world() -> FakeGitHub:
    """A public repo whose Actions allow every action; its selected-actions answer
    GitHub's 409 until the policy is "selected"."""
    state = {"allowed_actions": "all"}

    def perms(method: str, path: str, body: Any) -> Any:
        if method == "PUT":
            state.update(body)
            return None
        return {"enabled": True, "sha_pinning_required": True, **state}

    def sources(method: str, path: str, body: Any) -> Any:
        if state["allowed_actions"] != "selected":
            raise ApiError(409, "Conflict")
        return body if method == "PUT" else {}

    fake = populated()
    fake.routes = {f"^{PERMS}$": perms, f"^{SOURCES}$": sources, **fake.routes}
    return fake


def test_allowed_sources_fail_with_a_reason_when_actions_allow_all(
    gs: Harness,
) -> None:
    """REQ-010: GitHub's 409 on the allowlist of a repo that allows every action
    fails the line with a reason, not as a read error."""
    assert wanted.SELECTED_ACTIONS()["allowed_actions"] == "selected"
    r = gs.run([], actions_world())
    item = r.one("octo-user/pub", "allowed action sources")
    assert item[1] == "✘", item
    assert item[3], item
    assert "can't read" not in blob(item), item


def test_allowed_sources_set_after_actions_made_selected(gs: Harness) -> None:
    """REQ-014: --apply sets the repo's Actions to "selected" before its
    allowlist, which GitHub refuses until then."""
    fake = actions_world()
    r = gs.run(["--apply"], fake)
    puts = [(p, b) for m, p, b in fake.writes() if m == "PUT" and p.startswith(PERMS)]
    paths = [p for p, _ in puts]
    assert SOURCES in paths, paths
    first = next(i for i, (p, b) in enumerate(puts) if p == PERMS)
    assert puts[first][1].get("allowed_actions") == "selected"
    assert first < paths.index(SOURCES)
    item = r.one("octo-user/pub", "allowed action sources")
    assert item[1] == "✔", item


# Org Dependabot repository access: default_level null ------------------------
# GitHub's description: default_level is nullable in the GET answer, and only
# PUT .../repository-access/default-level with "public" or "internal" sets it.

ACCESS = "/orgs/acme/dependabot/repository-access"
LEVEL = f"{ACCESS}/default-level"
DEPENDABOT = "Dependabot repository access"


@pytest.mark.parametrize("level", [None, "internal"])
def test_dependabot_default_level_unset_or_off_is_set_by_apply(
    gs: Harness, level: str | None
) -> None:
    """REQ-010, REQ-014: a default level that isn't the policy's (null: never set)
    fails with a reason, and --apply sets it through the default-level endpoint."""
    want = wanted.POLICY()["org"]["dependabot_repository_access"]["default_level"]
    answer: dict[str, Any] = {"default_level": level, "accessible_repositories": []}
    r = gs.run([], FakeGitHub(routes={f"^{ACCESS}$": answer}))
    item = r.one(ORG, DEPENDABOT)
    assert item[1] == "✘", item
    assert "can't read" not in blob(item), item
    fake = FakeGitHub(routes={f"^{ACCESS}$": answer, f"^{LEVEL}$": {}})
    gs.run(["--apply"], fake)
    sent = [(m, b) for m, p, b in fake.writes() if p == LEVEL]
    assert sent == [("PUT", {"default_level": want})]


def test_dependabot_default_level_at_policy_passes(gs: Harness) -> None:
    """REQ-010: the policy's default level passes."""
    item = gs.run([], FakeGitHub()).one(ORG, DEPENDABOT)
    assert item[1] == "✔", item


# Org OIDC subject claim: both of GitHub's answers for the default template -----

ORG_SUB = "/orgs/acme/actions/oidc/customization/sub"


def empty_body(fake: Any, path: str) -> Any:
    """The immutable-claim box ticked: GitHub's 200 with an empty body."""
    return None


def empty_object(fake: Any, path: str) -> Any:
    """GitHub's 200 with an empty JSON object."""
    return {}


@pytest.mark.parametrize(
    "answer",
    [no_oidc_template, empty_body, empty_object],
    ids=["404-no-template", "200-empty-body", "200-empty-object"],
)
@pytest.mark.parametrize("argv", [[], ["--apply"]])
def test_org_oidc_default_claim_passes_on_either_answer(
    gs: Harness, answer: Any, argv: list[str]
) -> None:
    """REQ-010, REQ-006: the org's default OIDC claim passes on either answer
    GitHub gives for it, the line never mentions the unreadable immutable claim,
    and --apply sends the org's claim nothing."""
    assert wanted.POLICY()["org"]["oidc_default_subject"] is True
    fake = FakeGitHub(routes={f"^{ORG_SUB}$": lambda m, p, b: answer(None, p)})
    r = gs.run(argv, fake)
    item = r.one(ORG, "OIDC subject claim")
    assert item[1] == "✔", item
    assert "immutable" not in blob(item), item
    assert [c for c in fake.writes() if c[1] == ORG_SUB] == []
