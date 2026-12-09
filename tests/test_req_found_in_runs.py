"""Requirement tests for answers a real check-only run met: REQ-004, REQ-009,
REQ-013, REQ-020, REQ-021."""

import re
from typing import Any

import pytest
import wanted
from conftest import Harness
from fakegh import (
    AGENTS_ORG,
    AGENTS_ORG_REPO,
    FREE_COPILOT_BILLING,
    ME,
    ORG,
    FakeGitHub,
    free_plan,
    no_oidc_template,
    populated,
    refusing,
)

from github_settings.github import ApiError

LIVE_ORG = ("acme/orgpub", "acme/orgpriv", "acme/orgfork")
MERGE = "merge, branch and feature settings"
SECRET_KEYS = ("secret_scanning", "secret_scanning_push_protection")
# What GitHub Free answers for a repo's security_and_analysis without them.
WITHOUT_SECRET_KEYS = {"dependabot_security_updates": {"status": "enabled"}}


def world(security: dict[str, Any]) -> FakeGitHub:
    """Personal repos at the policy's values for every field of the repo's own
    answer, with this security_and_analysis."""
    fake = populated()
    for r in fake.repos[ME]:
        want = wanted.repo(not r["private"], False, r["full_name"])
        r.update(want["settings"], **want["pull_requests"])
        r["is_template"] = want["is_template"]
        r["security_and_analysis"] = dict(security)
    return fake


def blob(item: Any) -> str:
    """A line's text and details, lower case."""
    return " ".join([item[2], *item[3]]).lower()


def test_private_repo_without_secret_scanning_keys_is_a_plan_skip(
    gs: Harness,
) -> None:
    """REQ-004: a private repo whose answer lacks the secret scanning keys (as on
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
    """REQ-004: --apply sends a private repo no secret scanning setting GitHub
    left out of its answer."""
    fake = world(WITHOUT_SECRET_KEYS)
    gs.run(["--apply"], fake)
    for _, path, body in fake.writes():
        if path.startswith("/repos/octo-user/priv") and isinstance(body, dict):
            sent = body.get("security_and_analysis") or {}
            assert not set(sent) & set(SECRET_KEYS), (path, body)


def test_public_repo_without_secret_scanning_keys_fails(gs: Harness) -> None:
    """REQ-009: a public repo whose answer lacks the secret scanning keys fails."""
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
    """REQ-009: GitHub's 409 on the allowlist of a repo that allows every action
    fails the line with a reason, not as a read error."""
    assert wanted.SELECTED_ACTIONS()["allowed_actions"] == "selected"
    r = gs.run([], actions_world())
    item = r.one("octo-user/pub", "allowed action sources")
    assert item[1] == "✘", item
    assert item[3], item
    assert "can't read" not in blob(item), item


def test_allowed_sources_set_after_actions_made_selected(gs: Harness) -> None:
    """REQ-013: --apply sets the repo's Actions to "selected" before its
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


def test_dependabot_default_level_off_policy_is_set_by_apply(gs: Harness) -> None:
    """REQ-009, REQ-013: a default level that isn't the policy's fails with a
    reason, and --apply sets it through the default-level endpoint."""
    want = wanted.POLICY()["org"]["dependabot_repository_access"]["default_level"]
    answer = {"default_level": "internal", "accessible_repositories": []}
    r = gs.run([], FakeGitHub(routes={f"^{ACCESS}$": answer}))
    item = r.one(ORG, DEPENDABOT)
    assert item[1] == "✘", item
    assert "can't read" not in blob(item), item
    fake = FakeGitHub(routes={f"^{ACCESS}$": answer, f"^{LEVEL}$": {}})
    gs.run(["--apply"], fake)
    sent = [(m, b) for m, p, b in fake.writes() if p == LEVEL]
    assert sent == [("PUT", {"default_level": want})]


def test_dependabot_default_level_at_policy_passes(gs: Harness) -> None:
    """REQ-009: the policy's default level passes."""
    item = gs.run([], FakeGitHub()).one(ORG, DEPENDABOT)
    assert item[1] == "✔", item


@pytest.mark.parametrize("argv", [[], ["--apply"]])
def test_dependabot_default_level_on_free_is_a_plan_skip(
    gs: Harness, argv: list[str]
) -> None:
    """REQ-004: on a Free org the default level reads null and GitHub answers 404
    to setting it; the line is a skip naming GitHub Enterprise Cloud."""
    r = gs.run(argv, free_plan())
    item = r.one(ORG, DEPENDABOT)
    assert item[1] == "-", item
    assert "enterprise cloud" in blob(item), item


# Plans seen in GitHub's answer (REQ-004's second sentence) --------------------

INSIGHTS = "members_can_view_dependency_insights"


def org_answer(plan: str, **changes: Any) -> dict[str, Any]:
    """GET /orgs/acme on a plan, with the manual settings at the policy's values
    but changes."""
    manual = dict(wanted.POLICY()["org"]["manual_settings"])
    return {"login": ORG, **manual, **changes, "plan": {"name": plan}}


@pytest.mark.parametrize("plan", ["free", "team"])
def test_dependency_insights_skipped_on_free_and_team(gs: Harness, plan: str) -> None:
    """REQ-004: on GitHub Free or Team the dependency insights line is a skip
    naming Enterprise Cloud, whatever the answer; the other manual settings are
    still checked."""
    want = wanted.POLICY()["org"]["manual_settings"]
    off = org_answer(plan, **{INSIGHTS: not want[INSIGHTS]})
    r = gs.run([], FakeGitHub(routes={r"^/orgs/acme$": off}))
    item = r.one(ORG, INSIGHTS)
    assert item[1] == "-", item
    assert "enterprise cloud" in blob(item), item
    for key in want:
        if key != INSIGHTS:
            assert r.one(ORG, key)[1] == "✔", key
    other = next(k for k in want if k != INSIGHTS)
    bad = org_answer(plan, **{other: not want[other]})
    r = gs.run([], FakeGitHub(routes={r"^/orgs/acme$": bad}))
    assert r.one(ORG, other)[1] == "✘"


@pytest.mark.parametrize(("flip", "mark"), [(False, "✔"), (True, "✘")])
def test_dependency_insights_checked_on_other_plans(
    gs: Harness, flip: bool, mark: str
) -> None:
    """REQ-004: on any other plan the dependency insights setting is checked."""
    want = wanted.POLICY()["org"]["manual_settings"][INSIGHTS]
    answer = org_answer("enterprise", **{INSIGHTS: want != flip})
    r = gs.run([], FakeGitHub(routes={r"^/orgs/acme$": answer}))
    assert r.one(ORG, INSIGHTS)[1] == mark


BILLING = r"^/orgs/acme/copilot/billing(\?|$)"
COPILOT_POLICIES = "Copilot policies"


def test_copilot_policies_skipped_while_seats_unconfigured(gs: Harness) -> None:
    """REQ-004: Copilot billing answering seat management "unconfigured" (a Free
    org, though plan_type reads "business") makes the Copilot policies line a
    skip naming Copilot Business."""
    r = gs.run([], FakeGitHub(routes={BILLING: FREE_COPILOT_BILLING}))
    item = r.one(ORG, COPILOT_POLICIES)
    assert item[1] == "-", item
    assert "copilot business" in blob(item), item


@pytest.mark.parametrize("seats", ["assign_all", "assign_selected", "disabled"])
def test_copilot_policies_checked_while_seats_configured(
    gs: Harness, seats: str
) -> None:
    """REQ-004: any other seat management value means the Copilot policies are
    checked: the Free answer's other values fail, the policy's pass."""
    off = {**FREE_COPILOT_BILLING, "seat_management_setting": seats}
    r = gs.run([], FakeGitHub(routes={BILLING: off}))
    assert r.one(ORG, COPILOT_POLICIES)[1] == "✘"
    at = {**FREE_COPILOT_BILLING, **wanted.POLICY()["org"]["copilot_policies"]}
    at["seat_management_setting"] = seats
    want = wanted.POLICY()["org"]["copilot_policies"]["seat_management_setting"]
    mark = "✔" if seats == want else "✘"
    r = gs.run([], FakeGitHub(routes={BILLING: at}))
    assert r.one(ORG, COPILOT_POLICIES)[1] == mark


@pytest.mark.parametrize("argv", [[], ["--apply"]])
def test_free_org_plan_lines_skip_and_are_never_written(
    gs: Harness, argv: list[str]
) -> None:
    """REQ-004, REQ-002: a Free-plan run with the example policy skips both lines,
    doesn't fail them, and writes neither."""
    fake = free_plan()
    r = gs.run(argv, fake)
    assert r.one(ORG, INSIGHTS)[1] == "-"
    assert r.one(ORG, COPILOT_POLICIES)[1] == "-"
    for _, path, body in fake.writes():
        assert not path.startswith("/orgs/acme/copilot/billing"), path
        if path == "/orgs/acme" and isinstance(body, dict):
            assert INSIGHTS not in body, body


# Agents secrets and variables while the Copilot coding agent is off ---------


def left_out(item: Any, feature: str) -> list[str]:
    """The details of a line saying it left out a feature's lists."""
    return [
        d for d in item[3] if "left out" in d.lower() and feature.lower() in d.lower()
    ]


AGENT_LINES = [
    (ORG, "secrets ("),
    (ORG, "variables ("),
    *[(n, label) for n in LIVE_ORG for label in ("repo secrets", "repo variables")],
]


@pytest.mark.parametrize("argv", [[], ["--apply"]])
def test_agents_lists_not_read_while_the_coding_agent_is_off(
    gs: Harness, argv: list[str]
) -> None:
    """REQ-021: with the org's coding agent off, GitHub answers 404 on the org's
    and org repos' Agents secrets and variables; those aren't asked for, each
    line says it left them out, and the lines pass when their other lists match
    the policy."""
    fake = FakeGitHub()
    assert fake.agent_repos == "none"
    r = gs.run(argv, fake)
    asked = [
        p
        for _, p, _ in fake.calls
        if re.search(f"{AGENTS_ORG}|{AGENTS_ORG_REPO}", p.split("?")[0])
    ]
    assert asked == []
    for entity, label in AGENT_LINES:
        item = r.one(entity, label)
        assert item[1] == "✔", (entity, label)
        assert left_out(item, "Agents"), item


def test_agents_404_fails_while_the_coding_agent_is_on(gs: Harness) -> None:
    """REQ-020: with the org's coding agent on, a 404 on its Agents lists fails."""
    fake = FakeGitHub()
    fake.agent_repos = "all"
    assert gs.run([], fake).one(ORG, "secrets (")[1] == "✔"
    fake = FakeGitHub(
        routes={r"^/orgs/acme/agents/secrets": refusing(404, "Not Found")}
    )
    fake.agent_repos = "all"
    r = gs.run([], fake)
    assert r.one(ORG, "secrets (")[1] == "✘"
    fake = FakeGitHub(
        routes={r"^/repos/acme/orgpub/agents/variables": refusing(404, "Not Found")}
    )
    fake.agent_repos = "all"
    assert gs.run([], fake).one("acme/orgpub", "repo variables")[1] == "✘"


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
    """REQ-009, REQ-005: the org's default OIDC claim passes on either answer
    GitHub gives for it, the line never mentions the unreadable immutable claim,
    and --apply sends the org's claim nothing."""
    assert wanted.POLICY()["org"]["oidc_default_subject"] is True
    fake = FakeGitHub(routes={f"^{ORG_SUB}$": lambda m, p, b: answer(None, p)})
    r = gs.run(argv, fake)
    item = r.one(ORG, "OIDC subject claim")
    assert item[1] == "✔", item
    assert "immutable" not in blob(item), item
    assert [c for c in fake.writes() if c[1] == ORG_SUB] == []


# --apply sends only what differs ---------------------------------------------


def sent_keys(fake: FakeGitHub, path: str) -> set[str]:
    """Every field written to path, over all its writes."""
    return {
        k
        for m, p, b in fake.writes()
        if p == path and m in ("PATCH", "PUT") and isinstance(b, dict)
        for k in b
    }


def test_apply_sends_only_the_differing_copilot_review_setting(gs: Harness) -> None:
    """REQ-013: --apply changes a repo's Copilot code review settings by sending
    only the field that differs; GitHub may refuse one that already matches."""
    path = "/repos/octo-user/pub/copilot/code-review/settings"
    rp = wanted.POLICY()["repo"]
    current = {
        "review_effort": {"configured": None, "effective": "medium"},
        "available_review_efforts": ["low", "medium", "high", "max"],
        **rp["copilot_review_preferences"],
        **rp["copilot_review_access"],
    }
    flip = not current["custom_instructions_enabled"]
    current["custom_instructions_enabled"] = flip
    fake = FakeGitHub(routes={f"^{path}$": current})
    gs.run(["--apply"], fake)
    assert sent_keys(fake, path) == {"custom_instructions_enabled"}


def test_apply_sends_only_the_differing_creation_cap_field(gs: Harness) -> None:
    """REQ-013: --apply changes a public repo's pull request creation cap by
    sending the field that differs (and "enabled", which GitHub requires)."""
    path = "/repos/octo-user/pub/interaction-limits/pulls/creation-cap"
    current = dict(wanted.POLICY()["repo"]["pr_creation_cap"])
    current["max_open_pull_requests"] += 1
    fake = FakeGitHub(routes={f"^{path}$": current})
    gs.run(["--apply"], fake)
    keys = sent_keys(fake, path)
    assert "max_open_pull_requests" in keys
    assert keys <= {"max_open_pull_requests", "enabled"}


def test_apply_sends_only_the_differing_repo_setting(gs: Harness) -> None:
    """REQ-013: --apply changes a repo's merge, branch and feature settings by
    sending only the field that differs."""
    fake = world(wanted.POLICY()["repo"]["security_and_analysis"])
    assert gs.run([], fake).one("octo-user/pub", MERGE)[1] == "✔"
    pub = next(r for r in fake.repos[ME] if r["full_name"] == "octo-user/pub")
    key = "allow_merge_commit"
    pub[key] = not pub[key]
    gs.run(["--apply"], fake)
    assert sent_keys(fake, "/repos/octo-user/pub") == {key}


# Org settings GitHub refuses to app tokens over GraphQL

DOMAINS = "verified and approved domains: only allowed_domains"
IP_ALLOW = "IP allow lists: off, or only allowed_ip_entries"
NOTIFY = "email notification restriction"
APP = "organization-settings-check[bot]"
# (line, a GraphQL field it needs, GitHub's error to an app token)
APP_REFUSED = [
    (
        DOMAINS,
        "domains",
        f"{APP} does not have the right permission to retrieve domains.",
    ),
    (IP_ALLOW, "ipAllowList", "Resource not accessible by integration"),
    (
        NOTIFY,
        "notificationDeliveryRestrictionEnabledSetting",
        f"{APP} does not have the right permission to retrieve "
        "notificationDeliveryRestrictionEnabledSetting.",
    ),
]


def app_world(owner: str) -> FakeGitHub:
    """An installation whose GraphQL answers refuse the three org reads as GitHub
    refuses them to an app."""
    fake = FakeGitHub(installation=owner)

    def graphql(method: str, path: str, body: Any) -> Any:
        query = body.get("query", "")
        errors = [
            {"type": "FORBIDDEN", "path": ["organization", field], "message": text}
            for _, field, text in APP_REFUSED
            if field in query
        ]
        if errors:
            return {"data": {"organization": None}, "errors": errors}
        return fake.graphql(body)

    fake.routes[r"^/graphql$"] = graphql
    return fake


@pytest.mark.parametrize("label", [row[0] for row in APP_REFUSED])
def test_ci_skips_org_graphql_reads_apps_cant_make(gs: Harness, label: str) -> None:
    """REQ-022: GitHub refuses verified domains, IP allow lists and the email
    notification restriction to app tokens, so --ci prints a skip line saying the
    terminal run checks each, never asks for them, and fails nothing for them."""
    r = gs.run(["--ci"], make_api=gs.ci(world=app_world))
    item = r.one(ORG, label)
    assert item[1] == "-", item
    assert "checked by the terminal run" in blob(item), item
    asked = [
        field
        for f in gs.fakes.values()
        for _, p, b in f.calls
        if p == "/graphql" and isinstance(b, dict)
        for _, field, _ in APP_REFUSED
        if field in b.get("query", "")
    ]
    assert asked == []


def test_ci_other_org_lines_unaffected_by_app_refusals(gs: Harness) -> None:
    """REQ-022: the app run doesn't depend on the three reads: the org's other
    lines come out as when GitHub answers them."""
    plain = gs.run(["--ci"], make_api=gs.ci())
    refused = gs.run(["--ci"], make_api=gs.ci(world=app_world))
    skip = {row[0] for row in APP_REFUSED}

    def others(r: Any) -> list[tuple[str, str]]:
        return [
            (i[1], i[2])
            for i in r.lines[ORG]
            if not any(i[2].startswith(s) for s in skip)
        ]

    assert others(refused) == others(plain)


@pytest.mark.parametrize(
    ("label", "gql"),
    [
        (
            DOMAINS,
            {
                "domains": {
                    "totalCount": 1,
                    "nodes": [
                        {
                            "domain": "evil.example",
                            "isVerified": True,
                            "isApproved": False,
                        }
                    ],
                }
            },
        ),
        (
            IP_ALLOW,
            {
                "ipAllowListEnabledSetting": "ENABLED",
                "ipAllowListEntries": {
                    "totalCount": 1,
                    "nodes": [
                        {"name": "evil", "allowListValue": "x", "isActive": True}
                    ],
                },
            },
        ),
        (NOTIFY, {"notificationDeliveryRestrictionEnabledSetting": "ENABLED"}),
    ],
    ids=["domains", "ip-allow-list", "notification-restriction"],
)
def test_terminal_run_checks_org_graphql_reads(
    gs: Harness, label: str, gql: dict[str, Any]
) -> None:
    """REQ-022: the terminal run still checks all three: each passes at the
    policy's value and fails off it."""
    assert gs.run([], FakeGitHub()).one(ORG, label)[1] == "✔"
    assert gs.run([], FakeGitHub(gql=gql)).one(ORG, label)[1] == "✘"


# A 404 on an org's Codespaces secrets list: Codespaces off (REQ-021) ----------

EVIL_SECRET = {"total_count": 1, "secrets": [{"name": "EVIL", "visibility": "all"}]}
ORG_CODESPACES_LINES = [
    (ORG, "/orgs/acme/codespaces/secrets", "/orgs/acme/actions/secrets", "secrets ("),
    (
        "acme/orgpriv",
        "/repos/acme/orgpriv/codespaces/secrets",
        "/repos/acme/orgpriv/actions/secrets",
        "repo secrets",
    ),
]
ORG_CODESPACES_IDS = ["org", "org-repo"]


@pytest.mark.parametrize(
    ("entity", "path", "actions", "label"),
    ORG_CODESPACES_LINES,
    ids=ORG_CODESPACES_IDS,
)
def test_org_codespaces_404_is_left_out_and_the_line_passes(
    gs: Harness, entity: str, path: str, actions: str, label: str
) -> None:
    """REQ-021: a 404 on an org's or an org repo's Codespaces secrets means the
    org turned Codespaces off; the line leaves that list out, says so with
    GitHub's 404, and passes."""
    fake = FakeGitHub(routes={rf"^{path}(\?|$)": refusing(404, "Not Found")})
    item = gs.run([], fake).one(entity, label)
    assert item[1] == "✔", item
    note = left_out(item, "Codespaces")
    assert len(note) == 1 and "404" in note[0], item


@pytest.mark.parametrize(
    ("entity", "path", "actions", "label"),
    ORG_CODESPACES_LINES,
    ids=ORG_CODESPACES_IDS,
)
def test_org_codespaces_404_line_still_checks_its_other_lists(
    gs: Harness, entity: str, path: str, actions: str, label: str
) -> None:
    """REQ-021: with its Codespaces list left out on a 404, the line still checks
    its other lists: an unallowed Actions secret fails it."""
    fake = FakeGitHub(
        routes={
            rf"^{path}(\?|$)": refusing(404, "Not Found"),
            rf"^{actions}(\?|$)": EVIL_SECRET,
        }
    )
    item = gs.run([], fake).one(entity, label)
    assert item[1] == "✘", item
    assert left_out(item, "Codespaces"), item


@pytest.mark.parametrize(
    ("entity", "path", "label", "other"),
    [
        (ME, "/user/codespaces/secrets", "Codespaces secrets", "SSH authentication"),
        (
            "octo-user/pub",
            "/repos/octo-user/pub/codespaces/secrets",
            "repo secrets",
            "repo variables",
        ),
    ],
    ids=["account", "repo"],
)
def test_personal_codespaces_secrets_404_fails_its_check(
    gs: Harness, entity: str, path: str, label: str, other: str
) -> None:
    """REQ-020: a 404 on a personal account's or personal repo's Codespaces
    secrets fails that check, rather than reading as no secrets or as Codespaces
    off; the other checks carry on."""
    assert gs.run([], FakeGitHub()).one(entity, label)[1] == "✔"
    fake = FakeGitHub(routes={rf"^{path}(\?|$)": refusing(404, "Not Found")})
    r = gs.run([], fake)
    assert r.one(entity, label)[1] == "✘"
    assert r.one(entity, other)[1] == "✔"
    assert r.rc == 1
