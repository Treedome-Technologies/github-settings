"""A fake GitHub for the requirement tests.

FakeGitHub answers api(method, path, body) calls and records them. Unrouted
reads answer "nothing configured", or, for the settings the rescope added
(REQ-001), GitHub's real answer shape holding the example policy's values.
The org's code security configuration (REQ-017 to REQ-019) is kept between
calls. GraphQL queries are answered field by field, whatever their shape.
Shim lets the real make_api run against it.
"""

import copy
import http.client
import io
import json
import re
import urllib.error
import urllib.request
import zlib
from collections.abc import Callable
from typing import Any

import wanted

from github_settings import github
from github_settings.github import ApiError

ME = "octo-user"
ORG = "acme"
# The private repo a --ci run runs in (GITHUB_REPOSITORY); every FakeGitHub
# answers for a repo of that name under any owner.
CI_NAME = "settings-ci"
CI_REPO = f"{ME}/{CI_NAME}"
# The classic token scopes the terminal run needs (README → token table).
SCOPES = (
    "repo",
    "admin:org",
    "admin:org_hook",
    "user",
    "read:public_key",
    "read:ssh_signing_key",
    "read:gpg_key",
    "read:packages",
    "gist",
    "codespace",
)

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


def repo_id(full: str) -> int:
    """A repo's numeric id, stable for its name."""
    return zlib.crc32(full.encode()) % 10**8 + 1000


def repo(
    full: str, private: bool = False, fork: bool = False, archived: bool = False
) -> dict[str, Any]:
    """One repo object as GitHub lists it."""
    owner, name = full.split("/")
    return {
        "id": repo_id(full),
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


# The org's code security configuration (REQ-017 to REQ-019) --------------------

GLOBAL_CONFIG_ID = 17  # GitHub's own "GitHub recommended" configuration
CONFIG_ID = 21  # the org's own configuration, in the default world
CONFIGS = rf"^/orgs/{ORG}/code-security/configurations"


def config(
    config_id: int, fields: dict[str, Any], target: str = "organization"
) -> dict[str, Any]:
    """A code security configuration as GitHub answers it."""
    return {
        "id": config_id,
        "target_type": target,
        "dependency_graph_autosubmit_action_options": {"labeled_runners": False},
        "code_scanning_default_setup_options": {
            "runner_type": "not_set",
            "runner_label": None,
        },
        "code_scanning_delegated_alert_dismissal": "not_set",
        "dependabot_delegated_alert_dismissal": "not_set",
        "secret_scanning_delegated_bypass": "disabled",
        "secret_scanning_delegated_alert_dismissal": "not_set",
        "enforcement": "enforced",
        **fields,
        "url": f"https://api.github.com/orgs/{ORG}/code-security/configurations/"
        f"{config_id}",
        "html_url": f"https://github.com/organizations/{ORG}/settings/"
        f"security_products/configurations/{config_id}/edit",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    }


def global_config() -> dict[str, Any]:
    """GitHub's own configuration, which every org has."""
    fields = {
        "name": "GitHub recommended",
        "description": "Suggested settings for Dependabot, secret scanning, "
        "and code scanning.",
        "advanced_security": "enabled",
        "dependency_graph": "enabled",
        "dependency_graph_autosubmit_action": "not_set",
        "dependabot_alerts": "enabled",
        "dependabot_security_updates": "not_set",
        "code_scanning_default_setup": "enabled",
        "secret_scanning": "enabled",
        "secret_scanning_push_protection": "enabled",
        "secret_scanning_non_provider_patterns": "enabled",
        "secret_scanning_generic_secrets": "disabled",
        "secret_scanning_validity_checks": "enabled",
        "private_vulnerability_reporting": "enabled",
    }
    return config(GLOBAL_CONFIG_ID, fields, target="global")


def policy_config(changes: dict[str, Any] | None = None) -> dict[str, Any]:
    """The policy's configuration as GitHub answers it once created, but changes."""
    return config(CONFIG_ID, {**wanted.CODE_SECURITY_FIELDS(), **(changes or {})})


# Default answers for the settings the rescope added (REQ-001) -----------------

REPO_PATH = r"^/repos/[^/]+/[^/]+"
ORG_PATH = r"^/orgs/[^/]+"
Answer = Callable[["FakeGitHub", str], Any]


def refuse(status: int, message: str) -> Answer:
    """An answer that refuses as GitHub does."""

    def answer(fake: FakeGitHub, path: str) -> Any:
        raise ApiError(status, message)

    return answer


def const(value: Any) -> Answer:
    """An answer that is always a copy of value."""
    return lambda fake, path: copy.deepcopy(value)


def personal(path: str) -> bool:
    """Whether a /repos/ path is a personal repo's."""
    return path.startswith(f"/repos/{ME}/")


def public(fake: FakeGitHub, path: str) -> bool:
    """Whether a /repos/ path is a public repo's (unknown repos count as public)."""
    full = "/".join(path.split("/")[2:4])
    for r in (r for rs in fake.repos.values() for r in rs):
        if r["full_name"] == full:
            return not r["private"]
    return True


def public_only(value: Any) -> Answer:
    """A pull request creation cap answer: public repos only, else GitHub's 405."""

    def answer(fake: FakeGitHub, path: str) -> Any:
        if public(fake, path):
            return copy.deepcopy(value)
        raise ApiError(405, "Server Error")

    return answer


def org_level(key: str) -> Answer:
    """A repo's view of org secrets or variables: 422 on a personal repo."""

    def answer(fake: FakeGitHub, path: str) -> Any:
        if personal(path):
            raise ApiError(422, "Validation Failed")
        return {"total_count": 0, key: []}

    return answer


def org_codespaces_secrets(fake: FakeGitHub, path: str) -> Any:
    """An org's Codespaces secrets: GitHub Apps can't read them (GitHub's 404)."""
    if fake.installation is not None:
        raise ApiError(404, "Not Found")
    return {"total_count": 0, "secrets": []}


def code_quality(state: str) -> Answer:
    """Code quality: not available on personal repos (GitHub's 404)."""

    def answer(fake: FakeGitHub, path: str) -> Any:
        if personal(path):
            raise ApiError(404, "Code quality is not available for this repository.")
        return {
            "state": state,
            "languages": [],
            "updated_at": None,
            "schedule": None,
            "runner_type": "standard",
            "runner_label": None,
            "ai_findings_option": "disabled",
        }

    return answer


# The Agents secrets and variables of an org and its repos. With the org's
# Copilot coding agent off ("none"), GitHub answers 404 on each.
AGENTS_ORG = r"^/orgs/[^/]+/agents/(secrets|variables)$"
AGENTS_ORG_REPO = (
    rf"^/repos/(?!{ME}/)[^/]+/[^/]+/agents/"
    r"(secrets|variables|organization-secrets|organization-variables)$"
)


def agents(fake: FakeGitHub, path: str) -> Any:
    """An org's or org repo's Agents list: 404 while the coding agent is off."""
    if fake.agent_repos == "none":
        raise ApiError(404, "Not Found")
    key = "secrets" if path.endswith("secrets") else "variables"
    return {"total_count": 0, key: []}


def no_oidc_template(fake: FakeGitHub, path: str) -> Any:
    """An org's OIDC claim, never changed: GitHub's 404 meaning the default
    template."""
    org = path.split("/")[2]
    raise ApiError(
        404,
        f"No Actions OIDC custom sub claim template found for the organization {org}",
    )


def immutable_default_claim(fake: FakeGitHub, path: str) -> Any:
    """An org's OIDC claim once its immutable-claim box is ticked: GitHub's 200
    with an empty body, meaning the default template."""
    return None


SPACE_NUMBER = 3


def space(owner: str) -> dict[str, Any]:
    """One Copilot Space as GitHub lists it."""
    kind = "users" if owner == ME else "orgs"
    return {
        "id": 84,
        "number": SPACE_NUMBER,
        "name": "Planning",
        "description": None,
        "general_instructions": None,
        "base_role": "no_access",
        "owner": {"login": owner, "id": 1, "node_id": "O_1", "url": "u"},
        "creator": {"login": ME, "id": 2, "node_id": "U_2", "type": "User"},
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "html_url": f"https://github.com/copilot/spaces/{owner}/{SPACE_NUMBER}",
        "api_url": f"https://api.github.com/{kind}/{owner}/copilot-spaces/3",
        "resources_attributes": [],
    }


def collaborator(login: str, role: str = "reader") -> dict[str, Any]:
    """A user collaborator on a Copilot Space, as GitHub lists it."""
    return {"actor_type": "User", "role": role, "login": login, "id": 9, "type": "User"}


DEFAULT_RUNNER_GROUP = {
    "id": 1,
    "name": "Default",
    "visibility": "all",
    "allows_public_repositories": False,
    "default": True,
    "workflow_restrictions_read_only": False,
    "restricted_to_workflows": False,
    "selected_workflows": [],
    "inherited": False,
}
SEATS = {
    "total": 0,
    "added_this_cycle": 0,
    "pending_invitation": 0,
    "pending_cancellation": 0,
    "active_this_cycle": 0,
    "inactive_this_cycle": 0,
}


def defaults_table() -> list[tuple[str, Answer]]:
    """(path regex, answer) for each new endpoint, at the example policy's values."""
    pol = wanted.POLICY()
    rp, op = pol["repo"], pol["org"]
    agent = dict(rp["copilot_cloud_agent"])
    agent["mcp_configuration"] = {} if agent.pop("allow_mcp_configuration") else None
    review = op["copilot_code_review"]["state"]
    r, o = REPO_PATH, ORG_PATH
    days = "max_cache_retention_days"
    size = "max_cache_size_gb"
    cache = rp["actions_cache"]
    runner = {**rp["dependabot_runner"], "runner_labels": [], "runner_group": None}
    access = {**op["dependabot_repository_access"], "accessible_repositories": []}
    effort = op["copilot_review"]["effort"] or None
    review_runner = {
        "runner_type": op["copilot_code_review"]["runner_type"],
        "runner_labels": [],
        "runner_group_name": None,
        "allow_repository_customization": op["copilot_code_review"][
            "allow_repository_customization"
        ],
        "configured_by": "code_review",
    }
    review_settings = {
        "default_review_effort": {
            "configured": effort,
            "effective": effort or "balanced",
            "github_default": "balanced",
            "editable": True,
            "managed_by": "organization",
        },
        "available_review_efforts": ["lite", "balanced"],
    }
    return [
        # Repos
        (rf"{r}/actions/cache/retention-limit$", const({days: cache[days]})),
        (rf"{r}/actions/cache/storage-limit$", const({size: cache[size]})),
        (rf"{r}/actions/policies$", const({"total_count": 0, "policies": []})),
        (AGENTS_ORG_REPO, agents),
        (AGENTS_ORG, agents),
        (rf"{r}/\w+/organization-secrets$", org_level("secrets")),
        (rf"{r}/\w+/organization-variables$", org_level("variables")),
        (rf"{r}/code-scanning/ai-scan$", const(rp["ai_scan"])),
        (
            rf"{r}/copilot/code-review/settings$",
            const(
                {
                    "review_effort": {"configured": None, "effective": "medium"},
                    "available_review_efforts": ["low", "medium", "high", "max"],
                    **rp["copilot_review_preferences"],
                    **rp["copilot_review_access"],
                }
            ),
        ),
        (rf"{r}/copilot/cloud-agent/configuration$", const(agent)),
        (rf"{r}/code-quality/setup$", code_quality(rp["code_quality"]["state"])),
        (rf"{r}/dependabot/runner-settings$", const(runner)),
        (rf"{r}/secret-scanning/custom-patterns$", const([])),
        (
            rf"{r}/interaction-limits/pulls/creation-cap$",
            public_only(rp["pr_creation_cap"]),
        ),
        (rf"{r}/interaction-limits/pulls/bypass-list$", public_only([])),
        (
            rf"{r}/actions/oidc/customization/sub$",
            const(
                {
                    "use_default": rp["oidc_default_subject"],
                    "use_immutable_subject": rp["oidc_immutable_subject"],
                    "sub_claim_prefix": "repo",
                }
            ),
        ),
        (rf"{r}/topics$", const({"names": []})),
        (rf"{r}/properties/values$", const([])),
        (
            rf"{r}/environments/[^/]+/deployment-branch-policies$",
            const({"total_count": 0, "branch_policies": []}),
        ),
        (
            rf"{r}/environments/[^/]+/deployment_protection_rules$",
            const({"total_count": 0, "custom_deployment_protection_rules": []}),
        ),
        # Orgs
        (
            r"^/organizations/[^/]+/actions/cache/retention-limit$",
            const({days: op["actions_cache"][days]}),
        ),
        (
            r"^/organizations/[^/]+/actions/cache/storage-limit$",
            const({size: op["actions_cache"][size]}),
        ),
        (rf"{o}/actions/oidc/customization/sub$", immutable_default_claim),
        (rf"{o}/actions/oidc/customization/properties/repo$", const([])),
        (rf"{o}/interaction-limits/pulls/creation-cap$", const(op["pr_creation_cap"])),
        (rf"{o}/actions/policies$", const({"total_count": 0, "policies": []})),
        (rf"{o}/codespaces/secrets$", org_codespaces_secrets),
        (rf"{o}/actions/permissions/repositories$", refuse(409, "Conflict")),
        (rf"{o}/actions/runners$", const({"total_count": 0, "runners": []})),
        (
            rf"{o}/actions/runner-groups$",
            const({"total_count": 1, "runner_groups": [DEFAULT_RUNNER_GROUP]}),
        ),
        (
            rf"{o}/actions/runner-groups/\d+/repositories$",
            const({"total_count": 0, "repositories": []}),
        ),
        (
            rf"{o}/actions/runner-groups/\d+/runners$",
            const({"total_count": 0, "runners": []}),
        ),
        (rf"{o}/actions/hosted-runners$", const({"total_count": 0, "runners": []})),
        (
            rf"{o}/settings/network-configurations$",
            const({"total_count": 0, "network_configurations": []}),
        ),
        (rf"{o}/dependabot/repository-access$", const(access)),
        (
            rf"{o}/copilot/coding-agent/permissions$",
            lambda fake, path: {"enabled_repositories": fake.agent_repos},
        ),
        (
            rf"{o}/copilot/policies/code-review$",
            const(
                {
                    "configured_state": review,
                    "effective_state": review,
                    "editable": True,
                    "managed_by": "organization",
                }
            ),
        ),
        (rf"{o}/copilot/code-review/runner$", const(review_runner)),
        (rf"{o}/copilot/code-review/settings$", const(review_settings)),
        (rf"{o}/copilot-spaces$", lambda f, p: {"spaces": [space(p.split("/")[2])]}),
        (r"^/users/[^/]+/copilot-spaces$", const({"spaces": [space(ME)]})),
        (r"/copilot-spaces/\d+/collaborators$", const({"collaborators": []})),
        (rf"{o}/copilot/content_exclusion$", const({})),
        (
            rf"{o}/copilot/billing$",
            const(
                {
                    "seat_breakdown": SEATS,
                    **op["copilot_policies"],
                    "plan_type": "business",
                }
            ),
        ),
        (rf"{o}/code-scanning/ai-scan$", const(op["ai_scan"])),
        (rf"{o}/secret-scanning/custom-patterns$", const([])),
        (
            rf"{o}/secret-scanning/pattern-configurations$",
            const(
                {
                    "pattern_config_version": None,
                    "provider_pattern_overrides": [],
                    "custom_pattern_overrides": [],
                }
            ),
        ),
        (rf"{o}/rulesets$", const([])),
        (rf"{o}/hooks$", const([])),
        (rf"{o}/public_members$", const([{"login": ME, "type": "User"}])),
        (rf"{o}/organization-roles$", const({"total_count": 0, "roles": []})),
        (rf"{o}/properties/(installations|schema)$", const([])),
        (rf"{o}/(issue-types|issue-fields|blocks)$", const([])),
        (rf"{o}/private-registries$", const({"total_count": 0, "configurations": []})),
        # The account
        (r"^/user/(public_emails|repository_invitations)$", const([])),
        (r"^/users?/([^/]+/)?social_accounts$", const([])),
        (r"^/user/(blocks|issue-types|issue-fields)$", const([])),
        (r"^/gists$", const([])),
        # Secrets and variables anywhere else (environments, Agents...)
        (r"/secrets$", const({"total_count": 0, "secrets": []})),
        (r"/variables$", const({"total_count": 0, "variables": []})),
    ]


# GraphQL, answered field by field ------------------------------------------------

GQL_DEFAULTS: dict[str, Any] = {
    # Repository
    "hasSponsorshipsEnabled": False,
    "issueCreationPolicy": "ALL",
    "usesCustomOpenGraphImage": False,
    "openGraphImageUrl": "https://opengraph.githubassets.com/x",
    "mergeQueue": None,
    # Organization
    "ipAllowListEnabledSetting": "DISABLED",
    "ipAllowListForInstalledAppsEnabledSetting": "DISABLED",
    "notificationDeliveryRestrictionEnabledSetting": "DISABLED",
    "samlIdentityProvider": None,
    "announcementBanner": None,
    # User
    "pronouns": "",
    "status": None,
}
GQL_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|\.\.\.|[A-Za-z_]\w*|-?\d+(?:\.\d+)?|\S')

Selection = list[tuple[str, str, Any]]  # (alias, field, sub-selection or None)


def gql_parse(query: str) -> Selection:
    """The top-level selection of a GraphQL document (aliases, fragments and all)."""
    text = re.sub(r"#[^\n]*", "", query)
    tokens = [t for t in GQL_TOKEN.findall(text) if t != ","] + ["}"]
    if "{" not in tokens:
        return []
    found, _ = gql_selection(tokens, tokens.index("{"))
    return found


def gql_skip(tokens: list[str], i: int, open_: str, close: str) -> int:
    """The index after the bracket group starting at tokens[i]."""
    depth = 0
    while i < len(tokens):
        depth += (tokens[i] == open_) - (tokens[i] == close)
        i += 1
        if depth == 0:
            break
    return i


def gql_directives(tokens: list[str], i: int) -> int:
    """The index after any directives starting at tokens[i]."""
    while i < len(tokens) and tokens[i] == "@":
        i += 2
        if i < len(tokens) and tokens[i] == "(":
            i = gql_skip(tokens, i, "(", ")")
    return i


def gql_selection(tokens: list[str], i: int) -> tuple[Selection, int]:
    """Parses the selection set starting at tokens[i] == '{'."""
    found: Selection = []
    i += 1
    while i < len(tokens) and tokens[i] != "}":
        if tokens[i] == "...":
            i += 1
            if tokens[i] == "on":
                i += 2
            i = gql_directives(tokens, i)
            if tokens[i] == "{":
                inline, i = gql_selection(tokens, i)
                found += inline
            else:
                i += 1  # a named fragment: its fields aren't known here
            continue
        alias = field = tokens[i]
        i += 1
        if tokens[i] == ":":
            field = tokens[i + 1]
            i += 2
        if tokens[i] == "(":
            i = gql_skip(tokens, i, "(", ")")
        i = gql_directives(tokens, i)
        sub: Selection | None = None
        if tokens[i] == "{":
            sub, i = gql_selection(tokens, i)
        found.append((alias, field, sub))
    return found, i + 1


def gql_fields(query: str) -> set[str]:
    """Every field name a GraphQL document selects, at any depth."""

    def walk(sel: Selection) -> set[str]:
        names: set[str] = set()
        for _, field, sub in sel:
            names |= {field} | (walk(sub) if sub else set())
        return names

    return walk(gql_parse(query))


def gql_value(field: str, sub: Selection | None, values: dict[str, Any]) -> Any:
    """A field's answer: its value in values, else an empty connection or object."""
    if field in values:
        value = copy.deepcopy(values[field])
        if sub and isinstance(value, dict):
            return {a: value.get(f, gql_value(f, s, values)) for a, f, s in sub}
        return value
    if field in ("nodes", "edges"):
        return []
    if field == "totalCount":
        return 0
    if field == "pageInfo":
        return {"hasNextPage": False, "endCursor": None}
    if sub is None:
        return None
    return {a: gql_value(f, s, values) for a, f, s in sub}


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
        configs: list[dict[str, Any]] | None = None,
        defaults: dict[int, str] | None = None,
        attached: dict[str, int] | None = None,
        failed_attach: tuple[str, ...] = (),
    ) -> None:
        self.calls: list[Call] = []
        self.repos = default_repos() if repos is None else repos
        self.orgs = orgs
        self.member_orgs = member_orgs
        self.routes = routes or {}
        self.fail = fail or []  # (method or None for any, path regex) -> HTTP 500
        self.installation = installation
        # The X-OAuth-Scopes header a classic token's answers carry; None for an
        # installation token, whose answers carry none.
        self.scopes: str | None = None if installation else ", ".join(SCOPES)
        self.rulesets: dict[str, dict[int, Any]] | None = (
            {} if stateful_rulesets else None
        )
        self.next_id = 100
        self.gql = gql or {}  # GraphQL field values, over GQL_DEFAULTS
        self.budgets = budgets or []
        # The org's code security configurations, the default ones for new
        # repos ({id: "all", "public"...}) and the one each org repo has.
        self.configs = (
            [global_config(), policy_config()] if configs is None else configs
        )
        self.defaults = (
            {CONFIG_ID: wanted.CODE_SECURITY_DEFAULT_FOR()}
            if defaults is None
            else defaults
        )
        self.attached = (
            {r["full_name"]: CONFIG_ID for r in self.repos.get(ORG, [])}
            if attached is None
            else attached
        )
        # Repos whose attachment GitHub reports as "failed" once attached.
        self.failed_attach = failed_attach
        # Which org repos the Copilot coding agent may work in; at "none" the
        # org's and org repos' Agents secrets and variables answer 404.
        self.agent_repos: str = wanted.POLICY()["org"]["copilot_cloud_agent_repos"]
        self.table = defaults_table()

    def status(self, name: str) -> str:
        """An attached repo's attachment status."""
        return "failed" if name in self.failed_attach else "attached"

    def writes(self) -> list[Call]:
        """Every call that isn't a GET."""
        return [c for c in self.calls if c[0] != "GET"]

    def __call__(self, method: str, path: str, body: Any = None) -> Any:
        """Answers a call; a classic token's answer records its scopes as the
        real make_api records an answer's X-OAuth-Scopes (the first one wins)."""
        found = self.answer(method, path, body)
        if self.scopes is not None:
            github.ANSWER_SCOPES.setdefault("scopes", self.scopes)
        return found

    def answer(self, method: str, path: str, body: Any = None) -> Any:
        """The answer to a call, recorded in calls."""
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
        handled, answer = self.code_security_call(method, path, body)
        if handled:
            return answer
        if method != "GET":
            return {}
        return self.read(path)

    def graphql(self, body: Any) -> Any:
        """Answers a query field by field; the repo mutation with its repo id."""
        if is_mutation(body):
            given = body["variables"].get("input", {})
            if "repositoryId" in given:
                node = {"repository": {"id": given["repositoryId"]}}
                return {"data": {"updateRepository": node}}
        values = {**GQL_DEFAULTS, **self.gql}
        sel = gql_parse(body.get("query", ""))
        return {"data": {a: gql_value(f, s, values) for a, f, s in sel}}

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

    def config_by_id(self, config_id: int) -> dict[str, Any]:
        """One configuration, or GitHub's 404."""
        for c in self.configs:
            if c["id"] == config_id:
                return c
        raise ApiError(404, "Not Found")

    def attach(self, config_id: int, scope: Any, ids: set[int]) -> None:
        """Attaches a configuration to the org repos a scope names."""
        for r in self.repos.get(ORG, []):
            name = r["full_name"]
            if (
                scope == "all"
                or (scope == "all_without_configurations" and name not in self.attached)
                or (scope == "public" and not r["private"])
                or (scope == "private_or_internal" and r["private"])
                or (scope == "selected" and r["id"] in ids)
            ):
                self.attached[name] = config_id

    def code_security_call(self, method: str, path: str, body: Any) -> tuple[bool, Any]:
        """The org's code security configurations, kept between calls."""
        base = path.split("?")[0]
        m = re.match(r"^/repos/([^/]+/[^/]+)/code-security-configuration$", base)
        if m and method == "GET":
            if m.group(1) not in self.attached:
                return True, None  # GitHub's 204: none attached
            cfg = copy.deepcopy(self.config_by_id(self.attached[m.group(1)]))
            return True, {"status": self.status(m.group(1)), "configuration": cfg}
        m = re.match(rf"{CONFIGS}(?:/(\d+|defaults|detach))?(?:/(\w+))?$", base)
        if not m:
            return False, None
        first, second = m.group(1), m.group(2)
        if first is None:
            if method != "POST":
                return True, copy.deepcopy(self.configs)
            self.next_id += 1
            made = config(self.next_id, dict(body))
            made["enforcement"] = body.get("enforcement", "enforced")
            self.configs.append(made)
            return True, copy.deepcopy(made)
        if first == "defaults":
            return True, [
                {"default_for_new_repos": scope, "configuration": cfg}
                for i, scope in self.defaults.items()
                for cfg in [copy.deepcopy(self.config_by_id(i))]
            ]
        if first == "detach":
            ids = set(body.get("selected_repository_ids", []))
            for r in self.repos.get(ORG, []):
                if r["id"] in ids:
                    self.attached.pop(r["full_name"], None)
            return True, None
        cfg = self.config_by_id(int(first))
        if second is None:
            if method == "PATCH":
                cfg.update(body)
            if method == "DELETE":
                self.configs.remove(cfg)
                return True, None
            return True, copy.deepcopy(cfg)
        if second == "defaults" and method == "PUT":
            scope = body["default_for_new_repos"]
            self.defaults = {i: s for i, s in self.defaults.items() if s != scope}
            self.defaults[cfg["id"]] = scope
            return True, {
                "default_for_new_repos": scope,
                "configuration": copy.deepcopy(cfg),
            }
        if second == "attach" and method == "POST":
            given = set(body.get("selected_repository_ids", []))
            self.attach(cfg["id"], body.get("scope"), given)
            return True, {}
        if second == "repositories":
            return True, [
                {"status": self.status(r["full_name"]), "repository": dict(r)}
                for r in self.repos.get(ORG, [])
                if self.attached.get(r["full_name"]) == cfg["id"]
            ]
        return False, None

    def read(self, path: str) -> Any:
        """Default answers for GETs."""
        if re.search(r"[?&]page=([2-9]|\d\d)", path):
            return []
        base = path.split("?")[0]
        if path.startswith("/installation/repositories"):
            if self.installation is None:  # a personal token, as GitHub answers it
                raise ApiError(403, "Resource not accessible by personal access token")
            rs = self.repos.get(self.installation, [])
            return {"total_count": len(rs), "repositories": list(rs)}
        if path == "/user":
            return {"login": ME, "two_factor_authentication": True, "type": "User"}
        m = re.match(r"/users/([^/?]+)$", path)
        if m:
            kind = "User" if m.group(1) == ME else "Organization"
            return {"login": m.group(1), "type": kind}
        if path.startswith("/user/memberships/orgs"):
            if "state=pending" in path:
                return []
            return [
                {"organization": {"login": o}, "role": role, "state": "active"}
                for orgs, role in ((self.orgs, "admin"), (self.member_orgs, "member"))
                for o in orgs
            ]
        if re.match(r"/user/repos(\?|$)", path):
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
        for rx, answer in self.table:
            if re.search(rx, base):
                return answer(self, base)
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
    }
    return FakeGitHub(repos=repos, routes=routes, installation=installation)


# GitHub Free (REQ-004) -----------------------------------------------------------

PAYMENT = (
    "Please ensure your account has a valid payment method on file to access "
    "this service."
)
REVIEW_UNAVAILABLE = "Copilot code review {} are unavailable for this organization."
PRIVATE = ("octo-user/priv", "octo-user/notes", "acme/orgpriv")  # not archived
PRIVATE_RX = "(octo-user/(priv|notes)|acme/orgpriv)"
# (path regex, status, GitHub's message, the line, the plan SETTINGS.md names):
# what GitHub answers a Free account and org, as probed read-only.
FREE_PLAN = [
    (
        r"^/orgs/acme/rulesets",
        403,
        "Upgrade to GitHub Team to enable this feature.",
        "org rulesets: only allowed_org_rulesets",
        "Team",
    ),
    (
        r"^/repos/[^/]+/[^/]+/actions/cache/(retention|storage)-limit$",
        402,
        PAYMENT,
        "Actions cache retention and storage limits",
        "payment method",
    ),
    (
        r"^/organizations/acme/actions/cache/(retention|storage)-limit$",
        404,
        "Not Found",
        "Actions cache retention and storage limits",
        "payment method",
    ),
    (
        r"^/orgs/acme/settings/network-configurations",
        404,
        "Not Found",
        "GitHub-hosted larger runners and network configurations",
        "Team",
    ),
    (
        r"^/orgs/acme/actions/hosted-runners",
        404,
        "GitHub hosted runners are not supported for this organization",
        "GitHub-hosted larger runners and network configurations",
        "Team",
    ),
    (
        r"^/orgs/acme/copilot/content_exclusion",
        404,
        "Not Found",
        "Copilot content exclusion",
        "Copilot Business",
    ),
    (
        r"^/orgs/acme/secret-scanning/custom-patterns",
        404,
        "Feature not available in this organization.",
        "custom secret patterns",
        "Secret Protection",
    ),
    (
        r"^/orgs/acme/secret-scanning/pattern-configurations",
        404,
        "Feature not available in this organization.",
        "custom secret patterns",
        "Secret Protection",
    ),
    (
        r"^/repos/[^/]+/[^/]+/secret-scanning/custom-patterns",
        404,
        "Feature not available in this repository.",
        "custom secret patterns",
        "Secret Protection",
    ),
    (
        r"^/orgs/acme/copilot/policies/code-review",
        403,
        REVIEW_UNAVAILABLE.format("policies"),
        "Copilot code review policy",
        "Copilot Business",
    ),
    (
        r"^/orgs/acme/copilot/code-review/runner",
        403,
        REVIEW_UNAVAILABLE.format("settings"),
        "Copilot code review policy",
        "Copilot Business",
    ),
    (
        r"^/orgs/acme/copilot/code-review/settings",
        403,
        REVIEW_UNAVAILABLE.format("settings"),
        "Copilot code review default effort",
        "Copilot Business",
    ),
    *[
        (
            rf"^/repos/{PRIVATE_RX}/rulesets",
            403,
            "Upgrade to GitHub Pro or make this repository public to enable this "
            "feature.",
            label,
            "Pro",
        )
        for label in (
            "ruleset on default branch",
            "ruleset on tags",
            "rulesets: only the two managed ones",
            "rulesets requesting Copilot code review",
        )
    ],
    (
        r"^/repos/octo-user/(priv|notes)/code-scanning/default-setup",
        403,
        "Code scanning is not enabled for this repository. Please enable code "
        "scanning in the repository settings.",
        "CodeQL default setup",
        "Code scanning is not enabled",
    ),
    (
        r"^/repos/acme/orgpriv/code-scanning/default-setup",
        403,
        "Advanced Security must be enabled for this repository to use code scanning.",
        "",  # no line: an org repo's code scanning is its configuration's
        "Advanced Security",
    ),
]
# The repos a FREE_PLAN regex refuses for, where it isn't every repo or the org.
FREE_PLAN_ONLY = {
    rf"^/repos/{PRIVATE_RX}/rulesets": PRIVATE,
    r"^/repos/octo-user/(priv|notes)/code-scanning/default-setup": PRIVATE[:2],
    r"^/repos/acme/orgpriv/code-scanning/default-setup": (),
}
FREE_ORG = {"login": ORG, "plan": {"name": "free"}}


def refusing(status: int, message: str) -> Route:
    """A route that refuses every method with GitHub's status and message."""

    def answer(method: str, path: str, body: Any) -> Any:
        raise ApiError(status, message)

    return answer


def unset_dependabot_level(method: str, path: str, body: Any) -> Any:
    """A Free org's Dependabot repository access: default_level null."""
    if method == "GET":
        return {"default_level": None, "accessible_repositories": []}
    return None


FREE_DEPENDABOT: dict[str, Route] = {
    r"^/orgs/acme/dependabot/repository-access(\?|$)": unset_dependabot_level,
    r"^/orgs/acme/dependabot/repository-access/default-level$": refusing(
        404, "Not Found"
    ),
}
# A Free org's Copilot billing answer, as GitHub gives it: plan_type reads
# "business" though there's no subscription; seat management is "unconfigured".
FREE_COPILOT_BILLING = {
    "seat_breakdown": SEATS,
    "seat_management_setting": "unconfigured",
    "plan_type": "business",
    "public_code_suggestions": "allow",
    "ide_chat": "enabled",
    "cli": "unconfigured",
    "platform_chat": "enabled",
}


def free_plan(only: str | None = None, **kw: Any) -> FakeGitHub:
    """An account and org on GitHub Free: every plan-limited endpoint refuses as
    GitHub does (only the one whose regex is only, when given)."""
    routes: dict[str, Route] = {
        rx: refusing(status, message)
        for rx, status, message, _, _ in FREE_PLAN
        if only is None or rx == only
    }
    routes[r"^/orgs/acme$"] = FREE_ORG
    if only is None:  # Dependabot's default level: unset, and GitHub's 404 on it
        routes.update(FREE_DEPENDABOT)
        routes[r"^/orgs/acme/copilot/billing(\?|$)"] = FREE_COPILOT_BILLING
    routes.update(kw.pop("routes", {}))
    return FakeGitHub(routes=routes, **kw)


def error_message(e: ApiError) -> str:
    """The message an ApiError was raised with."""
    found = getattr(e, "message", None)
    if isinstance(found, str):
        return found
    texts = [a for a in e.args if isinstance(a, str)]
    return texts[-1] if texts else "boom"


class Resp:
    """A minimal urlopen response."""

    def __init__(self, data: bytes, headers: dict[str, str] | None = None) -> None:
        self.data = data
        self.status = self.code = 200
        self.headers = http.client.HTTPMessage()
        for name, value in (headers or {}).items():
            self.headers[name] = value

    def read(self, *args: Any) -> bytes:
        """The body."""
        return self.data

    def getheader(self, name: str, default: str | None = None) -> str | None:
        """An answer header, by any case of its name."""
        return self.headers.get(name, default)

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
            message = json.dumps({"message": error_message(e)}).encode()
            body = io.BytesIO(message)
            raise urllib.error.HTTPError(url, e.status, "err", None, body) from e  # type: ignore[arg-type]
        if isinstance(out, BaseException):
            raise out
        # GitHub names a classic token's scopes on every answer to it.
        sent = {} if fake.scopes is None else {"X-OAuth-Scopes": fake.scopes}
        if isinstance(out, Raw):
            return Resp(bytes(out), sent)
        return Resp(b"" if out is None else json.dumps(out).encode(), sent)


KINDS = "personal account|organization|public|private|fork|API snapshot"
ENTITY = re.compile(rf"^(\S.*) \(({KINDS})\)$")
SECTION = re.compile(r"^\s+(Managed|Reported|Preferences)$")
ITEM = re.compile(r"^\s+\[(✔|✘|-)\] (.*)$")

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
