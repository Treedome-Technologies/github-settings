"""
orgs

Organization settings for github-settings: what to apply, the org's code
security configuration, and the read-only checks.
"""

import json
from typing import Any
from urllib.parse import quote

from github_settings import policy
from github_settings.github import (
    AGENTS_LEFT_OUT,
    APP_UNREADABLE,
    CODESPACES_LEFT_OUT,
    ORG_BANNER_QUERY,
    ORG_DOMAINS_QUERY,
    ORG_IP_ALLOW_LIST_QUERY,
    ORG_NOTIFICATION_QUERY,
    ORG_SAML_QUERY,
    PACKAGE_TYPES,
    RUN,
    Api,
    ApiError,
    Audit,
    Skip,
    Step,
    absent,
    agents_off,
    changed_fields,
    connection,
    diff,
    fields,
    graphql_node,
    heading,
    hook_problems,
    item,
    limit_found,
    listed,
    names,
    org_codespaces_secrets,
    paged,
    preferences,
    run_audits,
    run_steps,
    secret_names,
    section,
    sources_problems,
    space_collaborators,
    terminal_only,
    unallowed_packages,
    unexpected,
    variable_names,
)

######################################################################################
#                                      Globals                                       #
######################################################################################

# Managed org lines that aren't a plain write-and-read-back of one body.
BUDGETS_LABEL = "budgets"
PUSH_LINK_LABEL = "push protection resource link"
PUSH_LINK_PAGE = "Advanced Security → Global settings"
MEMBERSHIP_LABEL = "your public membership"
CONFIGURATION_LABEL = "code security configuration"
COPILOT_REVIEW_LABEL = "Copilot code review policy"
EFFORT_LABEL = "Copilot code review default effort"
# The effort that clears the org's own value, back to GitHub's default (the
# policy's "").
INHERIT_EFFORT = "inherit"
OIDC_LABEL = "OIDC subject claim"

# GitHub's API can't switch the org between its default claim and a custom
# template: there's no "use the default" switch for orgs, no way to remove a
# template, and the policy holds no claim keys to create one.
OIDC_BY_HAND = (
    "the API can't change this: change it by hand (Settings → Actions → OIDC)"
)
# Dependabot's default repository access exists only where internal repos do.
DEPENDABOT_DEFAULT_SKIP = (
    "needs GitHub Enterprise Cloud (GitHub's answer has no default_level)"
)
# Org settings GitHub answers on any plan though their pages exist only on
# some (REQ-004): dependency insights on Free and Team, and the Copilot
# policies while seat management is "unconfigured".
INSIGHTS_KEY = "members_can_view_dependency_insights"
INSIGHTS_PLANS = ("free", "team")
INSIGHTS_SKIP = "needs GitHub Enterprise Cloud (the org's plan is Free or Team)"
COPILOT_POLICIES_SKIP = (
    'needs Copilot Business (GitHub\'s answer has seat management "unconfigured")'
)
# GitHub's 404 message when the org has no custom claim template (its default).
NO_OIDC_TEMPLATE = "No Actions OIDC custom sub claim template found"

# The org check only the app run can read: GitHub lists fine-grained tokens
# with org access only to GitHub Apps.
APP_ONLY_TOKENS_LABEL = (
    "fine-grained tokens and requests with org access: only allowed_tokens (app run)"
)
# Org steps whose read needs write access, which a read-only app can't have
# (GitHub's "Permissions required for GitHub Apps"): the app run skips them.
WRITE_ONLY_STEP_READS = ("/interaction-limits/pulls/creation-cap",)

# A new budget's fixed fields: org-wide and per product, as product_budgets()
# matches them; the policy gives the amount and alerting.
BUDGET_NEW = {
    "budget_scope": "organization",
    "budget_entity_name": "",
    "budget_type": "ProductPricing",
}

# The enforcement the org's code security configuration keeps, so repos can't
# override it (REQ-018).
ENFORCED = {"enforcement": "enforced"}

# Browser-only org settings (the policy's [org.manual_settings]) that aren't
# on the Member privileges page, with the page each is on.
ORG_MANUAL_PAGES = {"two_factor_requirement_enabled": "Authentication security"}

# Org secrets and variables, as (path under /orgs/ORG, list key).
SECRET_KINDS = (
    ("actions/secrets", "secrets"),
    ("dependabot/secrets", "secrets"),
    ("codespaces/secrets", "secrets"),
    ("agents/secrets", "secrets"),
    ("actions/variables", "variables"),
    ("agents/variables", "variables"),
)

######################################################################################
#                                Functions / Classes                                 #
######################################################################################


def admin_orgs(api: Api) -> list[str]:
    """
    admin_orgs

    Lists the organizations where the token's user is an admin.

    Args:
        api (callable): The API function from make_api.

    Returns:
        list[str]: Organization logins.
    """
    memberships = api("GET", "/user/memberships/orgs?state=active&per_page=100") or []
    return [m["organization"]["login"] for m in memberships if m["role"] == "admin"]


def manual_labels() -> list[tuple[str, str, Any]]:
    """
    manual_labels

    Names the browser-only org settings in [org.manual_settings] with the page
    where each is changed.

    Returns:
        list[tuple[str, str, object]]: (label, key, wanted value).
    """
    return [
        (
            f"{key} (by hand: Settings → "
            f"{ORG_MANUAL_PAGES.get(key, 'Member privileges')})",
            key,
            want,
        )
        for key, want in policy.POLICY["org"]["manual_settings"].items()
    ]


def manual_problems(key: str, want: Any, org: dict[str, Any]) -> list[str]:
    """
    manual_problems

    Compares one browser-only org setting with the policy. Dependency
    insights skip on the plans whose pages don't offer them (REQ-004).

    Args:
        key (str): The setting's key in GET /orgs/ORG.
        want: Its wanted value.
        org (dict): The GET /orgs/ORG answer.

    Returns:
        list[str]: What differs.

    Raises:
        Skip: For dependency insights on GitHub Free or Team.
    """
    if key == INSIGHTS_KEY and (org.get("plan") or {}).get("name") in INSIGHTS_PLANS:
        raise Skip(INSIGHTS_SKIP)
    return diff({key: want}, org)


def copilot_policy_problems(billing: Any, want: dict[str, Any]) -> list[str]:
    """
    copilot_policy_problems

    Compares the org's Copilot policies with the policy; while seat
    management is "unconfigured" the org has no Copilot Business, and the
    Policies page isn't shown (REQ-004).

    Args:
        billing (dict): The GET /orgs/ORG/copilot/billing answer.
        want (dict): The policy's copilot_policies.

    Returns:
        list[str]: What differs.

    Raises:
        Skip: While seat management is "unconfigured".
    """
    if (billing or {}).get("seat_management_setting") == "unconfigured":
        raise Skip(COPILOT_POLICIES_SKIP)
    return diff(want, billing)


def org_plan(org: str, me: str = "") -> list[Step]:
    """
    org_plan

    Lists the org-wide managed settings to apply, in order. Each one is read
    back from the same path, so the report can compare it.

    Args:
        org (str): Organization login.
        me (str): The token user's login, whose membership is shown or hidden;
            without it (an app run with no personal account) that step is left
            out.

    Returns:
        list[tuple[str, str, str, dict | bool]]: (label, method, path, body);
        TOGGLE turns the membership public (PUT) or private (DELETE); BUDGETS,
        CONFIG, DEPENDABOT and OIDC are worked out by org_check and
        org_change; a SKIP step only prints a skip line.
    """
    pol = policy.POLICY["org"]
    review = pol["copilot_code_review"]
    base = f"/orgs/{org}"
    actions = f"{base}/actions/permissions"
    sources = pol["allowed_action_sources"]
    patterns = {
        p.replace("{owner}", org).replace("{me}", me or org)
        for p in sources["patterns_allowed"]
    }
    # In the order of GitHub's org pages: Member privileges, People, Billing
    # and licensing, Repository, Actions → General (policy, retention, fork PRs,
    # token), Actions → Runners, Advanced Security, Copilot, Moderation.
    membership = [
        (
            MEMBERSHIP_LABEL,
            "TOGGLE",
            f"{base}/public_members/{me}",
            pol["public_membership"],
        )
    ]
    return [
        ("member and repository settings", "PATCH", base, pol["settings"]),
        *(membership if me else []),
        (
            BUDGETS_LABEL,
            "BUDGETS",
            f"/organizations/{org}/settings/billing/budgets",
            pol["budget"],
        ),
        (
            "release immutability",
            "PUT",
            f"{base}/settings/immutable-releases",
            {"enforced_repositories": pol["immutable_releases"]},
        ),
        ("Actions permissions", "PUT", actions, pol["actions"]),
        (
            (
                "allowed action sources",
                "PUT",
                f"{actions}/selected-actions",
                {
                    "github_owned_allowed": sources["github_owned_allowed"],
                    "verified_allowed": sources["verified_allowed"],
                    "patterns_allowed": sorted(patterns),
                },
            )
            if pol["actions"]["allowed_actions"] == "selected"
            else (
                "allowed action sources",
                "SKIP",
                "",
                'used only when actions.allowed_actions is "selected"',
            )
        ),
        (
            "Actions logs and artifacts retention",
            "PUT",
            f"{actions}/artifact-and-log-retention",
            {"days": pol["retention_days"]},
        ),
        (
            "fork PR workflow approval",
            "PUT",
            f"{actions}/fork-pr-contributor-approval",
            pol["fork_pr_approval"],
        ),
        (
            "fork PR workflows in private repos",
            "PUT",
            f"{actions}/fork-pr-workflows-private-repos",
            pol["fork_pr_private"],
        ),
        (
            "Actions token permissions",
            "PUT",
            f"{actions}/workflow",
            pol["workflow_permissions"],
        ),
        (
            "self-hosted runners",
            "PUT",
            f"{actions}/self-hosted-runners",
            {"enabled_repositories": pol["self_hosted_runners"]},
        ),
        (
            OIDC_LABEL,
            "OIDC",
            f"{base}/actions/oidc/customization/sub",
            {"use_default": pol["oidc_default_subject"]},
        ),
        (
            CONFIGURATION_LABEL,
            "CONFIG",
            f"{base}/code-security/configurations",
            pol["code_security_configuration"],
        ),
        (
            PUSH_LINK_LABEL,
            "PATCH",
            base,
            {
                "secret_scanning_push_protection_custom_link_enabled": pol[
                    "push_protection_custom_link"
                ]
            },
        ),
        ("AI Scan", "PATCH", f"{base}/code-scanning/ai-scan", pol["ai_scan"]),
        (
            "Dependabot repository access",
            "DEPENDABOT",
            f"{base}/dependabot/repository-access",
            pol["dependabot_repository_access"],
        ),
        (
            "Copilot cloud agent repository access",
            "PUT",
            f"{base}/copilot/coding-agent/permissions",
            {"enabled_repositories": pol["copilot_cloud_agent_repos"]},
        ),
        (
            COPILOT_REVIEW_LABEL,
            "PUTS",
            "",
            {
                f"{base}/copilot/policies/code-review": {"state": review["state"]},
                f"{base}/copilot/code-review/runner": {
                    k: review[k]
                    for k in ("runner_type", "allow_repository_customization")
                },
            },
        ),
        (
            "pull request creation cap",
            "PATCH",
            f"{base}/interaction-limits/pulls/creation-cap",
            pol["pr_creation_cap"],
        ),
    ]


def org_preference_plan(org: str) -> list[Step]:
    """
    org_preference_plan

    Lists the org's preferences the API can change, as steps like org_plan()'s.

    Args:
        org (str): Organization login.

    Returns:
        list[tuple[str, str, str, dict]]: (label, method, path, body); PUTS
        puts each body of its {path: body} map.
    """
    cache = policy.POLICY["org"]["actions_cache"]
    effort = policy.POLICY["org"]["copilot_review"]["effort"]
    base = f"/organizations/{org}/actions/cache"
    return [
        (
            EFFORT_LABEL,
            "PATCH",
            f"/orgs/{org}/copilot/code-review/settings",
            {"default_review_effort": effort},
        ),
        (
            "Actions cache retention and storage limits",
            "PUTS",
            "",
            {
                f"{base}/retention-limit": {
                    "max_cache_retention_days": cache["max_cache_retention_days"]
                },
                f"{base}/storage-limit": {
                    "max_cache_size_gb": cache["max_cache_size_gb"]
                },
            },
        ),
    ]


def is_public_member(api: Api, path: str) -> bool:
    """
    is_public_member

    Tells whether a membership is public: GitHub answers 204 if so, 404 if not.

    Args:
        api (callable): The API function from make_api.
        path (str): /orgs/ORG/public_members/LOGIN.

    Returns:
        bool: True if public.

    Raises:
        ApiError: If GitHub answers anything else.
    """
    try:
        api("GET", path)
    except ApiError as err:
        if err.status == 404:
            return False
        raise
    return True


def product_budgets(budgets: list[Any], product: str) -> list[Any]:
    """
    product_budgets

    Picks the org-wide budgets for one product from the org's budget list.

    Args:
        budgets (list[dict]): The org's budgets.
        product (str): A product, e.g. "actions".

    Returns:
        list[dict]: The budgets scoped to the whole org that cover the product.
    """
    return [
        b
        for b in budgets
        if b.get("budget_scope") == "organization"
        and b.get("budget_type") == "ProductPricing"
        # GitHub's schema names one product (budget_product_sku), but its own
        # example answer lists them (budget_product_skus): accept both.
        and (
            b.get("budget_product_sku") == product
            or product in (b.get("budget_product_skus") or [])
        )
    ]


def budget_problems(api: Api, path: str) -> list[str]:
    """
    budget_problems

    Checks that each of the policy's budget_products has an org budget, and
    that every such budget is the policy's budget.

    Args:
        api (callable): The API function from make_api.
        path (str): The org's budgets path.

    Returns:
        list[str]: "PRODUCT: what differs" lines; empty when all are right.
    """
    pol = policy.POLICY["org"]
    budgets = paged(api, f"{path}?per_page=100", "budgets")
    found = []
    for product in pol["budget_products"]:
        mine = product_budgets(budgets, product)
        if not mine:
            found.append(f"{product}: no budget")
        found += [f"{product}: {d}" for b in mine for d in diff(pol["budget"], b)]
    return found


def apply_budgets(api: Api, path: str) -> list[str]:
    """
    apply_budgets

    Sets each budget_products product's org budgets to the policy's budget in
    place, or creates one where the product has none, carrying on past a
    failure.

    Args:
        api (callable): The API function from make_api.
        path (str): The org's budgets path.

    Returns:
        list[str]: "PRODUCT: error" for each product that failed.

    Raises:
        ApiError: If the budgets can't be listed.
    """
    pol = policy.POLICY["org"]
    budgets = paged(api, f"{path}?per_page=100", "budgets")
    failed = []
    for product in pol["budget_products"]:
        mine = product_budgets(budgets, product)
        try:
            for b in mine:
                if send := changed_fields(pol["budget"], b):
                    api("PATCH", f"{path}/{quote(str(b['id']), safe='')}", send)
            if not mine:
                body = {
                    **BUDGET_NEW,
                    "budget_alerting": pol["budget_alerting"],
                    **pol["budget"],
                }
                api("POST", path, dict(body, budget_product_sku=product))
        except ApiError as err:
            failed.append(f"{product}: {err}")
    return failed


def configuration_body() -> dict[str, Any]:
    """
    configuration_body

    The org's code security configuration as the policy gives it, enforced:
    its name, description and feature fields.

    Returns:
        dict: The body to create or update the configuration with.
    """
    pol = policy.POLICY["org"]["code_security_configuration"]
    return {k: v for k, v in pol.items() if k != "default_for_new_repos"} | ENFORCED


def find_configuration(api: Api, org: str, name: str) -> dict[str, Any] | None:
    """
    find_configuration

    Finds one of the org's code security configurations by name.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.
        name (str): The configuration's name.

    Returns:
        dict | None: The configuration, or None when the org has none by that name.
    """
    configs = api("GET", f"/orgs/{org}/code-security/configurations?per_page=100")
    return next((c for c in configs or [] if c.get("name") == name), None)


def default_for(api: Api, org: str, config_id: Any) -> str:
    """
    default_for

    Tells which new repos a configuration is the default for.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.
        config_id: The configuration's ID.

    Returns:
        str: "all", "public", "private_and_internal", or "none".
    """
    defaults = api("GET", f"/orgs/{org}/code-security/configurations/defaults") or []
    return str(
        next(
            (
                d.get("default_for_new_repos")
                for d in defaults
                if (d.get("configuration") or {}).get("id") == config_id
            ),
            "none",
        )
    )


def configuration_problems(api: Api, org: str) -> list[str]:
    """
    configuration_problems

    Compares the org's code security configuration with the policy: that it
    exists, its fields, that it's enforced, and which new repos it's the
    default for.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        list[str]: What differs.
    """
    body = configuration_body()
    config = find_configuration(api, org, body["name"])
    if config is None:
        return [f"no configuration named {body['name']!r}"]
    found = diff({k: v for k, v in body.items() if k != "name"}, config)
    want = policy.POLICY["org"]["code_security_configuration"]["default_for_new_repos"]
    have = default_for(api, org, config.get("id"))
    found += diff({"default_for_new_repos": want}, {"default_for_new_repos": have})
    return found


def apply_configuration(api: Api, org: str) -> list[str]:
    """
    apply_configuration

    Creates the org's code security configuration when it's missing, updates
    the fields that differ, keeps it enforced, and makes it the default for
    the new repos the policy names (REQ-017, REQ-018). Repos attach to it in
    their own step.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        list[str]: Nothing: GitHub's refusals raise.

    Raises:
        ApiError: If GitHub refuses a change, or its answer lacks the
            configuration's ID.
    """
    path = f"/orgs/{org}/code-security/configurations"
    body = configuration_body()
    config = find_configuration(api, org, body["name"])
    if config is None:
        config = api("POST", path, body)
    elif send := changed_fields(body, config):
        config = api("PATCH", f"{path}/{config['id']}", send) or config
    if not isinstance(config, dict) or "id" not in config:
        raise ApiError(0, "GitHub's answer has no configuration id")
    want = policy.POLICY["org"]["code_security_configuration"]["default_for_new_repos"]
    api("PUT", f"{path}/{config['id']}/defaults", {"default_for_new_repos": want})
    return []


def dependabot_problems(api: Api, path: str, body: dict[str, Any]) -> list[str]:
    """
    dependabot_problems

    Compares which repos Dependabot may read with the policy: the default
    level, and only the private repos in allowed_dependabot_repos.

    Args:
        api (callable): The API function from make_api.
        path (str): /orgs/ORG/dependabot/repository-access.
        body (dict): The policy's dependabot_repository_access.

    Returns:
        list[str]: What differs.

    Raises:
        Skip: When GitHub has no default level and the repos are as allowed.
    """
    found = api("GET", path) or {}
    repos = [r["full_name"] for r in found.get("accessible_repositories") or []]
    allowed = policy.POLICY["org"]["allowed_dependabot_repos"]
    extra = unexpected(repos, allowed)
    if found.get("default_level") is None:
        # The default level only picks public or internal, and internal repos
        # exist only on Enterprise Cloud; a Free org answers null and refuses
        # the PUT.
        if not extra:
            raise Skip(DEPENDABOT_DEFAULT_SKIP)
        return extra
    return diff(body, found) + extra


def apply_dependabot(api: Api, path: str, body: dict[str, Any]) -> list[str]:
    """
    apply_dependabot

    Sets the default level of Dependabot's repository access, and removes
    the repos allowed_dependabot_repos doesn't list.

    Args:
        api (callable): The API function from make_api.
        path (str): /orgs/ORG/dependabot/repository-access.
        body (dict): The policy's dependabot_repository_access.

    Returns:
        list[str]: Nothing: GitHub's refusals raise.
    """
    allowed = set(policy.POLICY["org"]["allowed_dependabot_repos"])
    found = api("GET", path) or {}
    remove = [
        r["id"]
        for r in found.get("accessible_repositories") or []
        if r["full_name"] not in allowed
    ]
    if remove:
        api("PATCH", path, {"repository_ids_to_remove": remove})
    # Last: below Enterprise Cloud GitHub refuses it (a plan skip, REQ-004),
    # and the repos above are still trimmed.
    api("PUT", f"{path}/default-level", body)
    return []


def oidc_problems(api: Api, path: str, want: dict[str, Any]) -> list[str]:
    """
    oidc_problems

    Compares the org's OIDC subject claim with the policy: GitHub's default
    or a custom template. The default is a 404 with NO_OIDC_TEMPLATE, alone
    or followed by "for the organization ORG" naming this org, or a 200
    without include_claim_keys; any other 404 fails. Whether the claim uses
    immutable IDs isn't in GitHub's answer, so it isn't read.

    Args:
        api (callable): The API function from make_api.
        path (str): /orgs/ORG/actions/oidc/customization/sub.
        want (dict): use_default.

    Returns:
        list[str]: What differs, with any custom template's claim keys.
    """
    try:
        custom = api("GET", path)
    except ApiError as err:
        org = path.split("/")[2]
        default = (NO_OIDC_TEMPLATE, f"{NO_OIDC_TEMPLATE} for the organization {org}")
        if err.status != 404 or err.message not in default:
            raise
        custom = None
    keys = custom.get("include_claim_keys") if isinstance(custom, dict) else None
    found = diff(want, {"use_default": not keys})
    if found and keys:
        found.append(f"include_claim_keys: {keys}")
    return found


def org_check(api: Api, org: str, step: Step) -> list[str]:
    """
    org_check

    Reads one planned org setting's current state and compares it with the plan.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.
        step (Step): (label, method, path, body).

    Returns:
        list[str]: Differences; empty when the setting matches.

    Raises:
        Skip: For a setting GitHub Apps can't read, in the app run.
    """
    label, method, path, body = step
    if method == "BUDGETS":
        return budget_problems(api, path)
    if method == "TOGGLE":
        return diff({"public": body}, {"public": is_public_member(api, path)})
    if method == "CONFIG":
        return configuration_problems(api, org)
    if method == "DEPENDABOT":
        return dependabot_problems(api, path, body)
    if method == "OIDC":
        return oidc_problems(api, path, body)
    if RUN["app"] and (
        label in (COPILOT_REVIEW_LABEL, EFFORT_LABEL)
        or path.endswith(WRITE_ONLY_STEP_READS)
    ):
        raise Skip(APP_UNREADABLE)
    if method == "PUTS":
        found = []
        for sub, want in body.items():
            have = api("GET", sub) or {}
            if sub.endswith("/policies/code-review"):
                have = {"state": have.get("configured_state")}
            found += diff(want, have)
        return found
    if label == EFFORT_LABEL:
        setting = (api("GET", path) or {}).get("default_review_effort") or {}
        have = setting.get("configured") or ""
        return diff(body, {"default_review_effort": have})
    if path.endswith("/selected-actions"):
        return sources_problems(api, path, body)
    found = diff(body, current := api("GET", path))
    link = "secret_scanning_push_protection_custom_link"
    if (
        label == PUSH_LINK_LABEL
        and not policy.POLICY["org"]["push_protection_custom_link"]
        and (left := fields(current, empty=[link]))
    ):
        # --apply turns the link off but can't clear its URL.
        found += [*left, f"clear it by hand: Settings → {PUSH_LINK_PAGE}"]
    return found


def org_change(api: Api, org: str, step: Step) -> list[str]:
    """
    org_change

    Applies one planned org setting.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.
        step (Step): (label, method, path, body).

    Returns:
        list[str]: What's still wrong: a budget product that failed, or an
        OIDC claim the API can't set.
    """
    label, method, path, body = step
    if label == EFFORT_LABEL:
        effort = body["default_review_effort"] or INHERIT_EFFORT
        body = {"default_review_effort": effort}
    if method == "BUDGETS":
        return apply_budgets(api, path)
    if method == "CONFIG":
        return apply_configuration(api, org)
    if method == "DEPENDABOT":
        return apply_dependabot(api, path, body)
    if method == "OIDC":
        found = oidc_problems(api, path, body)
        return [*found, OIDC_BY_HAND] if found else []
    if method == "TOGGLE":
        api("PUT" if body else "DELETE", path)
    elif method == "PUTS":
        for sub, want in body.items():
            api("PUT", sub, want)
    elif method == "PATCH" and label != EFFORT_LABEL:
        # A partial update: only the fields that differ. (The effort is one
        # field, read back in another shape, so it's sent as is.)
        if send := changed_fields(body, api("GET", path)):
            api(method, path, send)
    else:
        # PUTs replace the whole setting, so they send all of it.
        api(method, path, body)
    return []


def org_node(api: Api, document: str, org: str) -> dict[str, Any]:
    """
    org_node

    Reads org settings only GitHub's GraphQL API can read, with one of the
    tool's organization queries.

    Args:
        api (callable): The API function from make_api.
        document (str): The query.
        org (str): Organization login.

    Returns:
        dict: The organization fields the query asks for.
    """
    return graphql_node(api, document, {"login": org}, "organization")


def ip_allow_list_problems(api: Api, org: str) -> list[str]:
    """
    ip_allow_list_problems

    Checks the org's IP allow lists: off, for people and for installed apps,
    or on with only allowed_ip_entries.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        list[str]: Entries not allowlisted while a list is on.
    """
    found = org_node(api, ORG_IP_ALLOW_LIST_QUERY, org)
    if "ENABLED" not in (
        found.get("ipAllowListEnabledSetting"),
        found.get("ipAllowListForInstalledAppsEnabledSetting"),
    ):
        return []
    entries = connection(found.get("ipAllowListEntries"), "name")
    return unexpected(entries, policy.POLICY["org"]["allowed_ip_entries"])


def secret_patterns(api: Api, base: str) -> list[str]:
    """
    secret_patterns

    Lists the org's own secret scanning patterns, and the patterns (GitHub's
    and the org's) whose push protection setting the org has overridden: an
    override is an entry whose setting differs from its default.

    Args:
        api (callable): The API function from make_api.
        base (str): /orgs/ORG.

    Returns:
        list[str]: Pattern names.
    """
    found = [
        p["name"] for p in api("GET", f"{base}/secret-scanning/custom-patterns") or []
    ]
    configs = api("GET", f"{base}/secret-scanning/pattern-configurations") or {}
    for key in ("provider_pattern_overrides", "custom_pattern_overrides"):
        found += [
            str(o.get("display_name") or o.get("slug"))
            for o in configs.get(key) or []
            if o.get("setting") != o.get("default_setting")
        ]
    return found


def secret_repos(api: Api, base: str) -> list[str]:
    """
    secret_repos

    Lists, for each org secret and variable shared with selected repos,
    which repos those are; a failed read of those repos fails the check.
    Agents lists aren't read while the org's cloud agent is off
    (agents_off), nor the Codespaces list in the app run (GitHub Apps
    can't read it); a 404 on the Codespaces list means the org has
    Codespaces off (REQ-021). Each list left out adds its note once.

    Args:
        api (callable): The API function from make_api.
        base (str): /orgs/ORG.

    Returns:
        list[str]: "NAME: OWNER/REPO" entries, then notes.
    """
    found = []
    notes: list[str] = []
    for kind, key in SECRET_KINDS:
        if kind.startswith("agents/") and agents_off(api, base.split("/")[2]):
            notes += [] if AGENTS_LEFT_OUT in notes else [AGENTS_LEFT_OUT]
            continue
        if kind.startswith("codespaces/") and RUN["app"]:
            continue
        try:
            listing = api("GET", f"{base}/{kind}?per_page=100") or {}
        except ApiError as err:
            if err.status != 404 or not kind.startswith("codespaces/"):
                raise
            notes.append(CODESPACES_LEFT_OUT)
            continue
        for entry in listing.get(key, []):
            if entry.get("visibility") != "selected":
                continue
            name = quote(entry["name"], safe="")
            repos = paged(
                api, f"{base}/{kind}/{name}/repositories?per_page=100", "repositories"
            )
            found += [f"{entry['name']}: {r['full_name']}" for r in repos]
    return found + notes


def actions_repos(api: Api, base: str) -> list[str]:
    """
    actions_repos

    Lists the repos allowed to run Actions when the org limits them to
    selected repos.

    Args:
        api (callable): The API function from make_api.
        base (str): /orgs/ORG.

    Returns:
        list[str]: OWNER/REPO names.

    Raises:
        Skip: When Actions isn't limited to selected repos (GitHub answers 409).
    """
    try:
        repos = paged(
            api, f"{base}/actions/permissions/repositories?per_page=100", "repositories"
        )
    except ApiError as err:
        if err.status == 409:
            raise Skip('Actions isn\'t limited to "selected" repos') from None
        raise
    return [r["full_name"] for r in repos]


def content_exclusions(api: Api, base: str) -> list[str]:
    """
    content_exclusions

    Lists the paths Copilot is told to ignore, across the org's repos.

    Args:
        api (callable): The API function from make_api.
        base (str): /orgs/ORG.

    Returns:
        list[str]: The paths (a rule that isn't a plain path, as JSON).
    """
    found = api("GET", f"{base}/copilot/content_exclusion") or {}
    return [
        p if isinstance(p, str) else json.dumps(p, sort_keys=True)
        for paths in found.values()
        for p in paths or []
    ]


def org_audits(api: Api, org: str, me: str = "") -> list[Audit]:
    """
    org_audits

    Lists the org's read-only checks: browser-only settings, people without
    secure two-factor authentication, webhooks, runners, Copilot policies, the
    Enterprise features read through GraphQL, and the people, secrets, apps
    and blocks, checked against the allowlists.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.
        me (str): The token user's login.

    Returns:
        list[tuple[str, callable]]: (label, check), as for run_audits.
    """
    base = f"/orgs/{org}"
    pol = policy.POLICY["org"]
    settings: dict[str, Any] = {}

    def current() -> dict[str, Any]:
        if not settings:
            settings.update(api("GET", base))
        return settings

    # In the order of GitHub's org pages: People, then the settings sidebar
    # (Member privileges, Moderation, Repository, Actions, Webhooks, Copilot,
    # Authentication security, Advanced Security, Secrets and variables,
    # GitHub Apps, Verified domains).
    manual = [
        (key, (label, lambda key=key, want=want: manual_problems(key, want, current())))
        for label, key, want in manual_labels()
    ]
    privileges = [entry for key, entry in manual if key not in ORG_MANUAL_PAGES]
    # ORG_MANUAL_PAGES holds the ones on other pages: two-factor, on Authentication
    # security.
    authentication = [entry for key, entry in manual if key in ORG_MANUAL_PAGES]
    audits: list[Audit] = [
        (
            "owners: only you and allowed_owners",
            lambda: unexpected(
                names(api, f"{base}/members?role=admin&per_page=100"),
                [me, *pol["allowed_owners"]],
            ),
        ),
        (
            "members: only allowed_members",
            lambda: unexpected(
                names(api, f"{base}/members?role=member&per_page=100"),
                pol["allowed_members"],
            ),
        ),
        (
            "public members: only you and allowed_public_members",
            lambda: unexpected(
                names(api, f"{base}/public_members?per_page=100"),
                [me, *pol["allowed_public_members"]],
            ),
        ),
        (
            "outside collaborators: only allowed_outside_collaborators",
            lambda: unexpected(
                names(api, f"{base}/outside_collaborators?per_page=100"),
                pol["allowed_outside_collaborators"],
            ),
        ),
        (
            "pending invites: only allowed_invites",
            lambda: unexpected(
                [
                    i.get("login") or i.get("email") or "?"
                    for i in paged(api, f"{base}/invitations?per_page=100")
                ],
                pol["allowed_invites"],
            ),
        ),
        (
            "teams: only allowed_teams",
            lambda: unexpected(
                names(api, f"{base}/teams?per_page=100", "slug"), pol["allowed_teams"]
            ),
        ),
        (
            "organization roles: only allowed_role_holders (Settings → Organization "
            "roles)",
            lambda: unexpected(role_holders(api, org), pol["allowed_role_holders"]),
        ),
    ]
    audits += privileges
    audits += [
        (
            "blocked users: only allowed_blocked_users",
            lambda: unexpected(
                names(api, f"{base}/blocks?per_page=100"), pol["allowed_blocked_users"]
            ),
        ),
        (
            "temporary interaction limits: only allowed_interaction_limits",
            lambda: limit_found(
                api("GET", f"{base}/interaction-limits"),
                pol["allowed_interaction_limits"],
            ),
        ),
        (
            "default branch name for new repos (by hand: Settings → Repository → "
            "General)",
            lambda: diff(
                {"default_repository_branch": pol["default_branch"]}, current()
            ),
        ),
        (
            "org rulesets: only allowed_org_rulesets",
            terminal_only(
                lambda: unexpected(
                    [r["name"] for r in api("GET", f"{base}/rulesets") or []],
                    pol["allowed_org_rulesets"],
                )
            ),
        ),
        (
            "repos allowed to run Actions: only allowed_actions_repos",
            lambda: unexpected(actions_repos(api, base), pol["allowed_actions_repos"]),
        ),
        (
            "Actions policies: only allowed_actions_policies",
            terminal_only(
                lambda: unexpected(
                    listed(api, f"{base}/actions/policies", "policies"),
                    pol["allowed_actions_policies"],
                )
            ),
        ),
        (
            "self-hosted runners and runner groups: only allowed_runners and "
            "allowed_runner_groups",
            lambda: (
                unexpected(
                    listed(api, f"{base}/actions/runners", "runners"),
                    pol["allowed_runners"],
                )
                + unexpected(
                    [
                        g["name"]
                        for g in (
                            api("GET", f"{base}/actions/runner-groups?per_page=100")
                            or {}
                        ).get("runner_groups", [])
                        # GitHub's own Default group, which every org has.
                        if not g.get("default")
                    ],
                    pol["allowed_runner_groups"],
                )
            ),
        ),
        (
            "GitHub-hosted larger runners and network configurations: only "
            "allowed_hosted_runners",
            lambda: unexpected(
                listed(api, f"{base}/actions/hosted-runners", "runners")
                + listed(
                    api,
                    f"{base}/settings/network-configurations",
                    "network_configurations",
                ),
                pol["allowed_hosted_runners"],
            ),
        ),
        (
            "org webhooks: only allowed_webhooks, each verifying TLS",
            lambda: hook_problems(
                paged(api, f"{base}/hooks?per_page=100"), pol["allowed_webhooks"]
            ),
        ),
        (
            "Copilot policies (change by hand: Settings → Copilot → Policies)",
            lambda: copilot_policy_problems(
                api("GET", f"{base}/copilot/billing"), pol["copilot_policies"]
            ),
        ),
        (
            "Copilot content exclusion: only allowed_content_exclusions",
            lambda: unexpected(
                content_exclusions(api, base), pol["allowed_content_exclusions"]
            ),
        ),
    ]
    audits += authentication
    audits += [
        (
            "members without two-factor authentication: only allowed_without_2fa",
            lambda: unexpected(
                names(api, f"{base}/members?filter=2fa_disabled&per_page=100"),
                pol["allowed_without_2fa"],
            ),
        ),
        (
            "members with insecure two-factor methods (text messages): only "
            "allowed_insecure_2fa",
            lambda: unexpected(
                names(api, f"{base}/members?filter=2fa_insecure&per_page=100"),
                pol["allowed_insecure_2fa"],
            ),
        ),
        (
            "custom secret patterns: only allowed_secret_patterns",
            lambda: unexpected(
                secret_patterns(api, base), pol["allowed_secret_patterns"]
            ),
        ),
        (
            "secrets (Actions, Dependabot, Codespaces, Agents): only allowed_secrets",
            lambda: unexpected(
                [
                    n
                    for kind in ("actions", "dependabot")
                    for n in secret_names(api, f"{base}/{kind}/secrets")
                ]
                + (
                    []
                    if RUN["app"]
                    else org_codespaces_secrets(api, f"{base}/codespaces/secrets")
                )
                + (
                    [AGENTS_LEFT_OUT]
                    if agents_off(api, org)
                    else secret_names(api, f"{base}/agents/secrets")
                ),
                pol["allowed_secrets"],
            ),
        ),
        (
            "variables (Actions, Agents): only allowed_variables",
            lambda: unexpected(
                variable_names(api, f"{base}/actions/variables")
                + (
                    [AGENTS_LEFT_OUT]
                    if agents_off(api, org)
                    else variable_names(api, f"{base}/agents/variables")
                ),
                pol["allowed_variables"],
            ),
        ),
        (
            "secrets and variables reaching selected repos: only allowed_secret_repos",
            lambda: unexpected(secret_repos(api, base), pol["allowed_secret_repos"]),
        ),
        (
            "Dependabot private registries: only allowed_private_registries "
            "(Settings → Secrets and variables → Private registries)",
            lambda: unexpected(
                [
                    c["name"]
                    for c in (
                        absent(api, f"{base}/private-registries?per_page=100") or {}
                    ).get("configurations", [])
                ],
                pol["allowed_private_registries"],
            ),
        ),
        (
            "OIDC custom property claims: only allowed_oidc_properties",
            lambda: unexpected(
                [
                    p["custom_property_name"]
                    for p in api(
                        "GET", f"{base}/actions/oidc/customization/properties/repo"
                    )
                    or []
                ],
                pol["allowed_oidc_properties"],
            ),
        ),
    ]
    if RUN["app"]:
        audits += [
            (
                APP_ONLY_TOKENS_LABEL,
                lambda: unexpected(
                    [
                        f"{t['owner']['login']}: {t['token_name']}"
                        for kind in (
                            "personal-access-tokens",
                            "personal-access-token-requests",
                        )
                        for t in paged(api, f"{base}/{kind}?per_page=100")
                    ],
                    pol["allowed_tokens"],
                ),
            )
        ]
    else:
        audits += [
            (
                "packages: only allowed_packages",
                lambda: unallowed_packages(
                    api, base, org, PACKAGE_TYPES, set(pol["allowed_packages"])
                ),
            )
        ]
    audits += [
        (
            "installed GitHub Apps: only the org's own, or in allowed_apps",
            lambda: unexpected(
                [
                    s
                    for s in installed_apps(api, org)
                    if api("GET", f"/apps/{s}")["owner"]["login"] != org
                ],
                pol["allowed_apps"],
            ),
        ),
        (
            "custom property apps: only allowed_property_apps",
            # Reading it needs admin access ("External custom properties for
            # repositories"), which a read-only app can't have.
            terminal_only(
                lambda: unexpected(
                    [
                        i["display_name"]
                        for i in api("GET", f"{base}/properties/installations") or []
                    ],
                    pol["allowed_property_apps"],
                )
            ),
        ),
        (
            "verified and approved domains: only allowed_domains",
            # GitHub refuses this and the next two GraphQL reads to app tokens,
            # even with Administration read.
            terminal_only(
                lambda: unexpected(
                    connection(
                        org_node(api, ORG_DOMAINS_QUERY, org).get("domains"), "domain"
                    ),
                    pol["allowed_domains"],
                )
            ),
        ),
        (
            "IP allow lists: off, or only allowed_ip_entries",
            terminal_only(lambda: ip_allow_list_problems(api, org)),
        ),
        (
            "email notification restriction",
            terminal_only(
                lambda: diff(
                    {"notification_restriction": pol["notification_restriction"]},
                    {
                        "notification_restriction": org_node(
                            api, ORG_NOTIFICATION_QUERY, org
                        ).get("notificationDeliveryRestrictionEnabledSetting")
                        == "ENABLED"
                    },
                )
            ),
        ),
        (
            "SAML single sign-on",
            lambda: diff(
                {"saml": pol["saml"]},
                {
                    "saml": org_node(api, ORG_SAML_QUERY, org).get(
                        "samlIdentityProvider"
                    )
                    is not None
                },
            ),
        ),
        (
            "Copilot Spaces collaborators: only allowed_space_collaborators",
            lambda: unexpected(
                space_collaborators(api, base), pol["allowed_space_collaborators"]
            ),
        ),
    ]
    return audits


def role_holders(api: Api, org: str) -> list[str]:
    """
    role_holders

    Lists everyone and every team assigned an organization role (such as
    security manager), which grants access beyond the base permission.
    Owners hold no role assignment, so none is expected.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        list[str]: ROLE: LOGIN or ROLE: team SLUG for each assignment.
    """
    base = f"/orgs/{org}/organization-roles"
    found = []
    for role in (absent(api, base) or {}).get("roles", []):
        found += [
            f"{role['name']}: {n}"
            for n in names(api, f"{base}/{role['id']}/users?per_page=100")
        ]
        found += [
            f"{role['name']}: team {n}"
            for n in names(api, f"{base}/{role['id']}/teams?per_page=100", "slug")
        ]
    return found


def installed_apps(api: Api, org: str) -> list[str]:
    """
    installed_apps

    Lists the slugs of the GitHub Apps installed on an organization.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        list[str]: App slugs.
    """
    found = api("GET", f"/orgs/{org}/installations?per_page=100") or {}
    return [i["app_slug"] for i in found.get("installations", [])]


def org_preference_audits(api: Api, org: str) -> list[Audit]:
    """
    org_preference_audits

    Lists an org's readable preferences the API can't change.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        list[tuple[str, callable]]: (label, check), as for run_audits.
    """
    pol = policy.POLICY["org"]
    base = f"/orgs/{org}"
    settings: dict[str, Any] = {}

    def current() -> dict[str, Any]:
        if not settings:
            settings.update(api("GET", base))
        return settings

    return [
        (
            "profile (Settings → General)",
            lambda: fields(
                current(), filled=pol["profile_filled"], empty=pol["profile_empty"]
            ),
        ),
        (
            "member privilege preferences (Settings → Member privileges)",
            lambda: diff(pol["privilege_preferences"], current()),
        ),
        (
            "issue types and fields: only allowed_issue_types and allowed_issue_fields",
            lambda: (
                unexpected(
                    [t["name"] for t in api("GET", f"{base}/issue-types") or []],
                    pol["allowed_issue_types"],
                )
                + unexpected(
                    [f["name"] for f in api("GET", f"{base}/issue-fields") or []],
                    pol["allowed_issue_fields"],
                )
            ),
        ),
        (
            "custom properties: only allowed_custom_properties (Settings → "
            "Repository → Custom properties)",
            lambda: unexpected(
                [
                    p["property_name"]
                    for p in api("GET", f"{base}/properties/schema") or []
                ],
                pol["allowed_custom_properties"],
            ),
        ),
        (
            "announcement banner",
            # No GitHub App permission covers the banner (GitHub's "Permissions
            # required for GitHub Apps"), so a read-only app can't read it.
            terminal_only(
                lambda: diff(
                    {"announcement_banner": pol["announcement_banner"]},
                    {
                        "announcement_banner": org_node(api, ORG_BANNER_QUERY, org).get(
                            "announcementBanner"
                        )
                        is not None
                    },
                )
            ),
        ),
    ]


def settle_org(api: Api, org: str, me: str, apply: bool) -> int:
    """
    settle_org

    Checks, or applies, the org's managed settings and preferences, and runs
    its reported checks.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.
        me (str): The token user's login.
        apply (bool): Change settings instead of only checking them.

    Returns:
        int: 0 if everything is in place, 1 otherwise.
    """
    heading(org, "organization")
    section("Managed")

    def check(step: Step) -> list[str]:
        return org_check(api, org, step)

    def change(step: Step) -> list[str]:
        return org_change(api, org, step)

    failed = run_steps(org_plan(org, me), check, change, apply)
    if not me:
        item("skip", f"{MEMBERSHIP_LABEL}: needs your personal account's token too")
    section("Reported")
    failed = run_audits(org_audits(api, org, me)) or failed
    if RUN["app"]:
        item("skip", "packages: checked by the terminal run")
    else:
        item("skip", f"{APP_ONLY_TOKENS_LABEL}: checked by the daily run")
    failed = (
        preferences(
            lambda: (
                run_steps(org_preference_plan(org), check, change, apply)
                | run_audits(org_preference_audits(api, org))
            )
        )
        or failed
    )
    return 1 if failed else 0


def run_org(api: Api, org: str, me: str = "") -> int:
    """
    run_org

    Applies the org-wide settings the API allows, and checks the rest.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.
        me (str): The token user's login.

    Returns:
        int: 0 if everything is applied and in place, 1 otherwise.
    """
    return settle_org(api, org, me, True)


def report_org(api: Api, org: str, me: str = "") -> int:
    """
    report_org

    Read-only: checks the org-wide settings and logs each as passed or
    failed. Changes nothing.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.
        me (str): The token user's login.

    Returns:
        int: 0 if everything matches, 1 otherwise.
    """
    return settle_org(api, org, me, False)
