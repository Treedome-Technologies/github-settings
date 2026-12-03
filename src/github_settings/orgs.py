"""
orgs

Organization settings for github-settings: what to apply and the read-only
checks.
"""

from typing import Any
from urllib.parse import quote

from github_settings import policy
from github_settings.github import (
    PACKAGE_TYPES,
    RUN,
    Api,
    ApiError,
    Audit,
    Step,
    absent,
    by_hand,
    diff,
    fields,
    heading,
    item,
    limit_found,
    names,
    paged,
    run_audits,
    secret_names,
    section,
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
DEFAULT_CONFIGURATION_LABEL = "default code security configuration for new repos"

# The org check only the app run can read: GitHub lists fine-grained tokens
# with org access only to GitHub Apps.
APP_ONLY_TOKENS_LABEL = (
    "fine-grained tokens and requests with org access: only allowed_tokens (app run)"
)

# A new budget's fixed fields: org-wide and per product, as product_budgets()
# matches them; the policy gives the amount and alerting.
BUDGET_NEW = {
    "budget_scope": "organization",
    "budget_entity_name": "",
    "budget_type": "ProductPricing",
}

# Browser-only org settings (the policy's [org.manual_settings]) that aren't
# on the Member privileges page, with the page each is on.
ORG_MANUAL_PAGES = {"two_factor_requirement_enabled": "Authentication security"}

# Settings no API can read, as "page → setting" (the policy's [org.by_hand]
# and [org.preferences] keys), in the order of GitHub's org settings sidebar.
ORG_CHECKLIST = (
    "Member privileges → App access requests → who can request apps",
    "Member privileges → GitHub Apps → Allow repository admins to install GitHub "
    "Apps for their repositories",
    "Moderation → Moderators → moderators",
    "Discussions → Enable discussions for this organization",
    "Authentication security → Only allow secure two-factor methods",
    "Advanced Security → Global settings → Copilot Autofix",
    "Third-party access → OAuth application policy → Third-party application "
    "access policy",
    "Third-party access → Personal access tokens → fine-grained tokens",
    "Third-party access → Personal access tokens → maximum lifetime",
    "Third-party access → Personal access tokens → Active tokens and Pending requests",
)
ORG_PREFERENCES = (
    "Member privileges → commit comments",
    "Member privileges → projects base permission",
    "Member privileges → sponsors updates",
    "Repository → General → default labels",
    "Repository → topics",
    "Packages → default package settings",
    "Pages → verified domains",
    "Advanced Security → Global settings → Grouped security updates",
    "Advanced Security → Global settings → Dependabot on Actions runners",
    "Advanced Security → Global settings → Recommend the extended query suite for "
    "repositories enabling default setup",
    "Audit log → display IP addresses",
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


def default_configuration_ok(api: Api, org: str) -> bool:
    """
    default_configuration_ok

    Tells whether the policy's default_security_configuration is the default
    for the new repos it names.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        bool: True if it is the default for those (or all) new repos.
    """
    pol = policy.POLICY["org"]
    defaults = api("GET", f"/orgs/{org}/code-security/configurations/defaults") or []
    return any(
        d.get("configuration", {}).get("name") == pol["default_security_configuration"]
        # "all" covers the wanted repos too.
        and d.get("default_for_new_repos") in (pol["default_configuration_for"], "all")
        for d in defaults
    )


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


def org_plan(org: str, me: str = "") -> list[Step]:
    """
    org_plan

    Lists the org-wide settings to apply, in order. Each one is read back from
    the same path, so the report can compare it.

    Args:
        org (str): Organization login.
        me (str): The token user's login, whose membership is shown or hidden;
            without it (an app run with no personal account) that step is left
            out.

    Returns:
        list[tuple[str, str, str, dict | bool]]: (label, method, path, body);
        TOGGLE turns the membership public (PUT) or private (DELETE).
    """
    pol = policy.POLICY["org"]
    base = f"/orgs/{org}"
    actions = f"{base}/actions/permissions"
    # In the order of GitHub's org pages: Member privileges, People, Billing
    # and licensing, Repository, Actions → General (policy, retention, fork PRs,
    # token), Actions → Runners, Advanced Security. BUDGETS steps match the
    # org's budgets by product (see budget_problems and apply_budgets).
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
            PUSH_LINK_LABEL,
            "PATCH",
            base,
            {
                "secret_scanning_push_protection_custom_link_enabled": pol[
                    "push_protection_custom_link"
                ]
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
                api("PATCH", f"{path}/{quote(str(b['id']), safe='')}", pol["budget"])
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


def org_audits(api: Api, org: str, me: str = "") -> list[Audit]:
    """
    org_audits

    Lists the org's read-only checks: browser-only settings, people without
    secure two-factor authentication, webhooks, and the people, secrets, apps
    and blocks, checked against the allowlists.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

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
    # (Member privileges, Moderation, Repository, Webhooks, Authentication
    # security, Secrets and variables, GitHub Apps).
    manual = [
        (key, (label, lambda key=key, want=want: diff({key: want}, current())))
        for label, key, want in manual_labels()
    ]
    privileges = [entry for key, entry in manual if key not in ORG_MANUAL_PAGES]
    # ORG_MANUAL_PAGES holds the ones on other pages: two-factor, on Authentication
    # security.
    authentication = [entry for key, entry in manual if key in ORG_MANUAL_PAGES]
    audits = [
        (
            "owners: only you and allowed_owners",
            lambda: unexpected(
                names(api, f"{base}/members?role=admin&per_page=100"),
                {me, *pol["allowed_owners"]},
            ),
        ),
        (
            "members: only allowed_members",
            lambda: unexpected(
                names(api, f"{base}/members?role=member&per_page=100"),
                set(pol["allowed_members"]),
            ),
        ),
        (
            "outside collaborators: only allowed_outside_collaborators",
            lambda: unexpected(
                names(api, f"{base}/outside_collaborators?per_page=100"),
                set(pol["allowed_outside_collaborators"]),
            ),
        ),
        (
            "pending invites: only allowed_invites",
            lambda: unexpected(
                [
                    i.get("login") or i.get("email") or "?"
                    for i in paged(api, f"{base}/invitations?per_page=100")
                ],
                set(pol["allowed_invites"]),
            ),
        ),
        (
            "teams: only allowed_teams",
            lambda: unexpected(
                names(api, f"{base}/teams?per_page=100", "slug"),
                set(pol["allowed_teams"]),
            ),
        ),
        (
            "organization roles: only allowed_role_holders (Settings → Organization "
            "roles)",
            lambda: unexpected(
                role_holders(api, org), set(pol["allowed_role_holders"])
            ),
        ),
    ]
    audits += privileges
    audits += [
        (
            "blocked users: only allowed_blocked_users",
            lambda: unexpected(
                names(api, f"{base}/blocks?per_page=100"),
                set(pol["allowed_blocked_users"]),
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
            "org webhooks: only allowed_webhooks",
            lambda: unexpected(
                [
                    h["config"].get("url", h["name"])
                    for h in paged(api, f"{base}/hooks?per_page=100")
                ],
                set(pol["allowed_webhooks"]),
            ),
        ),
    ]
    audits += authentication
    audits += [
        (
            "members without two-factor authentication: only allowed_without_2fa",
            lambda: unexpected(
                names(api, f"{base}/members?filter=2fa_disabled&per_page=100"),
                set(pol["allowed_without_2fa"]),
            ),
        ),
        (
            "members with insecure two-factor methods (text messages): only "
            "allowed_insecure_2fa",
            lambda: unexpected(
                names(api, f"{base}/members?filter=2fa_insecure&per_page=100"),
                set(pol["allowed_insecure_2fa"]),
            ),
        ),
        (
            "secrets (Actions, Dependabot, Codespaces): only allowed_secrets",
            lambda: unexpected(
                secret_names(api, f"{base}/actions/secrets")
                + secret_names(api, f"{base}/dependabot/secrets")
                + secret_names(api, f"{base}/codespaces/secrets"),
                set(pol["allowed_secrets"]),
            ),
        ),
        (
            "Actions variables: only allowed_variables",
            lambda: unexpected(
                variable_names(api, f"{base}/actions/variables"),
                set(pol["allowed_variables"]),
            ),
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
                set(pol["allowed_private_registries"]),
            ),
        ),
        (
            "OIDC subject claim (Settings → Actions → OIDC)",
            lambda: oidc_problems(api, base, pol["oidc_default_subject"]),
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
                    set(pol["allowed_tokens"]),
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
                set(pol["allowed_apps"]),
            ),
        ),
    ]
    return audits


def oidc_problems(api: Api, base: str, default: bool) -> list[str]:
    """
    oidc_problems

    Compares the org's OIDC subject claim with the policy: GitHub's default
    (no custom template, a 404) or a custom one.

    Args:
        api (callable): The API function from make_api.
        base (str): /orgs/ORG.
        default (bool): Whether GitHub's default is wanted.

    Returns:
        list[str]: What differs, with any custom template's claim keys.
    """
    custom = absent(api, f"{base}/actions/oidc/customization/sub")
    if (custom is None) == default:
        return []
    keys = (custom or {}).get("include_claim_keys")
    return [f"use_default: want {default!r}, have {custom is None!r} ({keys})"]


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


def org_rest(api: Api, org: str, me: str = "") -> bool:
    """
    org_rest

    Logs an org's Reported, By hand and Preferences sections.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        bool: True if a reported check failed.
    """
    section("Reported")
    failed = run_audits(org_audits(api, org, me))
    if RUN["app"]:
        item("skip", "packages: checked by the terminal run")
    else:
        item("skip", f"{APP_ONLY_TOKENS_LABEL}: checked by the daily run")
    pol = policy.POLICY["org"]
    return (
        by_hand(
            [(k, pol["by_hand"][k]) for k in ORG_CHECKLIST],
            [(k, pol["preferences"][k]) for k in ORG_PREFERENCES],
            org_preference_audits(api, org),
        )
        or failed
    )


def org_preference_audits(api: Api, org: str) -> list[Audit]:
    """
    org_preference_audits

    Lists an org's readable preferences, from GET /orgs.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        list[tuple[str, callable]]: (label, check), as for run_audits.
    """
    pol = policy.POLICY["org"]
    settings: dict[str, Any] = {}

    def current() -> dict[str, Any]:
        if not settings:
            settings.update(api("GET", f"/orgs/{org}"))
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
            "custom properties: only allowed_custom_properties (Settings → "
            "Repository → Custom properties)",
            lambda: unexpected(
                [
                    p["property_name"]
                    for p in api("GET", f"/orgs/{org}/properties/schema") or []
                ],
                set(pol["allowed_custom_properties"]),
            ),
        ),
    ]


def run_org(api: Api, org: str, me: str = "") -> int:
    """
    run_org

    Applies the org-wide settings the API allows, makes the policy's code
    security configuration the default for new repos, and flags the
    browser-only settings that still need changing by hand.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        int: 0 if everything is applied and nothing is left by hand, 1 otherwise.
    """
    base = f"/orgs/{org}"
    heading(org, "organization")
    section("Managed")
    failed = False
    for label, method, path, body in org_plan(org, me):
        try:
            if method == "BUDGETS":
                errors = apply_budgets(api, path)
            elif method == "TOGGLE":
                api("PUT" if body else "DELETE", path)
                errors = []
            else:
                api(method, path, body)
                errors = []
        except ApiError as err:
            errors = [str(err)]
        if errors:
            item("fail", f"{label}: not applied", errors)
            failed = True
        else:
            item("pass", f"{label}: applied")
    label = DEFAULT_CONFIGURATION_LABEL
    pol = policy.POLICY["org"]
    try:
        configs = api("GET", f"{base}/code-security/configurations") or []
        wanted = pol["default_security_configuration"]
        match = next((c for c in configs if c.get("name") == wanted), None)
        if not match:
            raise ApiError(404, f"no configuration named {wanted!r}")
        api(
            "PUT",
            f"{base}/code-security/configurations/{match['id']}/defaults",
            {"default_for_new_repos": pol["default_configuration_for"]},
        )
        item("pass", f"{label}: applied")
    except ApiError as err:
        item("fail", f"{label}: not applied", [str(err)])
        failed = True
    failed = org_rest(api, org, me) or failed
    return 1 if failed else 0


def report_org(api: Api, org: str, me: str = "") -> int:
    """
    report_org

    Read-only: checks the org-wide settings and logs each as passed or
    failed. Changes nothing.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        int: 0 if everything matches, 1 otherwise.
    """
    heading(org, "organization")
    section("Managed")
    failed = False
    for label, method, path, body in org_plan(org, me):
        try:
            if method == "BUDGETS":
                found = budget_problems(api, path)
            elif method == "TOGGLE":
                found = diff({"public": body}, {"public": is_public_member(api, path)})
            else:
                found = diff(body, current := api("GET", path))
                if (
                    label == PUSH_LINK_LABEL
                    and not policy.POLICY["org"]["push_protection_custom_link"]
                    and (
                        left := fields(
                            current,
                            empty=["secret_scanning_push_protection_custom_link"],
                        )
                    )
                ):
                    # --apply turns the link off but can't clear its URL.
                    found += [*left, f"clear it by hand: Settings → {PUSH_LINK_PAGE}"]
        except ApiError as err:
            found = [f"can't read ({err})"]
        item("fail" if found else "pass", label, found)
        failed = failed or bool(found)
    if not me:
        item("skip", f"{MEMBERSHIP_LABEL}: needs your personal account's token too")
    label = DEFAULT_CONFIGURATION_LABEL
    try:
        found = [] if default_configuration_ok(api, org) else ["not the default"]
    except ApiError as err:
        found = [f"can't read ({err})"]
    item("fail" if found else "pass", label, found)
    failed = failed or bool(found)
    failed = org_rest(api, org, me) or failed
    return 1 if failed else 0
