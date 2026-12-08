"""
account

Personal account checks for github-settings.
"""

from collections.abc import Iterable
from typing import Any

from github_settings import policy
from github_settings.github import (
    PACKAGE_TYPES,
    PREFERENCES_OFF,
    USER_PINNED_QUERY,
    USER_PROFILE_QUERY,
    USER_SAVED_REPLIES_QUERY,
    Api,
    Audit,
    absent,
    connection,
    diff,
    fields,
    graphql_node,
    heading,
    item,
    limit_found,
    names,
    paged,
    preferences,
    run_audits,
    secret_names,
    section,
    space_collaborators,
    unallowed_packages,
    unexpected,
)

######################################################################################
#                                      Globals                                       #
######################################################################################

PROFILE_LABEL = "profile (Settings → Public profile)"

# Why the app run checks no account setting: an app's installation token
# can't read them, and a user token that could would hold the owner's account
# in CI (REQ-021).
APP_SKIP = "checked by the terminal run (app tokens can't read account settings)"

######################################################################################
#                                Functions / Classes                                 #
######################################################################################


def personal_audits(
    api: Api, user: dict[str, Any], orgs: Iterable[str] = ()
) -> list[Audit]:
    """
    personal_audits

    Lists the personal account's read-only checks: two-factor authentication,
    the email settings, and the keys, orgs, invitations, blocks, limits,
    secrets, packages and gists, checked against the allowlists.

    Args:
        api (callable): The API function from make_api.
        user (dict): The GET /user response.
        orgs (iterable[str]): The organizations the user administers.

    Returns:
        list[tuple[str, callable]]: (label, check), as for run_audits.
    """

    pol = policy.POLICY["account"]

    def two_factor() -> list[str]:
        if user.get("two_factor_authentication") is None:
            return ["this token can't see it"]
        want = {"two_factor_authentication": pol["two_factor_authentication"]}
        return diff(want, user)

    def memberships() -> list[str]:
        return [
            m["organization"]["login"]
            for state in ("active", "pending")
            for m in paged(api, f"/user/memberships/orgs?state={state}&per_page=100")
            if m["organization"]["login"] not in orgs
        ]

    # In the order of GitHub's settings sidebar: Emails, Password and
    # authentication, SSH and GPG keys, Organizations, Moderation, Codespaces,
    # Packages, then your gists.
    return [
        (
            "primary email visibility (Settings → Emails → Keep my email "
            "addresses private)",
            lambda: [
                f"{e['email']}: want {pol['email_visibility']!r}, have "
                f"{e.get('visibility')!r}"
                for e in api("GET", "/user/emails") or []
                if e.get("primary") and e.get("visibility") != pol["email_visibility"]
            ],
        ),
        (
            "public email addresses: only allowed_public_emails",
            lambda: unexpected(
                names(api, "/user/public_emails?per_page=100", "email"),
                pol["allowed_public_emails"],
            ),
        ),
        (
            "notification email: only allowed_notification_emails",
            lambda: unexpected(
                [e for e in [user.get("notification_email")] if e],
                pol["allowed_notification_emails"],
            ),
        ),
        ("two-factor authentication", two_factor),
        (
            "SSH authentication keys: only allowed_ssh_keys",
            lambda: unexpected(
                names(api, "/user/keys?per_page=100", "title"),
                pol["allowed_ssh_keys"],
            ),
        ),
        (
            "SSH signing keys: only allowed_signing_keys",
            lambda: unexpected(
                names(api, "/user/ssh_signing_keys?per_page=100", "title"),
                pol["allowed_signing_keys"],
            ),
        ),
        (
            "GPG keys: only allowed_gpg_keys",
            lambda: unexpected(
                names(api, "/user/gpg_keys?per_page=100", "key_id"),
                pol["allowed_gpg_keys"],
            ),
        ),
        (
            "organization memberships and invitations: only orgs you administer "
            "and allowed_org_memberships",
            lambda: unexpected(memberships(), pol["allowed_org_memberships"]),
        ),
        (
            "repo invitations: only allowed_repo_invitations",
            lambda: unexpected(
                [
                    i["repository"]["full_name"]
                    for i in paged(api, "/user/repository_invitations?per_page=100")
                ],
                pol["allowed_repo_invitations"],
            ),
        ),
        (
            "blocked users: only allowed_blocked_users",
            lambda: unexpected(
                names(api, "/user/blocks?per_page=100"), pol["allowed_blocked_users"]
            ),
        ),
        (
            "temporary interaction limits: only allowed_interaction_limits",
            lambda: limit_found(
                absent(api, "/user/interaction-limits"),
                pol["allowed_interaction_limits"],
            ),
        ),
        (
            "Codespaces secrets: only allowed_codespaces_secrets",
            lambda: unexpected(
                secret_names(api, "/user/codespaces/secrets"),
                pol["allowed_codespaces_secrets"],
            ),
        ),
        (
            "Copilot Spaces collaborators: only allowed_space_collaborators",
            lambda: unexpected(
                space_collaborators(api, f"/users/{user.get('login')}"),
                pol["allowed_space_collaborators"],
            ),
        ),
        (
            "packages: only allowed_packages",
            lambda: unallowed_packages(
                api,
                "/user",
                user.get("login", ""),
                PACKAGE_TYPES,
                set(pol["allowed_packages"]),
            ),
        ),
        (
            "public gists: only allowed_public_gists",
            lambda: [
                f"{g['id']}: {g.get('description') or '(no description)'}"
                for g in paged(api, f"/users/{user.get('login')}/gists?per_page=100")
                if g["id"] not in pol["allowed_public_gists"]
            ],
        ),
        (
            "secret gists: only allowed_secret_gists",
            lambda: [
                f"{g['id']}: {g.get('description') or '(no description)'}"
                for g in paged(api, "/gists?per_page=100")
                if not g.get("public") and g["id"] not in pol["allowed_secret_gists"]
            ],
        ),
    ]


def personal_preference_audits(
    api: Api, user: dict[str, Any], orgs: Iterable[str] = ()
) -> list[Audit]:
    """
    personal_preference_audits

    Lists your account's readable preferences: the profile, pronouns and
    status, pinned items, social accounts, saved replies, and issue types and
    fields.

    Args:
        api (callable): The API function from make_api.
        user (dict): The GET /user response.
        orgs (iterable[str]): The organizations the user administers.

    Returns:
        list[tuple[str, callable]]: (label, check), as for run_audits.
    """
    pol = policy.POLICY["account"]

    def viewer(document: str) -> dict[str, Any]:
        return graphql_node(api, document, {}, "viewer")

    def pronouns_status() -> list[str]:
        found = viewer(USER_PROFILE_QUERY)
        current = {
            "pronouns": found.get("pronouns") or "",
            "status": (found.get("status") or {}).get("message") or "",
        }
        return diff({"pronouns": pol["pronouns"], "status": pol["status"]}, current)

    return [
        (
            PROFILE_LABEL,
            lambda: fields(
                user,
                equal=pol["profile_equal"],
                filled=pol["profile_filled"],
                empty=pol["profile_empty"],
            ),
        ),
        ("pronouns and status", pronouns_status),
        (
            "pinned items: only allowed_pinned_items",
            lambda: unexpected(
                connection(
                    viewer(USER_PINNED_QUERY).get("pinnedItems"),
                    "nameWithOwner",
                    "name",
                ),
                pol["allowed_pinned_items"],
            ),
        ),
        (
            "social accounts: only allowed_social_accounts",
            lambda: unexpected(
                names(api, "/user/social_accounts?per_page=100", "url"),
                pol["allowed_social_accounts"],
            ),
        ),
        (
            "saved replies: only allowed_saved_replies",
            lambda: unexpected(
                connection(
                    viewer(USER_SAVED_REPLIES_QUERY).get("savedReplies"), "title"
                ),
                pol["allowed_saved_replies"],
            ),
        ),
        (
            "issue types and fields: only allowed_issue_types and allowed_issue_fields",
            lambda: (
                unexpected(
                    [t["name"] for t in api("GET", "/user/issue-types") or []],
                    pol["allowed_issue_types"],
                )
                + unexpected(
                    [f["name"] for f in api("GET", "/user/issue-fields") or []],
                    pol["allowed_issue_fields"],
                )
            ),
        ),
    ]


def apply_profile(api: Api, user: dict[str, Any]) -> list[str]:
    """
    apply_profile

    Sets the profile fields the policy gives exact values for (PATCH /user),
    then compares the profile: the API can't fill a field without a value.

    Args:
        api (callable): The API function from make_api.
        user (dict): The GET /user response.

    Returns:
        list[str]: What's still wrong.
    """
    pol = policy.POLICY["account"]
    if diff(pol["profile_equal"], user):
        user = api("PATCH", "/user", pol["profile_equal"]) or user
    return fields(
        user,
        equal=pol["profile_equal"],
        filled=pol["profile_filled"],
        empty=pol["profile_empty"],
    )


def personal_account(
    api: Api, user: dict[str, Any], orgs: list[str], apply: bool = False
) -> int:
    """
    personal_account

    Checks what the token can read about your personal account, then your
    preferences; with apply, sets the profile fields the API can change.

    Args:
        api (callable): The API function from make_api.
        user (dict): The GET /user response.
        orgs (list[str]): The organizations the user administers.
        apply (bool): Change the profile instead of only checking it.

    Returns:
        int: 1 if a check failed, 0 otherwise.
    """
    heading(user.get("login", "your account"), "personal account")
    section("Reported")
    failed = run_audits(personal_audits(api, user, orgs))
    audits = personal_preference_audits(api, user, orgs)
    if apply:
        audits = [
            (label, lambda: apply_profile(api, user))
            if label == PROFILE_LABEL
            else (label, check)
            for label, check in audits
        ]
    failed = preferences(lambda: run_audits(audits)) or failed
    return 1 if failed else 0


def app_account(owner: str) -> None:
    """
    app_account

    Logs the personal account in the app run: a skip line naming each check,
    since app tokens can't read account settings (REQ-021).

    Args:
        owner (str): The account's login.
    """

    def no_api(*args: Any) -> Any:  # pragma: no cover - labels never call it
        raise AssertionError("no API call expected")

    heading(owner, "personal account")
    section("Reported")
    for label, _ in personal_audits(no_api, {}):
        item("skip", f"{label}: {APP_SKIP}")
    section("Preferences")
    if not policy.POLICY["check_preferences"]:
        item("skip", PREFERENCES_OFF)
        return
    for label, _ in personal_preference_audits(no_api, {}):
        item("skip", f"{label}: {APP_SKIP}")
