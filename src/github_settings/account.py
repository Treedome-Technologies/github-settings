"""
account

Personal account checks for github-settings.
"""

from collections.abc import Iterable
from typing import Any

from github_settings import policy
from github_settings.github import (
    PACKAGE_TYPES,
    Api,
    Audit,
    absent,
    by_hand,
    diff,
    fields,
    heading,
    limit_found,
    names,
    paged,
    run_audits,
    section,
    unallowed_packages,
    unexpected,
)

######################################################################################
#                                      Globals                                       #
######################################################################################

# Settings no API can read, as "page → setting" (the policy's
# [account.by_hand] and [account.preferences] keys), in the order of GitHub's
# settings sidebar.
PERSONAL_CHECKLIST = (
    "Public profile → Include private contributions on my profile",
    "Public profile → Make profile private and hide activity",
    "Notifications → Dependabot alerts",
    "Billing and licensing → Budgets and alerts → every budget (Actions, Packages, "
    "Codespaces, Copilot)",
    "Emails → Block command line pushes that expose my email",
    "Emails → backup email address",
    "Password and authentication → two-factor methods",
    "Sessions → web and GitHub Mobile sessions",
    "SSH and GPG keys → Vigilant mode",
    "Moderation → Blocked users → blocked users",
    "Repositories → default branch name",
    "Codespaces → GPG verification",
    "Codespaces → Trusted repositories",
    "Codespaces → secrets",
    "Copilot → Suggestions matching public code",
    "Copilot → Allow GitHub to use my data for AI model training",
    "Copilot → Copilot access to Bing",
    "Copilot → Cloud agent → Repository access",
    "Copilot → Cloud agent → Partner agents",
    "Code security → enable for new repositories (dependency graph, Dependabot "
    "alerts and security updates)",
    "Code security → Push protection for yourself",
    "Code security → private vulnerability reporting for new public repositories",
    "Applications → installed and authorized GitHub Apps and OAuth apps",
    "Security log → recent events",
    "Developer settings → personal access tokens",
    "Developer settings → GitHub Apps and OAuth Apps you own",
    "Your gists → secret gists",
)
PERSONAL_PREFERENCES = (
    "Public profile → pronouns, status, achievements",
    "Appearance → theme, tab size, contrast",
    "Accessibility → link underlines, hovercards, character keys, command palette, "
    "autoplay",
    "Notifications → watching, participating, Actions and email preferences",
    "Codespaces → region, idle timeout, editor, retention, dotfiles",
    "Saved replies → replies",
    "Scheduled reminders → reminders",
    "Feature preview → previews",
)

######################################################################################
#                                Functions / Classes                                 #
######################################################################################


def personal_audits(
    api: Api, user: dict[str, Any], orgs: Iterable[str] = ()
) -> list[Audit]:
    """
    personal_audits

    Lists the personal account's read-only checks: two-factor authentication,
    the private email setting, and the keys, orgs, blocks and limits,
    checked against the allowlists.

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

    # In the order of GitHub's settings sidebar: Emails, Password and
    # authentication, SSH and GPG keys, Organizations, Moderation.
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
        ("two-factor authentication", two_factor),
        (
            "SSH authentication keys: only allowed_ssh_keys",
            lambda: unexpected(
                names(api, "/user/keys?per_page=100", "title"),
                set(pol["allowed_ssh_keys"]),
            ),
        ),
        (
            "SSH signing keys: only allowed_signing_keys",
            lambda: unexpected(
                names(api, "/user/ssh_signing_keys?per_page=100", "title"),
                set(pol["allowed_signing_keys"]),
            ),
        ),
        (
            "GPG keys: only allowed_gpg_keys",
            lambda: unexpected(
                names(api, "/user/gpg_keys?per_page=100", "key_id"),
                set(pol["allowed_gpg_keys"]),
            ),
        ),
        (
            "organization memberships: only orgs you administer and "
            "allowed_org_memberships",
            lambda: unexpected(
                [
                    m["organization"]["login"]
                    for m in paged(
                        api, "/user/memberships/orgs?state=active&per_page=100"
                    )
                    if m["organization"]["login"] not in orgs
                ],
                set(pol["allowed_org_memberships"]),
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
    ]


def personal_account(api: Api, user: dict[str, Any], orgs: list[str]) -> int:
    """
    personal_account

    Checks what the token can read about your personal account, then lists
    the settings to confirm by hand and your preferences.

    Args:
        api (callable): The API function from make_api.
        user (dict): The GET /user response.
        orgs (list[str]): The organizations the user administers.

    Returns:
        int: 1 if a reported check failed, 0 otherwise.
    """
    heading(user.get("login", "your account"), "personal account")
    section("Reported")
    failed = run_audits(personal_audits(api, user, orgs))
    pol = policy.POLICY["account"]
    failed = (
        by_hand(
            [(k, pol["by_hand"][k]) for k in PERSONAL_CHECKLIST],
            [(k, pol["preferences"][k]) for k in PERSONAL_PREFERENCES],
            personal_preference_audits(api, user, orgs),
        )
        or failed
    )
    return 1 if failed else 0


def personal_preference_audits(
    api: Api, user: dict[str, Any], orgs: Iterable[str] = ()
) -> list[Audit]:
    """
    personal_preference_audits

    Lists your account's readable preferences: the profile fields.

    Args:
        api (callable): The API function from make_api.
        user (dict): The GET /user response.
        orgs (iterable[str]): The organizations the user administers.

    Returns:
        list[tuple[str, callable]]: (label, check), as for run_audits.
    """
    pol = policy.POLICY["account"]
    return [
        (
            "profile (Settings → Public profile)",
            lambda: fields(
                user,
                equal=pol["profile_equal"],
                filled=pol["profile_filled"],
                empty=pol["profile_empty"],
            ),
        ),
    ]
