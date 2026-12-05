"""The test policy, and its values in the shapes the tests compare against.

TEST_POLICY is policy.example.toml with one allowlisted SSH key (so a test can
check that an allowlisted name passes), and the profile and membership the
fake GitHub's passing world has. Importing this module loads it, so
module-level test constants can read it; conftest reloads it for every test.
"""

import tempfile
from pathlib import Path
from typing import Any

import github_settings.policy as policy
from github_settings import orgs

TEST_POLICY = (
    policy.EXAMPLE_PATH.read_text(encoding="utf-8")
    .replace("allowed_ssh_keys = []", 'allowed_ssh_keys = ["octo-key"]', 1)
    .replace("hireable = false", "hireable = true", 1)
    .replace("public_membership = false", "public_membership = true", 1)
)
_DIR = tempfile.TemporaryDirectory()
POLICY_FILE = Path(_DIR.name) / "policy.toml"
POLICY_FILE.write_text(TEST_POLICY, encoding="utf-8")
policy.load(POLICY_FILE)


def POLICY() -> dict[str, Any]:
    """The loaded policy."""
    found: dict[str, Any] = policy.POLICY
    return found


def repo(is_public: bool = True, is_org: bool = False, name: str = "") -> Any:
    """The [repo] values as they apply to a kind of repo."""
    return policy.for_repo(name, is_public, is_org)


def REPO_SETTINGS(is_public: bool = False) -> dict[str, Any]:
    """The merge, branch and feature settings of a personal repo."""
    found: dict[str, Any] = repo(is_public)["settings"]
    return found


def ORG_SETTINGS() -> dict[str, Any]:
    """The org settings the API changes."""
    found: dict[str, Any] = policy.POLICY["org"]["settings"]
    return found


def ORG_PUSH_LINK() -> dict[str, Any]:
    """The org's push protection resource link setting."""
    link = policy.POLICY["org"]["push_protection_custom_link"]
    return {"secret_scanning_push_protection_custom_link_enabled": link}


def CODE_SECURITY_FIELDS() -> dict[str, Any]:
    """The org's code security configuration, as its API fields."""
    found = dict(policy.POLICY["org"]["code_security_configuration"])
    del found["default_for_new_repos"]
    return found


def CODE_SECURITY_DEFAULT_FOR() -> str:
    """Which new repos get the org's code security configuration."""
    found: str = policy.POLICY["org"]["code_security_configuration"][
        "default_for_new_repos"
    ]
    return found


def WORKFLOW_PERMISSIONS() -> dict[str, Any]:
    """The Actions token's permissions."""
    found: dict[str, Any] = repo()["workflow_permissions"]
    return found


def PRIVATE_ACTIONS() -> dict[str, Any]:
    """A personal private repo's Actions permissions."""
    found: dict[str, Any] = repo(False)["actions"]
    return found


def SELECTED_ACTIONS() -> dict[str, Any]:
    """A public repo's Actions permissions."""
    found: dict[str, Any] = repo(True)["actions"]
    return found


def FORK_PR_PRIVATE() -> dict[str, Any]:
    """Fork PR workflows in private repos."""
    found: dict[str, Any] = repo(False)["fork_pr_private"]
    return found


def FORK_PR_APPROVAL() -> dict[str, Any]:
    """Fork PR workflow approval."""
    found: dict[str, Any] = repo(True)["fork_pr_approval"]
    return found


def RETENTION_DAYS() -> int:
    """Actions logs and artifacts retention."""
    days: int = repo()["retention_days"]
    return days


def SPONSORSHIPS() -> dict[str, Any]:
    """The Sponsor button, as its GraphQL field."""
    return {"hasSponsorshipsEnabled": repo()["sponsor_button"]}


def ISSUE_CREATION() -> dict[str, Any]:
    """Who can create issues, as its GraphQL field."""
    return {"issueCreationPolicy": repo()["issue_creation_policy"]}


def DISCUSSIONS() -> dict[str, dict[str, Any]]:
    """Discussions per visibility, as its GraphQL field."""
    return {
        v: {"hasDiscussionsEnabled": repo(v == "public")["discussions"]}
        for v in ("public", "private")
    }


def BUDGET() -> dict[str, Any]:
    """An org budget's amount and stop."""
    found: dict[str, Any] = policy.POLICY["org"]["budget"]
    return found


def BUDGET_NEW() -> dict[str, Any]:
    """A new org budget's other fields."""
    return {
        **orgs.BUDGET_NEW,
        "budget_alerting": policy.POLICY["org"]["budget_alerting"],
    }


def BUDGET_PRODUCTS() -> list[str]:
    """The products that get an org budget."""
    found: list[str] = policy.POLICY["org"]["budget_products"]
    return found


def DEFAULT_CHECKS() -> list[str]:
    """The checks every default-branch ruleset requires."""
    found: list[str] = policy.POLICY["repo"]["required_checks"]
    return found


def ALLOWED_SSH_KEYS() -> list[str]:
    """The allowlisted SSH key titles."""
    found: list[str] = policy.POLICY["account"]["allowed_ssh_keys"]
    return found
