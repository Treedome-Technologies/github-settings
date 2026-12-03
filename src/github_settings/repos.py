"""
repos

Repository settings for github-settings: what to apply, the rulesets, and
the read-only checks. Wanted values come from the policy's [repo] table as it
applies to each repo (policy.for_repo).
"""

import base64
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import quote

from github_settings import policy
from github_settings.github import (
    RUN,
    Api,
    ApiError,
    Audit,
    Step,
    absent,
    by_hand,
    diff,
    fields,
    graphql,
    heading,
    item,
    limit_found,
    names,
    paged,
    run_audits,
    secret_names,
    section,
    unexpected,
    variable_names,
)

######################################################################################
#                                      Globals                                       #
######################################################################################

# Settings endpoints that answer 404 when the feature is off, instead of {"enabled":
# false}.
ENABLE_BY_PRESENCE = {"/vulnerability-alerts", "/immutable-releases"}

APP_UNREADABLE_LABEL = (
    "merge settings and ruleset bypass lists: checked by the terminal run "
    "(reading them needs write access)"
)
ARCHIVED_LABEL = "archived: checked only (GitHub refuses changes to archived repos)"

# Steps whose wanted value is worked out from the repo (its CI jobs and its
# languages); if that read fails, only the step fails.
RULESET_STEP = "ruleset on default branch"
CODEQL_STEP = "CodeQL default setup"

# The two rulesets this tool manages, matched by name.
RULESET_NAME = "default-branch"
TAG_RULESET_NAME = "tags"

# App ID of GitHub Actions: required checks only count when Actions reports them,
# so another app can't post a fake passing status under the same name.
ACTIONS_APP_ID = 15368

# GitHub's language names (GET /repos/OWNER/REPO/languages) -> CodeQL default-setup
# languages. Default setup adds languages on its own but doesn't drop them, so
# the tool sets the list from the repo's code; "actions" is always on, since
# every repo can have workflows.
CODEQL_LANGUAGES = {
    "C": "c-cpp",
    "C++": "c-cpp",
    "C#": "csharp",
    "Go": "go",
    "Java": "java-kotlin",
    "Kotlin": "java-kotlin",
    "JavaScript": "javascript-typescript",
    "TypeScript": "javascript-typescript",
    "Python": "python",
    "Ruby": "ruby",
    "Swift": "swift",
}

# repo.settings fields GitHub shows only with contents:write ("To view
# merge-related settings, you must have the contents:read and contents:write
# permissions", Get a repository): the read-only app run leaves them to the
# terminal run, as it does ruleset bypass lists ("only returned if the user
# making the API request has write access to the ruleset").
APP_UNREADABLE_REPO_SETTINGS = (
    "allow_squash_merge",
    "allow_merge_commit",
    "allow_rebase_merge",
    "squash_merge_commit_title",
    "squash_merge_commit_message",
    "delete_branch_on_merge",
    "allow_update_branch",
    "allow_auto_merge",
)

# Settings no API can read, as "page → setting" (the policy's [repo.by_hand]
# and [repo.preferences] keys) and the repos each exists in: "all", "public"
# or "private". In the order of GitHub's settings sidebar, then of the page.
REPO_CHECKLIST = (
    (
        "General → Pushes → Limit how many branches and tags can be updated in a "
        "single push",
        "all",
    ),
    ("General → Archives → Include Git LFS objects in archives", "all"),
    (
        "Moderation options → Code review limits → Limit to users explicitly "
        "granted read or higher access",
        "public",
    ),
    ("Moderation options → Reported content → accept content reports from", "public"),
    ("Copilot → Code review → Allow Copilot to approve pull requests", "all"),
    (
        "Copilot → Code review → Allow Copilot approvals to count toward merge "
        "requirements",
        "all",
    ),
    (
        "Copilot → Code review → Block reviews requested with an external Copilot "
        "license",
        "all",
    ),
    ("Advanced Security → Code scanning → Copilot Autofix", "public"),
    ("Email notifications → push notification addresses", "all"),
)
REPO_PREFERENCES = (
    ("General → Social preview", "public"),
    ("General → Features → Preserve this repository", "all"),
    ("General → Issues → Auto-close issues with merged linked pull requests", "all"),
    ("Codespaces → prebuilds", "all"),
    (
        "Advanced Security → Private vulnerability reporting → Require a CWE "
        "assignment, rate limits",
        "public",
    ),
    ("Advanced Security → Automatic dependency submission", "all"),
    ("Advanced Security → Dependabot rules", "all"),
    ("Advanced Security → Grouped security updates", "all"),
)

WORKFLOWS_LABEL = (
    "workflows call only shared workflows and allowed_workflow_actions; "
    "ci_workflow calls ci_calls"
)

# Fixed GraphQL documents for the repo settings the REST API can't read or
# change; every value goes in the variables, never into the text.
REPO_QUERY = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) { issueCreationPolicy hasSponsorshipsEnabled }
}
"""
REPO_MUTATION = """
mutation($input: UpdateRepositoryInput!) {
  updateRepository(input: $input) { repository { id } }
}
"""

# A workflow line's `uses:` target.
USES = re.compile(r"""^\s*(?:-\s*)?uses:\s*['"]?([^'"\s#]+)""", re.MULTILINE)

######################################################################################
#                                Functions / Classes                                 #
######################################################################################


def kind(info: dict[str, Any]) -> tuple[bool, bool]:
    """
    kind

    Tells a repo's visibility and owner type from its GET /repos answer.

    Args:
        info (dict): The repo's GET /repos response.

    Returns:
        tuple[bool, bool]: (is_public, is_org).
    """
    return (
        info.get("visibility") == "public",
        info.get("owner", {}).get("type") == "Organization",
    )


def bypass_actors(values: dict[str, Any]) -> list[dict[str, Any]]:
    """
    bypass_actors

    Turns the policy's ruleset_bypass_actors ("ACTOR_TYPE:ACTOR_ID:BYPASS_MODE",
    the ID empty where GitHub takes none) into a ruleset's bypass_actors.

    Args:
        values (dict): The repo's policy values.

    Returns:
        list[dict]: actor_id, actor_type and bypass_mode for each.
    """
    found = []
    for entry in values["ruleset_bypass_actors"]:
        actor_type, actor_id, mode = entry.split(":")
        found.append(
            {
                "actor_id": int(actor_id) if actor_id else None,
                "actor_type": actor_type,
                "bypass_mode": mode,
            }
        )
    return found


def ruleset_body(
    checks: list[str], approvals: int, values: dict[str, Any] | None = None
) -> dict[str, Any]:
    """
    ruleset_body

    Builds the ruleset for the default branch: the policy's branch rules, a
    pull request rule, required status checks and the code scanning gate.

    Args:
        checks (list[str]): Status check names that must pass.
        approvals (int): Required approving reviews.
        values (dict | None): The repo's policy values; [repo] when None.

    Returns:
        dict: The ruleset request body.
    """
    pol = values or policy.POLICY["repo"]
    return {
        "name": RULESET_NAME,
        "target": "branch",
        "enforcement": pol["ruleset_enforcement"],
        "bypass_actors": bypass_actors(pol),
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "rules": [
            *({"type": rule} for rule in pol["branch_rules"]),
            {
                "type": "pull_request",
                "parameters": dict(
                    pol["pull_request_rule"], required_approving_review_count=approvals
                ),
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": pol["strict_status_checks"],
                    "required_status_checks": [
                        {"context": c, "integration_id": ACTIONS_APP_ID} for c in checks
                    ],
                },
            },
            {
                "type": "code_scanning",
                "parameters": {"code_scanning_tools": [pol["code_scanning_gate"]]},
            },
        ],
    }


def tag_ruleset_body(values: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    tag_ruleset_body

    Builds the ruleset for tags from the policy's tag rules.

    Args:
        values (dict | None): The repo's policy values; [repo] when None.

    Returns:
        dict: The ruleset request body.
    """
    pol = values or policy.POLICY["repo"]
    return {
        "name": TAG_RULESET_NAME,
        "target": "tag",
        "enforcement": pol["ruleset_enforcement"],
        "bypass_actors": bypass_actors(pol),
        "conditions": {"ref_name": {"include": ["~ALL"], "exclude": []}},
        # No parameters: update_allows_fetch_and_merge defaults to false, and
        # GitHub drops it from the ruleset when it's false.
        "rules": [{"type": rule} for rule in pol["tag_rules"]],
    }


def plan(
    owner: str,
    is_public: bool,
    is_org: bool,
    checks: list[str],
    approvals: int,
    repo: str = "",
    me: str = "",
    languages: Iterable[str] = ("actions",),
) -> list[Step]:
    """
    plan

    Lists the settings to apply, in order. Features GitHub Free offers only on
    public repos are left out for private repos, and an org's private repos
    get their Actions policy from the org.

    Args:
        owner (str): The repo owner (user or org).
        is_public (bool): Whether the repo is public.
        is_org (bool): Whether an organization owns the repo.
        checks (list[str]): Required status check names.
        approvals (int): Required approving reviews.
        repo (str): OWNER/REPO, for its [repos."OWNER/REPO"] policy table.
        me (str): The token user's login, for "{me}" in allowed action sources.
        languages (list[str]): CodeQL languages for default setup.

    Returns:
        list[tuple[str, str, str, dict | None]]: (label, method, path, body);
        paths are relative to /repos/OWNER/REPO. TOGGLE steps turn a feature
        on (PUT) or off (DELETE), their body being whether it's on; a SKIP
        step only prints a skip line, its body saying why.
    """
    pol = policy.for_repo(repo, is_public, is_org)
    repo_body = dict(pol["settings"])
    if is_public:
        repo_body["security_and_analysis"] = pol["security_and_analysis"]
    sources = pol["allowed_action_sources"]
    patterns = {
        p.replace("{owner}", owner).replace("{me}", me or owner)
        for p in sources["patterns_allowed"]
    }
    selected = pol["actions"]["allowed_actions"] == "selected"
    # In the order of GitHub's repo settings pages (General, Actions, Advanced
    # Security), except that the rulesets come last: the branch ruleset's CodeQL
    # gate needs CodeQL set up first. Other dependencies kept: the Actions policy
    # before its allowed sources, Dependabot alerts before security updates. Each
    # entry is (applies, step); GRAPHQL steps change the fields of their body
    # through GitHub's GraphQL API (see check_step and apply_step).
    candidates = [
        (True, ("merge, branch and feature settings", "PATCH", "", repo_body)),
        # Its own step, so a rejection can't block the settings above.
        (
            is_public and not is_org,
            ("who can open pull requests", "PATCH", "", pol["pull_requests"]),
        ),
        (
            is_public,
            (
                "who can create issues",
                "GRAPHQL",
                "",
                {"issueCreationPolicy": pol["issue_creation_policy"]},
            ),
        ),
        (
            True,
            (
                "Sponsor button",
                "GRAPHQL",
                "",
                {"hasSponsorshipsEnabled": pol["sponsor_button"]},
            ),
        ),
        (
            True,
            (
                "Discussions",
                "GRAPHQL",
                "",
                {"hasDiscussionsEnabled": pol["discussions"]},
            ),
        ),
        # An org enforces it for all its repos, and GitHub refuses the repo request
        # then.
        (
            not is_org,
            (
                "release immutability",
                "TOGGLE",
                "/immutable-releases",
                pol["release_immutability"],
            ),
        ),
        (
            is_public or not is_org,
            ("Actions permissions", "PUT", "/actions/permissions", pol["actions"]),
        ),
        (
            is_public,
            (
                "allowed action sources",
                "PUT",
                "/actions/permissions/selected-actions",
                {
                    "github_owned_allowed": sources["github_owned_allowed"],
                    "verified_allowed": sources["verified_allowed"],
                    "patterns_allowed": sorted(patterns),
                },
            )
            if selected
            else (
                "allowed action sources",
                "SKIP",
                "",
                'used only when actions.allowed_actions is "selected"',
            ),
        ),
        (
            True,
            (
                "Actions logs and artifacts retention",
                "PUT",
                "/actions/permissions/artifact-and-log-retention",
                {"days": pol["retention_days"]},
            ),
        ),
        (
            is_public,
            (
                "fork PR workflow approval",
                "PUT",
                "/actions/permissions/fork-pr-contributor-approval",
                pol["fork_pr_approval"],
            ),
        ),
        (
            not is_public and not is_org,
            (
                "fork PR workflows in private repos",
                "PUT",
                "/actions/permissions/fork-pr-workflows-private-repos",
                pol["fork_pr_private"],
            ),
        ),
        (
            True,
            (
                "Actions token permissions",
                "PUT",
                "/actions/permissions/workflow",
                pol["workflow_permissions"],
            ),
        ),
        (
            is_public,
            (
                "private vulnerability reporting",
                "TOGGLE",
                "/private-vulnerability-reporting",
                pol["private_vulnerability_reporting"],
            ),
        ),
        (
            True,
            (
                "Dependabot alerts",
                "TOGGLE",
                "/vulnerability-alerts",
                pol["dependabot_alerts"],
            ),
        ),
        (
            True,
            (
                "Dependabot security updates",
                "TOGGLE",
                "/automated-security-fixes",
                pol["dependabot_security_updates"],
            ),
        ),
        (
            is_public,
            (
                CODEQL_STEP,
                "PATCH",
                "/code-scanning/default-setup",
                dict(pol["codeql_setup"], languages=sorted(languages)),
            ),
        ),
        (
            is_public,
            (
                RULESET_STEP,
                "RULESET",
                "/rulesets",
                ruleset_body(checks, approvals, pol),
            ),
        ),
        (
            is_public,
            ("ruleset on tags", "RULESET", "/rulesets", tag_ruleset_body(pol)),
        ),
    ]
    return [step for applies, step in candidates if applies]


def apply_ruleset(api: Api, base: str, body: dict[str, Any]) -> None:
    """
    apply_ruleset

    Creates the ruleset, or updates it in place if one with the same name exists.

    Args:
        api (callable): The API function from make_api.
        base (str): /repos/OWNER/REPO.
        body (dict): The ruleset body.
    """
    existing = api("GET", f"{base}/rulesets") or []
    match = next((r for r in existing if r.get("name") == body["name"]), None)
    if match:
        api("PUT", f"{base}/rulesets/{match['id']}", body)
    else:
        api("POST", f"{base}/rulesets", body)


def find_ruleset(api: Api, base: str, name: str = RULESET_NAME) -> Any:
    """
    find_ruleset

    Reads the repo's ruleset with the given name, with its rules.

    Args:
        api (callable): The API function from make_api.
        base (str): /repos/OWNER/REPO.
        name (str): The ruleset name.

    Returns:
        dict | None: The ruleset, or None if the repo has none by that name.
    """
    existing = api("GET", f"{base}/rulesets") or []
    match = next((r for r in existing if r.get("name") == name), None)
    return api("GET", f"{base}/rulesets/{match['id']}") if match else None


def ruleset_view(ruleset: dict[str, Any]) -> dict[str, Any]:
    """
    ruleset_view

    Reduces a ruleset to the parts this tool sets, with rules keyed by type.

    Args:
        ruleset (dict): A ruleset body or GET response.

    Returns:
        dict: name, target, enforcement, bypass_actors, conditions and rules.
    """
    view = {
        k: ruleset.get(k)
        for k in ("name", "target", "enforcement", "bypass_actors", "conditions")
    }
    view["rules"] = {
        r["type"]: r.get("parameters", {}) for r in ruleset.get("rules", [])
    }
    return view


def own_check(name: str, values: dict[str, Any] | None = None) -> bool:
    """
    own_check

    Tells whether a check is one of the repo's own jobs, required on top of
    required_checks: not one of those, and not under an ignored prefix.

    Args:
        name (str): The check name.
        values (dict | None): The repo's policy values; [repo] when None.

    Returns:
        bool: True for the repo's own jobs.
    """
    pol = values or policy.POLICY["repo"]
    return name not in pol["required_checks"] and not name.startswith(
        tuple(pol["ignored_check_prefixes"])
    )


def current_extras(
    api: Api, base: str, values: dict[str, Any] | None = None
) -> tuple[list[str], int]:
    """
    current_extras

    Reads the extra required checks and the approval count from the repo's
    current ruleset, so a run over many repos keeps each repo's own.

    Args:
        api (callable): The API function from make_api.
        base (str): /repos/OWNER/REPO.
        values (dict | None): The repo's policy values; [repo] when None.

    Returns:
        tuple[list[str], int]: Checks beyond required_checks, and required
        approvals; ([], 0) when there's no readable ruleset.
    """
    try:
        ruleset = find_ruleset(api, base)
    except ApiError as err:
        # 404: no ruleset yet. Any other error must fail the ruleset step, not
        # quietly drop the repo's own required checks.
        if err.status == 404:
            return [], 0
        raise
    if not ruleset:
        return [], 0
    rules = ruleset_view(ruleset)["rules"]
    contexts = [
        c["context"]
        for c in rules.get("required_status_checks", {}).get(
            "required_status_checks", []
        )
    ]
    approvals = rules.get("pull_request", {}).get("required_approving_review_count", 0)
    return [c for c in contexts if own_check(c, values)], approvals


def list_repos(api: Api, path: str, key: str = "") -> list[dict[str, Any]]:
    """
    list_repos

    Lists one owner's repos, sorted by name, forks and archived repos included.

    Args:
        api (callable): The API function from make_api.
        path (str): The owner's repo list, ending in per_page=100
            (/user/repos?affiliation=owner&... or /orgs/ORG/repos?type=all&...).
        key (str): The list's key, for /installation/repositories.

    Returns:
        list[dict]: The repos as GitHub lists them.
    """
    return sorted(paged(api, path, key), key=lambda r: r["full_name"])


def skip_reason(info: dict[str, Any]) -> str:
    """
    skip_reason

    Tells why the policy leaves a repo out of the run: skip_forks,
    skip_archived, or the repo's own `skip = true`.

    Args:
        info (dict): The repo as GitHub lists it.

    Returns:
        str: The reason, or "" when the repo is covered.
    """
    if policy.override(info["full_name"]).get("skip"):
        return 'skip in [repos."OWNER/REPO"]'
    if info.get("fork") and policy.POLICY["skip_forks"]:
        return "fork, skip_forks"
    if info.get("archived") and policy.POLICY["skip_archived"]:
        return "archived, skip_archived"
    return ""


def graphql_settings(api: Api, repo: str) -> dict[str, Any]:
    """
    graphql_settings

    Reads the repo settings only GitHub's GraphQL API can read, in one query.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.

    Returns:
        dict: issueCreationPolicy and hasSponsorshipsEnabled.

    Raises:
        ApiError: If the query fails or finds no repository.
    """
    owner, name = repo.split("/")
    found = graphql(api, REPO_QUERY, {"owner": owner, "name": name}).get("repository")
    if not isinstance(found, dict):
        raise ApiError(404, f"GraphQL: no repository {repo}")
    return found


def check_step(
    api: Api,
    base: str,
    info: dict[str, Any],
    method: str,
    path: str,
    body: Any,
    read: dict[str, Any] | None = None,
) -> list[str]:
    """
    check_step

    Reads one planned setting's current state and compares it with the plan.

    Args:
        api (callable): The API function from make_api.
        base (str): /repos/OWNER/REPO.
        info (dict): The repo's GET /repos response.
        method (str): The planned method (PATCH, PUT, TOGGLE, RULESET or GRAPHQL).
        path (str): The planned path, relative to base.
        body (dict | bool | None): The planned body.
        read (dict | None): The repo's GraphQL settings once read, shared by
            its steps so one query serves them all.

    Returns:
        list[str]: Differences; empty when the setting matches.
    """
    if method == "GRAPHQL":
        # Discussions is readable over REST; the rest only over GraphQL.
        current = {"hasDiscussionsEnabled": info.get("has_discussions")}
        if body.keys() - current.keys():
            read = {} if read is None else read
            if not read:
                read.update(graphql_settings(api, base.removeprefix("/repos/")))
            current |= read
        return diff(body, current)
    if method == "TOGGLE":
        on: Any = True
        if path in ENABLE_BY_PRESENCE:
            try:
                api("GET", base + path)
            except ApiError as err:
                if err.status != 404:
                    raise
                on = False
        else:
            on = (api("GET", base + path) or {}).get("enabled")
        return diff({"enabled": body}, {"enabled": on})
    if path == "":
        if RUN["app"]:
            body = {
                k: v for k, v in body.items() if k not in APP_UNREADABLE_REPO_SETTINGS
            }
        return diff(body, info)
    if method == "RULESET":
        current = find_ruleset(api, base, body["name"])
        if not current:
            return ["missing"]
        want, have = ruleset_view(body), ruleset_view(current)
        if RUN["app"]:
            del want["bypass_actors"], have["bypass_actors"]
        return diff(want, have)
    return diff(body, api("GET", base + path))


def apply_step(
    api: Api, base: str, info: dict[str, Any], method: str, path: str, body: Any
) -> None:
    """
    apply_step

    Applies one planned setting.

    Args:
        api (callable): The API function from make_api.
        base (str): /repos/OWNER/REPO.
        info (dict): The repo's GET /repos response.
        method (str): The planned method (PATCH, PUT, TOGGLE, RULESET or GRAPHQL).
        path (str): The planned path, relative to base.
        body (dict | bool | None): The planned body.

    Raises:
        ApiError: If GitHub refuses it, or the repo's node ID is missing.
    """
    if method == "RULESET":
        apply_ruleset(api, base, body)
    elif method == "GRAPHQL":
        if not info.get("node_id"):
            raise ApiError(0, "GitHub's answer has no node_id for the repo")
        graphql(
            api, REPO_MUTATION, {"input": {"repositoryId": info["node_id"], **body}}
        )
    elif method == "TOGGLE":
        api("PUT" if body else "DELETE", base + path)
    else:
        api(method, base + path, body)


def bad_uses(
    text: str,
    owner: str,
    me: str = "",
    allowed: frozenset[str] = frozenset(),
    values: dict[str, Any] | None = None,
) -> list[str]:
    """
    bad_uses

    Finds `uses:` targets in a workflow that aren't the shared reusable
    workflows (the token user's or the repo owner's shared_workflows_repo, at
    shared_workflows_ref), or an action the repo is allowed to use directly.

    Args:
        text (str): The workflow file.
        owner (str): The repo owner.
        me (str): The token user's login.
        allowed (frozenset[str]): Actions (OWNER/NAME, any ref) allowed here.
        values (dict | None): The repo's policy values; [repo] when None.

    Returns:
        list[str]: The targets that aren't allowed.
    """
    pol = values or policy.POLICY["repo"]
    repo, ref = pol["shared_workflows_repo"], pol["shared_workflows_ref"]
    shared = tuple(f"{o}/{repo}/.github/workflows/" for o in {me or owner, owner})
    return [
        u
        for u in USES.findall(text)
        if not (u.startswith(shared) and u.endswith(f"@{ref}"))
        and u.split("@")[0] not in allowed
    ]


def workflow_problems(
    api: Api,
    repo: str,
    owner: str,
    me: str = "",
    values: dict[str, Any] | None = None,
) -> list[str]:
    """
    workflow_problems

    Reads every workflow file of the repo and lists what calls anything other
    than the shared reusable workflows, and whether ci_workflow calls ci_calls.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.
        owner (str): The repo owner.
        me (str): The token user's login.
        values (dict | None): The repo's policy values; [repo] when None.

    Returns:
        list[str]: "file: target" per disallowed `uses:`, plus a line when
        ci_workflow doesn't call ci_calls; empty when clean.
    """
    pol = values or policy.POLICY["repo"]
    try:
        files = api("GET", f"/repos/{repo}/contents/.github/workflows") or []
    except ApiError as err:
        if err.status != 404:
            raise
        files = []
    found = []
    calls = not pol["ci_calls"]
    shared = f"{pol['shared_workflows_repo']}/.github/workflows/{pol['ci_calls']}"
    ref = pol["shared_workflows_ref"]
    wanted = {f"{o}/{shared}@{ref}" for o in {me or owner, owner}}
    allowed = frozenset(pol["allowed_workflow_actions"])
    for entry in files:
        if entry.get("type") != "file" or not entry["name"].endswith((".yml", ".yaml")):
            continue
        content = api("GET", f"/repos/{repo}/contents/{entry['path']}")["content"]
        text = base64.b64decode(content).decode(errors="replace")
        found += [
            f"{entry['name']}: {u}" for u in bad_uses(text, owner, me, allowed, pol)
        ]
        calls = calls or (
            entry["name"] == pol["ci_workflow"]
            and bool(wanted & set(USES.findall(text)))
        )
    if not calls:
        found.append(
            f"{pol['ci_workflow']}: doesn't call {pol['ci_calls']} from "
            f"{pol['shared_workflows_repo']} at @{ref}"
        )
    return found


def copilot_rulesets(api: Api, base: str) -> list[str]:
    """
    copilot_rulesets

    Finds rulesets that request Copilot code review automatically.

    Args:
        api (callable): The API function from make_api.
        base (str): /repos/OWNER/REPO.

    Returns:
        list[str]: Names of rulesets with a copilot_code_review rule.
    """
    found = []
    for summary in api("GET", f"{base}/rulesets") or []:
        ruleset = api("GET", f"{base}/rulesets/{summary['id']}")
        if any(r["type"] == "copilot_code_review" for r in ruleset.get("rules", [])):
            found.append(ruleset["name"])
    return found


def classic_protection(api: Api, base: str) -> list[str]:
    """
    classic_protection

    Finds branches with a classic branch protection rule; it would stack with
    the rulesets, and the stricter of the two wins. GitHub lists branches
    protected by either, so each one is probed for a classic rule.

    Args:
        api (callable): The API function from make_api.
        base (str): /repos/OWNER/REPO.

    Returns:
        list[str]: Names of branches with a classic rule.
    """
    found = []
    for branch in names(api, f"{base}/branches?protected=true&per_page=100", "name"):
        if (
            absent(api, f"{base}/branches/{quote(branch, safe='')}/protection")
            is not None
        ):
            found.append(branch)
    return found


def other_rulesets(api: Api, base: str) -> list[str]:
    """
    other_rulesets

    Finds rulesets besides the two the tool manages.

    Args:
        api (callable): The API function from make_api.
        base (str): /repos/OWNER/REPO.

    Returns:
        list[str]: Their names.
    """
    managed = {RULESET_NAME, TAG_RULESET_NAME}
    return [
        r["name"]
        for r in api("GET", f"{base}/rulesets") or []
        if r["name"] not in managed
    ]


def repo_variables(api: Api, base: str) -> list[str]:
    """
    repo_variables

    Lists a repo's Actions variables and each environment's, the latter as
    ENVIRONMENT/NAME.

    Args:
        api (callable): The API function from make_api.
        base (str): /repos/OWNER/REPO.

    Returns:
        list[str]: Variable names.
    """
    found = variable_names(api, f"{base}/actions/variables")
    for env in (api("GET", f"{base}/environments") or {}).get("environments", []):
        found += [
            f"{env['name']}/{n}"
            for n in variable_names(
                api, f"{base}/environments/{quote(env['name'], safe='')}/variables"
            )
        ]
    return found


def repo_audits(api: Api, repo: str, info: dict[str, Any], me: str = "") -> list[Audit]:
    """
    repo_audits

    Lists the read-only checks for a repo: settings the API can read but not
    change, and things that shouldn't exist (outside people, keys, hooks,
    secrets, workflows other than the shared ones). Each is (label, check):
    check returns what's wrong, empty when the setting is right.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.
        info (dict): The repo's GET /repos response.
        me (str): The token user's login.

    Returns:
        list[tuple[str, callable]]: (label, check).
    """
    base = f"/repos/{repo}"
    owner = info["owner"]["login"]
    is_public, is_org = kind(info)
    pol = policy.for_repo(repo, is_public, is_org)
    people = "outside" if is_org else "direct"
    # In the order of GitHub's repo settings sidebar (General, Collaborators,
    # Moderation options, Branches, Rules, Actions, Webhooks, Environments, Pages,
    # Deploy keys, Secrets and variables, Autolink references); each entry is
    # (applies, label, check).
    candidates = [
        (
            True,
            "default branch name (rename by hand: Settings → General)",
            lambda: diff({"default_branch": pol["default_branch"]}, info),
        ),
        (
            is_org and not is_public,
            "private forks (Settings → General)",
            lambda: diff({"allow_forking": pol["allow_private_forks"]}, info),
        ),
        (
            is_org or not is_public,
            "who can open pull requests (Settings → General → Features)",
            lambda: diff(pol["pull_requests"], info),
        ),
        (
            True,
            "collaborators and invites: only allowed_collaborators",
            lambda: unexpected(
                [
                    n
                    for n in names(
                        api, f"{base}/collaborators?affiliation={people}&per_page=100"
                    )
                    if n != owner
                ]
                + [
                    i["invitee"]["login"]
                    for i in paged(api, f"{base}/invitations?per_page=100")
                    if i.get("invitee")
                ],
                set(pol["allowed_collaborators"]),
            ),
        ),
        (
            is_org,
            "teams with access: only allowed_teams",
            lambda: unexpected(
                names(api, f"{base}/teams?per_page=100", "slug"),
                set(pol["allowed_teams"]),
            ),
        ),
        # Interaction limits only exist on public repos (private ones answer 405).
        (
            is_public,
            "temporary interaction limits: only allowed_interaction_limits",
            lambda: limit_found(
                api("GET", f"{base}/interaction-limits"),
                pol["allowed_interaction_limits"],
            ),
        ),
        (
            is_public,
            "classic branch protection: only allowed_classic_protection",
            lambda: unexpected(
                classic_protection(api, base), set(pol["allowed_classic_protection"])
            ),
        ),
        (
            is_public,
            "rulesets: only the two managed ones and allowed_rulesets",
            lambda: unexpected(other_rulesets(api, base), set(pol["allowed_rulesets"])),
        ),
        (
            is_public,
            "rulesets requesting Copilot code review: only "
            "allowed_copilot_review_rulesets",
            lambda: unexpected(
                copilot_rulesets(api, base),
                set(pol["allowed_copilot_review_rulesets"]),
            ),
        ),
        (
            True,
            WORKFLOWS_LABEL,
            lambda: workflow_problems(api, repo, owner, me, pol),
        ),
        (
            not is_public,
            "workflow access from other repos (Settings → Actions → General → Access)",
            lambda: diff(
                {"access_level": pol["workflow_access"]},
                api("GET", f"{base}/actions/permissions/access"),
            ),
        ),
        (
            True,
            "self-hosted runners: only allowed_runners",
            lambda: unexpected(
                [
                    r["name"]
                    for r in (
                        api("GET", f"{base}/actions/runners?per_page=100") or {}
                    ).get("runners", [])
                ],
                set(pol["allowed_runners"]),
            ),
        ),
        (
            True,
            "OIDC subject claim (Settings → Actions → OIDC)",
            lambda: diff(
                {"use_default": pol["oidc_default_subject"]},
                api("GET", f"{base}/actions/oidc/customization/sub"),
            ),
        ),
        (
            True,
            "webhooks: only allowed_webhooks",
            lambda: unexpected(
                [
                    h["config"].get("url", h["name"])
                    for h in paged(api, f"{base}/hooks?per_page=100")
                ],
                set(pol["allowed_webhooks"]),
            ),
        ),
        (
            True,
            "environments: only allowed_environments",
            lambda: unexpected(
                [
                    e["name"]
                    for e in (api("GET", f"{base}/environments") or {}).get(
                        "environments", []
                    )
                ],
                set(pol["allowed_environments"]),
            ),
        ),
        (
            True,
            "Pages: HTTPS enforced if there's a site",
            lambda: (
                []
                if not (site := absent(api, f"{base}/pages"))
                or bool(site.get("https_enforced")) == pol["pages_https_enforced"]
                else [
                    f"{site.get('html_url')}: https_enforced: want "
                    f"{pol['pages_https_enforced']!r}, have "
                    f"{bool(site.get('https_enforced'))!r}"
                ]
            ),
        ),
        (
            True,
            "deploy keys: only allowed_deploy_keys",
            lambda: unexpected(
                names(api, f"{base}/keys?per_page=100", "title"),
                set(pol["allowed_deploy_keys"]),
            ),
        ),
        (
            True,
            "repo secrets (Actions, Dependabot, Codespaces): only allowed_secrets",
            lambda: unexpected(
                secret_names(api, f"{base}/actions/secrets")
                + secret_names(api, f"{base}/dependabot/secrets")
                # Reading Codespaces secrets needs write access, which the
                # read-only app doesn't have: the terminal run checks them.
                + (
                    []
                    if RUN["app"]
                    else secret_names(api, f"{base}/codespaces/secrets")
                ),
                set(pol["allowed_secrets"]),
            ),
        ),
        (
            True,
            "repo variables (Actions, environments): only allowed_variables",
            lambda: unexpected(
                repo_variables(api, base), set(pol["allowed_variables"])
            ),
        ),
        (
            True,
            "autolinks: only allowed_autolinks",
            lambda: unexpected(
                [a["key_prefix"] for a in api("GET", f"{base}/autolinks") or []],
                set(pol["allowed_autolinks"]),
            ),
        ),
    ]
    return [(label, check) for applies, label, check in candidates if applies]


def repo_preference_audits(api: Api, repo: str, info: dict[str, Any]) -> list[Audit]:
    """
    repo_preference_audits

    Lists a repo's readable preferences.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.
        info (dict): The repo's GET /repos response.

    Returns:
        list[tuple[str, callable]]: (label, check), as for run_audits.
    """
    is_public, is_org = kind(info)
    pol = policy.for_repo(repo, is_public, is_org)
    candidates = [
        (
            True,
            "required fields set (Settings → General)",
            lambda: fields(info, filled=pol["filled"]),
        ),
        (
            True,
            "template repository (Settings → General)",
            lambda: diff({"is_template": pol["is_template"]}, info),
        ),
        (
            is_org,
            "custom property values: only allowed_custom_property_values "
            "(Settings → Custom properties)",
            lambda: unexpected(
                [
                    p["property_name"]
                    for p in api("GET", f"/repos/{repo}/properties/values") or []
                    if p.get("value") is not None
                ],
                set(pol["allowed_custom_property_values"]),
            ),
        ),
    ]
    return [(label, check) for applies, label, check in candidates if applies]


def check_labels() -> set[str]:
    """
    check_labels

    Every label skip_checks can name: each repo kind's reported checks and
    readable preferences. Listing them reads nothing.

    Returns:
        set[str]: The labels.
    """

    def no_api(*args: Any) -> Any:  # pragma: no cover - labels never call it
        raise AssertionError("no API call expected")

    found = set()
    for visibility in ("public", "private"):
        for owner_type in ("User", "Organization"):
            info = {
                "visibility": visibility,
                "owner": {"login": "o", "type": owner_type},
            }
            found |= {label for label, _ in repo_audits(no_api, "o/r", info)}
            found |= {label for label, _ in repo_preference_audits(no_api, "o/r", info)}
    return found


def repo_rest(api: Api, repo: str, info: dict[str, Any], me: str = "") -> bool:
    """
    repo_rest

    Logs a repo's Reported, By hand and Preferences sections, plus what
    GitHub Free leaves out of private repos.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.
        info (dict): The repo's GET /repos response.
        me (str): The token user's login.

    Returns:
        bool: True if a reported check failed.
    """
    is_public, is_org = kind(info)
    pol = policy.for_repo(repo, is_public, is_org)
    skip = pol["skip_checks"]
    if not is_public:
        item(
            "skip",
            "rulesets, push protection, CodeQL, private vulnerability reporting, "
            "allowed action sources: public repos only on GitHub Free",
        )
    section("Reported")
    failed = run_audits(repo_audits(api, repo, info, me), skip)
    if RUN["app"]:
        item("skip", "repo Codespaces secrets: checked by the terminal run")
    scope = ("all", "public" if is_public else "private")
    return (
        by_hand(
            [(k, pol["by_hand"][k]) for k, where in REPO_CHECKLIST if where in scope],
            [
                (k, pol["preferences"][k])
                for k, where in REPO_PREFERENCES
                if where in scope
            ],
            repo_preference_audits(api, repo, info),
            skip,
        )
        or failed
    )


def settle(
    api: Api,
    repo: str,
    checks: list[str],
    approvals: int,
    me: str,
    languages: Iterable[str],
    unread: dict[str, str] | None,
    apply: bool,
) -> int:
    """
    settle

    Checks, or applies, each planned setting of the repo and logs it, then
    runs the rest of its checks. An archived repo is only checked: GitHub
    refuses changes to it.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.
        checks (list[str]): Required status check names.
        approvals (int): Required approving reviews.
        me (str): The token user's login.
        languages (list[str]): CodeQL languages for default setup.
        unread (dict[str, str] | None): Steps whose wanted value couldn't be
            read, with why; each fails instead of running.
        apply (bool): Change settings instead of only checking them.

    Returns:
        int: 0 if everything is in place, 1 otherwise.
    """
    base = f"/repos/{repo}"
    skipped = unread or {}
    try:
        info = api("GET", base)
    except ApiError as err:
        heading(repo, "unreadable")
        item("fail", "can't read it", [str(err)])
        return 1
    is_public, is_org = kind(info)
    heading(repo, "public" if is_public else "private")
    failed = False
    read: dict[str, Any] = {}
    section("Managed")
    if apply and info.get("archived"):
        item("skip", ARCHIVED_LABEL)
        apply = False
    for label, method, path, body in plan(
        repo.split("/")[0], is_public, is_org, checks, approvals, repo, me, languages
    ):
        if label in skipped:
            item("fail", f"{label}: can't work out the wanted value", [skipped[label]])
            failed = True
            continue
        if method == "SKIP":
            item("skip", f"{label}: {body}")
            continue
        if apply:
            try:
                apply_step(api, base, info, method, path, body)
                item("pass", f"{label}: applied")
            except ApiError as err:
                item("fail", f"{label}: not applied", [str(err)])
                failed = True
            continue
        try:
            found = check_step(api, base, info, method, path, body, read)
        except ApiError as err:
            found = [f"can't read ({err})"]
        item("fail" if found else "pass", label, found)
        failed = failed or bool(found)
    if RUN["app"] and not apply:
        item("skip", APP_UNREADABLE_LABEL)
    failed = repo_rest(api, repo, info, me) or failed
    return 1 if failed else 0


def report(
    api: Api,
    repo: str,
    checks: list[str],
    approvals: int,
    me: str = "",
    languages: Iterable[str] = ("actions",),
    unread: dict[str, str] | None = None,
) -> int:
    """
    report

    Read-only: checks each planned setting of the repo and logs it as passed
    or failed, with what differs. Changes nothing.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.
        checks (list[str]): Required status check names.
        approvals (int): Required approving reviews.
        me (str): The token user's login.
        languages (list[str]): CodeQL languages for default setup.
        unread (dict[str, str] | None): Steps whose wanted value couldn't be
            read, with why; each fails instead of running.

    Returns:
        int: 0 if everything matches, 1 otherwise.
    """
    return settle(api, repo, checks, approvals, me, languages, unread, False)


def run(
    api: Api,
    repo: str,
    checks: list[str],
    approvals: int,
    me: str = "",
    languages: Iterable[str] = ("actions",),
    unread: dict[str, str] | None = None,
) -> int:
    """
    run

    Applies every planned setting to the repo, continuing past failures, and
    logs each one as applied or failed; an archived repo is only checked.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.
        checks (list[str]): Required status check names.
        approvals (int): Required approving reviews.
        me (str): The token user's login.
        languages (list[str]): CodeQL languages for default setup.
        unread (dict[str, str] | None): Steps whose wanted value couldn't be
            read, with why; each fails instead of running.

    Returns:
        int: 0 if every step succeeded, 1 otherwise.
    """
    return settle(api, repo, checks, approvals, me, languages, unread, True)


def ci_checks(
    api: Api, repo: str, branch: str, values: dict[str, Any] | None = None
) -> list[str] | None:
    """
    ci_checks

    Reads the job names of the latest completed run of the repo's ci_workflow
    on its default branch: the checks its ruleset should require.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.
        branch (str): The default branch.
        values (dict | None): The repo's policy values; [repo] when None.

    Returns:
        list[str] | None: Job names beyond required_checks, or None if the
        repo has no completed run to read.
    """
    pol = values or policy.POLICY["repo"]
    workflow = quote(pol["ci_workflow"], safe="")
    try:
        runs = (
            api(
                "GET",
                f"/repos/{repo}/actions/workflows/{workflow}/runs"
                f"?branch={quote(branch, safe='')}&status=completed&per_page=1",
            )
            or {}
        )
    except ApiError as err:
        # 404: the repo has no such workflow yet. Any other error must fail the
        # ruleset step, not quietly drop the repo's own required checks.
        if err.status == 404:
            return None
        raise
    latest = (runs.get("workflow_runs") or [None])[0]
    if not latest:
        return None
    jobs = (
        api("GET", f"/repos/{repo}/actions/runs/{latest['id']}/jobs?per_page=100") or {}
    )
    return [j["name"] for j in jobs.get("jobs", []) if own_check(j["name"], pol)]


def targets(api: Api, repo: str) -> tuple[list[str], int]:
    """
    targets

    Works out a repo's required checks and approvals: required_checks plus
    the jobs of its latest CI run (else its current ruleset's own checks),
    and required_approvals.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.

    Returns:
        tuple[list[str], int]: Required checks (required_checks first) and
        approvals.
    """
    info = api("GET", f"/repos/{repo}")
    pol = policy.for_repo(repo, *kind(info))
    extras = ci_checks(api, repo, info.get("default_branch", "main"), pol)
    if extras is None:
        extras, _ = current_extras(api, f"/repos/{repo}", pol)
    return list(pol["required_checks"]) + extras, pol["required_approvals"]


def codeql_languages(api: Api, repo: str) -> list[str]:
    """
    codeql_languages

    Works out the CodeQL default-setup languages from the code GitHub finds in
    the repo, always with "actions" for its workflows.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.

    Returns:
        list[str]: Sorted CodeQL language names.
    """
    found = api("GET", f"/repos/{repo}/languages") or {}
    return sorted(
        {CODEQL_LANGUAGES[n] for n in found if n in CODEQL_LANGUAGES} | {"actions"}
    )
