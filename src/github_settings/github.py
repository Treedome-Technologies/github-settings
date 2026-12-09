"""
github

GitHub API access and output for github-settings: the API function with its
guards, the plan-limit table, comparison helpers, and the checklist printing.
"""

import html
import http.client
import json
import logging
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from github_settings import policy
from github_settings.apicheck import API_KIND, match, note_fields

# api(method, path, body=None): the function make_api returns.
type Api = Callable[..., Any]
# A read-only check: (label, check), where check() returns what's wrong.
type Audit = tuple[str, Callable[[], list[str]]]
# A planned setting: (label, method, path, body).
type Step = tuple[str, str, str, Any]

######################################################################################
#                                      Globals                                       #
######################################################################################

API = "https://api.github.com"

API_VERSION = "2022-11-28"

# Keys this tool must never send: only the owner changes visibility, by hand.
FORBIDDEN_KEYS = {"private", "visibility", "archived"}

# GitHub's GraphQL endpoint, used only for settings the REST API can't read or
# change (architecture.md → GraphQL only where REST can't). A request to it is
# a POST of one of the tool's own documents below, matched exactly; every value
# goes in the variables, never
# into the text. A check sends only the queries, --apply also the mutation
# (REQ-012).
GRAPHQL_PATH = "/graphql"
REPO_QUERY = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) { issueCreationPolicy hasSponsorshipsEnabled }
}
"""
REPO_MERGE_QUEUE_QUERY = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) { mergeQueue { id } }
}
"""
REPO_SOCIAL_PREVIEW_QUERY = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) { usesCustomOpenGraphImage }
}
"""
ORG_DOMAINS_QUERY = """
query($login: String!) {
  organization(login: $login) { domains(first: 100) { totalCount nodes { domain } } }
}
"""
ORG_IP_ALLOW_LIST_QUERY = """
query($login: String!) {
  organization(login: $login) {
    ipAllowListEnabledSetting
    ipAllowListForInstalledAppsEnabledSetting
    ipAllowListEntries(first: 100) { totalCount nodes { name } }
  }
}
"""
ORG_NOTIFICATION_QUERY = """
query($login: String!) {
  organization(login: $login) { notificationDeliveryRestrictionEnabledSetting }
}
"""
ORG_SAML_QUERY = """
query($login: String!) {
  organization(login: $login) { samlIdentityProvider { id } }
}
"""
ORG_BANNER_QUERY = """
query($login: String!) {
  organization(login: $login) { announcementBanner { message } }
}
"""
USER_PROFILE_QUERY = """
query { viewer { pronouns status { message } } }
"""
USER_PINNED_QUERY = """
query {
  viewer {
    pinnedItems(first: 100) {
      totalCount
      nodes { ... on Repository { nameWithOwner } ... on Gist { name } }
    }
  }
}
"""
USER_SAVED_REPLIES_QUERY = """
query { viewer { savedReplies(first: 100) { totalCount nodes { title } } } }
"""
REPO_MUTATION = """
mutation($input: UpdateRepositoryInput!) {
  updateRepository(input: $input) { repository { id } }
}
"""
# Every query the tool sends; nothing else but REPO_MUTATION ever goes to
# GraphQL.
QUERIES = frozenset(
    {
        REPO_QUERY,
        REPO_MERGE_QUEUE_QUERY,
        REPO_SOCIAL_PREVIEW_QUERY,
        ORG_DOMAINS_QUERY,
        ORG_IP_ALLOW_LIST_QUERY,
        ORG_NOTIFICATION_QUERY,
        ORG_SAML_QUERY,
        ORG_BANNER_QUERY,
        USER_PROFILE_QUERY,
        USER_PINNED_QUERY,
        USER_SAVED_REPLIES_QUERY,
    }
)
# The only HTTP methods ever sent, spelled exactly.
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
# The only keys REPO_MUTATION's input may hold: the repo's ID and the settings
# REST can't change.
MUTATION_INPUT = {
    "repositoryId",
    "issueCreationPolicy",
    "hasSponsorshipsEnabled",
    "hasDiscussionsEnabled",
}

# How GitHub refuses a feature the account's or org's plan lacks (REQ-004), per
# endpoint template: (status, message, what the plan needs). A refusal matches
# only with that exact status and message; a bare "Not Found" is listed only
# for the org endpoints that answer a plan limit that way. Seen with a
# read-only probe of a Free account and org; any other refusal
# fails.
NOT_FOUND = "Not Found"
PAYMENT = (
    "Please ensure your account has a valid payment method on file to access this "
    "service."
)
PLAN_LIMITS: dict[str, tuple[tuple[int, str, str], ...]] = {
    "/orgs/{org}/rulesets": (
        (403, "Upgrade to GitHub Team to enable this feature.", "GitHub Team"),
    ),
    "/repos/{owner}/{repo}/actions/cache/retention-limit": (
        (402, PAYMENT, "a payment method"),
    ),
    "/repos/{owner}/{repo}/actions/cache/storage-limit": (
        (402, PAYMENT, "a payment method"),
    ),
    "/organizations/{org}/actions/cache/retention-limit": (
        (404, NOT_FOUND, "a payment method"),
    ),
    "/organizations/{org}/actions/cache/storage-limit": (
        (404, NOT_FOUND, "a payment method"),
    ),
    "/orgs/{org}/secret-scanning/custom-patterns": (
        (404, "Feature not available in this organization.", "Secret Protection"),
    ),
    "/orgs/{org}/secret-scanning/pattern-configurations": (
        (404, "Feature not available in this organization.", "Secret Protection"),
    ),
    "/repos/{owner}/{repo}/secret-scanning/custom-patterns": (
        (404, "Feature not available in this repository.", "Secret Protection"),
    ),
    "/orgs/{org}/actions/hosted-runners": (
        (
            404,
            "GitHub hosted runners are not supported for this organization",
            "GitHub Team",
        ),
    ),
    "/orgs/{org}/settings/network-configurations": ((404, NOT_FOUND, "GitHub Team"),),
    "/orgs/{org}/copilot/policies/code-review": (
        (
            403,
            "Copilot code review policies are unavailable for this organization.",
            "Copilot Business",
        ),
    ),
    "/orgs/{org}/copilot/code-review/settings": (
        (
            403,
            "Copilot code review settings are unavailable for this organization.",
            "Copilot Business",
        ),
    ),
    "/orgs/{org}/copilot/code-review/runner": (
        (
            403,
            "Copilot code review settings are unavailable for this organization.",
            "Copilot Business",
        ),
    ),
    "/orgs/{org}/copilot/content_exclusion": ((404, NOT_FOUND, "Copilot Business"),),
    # Dependabot's default level picks public or internal; internal repos exist
    # only on Enterprise Cloud, and a Free org's PUT answers a bare 404.
    "/orgs/{org}/dependabot/repository-access/default-level": (
        (404, NOT_FOUND, "GitHub Enterprise Cloud"),
    ),
    # Private repos on GitHub Free.
    "/repos/{owner}/{repo}/rulesets": (
        (
            403,
            "Upgrade to GitHub Pro or make this repository public to enable this "
            "feature.",
            "GitHub Pro or Team",
        ),
    ),
    "/repos/{owner}/{repo}/code-scanning/default-setup": (
        (
            403,
            "Code scanning is not enabled for this repository. Please enable code "
            "scanning in the repository settings.",
            "Code Security",
        ),
        (
            403,
            "Advanced Security must be enabled for this repository to use code "
            "scanning.",
            "Code Security",
        ),
    ),
}

log = logging.getLogger(__name__)

# Checkbox and ANSI color for each result; colors only on a terminal, and never with
# NO_COLOR set.
MARKS = {
    "pass": ("[✔]", "32"),
    "fail": ("[✘]", "31"),
    "skip": ("[-]", "90"),
}
# What each checkbox means, for the summary's legend.
MEANINGS = {
    "pass": "in place",
    "fail": "needs fixing",
    "skip": "skipped (left out by the policy, not readable with app tokens, or a "
    "feature your plan lacks)",
}

# The one line for an account, org or repo whose preferences the policy leaves
# out (check_preferences = false, REQ-006).
PREFERENCES_OFF = "preferences: left out by the policy (check_preferences)"

# Headings that start an owner (an account or org, or the GitHub API sections);
# any other kind is a repo under it.
OWNER_KINDS = ("personal account", "organization", API_KIND)

# Every logged line, kept for the HTML report: owners, each with its repos.
RESULTS: list[dict[str, Any]] = []
CURRENT: dict[str, Any] = {"node": None, "section": ""}

# How this run reads GitHub: "app" is a read-only GitHub App's installation
# tokens in CI, which can't read account settings, packages or repo
# Codespaces secrets; checks that need them are left to the terminal run.
RUN = {"app": False}

# The X-OAuth-Scopes header of the first answer make_api got since this was
# last cleared, None when it had none: GitHub names a classic token's scopes
# there, and the terminal run checks them (REQ-033).
ANSWER_SCOPES: dict[str, str | None] = {}

# Package types GitHub lists packages by.
PACKAGE_TYPES = ("npm", "maven", "rubygems", "docker", "nuget", "container")

######################################################################################
#                                Functions / Classes                                 #
######################################################################################


class ApiError(Exception):
    """
    ApiError

    A GitHub API call returned an HTTP error.

    Args:
        status (int): The HTTP status code.
        message (str): GitHub's error message, or the raw response body.
        path (str): The request path, for the plan-limit table.
    """

    def __init__(self, status: int, message: str, path: str = "") -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message
        self.path = path


class Skip(Exception):
    """
    Skip

    A check or step that doesn't apply this run, raised with why; it logs a
    skip line instead of a pass or fail.
    """


class Note(str):
    """
    Note

    A detail a check returns that isn't a problem: unexpected keeps it as it
    is, and a check that finds only notes passes, showing them.
    """


# The notes on a line that leaves out lists GitHub won't read while the org
# has turned their feature off (REQ-021).
AGENTS_LEFT_OUT = Note(
    "Agents secrets and variables left out: the org's cloud agent is off"
)
CODESPACES_LEFT_OUT = Note(
    "Codespaces secrets left out: GitHub answers 404 (Codespaces is off for the org)"
)


# Why the app run skips a check: reading it needs write or admin access, or a
# permission no GitHub App has (GitHub's "Permissions required for GitHub
# Apps"), and the apps are read-only.
APP_UNREADABLE = "checked by the terminal run (GitHub Apps can't read it)"


def terminal_only(check: Callable[[], list[str]]) -> Callable[[], list[str]]:
    """
    terminal_only

    Wraps a check no read-only app can read: the app run skips it without
    trying, and the terminal run checks it.

    Args:
        check (callable): The check.

    Returns:
        callable: The check, or in the app run one that raises Skip.
    """

    def run() -> list[str]:
        if RUN["app"]:
            raise Skip(APP_UNREADABLE)
        return check()

    return run


# GitHub answers 409 to GET .../actions/permissions/selected-actions while the
# Actions policy allows something other than "selected".
NOT_SELECTED = (
    'allowed_actions isn\'t "selected" yet, so there are no allowed sources to '
    "read: the Actions permissions line sets it"
)


def sources_problems(api: Api, path: str, body: dict[str, Any]) -> list[str]:
    """
    sources_problems

    Compares the allowed action sources with the policy; while the Actions
    policy isn't "selected" there are none, and the line fails saying so.

    Args:
        api (callable): The API function from make_api.
        path (str): The full .../actions/permissions/selected-actions path.
        body (dict): The wanted allowed sources.

    Returns:
        list[str]: What differs.
    """
    try:
        have = api("GET", path)
    except ApiError as err:
        if err.status != 409:
            raise
        return [NOT_SELECTED]
    return diff(body, have)


def plan_limit(err: ApiError) -> str:
    """
    plan_limit

    Tells whether GitHub refused a request because the plan lacks the feature,
    by the refusal PLAN_LIMITS lists for its endpoint.

    Args:
        err (ApiError): The refusal.

    Returns:
        str: What the plan needs, for the skip line; "" for any other refusal.
    """
    template = match(err.path, list(PLAN_LIMITS)) if err.path else None
    for status, message, needs in PLAN_LIMITS.get(template or "", ()):
        if (status, message) == (err.status, err.message):
            return f"needs {needs} (GitHub: HTTP {err.status}: {err.message})"
    return ""


def paint(code: str, text: str) -> str:
    """
    paint

    Colors text for a terminal.

    Args:
        code (str): ANSI color code, e.g. "32" for green.
        text (str): The text.

    Returns:
        str: The colored text, or the plain text when stdout isn't a
        terminal or NO_COLOR is set.
    """
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ:
        return f"\033[{code}m{text}\033[0m"
    return text


def heading(name: str, kind: str) -> None:
    """
    heading

    Logs a bold heading for an account, org or repo, and starts its entry in
    the report: owners at the top, repos under the last owner.

    Args:
        name (str): The account, org or OWNER/REPO name.
        kind (str): "personal account", "organization", "public", "private" or "fork".
    """
    log.info("")
    log.info(paint("1", f"{name} ({kind})"))
    node = {"name": name, "kind": kind, "items": [], "repos": []}
    if kind in OWNER_KINDS or not RESULTS:
        RESULTS.append(node)
    else:
        RESULTS[-1]["repos"].append(node)
    CURRENT.update(node=node, section="")


def section(name: str) -> None:
    """
    section

    Logs a category heading within a repo, org or account: Managed, Reported
    or Preferences.

    Args:
        name (str): The category.
    """
    log.info("  %s", paint("4", name))
    CURRENT["section"] = name


def item(state: str, text: str, details: Iterable[str] = ()) -> None:
    """
    item

    Logs one checklist line with a colored checkbox, plus indented details.

    Args:
        state (str): "pass", "fail" or "skip".
        text (str): What was checked or changed.
        details (iterable[str]): Extra lines, e.g. what differs.
    """
    mark, code = MARKS[state]
    say = log.warning if state == "fail" else log.info
    say("    %s %s", paint(code, mark), text)
    for detail in details:
        say("          %s", paint(code, detail))
    if CURRENT["node"] is not None:
        CURRENT["node"]["items"].append(
            {
                "section": CURRENT["section"],
                "state": state,
                "text": text,
                "details": list(details),
            }
        )


def summary() -> dict[str, int]:
    """
    summary

    Logs a legend of the checkboxes, then the totals of each result for
    every owner and repo in this run, then for the whole run, from the lines
    kept for the report.

    Returns:
        dict[str, int]: The whole run's count per result (pass, fail, skip).
    """
    total = dict.fromkeys(MARKS, 0)
    log.info("")
    log.info(paint("1", "Summary"))
    log.info(
        "    %s",
        "  ".join(
            f"{paint(code, mark)} {MEANINGS[s]}" for s, (mark, code) in MARKS.items()
        ),
    )
    for owner in RESULTS:
        for node in [owner, *owner["repos"]]:
            counts = {
                state: sum(i["state"] == state for i in node["items"])
                for state in MARKS
            }
            for state, count in counts.items():
                total[state] += count
            if node.get("kind") == "skipped":
                # Its one line already names it (see left_out).
                continue
            name = node["name"] if node is owner else f"  {node['name']}"
            say = log.warning if counts["fail"] else log.info
            say("    %s  %s", tally(counts), name)
    log.info("    %s  %s", tally(total), paint("1", "total"))
    return total


def tally(counts: dict[str, int]) -> str:
    """
    tally

    Formats one summary line's counts, each after its colored checkbox.

    Args:
        counts (dict[str, int]): Count per result, keyed like MARKS.

    Returns:
        str: For example "[✔]  12  [✘]   1  [-]   0".
    """
    return "  ".join(
        f"{paint(code, mark)} {counts[state]:>3}"
        for state, (mark, code) in MARKS.items()
    )


class SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """
    SameHostRedirect

    Follows a redirect only within https://api.github.com. urllib copies every
    header, the token included, onto a redirected request, so a redirect
    anywhere else is refused instead of followed.
    """

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        """
        redirect_request

        Builds the redirected request, or refuses one that leaves the API.

        Args:
            req (Request): The request that was redirected.
            fp (file): The response body.
            code (int): The HTTP status code.
            msg (str): The status message.
            headers (Message): The response headers.
            newurl (str): Where the redirect points.

        Returns:
            Request | None: The redirected request.

        Raises:
            ApiError: If the redirect leaves https://api.github.com.
        """
        if not newurl.startswith(API + "/"):
            raise ApiError(code, f"refusing a redirect off {API}: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# Every request goes through this opener, so the redirect guard always applies.
urllib.request.install_opener(urllib.request.build_opener(SameHostRedirect))


def segments(path: str) -> list[str]:
    """
    segments

    Splits a request path into its non-empty segments, lowercased, without
    any query string or fragment, so a guard can't be dodged by spelling.

    Args:
        path (str): The request path.

    Returns:
        list[str]: The segments, e.g. ["repos", "owner", "repo"].
    """
    path = path.split("?", 1)[0].split("#", 1)[0].lower()
    return [s for s in path.split("/") if s]


def is_graphql(path: str) -> bool:
    """
    is_graphql

    Tells whether a request path goes to GitHub's GraphQL endpoint, in any
    spelling: /graphql itself, below it, or with a query string.

    Args:
        path (str): The request path.

    Returns:
        bool: True if its first segment is "graphql".
    """
    return segments(path)[:1] == ["graphql"]


def own_graphql(method: str, path: str, body: Any, writes: bool) -> bool:
    """
    own_graphql

    Tells whether a request is one of the tool's own GraphQL documents: a POST
    to GRAPHQL_PATH whose body holds exactly "query" and "variables", with the
    query one of QUERIES, or REPO_MUTATION when writes are allowed.

    Args:
        method (str): The HTTP method.
        path (str): The request path.
        body: The request body.
        writes (bool): Whether this run may change things.

    Returns:
        bool: True only for the tool's own queries, or its mutation with writes.
    """
    allowed = QUERIES | {REPO_MUTATION} if writes else QUERIES
    return (
        method == "POST"
        and path == GRAPHQL_PATH
        and isinstance(body, dict)
        and body.keys() == {"query", "variables"}
        and body["query"] in allowed
    )


def change_refused(method: str, path: str, body: Any) -> str:
    """
    change_refused

    Finds why a request would rename, transfer or delete something, or would
    change more through updateRepository than the settings REST can't
    change. A repo itself
    is /repos/OWNER/REPO or /repositories/ID, an org itself /orgs/ORG or
    /organizations/ID; a transfer is any request to /repos/OWNER/REPO/transfer.
    A GET changes nothing (make_api refuses one with a body).

    Args:
        method (str): The HTTP method.
        path (str): The request path.
        body: The request body.

    Returns:
        str: Why it's refused, or "" when it's allowed.
    """
    if method == "GET":
        return ""
    parts = segments(path)
    kind = parts[0] if parts else ""
    repo = (kind == "repos" and len(parts) == 3) or (
        kind == "repositories" and len(parts) == 2
    )
    org = kind in ("orgs", "organizations") and len(parts) == 2
    if kind == "repos" and len(parts) == 4 and parts[3] == "transfer":
        return "a transfer"
    if method == "DELETE" and (repo or org):
        return "a delete of a repo or org"
    if method == "PATCH" and repo and "name" in (body or {}):
        return "a rename"
    if (
        is_graphql(path)
        and isinstance(body, dict)
        and body.get("query") == REPO_MUTATION
    ):
        variables: Any = body.get("variables")
        given = variables.get("input") if isinstance(variables, dict) else None
        if not (
            isinstance(given, dict)
            and variables.keys() == {"input"}
            and given.keys() <= MUTATION_INPUT
        ):
            return "updateRepository takes only the repo's ID and non-REST settings"
    return ""


def forbidden_keys(path: str, body: Any) -> set[str]:
    """
    forbidden_keys

    Finds the visibility keys a request body would send: its top-level keys,
    and for GraphQL also those of its variables and of their "input" object.

    Args:
        path (str): The request path.
        body: The request body.

    Returns:
        set[str]: The FORBIDDEN_KEYS found.
    """
    if not isinstance(body, dict):
        return set()
    keys = set(body)
    variables = body.get("variables")
    if path == GRAPHQL_PATH and isinstance(variables, dict):
        keys |= set(variables)
        if isinstance(variables.get("input"), dict):
            keys |= set(variables["input"])
    return FORBIDDEN_KEYS & keys


def make_api(token: str, writes: bool = False) -> Api:
    """
    make_api

    Builds a function that calls the GitHub API with the given token. It
    refuses: any method but GET, POST, PUT, PATCH and DELETE; a GET with a
    body (a GET to GraphQL fails the next rule); any GraphQL request but the
    tool's own queries (or, when writes is True, its mutation); unless writes
    is True, any other request but a GET, so a check can't change anything;
    any request body that would touch visibility; and any rename, transfer or
    delete of a repo or org (change_refused). Every GET answer's fields are
    checked against the API snapshot, and the first answer's scopes header
    is kept in ANSWER_SCOPES.

    Args:
        token (str): GitHub token with admin rights on the target repo.
        writes (bool): Allow requests that change things (only for --apply).

    Returns:
        callable: api(method, path, body=None) -> dict or None.
    """

    def api(method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        if method not in METHODS:
            raise ValueError(f"refusing {method!r} {path}: not a method this tool uses")
        if method == "GET" and body is not None:
            raise ValueError(f"refusing GET {path}: a GET has no body")
        if is_graphql(path):
            if not own_graphql(method, path, body, writes):
                raise ValueError(f"refusing {method} {path}: not the tool's GraphQL")
        elif method != "GET" and not writes:
            raise ValueError(f"refusing {method} {path}: this run only reads")
        if refused := forbidden_keys(path, body):
            raise ValueError(f"refusing to send {sorted(refused)}")
        if why := change_refused(method, path, body):
            raise ValueError(f"refusing {method} {path}: {why}")
        # A path not starting with "/" could turn API into another host
        # ("https://api.github.com@evil.example"), which would get the token.
        if not path.startswith("/"):
            raise ValueError(f"refusing a path that doesn't start with '/': {path!r}")
        data = json.dumps(body).encode() if body is not None else None
        # The URL is always https://api.github.com plus a "/" path (checked above).
        req = urllib.request.Request(API + path, data=data, method=method)  # noqa: S310
        req.add_header("Authorization", f"Bearer {token}")
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", API_VERSION)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            # The request's URL is fixed to the GitHub API above.
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
                raw = resp.read()
                ANSWER_SCOPES.setdefault("scopes", resp.getheader("X-OAuth-Scopes"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode(errors="replace")
            try:
                message = json.loads(raw).get("message", raw)
            except ValueError, AttributeError:
                message = raw
            raise ApiError(err.code, str(message), path) from None
        except (OSError, http.client.HTTPException) as err:
            # Network errors and timeouts (URLError and TimeoutError are
            # OSErrors) fail like any other failed call.
            raise ApiError(0, f"network error: {err}", path) from None
        try:
            found = json.loads(raw) if raw else None
        except ValueError:
            raise ApiError(0, "GitHub's answer isn't JSON", path) from None
        if method == "GET":
            note_fields(path, found)
        return found

    return api


def naming_paths(api: Api) -> Api:
    """
    naming_paths

    Wraps an API function so every ApiError it raises names its request
    path, which the plan-limit table (REQ-004) matches on.

    Args:
        api (callable): An API function.

    Returns:
        callable: api(method, path, body=None), the same calls.
    """

    def named(method: str, path: str, body: Any = None) -> Any:
        try:
            return api(method, path, body)
        except ApiError as err:
            err.path = err.path or path
            raise

    return named


def graphql(api: Api, document: str, variables: dict[str, Any]) -> dict[str, Any]:
    """
    graphql

    Sends one GraphQL document through the API function, so the host,
    redirect, read-only and visibility guards all apply. The document is a
    fixed string of this tool's; every value goes in the variables.

    Args:
        api (callable): The API function from make_api.
        document (str): The query or mutation.
        variables (dict): Its variables.

    Returns:
        dict: The answer's data.

    Raises:
        ApiError: If GitHub answers with errors or without data.
    """
    found = api("POST", GRAPHQL_PATH, {"query": document, "variables": variables})
    found = found if isinstance(found, dict) else {}
    if errors := found.get("errors"):
        messages = [
            str(e.get("message", e)) if isinstance(e, dict) else str(e)
            for e in (errors if isinstance(errors, list) else [errors])
        ]
        raise ApiError(0, "GraphQL: " + "; ".join(messages))
    data = found.get("data")
    if not isinstance(data, dict):
        raise ApiError(0, "GraphQL: no data in GitHub's answer")
    return data


def graphql_node(
    api: Api, document: str, variables: dict[str, Any], key: str
) -> dict[str, Any]:
    """
    graphql_node

    Sends one of the tool's queries and returns the object it asks for.

    Args:
        api (callable): The API function from make_api.
        document (str): The query.
        variables (dict): Its variables.
        key (str): The top-level field: "repository", "organization" or "viewer".

    Returns:
        dict: That object.

    Raises:
        ApiError: If the query fails or the object is missing.
    """
    found = graphql(api, document, variables).get(key)
    if not isinstance(found, dict):
        raise ApiError(404, f"GraphQL: no {key} in GitHub's answer")
    return found


def connection(found: Any, *keys: str) -> list[str]:
    """
    connection

    Reads the names in a GraphQL connection of up to 100 nodes, plus a line
    when there are more than the tool reads.

    Args:
        found: The connection: {"totalCount": N, "nodes": [...]}, or None.
        keys (str): The fields that name a node; the first one it has wins.

    Returns:
        list[str]: Each node's name, then "(N more not read)" if there are more.
    """
    found = found if isinstance(found, dict) else {}
    nodes = [n for n in found.get("nodes") or [] if isinstance(n, dict)]
    names = [
        str(name)
        for n in nodes
        if (name := next((n[k] for k in keys if n.get(k) is not None), None))
        is not None
    ]
    more = (found.get("totalCount") or 0) - len(nodes)
    return names + ([f"({more} more not read)"] if more > 0 else [])


def diff(want: Any, have: Any, path: str = "") -> list[str]:
    """
    diff

    Compares wanted settings with current ones. Only keys in `want` matter;
    lists are compared without regard to order.

    Args:
        want: The wanted value (dict, list or scalar).
        have: The current value, or None if missing.
        path (str): Dotted path of this value, for messages.

    Returns:
        list[str]: One "path: want X, have Y" line per difference.
    """
    if isinstance(want, dict):
        have = have if isinstance(have, dict) else {}
        found = []
        for key, value in want.items():
            found += diff(value, have.get(key), f"{path}.{key}" if path else key)
        return found
    if isinstance(want, list) and isinstance(have, list):
        same = sorted(json.dumps(x, sort_keys=True) for x in want) == sorted(
            json.dumps(x, sort_keys=True) for x in have
        )
    else:
        same = want == have
    return [] if same else [f"{path}: want {want!r}, have {have!r}"]


def changed_fields(want: dict[str, Any], have: Any) -> dict[str, Any]:
    """
    changed_fields

    Keeps the top-level fields of a PATCH body that differ from the current
    state, so a partial update never re-sends a field GitHub might refuse
    even unchanged.

    Args:
        want (dict): The wanted fields.
        have: The current state, as GitHub answers it.

    Returns:
        dict: The fields to send; empty when nothing differs.
    """
    return {k: v for k, v in want.items() if diff({k: v}, have)}


def paged(api: Api, path: str, key: str = "") -> list[Any]:
    """
    paged

    Reads every page of a GitHub list endpoint that takes per_page=100.

    Args:
        api (callable): The API function from make_api.
        path (str): The path, already ending in per_page=100.
        key (str): For endpoints that wrap the list in an object, its key.

    Returns:
        list: All items from all pages.
    """
    items: list[Any] = []
    page = 1
    while True:
        found: Any = api("GET", f"{path}&page={page}")
        batch = (found or {}).get(key, []) if key else (found or [])
        items += batch
        if len(batch) < 100:
            return items
        page += 1


def names(api: Api, path: str, key: str = "login") -> list[str]:
    """
    names

    Reads every page of a list endpoint and returns one field per item.

    Args:
        api (callable): The API function from make_api.
        path (str): The path, already ending in per_page=100.
        key (str): The field to return.

    Returns:
        list[str]: The field of each item.
    """
    return [item[key] for item in paged(api, path)]


def listed(api: Api, path: str, key: str, field: str = "name") -> list[str]:
    """
    listed

    Reads one page of up to 100 items from an endpoint that wraps its list
    in an object, and returns one field per item.

    Args:
        api (callable): The API function from make_api.
        path (str): The path, without a query string.
        key (str): The list's key, e.g. "secrets".
        field (str): The field to return.

    Returns:
        list[str]: The field of each item.
    """
    found = api("GET", f"{path}?per_page=100") or {}
    return [str(i[field]) for i in found.get(key, [])]


# Whether each org's Copilot cloud agent is off, per API function (one run's),
# so the permission is read once per org.
AGENTS_OFF: dict[tuple[Api, str], bool] = {}


def agents_off(api: Api, org: str) -> bool:
    """
    agents_off

    Tells whether the org lets Copilot's cloud agent work in no repo. Then
    GitHub answers 404 for every Agents secret and variable list of the org
    and its repos, and none can exist there, so they aren't read. A failed
    read counts as on, so the lists are read and fail on their own.

    Args:
        api (callable): The API function from make_api.
        org (str): Organization login.

    Returns:
        bool: True when enabled_repositories is "none".
    """
    if (api, org) not in AGENTS_OFF:
        try:
            found = api("GET", f"/orgs/{org}/copilot/coding-agent/permissions") or {}
            off = found.get("enabled_repositories") == "none"
        except ApiError:
            off = False
        AGENTS_OFF[(api, org)] = off
    return AGENTS_OFF[(api, org)]


def secret_names(api: Api, path: str) -> list[str]:
    """
    secret_names

    Lists the names (never values) of an Actions, Dependabot, Codespaces or
    Agents secrets endpoint.

    Args:
        api (callable): The API function from make_api.
        path (str): The secrets path, e.g. /repos/OWNER/REPO/actions/secrets.

    Returns:
        list[str]: Secret names.
    """
    return listed(api, path, "secrets")


def org_codespaces_secrets(api: Api, path: str) -> list[str]:
    """
    org_codespaces_secrets

    Lists the names of an org's or org repo's Codespaces secrets. GitHub
    answers 404 while the org has Codespaces off, and the API can't read that
    setting, so a 404 leaves the list out with a note (REQ-021).

    Args:
        api (callable): The API function from make_api.
        path (str): /orgs/ORG/codespaces/secrets or
            /repos/OWNER/REPO/codespaces/secrets.

    Returns:
        list[str]: Secret names, or only CODESPACES_LEFT_OUT on a 404.
    """
    try:
        return secret_names(api, path)
    except ApiError as err:
        if err.status != 404:
            raise
        return [CODESPACES_LEFT_OUT]


def variable_names(api: Api, path: str) -> list[str]:
    """
    variable_names

    Lists the names of an Actions or Agents variables endpoint (repo,
    environment or org).

    Args:
        api (callable): The API function from make_api.
        path (str): The variables path, e.g. /repos/OWNER/REPO/actions/variables.

    Returns:
        list[str]: Variable names.
    """
    return listed(api, path, "variables")


def unallowed_packages(
    api: Api, base: str, owner: str, kinds: Iterable[str], allowed: set[str]
) -> list[str]:
    """
    unallowed_packages

    Finds an owner's packages, of every type, that aren't on the allowlist.

    Args:
        api (callable): The API function from make_api.
        base (str): /user or /orgs/ORG.
        owner (str): The owner's login, for the names.
        kinds (iterable[str]): Package types to list.
        allowed (set[str]): Allowed OWNER:TYPE/NAME names.

    Returns:
        list[str]: Each unexpected package and its visibility.
    """
    return [
        f"{owner}:{kind}/{p['name']} ({p.get('visibility')}, not allowlisted)"
        for kind in kinds
        for p in paged(api, f"{base}/packages?package_type={kind}&per_page=100")
        if f"{owner}:{kind}/{p['name']}" not in allowed
    ]


def absent(api: Api, path: str) -> Any:
    """
    absent

    Reads an endpoint that answers 404 when the thing doesn't exist.

    Args:
        api (callable): The API function from make_api.
        path (str): The path.

    Returns:
        dict | list | None: The response, or None on 404.
    """
    try:
        return api("GET", path)
    except ApiError as err:
        if err.status == 404:
            return None
        raise


def unexpected(found: Iterable[str], allowed: Iterable[str]) -> list[str]:
    """
    unexpected

    Keeps the names that aren't on an allowlist, and every Note as it is.

    Args:
        found (list[str]): Names read from GitHub, and notes.
        allowed (iterable[str]): The allowlist.

    Returns:
        list[str]: Names not on the allowlist, each marked as such, and notes.
    """
    allowed = set(allowed)
    return [
        name if isinstance(name, Note) else f"{name} (not allowlisted)"
        for name in found
        if isinstance(name, Note) or name not in allowed
    ]


def hook_problems(hooks: Iterable[dict[str, Any]], allowed: Iterable[str]) -> list[str]:
    """
    hook_problems

    Checks webhooks: each must be on the allowlist, by URL (or name), and
    verify TLS (insecure_ssl "0").

    Args:
        hooks (iterable[dict]): The hooks as GitHub lists them.
        allowed (iterable[str]): Allowed URLs or names.

    Returns:
        list[str]: Hooks not allowlisted, and hooks with TLS verification off.
    """
    found = []
    for hook in hooks:
        config = hook.get("config") or {}
        name = str(config.get("url", hook.get("name")))
        found += unexpected([name], allowed)
        if str(config.get("insecure_ssl", "0")) != "0":
            found.append(f"{name}: TLS verification off (insecure_ssl)")
    return found


def space_collaborators(api: Api, base: str) -> list[str]:
    """
    space_collaborators

    Lists who can see or edit each Copilot Space of an org or user, as
    "SPACE: ACTOR" (a user's login, or a team's slug). GitHub pages the
    spaces by cursor, so a full first page notes that more weren't read.

    Args:
        api (callable): The API function from make_api.
        base (str): /orgs/ORG or /users/LOGIN.

    Returns:
        list[str]: "SPACE: ACTOR" entries.
    """
    spaces = (api("GET", f"{base}/copilot-spaces?per_page=100") or {}).get("spaces", [])
    found = []
    for space in spaces:
        path = f"{base}/copilot-spaces/{int(space['number'])}/collaborators"
        for actor in (api("GET", path) or {}).get("collaborators", []):
            found.append(f"{space['name']}: {actor.get('login') or actor.get('slug')}")
    if len(spaces) >= 100:
        found.append("(more spaces not read)")
    return found


def limit_found(
    limits: dict[str, Any] | None, allowed: Iterable[str] = ()
) -> list[str]:
    """
    limit_found

    Describes a temporary interaction limit that isn't on the allowlist.

    Args:
        limits (dict | None): The interaction-limits response.
        allowed (iterable[str]): Limits allowed, by GitHub's name (e.g.
            "existing_users").

    Returns:
        list[str]: The limit and its expiry, or [] when there's none or it's
        allowed.
    """
    if not limits or not limits.get("limit") or limits["limit"] in allowed:
        return []
    return [f"{limits['limit']} until {limits.get('expires_at')}"]


def run_audits(audits: Iterable[Audit], skip: Iterable[str] = ()) -> bool:
    """
    run_audits

    Runs read-only checks and logs each: a check passes when it finds
    nothing wrong (only notes, shown as its details), and fails with what it
    found. A check the policy's skip_checks names, one that raises Skip, and
    one GitHub refuses for the plan (REQ-004) get a skip line instead.

    Args:
        audits (list[tuple[str, callable]]): (label, check).
        skip (iterable[str]): Labels of checks to leave out.

    Returns:
        bool: True if any check found something or couldn't read.
    """
    failed = False
    skipped = set(skip)
    for label, check in audits:
        if label in skipped:
            item("skip", f"{label}: left out by the policy (skip_checks)")
            continue
        try:
            found = check()
        except Skip as why:
            item("skip", f"{label}: {why}")
            continue
        except ApiError as err:
            if limit := plan_limit(err):
                item("skip", f"{label}: {limit}")
                continue
            item("fail", label, [f"can't read ({err})"])
            failed = True
            continue
        if all(isinstance(f, Note) for f in found):
            item("pass", label, found)
        else:
            item("fail", label, found)
            failed = True
    return failed


def run_steps(
    steps: Iterable[Step],
    check: Callable[[Step], list[str]],
    change: Callable[[Step], list[str]],
    apply: bool,
    unread: dict[str, str] | None = None,
    skip: Iterable[str] = (),
) -> bool:
    """
    run_steps

    Checks, or applies, each planned setting and logs it. A SKIP step only
    prints its skip line; a step the policy's skip_checks names, one that
    raises Skip, and one GitHub refuses for the plan (REQ-004) get a skip
    line; a step whose wanted value couldn't be read fails without running.

    Args:
        steps (iterable[Step]): (label, method, path, body).
        check (callable): Reads a step's current state; returns what differs.
        change (callable): Applies a step; returns what's still wrong.
        apply (bool): Change settings instead of only checking them.
        unread (dict[str, str] | None): Labels whose wanted value couldn't be
            read, with why.
        skip (iterable[str]): Labels to leave out.

    Returns:
        bool: True if any step failed.
    """
    failed = False
    unread = unread or {}
    skipped = set(skip)
    for step in steps:
        label, method, _, body = step
        if label in skipped:
            item("skip", f"{label}: left out by the policy (skip_checks)")
            continue
        if label in unread:
            item("fail", f"{label}: can't work out the wanted value", [unread[label]])
            failed = True
            continue
        if method == "SKIP":
            item("skip", f"{label}: {body}")
            continue
        try:
            found = change(step) if apply else check(step)
        except Skip as why:
            item("skip", f"{label}: {why}")
            continue
        except ApiError as err:
            if limit := plan_limit(err):
                item("skip", f"{label}: {limit}")
                continue
            found = [str(err) if apply else f"can't read ({err})"]
        if apply:
            text = f"{label}: not applied" if found else f"{label}: applied"
        else:
            text = label
        item("fail" if found else "pass", text, found)
        failed = failed or bool(found)
    return failed


def preferences(run: Callable[[], bool]) -> bool:
    """
    preferences

    Logs the Preferences section: its checks, or with check_preferences
    false, only one line saying they're left out, reading nothing (REQ-006).

    Args:
        run (callable): Runs the preference steps and checks; returns whether
            any failed.

    Returns:
        bool: True if a preference failed.
    """
    section("Preferences")
    if not policy.POLICY["check_preferences"]:
        item("skip", PREFERENCES_OFF)
        return False
    return run()


def fields(
    current: dict[str, Any],
    equal: dict[str, Any] | None = None,
    filled: Iterable[str] = (),
    empty: Iterable[str] = (),
) -> list[str]:
    """
    fields

    Compares profile-style fields: exact values, fields that must be set and
    fields that must be empty.

    Args:
        current (dict): The GET response.
        equal (dict | None): Fields and their wanted values.
        filled (iterable[str]): Fields that must be non-empty.
        empty (iterable[str]): Fields that must be empty.

    Returns:
        list[str]: What differs.
    """
    found = diff(equal or {}, current)
    found += [
        f"{key}: want it set, have {current.get(key)!r}"
        for key in filled
        if not current.get(key)
    ]
    found += [
        f"{key}: want it empty, have {current.get(key)!r}"
        for key in empty
        if current.get(key)
    ]
    return found


def left_out(name: str, why: str) -> None:
    """
    left_out

    Logs the one line for a repo the policy leaves out of the run, outside
    any section.

    Args:
        name (str): OWNER/REPO.
        why (str): Which policy setting leaves it out.
    """
    if CURRENT["node"] is None:
        # Nothing is open yet (--apply OWNER/REPO): the line still goes in the
        # report, under a node of its own, without a heading line.
        node = {"name": name, "kind": "skipped", "items": [], "repos": []}
        RESULTS.append(node)
        CURRENT["node"] = node
    CURRENT["section"] = ""
    item("skip", f"{name}: left out by the policy ({why})")


def write_report(path: str, title: str) -> None:
    """
    write_report

    Writes everything logged so far as one self-contained HTML page: owners
    and their public, private and forked repos as collapsible groups, with
    counts per group, a filter by result, and grouping by section or result.

    Args:
        path (str): Where to write the page.
        title (str): The page heading, e.g. "Check" or "Apply".

    The page comes from report_template.html, with @TITLE@ and @DATA@ filled in.
    """
    # Escaped so no text from GitHub can change how the HTML parser reads the
    # page's script element.
    data = (
        json.dumps(RESULTS)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    template = (Path(__file__).parent / "report_template.html").read_text()
    page = template.replace("@TITLE@", html.escape(title)).replace("@DATA@", data)
    with open(path, "w", encoding="utf-8") as out:
        out.write(page)


def markdown(text: str) -> str:
    """
    markdown

    Shows text from GitHub literally in Markdown: as a code span, where
    GitHub renders no HTML, links, autolinks or formatting. Backticks would
    end the span and newlines the line, so they become ' and spaces; | is
    escaped so it can't split a table cell.

    Args:
        text (str): Any text.

    Returns:
        str: The text as a code span, or "" for empty text.
    """
    if not text:
        return ""
    plain = text.replace("`", "'").replace("\r", " ").replace("\n", " ")
    return "`" + plain.replace("|", "\\|") + "`"


def write_summary(path: str) -> None:
    """
    write_summary

    Appends the run's summary for the GitHub Actions run page: the count of
    each result per owner and repo, then every failed line with its details.

    Args:
        path (str): The file GitHub gives in GITHUB_STEP_SUMMARY.
    """
    lines = ["## github-settings", "", "| Owner or repo | ✔ | ✘ | skipped |"]
    lines.append("|---|---|---|---|")
    failures = []
    for owner in RESULTS:
        for node in [owner, *owner["repos"]]:
            if node.get("kind") == "skipped":
                # Its one line already names it (see left_out), as in summary().
                continue
            counts = {s: sum(i["state"] == s for i in node["items"]) for s in MARKS}
            lines.append(
                f"| {markdown(node['name'])} | {counts['pass']} | {counts['fail']} "
                f"| {counts['skip']} |"
            )
            for i in node["items"]:
                if i["state"] == "fail":
                    failures.append(
                        f"- **{markdown(node['name'])}**: {markdown(i['text'])}"
                    )
                    failures += [f"  - {markdown(d)}" for d in i["details"]]
    lines += ["", "### Needs attention", "", *(failures or ["Nothing."]), ""]
    with open(path, "a", encoding="utf-8") as out:
        out.write("\n".join(lines))
