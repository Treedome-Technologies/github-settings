"""
github

GitHub API access and output for github-settings: the API function with its
visibility guard, comparison helpers, and the checklist printing.
"""

import html
import http.client
import json
import logging
import os
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from github_settings.apicheck import API_KIND, note_fields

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
# change. A request to it is a POST, so a read-only run allows it only for a
# query (see query_only).
GRAPHQL_PATH = "/graphql"
# What GraphQL ignores before a document's first token: whitespace, commas, a
# byte order mark and # comments.
GRAPHQL_IGNORED = re.compile(r"(?:[\s,\ufeff]|#[^\n\r]*)*")
# The keyword that starts a named query.
GRAPHQL_QUERY = re.compile(r"query(?![_0-9A-Za-z])")
# Operations that change or stream things; a document naming either anywhere,
# even inside a string or comment, is never sent by a read-only run.
GRAPHQL_NOT_QUERY = re.compile(
    r"(?<![_0-9A-Za-z])(?:mutation|subscription)(?![_0-9A-Za-z])"
)

log = logging.getLogger(__name__)

# Checkbox and ANSI color for each result; colors only on a terminal, and never with
# NO_COLOR set.
MARKS = {
    "pass": ("[✔]", "32"),
    "fail": ("[✘]", "31"),
    "todo": ("[ ]", "33"),
    "skip": ("[-]", "90"),
}
# What each checkbox means, for the summary's legend.
MEANINGS = {
    "pass": "in place",
    "fail": "needs fixing",
    "todo": "check by hand",
    "skip": "skipped (not on GitHub Free, doesn't apply, or must be run manually "
    "via terminal with token)",
}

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
    """

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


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

    Logs a category heading within a repo, org or account: Managed, Reported,
    By hand or Preferences.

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
        state (str): "pass", "fail", "todo" (check by hand) or "skip".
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
        dict[str, int]: The whole run's count per result (pass, fail, todo, skip).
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
        str: For example "[✔]  12  [✘]   1  [ ]   4  [-]   0".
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


def query_only(method: str, path: str, body: Any) -> bool:
    """
    query_only

    Tells whether a request is a GraphQL query, which only reads: a POST to
    GRAPHQL_PATH whose body holds just "query" and "variables", with a
    document that starts with a query (named or the "{" shorthand) and never
    names a mutation or subscription. Anything else, or anything unclear, is
    not a query.

    Args:
        method (str): The HTTP method.
        path (str): The request path.
        body: The request body.

    Returns:
        bool: True only for a request that can't change anything.
    """
    if method != "POST" or path != GRAPHQL_PATH or not isinstance(body, dict):
        return False
    document = body.get("query")
    if body.keys() - {"query", "variables"} or not isinstance(document, str):
        return False
    if GRAPHQL_NOT_QUERY.search(document):
        return False
    # The pattern matches at the start (possibly nothing), so this strips only
    # what comes before the first token.
    start = GRAPHQL_IGNORED.sub("", document, count=1)
    return start.startswith("{") or GRAPHQL_QUERY.match(start) is not None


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
    refuses any request body that would touch visibility and, unless writes
    is True, any request other than GET or a GraphQL query, so a check can't
    change anything. Every GET answer's fields are checked against the API
    snapshot.

    Args:
        token (str): GitHub token with admin rights on the target repo.
        writes (bool): Allow requests that change things (only for --apply).

    Returns:
        callable: api(method, path, body=None) -> dict or None.
    """

    def api(method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        if method != "GET" and not writes and not query_only(method, path, body):
            raise ValueError(f"refusing {method} {path}: this run only reads")
        if refused := forbidden_keys(path, body):
            raise ValueError(f"refusing to send {sorted(refused)}")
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
        except urllib.error.HTTPError as err:
            raw = err.read().decode(errors="replace")
            try:
                message = json.loads(raw).get("message", raw)
            except ValueError, AttributeError:
                message = raw
            raise ApiError(err.code, message) from None
        except (OSError, http.client.HTTPException) as err:
            # Network errors and timeouts (URLError and TimeoutError are
            # OSErrors) fail like any other failed call.
            raise ApiError(0, f"network error: {err}") from None
        try:
            found = json.loads(raw) if raw else None
        except ValueError:
            raise ApiError(0, "GitHub's answer isn't JSON") from None
        if method == "GET":
            note_fields(path, found)
        return found

    return api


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


def secret_names(api: Api, path: str) -> list[str]:
    """
    secret_names

    Lists the names (never values) of an Actions, Dependabot or Codespaces
    secrets endpoint. Codespaces answers 404 where it isn't available, which
    means there are none.

    Args:
        api (callable): The API function from make_api.
        path (str): The secrets path, e.g. /repos/OWNER/REPO/actions/secrets.

    Returns:
        list[str]: Secret names.
    """
    try:
        found = api("GET", f"{path}?per_page=100") or {}
    except ApiError as err:
        if err.status == 404 and path.endswith("/codespaces/secrets"):
            return []
        raise
    return [s["name"] for s in found.get("secrets", [])]


def variable_names(api: Api, path: str) -> list[str]:
    """
    variable_names

    Lists the names of an Actions variables endpoint (repo, environment or org).

    Args:
        api (callable): The API function from make_api.
        path (str): The variables path, e.g. /repos/OWNER/REPO/actions/variables.

    Returns:
        list[str]: Variable names.
    """
    found = api("GET", f"{path}?per_page=100") or {}
    return [v["name"] for v in found.get("variables", [])]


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


def unexpected(found: Iterable[str], allowed: set[str]) -> list[str]:
    """
    unexpected

    Keeps the names that aren't on an allowlist.

    Args:
        found (list[str]): Names read from GitHub.
        allowed (set[str]): The allowlist.

    Returns:
        list[str]: Names not on the allowlist, each marked as such.
    """
    return [f"{name} (not allowlisted)" for name in found if name not in allowed]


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
    nothing wrong, and fails with what it found. A check the policy's
    skip_checks names gets a skip line instead.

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
        except ApiError as err:
            item("fail", label, [f"can't read ({err})"])
            failed = True
            continue
        if not found:
            item("pass", label)
        else:
            item("fail", label, found)
            failed = True
    return failed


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


def by_hand(
    checklist: Iterable[tuple[str, str]],
    preferences: Iterable[tuple[str, str]],
    preference_audits: Iterable[Audit],
    skip: Iterable[str] = (),
) -> bool:
    """
    by_hand

    Logs the By hand section (security settings no API can read) and the
    Preferences section (readable preferences checked, the rest with their
    wanted values).

    Args:
        checklist (iterable[tuple[str, str]]): ("page → setting", wanted value).
        preferences (iterable[tuple[str, str]]): ("page → setting", wanted value).
        preference_audits (list[tuple[str, callable]]): Readable preferences, as for
            run_audits.
        skip (iterable[str]): Labels of readable preferences to leave out.

    Returns:
        bool: True if a readable preference is wrong.
    """
    section("By hand")
    for setting, want in checklist:
        item("todo", f"Settings → {setting}: {want}")
    section("Preferences")
    failed = run_audits(preference_audits, skip)
    for setting, want in preferences:
        item("todo", f"Settings → {setting}: {want}")
    return failed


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
    lines = ["## github-settings", "", "| Owner or repo | ✔ | ✘ | by hand | skipped |"]
    lines.append("|---|---|---|---|---|")
    failures = []
    for owner in RESULTS:
        for node in [owner, *owner["repos"]]:
            if node.get("kind") == "skipped":
                # Its one line already names it (see left_out), as in summary().
                continue
            counts = {s: sum(i["state"] == s for i in node["items"]) for s in MARKS}
            lines.append(
                f"| {markdown(node['name'])} | {counts['pass']} | {counts['fail']} "
                f"| {counts['todo']} | {counts['skip']} |"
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
