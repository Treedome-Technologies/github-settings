"""
github-settings

Checks, and with --apply sets, every setting of the owner's GitHub account,
the organizations it administers and their repos that GitHub's REST or
GraphQL API can read, on any plan. Every setting has a right value, and every
one prints on every run. Asks for the token at the terminal every run. Safe to
re-run. Never changes a repo's visibility.

The wanted values live in the policy file (policy.toml, schema in
policy.example.toml), loaded by policy.py; repos.py, orgs.py and account.py
hold the checks, github.py the API access and output, and apicheck.py the
API snapshots.

Usage:
  github-settings            # check everything (read-only)
  github-settings --apply    # change what differs to what it should be
  github-settings --apply OWNER/REPO   # apply to that one repo only
  github-settings --ci       # CI: check with GitHub App tokens
  github-settings --policy PATH        # use another policy file
  github-settings --check-api            # compare GitHub's published APIs
  github-settings --update-api-snapshot  # rebuild the API snapshots from them
"""

import argparse
import getpass
import logging
import os
import re
import sys
from pathlib import Path
from typing import Any, NoReturn

from github_settings import apicheck, policy
from github_settings.account import app_account, personal_account
from github_settings.github import (
    ANSWER_SCOPES,
    RUN,
    Api,
    ApiError,
    heading,
    item,
    left_out,
    log,
    make_api,
    naming_paths,
    paint,
    summary,
    write_report,
    write_summary,
)
from github_settings.orgs import admin_orgs, report_org, run_org
from github_settings.repos import (
    CODEQL_STEP,
    RULESET_STEP,
    check_labels,
    codeql_languages,
    list_repos,
    report,
    run,
    skip_reason,
    targets,
)

######################################################################################
#                                      Globals                                       #
######################################################################################

# The HTML report, rewritten every run in the current directory (gitignored).
REPORT_PATH = "report.html"
# The policy file read when --policy isn't given, in the current directory.
POLICY_PATH = "policy.toml"
# Printed first by a CI run that may change settings.
CI_APPLY_WARNING = (
    "WARNING: --ci --apply: this run holds a write-capable credential that can "
    "change, and delete, every repo it reaches (allow_ci_apply in the policy)."
)

# An OWNER/REPO name as GitHub allows it; anything else could reshape the API path.
REPO_NAME = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")
# An account or org login.
OWNER_NAME = re.compile(r"[A-Za-z0-9-]+")
# A ruleset bypass actor in the policy: ACTOR_TYPE:ACTOR_ID:BYPASS_MODE.
BYPASS_ACTOR = re.compile(r"[A-Za-z]+:[0-9]*:[a-z_]+")
# The CI run's tokens: one "OWNER TOKEN" line per app installation.
TOKENS_ENV = "GITHUB_SETTINGS_TOKENS"
# The repo running a CI run, as GitHub Actions sets it.
RUNNER_REPO_ENV = "GITHUB_REPOSITORY"
# The repos an installation token can see, wrapped in {"repositories": [...]}.
INSTALLATION_REPOS = "/installation/repositories?per_page=100"
# The classic token scopes a terminal run needs (README → token table), each
# with the parent scopes that also meet it.
NEEDED_SCOPES = {
    "repo": (),
    "admin:org": (),
    "admin:org_hook": (),
    "user": (),
    "read:public_key": ("write:public_key", "admin:public_key"),
    "read:ssh_signing_key": ("write:ssh_signing_key", "admin:ssh_signing_key"),
    "read:gpg_key": ("write:gpg_key", "admin:gpg_key"),
    "read:packages": ("write:packages",),
    "gist": (),
    "codespace": (),
}

######################################################################################
#                                Functions / Classes                                 #
######################################################################################


def get_token() -> str:
    """
    get_token

    Asks for a GitHub token at the terminal, without echoing it. The token
    lives only in memory for this run; it's never read from a file or the gh
    login, so the script only runs for someone at a terminal with the token.

    Returns:
        str: The token.
    """
    try:
        interactive = sys.stdin.isatty()
    except ValueError:  # stdin is closed
        interactive = False
    if not interactive:
        raise SystemExit("github-settings needs a terminal to ask for the token")
    token = getpass.getpass(
        "GitHub admin token (repo, admin:org, admin:org_hook, user, "
        "read:public_key, read:ssh_signing_key, read:gpg_key, read:packages, "
        "gist, codespace): "
    ).strip()
    if not token:
        raise SystemExit("no token given")
    return token


def check_scopes() -> None:
    """
    check_scopes

    Refuses a terminal run's token unless the first answer to it named every
    scope in NEEDED_SCOPES, or a parent of it (REQ-032). An answer without the
    scopes header means the token isn't a classic one; with nothing recorded
    the scopes can't be confirmed, so the run is refused the same way.

    Raises:
        SystemExit: Naming each missing scope, or when no scopes were named.
    """
    header = ANSWER_SCOPES.get("scopes")
    if header is None:
        raise SystemExit(
            "GitHub named no scopes for the token: it needs a classic token "
            f"with {', '.join(NEEDED_SCOPES)}"
        )
    have = {s.strip() for s in header.split(",")}
    missing = [s for s, up in NEEDED_SCOPES.items() if have.isdisjoint((s, *up))]
    if missing:
        raise SystemExit(f"the token lacks scopes the tool needs: {', '.join(missing)}")


def parse_args(argv: list[str]) -> argparse.Namespace:
    """
    parse_args

    Parses the command line.

    Args:
        argv (list[str]): Arguments without the program name.

    Returns:
        argparse.Namespace: apply: None to check, True to apply everywhere,
        or the OWNER/REPO to apply to alone; ci: use app tokens; policy: the
        policy file; check_api and update_api_snapshot: the API snapshot
        options.
    """
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--apply",
        nargs="?",
        const=True,
        type=repo_name,
        metavar="OWNER/REPO",
        help="change what differs to what it should be, everywhere or only in "
        "OWNER/REPO (default: check only)",
    )
    mode.add_argument(
        "--check-api",
        action="store_true",
        help="compare GitHub's published REST API description and GraphQL schema "
        "with the API snapshots (no token)",
    )
    mode.add_argument(
        "--update-api-snapshot",
        action="store_true",
        help="rebuild the API snapshots from GitHub's published REST API "
        "description and GraphQL schema (no token)",
    )
    parser.add_argument(
        "--ci",
        action="store_true",
        help=f"use GitHub App tokens from ${TOKENS_ENV}; with --apply only if the "
        "policy sets allow_ci_apply",
    )
    parser.add_argument(
        "--policy",
        default=POLICY_PATH,
        metavar="PATH",
        help=f"the policy file (default: {POLICY_PATH} in the current directory)",
    )
    args = parser.parse_args(argv)
    if args.ci and (args.check_api or args.update_api_snapshot):
        parser.error("--ci can't be combined with --check-api or --update-api-snapshot")
    return args


def load_policy(path: str) -> None:
    """
    load_policy

    Loads and validates the policy, then checks that every skip_checks label
    names a check and every ruleset bypass actor is well formed.

    Args:
        path (str): The policy file.

    Raises:
        SystemExit: Naming each offending key.
    """
    policy.load(path)
    labels = check_labels()
    tables = [("repo", policy.POLICY["repo"])]
    tables += [(f"repo_for.{k}", v) for k, v in policy.POLICY["repo_for"].items()]
    tables += [(f'repos."{k}"', v) for k, v in policy.POLICY["repos"].items()]
    found = [
        f"{where}.skip_checks: no check is labeled {name!r}"
        for where, table in tables
        for name in table.get("skip_checks", [])
        if name not in labels
    ]
    found += [
        f"{where}.ruleset_bypass_actors: not ACTOR_TYPE:ACTOR_ID:BYPASS_MODE: {entry!r}"
        for where, table in tables
        for entry in table.get("ruleset_bypass_actors", [])
        if not BYPASS_ACTOR.fullmatch(entry)
    ]
    if found:
        raise SystemExit(f"policy {path}: refused:\n  " + "\n  ".join(found))


def repo_name(text: str) -> str:
    """
    repo_name

    Validates an OWNER/REPO name from the command line.

    Args:
        text (str): The name as typed.

    Returns:
        str: The name.

    Raises:
        argparse.ArgumentTypeError: If it isn't a valid OWNER/REPO name.
    """
    if not REPO_NAME.fullmatch(text) or text.split("/")[1] in (".", ".."):
        raise argparse.ArgumentTypeError(f"not an OWNER/REPO name: {text!r}")
    return text


def app_tokens() -> list[tuple[str, str]]:
    """
    app_tokens

    Reads the CI run's installation tokens from the environment, one
    "OWNER TOKEN" line per installation, personal account first.

    Returns:
        list[tuple[str, str]]: (owner, token) pairs.

    Raises:
        SystemExit: If none are given or a line is malformed.
    """
    pairs = []
    for line in os.environ.get(TOKENS_ENV, "").splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2 or not OWNER_NAME.fullmatch(parts[0]):
            raise SystemExit(f"{TOKENS_ENV}: each line must be 'OWNER TOKEN'")
        pairs.append((parts[0], parts[1]))
    if not pairs:
        raise SystemExit(f"--ci needs {TOKENS_ENV}")
    return pairs


def check_with_app(
    pairs: list[tuple[str, str]], apply: bool | str | None = None
) -> int:
    """
    check_with_app

    The CI run: checks each installation's owner and the repos it can see,
    read-only unless apply is given (allowed by the policy's allow_ci_apply).
    An app can't read account settings, so a personal account gets a skip
    line for each of them instead (REQ-021).

    Args:
        pairs (list[tuple[str, str]]): (owner, installation token).
        apply (bool | str | None): None to check, True to apply everywhere,
            or the OWNER/REPO to apply to alone with its owner's token.

    Returns:
        int: 0 if everything is in place, 1 otherwise.
    """
    RUN["app"] = True
    apis = [
        (
            owner,
            naming_paths(make_api(token, writes=True) if apply else make_api(token)),
        )
        for owner, token in pairs
    ]
    confirm_installations(apis)
    confirm_not_public(apis)
    kinds: dict[str, str] = {}
    status = 0
    for owner, api in apis:
        try:
            kinds[owner] = api("GET", f"/users/{owner}")["type"]
        except ApiError as err:
            status |= unreadable(owner, err)
    me = next((o for o, kind in kinds.items() if kind == "User"), "")
    if isinstance(apply, str):
        owner = apply.split("/")[0].lower()
        mine = [api for o, api in apis if o.lower() == owner and o in kinds]
        if not mine:
            return status | unreadable(apply, ApiError(0, f"no token for {owner}"))
        return status | apply_one(mine[0], apply, me)
    for owner, api in apis:
        if owner not in kinds:
            continue
        if kinds[owner] == "User":
            app_account(owner)
        else:
            status |= (run_org if apply else report_org)(api, owner, me)
        status |= cover_repos(api, INSTALLATION_REPOS, me, bool(apply), "repositories")
    return status


def confirm_installations(apis: list[tuple[str, Api]]) -> None:
    """
    confirm_installations

    Confirms, before any other request, that each token is a GitHub App
    installation token: GitHub answers its installation's repo list only for
    one (REQ-023).

    Args:
        apis (list[tuple[str, callable]]): (owner, API function) per token.

    Raises:
        SystemExit: Naming the first owner whose token GitHub refuses there.
    """
    for owner, api in apis:
        try:
            api("GET", "/installation/repositories?per_page=1")
        except ApiError as err:
            raise SystemExit(
                f"--ci: the token for {owner} isn't a GitHub App installation "
                f"token ({err}); refusing to run"
            ) from None


def confirm_not_public(apis: list[tuple[str, Api]]) -> None:
    """
    confirm_not_public

    Confirms, before any check, that the repo running the CI run isn't
    public: a public repo's run logs and report artifact are public. Fails
    closed.

    Args:
        apis (list[tuple[str, callable]]): (owner, API function) per token.

    Raises:
        SystemExit: If GITHUB_REPOSITORY is unset or malformed, no token's
            owner is its owner, it can't be read, or it isn't clearly private.
    """
    repo = os.environ.get(RUNNER_REPO_ENV, "")
    if not REPO_NAME.fullmatch(repo) or repo.split("/")[1] in (".", ".."):
        raise SystemExit(
            f"--ci needs {RUNNER_REPO_ENV} (OWNER/REPO) to confirm the repo running "
            "it isn't public"
        )
    owner = repo.split("/")[0].lower()
    api = next((a for o, a in apis if o.lower() == owner), None)
    if api is None:
        raise SystemExit(
            f"--ci: no app token for {owner}, so it can't confirm {repo} isn't public"
        )
    try:
        info = api("GET", f"/repos/{repo}")
    except ApiError as err:
        raise SystemExit(
            f"--ci: can't read {repo} to confirm it isn't public ({err})"
        ) from None
    if info.get("private") is not True or info.get("visibility") == "public":
        raise SystemExit(
            f"--ci: {repo} isn't private, so its run logs and report would be "
            "public; refusing to run"
        )


def unreadable(name: str, err: ApiError) -> int:
    """
    unreadable

    Logs an owner or repo the tool couldn't read at all as one failed line,
    so the run carries on with the rest.

    Args:
        name (str): The owner or OWNER/REPO.
        err (ApiError): Why it couldn't be read.

    Returns:
        int: 1, the failed status.
    """
    heading(name, "unreadable")
    item("fail", "can't read it", [str(err)])
    return 1


def cover_repos(api: Api, path: str, me: str, apply: bool, key: str = "") -> int:
    """
    cover_repos

    Checks (or applies) one owner's repos, leaving out with one line each the
    ones the policy skips.

    Args:
        api (callable): The API function from make_api.
        path (str): The owner's repo list, as for list_repos.
        me (str): The token user's login.
        apply (bool): Change settings instead of only checking them.
        key (str): The list's key, as for list_repos.

    Returns:
        int: 0 if everything is in place, 1 otherwise.
    """
    status = 0
    try:
        repos = list_repos(api, path, key)
    except ApiError as err:
        item("fail", "repo list: can't read", [str(err)])
        return 1
    for info in repos:
        if why := skip_reason(info):
            left_out(info["full_name"], why)
    for info in repos:
        if not skip_reason(info):
            status |= cover_repo(api, info["full_name"], me, apply)
    return status


def cover_repo(api: Api, repo: str, me: str, apply: bool) -> int:
    """
    cover_repo

    Checks (or applies) one repo.

    Args:
        api (callable): The API function from make_api.
        repo (str): OWNER/REPO.
        me (str): The token user's login.
        apply (bool): Change settings instead of only checking them.

    Returns:
        int: 0 if everything is in place, 1 otherwise.
    """
    # A wanted value that can't be worked out fails only its own step.
    unread: dict[str, str] = {}
    try:
        checks, approvals = targets(api, repo)
    except ApiError as err:
        checks, approvals = [], 0
        unread[RULESET_STEP] = str(err)
    try:
        languages = codeql_languages(api, repo)
    except ApiError as err:
        languages = ["actions"]
        unread[CODEQL_STEP] = str(err)
    return (
        run(api, repo, checks, approvals, me, languages, unread)
        if apply
        else report(api, repo, checks, approvals, me, languages, unread)
    )


def apply_one(api: Api, name: str, me: str) -> int:
    """
    apply_one

    Applies the settings to a single repo, leaving the account, the
    organizations and every other repo alone. A repo the policy skips gets
    one line; an archived one is only checked.

    Args:
        api (callable): The API function from make_api.
        name (str): OWNER/REPO, as typed.
        me (str): The token user's login.

    Returns:
        int: 0 if everything is in place, 1 otherwise.
    """
    try:
        info = api("GET", f"/repos/{name}")
    except ApiError as err:
        return unreadable(name, err)
    if why := skip_reason(info):
        left_out(info["full_name"], why)
        return 0
    return cover_repo(api, info["full_name"], me, True)


# What can go wrong building a snapshot from a download: the request, the
# size cap, the parse, or a description shaped unlike GitHub's.
SNAPSHOT_ERRORS = (
    ApiError,
    OSError,
    ValueError,
    TypeError,
    AttributeError,
    KeyError,
    RecursionError,
)


def fresh_snapshots() -> tuple[dict[str, Any], dict[str, Any]] | None:
    """
    fresh_snapshots

    Builds the REST and GraphQL snapshots from GitHub's published REST API
    description and GraphQL schema, downloaded now without any token. A
    failure logs a failed line.

    Returns:
        tuple[dict, dict] | None: The REST and GraphQL snapshots, or None if
        either couldn't be built.
    """
    try:
        rest = apicheck.build_snapshot(apicheck.download_description())
    except SNAPSHOT_ERRORS as err:
        item("fail", "GitHub's REST API description: can't read", [str(err)])
        return None
    try:
        schema = apicheck.build_graphql_snapshot(apicheck.download_schema())
    except SNAPSHOT_ERRORS as err:
        item("fail", "GitHub's GraphQL schema: can't read", [str(err)])
        return None
    return rest, schema


def check_api() -> int:
    """
    check_api

    Compares GitHub's published REST API description and GraphQL schema with
    the committed snapshots, and logs every endpoint, field and input field
    added or gone as a failed line (REQ-026).

    Returns:
        int: 0 if they agree, 1 otherwise.
    """
    heading("GitHub API description", apicheck.API_KIND)
    fresh = fresh_snapshots()
    if fresh is None:
        return 1
    rest, schema = fresh
    changes = apicheck.compare(apicheck.read_snapshot(), rest)
    changes += apicheck.compare_graphql(
        apicheck.read_snapshot(apicheck.GRAPHQL_SNAPSHOT_PATH), schema
    )
    for line in changes:
        item("fail", line)
    if changes:
        log.warning(
            "Review each change (a new setting goes in the code, SETTINGS.md and "
            "policy.example.toml), "
            "then run --update-api-snapshot."
        )
        return 1
    item(
        "pass",
        "the API snapshots match GitHub's REST API description and GraphQL schema",
    )
    return 0


def update_api_snapshot() -> int:
    """
    update_api_snapshot

    Rewrites the committed REST and GraphQL snapshots from GitHub's published
    REST API description and GraphQL schema (REQ-027).

    Returns:
        int: 0 if they were rewritten, 1 otherwise.
    """
    heading("GitHub API description", apicheck.API_KIND)
    fresh = fresh_snapshots()
    if fresh is None:
        return 1
    rest, schema = fresh
    apicheck.write_snapshot(rest)
    apicheck.write_snapshot(schema, apicheck.GRAPHQL_SNAPSHOT_PATH)
    item("pass", f"API snapshot rewritten: {apicheck.SNAPSHOT_PATH}")
    item("pass", f"GraphQL snapshot rewritten: {apicheck.GRAPHQL_SNAPSHOT_PATH}")
    return 0


def unknown_fields() -> int:
    """
    unknown_fields

    Logs the GitHub API section: one failed line for each field a GitHub
    answer had that the API snapshot doesn't know. Logs nothing when there
    are none.

    Returns:
        int: 1 if any field was unknown, 0 otherwise.
    """
    if not apicheck.UNKNOWN:
        return 0
    heading("GitHub API", apicheck.API_KIND)
    for template, field in sorted(apicheck.UNKNOWN):
        item(
            "fail",
            f"new field from GitHub: {field} in {template}",
            [
                "if it's a setting, add it to the code, SETTINGS.md and "
                "policy.example.toml; then run --update-api-snapshot, or add it to "
                "API_EXTRA_FIELDS in apicheck.py if GitHub's description lacks it"
            ],
        )
    return 1


def main(argv: list[str] | None = None) -> int:
    """
    main

    Entry point: loads the policy, asks for a token, then checks (or with
    --apply, applies) the settings owner by owner: your personal account and
    its repos, then each organization you administer and its repos. --apply
    OWNER/REPO covers only that repo. Writes the HTML report and prints its
    path. With --ci, uses app tokens instead (applying only if the
    policy allows it), and writes the report and the run's summary without
    opening anything. Every run ends with any field GitHub
    answered with that the API snapshot doesn't know. --check-api and
    --update-api-snapshot only read GitHub's published REST API description
    and GraphQL schema.

    Args:
        argv (list[str] | None): Arguments; defaults to sys.argv[1:].

    Returns:
        int: 0 if everything is in place, 1 otherwise.
    """
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.check_api:
        return check_api()
    if args.update_api_snapshot:
        return update_api_snapshot()
    load_policy(args.policy)
    if args.ci and args.apply and not policy.POLICY["allow_ci_apply"]:
        raise SystemExit("--ci with --apply needs allow_ci_apply = true in the policy")
    apicheck.reset()
    if args.ci:
        pairs = app_tokens()
        if args.apply:
            log.warning(paint("31", CI_APPLY_WARNING))
        status = check_with_app(pairs, args.apply)
        status |= unknown_fields()
        write_report(REPORT_PATH, "apply (app)" if args.apply else "check (app)")
        summary()
        if path := os.environ.get("GITHUB_STEP_SUMMARY"):
            write_summary(path)
        return status
    api = naming_paths(make_api(get_token(), writes=bool(args.apply)))
    ANSWER_SCOPES.clear()
    try:
        user = api("GET", "/user")
    except ApiError as err:
        # Without the token's user there's nothing to cover.
        status = unreadable("the token's account", err)
        return finish(status, "apply" if args.apply else "check")
    check_scopes()
    me = user["login"]
    if isinstance(args.apply, str):
        status = apply_one(api, args.apply, me)
    else:
        try:
            orgs, orgs_error = admin_orgs(api), None
        except ApiError as err:
            orgs, orgs_error = [], err
        status = personal_account(api, user, orgs, bool(args.apply))
        if orgs_error:
            item("fail", "organizations you administer: can't list", [str(orgs_error)])
            status = 1
        status |= cover_repos(
            api, "/user/repos?affiliation=owner&per_page=100", me, bool(args.apply)
        )
        for org in orgs:
            status |= run_org(api, org, me) if args.apply else report_org(api, org, me)
            status |= cover_repos(
                api, f"/orgs/{org}/repos?type=all&per_page=100", me, bool(args.apply)
            )
    return finish(status, "apply" if args.apply else "check")


def finish(status: int, title: str) -> int:
    """
    finish

    Ends a terminal run: logs any unknown API fields, writes and opens the
    report, prints the summary and the closing line.

    Args:
        status (int): The run's status so far.
        title (str): The report's heading, "check" or "apply".

    Returns:
        int: 0 if everything is in place, 1 otherwise.
    """
    status |= unknown_fields()
    write_report(REPORT_PATH, title)
    summary()
    log.info("")
    path = str(Path(REPORT_PATH).resolve())
    log.info("Report: %s", path)
    if status:
        log.warning(paint("31", "Some settings need attention (see [✘] above)."))
    else:
        log.info(
            paint(
                "32",
                "Everything that can be checked is in place; SETTINGS.md lists the "
                "settings no API can read.",
            )
        )
    return status


def entry() -> NoReturn:
    """
    entry

    Runs main() as a command: logs only the message on each line, since the
    output is a checklist, and exits with main()'s status.
    """
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    sys.exit(main())
