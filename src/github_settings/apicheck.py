"""
apicheck

Watches GitHub's APIs for changes (REQ-026 to REQ-028). The REST snapshot
holds the answer fields of every GET the tool reads, the endpoints that change
watched settings, and the request-body fields of their PUTs and PATCHes, built
from GitHub's published OpenAPI description; the GraphQL snapshot holds the
fields of the watched types and the input fields of the watched mutations,
built from GitHub's published GraphQL schema. A fresh pair is compared with
the committed one, and fields in live answers that the REST snapshot doesn't
know are flagged.
"""

import json
import re
import urllib.request
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

######################################################################################
#                                      Globals                                       #
######################################################################################

# GitHub's official OpenAPI description of api.github.com, for the API version
# the tool uses (MIT licensed). Downloaded without any token.
DESCRIPTION_URL = (
    "https://raw.githubusercontent.com/github/rest-api-description/main/"
    "descriptions/api.github.com/api.github.com.2022-11-28.json"
)
# GitHub's published GraphQL schema (SDL), as its docs serve it. Downloaded
# without any token.
SCHEMA_URL = "https://docs.github.com/public/fpt/schema.docs.graphql"
# The downloads stop beyond these sizes (the description is about 14 MB, the
# schema about 2 MB).
MAX_DESCRIPTION_BYTES = 64 * 1024 * 1024
MAX_SCHEMA_BYTES = 16 * 1024 * 1024
DOWNLOAD_TIMEOUT = 120

# The committed snapshots, rewritten by --update-api-snapshot.
SNAPSHOT_PATH = Path(__file__).parent / "api_snapshot.json"
GRAPHQL_SNAPSHOT_PATH = Path(__file__).parent / "graphql_snapshot.json"
# The REST snapshot's key for whether each read is available to GitHub Apps,
# named as GitHub's description names it.
APPS = "enabledForGitHubApps"

# Methods whose endpoints change things, watched for new ones.
WRITE_METHODS = ("put", "patch", "delete")
# Methods whose watched endpoints' request-body fields the snapshot keeps.
BODY_METHODS = ("put", "patch")

# The report kind of the API sections' headings.
API_KIND = "API snapshot"

# GitHub's REST API, watched for changes (REQ-026, REQ-027). API_READS: the
# GETs this tool reads that return settings, as GitHub's path templates; the
# API snapshot keeps each one's answer fields. Left out: reads that list
# people, keys, repos, packages, apps, runs, files, gists or issue types (their
# fields aren't settings and change often), languages (keyed by language
# name), answers with no body (vulnerability-alerts, public_members), and
# content exclusions (keyed by repo name).
API_READS = (
    "/user",
    "/user/emails",
    "/user/interaction-limits",
    "/user/codespaces/secrets",
    "/orgs/{org}",
    "/orgs/{org}/interaction-limits",
    "/orgs/{org}/interaction-limits/pulls/creation-cap",
    "/orgs/{org}/hooks",
    "/orgs/{org}/actions/secrets",
    "/orgs/{org}/dependabot/secrets",
    "/orgs/{org}/codespaces/secrets",
    "/orgs/{org}/agents/secrets",
    "/orgs/{org}/actions/variables",
    "/orgs/{org}/agents/variables",
    "/orgs/{org}/private-registries",
    "/orgs/{org}/actions/oidc/customization/sub",
    "/orgs/{org}/actions/oidc/customization/properties/repo",
    "/orgs/{org}/organization-roles",
    "/orgs/{org}/properties/schema",
    "/orgs/{org}/properties/installations",
    "/orgs/{org}/rulesets",
    "/orgs/{org}/code-security/configurations",
    "/orgs/{org}/code-security/configurations/defaults",
    "/orgs/{org}/code-scanning/ai-scan",
    "/orgs/{org}/dependabot/repository-access",
    "/orgs/{org}/settings/immutable-releases",
    "/orgs/{org}/actions/permissions",
    "/orgs/{org}/actions/permissions/selected-actions",
    "/orgs/{org}/actions/permissions/artifact-and-log-retention",
    "/orgs/{org}/actions/permissions/fork-pr-contributor-approval",
    "/orgs/{org}/actions/permissions/fork-pr-workflows-private-repos",
    "/orgs/{org}/actions/permissions/workflow",
    "/orgs/{org}/actions/permissions/self-hosted-runners",
    "/orgs/{org}/actions/policies",
    "/orgs/{org}/actions/runner-groups",
    "/orgs/{org}/copilot/billing",
    "/orgs/{org}/copilot/coding-agent/permissions",
    "/orgs/{org}/copilot/policies/code-review",
    "/orgs/{org}/copilot/code-review/runner",
    "/orgs/{org}/copilot/code-review/settings",
    "/orgs/{org}/secret-scanning/pattern-configurations",
    "/orgs/{org}/copilot-spaces",
    "/orgs/{org}/copilot-spaces/{space_number}/collaborators",
    "/users/{username}/copilot-spaces",
    "/users/{username}/copilot-spaces/{space_number}/collaborators",
    "/organizations/{org}/settings/billing/budgets",
    "/organizations/{org}/actions/cache/retention-limit",
    "/organizations/{org}/actions/cache/storage-limit",
    "/repos/{owner}/{repo}",
    "/repos/{owner}/{repo}/immutable-releases",
    "/repos/{owner}/{repo}/actions/permissions",
    "/repos/{owner}/{repo}/actions/permissions/selected-actions",
    "/repos/{owner}/{repo}/actions/permissions/artifact-and-log-retention",
    "/repos/{owner}/{repo}/actions/permissions/fork-pr-contributor-approval",
    "/repos/{owner}/{repo}/actions/permissions/fork-pr-workflows-private-repos",
    "/repos/{owner}/{repo}/actions/permissions/workflow",
    "/repos/{owner}/{repo}/actions/permissions/access",
    "/repos/{owner}/{repo}/actions/policies",
    "/repos/{owner}/{repo}/actions/runners",
    "/repos/{owner}/{repo}/actions/oidc/customization/sub",
    "/repos/{owner}/{repo}/actions/cache/retention-limit",
    "/repos/{owner}/{repo}/actions/cache/storage-limit",
    "/repos/{owner}/{repo}/actions/secrets",
    "/repos/{owner}/{repo}/actions/variables",
    "/repos/{owner}/{repo}/agents/secrets",
    "/repos/{owner}/{repo}/agents/variables",
    "/repos/{owner}/{repo}/private-vulnerability-reporting",
    "/repos/{owner}/{repo}/automated-security-fixes",
    "/repos/{owner}/{repo}/code-scanning/default-setup",
    "/repos/{owner}/{repo}/code-scanning/ai-scan",
    "/repos/{owner}/{repo}/code-security-configuration",
    "/repos/{owner}/{repo}/code-quality/setup",
    "/repos/{owner}/{repo}/copilot/code-review/settings",
    "/repos/{owner}/{repo}/copilot/cloud-agent/configuration",
    "/repos/{owner}/{repo}/dependabot/runner-settings",
    "/repos/{owner}/{repo}/interaction-limits/pulls/creation-cap",
    "/repos/{owner}/{repo}/rulesets",
    "/repos/{owner}/{repo}/rulesets/{ruleset_id}",
    "/repos/{owner}/{repo}/properties/values",
    "/repos/{owner}/{repo}/branches/{branch}/protection",
    "/repos/{owner}/{repo}/environments",
    "/repos/{owner}/{repo}/environments/{environment_name}/secrets",
    "/repos/{owner}/{repo}/environments/{environment_name}/variables",
    "/repos/{owner}/{repo}/interaction-limits",
    "/repos/{owner}/{repo}/hooks",
    "/repos/{owner}/{repo}/pages",
    "/repos/{owner}/{repo}/dependabot/secrets",
    "/repos/{owner}/{repo}/codespaces/secrets",
    "/repos/{owner}/{repo}/autolinks",
    "/repos/{owner}/{repo}/topics",
)
# Objects whose own keys are settings too, kept as "OBJECT.KEY": new security
# toggles appear in a repo's security_and_analysis.
API_NESTED_FIELDS = ("security_and_analysis",)
# Fields GitHub answers with that its description lacks: treated as known.
# Template -> field names, as in API_READS and the snapshot.
API_EXTRA_FIELDS = {
    "/orgs/{org}": {"secret_scanning_validity_checks_enabled"},
    "/repos/{owner}/{repo}": {"security_and_analysis.secret_scanning_validity_checks"},
}
# Changes watched in GitHub's description: PUT, PATCH and DELETE endpoints
# under these paths, in every category but the data-only ones below (new ways
# to change things).
WATCHED_PREFIXES = (
    "/repos/{owner}/{repo}",
    "/orgs/{org}",
    "/organizations/{org}",
    "/user",
)
# Categories whose endpoints change content or data, never a setting (SETTINGS.md
# → Not settings), and reference data with no writes at all.
UNWATCHED_CATEGORIES = {
    # Your own stars, watching and notification threads.
    "activity",
    # Security campaigns: work items over alerts.
    "campaigns",
    # Commit comments, git refs and objects: repo content.
    "commits",
    "git",
    # Dependency snapshots submitted to the graph, and SBOM exports: data.
    "dependency-graph",
    # Gists are content; the gist allowlists only read them.
    "gists",
    # Issues, pull requests, reviews, projects' items, reactions, releases and
    # security advisories: content.
    "issues",
    "projects",
    "pulls",
    "reactions",
    "releases",
    "security-advisories",
    # Exports and imports: actions on data, not settings.
    "migrations",
    # Copilot agent tasks: work items.
    "agent-tasks",
    # Reporting a leaked credential: an action.
    "credentials",
    # Reference data and search, with no writes.
    "classroom",
    "codes-of-conduct",
    "emojis",
    "gitignore",
    "licenses",
    "markdown",
    "meta",
    "metrics",
    "rate-limit",
    "search",
}

# GitHub's GraphQL API, watched for changes (REQ-027): the fields of the
# objects the tool reads settings from, the setting types they return, and the
# input fields of the mutations that change settings.
WATCHED_ROOT_TYPES = ("Repository", "Organization", "User")
WATCHED_TYPES = (
    "AnnouncementBanner",
    "IpAllowListEntry",
    "MergeQueueConfiguration",
    "OrganizationCopilotCodeReviewPolicy",
    "OrganizationCopilotCodeReviewRunnerConfiguration",
    "OrganizationCopilotCodeReviewSettings",
    "OrganizationIdentityProvider",
    "PullRequestCreationCapConfig",
    "RepositoryCopilotCodeReviewSettings",
    "UserStatus",
    "VerifiableDomain",
)
WATCHED_MUTATIONS = (
    "update*Setting*",
    "update*Policy*",
    "updateRepository*",
    "updateOrganization*",
)

# One token of GraphQL's schema language: a block string, a string, a
# comment, punctuation, a name, a number, or any other character.
SDL_TOKEN = re.compile(
    r'"""(?:[^"\\]|\\.|"(?!""))*"""|"(?:[^"\\\n]|\\.)*"|#[^\n]*|\.\.\.'
    r"|[!$():=@\[\]{}|&]|[_A-Za-z][_0-9A-Za-z]*|-?[0-9][0-9.eE+-]*|\S"
)
# Definitions whose fields the GraphQL snapshot can hold.
SDL_FIELDED = ("type", "interface", "input")
# Brackets that open a group, with the one that closes each.
SDL_GROUPS = {"(": ")", "[": "]", "{": "}"}

# Every (template, field) a live answer had that the snapshot doesn't know,
# collected during a run and reported at its end.
UNKNOWN: set[tuple[str, str]] = set()
# The snapshot's fields per template, loaded once per run (None: not yet).
KNOWN: dict[str, Any] = {"fields": None}

# Most schemas one answer may expand into; GitHub's largest use a few hundred.
MAX_SCHEMA_NODES = 20000

######################################################################################
#                                Functions / Classes                                 #
######################################################################################


def download(url: str, limit: int) -> bytes:
    """
    download

    Downloads one of GitHub's published API descriptions over HTTPS, with no
    token and no redirect followed off api.github.com (the installed opener
    refuses those).

    Args:
        url (str): The fixed https:// URL.
        limit (int): The most bytes to accept.

    Returns:
        bytes: The file.

    Raises:
        ValueError: If it's larger than the limit.
    """
    # The URL is one of the fixed https:// constants above; no header carries a
    # token.
    req = urllib.request.Request(url)  # noqa: S310
    with urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT) as resp:  # noqa: S310
        raw: bytes = resp.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"{url}: larger than {limit} bytes")
    return raw


def download_description() -> dict[str, Any]:
    """
    download_description

    Downloads GitHub's REST API description and parses it as plain JSON.

    Returns:
        dict: The OpenAPI description.

    Raises:
        ValueError: If it's too large or isn't a JSON object.
    """
    found = json.loads(download(DESCRIPTION_URL, MAX_DESCRIPTION_BYTES))
    if not isinstance(found, dict):
        raise ValueError("description isn't a JSON object")
    return found


def download_schema() -> str:
    """
    download_schema

    Downloads GitHub's published GraphQL schema.

    Returns:
        str: The schema in GraphQL's schema language.

    Raises:
        ValueError: If it's too large or isn't UTF-8.
    """
    return download(SCHEMA_URL, MAX_SCHEMA_BYTES).decode("utf-8")


def resolve(spec: dict[str, Any], node: Any) -> Any:
    """
    resolve

    Follows a local "$ref" (and any chain of them) in the description.

    Args:
        spec (dict): The OpenAPI description.
        node: A schema or response, possibly {"$ref": "#/..."}.

    Returns:
        The node it points to, or the node itself without a $ref.

    Raises:
        ValueError: If a $ref isn't local, doesn't resolve or loops.
    """
    for _ in range(32):
        if not isinstance(node, dict) or "$ref" not in node:
            return node
        ref = node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/"):
            raise ValueError(f"unsupported $ref: {ref!r}")
        node = spec
        for part in ref[2:].split("/"):
            node = node.get(part) if isinstance(node, dict) else None
        if node is None:
            raise ValueError(f"unresolved $ref: {ref}")
    raise ValueError("$ref chain too long")


def properties(
    spec: dict[str, Any], schema: Any, depth: int = 0, budget: list[int] | None = None
) -> dict[str, Any]:
    """
    properties

    Collects an answer schema's top-level properties: through $ref, merged
    over allOf, anyOf and oneOf, and for an array, its items' properties.

    Args:
        spec (dict): The OpenAPI description.
        schema: The schema.
        depth (int): Nesting so far, to stop a schema that loops.
        budget (list[int] | None): Schemas left to visit, shared by one call
            tree, so a schema that fans out widely can't run for long.

    Returns:
        dict[str, Any]: Property name -> its schema.

    Raises:
        ValueError: If the schema nests too deep or is too large.
    """
    if depth > 16:
        raise ValueError("schema nests too deep")
    budget = [MAX_SCHEMA_NODES] if budget is None else budget
    budget[0] -= 1
    if budget[0] < 0:
        raise ValueError("schema is too large")
    schema = resolve(spec, schema)
    if not isinstance(schema, dict):
        return {}
    found: dict[str, Any] = {}
    if isinstance(schema.get("properties"), dict):
        found.update(schema["properties"])
    for key in ("allOf", "anyOf", "oneOf"):
        for sub in schema.get(key) or []:
            found.update(properties(spec, sub, depth + 1, budget))
    if not found and "items" in schema:
        found.update(properties(spec, schema["items"], depth + 1, budget))
    return found


def json_schema(spec: dict[str, Any], node: Any) -> Any:
    """
    json_schema

    Finds the JSON schema of an answer or a request body: through $ref, its
    application/json content, or else its first content.

    Args:
        spec (dict): The OpenAPI description.
        node: A response or request body, possibly a $ref.

    Returns:
        The schema, or None if there's none.
    """
    node = resolve(spec, node)
    content = node.get("content") if isinstance(node, dict) else None
    media: Any = None
    if isinstance(content, dict):
        media = content.get("application/json") or next(iter(content.values()), None)
    return media.get("schema") if isinstance(media, dict) else None


def answer_fields(spec: dict[str, Any], template: str) -> list[str]:
    """
    answer_fields

    Lists the fields of one GET endpoint's 200 answer, plus "OBJECT.KEY" for
    the keys of each API_NESTED_FIELDS object in it.

    Args:
        spec (dict): The OpenAPI description.
        template (str): The path template, e.g. /repos/{owner}/{repo}.

    Returns:
        list[str]: Sorted field names.

    Raises:
        ValueError: If the description has no GET for the template.
    """
    get = (spec.get("paths") or {}).get(template, {}).get("get")
    if not isinstance(get, dict):
        raise ValueError(f"no GET {template} in GitHub's description")
    props = properties(spec, json_schema(spec, (get.get("responses") or {}).get("200")))
    names = set(props)
    for nested in API_NESTED_FIELDS:
        if nested in props:
            names |= {f"{nested}.{k}" for k in properties(spec, props[nested])}
    return sorted(names)


def app_readable(spec: dict[str, Any], template: str) -> bool:
    """
    app_readable

    Says whether GitHub's description marks one GET endpoint available to
    GitHub Apps (x-github.enabledForGitHubApps).

    Args:
        spec (dict): The OpenAPI description.
        template (str): A path template answer_fields has checked.

    Returns:
        bool: True only when the description says so.
    """
    meta = spec["paths"][template]["get"].get("x-github") or {}
    return meta.get("enabledForGitHubApps") is True


def watched_operations(spec: dict[str, Any]) -> dict[str, Any]:
    """
    watched_operations

    Finds the description's operations that change things under
    WATCHED_PREFIXES, in every category but UNWATCHED_CATEGORIES.

    Args:
        spec (dict): The OpenAPI description.

    Returns:
        dict[str, Any]: "METHOD /path" -> its operation.
    """
    found: dict[str, Any] = {}
    for path, ops in (spec.get("paths") or {}).items():
        if not isinstance(ops, dict) or not any(
            path == p or path.startswith(p + "/") for p in WATCHED_PREFIXES
        ):
            continue
        for method in WRITE_METHODS:
            op = ops.get(method)
            meta = op.get("x-github") if isinstance(op, dict) else None
            if (
                isinstance(meta, dict)
                and meta.get("category") not in UNWATCHED_CATEGORIES
            ):
                found[f"{method.upper()} {path}"] = op
    return found


def watched_endpoints(spec: dict[str, Any]) -> list[str]:
    """
    watched_endpoints

    Lists the description's endpoints that change things under
    WATCHED_PREFIXES, in every category but UNWATCHED_CATEGORIES.

    Args:
        spec (dict): The OpenAPI description.

    Returns:
        list[str]: Sorted "METHOD /path" lines.
    """
    return sorted(watched_operations(spec))


def request_bodies(spec: dict[str, Any]) -> dict[str, list[str]]:
    """
    request_bodies

    Lists the top-level request-body fields of every watched PUT and PATCH
    endpoint: through $ref, merged over allOf, anyOf and oneOf.

    Args:
        spec (dict): The OpenAPI description.

    Returns:
        dict[str, list[str]]: "METHOD /path" -> its sorted body fields ([] for
        no body).

    Raises:
        ValueError: If a body schema has a bad $ref, nests too deep or is too
            large.
    """
    return {
        endpoint: sorted(properties(spec, json_schema(spec, op.get("requestBody"))))
        for endpoint, op in sorted(watched_operations(spec).items())
        if endpoint.split(" ", 1)[0].lower() in BODY_METHODS
    }


def build_snapshot(spec: dict[str, Any]) -> dict[str, Any]:
    """
    build_snapshot

    Builds the REST API snapshot from GitHub's description.

    Args:
        spec (dict): The OpenAPI description.

    Returns:
        dict: {"fields": {template: [field, ...]}, "endpoints": ["METHOD /path",
        ...], "bodies": {"METHOD /path": [field, ...]},
        "enabledForGitHubApps": {template: bool}}, each sorted.

    Raises:
        ValueError: If a template in API_READS isn't in the description.
    """
    return {
        "fields": {t: answer_fields(spec, t) for t in sorted(API_READS)},
        "endpoints": watched_endpoints(spec),
        "bodies": request_bodies(spec),
        APPS: {t: app_readable(spec, t) for t in sorted(API_READS)},
    }


def skip_group(tokens: list[str], i: int) -> int:
    """
    skip_group

    Steps over a bracketed group of schema tokens, nested groups included.

    Args:
        tokens (list[str]): The schema's tokens.
        i (int): Where the group opens.

    Returns:
        int: The index just past its closing bracket.

    Raises:
        IndexError: If the group never closes.
    """
    depth = 0
    while True:
        if tokens[i] in SDL_GROUPS:
            depth += 1
        elif tokens[i] in SDL_GROUPS.values():
            depth -= 1
        i += 1
        if depth == 0:
            return i


def type_ref(tokens: list[str], i: int) -> tuple[str, int]:
    """
    type_ref

    Reads a type reference such as "[String!]!".

    Args:
        tokens (list[str]): The schema's tokens.
        i (int): Where it starts.

    Returns:
        tuple[str, int]: The reference as written, and the index past it.

    Raises:
        ValueError: If a list type doesn't close.
    """
    if tokens[i] == "[":
        inner, i = type_ref(tokens, i + 1)
        if tokens[i] != "]":
            raise ValueError(f"GraphQL schema: want ']', have {tokens[i]!r}")
        text, i = f"[{inner}]", i + 1
    else:
        text, i = tokens[i], i + 1
    if tokens[i] == "!":
        text, i = text + "!", i + 1
    return text, i


def skip_extras(tokens: list[str], i: int) -> int:
    """
    skip_extras

    Steps over what may follow a field's or argument's type: a default value
    and directives.

    Args:
        tokens (list[str]): The schema's tokens.
        i (int): Just past the type.

    Returns:
        int: The index past them.
    """
    if tokens[i] == "=":
        i += 1
        i = skip_group(tokens, i) if tokens[i] in SDL_GROUPS else i + 1
    while tokens[i] == "@":
        i += 2
        if tokens[i] == "(":
            i = skip_group(tokens, i)
    return i


def field_list(
    tokens: list[str], i: int
) -> tuple[dict[str, tuple[str, dict[str, str]]], int]:
    """
    field_list

    Reads the fields of a type, interface or input, with their arguments.

    Args:
        tokens (list[str]): The schema's tokens.
        i (int): Just past the opening brace.

    Returns:
        tuple: {field: (type, {argument: type})}, and the index past the
        closing brace.

    Raises:
        ValueError: If a field has no type.
    """
    found: dict[str, tuple[str, dict[str, str]]] = {}
    while tokens[i] != "}":
        if tokens[i].startswith('"'):  # a description
            i += 1
            continue
        name, args = tokens[i], {}
        i += 1
        if tokens[i] == "(":
            i += 1
            while tokens[i] != ")":
                if tokens[i].startswith('"'):
                    i += 1
                    continue
                arg = tokens[i]
                args[arg], i = type_ref(tokens, i + 2)
                i = skip_extras(tokens, i)
            i += 1
        if tokens[i] != ":":
            raise ValueError(f"GraphQL schema: {name} has no type")
        kind, i = type_ref(tokens, i + 1)
        found[name] = (kind, args)
        i = skip_extras(tokens, i)
    return found, i + 1


def schema_types(text: str) -> dict[str, dict[str, tuple[str, dict[str, str]]]]:
    """
    schema_types

    Reads the types, interfaces and inputs of a GraphQL schema with their
    fields; everything else (enums, unions, scalars, directives) is skipped.

    Args:
        text (str): The schema in GraphQL's schema language.

    Returns:
        dict: {type: {field: (type, {argument: type})}}.

    Raises:
        ValueError: If the schema can't be read.
    """
    # Comments and commas mean nothing in GraphQL's schema language.
    tokens = [t for t in SDL_TOKEN.findall(text) if not t.startswith(("#", ","))]
    found: dict[str, dict[str, tuple[str, dict[str, str]]]] = {}
    i = 0
    try:
        while i < len(tokens):
            if tokens[i] in SDL_FIELDED and i + 1 < len(tokens):
                name, i = tokens[i + 1], i + 2
                while tokens[i] != "{":
                    i = skip_group(tokens, i) if tokens[i] == "(" else i + 1
                fields, i = field_list(tokens, i + 1)
                found.setdefault(name, {}).update(fields)
            else:
                i = skip_group(tokens, i) if tokens[i] in SDL_GROUPS else i + 1
    except IndexError:
        raise ValueError("GraphQL schema ends early") from None
    return found


def build_graphql_snapshot(text: str) -> dict[str, Any]:
    """
    build_graphql_snapshot

    Builds the GraphQL snapshot from GitHub's schema: each watched type's
    fields, and each watched mutation's input fields, as "name: Type".

    Args:
        text (str): The schema in GraphQL's schema language.

    Returns:
        dict: {"types": {type: [field, ...]}, "mutations": {mutation: [field,
        ...]}}, each sorted.

    Raises:
        ValueError: If a watched type or a mutation's input type is missing.
    """
    types = schema_types(text)

    def listed(name: str) -> list[str]:
        if name not in types:
            raise ValueError(f"no GraphQL type {name} in GitHub's schema")
        return sorted(f"{field}: {kind}" for field, (kind, _) in types[name].items())

    mutations = {
        name: listed(args["input"].strip("[]!")) if "input" in args else []
        for name, (_, args) in sorted(types.get("Mutation", {}).items())
        if any(fnmatchcase(name, p) for p in WATCHED_MUTATIONS)
    }
    return {
        "types": {t: listed(t) for t in sorted({*WATCHED_ROOT_TYPES, *WATCHED_TYPES})},
        "mutations": mutations,
    }


def snapshot_text(snapshot: dict[str, Any]) -> str:
    """
    snapshot_text

    Formats a snapshot as the committed file holds it: sorted keys, one item
    per line, so a change reads as a small diff.

    Args:
        snapshot (dict): As from build_snapshot or build_graphql_snapshot.

    Returns:
        str: The JSON text, ending in a newline.
    """
    return json.dumps(snapshot, indent=2, sort_keys=True) + "\n"


def read_snapshot(path: Path | None = None) -> dict[str, Any]:
    """
    read_snapshot

    Reads a committed snapshot.

    Args:
        path (Path | None): GRAPHQL_SNAPSHOT_PATH, or None for SNAPSHOT_PATH.

    Returns:
        dict: As from build_snapshot or build_graphql_snapshot.
    """
    text = (path or SNAPSHOT_PATH).read_text(encoding="utf-8")
    found: dict[str, Any] = json.loads(text)
    return found


def write_snapshot(snapshot: dict[str, Any], path: Path | None = None) -> None:
    """
    write_snapshot

    Rewrites a committed snapshot.

    Args:
        snapshot (dict): As from build_snapshot or build_graphql_snapshot.
        path (Path | None): GRAPHQL_SNAPSHOT_PATH, or None for SNAPSHOT_PATH.
    """
    (path or SNAPSHOT_PATH).write_text(snapshot_text(snapshot), encoding="utf-8")


def compare(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """
    compare

    Lists every difference between two REST snapshots: endpoints, answer
    fields and request-body fields added or gone, and reads whose
    availability to GitHub Apps changed.

    Args:
        old (dict): The committed snapshot.
        new (dict): A fresh one from GitHub's description.

    Returns:
        list[str]: One line per difference, sorted: endpoints, then answer
        fields, then body fields, then availability to GitHub Apps.
    """
    old_eps, new_eps = set(old.get("endpoints", [])), set(new.get("endpoints", []))
    lines = [f"new endpoint from GitHub: {e}" for e in sorted(new_eps - old_eps)]
    lines += [f"endpoint gone from GitHub: {e}" for e in sorted(old_eps - new_eps)]
    lines += changed(old.get("fields", {}), new.get("fields", {}), "field", "in")
    lines += changed(old.get("bodies", {}), new.get("bodies", {}), "body field", "in")
    was, now = old.get(APPS, {}), new.get(APPS, {})
    lines += [
        f"GitHub Apps' access to {t} changed from GitHub: {was.get(t)} -> {now.get(t)}"
        for t in sorted(set(was) | set(now))
        if was.get(t) != now.get(t)
    ]
    return lines


def compare_graphql(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """
    compare_graphql

    Lists every difference between two GraphQL snapshots: watched types and
    mutations added or gone, and their fields.

    Args:
        old (dict): The committed snapshot.
        new (dict): A fresh one from GitHub's schema.

    Returns:
        list[str]: One line per difference, sorted: types, then mutations.
    """
    lines = []
    for key, what in (("types", "GraphQL type"), ("mutations", "GraphQL mutation")):
        was, now = old.get(key, {}), new.get(key, {})
        lines += [f"new {what} from GitHub: {n}" for n in sorted(set(now) - set(was))]
        lines += [f"{what} gone from GitHub: {n}" for n in sorted(set(was) - set(now))]
        field = "GraphQL field" if key == "types" else "GraphQL input field"
        lines += changed(
            {k: v for k, v in was.items() if k in now},
            {k: v for k, v in now.items() if k in was},
            field,
            "of",
        )
    return lines


def changed(
    old: dict[str, list[str]], new: dict[str, list[str]], what: str, where: str
) -> list[str]:
    """
    changed

    Lists the items added to or gone from each list of two snapshot maps.

    Args:
        old (dict[str, list[str]]): The committed map.
        new (dict[str, list[str]]): A fresh one.
        what (str): What an item is, e.g. "field".
        where (str): The word before the key, e.g. "in".

    Returns:
        list[str]: "new WHAT from GitHub: ITEM WHERE KEY" and "WHAT gone from
        GitHub: ITEM WHERE KEY" lines, sorted by key.
    """
    lines = []
    for key in sorted(set(old) | set(new)):
        was, now = set(old.get(key, [])), set(new.get(key, []))
        added, gone = sorted(now - was), sorted(was - now)
        lines += [f"new {what} from GitHub: {f} {where} {key}" for f in added]
        lines += [f"{what} gone from GitHub: {f} {where} {key}" for f in gone]
    return lines


def match(path: str, templates: list[str]) -> str | None:
    """
    match

    Finds the path template a request path belongs to: literal segments match
    exactly, a {param} matches one segment, and a trailing {path} the rest.
    The template with the most literal segments wins.

    Args:
        path (str): A request path, with or without a query string.
        templates (list[str]): Path templates.

    Returns:
        str | None: The matching template, or None.
    """
    parts = path.split("?", 1)[0].split("/")
    best, best_literals = None, -1
    for template in templates:
        want = template.split("/")
        if want[-1] == "{path}" and len(parts) >= len(want):
            have = parts[: len(want) - 1]
            want = want[:-1]
        elif len(want) == len(parts):
            have = parts
        else:
            continue
        literals = 0
        for w, h in zip(want, have, strict=True):
            if w.startswith("{"):
                if not h:
                    break
            elif w == h:
                literals += 1
            else:
                break
        else:
            if literals > best_literals:
                best, best_literals = template, literals
    return best


def answer_keys(answer: Any) -> set[str]:
    """
    answer_keys

    Lists the fields of a live answer the way the snapshot keeps them: an
    object's keys plus "OBJECT.KEY" for API_NESTED_FIELDS, or for a list,
    those of every item.

    Args:
        answer: A parsed GitHub answer.

    Returns:
        set[str]: The field names; empty for anything else.
    """
    if isinstance(answer, list):
        return set().union(*(answer_keys(i) for i in answer if isinstance(i, dict)))
    if not isinstance(answer, dict):
        return set()
    keys = set(answer)
    for nested in API_NESTED_FIELDS:
        if isinstance(answer.get(nested), dict):
            keys |= {f"{nested}.{k}" for k in answer[nested]}
    return keys


def note_fields(path: str, answer: Any) -> None:
    """
    note_fields

    Records every field in a GET answer that the API snapshot doesn't know
    (nor API_EXTRA_FIELDS), for the run's GitHub API section. Paths the
    snapshot doesn't cover, and answers without fields, are left alone.

    Args:
        path (str): The request path, with any query string.
        answer: The parsed answer.
    """
    if KNOWN["fields"] is None:
        KNOWN["fields"] = read_snapshot().get("fields", {})
    fields: dict[str, list[str]] = KNOWN["fields"]
    template = match(path, list(fields))
    if template is None:
        return
    known = set(fields[template]) | API_EXTRA_FIELDS.get(template, set())
    UNKNOWN.update((template, f) for f in answer_keys(answer) - known)


def reset() -> None:
    """
    reset

    Starts a run: forgets the unknown fields found so far and reloads the
    snapshot on first use.
    """
    UNKNOWN.clear()
    KNOWN["fields"] = None
