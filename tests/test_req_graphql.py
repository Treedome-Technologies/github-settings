"""Requirement tests for GraphQL and the managed settings it serves.

Architecture: GraphQL only where REST can't; REQ-012 (no mutation
without --apply), REQ-035 (visibility guard on GraphQL variables), and
REQ-008/010/021/027 for the Sponsor button, Discussions, issue creation, org
budgets, the push protection link and public org membership.
"""

import re
from typing import Any

import pytest
import wanted
from conftest import TOKEN, Harness
from fakegh import ME, ORG, FakeGitHub, gql_parse, is_mutation, read_only

import github_settings.apicheck as apicheck
import github_settings.github as gh
from github_settings import repos
from github_settings.github import ApiError

BUDGETS = "/organizations/acme/settings/billing/budgets"
GOOD_GQL = {**wanted.SPONSORSHIPS(), **wanted.ISSUE_CREATION()}
SMALL = {ME: FakeGitHub().repos[ME][:2], ORG: []}  # octo-user/pub, octo-user/priv


def budget(product: str, **kw: Any) -> dict[str, Any]:
    """An existing org budget for a product, at policy values unless overridden."""
    return {
        "id": f"b-{product}",
        **wanted.BUDGET_NEW(),
        **wanted.BUDGET(),
        "budget_product_sku": product,
        **kw,
    }


GOOD_BUDGETS = [budget(p) for p in wanted.BUDGET_PRODUCTS()]
GRAPHQL_FIELDS = {
    "issueCreationPolicy",
    "hasSponsorshipsEnabled",
    "hasDiscussionsEnabled",
}
REPO = "/repos/{owner}/{repo}"
# Each GraphQL root object and the REST answer of the same thing.
ROOTS = {
    "repository": REPO,
    "organization": "/orgs/{org}",
    "viewer": "/user",
    "user": "/user",
}
# Fields that identify the object rather than set anything.
IDS = {"id", "databaseId", "login", "name", "nameWithOwner", "__typename"}


def snake(field: str) -> str:
    """A GraphQL field name as REST would spell it."""
    return re.sub(r"(?<!^)(?=[A-Z])", "_", field).lower()


@pytest.mark.parametrize("argv", [[], ["--apply"]])
def test_graphql_only_for_settings_rest_cannot_handle(
    gs: Harness, argv: list[str]
) -> None:
    """Architecture (GraphQL only where REST can't): GraphQL reads no setting
    REST's answer has, and changes only the three settings REST can't (issue
    creation, Sponsor, Discussions)."""
    fake = FakeGitHub()
    gs.run(argv, fake)
    bodies = [b for _, p, b in fake.writes() if p == "/graphql"]
    assert bodies
    rest = apicheck.read_snapshot()["fields"]
    found = []
    for body in bodies:
        if is_mutation(body):
            given = body["variables"].get("input", {})
            assert set(given) <= {"repositoryId"} | GRAPHQL_FIELDS
            continue
        for _, root, sub in gql_parse(body["query"]):
            for _, field, _ in sub or []:
                if field not in IDS and snake(field) in rest.get(ROOTS.get(root), []):
                    found.append((root, field))
    assert found == []
    queries = [b["query"] for b in bodies if not is_mutation(b)]
    assert not [q for q in queries if "hasDiscussionsEnabled" in q]  # read via REST


# The tool's GraphQL settings, and each one's possible names in the REST API.
REST_NAMES = {
    "issueCreationPolicy": {"issue_creation_policy"},
    "hasSponsorshipsEnabled": {"has_sponsorships", "has_sponsorships_enabled"},
    "hasDiscussionsEnabled": {"has_discussions"},
}


def test_graphql_reads_only_what_rest_cannot_read(gs: Harness) -> None:
    """Architecture (GraphQL only where REST can't): no setting a check reads
    through GraphQL is in REST's repo answer.

    REST_NAMES is the test's own guess at each setting's REST name.
    """
    fake = FakeGitHub()
    gs.run([], fake)
    queries = [b["query"] for _, p, b in fake.calls if p == "/graphql"]
    assert queries and not [q for q in queries if is_mutation({"query": q})]
    read = {f for f in REST_NAMES for q in queries if re.search(rf"\b{f}\b", q)}
    assert read
    rest = set(apicheck.read_snapshot()["fields"][REPO])
    assert [(f, n) for f in read for n in REST_NAMES[f] if n in rest] == []


def test_graphql_changes_only_what_rest_cannot_change(gs: Harness) -> None:
    """Architecture (GraphQL only where REST can't): no setting --apply changes
    through GraphQL is in REST's repo PATCH.

    REST_NAMES is the test's own guess at each setting's REST name; a body field
    GitHub adds under another name fails --check-api's body diff (REQ-027).
    """
    fake = FakeGitHub()
    gs.run(["--apply"], fake)
    changed = {k for _, _, b in fake.mutations() for k in b["variables"]["input"]}
    changed.discard("repositoryId")
    assert changed and changed <= set(REST_NAMES)
    patch = set(apicheck.read_snapshot()["bodies"][f"PATCH {REPO}"])
    assert "has_wiki" in patch
    assert [(f, n) for f in changed for n in REST_NAMES[f] if n in patch] == []


def test_discussions_read_through_rest(gs: Harness) -> None:
    """Architecture (GraphQL only where REST can't): Discussions are checked
    from REST's has_discussions, not GraphQL."""
    repos = {ME: [{**r, "has_discussions": not r["private"]} for r in SMALL[ME]]}
    r = gs.run([], FakeGitHub(repos=repos, orgs=(), gql=GOOD_GQL))
    assert r.one("octo-user/pub", "Discussions")[1] == "✔"
    assert r.one("octo-user/priv", "Discussions")[1] == "✔"
    flipped = {ME: [{**r, "has_discussions": r["private"]} for r in SMALL[ME]]}
    r = gs.run([], FakeGitHub(repos=flipped, orgs=(), gql=GOOD_GQL))
    assert r.one("octo-user/pub", "Discussions")[1] == "✘"
    assert r.one("octo-user/priv", "Discussions")[1] == "✘"


@pytest.mark.parametrize("ci", [False, True])
def test_no_mutation_without_apply(gs: Harness, ci: bool) -> None:
    """REQ-012: an off-policy world draws no mutation from a check or
    --ci run."""
    bad = {"hasSponsorshipsEnabled": True, "issueCreationPolicy": "COLLABORATORS_ONLY"}

    def world(owner: str) -> FakeGitHub:
        return FakeGitHub(gql=bad, installation=owner)

    # The terminal run's token is a classic one, whose answers carry its scopes.
    make = gs.ci(world=world) if ci else (lambda token: FakeGitHub(gql=bad))
    shim = gs.wire(make)
    r = gs.run(["--ci"] if ci else [], make_api=gh.make_api)
    assert r.one("octo-user/pub", "Sponsor button")[1] == "✘"
    assert any(u.endswith("/graphql") for u, *_ in shim.requests)
    assert read_only(shim.requests)


REFUSED = [
    "mutation { updateRepository(input: {}) { clientMutationId } }",
    "subscription { x }",
    "query { a } mutation { b }",
    "{ a } mutation M { b }",
    "# mutation\n{ a }",
    '{ a(note: "mutation") }',
    "fragment F on Repository { id } query { ...F }",
    "Mutation { b }",
    "",
]


@pytest.mark.parametrize("document", REFUSED)
def test_odd_graphql_documents_refused_without_apply(
    gs: Harness, document: str
) -> None:
    """REQ-012: without writes, a document that could be a mutation isn't sent."""
    shim = gs.wire(lambda token: FakeGitHub())
    with pytest.raises(ValueError, match="refusing"):
        gh.make_api(TOKEN)("POST", "/graphql", {"query": document, "variables": {}})
    assert shim.requests == []


@pytest.mark.parametrize(
    "body",
    [
        {"query": repos.REPO_QUERY, "operationName": "x"},
        {"query": repos.REPO_QUERY, "variables": {}, "extensions": {}},
        {"query": 5},
        {"variables": {}},
        [repos.REPO_QUERY],
    ],
)
def test_odd_graphql_bodies_refused_without_apply(gs: Harness, body: Any) -> None:
    """REQ-012 (README → Guarantees): a body with more than query and variables,
    or no query, isn't sent without writes."""
    shim = gs.wire(lambda token: FakeGitHub())
    with pytest.raises(ValueError, match="refusing"):
        gh.make_api(TOKEN)("POST", "/graphql", body)
    assert shim.requests == []


QUERY = {"query": repos.REPO_QUERY, "variables": {"owner": "o", "name": "r"}}
MUTATION = {
    "query": repos.REPO_MUTATION,
    "variables": {"input": {"repositoryId": "R_x", "hasSponsorshipsEnabled": False}},
}


def test_the_tools_query_sent_without_apply(gs: Harness) -> None:
    """REQ-012: a check sends the tool's own GraphQL query."""
    shim = gs.wire(lambda token: FakeGitHub())
    gh.make_api(TOKEN)("POST", "/graphql", QUERY)
    assert len(shim.requests) == 1


def test_the_tools_mutation_refused_without_apply(gs: Harness) -> None:
    """REQ-012: without writes, the tool's own mutation isn't sent."""
    shim = gs.wire(lambda token: FakeGitHub())
    with pytest.raises(ValueError, match="refusing"):
        gh.make_api(TOKEN)("POST", "/graphql", MUTATION)
    assert shim.requests == []


@pytest.mark.parametrize(
    "document",
    [
        "{ a }",
        "query { a }",
        "query Q($x: String!) { a(x: $x) }",
        " ,\n# note\n{ a }",
        repos.REPO_QUERY + " ",
        "# note\n" + repos.REPO_QUERY,
    ],
)
def test_other_queries_refused_without_apply(gs: Harness, document: str) -> None:
    """REQ-012 (README → Guarantees: only the tool's own documents): without
    writes, a plain query that isn't the tool's own isn't sent."""
    shim = gs.wire(lambda token: FakeGitHub())
    with pytest.raises(ValueError, match="refusing"):
        gh.make_api(TOKEN)("POST", "/graphql", {"query": document, "variables": {}})
    assert shim.requests == []


def test_mutation_sent_with_apply(gs: Harness) -> None:
    """REQ-013, REQ-012: with writes allowed (--apply), the tool's mutation goes
    through."""
    shim = gs.wire(lambda token: FakeGitHub())
    gh.make_api(TOKEN, writes=True)("POST", "/graphql", MUTATION)
    assert len(shim.requests) == 1


@pytest.mark.parametrize("writes", [False, True])
@pytest.mark.parametrize(
    ("path", "body"),
    [
        pytest.param("/user", {"a": 1}, id="get-with-body"),
        pytest.param("/repos/o/r", QUERY, id="get-with-query-body"),
        pytest.param("/graphql", None, id="get-graphql"),
        pytest.param("/graphql", QUERY, id="get-graphql-with-query"),
        pytest.param("/graphql/x", None, id="get-graphql-subpath"),
        pytest.param("/graphql?query=x", None, id="get-graphql-query-string"),
    ],
)
def test_odd_gets_refused(gs: Harness, writes: bool, path: str, body: Any) -> None:
    """REQ-012: a GET with a body, or a GET to /graphql, isn't sent in either mode."""
    shim = gs.wire(lambda token: FakeGitHub())
    with pytest.raises(ValueError, match="refusing"):
        gh.make_api(TOKEN, writes=writes)("GET", path, body)
    assert shim.requests == []


@pytest.mark.parametrize("key", ["private", "visibility", "archived"])
@pytest.mark.parametrize("inside", [True, False])
def test_graphql_visibility_variables_refused(
    gs: Harness, key: str, inside: bool
) -> None:
    """REQ-035 (README → Guarantees: for GraphQL, in its variables or their
    input): variables with such a key are never sent."""
    shim = gs.wire(lambda token: FakeGitHub())
    extra = {key: False}
    variables = {"input": {"repositoryId": "R_x", **extra}} if inside else extra
    body = {"query": repos.REPO_MUTATION, "variables": variables}
    with pytest.raises(ValueError, match=rf"refusing to send .*\b{key}\b"):
        gh.make_api(TOKEN, writes=True)("POST", "/graphql", body)
    assert shim.requests == []


OFF_POLICY: list[tuple[str, str, dict[str, Any]]] = [
    (
        "octo-user/pub",
        "Sponsor button",
        {"gql": {**GOOD_GQL, "hasSponsorshipsEnabled": True}},
    ),
    (
        "octo-user/priv",
        "Sponsor button",
        {"gql": {**GOOD_GQL, "hasSponsorshipsEnabled": True}},
    ),
    (
        "octo-user/pub",
        "who can create issues",
        {"gql": {**GOOD_GQL, "issueCreationPolicy": "COLLABORATORS_ONLY"}},
    ),
    (
        ORG,
        "budgets",
        {"budgets": [*GOOD_BUDGETS[1:], budget("actions", budget_amount=5)]},
    ),
    (ORG, "budgets", {"budgets": GOOD_BUDGETS[1:]}),
    (
        ORG,
        "budgets",
        {
            "budgets": [
                *GOOD_BUDGETS[1:],
                budget("actions", prevent_further_usage=False),
            ]
        },
    ),
    (
        ORG,
        "push protection resource link",
        {"org": {"secret_scanning_push_protection_custom_link_enabled": True}},
    ),
    (ORG, "your public membership", {"member": ApiError(404, "Not Found")}),
]


def managed_world(**kw: Any) -> FakeGitHub:
    """Two repos and the org with every newly managed setting at policy, but kw."""
    repos = {
        ME: [{**r, "has_discussions": not r["private"]} for r in SMALL[ME]],
        ORG: [],
    }
    org = kw.get("org", {**wanted.ORG_PUSH_LINK(), "login": ORG})
    routes: dict[str, Any] = {r"^/orgs/acme$": org}
    if "member" in kw:
        routes[r"^/orgs/acme/public_members/"] = kw["member"]
    return FakeGitHub(
        repos=repos,
        routes=routes,
        gql=kw.get("gql", GOOD_GQL),
        budgets=kw.get("budgets", GOOD_BUDGETS),
    )


def test_managed_settings_pass_at_policy(gs: Harness) -> None:
    """REQ-008, REQ-009: each newly managed setting passes at its policy value."""
    r = gs.run([], managed_world())
    for entity, label, _ in OFF_POLICY:
        assert r.one(entity, label)[1] == "✔", (entity, label)
    assert r.one("octo-user/pub", "Discussions")[1] == "✔"


@pytest.mark.parametrize(("entity", "label", "kw"), OFF_POLICY)
def test_managed_settings_fail_off_policy(
    gs: Harness, entity: str, label: str, kw: dict[str, Any]
) -> None:
    """REQ-008, REQ-009: each newly managed setting fails while off its policy value."""
    r = gs.run([], managed_world(**kw))
    assert r.one(entity, label)[1] == "✘"
    for other_entity, other, _ in OFF_POLICY:
        if other != label:  # the GraphQL fake answers both repos alike
            assert r.one(other_entity, other)[1] == "✔", (other_entity, other)


def test_existing_budget_updated_in_place(gs: Harness) -> None:
    """REQ-009, REQ-013 (README: budgets matched by product): an existing budget
    is PATCHed in place with the fields that differ at the policy's values."""
    current = budget("actions", budget_amount=5)
    differs = {k: v for k, v in wanted.BUDGET().items() if current.get(k) != v}
    assert differs
    fake = managed_world(budgets=[current])
    gs.run(["--apply"], fake)
    sent = [(m, p, b) for m, p, b in fake.writes() if p.startswith(BUDGETS)]
    patches = [b for m, p, b in sent if (m, p) == ("PATCH", f"{BUDGETS}/b-actions")]
    assert len(patches) == 1
    assert [b for m, p, b in sent if m == "PATCH"] == patches
    posted = sorted(b["budget_product_sku"] for m, p, b in sent if m == "POST")
    assert posted == sorted(p for p in wanted.BUDGET_PRODUCTS() if p != "actions")
    assert {k: patches[0].get(k) for k in differs} == differs


def test_graphql_error_fails_only_its_line(gs: Harness) -> None:
    """REQ-020: a GraphQL error answer fails its line; the rest carry on."""
    base = gs.run([], managed_world())

    def errors(method: str, path: str, body: Any) -> Any:
        if (
            "issueCreationPolicy" in body["query"]
            and body.get("variables", {}).get("name") == "pub"
        ):
            return {"errors": [{"message": "boom"}]}
        return fake.graphql(body)

    fake = managed_world()
    fake.routes[r"^/graphql$"] = errors
    r = gs.run([], fake)
    changed = [
        (n, a[2])
        for n in base.lines
        for a, b in zip(base.lines[n], r.lines[n], strict=True)
        if a[1] != b[1]
    ]
    assert changed and {n for n, _ in changed} == {"octo-user/pub"}
    assert {t.split(":")[0] for _, t in changed} <= {
        "Sponsor button",
        "who can create issues",
    }
    assert r.rc == 1


@pytest.mark.parametrize("method", ["POST", "PATCH"])
def test_budget_write_error_fails_only_its_line(gs: Harness, method: str) -> None:
    """REQ-020: a failed budget write fails that line; later org steps still run."""
    existing = [budget("actions", budget_amount=5)] if method == "PATCH" else []
    fake = managed_world(budgets=existing)
    fake.fail = [(method, re.escape(BUDGETS))]
    r = gs.run(["--apply"], fake)
    assert r.one(ORG, "budgets")[1] == "✘"
    later = [p for m, p, _ in fake.writes()]
    assert "/orgs/acme/settings/immutable-releases" in later
    assert r.one(ORG, "release immutability")[1] == "✔"
    assert r.rc == 1


def test_ci_membership_needs_personal_token(gs: Harness) -> None:
    """REQ-022: --ci without the account's token prints a skip line for membership."""
    make = gs.ci("acme tok-b")
    gs.mp.setenv("GITHUB_REPOSITORY", f"{ORG}/settings-ci")
    r = gs.run(["--ci"], make_api=make)
    assert r.one(ORG, "your public membership")[1] == "-"
