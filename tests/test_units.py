"""
test_units

The API layer, the token prompt, the report and the command's edges, each on
its own, with the network and terminal replaced.
"""

import io
import json
import logging
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import wanted
from test_flows import base_answers, run

from github_settings import account, apicheck, cli, github, orgs, policy, repos
from github_settings.github import ApiError


class Response(io.BytesIO):
    """A urlopen response: a byte stream usable as a context manager, carrying
    a classic token's scopes header naming every scope the tool needs."""

    def getheader(self, name: str, default: str | None = None) -> str | None:
        """X-OAuth-Scopes, or default."""
        scopes = ", ".join(cli.NEEDED_SCOPES)
        return scopes if name == "X-OAuth-Scopes" else default


def http_error(status: int, body: bytes) -> urllib.error.HTTPError:
    """An HTTPError carrying a response body."""
    return urllib.error.HTTPError("u", status, "m", None, io.BytesIO(body))  # type: ignore[arg-type]


def test_api_sends_json_and_parses_answers() -> None:
    """REQ-032: requests go only to the GitHub API, with the token and JSON body."""
    api = github.make_api("tok", writes=True)
    with mock.patch("urllib.request.urlopen", return_value=Response(b'{"a": 1}')) as op:
        assert api("PATCH", "/repos/o/r", {"has_wiki": False}) == {"a": 1}
    req = op.call_args.args[0]
    assert req.full_url == "https://api.github.com/repos/o/r"
    assert req.get_header("Authorization") == "Bearer tok"
    assert req.get_header("Content-type") == "application/json"
    with mock.patch("urllib.request.urlopen", return_value=Response(b"")):
        assert api("GET", "/x") is None


def test_api_errors_carry_status_and_message() -> None:
    """REQ-020: an HTTP error becomes an ApiError with GitHub's message."""
    api = github.make_api("tok")
    for body, message in ((b'{"message": "Nope"}', "Nope"), (b"<html>", "<html>")):
        with (
            mock.patch("urllib.request.urlopen", side_effect=http_error(403, body)),
            pytest.raises(ApiError) as err,
        ):
            api("GET", "/x")
        assert err.value.status == 403
        assert str(err.value) == f"HTTP 403: {message}"


@pytest.mark.parametrize("path", ["@evil.example/x", "x", ""])
def test_api_refuses_paths_that_could_change_the_host(path: str) -> None:
    """REQ-032: the token never goes anywhere but api.github.com."""
    with mock.patch("urllib.request.urlopen") as op, pytest.raises(ValueError):
        github.make_api("tok")("GET", path)
    op.assert_not_called()


def test_paged_reads_every_page() -> None:
    """Lists longer than one page are read to the end."""
    pages = {1: [{"login": str(i)} for i in range(100)], 2: [{"login": "last"}]}

    def api(method: str, path: str, body: Any = None) -> Any:
        return pages[int(path.rsplit("=", 1)[1])]

    assert len(github.names(api, "/x?per_page=100")) == 101


def test_secret_names_404_fails_like_any_refusal() -> None:
    """REQ-020: a 404 on any secrets list, Codespaces' included, fails."""

    def api(method: str, path: str, body: Any = None) -> Any:
        raise ApiError(404, "Not Found")

    for kind in ("codespaces", "actions"):
        with pytest.raises(ApiError):
            github.secret_names(api, f"/repos/o/r/{kind}/secrets")


def test_limit_found_describes_a_limit() -> None:
    """An interaction limit left on is reported with its expiry."""
    assert github.limit_found({"limit": "collaborators_only", "expires_at": "t"}) == [
        "collaborators_only until t"
    ]


def test_item_before_any_heading_is_only_logged() -> None:
    """A line logged outside an owner or repo isn't added to the report."""
    before = json.dumps(github.RESULTS)
    with mock.patch.dict(github.CURRENT, {"node": None}):
        github.item("pass", "x")
    assert json.dumps(github.RESULTS) == before


def test_report_is_written_with_data_escaped(tmp_path: Path) -> None:
    """REQ-036, REQ-037: a local report with results as data, never HTML."""
    github.heading("</script><b>x", "personal account")
    github.item("pass", "ok")
    out = tmp_path / "r.html"
    github.write_report(str(out), "<Check>")
    github.RESULTS.clear()
    page = out.read_text()
    assert "&lt;Check&gt;" in page
    assert "</script><b>" not in page
    assert json.dumps("ok") in page


def test_hidden_org_membership_is_found() -> None:
    """A private membership answers 404; other errors still fail the check."""
    path = "/orgs/org/public_members/me"
    for status, want in ((404, False), (500, None)):

        def api(method: str, path: str, body: Any = None, status: int = status) -> Any:
            raise ApiError(status, "x")

        if want is None:
            with pytest.raises(ApiError):
                orgs.is_public_member(api, path)
        else:
            assert orgs.is_public_member(api, path) is want
    assert orgs.is_public_member(lambda *a: None, path)


def test_token_is_asked_for_at_a_terminal() -> None:
    """REQ-033: the token comes only from a hidden prompt, and can't be empty."""
    with (
        mock.patch("sys.stdin.isatty", return_value=True),
        mock.patch("getpass.getpass", return_value=" tok \n"),
    ):
        assert cli.get_token() == "tok"
    with (
        mock.patch("sys.stdin.isatty", return_value=True),
        mock.patch("getpass.getpass", return_value=""),
        pytest.raises(SystemExit),
    ):
        cli.get_token()


def classic(*args: Any) -> Any:
    """An API answering GET /user, recording a classic token's scopes as
    make_api does."""
    github.ANSWER_SCOPES.setdefault("scopes", ", ".join(cli.NEEDED_SCOPES))
    return {"login": "me"}


def test_clean_run_returns_zero_and_entry_exits_with_it() -> None:
    """REQ-002: status 0 when nothing needs attention; the command exits with it."""
    with (
        mock.patch.object(cli, "get_token", return_value="t"),
        mock.patch.object(cli, "make_api", return_value=classic),
        mock.patch.object(cli, "personal_account", return_value=0),
        mock.patch.object(cli, "admin_orgs", return_value=[]),
        mock.patch.object(cli, "cover_repos", return_value=0),
        mock.patch.object(cli, "write_report"),
    ):
        assert cli.main([]) == 0
    github.RESULTS.clear()
    with (
        mock.patch.object(cli, "main", return_value=0),
        mock.patch("logging.basicConfig"),
        pytest.raises(SystemExit) as done,
    ):
        cli.entry()
    assert done.value.code == 0


def test_token_reaches_neither_log_nor_report(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """REQ-034: a full run leaves the token out of the log and report."""
    caplog.set_level(logging.DEBUG)
    token = "test-token-not-real"  # noqa: S105 (a stand-in, not a credential)
    report = tmp_path / "report.html"
    with (
        mock.patch.object(cli, "get_token", return_value=token),
        mock.patch.object(cli, "REPORT_PATH", str(report)),
        mock.patch.object(cli, "personal_account", return_value=0),
        mock.patch.object(cli, "admin_orgs", return_value=[]),
        mock.patch.object(cli, "cover_repos", return_value=0),
        mock.patch("urllib.request.urlopen", return_value=Response(b'{"login": "me"}')),
    ):
        cli.main([])
    github.RESULTS.clear()
    assert token not in caplog.text
    assert token not in report.read_text()


def test_redirects_are_followed_only_within_the_api() -> None:
    """REQ-032: a redirect within api.github.com is followed; any other is refused."""
    handler = github.SameHostRedirect()
    req = urllib.request.Request("https://api.github.com/a")
    req.add_header("Authorization", "Bearer x")
    follow = handler.redirect_request(req, None, 301, "", {}, f"{github.API}/b")
    assert follow is not None
    assert follow.full_url == f"{github.API}/b"
    for target in (
        "https://evil.example/x",
        "http://api.github.com/b",
        "https://api.github.com.evil.example/b",
    ):
        with pytest.raises(ApiError):
            handler.redirect_request(req, None, 302, "", {}, target)


def test_closed_stdin_is_refused() -> None:
    """REQ-033: a closed standard input counts as no terminal."""
    with (
        mock.patch("sys.stdin.isatty", side_effect=ValueError("closed")),
        pytest.raises(SystemExit),
    ):
        cli.get_token()


def test_unreadable_ci_owner_fails_and_the_rest_runs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """REQ-020: an owner the app can't read fails its line; the others still run."""
    caplog.set_level(logging.INFO)

    def broken(method: str, path: str, body: Any = None) -> Any:
        raise ApiError(500, "boom")

    def fine(method: str, path: str, body: Any = None) -> Any:
        return {"type": "User"} if path == "/users/me" else {}

    with (
        mock.patch.object(cli, "make_api", side_effect=[broken, fine]),
        mock.patch.object(cli, "confirm_installations"),
        mock.patch.object(cli, "confirm_not_public"),
        mock.patch.dict(github.RUN, {"app": False}),
    ):
        assert cli.check_with_app([("gone", "t1"), ("me", "t2")]) == 1
    github.RESULTS.clear()
    assert "gone (unreadable)" in caplog.text
    assert "me (personal account)" in caplog.text


@pytest.mark.parametrize("apply", [False, True])
def test_unreadable_repo_fails_one_line(apply: bool) -> None:
    """REQ-020: a repo that can't be read fails one line instead of the run."""

    def broken(method: str, path: str, body: Any = None) -> Any:
        raise ApiError(500, "boom")

    step = repos.run if apply else repos.report
    assert step(broken, "o/r", [], 0) == 1
    github.RESULTS.clear()


def test_check_runs_can_only_read() -> None:
    """REQ-012: without writes, the API layer refuses anything but GET."""
    api = github.make_api("tok")
    for method in ("PATCH", "PUT", "POST", "DELETE"):
        with mock.patch("urllib.request.urlopen") as op, pytest.raises(ValueError):
            api(method, "/repos/o/r", {})
        op.assert_not_called()


def test_a_step_whose_wanted_value_cant_be_read_fails_alone() -> None:
    """REQ-020: a failed read of CI jobs or languages fails only that step."""
    info = {
        "name": "r",
        "visibility": "public",
        "owner": {"login": "o", "type": "User"},
    }

    def api(method: str, path: str, body: Any = None) -> Any:
        if path == "/repos/o/r":
            return info
        if path.endswith("/languages") or ("/actions/" in path and "runs" in path):
            raise ApiError(500, "boom")
        return {}

    with mock.patch.object(cli, "report", return_value=1) as report:
        assert cli.cover_repo(api, "o/r", "o", False) == 1
    unread = report.call_args.args[6]
    assert set(unread) == {repos.CODEQL_STEP, repos.RULESET_STEP}
    github.RESULTS.clear()
    lines: list[str] = []
    with (
        mock.patch.object(
            repos, "item", side_effect=lambda s, t, d=(): lines.append(t)
        ),
        mock.patch.object(
            github, "item", side_effect=lambda s, t, d=(): lines.append(t)
        ),
    ):
        repos.report(api, "o/r", [], 0, "o", ["actions"], {repos.RULESET_STEP: "boom"})
        repos.run(api, "o/r", [], 0, "o", ["actions"], {repos.RULESET_STEP: "boom"})
    github.RESULTS.clear()
    assert f"{repos.RULESET_STEP}: can't work out the wanted value" in lines
    assert len(lines) > 5


def test_api_description_edge_shapes() -> None:
    """REQ-026, REQ-028: odd description shapes give no fields instead of failing."""
    from github_settings import apicheck

    spec: dict[str, Any] = {
        "paths": {"/x": {"get": {"responses": {"200": {"description": "no body"}}}}}
    }
    assert apicheck.properties(spec, "not a schema") == {}
    assert apicheck.answer_fields(spec, "/x") == []
    assert apicheck.match("/repos//r", ["/repos/{owner}/r"]) is None


def test_schema_size_budget_stops_a_huge_schema() -> None:
    """REQ-027, REQ-028: a schema that fans out past the budget is refused."""
    from github_settings import apicheck

    wide: dict[str, Any] = {"allOf": [{"properties": {"a": {}}}] * 50}
    with (
        mock.patch.object(apicheck, "MAX_SCHEMA_NODES", 10),
        pytest.raises(ValueError, match="too large"),
    ):
        apicheck.properties({}, wide)


def test_missing_rulesets_mean_no_extra_checks() -> None:
    """REQ-020: a 404 on the rulesets read means none exist, not a failure."""

    def api(method: str, path: str, body: Any = None) -> Any:
        raise ApiError(404, "Not Found")

    assert repos.current_extras(api, "/repos/o/r") == ([], 0)


def test_read_only_api_sends_graphql_queries() -> None:
    """REQ-012: a check may POST the tool's GraphQL query, and nothing else."""
    api = github.make_api("tok")
    with mock.patch(
        "urllib.request.urlopen", return_value=Response(b'{"data": {"x": 1}}')
    ) as op:
        assert github.graphql(api, repos.REPO_QUERY, {"a": "b"}) == {"x": 1}
    req = op.call_args.args[0]
    assert req.full_url == "https://api.github.com/graphql"
    assert json.loads(req.data) == {"query": repos.REPO_QUERY, "variables": {"a": "b"}}


@pytest.mark.parametrize(
    "document",
    [
        "query { viewer { login } }",
        "{ viewer { login } }",
        "  # a comment\n , query($a: String!) { x }",
        "﻿query{x}",
        "﻿" + repos.REPO_QUERY,
    ],
)
@pytest.mark.parametrize("writes", [False, True])
def test_api_refuses_queries_but_the_tools_own(document: str, writes: bool) -> None:
    """REQ-012, REQ-035: a plain query other than REPO_QUERY isn't sent."""
    api = github.make_api("tok", writes=writes)
    with mock.patch("urllib.request.urlopen") as op, pytest.raises(ValueError):
        github.graphql(api, document, {"a": "b"})
    op.assert_not_called()


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/graphql", {"query": "mutation { x }"}),
        ("/graphql", {"query": "subscription { x }"}),
        ("/graphql", {"query": "query { x } mutation M { y }"}),
        ("/graphql", {"query": 'query { x(s: "mutation") }'}),
        ("/graphql", {"query": "#query\nmutation { x }"}),
        ("/graphql", {"query": "fragment F on X { y } query { ...F }"}),
        ("/graphql", {"query": "queryX { x }"}),
        ("/graphql", {"query": repos.REPO_QUERY, "operationName": "M"}),
        ("/graphql", {"query": repos.REPO_QUERY, "extensions": {}}),
        ("/graphql", {"query": 1}),
        ("/graphql", None),
        ("/graphql", {"query": repos.REPO_MUTATION, "variables": {"input": {}}}),
        ("/graphql?x=1", {"query": repos.REPO_QUERY}),
        ("/graphql/x", {"query": repos.REPO_QUERY}),
        ("/repos/o/r", {"query": repos.REPO_QUERY}),
    ],
)
def test_read_only_api_refuses_anything_but_a_query(path: str, body: Any) -> None:
    """REQ-012: without writes, no mutation, odd body or other path is sent."""
    api = github.make_api("tok")
    with mock.patch("urllib.request.urlopen") as op, pytest.raises(ValueError):
        api("POST", path, body)
    op.assert_not_called()


def test_graphql_mutations_only_with_writes() -> None:
    """REQ-012: --apply may send a mutation; other methods never pass as a query."""
    with pytest.raises(ValueError):
        github.make_api("tok")("PUT", "/graphql", {"query": repos.REPO_QUERY})
    api = github.make_api("tok", writes=True)
    with mock.patch(
        "urllib.request.urlopen", return_value=Response(b'{"data": {}}')
    ) as op:
        assert github.graphql(api, repos.REPO_MUTATION, {"input": {}}) == {}
    op.assert_called_once()


@pytest.mark.parametrize(
    "variables",
    [
        {"visibility": "PUBLIC"},
        {"input": {"repositoryId": "R", "private": True}},
        {"input": {"archived": True}},
    ],
)
def test_graphql_bodies_pass_the_visibility_guard(variables: dict[str, Any]) -> None:
    """REQ-035: visibility keys in GraphQL variables or their input are refused."""
    api = github.make_api("tok", writes=True)
    with mock.patch("urllib.request.urlopen") as op, pytest.raises(ValueError):
        github.graphql(api, repos.REPO_MUTATION, variables)
    op.assert_not_called()
    with mock.patch(
        "urllib.request.urlopen", side_effect=lambda *a, **k: Response(b"")
    ):
        api("POST", "/graphql", {"query": repos.REPO_QUERY, "variables": "x"})
        api("POST", "/graphql", {"query": repos.REPO_QUERY, "variables": {"input": 1}})


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ({"errors": [{"message": "no"}, "odd"]}, "GraphQL: no; odd"),
        ({"errors": {"message": "x"}}, "GraphQL: x"),
        ({"data": None}, "GraphQL: no data in GitHub's answer"),
        ([], "GraphQL: no data in GitHub's answer"),
    ],
)
def test_graphql_errors_fail_like_any_call(answer: Any, message: str) -> None:
    """REQ-020: GraphQL errors, or an answer without data, raise ApiError."""
    with pytest.raises(ApiError) as err:
        github.graphql(lambda *a: answer, "query { x }", {})
    assert str(err.value) == f"HTTP 0: {message}"


def graphql_world(
    state: dict[str, Any], calls: list[tuple[str, str, Any]]
) -> github.Api:
    """A repo me/r with GraphQL settings in state; mutations change state."""

    def api(method: str, path: str, body: Any = None) -> Any:
        calls.append((method, path, body))
        if path == "/repos/me/r":
            return {
                "name": "r",
                "node_id": "R_1",
                "visibility": "public",
                "has_discussions": state["hasDiscussionsEnabled"],
                "owner": {"login": "me", "type": "User"},
            }
        if body["query"] == repos.REPO_QUERY:
            assert body["variables"] == {"owner": "me", "name": "r"}
            return {"data": {"repository": dict(state)}}
        state.update(body["variables"]["input"])
        return {"data": {"updateRepository": {"repository": {"id": "R_1"}}}}

    return api


def test_graphql_steps_check_and_apply() -> None:
    """REQ-009, architecture (GraphQL only where REST can't): issues, Sponsor
    and Discussions via one query, set by ID."""
    state = {
        "issueCreationPolicy": "COLLABORATORS_ONLY",
        "hasSponsorshipsEnabled": True,
        "hasDiscussionsEnabled": False,
    }
    calls: list[tuple[str, str, Any]] = []
    api = graphql_world(state, calls)
    info = api("GET", "/repos/me/r")
    read: dict[str, Any] = {}
    steps = [s for s in repos.plan("me", True, False, [], 0) if s[1] == "GRAPHQL"]
    assert [s[0] for s in steps] == [
        "who can create issues",
        "Sponsor button",
        "Discussions",
    ]
    found = [
        repos.check_step(api, "/repos/me/r", info, m, p, b, read)
        for _, m, p, b in steps
    ]
    assert found == [
        ["issueCreationPolicy: want 'ALL', have 'COLLABORATORS_ONLY'"],
        ["hasSponsorshipsEnabled: want False, have True"],
        ["hasDiscussionsEnabled: want True, have False"],
    ]
    assert sum(path == "/graphql" for _, path, _ in calls) == 1
    for _, m, p, b in steps:
        repos.apply_step(api, "/repos/me/r", info, m, p, b)
    mutations = [b["variables"]["input"] for _, _, b in calls[-3:]]
    assert mutations == [
        {"repositoryId": "R_1", **wanted.ISSUE_CREATION()},
        {"repositoryId": "R_1", **wanted.SPONSORSHIPS()},
        {"repositoryId": "R_1", **wanted.DISCUSSIONS()["public"]},
    ]
    info = api("GET", "/repos/me/r")
    for _, m, p, b in steps:
        assert repos.check_step(api, "/repos/me/r", info, m, p, b) == []
    private = repos.plan("me", False, False, [], 0)
    off = ("Discussions", "GRAPHQL", "", {"hasDiscussionsEnabled": False})
    assert off in private
    assert "who can create issues" not in [s[0] for s in private]


def test_graphql_steps_fail_cleanly() -> None:
    """REQ-020: a missing repo or node ID fails only its step."""
    body = wanted.SPONSORSHIPS()

    def nothing(method: str, path: str, body: Any = None) -> Any:
        return {"data": {"repository": None}}

    with pytest.raises(ApiError, match="no repository"):
        repos.check_step(nothing, "/repos/o/r", {}, "GRAPHQL", "", body)
    with pytest.raises(ApiError, match="no node_id"):
        repos.apply_step(nothing, "/repos/o/r", {}, "GRAPHQL", "", body)


BUDGETS = "/organizations/org/settings/billing/budgets"


def budget_api(
    budgets: list[dict[str, Any]], calls: list[tuple[str, str, Any]], fail: str = ""
) -> github.Api:
    """An org whose budget list is budgets; a write whose path or SKU is fail fails."""

    def api(method: str, path: str, body: Any = None) -> Any:
        calls.append((method, path, body))
        sku = (body or {}).get("budget_product_sku", "")
        if fail and method != "GET" and (path.endswith(fail) or sku == fail):
            raise ApiError(422, "no")
        if path == f"{BUDGETS}?per_page=100&page=1":
            return {"budgets": budgets, "total_count": len(budgets)}
        return {}

    return api


def budget(product: str, amount: int = 0, stop: bool = True, **kw: Any) -> Any:
    """One org budget as GitHub lists it."""
    return {
        "id": f"id/{product}",
        "budget_scope": "organization",
        "budget_type": "ProductPricing",
        "budget_product_sku": product,
        "budget_amount": amount,
        "prevent_further_usage": stop,
        **kw,
    }


def test_budgets_checked_by_product() -> None:
    """REQ-009: every product needs an org budget of $0 that stops usage."""
    good = [budget(p) for p in wanted.BUDGET_PRODUCTS()]
    assert orgs.budget_problems(budget_api(good, []), BUDGETS) == []
    found = orgs.budget_problems(
        budget_api(
            [
                budget("actions", amount=5),
                budget("packages", stop=False),
                budget("codespaces", budget_scope="repository"),
                budget("models", budget_type="SkuPricing"),
            ],
            [],
        ),
        BUDGETS,
    )
    assert found == [
        "actions: budget_amount: want 0, have 5",
        "packages: prevent_further_usage: want True, have False",
        "codespaces: no budget",
        "git_lfs: no budget",
        "models: no budget",
        "spark: no budget",
        "sandbox: no budget",
    ]


def test_budgets_updated_in_place_or_created() -> None:
    """REQ-016, REQ-020: existing budgets are updated with only the fields that
    differ (one already right isn't written), missing ones created."""
    calls: list[tuple[str, str, Any]] = []
    existing = [budget("actions", amount=5), budget("packages")]
    assert orgs.apply_budgets(budget_api(existing, calls), BUDGETS) == []
    writes = [c for c in calls if c[0] != "GET"]
    assert writes[0] == ("PATCH", f"{BUDGETS}/id%2Factions", {"budget_amount": 0})
    writes = writes[1:]
    assert [(m, p, b["budget_product_sku"]) for m, p, b in writes] == [
        ("POST", BUDGETS, "codespaces"),
        ("POST", BUDGETS, "git_lfs"),
        ("POST", BUDGETS, "models"),
        ("POST", BUDGETS, "spark"),
        ("POST", BUDGETS, "sandbox"),
    ]
    assert writes[0][2] == dict(
        wanted.BUDGET_NEW(), **wanted.BUDGET(), budget_product_sku="codespaces"
    )
    calls.clear()
    failed = orgs.apply_budgets(budget_api(existing, calls, "codespaces"), BUDGETS)
    assert failed == ["codespaces: HTTP 422: no"]
    assert len([c for c in calls if c[0] != "GET"]) == 6


def test_org_managed_lines_for_budgets_link_and_membership() -> None:
    """REQ-003, REQ-020: the org's special managed lines check and apply."""
    lines: list[tuple[str, str, list[str]]] = []

    def api(method: str, path: str, body: Any = None) -> Any:
        if path == "/orgs/org":
            return {
                "secret_scanning_push_protection_custom_link_enabled": False,
                "secret_scanning_push_protection_custom_link": "https://x",
            }
        if "/public_members/" in path:
            raise ApiError(404, "Not Found")
        if "/billing/budgets?" in path:
            raise ApiError(403, "no")
        return [] if "page=" in path else {}

    def record(s: str, t: str, d: Any = ()) -> None:
        lines.append((s, t, list(d)))

    with (
        mock.patch.object(orgs, "item", side_effect=record),
        mock.patch.object(github, "item", side_effect=record),
    ):
        orgs.report_org(api, "org", "me")
        orgs.run_org(api, "org", "me")
    github.RESULTS.clear()
    got = {t: (s, d) for s, t, d in lines}
    link = "secret_scanning_push_protection_custom_link"
    assert got[orgs.PUSH_LINK_LABEL] == (
        "fail",
        [
            f"{link}: want it empty, have 'https://x'",
            f"clear it by hand: Settings → {orgs.PUSH_LINK_PAGE}",
        ],
    )
    assert got[orgs.MEMBERSHIP_LABEL] == ("fail", ["public: want True, have False"])
    assert got[orgs.BUDGETS_LABEL][0] == "fail"
    budgets = got[f"{orgs.BUDGETS_LABEL}: not applied"]
    assert budgets == ("fail", ["HTTP 403: no"])
    assert got[f"{orgs.MEMBERSHIP_LABEL}: not applied"][0] == "fail"
    assert orgs.MEMBERSHIP_LABEL not in [s[0] for s in orgs.org_plan("org")]
    lines.clear()
    with mock.patch.object(
        orgs, "item", side_effect=lambda s, t, d=(): lines.append((s, t, list(d)))
    ):
        orgs.report_org(api, "org")
    github.RESULTS.clear()
    skip = f"{orgs.MEMBERSHIP_LABEL}: needs your personal account's token too"
    assert ("skip", skip, []) in lines


def test_budgets_match_either_product_field() -> None:
    """REQ-009, REQ-016: a budget naming its product either way is found."""
    from github_settings import orgs

    one = {
        "budget_scope": "organization",
        "budget_type": "ProductPricing",
        "budget_product_sku": "actions",
    }
    many = {
        "budget_scope": "organization",
        "budget_type": "ProductPricing",
        "budget_product_skus": ["actions"],
    }
    other = {
        "budget_scope": "organization",
        "budget_type": "SkuPricing",
        "budget_product_skus": ["actions"],
    }
    assert orgs.product_budgets([one, many, other], "actions") == [one, many]


def recorded(module: Any) -> tuple[list[tuple[str, str, list[str]]], Any]:
    """Every line module.item logs, and the patch that records them."""
    lines: list[tuple[str, str, list[str]]] = []
    patch = mock.patch.object(
        module, "item", side_effect=lambda s, t, d=(): lines.append((s, t, list(d)))
    )
    return lines, patch


RULESETS_REFUSAL = "Upgrade to GitHub Team to enable this feature."


def test_plan_limits_turn_refusals_into_skip_lines() -> None:
    """REQ-004: a refusal the table lists for its endpoint is a skip naming the
    plan; any other refusal, or one without a path, still fails."""
    limited = ApiError(403, RULESETS_REFUSAL, "/orgs/o/rulesets?per_page=100")
    assert github.plan_limit(limited) == (
        f"needs GitHub Team (GitHub: HTTP 403: {RULESETS_REFUSAL})"
    )
    assert github.plan_limit(ApiError(403, "other", "/orgs/o/rulesets")) == ""
    assert github.plan_limit(ApiError(403, RULESETS_REFUSAL)) == ""

    def refuse(*_: Any) -> list[str]:
        raise limited

    lines, patch = recorded(github)
    with patch:
        assert github.run_audits([("org rulesets", refuse)]) is False
        steps: list[github.Step] = [("cap", "PUT", "/x", {})]
        assert github.run_steps(steps, refuse, refuse, True) is False
    assert [(s, t.split(":")[0]) for s, t, _ in lines] == [
        ("skip", "org rulesets"),
        ("skip", "cap"),
    ]


def test_every_api_error_names_its_path() -> None:
    """REQ-004: naming_paths fills in the path the plan-limit table needs."""

    def api(method: str, path: str, body: Any = None) -> Any:
        raise ApiError(404, "Not Found", "/kept" if path == "/a" else "")

    named = github.naming_paths(api)
    for path, want in (("/a", "/kept"), ("/b", "/b")):
        with pytest.raises(ApiError) as err:
            named("GET", path)
        assert err.value.path == want
    assert github.naming_paths(lambda *a: a)("GET", "/c") == ("GET", "/c", None)


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("HEAD", "/repos/o/r", None),
        ("GET", "/repos/o/r", {}),
        ("POST", "/repos/o/r/transfer", {"new_owner": "x"}),
        ("DELETE", "/repos/o/r", None),
        ("DELETE", "/orgs/o", None),
        ("PATCH", "/repos/o/r", {"name": "x"}),
        (
            "POST",
            "/graphql",
            {
                "query": repos.REPO_MUTATION,
                "variables": {"input": {"repositoryId": "R", "name": "x"}},
            },
        ),
    ],
)
def test_change_guard_refuses_what_the_tool_never_does(
    method: str, path: str, body: Any
) -> None:
    """REQ-035: no odd method, GET body, transfer, delete, rename or wider
    mutation reaches GitHub, even with writes."""
    api = github.make_api("tok", writes=True)
    with mock.patch("urllib.request.urlopen") as op, pytest.raises(ValueError):
        api(method, path, body)
    op.assert_not_called()


@pytest.mark.parametrize(
    ("effect", "message"),
    [
        (OSError("down"), "HTTP 0: network error: down"),
        (lambda *a, **k: Response(b"<html>"), "HTTP 0: GitHub's answer isn't JSON"),
        (http_error(500, b"[1]"), "HTTP 500: [1]"),
    ],
)
def test_network_errors_and_odd_answers_fail_the_call(
    effect: Any, message: str
) -> None:
    """REQ-020: a network error or an answer that isn't JSON raises ApiError."""
    with (
        mock.patch("urllib.request.urlopen", side_effect=effect),
        pytest.raises(ApiError) as err,
    ):
        github.make_api("tok")("GET", "/x")
    assert str(err.value) == message
    assert err.value.path == "/x"


def test_webhooks_need_the_allowlist_and_tls() -> None:
    """REQ-008: a hook not allowlisted, or with TLS verification off, fails."""
    hooks: list[dict[str, Any]] = [
        {"config": {"url": "https://ok", "insecure_ssl": "0"}},
        {"config": {"url": "https://ok", "insecure_ssl": 1}},
        {"name": "web", "config": None},
    ]
    assert github.hook_problems(hooks, ["https://ok"]) == [
        "https://ok: TLS verification off (insecure_ssl)",
        *github.unexpected(["web"], []),
    ]


def test_dependabot_access_drops_repos_not_allowed() -> None:
    """REQ-013: repos Dependabot may read but the policy doesn't list are removed."""
    calls: list[tuple[str, str, Any]] = []
    path = "/orgs/o/dependabot/repository-access"
    listed = {
        "accessible_repositories": [
            {"id": 1, "full_name": "o/keep"},
            {"id": 2, "full_name": "o/drop"},
        ]
    }

    def api(method: str, p: str, body: Any = None) -> Any:
        calls.append((method, p, body))
        return listed if method == "GET" else None

    with mock.patch.dict(
        policy.POLICY["org"], {"allowed_dependabot_repos": ["o/keep"]}
    ):
        assert orgs.apply_dependabot(api, path, {"default_level": "none"}) == []
    # The repos are trimmed first; the default level, which a plan below
    # Enterprise Cloud refuses, comes last.
    assert [c for c in calls if c[0] != "GET"] == [
        ("PATCH", path, {"repository_ids_to_remove": [2]}),
        ("PUT", f"{path}/default-level", {"default_level": "none"}),
    ]
    refusal = ApiError(404, "Not Found", f"{path}/default-level")
    assert github.plan_limit(refusal).startswith("needs GitHub Enterprise Cloud")


def test_ip_allow_list_entries_checked_only_when_on() -> None:
    """REQ-008: an IP allow list that's on may hold only allowed_ip_entries."""
    entries = {"nodes": [{"name": "office"}], "totalCount": 1}

    def org_with(setting: str) -> github.Api:
        node = {"ipAllowListEnabledSetting": setting, "ipAllowListEntries": entries}
        return lambda *a: {"data": {"organization": node}}

    assert orgs.ip_allow_list_problems(org_with("DISABLED"), "o") == []
    with mock.patch.dict(policy.POLICY["org"], {"allowed_ip_entries": []}):
        found = orgs.ip_allow_list_problems(org_with("ENABLED"), "o")
    assert found == github.unexpected(["office"], [])


def test_org_secret_repos_for_selected_secrets() -> None:
    """REQ-008, REQ-020: secrets and variables shared with selected repos name
    them; any refusal (a Codespaces 404 or a 409 included) fails."""
    base = "/orgs/o"

    def api(method: str, path: str, body: Any = None) -> Any:
        if path == f"{base}/actions/secrets?per_page=100":
            return {
                "secrets": [
                    {"name": "A B", "visibility": "selected"},
                    {"name": "C", "visibility": "all"},
                ]
            }
        if path.startswith(f"{base}/actions/secrets/A%20B/repositories"):
            return {"repositories": [{"full_name": "o/r"}]}
        if path == f"{base}/actions/variables?per_page=100":
            return {"variables": [{"name": "V", "visibility": "selected"}]}
        if "/actions/variables/V/" in path:
            return {"repositories": []}
        return None

    assert orgs.secret_repos(api, base) == ["A B: o/r"]

    def broken(status: int, where: str) -> github.Api:
        def call(method: str, path: str, body: Any = None) -> Any:
            if where in path:
                raise ApiError(status, "boom")
            return api(method, path, body)

        return call

    found = orgs.secret_repos(broken(404, "/codespaces/"), base)
    assert found == ["A B: o/r", github.CODESPACES_LEFT_OUT]
    for status, where in (
        (403, "/codespaces/"),
        (404, "/actions/secrets?"),
        (500, "/A%20B/"),
        (409, "/actions/variables/V/"),
    ):
        with pytest.raises(ApiError):
            orgs.secret_repos(broken(status, where), base)


def test_org_codespaces_secrets_404_is_a_note() -> None:
    """REQ-021: a 404 on an org's Codespaces secrets is only a note, which
    unexpected keeps as it is; any other refusal raises."""
    path = "/orgs/o/codespaces/secrets"

    def refusing(status: int) -> github.Api:
        def api(method: str, path: str, body: Any = None) -> Any:
            raise ApiError(status, "Not Found")

        return api

    found = github.org_codespaces_secrets(refusing(404), path)
    assert found == [github.CODESPACES_LEFT_OUT]
    assert github.unexpected([*found, "X"], []) == [found[0], "X (not allowlisted)"]
    with pytest.raises(ApiError):
        github.org_codespaces_secrets(refusing(403), path)


def test_attachment_and_attach_edges() -> None:
    """REQ-018, REQ-019: a detached configuration fails; a repo without an id
    can't be attached."""
    found = {"status": "detached", "configuration": {"name": "B"}}
    assert repos.attachment_problems(found, "B") == [
        f"status: want one of {repos.ATTACHED}, have 'detached'"
    ]

    def api(method: str, path: str, body: Any = None) -> Any:
        if path.startswith("/orgs/o/code-security/configurations"):
            return [{"name": "B", "id": 1}]
        return None

    with pytest.raises(ApiError, match="no id"):
        repos.apply_step(api, "/repos/o/r", {}, "ATTACH", "/x", "B")


def test_account_two_factor_and_profile_edges() -> None:
    """REQ-001, REQ-013: an unseen 2FA state says so; a profile already right
    isn't written."""
    audits = dict(account.personal_audits(lambda *a: [], {}, []))
    assert audits["two-factor authentication"]() == ["this token can't see it"]
    calls: list[Any] = []
    user = dict(policy.POLICY["account"]["profile_equal"])
    account.apply_profile(lambda *a: calls.append(a), user)
    assert calls == []


def test_cli_edges_fail_one_line_each(caplog: pytest.LogCaptureFixture) -> None:
    """REQ-020: an unreadable account, org list, repo list or named repo fails
    its line; the run goes on where it can."""
    caplog.set_level(logging.INFO)
    answers = base_answers()
    assert run([], answers, {"/user": 401}) == 1
    assert "the token's account" in caplog.text
    assert run([], answers, {"/user/memberships": 500}) == 1
    assert "organizations you administer: can't list" in caplog.text
    assert run([], answers, {"/user/repos": 500}) == 1
    assert "repo list: can't read" in caplog.text
    assert run(["--apply", "me/gone"], answers, {"/repos/me/gone": 404}) == 1


def test_unknown_fields_fail_the_run() -> None:
    """REQ-026: a field the snapshot doesn't know fails, naming it."""
    lines, patch = recorded(cli)
    with patch, mock.patch.object(cli, "heading"):
        assert cli.unknown_fields() == 0
        apicheck.UNKNOWN.add(("/x", "zz"))
        try:
            assert cli.unknown_fields() == 1
        finally:
            apicheck.reset()
    assert lines[0][:2] == ("fail", "new field from GitHub: zz in /x")


# GitHub's API descriptions, as tiny stand-ins ---------------------------------


def tiny_spec(extra: str = "") -> dict[str, Any]:
    """A REST description with a GET for every read and one watched write."""
    answer: dict[str, Any] = {
        "responses": {
            "200": {
                "content": {"application/json": {"schema": {"properties": {"id": {}}}}}
            }
        }
    }
    paths: dict[str, Any] = {t: {"get": answer} for t in apicheck.API_READS}
    body: dict[str, Any] = {
        "content": {"application/json": {"schema": {"properties": {"a": {}}}}}
    }
    paths["/repos/{owner}/{repo}/foo"] = {
        "put": {"x-github": {"category": "repos"}, "requestBody": body}
    }
    if extra:
        paths[extra] = {"delete": {"x-github": {"category": "repos"}}}
    return {"paths": paths}


def tiny_schema(extra: str = "") -> str:
    """A GraphQL schema with every watched type and the repo mutation."""
    types = sorted({*apicheck.WATCHED_ROOT_TYPES, *apicheck.WATCHED_TYPES})
    parts = [f"type {t} {{ id: ID{extra} }}" for t in types]
    parts += [
        "type Mutation { updateRepository(input: UpdateRepositoryInput!): P }",
        "input UpdateRepositoryInput { a: String }",
    ]
    return "\n".join(parts)


def test_check_and_update_api_snapshots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """REQ-027, REQ-028: --update-api-snapshot writes both snapshots;
    --check-api passes on them and fails on any change or failed download."""
    caplog.set_level(logging.INFO)
    monkeypatch.setattr(apicheck, "SNAPSHOT_PATH", tmp_path / "rest.json")
    monkeypatch.setattr(apicheck, "GRAPHQL_SNAPSHOT_PATH", tmp_path / "gql.json")
    rest, schema = [tiny_spec()], [tiny_schema()]
    monkeypatch.setattr(apicheck, "download_description", lambda: rest[0])
    monkeypatch.setattr(apicheck, "download_schema", lambda: schema[0])
    assert cli.main(["--update-api-snapshot"]) == 0
    assert cli.main(["--check-api"]) == 0
    rest[0] = tiny_spec("/orgs/{org}/new")
    schema[0] = tiny_schema(" zz: Int")
    assert cli.main(["--check-api"]) == 1
    assert "new endpoint from GitHub: DELETE /orgs/{org}/new" in caplog.text
    assert "new GraphQL field from GitHub: zz: Int of Repository" in caplog.text
    schema[0] = "type"
    assert cli.main(["--check-api"]) == 1
    assert cli.main(["--update-api-snapshot"]) == 1
    rest[0] = {"paths": {}}
    assert cli.main(["--check-api"]) == 1
    assert cli.main(["--update-api-snapshot"]) == 1
    github.RESULTS.clear()


def test_downloads_are_capped_and_parsed() -> None:
    """REQ-027: downloads stop at their size cap; the description
    must be a JSON object and the schema UTF-8 text."""

    def answer(*_: Any, **__: Any) -> Response:
        return Response(b"[]")

    with mock.patch("urllib.request.urlopen", side_effect=answer):
        assert apicheck.download("https://x", 2) == b"[]"
        with pytest.raises(ValueError, match="larger"):
            apicheck.download("https://x", 1)
        with pytest.raises(ValueError, match="JSON object"):
            apicheck.download_description()
        assert apicheck.download_schema() == "[]"
    with mock.patch("urllib.request.urlopen", return_value=Response(b'{"a": 1}')):
        assert apicheck.download_description() == {"a": 1}


def test_description_edges() -> None:
    """REQ-027: $refs, nesting, arrays and odd content in the description."""
    spec: dict[str, Any] = {
        "loop": {"$ref": "#/loop"},
        "s": {"properties": {"x": {}}},
        "paths": {
            "/user": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "text/plain": {
                                    "schema": {
                                        "properties": {
                                            "security_and_analysis": {"$ref": "#/s"}
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "put": "odd",
                "patch": {"x-github": {"category": "activity"}},
                "delete": {"x-github": "odd"},
            },
            "/user/x": "odd",
            "/gists": {"put": {"x-github": {"category": "gists"}}},
        },
    }
    for node, message in (
        ({"$ref": 1}, "unsupported"),
        ({"$ref": "#/nothing/here"}, "unresolved"),
        ({"$ref": "#/loop"}, "too long"),
    ):
        with pytest.raises(ValueError, match=message):
            apicheck.resolve(spec, node)
    with pytest.raises(ValueError, match="too deep"):
        apicheck.properties(spec, {}, depth=17)
    assert apicheck.properties(spec, {"items": {"$ref": "#/s"}}) == {"x": {}}
    assert apicheck.json_schema(spec, None) is None
    assert apicheck.answer_fields(spec, "/user") == [
        "security_and_analysis",
        "security_and_analysis.x",
    ]
    with pytest.raises(ValueError, match="no GET"):
        apicheck.answer_fields(spec, "/nowhere")
    assert apicheck.watched_endpoints(spec) == []


def test_graphql_schema_language_is_read() -> None:
    """REQ-027: descriptions, arguments, defaults, directives, extensions and
    definitions without fields all read; a broken schema is refused."""
    text = '''
    schema { query: Query }
    scalar DateTime
    enum E { A B }
    union U = A | B
    directive @d(x: Int = 1) on FIELD
    """Block "quoted" text."""
    type Repository implements Node & X @key(fields: "id") {
      "Its ID." id: ID!
      f(a: Int = 1, "Doc." b: [String!]! = ["x"] @deprecated, c: In = {k: 1}): [S]!
        @deprecated(reason: "no") @other
    }
    extend type Repository { g: Int }
    input UpdateRepositoryInput { x: String = "y" }
    type Mutation {
      updateRepository(input: UpdateRepositoryInput!): P
      updateOrganizationThing: Boolean
      deleteRepository(input: UpdateRepositoryInput!): P
    }
    '''
    types = apicheck.schema_types(text)
    assert types["Repository"] == {
        "id": ("ID!", {}),
        "f": ("[S]!", {"a": "Int", "b": "[String!]!", "c": "In"}),
        "g": ("Int", {}),
    }
    with (
        mock.patch.object(apicheck, "WATCHED_ROOT_TYPES", ("Repository",)),
        mock.patch.object(apicheck, "WATCHED_TYPES", ()),
    ):
        snapshot = apicheck.build_graphql_snapshot(text)
    assert snapshot["mutations"] == {
        "updateOrganizationThing": [],
        "updateRepository": ["x: String"],
    }
    with pytest.raises(ValueError, match="no GraphQL type"):
        apicheck.build_graphql_snapshot(text)
    for broken, message in (
        ("type T { a }", "has no type"),
        ("type T { a: [Int }", "want ']'"),
        ("type T { a: Int", "ends early"),
    ):
        with pytest.raises(ValueError, match=message):
            apicheck.schema_types(broken)


def test_snapshot_comparisons_name_each_change() -> None:
    """REQ-027: every endpoint, field, type and mutation added or gone."""
    old = {"endpoints": ["PUT /a"], "fields": {"/r": ["x"]}, "bodies": {}}
    new = {
        "endpoints": ["PUT /b"],
        "fields": {"/r": ["y"]},
        "bodies": {"PUT /b": ["z"]},
    }
    assert apicheck.compare(old, new) == [
        "new endpoint from GitHub: PUT /b",
        "endpoint gone from GitHub: PUT /a",
        "new field from GitHub: y in /r",
        "field gone from GitHub: x in /r",
        "new body field from GitHub: z in PUT /b",
    ]
    was = {"types": {"T": ["a: Int"], "Old": []}, "mutations": {"m": ["i: Int"]}}
    now = {"types": {"T": ["b: Int"], "New": []}, "mutations": {}}
    assert apicheck.compare_graphql(was, now) == [
        "new GraphQL type from GitHub: New",
        "GraphQL type gone from GitHub: Old",
        "new GraphQL field from GitHub: b: Int of T",
        "GraphQL field gone from GitHub: a: Int of T",
        "GraphQL mutation gone from GitHub: m",
    ]


def test_live_answers_matched_to_templates() -> None:
    """REQ-026: {path} takes the rest, the most literal template wins, and
    answer keys come from objects and lists of objects."""
    templates = ["/repos/{owner}/{repo}/contents/{path}", "/repos/{owner}/{repo}/{x}"]
    assert apicheck.match("/repos/o/r/contents/a/b", templates) == templates[0]
    assert apicheck.match("/repos/o/r/contents", templates[::-1]) == templates[1]
    best = ["/repos/{owner}/r", "/repos/{owner}/{repo}"]
    assert apicheck.match("/repos/o/r", best) == best[0]
    assert apicheck.answer_keys([{"a": 1}, 2]) == {"a"}
    assert apicheck.answer_keys("x") == set()
    assert apicheck.answer_keys({"security_and_analysis": {"b": {}}}) == {
        "security_and_analysis",
        "security_and_analysis.b",
    }
    apicheck.reset()
    apicheck.note_fields("/nowhere", {"a": 1})
    apicheck.note_fields("/nowhere", {"a": 1})
    assert not apicheck.UNKNOWN
    apicheck.reset()


def config_api(
    plan: Any, status: Any = None, calls: list[tuple[str, str, Any]] | None = None
) -> github.Api:
    """An org o on plan, with configuration B (id 1) and repo r unattached;
    after an attach, the attachment reads status."""
    sent = [] if calls is None else calls

    def api(method: str, path: str, body: Any = None) -> Any:
        sent.append((method, path, body))
        if path == "/orgs/o":
            return {"plan": plan} if plan else {}
        if path.startswith("/orgs/o/code-security/configurations?"):
            return [{"name": "B", "id": 1}]
        if path.endswith("/code-security-configuration"):
            attached = any(m == "POST" for m, _, _ in sent)
            return {"status": status} if attached else None
        return None

    return api


PRIVATE = {"id": 9, "visibility": "private", "owner": {"type": "Organization"}}
PAID = {"advanced_security": "enabled", "secret_scanning": "disabled"}
FREE_ONLY = {"advanced_security": "disabled", "dependabot_alerts": "enabled"}


def test_attach_left_out_where_github_refuses() -> None:
    """REQ-004, REQ-018: archived repos aren't attached, and a private repo of a
    Free org skips by plan when the configuration has paid features."""
    path = "/code-security-configuration"
    base = "/repos/o/r"
    with pytest.raises(github.Skip, match="archived"):
        repos.check_step(
            config_api(None), base, {"archived": True}, "ATTACH", path, "B"
        )
    config = policy.POLICY["org"]["code_security_configuration"]
    with mock.patch.dict(config, PAID):
        for step in (repos.check_step, repos.apply_step):
            with pytest.raises(github.Skip, match="Secret Protection"):
                step(config_api({"name": "free"}), base, PRIVATE, "ATTACH", path, "B")
        # A paid plan, or one the token can't see, leaves the repo in.
        for plan in ({"name": "team"}, None):
            found = repos.check_step(
                config_api(plan), base, PRIVATE, "ATTACH", path, "B"
            )
            assert found == ["configuration: want 'B', have none attached"]
    calls: list[tuple[str, str, Any]] = []
    with mock.patch.dict(config, FREE_ONLY, clear=True):
        repos.check_step(
            config_api({"name": "free"}, calls=calls),
            base,
            PRIVATE,
            "ATTACH",
            path,
            "B",
        )
    assert ("GET", "/orgs/o", None) not in calls


def test_attach_reads_the_status_back() -> None:
    """REQ-018: an attach GitHub reports as failed fails; one under way passes."""
    path = "/code-security-configuration"
    public = {"id": 9, "visibility": "public"}
    with pytest.raises(ApiError, match="failed"):
        repos.apply_step(
            config_api(None, "failed"), "/repos/o/r", public, "ATTACH", path, "B"
        )
    repos.apply_step(
        config_api(None, "attaching"), "/repos/o/r", public, "ATTACH", path, "B"
    )


def test_org_oidc_default_only_with_githubs_message() -> None:
    """REQ-020: GitHub's "no template" 404, or a 200 without claim keys (with
    or without a body), means the default claim; any other 404 fails. The
    org's immutable-subject flag is never read or sent."""
    path = "/orgs/o/actions/oidc/customization/sub"
    want = {"use_default": True}
    for answer in (None, {}, {"use_immutable_subject": True}):
        assert orgs.oidc_problems(lambda *a, x=answer: x, path, want) == []
    custom = {"include_claim_keys": ["repo"]}
    assert orgs.oidc_problems(lambda *a: custom, path, want) == [
        "use_default: want True, have False",
        "include_claim_keys: ['repo']",
    ]
    assert orgs.oidc_problems(lambda *a: custom, path, {"use_default": False}) == []
    step = next(s for s in orgs.org_plan("o") if s[0] == orgs.OIDC_LABEL)
    assert step[3] == {"use_default": policy.POLICY["org"]["oidc_default_subject"]}
    calls: list[Any] = []

    def record(*a: Any) -> Any:
        calls.append(a)
        return custom

    assert orgs.org_change(record, "o", step)[-1] == orgs.OIDC_BY_HAND
    assert [c[0] for c in calls] == ["GET"]

    def refusing(message: str) -> github.Api:
        def api(method: str, p: str, body: Any = None) -> Any:
            raise ApiError(404, message)

        return api

    assert orgs.oidc_problems(refusing(orgs.NO_OIDC_TEMPLATE), path, want) == []
    named = f"{orgs.NO_OIDC_TEMPLATE} for the organization o"
    assert orgs.oidc_problems(refusing(named), path, want) == []
    for other in ("Not Found", f"{orgs.NO_OIDC_TEMPLATE} for the organization x"):
        with pytest.raises(ApiError):
            orgs.oidc_problems(refusing(other), path, want)
    with pytest.raises(ApiError):
        github.absent(lambda *a: (_ for _ in ()).throw(ApiError(500, "x")), "/x")


def spaces_api(count: int, fail: int = 0) -> github.Api:
    """count spaces, each shared with a user and a team; fail refuses all."""

    def api(method: str, path: str, body: Any = None) -> Any:
        if fail:
            raise ApiError(fail, "no")
        if path.endswith("/collaborators"):
            return {"collaborators": [{"login": "eve"}, {"slug": "ops"}]}
        return {"spaces": [{"number": n, "name": f"S{n}"} for n in range(count)]}

    return api


def test_copilot_space_collaborators(monkeypatch: pytest.MonkeyPatch) -> None:
    """REQ-008: every Space's people and teams, as SPACE: ACTOR; a full page
    says more weren't read; a refusal fails, in the app run too."""
    assert github.space_collaborators(spaces_api(1), "/orgs/o") == [
        "S0: eve",
        "S0: ops",
    ]
    found = github.space_collaborators(spaces_api(100), "/users/me")
    assert found[-1] == "(more spaces not read)"
    monkeypatch.setitem(github.RUN, "app", True)
    label = "Copilot Spaces collaborators: only allowed_space_collaborators"
    org_check = dict(orgs.org_audits(spaces_api(0, 403), "o"))[label]
    with pytest.raises(ApiError):
        org_check()
    monkeypatch.setitem(github.RUN, "app", False)
    audits = dict(account.personal_audits(spaces_api(1), {"login": "me"}))
    with mock.patch.dict(
        policy.POLICY["account"], {"allowed_space_collaborators": ["S0: ops"]}
    ):
        assert audits[
            "Copilot Spaces collaborators: only allowed_space_collaborators"
        ]() == github.unexpected(["S0: eve"], [])


def test_secret_pattern_overrides_count_by_name() -> None:
    """REQ-008: the org's patterns and every override (a setting unlike its
    default) are named."""
    configs = {
        "provider_pattern_overrides": [
            {
                "display_name": "PAT",
                "setting": "disabled",
                "default_setting": "enabled",
            },
            {
                "display_name": "Kept",
                "setting": "enabled",
                "default_setting": "enabled",
            },
        ],
        "custom_pattern_overrides": [
            {"slug": "mine", "setting": "enabled", "default_setting": "disabled"}
        ],
    }

    def api(method: str, path: str, body: Any = None) -> Any:
        if path.endswith("/custom-patterns"):
            return [{"name": "Own"}]
        return configs

    assert orgs.secret_patterns(api, "/orgs/o") == ["Own", "PAT", "mine"]


def test_copilot_code_review_policy_runner_and_effort(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-009, REQ-013: the review policy and its runner, and the default
    effort ("" clears it to GitHub's default), are checked and set."""
    review = {
        "state": "disabled",
        "runner_type": "standard",
        "allow_repository_customization": False,
    }
    monkeypatch.setitem(policy.POLICY["org"], "copilot_code_review", review)
    monkeypatch.setitem(policy.POLICY["org"], "copilot_review", {"effort": ""})
    step = next(s for s in orgs.org_plan("o") if s[0] == orgs.COPILOT_REVIEW_LABEL)
    effort = next(s for s in orgs.org_preference_plan("o") if s[0] == orgs.EFFORT_LABEL)
    answers = {
        "/orgs/o/copilot/policies/code-review": {"configured_state": "enabled"},
        "/orgs/o/copilot/code-review/runner": {
            "runner_type": "labeled",
            "allow_repository_customization": False,
        },
        "/orgs/o/copilot/code-review/settings": {
            "default_review_effort": {"configured": "lite"}
        },
    }
    calls: list[tuple[str, str, Any]] = []

    def api(method: str, path: str, body: Any = None) -> Any:
        calls.append((method, path, body))
        return answers.get(path)

    assert orgs.org_check(api, "o", step) == [
        "state: want 'disabled', have 'enabled'",
        "runner_type: want 'standard', have 'labeled'",
    ]
    assert orgs.org_check(api, "o", effort) == [
        "default_review_effort: want '', have 'lite'"
    ]
    orgs.org_change(api, "o", step)
    orgs.org_change(api, "o", effort)
    assert [c for c in calls if c[0] != "GET"] == [
        ("PUT", "/orgs/o/copilot/policies/code-review", {"state": "disabled"}),
        (
            "PUT",
            "/orgs/o/copilot/code-review/runner",
            {"runner_type": "standard", "allow_repository_customization": False},
        ),
        (
            "PATCH",
            "/orgs/o/copilot/code-review/settings",
            {"default_review_effort": "inherit"},
        ),
    ]
    monkeypatch.setitem(github.RUN, "app", True)
    for s in (step, effort):
        with pytest.raises(github.Skip):
            orgs.org_check(api, "o", s)


@pytest.mark.parametrize(
    ("label", "preference"),
    [
        ("custom property apps: only allowed_property_apps", False),
        ("announcement banner", True),
        ("org rulesets: only allowed_org_rulesets", False),
        ("Actions policies: only allowed_actions_policies", False),
    ],
)
def test_app_run_skips_what_no_read_only_app_can_read(
    label: str, preference: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-022: reads needing write or admin access, and the banner (no app
    permission), skip in the app run without a read; the terminal run reads."""
    calls: list[str] = []

    def api(method: str, path: str, body: Any = None) -> Any:
        calls.append(path)
        if path.endswith(("/installations", "/rulesets")):
            return []
        return {"data": {"organization": {"announcementBanner": None}}}

    audits = orgs.org_preference_audits if preference else orgs.org_audits
    monkeypatch.setitem(github.RUN, "app", True)
    with pytest.raises(github.Skip):
        dict(audits(api, "o"))[label]()
    assert calls == []
    monkeypatch.setitem(github.RUN, "app", False)
    dict(audits(api, "o"))[label]()
    assert calls


@pytest.mark.parametrize("path", sorted(repos.WRITE_ONLY_STEP_READS))
def test_app_run_skips_steps_whose_read_needs_write(
    path: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-022: the creation cap and Code quality need write access to read, so
    the app run skips them without a read (the org's cap too)."""
    monkeypatch.setitem(github.RUN, "app", True)
    with pytest.raises(github.Skip):
        repos.check_step(mock.Mock(), "/repos/o/r", {}, "PATCH", path, {})
    if path in orgs.WRITE_ONLY_STEP_READS:
        step = next(s for s in orgs.org_plan("o") if s[2].endswith(path))
        with pytest.raises(github.Skip):
            orgs.org_check(mock.Mock(), "o", step)


RULESETS_PRO = (
    "Upgrade to GitHub Pro or make this repository public to enable this feature."
)
CODE_SCANNING_OFF = (
    "Code scanning is not enabled for this repository. Please enable code "
    "scanning in the repository settings."
)


@pytest.mark.parametrize("apply", [False, True])
def test_private_free_repo_skips_rulesets_and_code_scanning(apply: bool) -> None:
    """REQ-004: on a private Free repo, every ruleset line and CodeQL default
    setup skip by plan, and --apply never writes a ruleset there."""
    calls: list[tuple[str, str]] = []

    def raw(method: str, path: str, body: Any = None) -> Any:
        calls.append((method, path))
        if "/rulesets" in path:
            raise ApiError(403, RULESETS_PRO)
        if path.endswith("/code-scanning/default-setup"):
            raise ApiError(403, CODE_SCANNING_OFF)
        if path == "/repos/me/p":
            return {"visibility": "private", "owner": {"login": "me"}}
        return [] if "page=" in path else {}

    api = github.naming_paths(raw)
    assert repos.current_extras(api, "/repos/me/p") == ([], 0)
    lines, patch = recorded(github)
    with patch, mock.patch.object(repos, "item"):
        (repos.run if apply else repos.report)(api, "me/p", [], 0, "me")
    github.RESULTS.clear()
    skipped = {t.split(":")[0] for s, t, _ in lines if s == "skip"}
    assert {repos.RULESET_STEP, "ruleset on tags", repos.CODEQL_STEP} <= skipped
    assert not any(m != "GET" and "/rulesets" in p for m, p in calls)


WANT_SA = {
    "has_wiki": False,
    "security_and_analysis": {
        "secret_scanning": {"status": "enabled"},
        "secret_scanning_push_protection": {"status": "enabled"},
    },
}


def test_private_repo_without_secret_protection_leaves_it_out() -> None:
    """REQ-004: a private repo whose answer lacks the secret scanning keys
    neither checks nor sends them; a public repo missing them still fails."""
    private = {"visibility": "private", "security_and_analysis": {}}
    assert repos.without_absent(WANT_SA, private) == {"has_wiki": False}
    some = {
        "visibility": "private",
        "security_and_analysis": {"secret_scanning": {"status": "enabled"}},
    }
    assert repos.without_absent(WANT_SA, some)["security_and_analysis"] == {
        "secret_scanning": {"status": "enabled"}
    }
    public = {"visibility": "public"}
    assert repos.without_absent(WANT_SA, public) == WANT_SA
    assert repos.without_absent({"has_wiki": False}, private) == {"has_wiki": False}
    assert (
        repos.check_step(
            mock.Mock(), "/r", {**private, "has_wiki": False}, "PATCH", "", WANT_SA
        )
        == []
    )
    calls: list[Any] = []
    repos.apply_step(lambda *a: calls.append(a), "/r", private, "PATCH", "", WANT_SA)
    assert calls == [("PATCH", "/r", {"has_wiki": False})]


@pytest.mark.parametrize("visibility", ["private", "public"])
def test_secret_protection_skip_line_only_when_left_out(visibility: str) -> None:
    """REQ-004: the left-out features get one plan skip line, only then."""

    def api(method: str, path: str, body: Any = None) -> Any:
        if path == "/repos/me/p":
            return {
                "visibility": visibility,
                "owner": {"login": "me"},
                "security_and_analysis": {},
            }
        return [] if "page=" in path else {}

    lines, patch = recorded(repos)
    with patch, mock.patch.object(github, "item"):
        repos.report(api, "me/p", [], 0, "me")
    github.RESULTS.clear()
    assert (("skip", repos.SCANNING_PLAN_SKIP, []) in lines) is (
        visibility == "private"
    )


def test_allowed_sources_while_actions_not_selected() -> None:
    """REQ-020: a 409 on the allowed sources means Actions isn't limited to
    "selected" yet: the line fails saying so; other refusals still raise."""

    def refusing(status: int) -> github.Api:
        def api(method: str, path: str, body: Any = None) -> Any:
            raise ApiError(status, "Conflict")

        return api

    want = {"github_owned_allowed": True}
    path = "/actions/permissions/selected-actions"
    assert repos.check_step(refusing(409), "/repos/o/r", {}, "PUT", path, want) == [
        github.NOT_SELECTED
    ]
    step = ("allowed action sources", "PUT", f"/orgs/o{path}", want)
    assert orgs.org_check(refusing(409), "o", step) == [github.NOT_SELECTED]
    with pytest.raises(ApiError):
        orgs.org_check(refusing(500), "o", step)
    assert repos.check_step(lambda *a: want, "/repos/o/r", {}, "PUT", path, want) == []


def test_dependabot_default_level_unset_is_a_plan_skip() -> None:
    """REQ-004: a null default_level (no Enterprise Cloud) is a plan skip; repos
    that aren't allowed still fail; a set level is compared."""
    path = "/orgs/o/dependabot/repository-access"
    want = {"default_level": "public"}
    with pytest.raises(github.Skip, match="Enterprise Cloud"):
        orgs.dependabot_problems(lambda *a: {"default_level": None}, path, want)
    extra = {"default_level": None, "accessible_repositories": [{"full_name": "o/x"}]}
    assert orgs.dependabot_problems(lambda *a: extra, path, want) == (
        github.unexpected(["o/x"], [])
    )
    assert orgs.dependabot_problems(
        lambda *a: {"default_level": "internal"}, path, want
    ) == ["default_level: want 'public', have 'internal'"]


def test_agents_lists_left_unread_while_the_cloud_agent_is_off() -> None:
    """REQ-020: an org whose cloud agent is off answers 404 for every Agents
    list, so they aren't read (the permission read once per org); with it on,
    or unreadable, they're read and a 404 fails."""
    calls: list[str] = []

    def world(setting: Any) -> github.Api:
        def api(method: str, path: str, body: Any = None) -> Any:
            calls.append(path)
            if path.endswith("/coding-agent/permissions"):
                if setting is None:
                    raise ApiError(500, "boom")
                return {"enabled_repositories": setting}
            if "/agents/" in path:
                raise ApiError(404, "Not Found")
            if path == "/repos/o/r":
                return {"owner": {"login": "o", "type": "Organization"}}
            return [] if "page=" in path else {}

        return api

    labels = (
        "secrets (Actions, Dependabot, Codespaces, Agents): only allowed_secrets",
        "variables (Actions, Agents): only allowed_variables",
        "secrets and variables reaching selected repos: only allowed_secret_repos",
    )
    repo_labels = (
        "repo secrets (Actions, Dependabot, Codespaces, Agents, environments): "
        "only allowed_secrets",
        "repo variables (Actions, Agents, environments): only allowed_variables",
    )
    off = world("none")
    org_checks = dict(orgs.org_audits(off, "o"))
    repo_checks = dict(repos.repo_audits(off, "o/r", off("GET", "/repos/o/r")))
    for label in labels:
        assert org_checks[label]() == [github.AGENTS_LEFT_OUT]
    for label in repo_labels:
        assert repo_checks[label]() == [github.AGENTS_LEFT_OUT]
    assert not any("/agents/" in p for p in calls)
    assert sum(p.endswith("/coding-agent/permissions") for p in calls) == 1
    for setting in ("all", None):
        on = world(setting)
        with pytest.raises(ApiError):
            dict(orgs.org_audits(on, "o"))[labels[0]]()


def test_patches_send_only_what_differs() -> None:
    """REQ-013: a PATCH sends only the differing fields (GitHub refused an
    unchanged severity filter) and nothing when all match; PUTs send all."""
    have = {"severity_filter": "no_filter", "custom_instructions_enabled": False}
    want = {"severity_filter": "no_filter", "custom_instructions_enabled": True}
    calls: list[tuple[Any, ...]] = []

    def api(*a: Any) -> Any:
        calls.append(a)
        return have if a[0] == "GET" else None

    path = "/copilot/code-review/settings"
    repos.apply_step(api, "/repos/o/r", {}, "PATCH", path, want)
    repos.apply_step(api, "/repos/o/r", {}, "PATCH", path, have)
    org_step = ("x", "PATCH", "/orgs/o/x", want)
    orgs.org_change(api, "o", org_step)
    orgs.org_change(api, "o", ("x", "PATCH", "/orgs/o/x", have))
    repos.apply_step(api, "/repos/o/r", {}, "PUT", "/y", want)
    writes = [c for c in calls if c[0] != "GET"]
    assert writes == [
        ("PATCH", f"/repos/o/r{path}", {"custom_instructions_enabled": True}),
        ("PATCH", "/orgs/o/x", {"custom_instructions_enabled": True}),
        ("PUT", "/repos/o/r/y", want),
    ]
    info = {"visibility": "public", "has_wiki": False}
    calls.clear()
    repos.apply_step(api, "/repos/o/r", info, "PATCH", "", {"has_wiki": False})
    assert calls == []
