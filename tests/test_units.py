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

from github_settings import cli, github, orgs, repos
from github_settings.github import ApiError


class Response(io.BytesIO):
    """A urlopen response: a byte stream usable as a context manager."""


def http_error(status: int, body: bytes) -> urllib.error.HTTPError:
    """An HTTPError carrying a response body."""
    return urllib.error.HTTPError("u", status, "m", None, io.BytesIO(body))  # type: ignore[arg-type]


def test_api_sends_json_and_parses_answers() -> None:
    """REQ-030: requests go only to the GitHub API, with the token and JSON body."""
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
    """REQ-015: an HTTP error becomes an ApiError with GitHub's message."""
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
    """REQ-030: the token never goes anywhere but api.github.com."""
    with mock.patch("urllib.request.urlopen") as op, pytest.raises(ValueError):
        github.make_api("tok")("GET", path)
    op.assert_not_called()


def test_paged_reads_every_page() -> None:
    """Lists longer than one page are read to the end."""
    pages = {1: [{"login": str(i)} for i in range(100)], 2: [{"login": "last"}]}

    def api(method: str, path: str, body: Any = None) -> Any:
        return pages[int(path.rsplit("=", 1)[1])]

    assert len(github.names(api, "/x?per_page=100")) == 101


def test_secret_names_missing_codespaces_means_none() -> None:
    """Codespaces secrets answer 404 where Codespaces isn't available."""

    def api(method: str, path: str, body: Any = None) -> Any:
        raise ApiError(404, "Not Found")

    assert github.secret_names(api, "/repos/o/r/codespaces/secrets") == []
    with pytest.raises(ApiError):
        github.secret_names(api, "/repos/o/r/actions/secrets")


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
    """REQ-031: the token comes only from a hidden prompt, and can't be empty."""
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


def test_clean_run_returns_zero_and_entry_exits_with_it() -> None:
    """REQ-002: status 0 when nothing needs attention; the command exits with it."""
    with (
        mock.patch.object(cli, "get_token", return_value="t"),
        mock.patch.object(cli, "make_api", return_value=lambda *a: {"login": "me"}),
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
    """REQ-033, REQ-034: a full run leaves the token out of the log and report."""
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
    """REQ-030: a redirect within api.github.com is followed; any other is refused."""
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
    """REQ-032: a closed standard input counts as no terminal."""
    with (
        mock.patch("sys.stdin.isatty", side_effect=ValueError("closed")),
        pytest.raises(SystemExit),
    ):
        cli.get_token()


def test_unreadable_ci_owner_fails_and_the_rest_runs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """REQ-015: an owner the app can't read fails its line; the others still run."""
    caplog.set_level(logging.INFO)

    def broken(method: str, path: str, body: Any = None) -> Any:
        raise ApiError(500, "boom")

    def fine(method: str, path: str, body: Any = None) -> Any:
        return {"type": "User"} if path == "/users/me" else {}

    with (
        mock.patch.object(cli, "make_api", side_effect=[broken, fine]),
        mock.patch.object(cli, "confirm_not_public"),
        mock.patch.dict(github.RUN, {"app": False}),
    ):
        assert cli.check_with_app([("gone", "t1"), ("me", "t2")]) == 1
    github.RESULTS.clear()
    assert "gone (unreadable)" in caplog.text
    assert "me (personal account)" in caplog.text


@pytest.mark.parametrize("apply", [False, True])
def test_unreadable_repo_fails_one_line(apply: bool) -> None:
    """REQ-015: a repo that can't be read fails one line instead of the run."""

    def broken(method: str, path: str, body: Any = None) -> Any:
        raise ApiError(500, "boom")

    step = repos.run if apply else repos.report
    assert step(broken, "o/r", [], 0) == 1
    github.RESULTS.clear()


def test_check_runs_can_only_read() -> None:
    """REQ-010: without writes, the API layer refuses anything but GET."""
    api = github.make_api("tok")
    for method in ("PATCH", "PUT", "POST", "DELETE"):
        with mock.patch("urllib.request.urlopen") as op, pytest.raises(ValueError):
            api(method, "/repos/o/r", {})
        op.assert_not_called()


def test_a_step_whose_wanted_value_cant_be_read_fails_alone() -> None:
    """REQ-015: a failed read of CI jobs or languages fails only that step."""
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
    with mock.patch.object(
        repos, "item", side_effect=lambda s, t, d=(): lines.append(t)
    ):
        repos.report(api, "o/r", [], 0, "o", ["actions"], {repos.RULESET_STEP: "boom"})
        repos.run(api, "o/r", [], 0, "o", ["actions"], {repos.RULESET_STEP: "boom"})
    github.RESULTS.clear()
    assert f"{repos.RULESET_STEP}: can't work out the wanted value" in lines
    assert len(lines) > 5


def test_api_description_edge_shapes() -> None:
    """REQ-024, REQ-026: odd description shapes give no fields instead of failing."""
    from github_settings import apicheck

    spec: dict[str, Any] = {
        "paths": {"/x": {"get": {"responses": {"200": {"description": "no body"}}}}}
    }
    assert apicheck.properties(spec, "not a schema") == {}
    assert apicheck.answer_fields(spec, "/x") == []
    assert apicheck.match("/repos//r", ["/repos/{owner}/r"]) is None


def test_schema_size_budget_stops_a_huge_schema() -> None:
    """REQ-025, REQ-026: a schema that fans out past the budget is refused."""
    from github_settings import apicheck

    wide: dict[str, Any] = {"allOf": [{"properties": {"a": {}}}] * 50}
    with (
        mock.patch.object(apicheck, "MAX_SCHEMA_NODES", 10),
        pytest.raises(ValueError, match="too large"),
    ):
        apicheck.properties({}, wide)


def test_missing_rulesets_mean_no_extra_checks() -> None:
    """REQ-015: a 404 on the rulesets read means none exist, not a failure."""

    def api(method: str, path: str, body: Any = None) -> Any:
        raise ApiError(404, "Not Found")

    assert repos.current_extras(api, "/repos/o/r") == ([], 0)


def test_read_only_api_sends_graphql_queries() -> None:
    """REQ-010: a check may POST the tool's GraphQL query, and nothing else."""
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
@pytest.mark.xfail(
    strict=True, reason="the exact allowlist of GraphQL documents isn't in the code yet"
)
def test_api_refuses_queries_but_the_tools_own(document: str, writes: bool) -> None:
    """REQ-010, REQ-035: a plain query other than REPO_QUERY isn't sent."""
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
    """REQ-010: without writes, no mutation, odd body or other path is sent."""
    api = github.make_api("tok")
    with mock.patch("urllib.request.urlopen") as op, pytest.raises(ValueError):
        api("POST", path, body)
    op.assert_not_called()


def test_graphql_mutations_only_with_writes() -> None:
    """REQ-010: --apply may send a mutation; other methods never pass as a query."""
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
    """REQ-015: GraphQL errors, or an answer without data, raise ApiError."""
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
    """REQ-007, REQ-016: issues, Sponsor and Discussions via one query, set by ID."""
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
    """REQ-015: a missing repo or node ID fails only its step."""
    body = wanted.SPONSORSHIPS()

    def nothing(method: str, path: str, body: Any = None) -> Any:
        return {"data": {"repository": None}}

    with pytest.raises(ApiError, match="no repository o/r"):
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
    """REQ-007: every product needs an org budget of $0 that stops usage."""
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
    """REQ-014, REQ-015: existing budgets are updated, missing ones created."""
    calls: list[tuple[str, str, Any]] = []
    existing = [budget("actions", amount=5), budget("packages")]
    assert orgs.apply_budgets(budget_api(existing, calls), BUDGETS) == []
    writes = [c for c in calls if c[0] != "GET"]
    assert writes[:2] == [
        ("PATCH", f"{BUDGETS}/id%2Factions", wanted.BUDGET()),
        ("PATCH", f"{BUDGETS}/id%2Fpackages", wanted.BUDGET()),
    ]
    assert [(m, p, b["budget_product_sku"]) for m, p, b in writes[2:]] == [
        ("POST", BUDGETS, "codespaces"),
        ("POST", BUDGETS, "git_lfs"),
        ("POST", BUDGETS, "models"),
        ("POST", BUDGETS, "spark"),
        ("POST", BUDGETS, "sandbox"),
    ]
    assert writes[2][2] == dict(
        wanted.BUDGET_NEW(), **wanted.BUDGET(), budget_product_sku="codespaces"
    )
    calls.clear()
    failed = orgs.apply_budgets(budget_api(existing, calls, "codespaces"), BUDGETS)
    assert failed == ["codespaces: HTTP 422: no"]
    assert len([c for c in calls if c[0] != "GET"]) == 7


def test_org_managed_lines_for_budgets_link_and_membership() -> None:
    """REQ-003, REQ-015: the org's special managed lines check and apply."""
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

    with mock.patch.object(
        orgs, "item", side_effect=lambda s, t, d=(): lines.append((s, t, list(d)))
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
    """REQ-007, REQ-014: a budget naming its product either way is found."""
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
