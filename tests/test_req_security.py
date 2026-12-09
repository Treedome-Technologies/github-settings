"""Requirement tests REQ-031..REQ-035: tokens, the visibility guard, escaping.

Also the README's guarantees beyond REQ-034 and REQ-012 (never renames,
transfers or deletes; five methods; fixed GraphQL documents), which no REQ-
covers since the rescope; their tests cite §1 Out of scope.
"""

import contextlib
import io
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from conftest import REAL_GET_TOKEN, TOKEN, FakeResponse, Harness, Sent
from fakegh import ME, ORG, SCOPES, FakeGitHub

import github_settings.cli as cli
import github_settings.github as gh
from github_settings import repos

TEMPLATE = Path(__file__).parent.parent / "src/github_settings/report_template.html"


@pytest.mark.parametrize(
    "path", ["@evil.example/x", "evil.example/x", "https://evil.example/x", ""]
)
def test_path_that_could_change_host_refused(gs: Harness, path: str) -> None:
    """REQ-031: a path not starting with / is refused before anything is sent."""
    shim = gs.wire(lambda token: FakeGitHub())
    with pytest.raises(ValueError, match="refusing"):
        gh.make_api(TOKEN)("GET", path)
    assert shim.requests == []


def test_full_run_only_talks_to_api(gs: Harness) -> None:
    """REQ-031: every request of an --apply run goes to https://api.github.com/."""
    fake = FakeGitHub()
    shim = gs.wire(lambda token: fake)
    gs.run(["--apply"], make_api=gh.make_api)
    assert shim.requests
    assert all(r[0].startswith("https://api.github.com/") for r in shim.requests)


@pytest.mark.parametrize(
    "target",
    [
        "https://evil.example/steal",
        "http://api.github.com/user",
        "https://api.github.com.evil.example/x",
        "https://api.github.com:8443/x",
    ],
)
def test_token_not_sent_after_redirect_off_api(gs: Harness, target: str) -> None:
    """REQ-031: no token is sent after a redirect away from https://api.github.com."""

    def respond(sent: list[Sent]) -> FakeResponse:
        if len(sent) == 1:
            return FakeResponse(302, {"Location": target})
        return FakeResponse(200, {})

    sent = gs.http(respond)
    with contextlib.suppress(Exception):  # refusing the redirect is fine too
        gh.make_api(TOKEN)("GET", "/user")
    assert sent[0][0] == "api.github.com"
    assert [s[:2] for s in sent[1:] if TOKEN in " ".join(s[2].values())] == []


def test_token_only_from_hidden_prompt(gs: Harness) -> None:
    """REQ-032: outside --ci the token comes from getpass, never the environment."""
    gs.mp.setenv("GITHUB_TOKEN", "env-github-token")
    gs.mp.setenv("GH_TOKEN", "env-gh-token")
    gs.mp.setenv("GITHUB_SETTINGS_TOKENS", "octo-user env-app-token")
    gs.mp.setattr(cli, "get_token", REAL_GET_TOKEN)
    prompts = gs.typed("typed-token")
    used: list[str] = []

    def make(token: str, writes: bool = False) -> FakeGitHub:
        used.append(token)
        return FakeGitHub()

    gs.mp.setattr(cli, "make_api", make)
    cli.main(["--apply", "octo-user/pub"])
    assert len(prompts) == 1
    assert set(used) == {"typed-token"}


@pytest.mark.parametrize("argv", [[], ["--apply"], ["--apply", "octo-user/pub"]])
@pytest.mark.parametrize("closed", [False, True])
def test_no_terminal_refused(gs: Harness, argv: list[str], closed: bool) -> None:
    """REQ-032: outside --ci, if stdin isn't a terminal, it stops before any prompt."""
    stdin = io.StringIO()
    if closed:
        stdin.close()
    gs.mp.setattr(sys, "stdin", stdin)
    gs.mp.setattr(cli, "get_token", REAL_GET_TOKEN)
    prompts = gs.typed()
    used: list[str] = []
    gs.mp.setattr(cli, "make_api", lambda token: used.append(token))
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code not in (0, None)
    assert prompts == []
    assert used == []


MODES = [[], ["--apply"], ["--apply", "octo-user/pub"], ["--ci"]]


def token_run(
    gs: Harness, argv: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[str, list[Path]]:
    """A run through the real prompt and make_api, with failures; output and files."""
    fail: list[tuple[str | None, str]] = [(None, r"/hooks"), ("PUT", r"/vulnerability")]
    if "--ci" in argv:
        gs.ci(f"octo-user {TOKEN}a\nacme {TOKEN}b")
        fakes = {
            t: FakeGitHub(installation=owner, fail=fail)
            for t, owner in ((f"{TOKEN}a", ME), (f"{TOKEN}b", ORG))
        }
        gs.wire(lambda token: fakes[token])
    else:
        gs.mp.setattr(cli, "get_token", REAL_GET_TOKEN)
        gs.typed()
        fake = FakeGitHub(fail=fail)
        gs.wire(lambda token: fake)
    files = gs.written_files()
    r = gs.run(argv, make_api=gh.make_api)
    out = capsys.readouterr()
    return r.text + out.out + out.err, files


@pytest.mark.parametrize("argv", MODES)
def test_token_never_logged(
    gs: Harness, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    """REQ-033: no token appears in any log or output, even on failed calls."""
    text, _ = token_run(gs, argv, capsys)
    assert "Summary" in text
    assert TOKEN not in text


@pytest.mark.parametrize("argv", MODES)
def test_token_never_written_to_disk(
    gs: Harness, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    """REQ-033: no file the run opens for writing (report, summary...) has a token."""
    _, files = token_run(gs, argv, capsys)
    assert gs.report.resolve() in files
    assert [
        p for p in set(files) if p.exists() and TOKEN.encode() in p.read_bytes()
    ] == []


@pytest.mark.parametrize("method", ["PUT", "PATCH", "POST"])
@pytest.mark.parametrize("key", ["private", "visibility", "archived"])
def test_visibility_keys_refused(gs: Harness, method: str, key: str) -> None:
    """REQ-034: even with writes on, a body with such a top-level key is refused."""
    shim = gs.wire(lambda token: FakeGitHub())
    api = gh.make_api(TOKEN, writes=True)
    with pytest.raises(ValueError, match=rf"refusing to send .*\b{key}\b"):
        api(method, "/repos/octo-user/pub", {"description": "x", key: False})
    assert shim.requests == []
    api(method, "/repos/octo-user/pub", {"description": "x", "nested": {key: False}})
    assert len(shim.requests) == 1


def test_apply_bodies_pass_the_guard(gs: Harness) -> None:
    """REQ-034: the tool's own --apply writes are all sent, none with such a key."""
    fake = FakeGitHub()
    shim = gs.wire(lambda token: fake)
    r = gs.run(["--apply"], make_api=gh.make_api)
    assert "refusing" not in r.text
    bodies = [json.loads(d) for _, m, _, d in shim.requests if d]
    assert bodies
    forbidden = {"private", "visibility", "archived"}
    assert not [b for b in bodies if isinstance(b, dict) and set(b) & forbidden]


def repo_mutation(**fields: object) -> dict[str, object]:
    """The tool's own updateRepository mutation, with these input fields."""
    return {
        "query": repos.REPO_MUTATION,
        "variables": {"input": {"repositoryId": "R_x", **fields}},
    }


def refused_with_writes(
    gs: Harness, method: str, path: str, body: object = None
) -> None:
    """With writes allowed, the request is refused and nothing is sent."""
    shim = gs.wire(lambda token: FakeGitHub())
    with pytest.raises(ValueError, match="refusing"):
        gh.make_api(TOKEN, writes=True)(method, path, body)
    assert shim.requests == []


def sent_with_writes(gs: Harness, method: str, path: str, body: object = None) -> None:
    """With writes allowed, the request is sent as it is."""
    shim = gs.wire(lambda token: FakeGitHub())
    gh.make_api(TOKEN, writes=True)(method, path, body)
    assert [(m, u) for u, m, _, _ in shim.requests] == [
        (method, f"https://api.github.com{path}")
    ]


OTHER_DOCUMENTS = [
    pytest.param(
        'mutation { archiveRepository(input: {repositoryId: "R_x"}) '
        "{ clientMutationId } }",
        id="archive",
    ),
    pytest.param(
        'mutation { updateRepository(input: {repositoryId: "R_x", '
        "hasSponsorshipsEnabled: false}) { repository { id } } }",
        id="inline-literals",
    ),
    pytest.param(
        'mutation { transferRepository(input: {repositoryId: "R_x", '
        'newOwnerId: "U_y"}) { repository { id } } }',
        id="transfer",
    ),
    pytest.param(
        'mutation { deleteProjectV2(input: {projectId: "P_x"}) { clientMutationId } }',
        id="delete",
    ),
    pytest.param(repos.REPO_MUTATION + " ", id="mutation-plus-space"),
    pytest.param("# note\n" + repos.REPO_MUTATION, id="mutation-plus-comment"),
    pytest.param(repos.REPO_QUERY + "\n", id="query-plus-newline"),
    pytest.param("# note\n" + repos.REPO_QUERY, id="query-plus-comment"),
    pytest.param(repos.REPO_QUERY.replace("  ", " "), id="query-less-space"),
    pytest.param("query { viewer { login } }", id="other-query"),
]


@pytest.mark.parametrize("document", OTHER_DOCUMENTS)
def test_graphql_documents_but_the_tools_own_refused(
    gs: Harness, document: str
) -> None:
    """Scope (§1; README → Guarantees: fixed GraphQL documents): with writes on,
    only REPO_QUERY and REPO_MUTATION are sent, exactly."""
    variables = (
        {"input": {"repositoryId": "R_x", "hasSponsorshipsEnabled": False}}
        if "mutation" in document
        else {"owner": "o", "name": "r"}
    )
    refused_with_writes(
        gs, "POST", "/graphql", {"query": document, "variables": variables}
    )


def test_the_tools_own_graphql_documents_sent(gs: Harness) -> None:
    """Scope (§1; README → Guarantees: fixed GraphQL documents): with writes on,
    the tool's query and its allowed mutation are sent."""
    query = {"query": repos.REPO_QUERY, "variables": {"owner": "o", "name": "r"}}
    sent_with_writes(gs, "POST", "/graphql", query)
    fields = {
        "issueCreationPolicy": "ALL",
        "hasSponsorshipsEnabled": False,
        "hasDiscussionsEnabled": True,
    }
    sent_with_writes(gs, "POST", "/graphql", repo_mutation(**fields))
    for field, value in fields.items():
        sent_with_writes(gs, "POST", "/graphql", repo_mutation(**{field: value}))


@pytest.mark.parametrize(
    "field",
    [
        pytest.param(f)
        for f in ("name", "template", "homepageUrl", "hasWikiEnabled", "description")
    ]
    + ["visibility"],
)
def test_update_repository_input_only_id_and_graphql_settings(
    gs: Harness, field: str
) -> None:
    """README → Guarantees: updateRepository input with any key but the
    ID and the three settings REST can't change is refused."""
    body = repo_mutation(hasSponsorshipsEnabled=False, **{field: "x"})
    refused_with_writes(gs, "POST", "/graphql", body)


SPELLINGS = ["/REPOS/octo-user/pub", "/repos/octo-user/pub/", "//repos/octo-user/pub"]


@pytest.mark.parametrize(
    "path",
    [
        "/repos/octo-user/pub",
        "/repos/acme/orgpub",
        "/repos/octo-user/pub?x=1",
        *SPELLINGS,
    ],
)
def test_repo_rename_refused(gs: Harness, path: str) -> None:
    """Scope (§1; README → Guarantees: never renames): a repo's PATCH body with
    name (a rename) is refused."""
    refused_with_writes(gs, "PATCH", path, {"name": "renamed", "has_wiki": False})


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("PATCH", "/repos/octo-user/pub", {"has_wiki": False}),
        ("PUT", "/repos/octo-user/pub/rulesets/7", {"name": "default-branch"}),
        ("POST", "/repos/octo-user/pub/rulesets", {"name": "tags"}),
        ("PATCH", "/orgs/acme", {"name": "Acme"}),
    ],
)
def test_name_allowed_where_it_renames_nothing(
    gs: Harness, method: str, path: str, body: dict[str, str]
) -> None:
    """Scope (§1; README → Guarantees): name outside a repo's PATCH (a ruleset's,
    the org's profile) is sent."""
    sent_with_writes(gs, method, path, body)


@pytest.mark.parametrize(
    "path",
    [
        "/repos/octo-user/pub",
        "/repos/acme/orgpub",
        "/orgs/acme",
        "/repos/octo-user/pub?x=1",
        *SPELLINGS,
    ],
)
def test_delete_of_a_repo_or_org_refused(gs: Harness, path: str) -> None:
    """Scope (§1; README → Guarantees: never deletes): a DELETE of a repo or an
    org itself is refused."""
    refused_with_writes(gs, "DELETE", path)


@pytest.mark.parametrize(
    "path",
    [
        "/repos/octo-user/pub/automated-security-fixes",
        "/repos/octo-user/pub/vulnerability-alerts",
        "/orgs/acme/public_members/octo-user",
    ],
)
def test_delete_that_turns_a_setting_off_sent(gs: Harness, path: str) -> None:
    """Scope (§1; README → Guarantees): a DELETE that turns a setting off deletes
    nothing, so it's sent."""
    sent_with_writes(gs, "DELETE", path)


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE"])
@pytest.mark.parametrize(
    "path",
    [
        "/repos/octo-user/pub/transfer",
        "/repos/acme/orgpub/transfer",
        "/repos/octo-user/pub/transfer?x=1",
    ],
)
def test_transfer_refused(gs: Harness, method: str, path: str) -> None:
    """Scope (§1; README → Guarantees: never transfers): any request to a repo's
    transfer endpoint is refused."""
    refused_with_writes(gs, method, path, {"new_owner": "someone"})


NARROW = "the transfer guard still refuses any path with a transfer segment"


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/repos/octo-user/transfer"),
        ("GET", "/repos/octo-user/pub/environments/transfer/variables"),
        ("GET", "/repos/octo-user/pub/branches/transfer/protection"),
        ("DELETE", "/orgs/acme/public_members/transfer"),
        ("PUT", "/repos/octo-user/pub/environments/transfer"),
        ("POST", "/repos/octo-user/pub/transfer/x"),
    ],
)
def test_other_paths_named_transfer_sent(gs: Harness, method: str, path: str) -> None:
    """Scope (§1; README → Guarantees): a path that only has a segment named
    transfer isn't a transfer.

    The fake knows no repo named transfer and answers 404; what matters is
    that the request went out.
    """
    shim = gs.wire(lambda token: FakeGitHub())
    with contextlib.suppress(gh.ApiError):
        gh.make_api(TOKEN, writes=True)(method, path)
    assert [(m, u) for u, m, _, _ in shim.requests] == [
        (method, f"https://api.github.com{path}")
    ]


def test_check_of_things_named_transfer_completes(gs: Harness) -> None:
    """REQ-001, REQ-020: an environment and a branch named transfer are checked."""
    envs = {"total_count": 1, "environments": [{"id": 1, "name": "transfer"}]}
    fake = FakeGitHub(
        repos={ME: FakeGitHub().repos[ME][:1]},
        orgs=(),
        routes={
            r"^/repos/octo-user/pub/environments$": envs,
            r"^/repos/octo-user/pub/branches(\?|$)": [
                {"name": "transfer", "protected": True}
            ],
        },
    )
    shim = gs.wire(lambda token: fake)
    r = gs.run([], make_api=gh.make_api)
    assert "refusing" not in r.text
    assert "Summary" in r.text
    assert any("/environments/transfer" in u for u, *_ in shim.requests)
    _, _, _, details = r.one("octo-user/pub", "environments")
    assert "transfer" in " ".join(details)


@pytest.mark.parametrize(
    "writes",
    [
        False,
        pytest.param(True),
    ],
)
@pytest.mark.parametrize(
    "method",
    ["delete", "patch", "get", "Delete", "HEAD", "OPTIONS", "TRACE", "CONNECT"],
)
def test_only_the_five_methods_sent(gs: Harness, writes: bool, method: str) -> None:
    """Scope (§1; README → Guarantees): any method but GET, POST, PUT, PATCH and
    DELETE is refused."""
    shim = gs.wire(lambda token: FakeGitHub())
    with pytest.raises(ValueError, match="refusing"):
        gh.make_api(TOKEN, writes=writes)(method, "/repos/octo-user/pub/topics")
    assert shim.requests == []


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("DELETE", "/repositories/123", None),
        ("DELETE", "/repositories/123?x=1", None),
        ("PATCH", "/repositories/123", {"name": "x"}),
        ("DELETE", "/organizations/456", None),
        ("DELETE", "/organizations/acme", None),
    ],
)
def test_repo_and_org_aliases_guarded(
    gs: Harness, method: str, path: str, body: object
) -> None:
    """Scope (§1; README → Guarantees): deleting or renaming through
    /repositories or /organizations fails."""
    refused_with_writes(gs, method, path, body)


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", "/organizations/acme/settings/billing/budgets", {"budget_amount": 0}),
        ("PATCH", "/organizations/acme/settings/billing/budgets/b-1", {"x": 1}),
        ("DELETE", "/organizations/acme/settings/billing/budgets/b-1", None),
    ],
)
def test_org_budget_writes_sent(
    gs: Harness, method: str, path: str, body: object
) -> None:
    """Scope (§1; README → Guarantees): writes under /organizations/ORG that
    delete no org are sent."""
    sent_with_writes(gs, method, path, body)


def test_mutation_with_extra_variables_refused(gs: Harness) -> None:
    """REQ-034 (README → Guarantees: fixed GraphQL documents): the tool's
    mutation with any variable but input is refused."""
    body = repo_mutation(hasSponsorshipsEnabled=False)
    body["variables"]["extra"] = 1  # type: ignore[index]
    refused_with_writes(gs, "POST", "/graphql", body)


@pytest.mark.parametrize("writes", [False, True])
@pytest.mark.parametrize("path", ["/graphql?x=1", "/graphql/", "/GRAPHQL"])
def test_graphql_documents_only_to_graphql_itself(
    gs: Harness, writes: bool, path: str
) -> None:
    """REQ-012: the tool's documents go only to /graphql exactly."""
    shim = gs.wire(lambda token: FakeGitHub())
    api = gh.make_api(TOKEN, writes=writes)
    query = {"query": repos.REPO_QUERY, "variables": {"owner": "o", "name": "r"}}
    for body in [query, repo_mutation(hasSponsorshipsEnabled=False)]:
        with pytest.raises(ValueError, match="refusing"):
            api("POST", path, body)
    assert shim.requests == []


HOSTILE = (
    "<img src=x onerror=alert(1)> [x](http://e.example) ![i](http://e.example/i) "
    "**b** `c` | d _u_ ~~s~~ https://evil.example www.evil.example a@evil.example"
    "\n# h\r## r"
)


def hostile_summary(gs: Harness) -> str:
    """A --ci run with HOSTILE as a deploy key title; returns the run summary."""
    keys = [{"id": 1, "title": HOSTILE, "key": "k"}]
    make = gs.ci("octo-user tok-a")
    make("tok-a").routes = {r"^/repos/octo-user/pub/keys": keys}
    r = gs.run(["--ci"], make_api=make)
    assert r.one("octo-user/pub", "deploy keys: only allowed_deploy_keys")[1] == "✘"
    return gs.summary.read_text(encoding="utf-8")


def test_summary_shows_github_text_only_in_code_spans(gs: Harness) -> None:
    """REQ-035: GitHub text lands only inside code spans, which render nothing.

    Outside code spans no piece of it is left, and no backtick or newline in it
    can end its span early.
    """
    text = hostile_summary(gs)
    assert "\r" not in text
    spans = re.findall(r"`[^`\n]*`", text)
    assert any("onerror=alert(1)" in s and "## r" in s for s in spans)
    outside = re.sub(r"`[^`\n]*`", "", text)
    pieces = ("onerror", "evil", "e.example", "**b**", "_u_", "~~s~~", "# h", "## r")
    for piece in pieces:
        assert piece not in outside, piece


@pytest.mark.parametrize(
    "payload", ["</script><img src=x onerror=alert(2)>", "<!--<script>alert(2)//"]
)
def test_report_shows_github_text_plainly(gs: Harness, payload: str) -> None:
    """REQ-035: GitHub text in the report can't end or re-open its script element."""
    keys = [{"id": 1, "title": payload, "key": "k"}]
    gs.run([], FakeGitHub(repos={ME: []}, orgs=(), routes={r"^/user/keys": keys}))
    html = gs.report.read_text(encoding="utf-8")
    data = html[html.index("const DATA") :]
    data = data[: data.index("\n")]
    assert "alert(2)" in data
    assert not re.search(r"</|<!--|<script", data, re.I)


def test_report_template_sets_text_not_html() -> None:
    """REQ-035: the report page sets text only as text, never parses it as HTML."""
    page = TEMPLATE.read_text(encoding="utf-8")
    script = page[page.index("<script>") :]
    assert "textContent" in script or "createTextNode" in script
    sinks = [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "createContextualFragment",
        "setHTMLUnsafe",
        "parseFromString",
        "srcdoc",
        "document.write",
        "eval(",
        "Function(",
        ".href",
        ".src",
        "setAttribute",
        "location",
    ]
    for sink in sinks:
        assert sink not in script, sink
    assert not re.search(r"setTimeout\(\s*[\"'`]|setInterval\(\s*[\"'`]", script)


# REQ-032: the terminal token's scopes ------------------------------------------


def scoped_run(
    gs: Harness, capsys: pytest.CaptureFixture[str], scopes: list[str] | None
) -> tuple[int | str | None, str, list[str]]:
    """A terminal run through the real make_api whose answers carry scopes in
    X-OAuth-Scopes (no header for None): exit code, output, request paths."""
    gs.mp.setattr(cli, "get_token", REAL_GET_TOKEN)
    gs.typed()
    fake = FakeGitHub()
    fake.scopes = None if scopes is None else ", ".join(scopes)
    shim = gs.wire(lambda token: fake)
    code: int | str | None
    try:
        r = gs.run([], make_api=gh.make_api)
        code, text = r.rc, r.text
    except SystemExit as e:
        code, text = e.code, str(e.code)
    out = capsys.readouterr()
    return code, f"{text}\n{out.out}\n{out.err}", [u for u, _, _, _ in shim.requests]


def test_token_with_every_scope_starts(
    gs: Harness, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-032: a classic token with every scope the tool needs starts the run."""
    _, text, sent = scoped_run(gs, capsys, list(SCOPES))
    assert len(sent) > 1
    assert ORG in text and ME in text


@pytest.mark.parametrize(
    ("scopes", "missing"),
    [
        *[([s for s in SCOPES if s != gone], [gone]) for gone in SCOPES],
        ([s for s in SCOPES if s not in ("gist", "codespace")], ["gist", "codespace"]),
        ([s if s != "admin:org" else "read:org" for s in SCOPES], ["admin:org"]),
        ([s if s != "user" else "read:user" for s in SCOPES], ["user"]),
        ([s if s != "repo" else "public_repo" for s in SCOPES], ["repo"]),
    ],
    ids=[
        *[f"no-{s}" for s in SCOPES],
        "two-missing",
        "child-for-admin-org",
        "child-for-user",
        "child-for-repo",
    ],
)
def test_token_missing_a_scope_refused(
    gs: Harness,
    capsys: pytest.CaptureFixture[str],
    scopes: list[str],
    missing: list[str],
) -> None:
    """REQ-032: a token lacking a scope the tool needs (a child scope doesn't meet
    its parent) is refused after the first request, naming each missing scope."""
    code, text, sent = scoped_run(gs, capsys, scopes)
    assert code not in (0, None)
    assert len(sent) == 1, sent
    for scope in missing:
        assert re.search(rf"(?<![\w:]){re.escape(scope)}(?![\w:])", text), scope


@pytest.mark.parametrize(
    ("child", "parent"),
    [
        ("read:public_key", "write:public_key"),
        ("read:public_key", "admin:public_key"),
        ("read:ssh_signing_key", "write:ssh_signing_key"),
        ("read:ssh_signing_key", "admin:ssh_signing_key"),
        ("read:gpg_key", "write:gpg_key"),
        ("read:gpg_key", "admin:gpg_key"),
        ("read:packages", "write:packages"),
    ],
)
def test_parent_scope_meets_its_child(
    gs: Harness, capsys: pytest.CaptureFixture[str], child: str, parent: str
) -> None:
    """REQ-032: a parent scope meets the child scope the tool needs."""
    scopes = [parent if s == child else s for s in SCOPES]
    _, text, sent = scoped_run(gs, capsys, scopes)
    assert len(sent) > 1
    assert ORG in text


def test_token_without_scopes_header_refused(
    gs: Harness, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-032: answers without X-OAuth-Scopes (not a classic token) refuse the
    run after the first request."""
    code, _, sent = scoped_run(gs, capsys, None)
    assert code not in (0, None)
    assert len(sent) == 1, sent


@pytest.mark.parametrize("record", [False, True], ids=["never-set", "none"])
def test_fake_api_without_scopes_refused(gs: Harness, record: bool) -> None:
    """REQ-032: a terminal run whose api, though not the real one, records no
    scopes for its first answer (github.ANSWER_SCOPES), or records None as for
    an answer without the header, is refused after that first request."""
    fake = FakeGitHub()
    fake.scopes = None  # records nothing itself

    def api(method: str, path: str, body: Any = None) -> Any:
        found = fake(method, path, body)
        if record:
            gh.ANSWER_SCOPES.setdefault("scopes", None)
        return found

    code: int | str | None
    try:
        code = gs.run([], make_api=lambda token: api).rc
    except SystemExit as e:
        code = e.code
    assert code not in (0, None)
    assert len(fake.calls) == 1, fake.calls


def test_fake_api_with_every_scope_starts(gs: Harness) -> None:
    """REQ-032: a terminal run whose fake api records every needed scope, as a
    classic token's first answer would, starts."""
    fake = FakeGitHub()
    r = gs.run([], fake)
    assert gh.ANSWER_SCOPES.get("scopes") == ", ".join(SCOPES)
    assert len(fake.calls) > 1
    assert ORG in r.lines
