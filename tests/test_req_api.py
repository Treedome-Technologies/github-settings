"""Requirement tests REQ-024..REQ-026 and REQ-030: watching GitHub's REST API."""

import copy
import io
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from conftest import FakeResponse, Harness, Sent
from fakegh import GOOD_USER, ME, FakeGitHub, Run

import github_settings.apicheck as apicheck
import github_settings.cli as cli
import github_settings.github as gh

ROOT = Path(__file__).parent.parent
REPO = "/repos/{owner}/{repo}"


def get(fields: list[str]) -> dict[str, Any]:
    """A GET operation whose 200 answer is an object with these fields."""
    props = {f: {"type": "string"} for f in fields}
    schema = {"type": "object", "properties": props}
    return {
        "get": {
            "responses": {"200": {"content": {"application/json": {"schema": schema}}}}
        }
    }


def write(method: str, category: str) -> dict[str, Any]:
    """A write operation in a GitHub category."""
    return {method: {"x-github": {"category": category}, "responses": {}}}


def spec() -> dict[str, Any]:
    """A tiny OpenAPI description covering every read the tool makes."""
    paths = {t: get(["id", "name"]) for t in apicheck.API_READS}
    paths[f"{REPO}/foo"] = write("put", "repos")
    paths["/gists/{gist_id}"] = write("patch", "gists")
    return {"openapi": "3.0.3", "paths": paths}


def no_token_needed(gs: Harness) -> None:
    """No terminal, and asking for a token fails the test."""

    def no_token() -> str:
        raise AssertionError("token asked for")

    gs.mp.setattr(sys, "stdin", io.StringIO())
    gs.mp.setattr(cli, "get_token", no_token)


def describe(gs: Harness, found: dict[str, Any] | Exception) -> Path:
    """GitHub's description download answers found; the snapshot lives in tmp."""
    path = gs.tmp / "api_snapshot.json"
    gs.mp.setattr(apicheck, "SNAPSHOT_PATH", path)

    def download() -> dict[str, Any]:
        if isinstance(found, Exception):
            raise found
        return copy.deepcopy(found)

    gs.mp.setattr(apicheck, "download_description", download)
    no_token_needed(gs)
    return path


def api_lines(r: Run) -> list[tuple[str, str]]:
    """(mark, text) of every GitHub API line."""
    return [
        (i[1], i[2])
        for n, v in r.lines.items()
        if n.startswith("GitHub API")
        for i in v
    ]


def live_run(gs: Harness, routes: dict[str, Any]) -> Run:
    """A check of the account and one repo through the real make_api."""
    fake = FakeGitHub(
        repos={ME: [{**r} for r in FakeGitHub().repos[ME][:1]]}, orgs=(), routes=routes
    )
    gs.wire(lambda token: fake)
    return gs.run([], make_api=gh.make_api)


def test_unknown_live_field_fails(gs: Harness) -> None:
    """REQ-024: a field in a GitHub answer that the snapshot lacks fails the run."""
    user = {"login": ME, "type": "User", "two_factor_authentication": True}
    assert not [t for _, t in api_lines(live_run(gs, {r"^/user$": user}))]
    r = live_run(gs, {r"^/user$": {**user, "zz_new_field": 1}})
    found = [t for m, t in api_lines(r) if m == "✘" and "zz_new_field" in t]
    assert len(found) == 1
    assert re.search(r"\bzz_new_field\b.*/user\b", found[0])
    assert r.rc == 1


def test_known_and_extra_fields_pass(gs: Harness) -> None:
    """REQ-024: snapshot fields and API_EXTRA_FIELDS entries don't fail the run."""
    extra = sorted(apicheck.API_EXTRA_FIELDS[REPO])[0]
    obj, _, key = extra.partition(".")
    known = apicheck.read_snapshot()["fields"]["/user"]
    user = dict.fromkeys(known) | {"login": ME, "type": "User"}
    pub = {**FakeGitHub().repos[ME][0], obj: {key: {"status": "enabled"}}}
    r = live_run(gs, {r"^/user$": user, r"^/repos/octo-user/pub$": pub})
    assert not [t for _, t in api_lines(r) if key in t or "in /user" in t]


def test_check_api_equal_passes(gs: Harness) -> None:
    """REQ-025: --check-api exits 0 when the description matches the snapshot."""
    path = describe(gs, spec())
    path.write_text(apicheck.snapshot_text(apicheck.build_snapshot(spec())))
    r = gs.run(["--check-api"])
    assert r.rc == 0
    assert {m for m, _ in api_lines(r)} == {"✔"}


def test_check_api_lists_every_difference(gs: Harness) -> None:
    """REQ-025: added or gone endpoints and fields each fail with their own line."""
    path = describe(gs, spec())
    path.write_text(apicheck.snapshot_text(apicheck.build_snapshot(spec())))
    new = spec()
    new["paths"]["/user"] = get(["id", "zz_added"])
    del new["paths"][f"{REPO}/foo"]
    new["paths"]["/orgs/{org}/baz"] = write("delete", "orgs")
    describe(gs, new)
    r = gs.run(["--check-api"])
    fails = " | ".join(t for m, t in api_lines(r) if m == "✘")
    for piece in ("DELETE /orgs/{org}/baz", f"PUT {REPO}/foo", "zz_added", "name"):
        assert piece in fails, piece
    assert len([m for m, _ in api_lines(r) if m == "✘"]) == 4
    assert r.rc == 1


def test_check_api_fails_when_download_fails(gs: Harness) -> None:
    """REQ-025: a description that can't be downloaded fails the check."""
    describe(gs, OSError("down"))
    r = gs.run(["--check-api"])
    assert [m for m, _ in api_lines(r)] == ["✘"]
    assert r.rc == 1


def test_daily_check_runs_check_api() -> None:
    """REQ-025: action.yml runs --check-api, even when the settings check failed."""
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    steps = re.split(r"\n    - ", text.split("\n  steps:", 1)[1])
    step = [s for s in steps if "--check-api" in s]
    assert len(step) == 1
    assert re.search(r"if: (always|failure|!cancelled)\(\)", step[0])
    assert re.search(
        r"""run: '"\$GITHUB_ACTION_PATH/github-settings" --check-api'\s*$""",
        step[0],
        re.M,
    )


def test_update_api_snapshot_rebuilds_it(gs: Harness) -> None:
    """REQ-026: --update-api-snapshot writes the snapshot, which then compares equal."""
    path = describe(gs, spec())
    assert gs.run(["--update-api-snapshot"]).rc == 0
    assert path.read_text() == apicheck.snapshot_text(apicheck.build_snapshot(spec()))
    assert apicheck.read_snapshot() == apicheck.build_snapshot(spec())
    assert gs.run(["--check-api"]).rc == 0


def test_update_api_snapshot_keeps_it_when_download_fails(gs: Harness) -> None:
    """REQ-026: a failed download leaves the snapshot alone and exits 1."""
    path = describe(gs, OSError("down"))
    path.write_text("old")
    assert gs.run(["--update-api-snapshot"]).rc == 1
    assert path.read_text() == "old"


def with_body(method: str, category: str, schema: dict[str, Any]) -> dict[str, Any]:
    """A write operation in a GitHub category whose JSON request body is schema."""
    op = write(method, category)
    op[method]["requestBody"] = {"content": {"application/json": {"schema": schema}}}
    return op


def body_spec(foo: list[str]) -> dict[str, Any]:
    """spec() plus request bodies: PUT .../foo takes foo, by reference."""
    found = spec()
    found["paths"][f"{REPO}/foo"] = with_body(
        "put", "repos", {"$ref": "#/components/schemas/foo"}
    )
    found["paths"]["/orgs/{org}/bar"] = with_body(
        "patch", "orgs", {"type": "object", "properties": {"x": {}, "a": {}}}
    )
    found["paths"]["/orgs/{org}/baz"] = with_body(
        "post", "orgs", {"type": "object", "properties": {"p": {}}}
    ) | write("delete", "orgs")
    found["paths"][f"{REPO}/nobody"] = write("put", "repos")
    props = {f: {"type": "boolean"} for f in foo}
    found["components"] = {"schemas": {"foo": {"type": "object", "properties": props}}}
    return found


@pytest.mark.xfail(
    strict=True, raises=KeyError, reason="the snapshot has no request bodies yet"
)
def test_update_api_snapshot_writes_request_bodies(gs: Harness) -> None:
    """REQ-025, REQ-026: the snapshot keeps each watched PUT/PATCH's body fields.

    Under "bodies": "METHOD /path" to the sorted top-level body properties; a
    watched PUT or PATCH without a body gets an empty list.
    """
    path = describe(gs, body_spec(["b", "c", "a"]))
    assert gs.run(["--update-api-snapshot"]).rc == 0
    assert json.loads(path.read_text())["bodies"] == {
        f"PUT {REPO}/foo": ["a", "b", "c"],
        f"PUT {REPO}/nobody": [],
        "PATCH /orgs/{org}/bar": ["a", "x"],
    }
    assert gs.run(["--check-api"]).rc == 0


@pytest.mark.parametrize(
    ("foo", "changed"),
    [
        (["a", "b", "zz_new"], "zz_new"),
        (["a"], "b"),
    ],
    ids=["added", "gone"],
)
@pytest.mark.xfail(
    strict=True,
    raises=KeyError,
    reason="--check-api doesn't compare request bodies yet",
)
def test_check_api_fails_when_a_request_body_differs(
    gs: Harness, foo: list[str], changed: str
) -> None:
    """REQ-025: a body field added to or gone from a watched PUT fails the check."""
    path = describe(gs, body_spec(["a", "b"]))
    assert gs.run(["--update-api-snapshot"]).rc == 0
    assert json.loads(path.read_text())["bodies"][f"PUT {REPO}/foo"] == ["a", "b"]
    describe(gs, body_spec(foo))
    r = gs.run(["--check-api"])
    fails = [t for m, t in api_lines(r) if m == "✘"]
    assert [t for t in fails if re.search(rf"\b{changed}\b", t)], fails
    assert [t for t in fails if f"{REPO}/foo" in t], fails
    assert r.rc == 1


@pytest.mark.parametrize(
    "argv",
    [
        ["--check-api", "--apply"],
        ["--check-api", "--ci"],
        ["--update-api-snapshot", "--apply", "octo-user/pub"],
        ["--check-api", "--update-api-snapshot"],
    ],
)
def test_api_options_stand_alone(gs: Harness, argv: list[str]) -> None:
    """REQ-025, REQ-026: the API options can't be combined with a settings run."""
    describe(gs, spec())
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code not in (0, None)


@pytest.mark.parametrize("redirect", [None, "https://evil.example/x"])
def test_download_sends_no_token_nowhere_else(
    gs: Harness, redirect: str | None
) -> None:
    """REQ-030: the download has no Authorization and goes only to GitHub's raw host."""
    body = json.dumps(spec()).encode()

    def respond(sent: list[Sent]) -> FakeResponse:
        if redirect and len(sent) == 1:
            return FakeResponse(302, {"Location": redirect})
        return FakeResponse(200, {"Content-Type": "application/json"}, body)

    sent = gs.http(respond)
    try:
        assert apicheck.download_description() == spec()
    except Exception:
        assert redirect
    assert apicheck.DESCRIPTION_URL.startswith("https://raw.githubusercontent.com/")
    assert {s[0] for s in sent} == {"raw.githubusercontent.com"}
    assert not [s for s in sent if "authorization" in {k.lower() for k in s[2]}]


def obj(props: dict[str, Any]) -> dict[str, Any]:
    """An object schema."""
    return {"type": "object", "properties": props}


def answering(schema: dict[str, Any], **components: Any) -> dict[str, Any]:
    """A description whose /user GET answers schema."""
    ok = {"content": {"application/json": {"schema": schema}}}
    paths = {"/user": {"get": {"responses": {"200": ok}}}}
    return {"paths": paths, "components": {"schemas": components}}


@pytest.mark.parametrize(
    ("schema", "components", "fields"),
    [
        (obj({"a": {}, "b": {}}), {}, ["a", "b"]),
        ({"$ref": "#/components/schemas/u"}, {"u": obj({"a": {}})}, ["a"]),
        ({"allOf": [obj({"a": {}}), obj({"b": {}})]}, {}, ["a", "b"]),
        ({"anyOf": [obj({"a": {}})], "oneOf": [obj({"b": {}})]}, {}, ["a", "b"]),
        ({"type": "array", "items": obj({"a": {}})}, {}, ["a"]),
        (
            {"$ref": "#/components/schemas/a"},
            {"a": {"$ref": "#/components/schemas/b"}, "b": obj({"z": {}})},
            ["z"],
        ),
        (
            {"type": "array", "items": {"$ref": "#/components/schemas/b"}},
            {"b": obj({"z": {}})},
            ["z"],
        ),
        (
            obj({"security_and_analysis": {"type": "string"}}),
            {},
            ["security_and_analysis"],
        ),
        ({"type": "string"}, {}, []),
        (
            obj({"security_and_analysis": {"$ref": "#/components/schemas/s"}}),
            {"s": obj({"x": {}, "y": {}})},
            [
                "security_and_analysis",
                "security_and_analysis.x",
                "security_and_analysis.y",
            ],
        ),
    ],
)
def test_snapshot_fields_follow_the_description(
    schema: dict[str, Any], components: dict[str, Any], fields: list[str]
) -> None:
    """REQ-024, REQ-026: an answer's fields come from its schema, refs and all."""
    assert apicheck.answer_fields(answering(schema, **components), "/user") == fields


@pytest.mark.parametrize(
    ("schema", "components"),
    [
        ({"$ref": "https://evil.example/s.json"}, {}),
        ({"$ref": "#/components/schemas/missing"}, {}),
        ({"$ref": "#/components/schemas/a"}, {"a": {"$ref": "#/components/schemas/a"}}),
        (
            {"$ref": "#/components/schemas/a"},
            {
                "a": {"allOf": [{"$ref": "#/components/schemas/b"}]},
                "b": {"allOf": [{"$ref": "#/components/schemas/a"}]},
            },
        ),
    ],
)
def test_bad_description_refused(
    schema: dict[str, Any], components: dict[str, Any]
) -> None:
    """REQ-026: a remote, missing, looping or endless reference is refused."""
    with pytest.raises(ValueError):
        apicheck.answer_fields(answering(schema, **components), "/user")


def test_snapshot_needs_every_read(gs: Harness) -> None:
    """REQ-026: a description missing a read the tool makes can't become a snapshot."""
    broken = spec()
    del broken["paths"]["/user"]
    with pytest.raises(ValueError):
        apicheck.build_snapshot(broken)
    with pytest.raises(ValueError):
        apicheck.answer_fields(broken, "/user")


def test_watched_endpoints_only_writes_in_watched_places() -> None:
    """REQ-025: watched endpoints are writes under repos, orgs and the account."""
    paths = {
        f"{REPO}/a": write("put", "repos") | write("post", "repos") | get(["id"]),
        f"{REPO}/b": write("delete", "gists"),
        "/gists/{gist_id}": write("patch", "repos"),
        "/orgs/{org}/c": write("patch", "orgs"),
        "/user/d": write("delete", "users"),
    }
    found = apicheck.watched_endpoints({"paths": paths})
    assert found == sorted([f"PUT {REPO}/a", "DELETE /user/d", "PATCH /orgs/{org}/c"])


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/repos/o/r", REPO),
        ("/repos/o/r?per_page=100", REPO),
        ("/repos/o/r/hooks", f"{REPO}/hooks"),
        ("/repos/o/r/contents/a/b.yml", f"{REPO}/contents/{{path}}"),
        ("/repos/o/r/keys", f"{REPO}/{{x}}"),
        ("/nothing/here", None),
    ],
)
def test_live_paths_match_their_templates(path: str, expected: str | None) -> None:
    """REQ-024: a request path is checked against its own endpoint's fields."""
    templates = [REPO, f"{REPO}/hooks", f"{REPO}/{{x}}", f"{REPO}/contents/{{path}}"]
    assert apicheck.match(path, templates) == expected


def test_live_answer_keys() -> None:
    """REQ-024: live fields are an object's keys, nested ones, and every list item's."""
    answer = {"a": 1, "security_and_analysis": {"x": {}}}
    assert apicheck.answer_keys(answer) == {
        "a",
        "security_and_analysis",
        "security_and_analysis.x",
    }
    assert apicheck.answer_keys([{"a": 1}, {"b": 2}, 3]) == {"a", "b"}
    assert apicheck.answer_keys("text") == set()


@pytest.mark.parametrize(
    ("path", "answer"),
    [("/nothing/here", {"zz": 1}), ("/user", None), ("/user", [])],
)
def test_unwatched_or_empty_answers_ignored(path: str, answer: Any) -> None:
    """REQ-024: paths the snapshot doesn't cover, and empty answers, add no fail."""
    apicheck.reset()
    apicheck.note_fields(path, answer)
    assert not apicheck.UNKNOWN


@pytest.mark.parametrize("body", [b"[1, 2]", b"x" * 64])
def test_download_refuses_odd_or_huge_answers(gs: Harness, body: bytes) -> None:
    """REQ-026: a description that isn't a JSON object, or is too large, is refused."""
    gs.mp.setattr(apicheck, "MAX_DESCRIPTION_BYTES", 32)
    gs.http(lambda sent: FakeResponse(200, {}, body))
    with pytest.raises(ValueError):
        apicheck.download_description()


@pytest.mark.parametrize("extra", [False, True])
def test_unknown_field_alone_exits_1(gs: Harness, extra: bool) -> None:
    """REQ-002, REQ-024: an unknown field as the only failing line still exits 1."""
    user = {**GOOD_USER, "zz_new_field": 1} if extra else GOOD_USER
    fake = FakeGitHub(repos={ME: []}, orgs=(), routes={r"^/user$": user})
    gs.wire(lambda token: fake)
    r = gs.run([], make_api=gh.make_api)
    fails = [t for n, v in r.lines.items() for _, m, t, _ in v if m == "✘"]
    assert fails == (["new field from GitHub: zz_new_field in /user"] if extra else [])
    assert r.rc == int(extra)


def test_extra_field_excused_only_for_its_template(gs: Harness) -> None:
    """REQ-024: an API_EXTRA_FIELDS entry for one endpoint doesn't excuse another."""
    (field,) = sorted(apicheck.API_EXTRA_FIELDS[REPO])[:1]
    obj, _, key = field.partition(".")
    org = {"login": "acme", obj: {key: {"status": "enabled"}}}
    fake = FakeGitHub(repos={ME: [], "acme": []}, routes={r"^/orgs/acme$": org})
    gs.wire(lambda token: fake)
    r = gs.run([], make_api=gh.make_api)
    assert [t for _, t in api_lines(r) if field in t and "/orgs/{org}" in t]


@pytest.mark.parametrize("order", [1, -1])
def test_match_picks_most_specific_template(order: int) -> None:
    """REQ-024: the template with the most literal segments wins, whatever the order."""
    templates = [f"{REPO}/{{x}}", f"{REPO}/hooks", "/{a}/{b}/{c}/{d}", REPO][::order]
    assert apicheck.match("/repos/o/r/hooks?per_page=100", templates) == f"{REPO}/hooks"
    assert apicheck.match("/repos/o/r/keys", templates) == f"{REPO}/{{x}}"


def test_watched_prefix_is_a_whole_segment() -> None:
    """REQ-025: the /user prefix doesn't take in /users/... endpoints."""
    paths = {
        "/user/x": write("delete", "users"),
        "/users/{username}/x": write("delete", "users"),
        "/userz": write("put", "users"),
        "/repos/{owner}/{repo}s/x": write("put", "repos"),
    }
    assert apicheck.watched_endpoints({"paths": paths}) == ["DELETE /user/x"]


def deep(n: int) -> dict[str, Any]:
    """A schema nested n levels deep."""
    node: dict[str, Any] = {"type": "string"}
    for _ in range(n):
        node = {"allOf": [node]}
    return node


@pytest.mark.parametrize(
    "bad",
    [
        {"paths": []},
        {"paths": {"/user": {"get": "x"}}},
        {"paths": {"/user": {"get": {"responses": {"200": {"content": 3}}}}}},
        answering(deep(5000)),
    ],
    ids=["paths-list", "op-string", "content-int", "deep"],
)
@pytest.mark.parametrize("option", ["--check-api", "--update-api-snapshot"])
def test_malformed_description_fails_cleanly(
    gs: Harness, option: str, bad: dict[str, Any]
) -> None:
    """REQ-025, REQ-026: a malformed description fails one line; the snapshot stays."""
    path = describe(gs, bad)
    path.write_text("old")
    r = gs.run([option])
    assert [m for m, _ in api_lines(r)] == ["✘"]
    assert r.rc == 1
    assert path.read_text() == "old"


@pytest.mark.parametrize("policy", [None, "not toml [", "skip_forks = 1\n"])
def test_api_options_need_no_policy(gs: Harness, policy: str | None) -> None:
    """REQ-027: --check-api and --update-api-snapshot run without a valid policy."""
    path = gs.tmp / "policy.toml"
    if policy is None:
        path.unlink()
    else:
        path.write_text(policy, encoding="utf-8")
    snapshot = describe(gs, spec())
    assert gs.run(["--update-api-snapshot"]).rc == 0
    assert snapshot.exists()
    r = gs.run(["--check-api"])
    assert r.rc == 0
    assert {m for m, _ in api_lines(r)} == {"✔"}
