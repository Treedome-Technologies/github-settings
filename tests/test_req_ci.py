"""Requirement tests REQ-021..REQ-024, REQ-037 (and REQ-002 under --ci): CI."""

import re
from typing import Any

import pytest
from conftest import Harness
from fakegh import (
    CI_NAME,
    CI_REPO,
    ME,
    ORG,
    FakeGitHub,
    Raw,
    all_names,
    populated,
    read_only,
    repo,
)
from test_req_policy import policy_data, use

import github_settings.cli as cli
import github_settings.github as gh
from github_settings.github import ApiError


def test_ci_checks_every_owner_and_repo_reached(gs: Harness) -> None:
    """REQ-021: --ci covers each installation's owner and repos, each with its token."""
    r = gs.run(["--ci"], make_api=gs.ci())
    assert all_names() <= set(r.lines), all_names() - set(r.lines)
    assert not any("/repos/acme/" in c[1] for c in gs.fakes["tok-a"].calls)
    assert not any("/repos/octo-user/" in c[1] for c in gs.fakes["tok-b"].calls)


@pytest.mark.parametrize("world", [None, populated])
def test_ci_changes_nothing(gs: Harness, world: Any) -> None:
    """REQ-012: --ci only reads, also in a set-up world (rulesets, environments)."""
    make = gs.ci() if world is None else gs.ci(world=world)
    shim = gs.wire(make)
    gs.run(["--ci"], make_api=gh.make_api)
    assert len(shim.requests) > 50
    assert read_only(shim.requests)
    assert gs.writes == [False, False]


@pytest.mark.parametrize(
    "argv",
    [["--ci", "--apply"], ["--ci", "--apply", "octo-user/pub"], ["--apply", "--ci"]],
)
def test_ci_with_apply_rejected(gs: Harness, argv: list[str]) -> None:
    """REQ-022: without allow_ci_apply, --ci with --apply stops before any API use."""
    gs.mp.setattr(cli, "make_api", gs.ci())
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code not in (0, None)
    assert gs.fakes == {}


def span(text: str) -> str:
    """GitHub text as a Markdown code span, as REQ-035 has the summary show it."""
    return "`" + text.replace("`", "'").replace("\n", " ").replace("|", "\\|") + "`"


def test_ci_allows_blank_token_lines(gs: Harness) -> None:
    """REQ-023: blank lines between OWNER TOKEN lines are allowed."""
    r = gs.run(["--ci"], make_api=gs.ci("\nocto-user tok-a\n\nacme tok-b\n"))
    assert {"octo-user", "acme"} <= set(r.lines)


@pytest.mark.parametrize(
    "tokens",
    [
        None,
        "",
        "octo-user",
        "octo-user tok-a extra",
        "octo-user tok-a\nacme",
        "octo/user tok-a",
        "\n\n",
    ],
)
def test_ci_refuses_bad_token_lines(gs: Harness, tokens: str | None) -> None:
    """REQ-023: --ci needs an OWNER TOKEN line and no other non-blank lines."""
    gs.mp.setattr(cli, "make_api", gs.ci(tokens or ""))
    if tokens is None:
        gs.mp.delenv("GITHUB_SETTINGS_TOKENS")
    with pytest.raises(SystemExit) as e:
        cli.main(["--ci"])
    assert e.value.code not in (0, None)
    assert gs.fakes == {}


@pytest.mark.parametrize("argv", [["--ci"], ["--ci", "--apply"]])
@pytest.mark.parametrize("personal", [ME, ORG])
def test_ci_refuses_a_personal_token(
    gs: Harness, capsys: pytest.CaptureFixture[str], argv: list[str], personal: str
) -> None:
    """REQ-023: --ci refuses to start, before any other request, when a token
    isn't an installation token (GitHub answers its installation's repo list
    with 403), naming that owner's line and never the token."""
    allow_ci_apply(gs)

    def world(owner: str) -> FakeGitHub:
        return FakeGitHub() if owner == personal else FakeGitHub(installation=owner)

    make = gs.ci(world=world)
    code: int | str | None
    try:
        code = gs.run(argv, make_api=make).rc
    except SystemExit as e:
        code = e.code
    assert code not in (0, None)
    for fake in gs.fakes.values():
        other = [c for c in fake.calls if not c[1].startswith("/installation/repos")]
        assert other == [], other
    out = capsys.readouterr()
    text = " ".join([str(code), gs.caplog.text, out.out, out.err])
    assert re.search(rf"(?<![\w/-]){personal}(?![\w/-])", text), text
    assert "tok-a" not in text and "tok-b" not in text


@pytest.mark.parametrize("argv", [["--ci"], ["--ci", "--apply"]])
def test_ci_starts_with_installation_tokens(gs: Harness, argv: list[str]) -> None:
    """REQ-023: installation tokens, which GitHub answers the repo list for, start
    the run, and that read comes first for each."""
    allow_ci_apply(gs)
    r = gs.run(argv, make_api=gs.ci())
    assert ORG in r.lines and ME in r.lines
    for fake in gs.fakes.values():
        assert fake.calls[0][1].startswith("/installation/repositories"), fake.calls[0]


def test_ci_skip_lines_name_unreadable_checks(gs: Harness) -> None:
    """REQ-021: --ci skips account settings, packages and repo Codespaces secrets."""
    r = gs.run(["--ci"], make_api=gs.ci())
    skips = {
        n: " ".join(i[2] for i in items if i[1] == "-") for n, items in r.lines.items()
    }
    assert "account settings" in skips[ME]
    assert "packages" in skips[ME]
    assert "packages" in skips[ORG]
    assert not [i for i in r.lines[ORG] if "packages" in i[2] and i[1] != "-"]
    for name in ("octo-user/pub", "octo-user/priv", "acme/orgpub", "acme/orgpriv"):
        assert "Codespaces secrets" in skips[name], name
    calls = [c[1] for f in gs.fakes.values() for c in f.calls]
    assert not [p for p in calls if p == "/user" or p.startswith("/user/")]
    assert not [p for p in calls if p == "/gists" or p.startswith("/gists?")]


# What only the owner's token can read: (path, the line).
TERMINAL_ONLY = [
    ("/user/blocks", "blocked users"),
    ("/user/codespaces/secrets", "Codespaces secrets"),
    ("/gists", "secret gists"),
]


def test_terminal_only_lists_read_at_the_terminal_skipped_in_ci(gs: Harness) -> None:
    """REQ-021: blocked users, Codespaces secrets and secret gists are read in a
    terminal run, and in --ci are skipped, unread."""
    fake = FakeGitHub()
    r = gs.run([], fake)
    paths = [p.split("?")[0] for _, p, _ in fake.calls]
    for path, label in TERMINAL_ONLY:
        assert path in paths, path
        assert r.one(ME, label)[1] == "✔"
    r = gs.run(["--ci"], make_api=gs.ci())
    calls = [c[1].split("?")[0] for f in gs.fakes.values() for c in f.calls]
    for path, _ in TERMINAL_ONLY:
        assert path not in calls, path
    assert r.marks(ME) == {"-"}  # one skip line for all, or one per check


# (entity, line, path regex): reads GitHub lets only write access make.
WRITE_ACCESS_READS = [
    (
        ORG,
        "Actions policies: only allowed_actions_policies",
        r"^/orgs/[^/]+/actions/policies",
    ),
    (
        ORG,
        "pull request creation cap",
        r"^/orgs/[^/]+/interaction-limits/pulls/creation-cap",
    ),
    (ORG, "org rulesets: only allowed_org_rulesets", r"^/orgs/[^/]+/rulesets"),
    (
        "acme/orgpub",
        "Actions policies: only allowed_actions_policies",
        r"^/repos/[^/]+/[^/]+/actions/policies",
    ),
    ("acme/orgpub", "Code quality", r"^/repos/[^/]+/[^/]+/code-quality/setup"),
    (
        "acme/orgpub",
        "pull request creation cap",
        r"^/repos/[^/]+/[^/]+/interaction-limits/pulls/creation-cap",
    ),
    (
        "acme/orgpub",
        "pull request cap bypass: only allowed_pr_cap_bypass",
        r"^/repos/[^/]+/[^/]+/interaction-limits/pulls/bypass-list",
    ),
    (
        "acme/orgpub",
        "custom secret patterns: only allowed_secret_patterns",
        r"^/repos/[^/]+/[^/]+/secret-scanning/custom-patterns",
    ),
]


@pytest.mark.parametrize(("entity", "label", "rx"), WRITE_ACCESS_READS)
def test_ci_skips_what_needs_write_access_to_read(
    gs: Harness, entity: str, label: str, rx: str
) -> None:
    """REQ-021: GitHub lets only write access read these, so --ci prints a skip
    line for each and never asks for it."""
    r = gs.run(["--ci"], make_api=gs.ci())
    asked = [c[1] for f in gs.fakes.values() for c in f.calls if re.search(rx, c[1])]
    assert asked == []
    assert r.one(entity, label)[1] == "-"


ORG_CODESPACES = r"^/orgs/acme/codespaces/secrets"
ORG_SECRETS = "secrets (Actions, Dependabot, Codespaces, Agents): only allowed_secrets"
REACH_LINE = "secrets and variables reaching selected repos"
EVIL = {"total_count": 1, "secrets": [{"name": "EVIL", "visibility": "all"}]}


def test_ci_leaves_out_org_codespaces_secrets(gs: Harness) -> None:
    """REQ-021: GitHub Apps can't read an org's Codespaces secrets, so --ci leaves
    that list out of both org secrets lines and never asks for it."""
    r = gs.run(["--ci"], make_api=gs.ci())
    asked = [
        c[1]
        for f in gs.fakes.values()
        for c in f.calls
        if re.search(ORG_CODESPACES, c[1])
    ]
    assert asked == []
    assert r.one(ORG, ORG_SECRETS)[1] == "✔"
    assert r.one(ORG, REACH_LINE)[1] == "✔"


@pytest.mark.parametrize("kind", ["actions", "dependabot", "agents"])
def test_ci_still_checks_the_org_secrets_apps_can_read(gs: Harness, kind: str) -> None:
    """REQ-021: with the Codespaces list left out, --ci still checks the org's
    other secrets: an unlisted one fails."""

    def world(owner: str) -> FakeGitHub:
        fake = FakeGitHub(
            installation=owner, routes={rf"^/orgs/acme/{kind}/secrets(\?|$)": EVIL}
        )
        fake.agent_repos = "all"  # Agents lists exist only while the agent is on
        return fake

    r = gs.run(["--ci"], make_api=gs.ci(world=world))
    assert r.one(ORG, ORG_SECRETS)[1] == "✘"


@pytest.mark.parametrize(
    ("answer", "why"),
    [(EVIL, "unlisted"), (ApiError(404, "Not Found"), "404")],
)
def test_terminal_run_reads_org_codespaces_secrets(
    gs: Harness, answer: Any, why: str
) -> None:
    """REQ-020: the terminal run reads the org's Codespaces secrets: an unlisted
    one fails the org secrets line, and so does a 404."""
    ok = FakeGitHub()
    assert gs.run([], ok).one(ORG, ORG_SECRETS)[1] == "✔"
    assert [c for c in ok.calls if re.search(ORG_CODESPACES, c[1])]
    r = gs.run([], FakeGitHub(routes={rf"{ORG_CODESPACES}(\?|$)": answer}))
    assert r.one(ORG, ORG_SECRETS)[1] == "✘", why


PROPERTY_APPS = "/orgs/acme/properties/installations"


def test_ci_skips_custom_property_apps_unread(gs: Harness) -> None:
    """REQ-021: GitHub Apps can't read which apps may set custom property values
    (it needs admin access), so --ci prints a skip line and never asks."""
    r = gs.run(["--ci"], make_api=gs.ci())
    calls = [c[1].split("?")[0] for f in gs.fakes.values() for c in f.calls]
    assert PROPERTY_APPS not in calls
    assert r.one(ORG, "custom property apps: only allowed_property_apps")[1] == "-"


@pytest.mark.parametrize(
    ("status", "message"),
    [(403, "Resource not accessible by integration"), (404, "Not Found")],
)
def test_ci_unreadable_copilot_spaces_fail(
    gs: Harness, status: int, message: str
) -> None:
    """REQ-021, REQ-020: an app can read the org's Copilot Spaces, so a refusal of
    the list in --ci fails the collaborators line instead of skipping it."""

    def refuse(method: str, path: str, body: Any) -> Any:
        raise ApiError(status, message)

    def world(owner: str) -> FakeGitHub:
        return FakeGitHub(
            installation=owner, routes={r"^/orgs/acme/copilot-spaces(\?|$)": refuse}
        )

    r = gs.run(["--ci"], make_api=gs.ci(world=world))
    assert r.one(ORG, "Copilot Spaces collaborators")[1] == "✘"
    assert r.rc == 1


def test_ci_summary_has_counts_and_every_failure(gs: Harness) -> None:
    """REQ-024: the run summary has each owner's and repo's pass, fail and skip
    counts, and every ✘ line."""
    r = gs.run(["--ci"], make_api=gs.ci())
    summary = gs.summary.read_text(encoding="utf-8")
    for name, items in r.lines.items():
        counts = [sum(i[1] == m for i in items) for m in ("✔", "✘", "-")]
        row = f"| {span(name)} | " + " | ".join(map(str, counts)) + " |"
        assert row in summary
        for _, mark, text, details in items:
            if mark == "✘":
                assert f"**{span(name)}**: {span(text)}" in summary
                assert all(f"  - {span(d)}" in summary for d in details)


def fork_only(owner: str) -> FakeGitHub:
    """An installation that reaches only a fork."""
    forks = {ME: [repo("octo-user/forked", fork=True)]}
    return FakeGitHub(repos=forks, installation=owner)


def test_ci_exit_0_when_no_line_fails(gs: Harness) -> None:
    """REQ-002, REQ-010: a --ci run whose only repo is skipped exits 0."""
    data = policy_data()
    data["skip_forks"] = True
    use(gs, data)
    r = gs.run(["--ci"], make_api=gs.ci("octo-user tok-a", world=fork_only))
    assert "octo-user/forked" not in r.lines
    assert [ln for ln in r.text.splitlines() if "octo-user/forked" in ln]
    assert all("✘" not in r.marks(n) for n in r.lines)
    assert r.rc == 0


def test_ci_exit_1_when_a_line_fails(gs: Harness) -> None:
    """REQ-002: the same --ci run with the fork checked fails lines and exits 1."""
    r = gs.run(["--ci"], make_api=gs.ci("octo-user tok-a", world=fork_only))
    assert "✘" in r.marks("octo-user/forked")
    assert r.rc == 1


def test_ci_checks_installation_repos_past_100(gs: Harness) -> None:
    """REQ-021: every repo an installation reaches is checked, past the first page."""
    many = [repo(f"octo-user/a{i}", archived=True) for i in range(100)]
    late = repo("octo-user/late")
    listing = r"^/installation/repositories.*[?&]page="

    def world(owner: str) -> FakeGitHub:
        def page(method: str, path: str, body: Any) -> Any:
            first = re.search(r"[?&]page=1(&|$)", path)
            return {"total_count": 101, "repositories": many if first else [late]}

        return FakeGitHub(
            repos={ME: [*many, late]}, routes={listing: page}, installation=owner
        )

    r = gs.run(["--ci"], make_api=gs.ci("octo-user tok-a", world=world))
    assert {"octo-user/late", "octo-user/a0", "octo-user/a99"} <= set(r.lines)


@pytest.mark.parametrize(
    "line", ["octo-user {t} extra", "octo/user {t}", "{t}", "octo-user  {t}  x"]
)
def test_bad_token_line_never_echoes_token(
    gs: Harness, capsys: pytest.CaptureFixture[str], line: str
) -> None:
    """REQ-033: refusing a malformed token line doesn't show the token anywhere."""
    token = "ghs_SENTINELappTOKEN0123456789"  # noqa: S105 (a fake)
    gs.mp.setattr(cli, "make_api", gs.ci(line.format(t=token)))
    with pytest.raises(SystemExit) as e:
        cli.main(["--ci"])
    out = capsys.readouterr()
    logs = "\n".join(r.getMessage() for r in gs.caplog.records)
    for text in (str(e.value.code), out.out, out.err, logs):
        assert token not in text


def allow_ci_apply(gs: Harness) -> None:
    """Makes the run's policy allow --ci --apply."""
    data = policy_data()
    data["allow_ci_apply"] = True
    use(gs, data)


@pytest.mark.parametrize(
    "argv",
    [["--ci", "--apply"], ["--apply", "--ci"], ["--ci", "--apply", "acme/orgpub"]],
)
def test_ci_apply_runs_when_the_policy_allows_it(gs: Harness, argv: list[str]) -> None:
    """REQ-022: with allow_ci_apply = true, --ci --apply starts and changes settings."""
    allow_ci_apply(gs)
    r = gs.run(argv, make_api=gs.ci())
    assert any(f.changes() for f in gs.fakes.values())
    assert True in gs.writes
    assert ORG in r.lines or "acme/orgpub" in r.lines


@pytest.mark.parametrize(
    "argv", [["--ci", "--apply"], ["--ci", "--apply", "acme/orgpub"]]
)
def test_ci_apply_warns_first(gs: Harness, argv: list[str]) -> None:
    """REQ-022: --ci --apply prints its write-capable warning before anything else.

    It's the first line of output, logged before any write is sent.
    """
    allow_ci_apply(gs)
    make = gs.ci()
    seen: list[int] = []
    r = gs.run(argv, make_api=lambda token: Recorder(make(token), seen, gs))
    first = r.text.splitlines()[0]
    assert "warn" in first.lower()
    assert "write" in first.lower()
    assert seen
    assert seen[0] >= 1
    assert gs.caplog.records[0].getMessage() == first


class Recorder:
    """An api that notes how many log records exist when the first write goes out."""

    def __init__(self, fake: FakeGitHub, seen: list[int], gs: Harness) -> None:
        self.fake, self.seen, self.gs = fake, seen, gs

    def __call__(self, method: str, path: str, body: Any = None) -> Any:
        if method != "GET" and path != "/graphql" and not self.seen:
            self.seen.append(len(self.gs.caplog.records))
        return self.fake(method, path, body)


def test_ci_alone_neither_warns_nor_writes_when_allowed(gs: Harness) -> None:
    """REQ-022, REQ-012: allow_ci_apply alone changes nothing about a --ci run."""
    allow_ci_apply(gs)
    make = gs.ci()
    shim = gs.wire(make)
    r = gs.run(["--ci"], make_api=gh.make_api)
    assert "warn" not in r.text.splitlines()[0].lower()
    assert read_only(shim.requests)
    assert gs.writes == [False, False]


# REQ-037 ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("runner", "answer"),
    [
        (None, None),
        ("", None),
        ("settings-ci", None),
        ("octo-user/settings-ci/x", None),
        ("octo-user/..", None),
        (" octo-user/settings-ci", None),
        ("octo-user/settings-ci\n", None),
        ("stranger/settings-ci", None),
        ("octo-user/gone", ApiError(404, "Not Found")),
        ("octo-user/down", ApiError(500, "boom")),
        ("octo-user/open", {"private": False, "visibility": "public"}),
        ("octo-user/vague", {"full_name": "octo-user/vague"}),
        ("octo-user/odd", {"visibility": "private"}),
        ("octo-user/mixed", {"private": True, "visibility": "public"}),
        ("octo-user/str", {"private": "true", "visibility": "public"}),
    ],
    ids=[
        "unset",
        "empty",
        "no-owner",
        "extra-part",
        "dot-dot",
        "leading-space",
        "newline",
        "no-token-for-owner",
        "not-found",
        "server-error",
        "public",
        "no-private-field",
        "visibility-only",
        "says-public",
        "string-private",
    ],
)
@pytest.mark.parametrize("apply", [False, True])
def test_ci_refuses_unless_its_repo_is_confirmed_not_public(
    gs: Harness, runner: str | None, answer: Any, apply: bool
) -> None:
    """REQ-037: --ci fails closed, before any check, unless its repo is private.

    At most the one read of the repo is sent, through its owner's token, after
    each token's installation read (REQ-023); allow_ci_apply doesn't change that.
    """
    if apply:
        allow_ci_apply(gs)
    make = gs.ci()
    if runner is None:
        gs.mp.delenv("GITHUB_REPOSITORY")
    else:
        gs.mp.setenv("GITHUB_REPOSITORY", runner)
    if answer is not None:
        make("tok-a").routes = {f"^/repos/{runner}$": answer}
    gs.mp.setattr(cli, "make_api", lambda token, writes=False: make(token))
    with pytest.raises(SystemExit) as e:
        cli.main(["--ci", "--apply"] if apply else ["--ci"])
    assert e.value.code not in (0, None)
    for fake in gs.fakes.values():
        first = [is_installation_read(p) for _, p, _ in fake.calls]
        assert first == sorted(first, reverse=True), fake.calls  # installation first
    calls = [
        (t, c[:2])
        for t, fake in gs.fakes.items()
        for c in fake.calls
        if not is_installation_read(c[1])
    ]
    assert set(calls) <= {("tok-a", ("GET", f"/repos/{runner}"))}
    assert not gs.summary.exists() or "✔" not in gs.summary.read_text(encoding="utf-8")


def test_ci_refuses_when_its_repo_answer_isnt_json(gs: Harness) -> None:
    """REQ-037: an unreadable answer about its repo refuses the --ci run."""
    make = gs.ci()
    make("tok-a").routes = {f"^/repos/{CI_REPO}$": Raw(b"<html>not json</html>")}
    shim = gs.wire(make)
    with pytest.raises(SystemExit) as e:
        gs.run(["--ci"], make_api=gh.make_api)
    assert e.value.code not in (0, None)
    api = "https://api.github.com"
    urls = [r[0] for r in shim.requests]
    others = [u for u in urls if not is_installation_read(u.removeprefix(api))]
    assert others == [f"{api}/repos/{CI_REPO}"]
    assert urls[-1] == others[0]  # the installation reads come first


def is_installation_read(path: str) -> bool:
    """Whether a request path is a token's installation read (REQ-023)."""
    return path.startswith("/installation/repositories")


@pytest.mark.parametrize("owner", [ME, ORG])
def test_ci_runs_in_a_private_repo(gs: Harness, owner: str) -> None:
    """REQ-037: a repo its owner's token reads as private lets --ci run."""
    make = gs.ci()
    gs.mp.setenv("GITHUB_REPOSITORY", f"{owner}/{CI_NAME}")
    r = gs.run(["--ci"], make_api=make)
    assert {ME, ORG} <= set(r.lines)
    token = "tok-a" if owner == ME else "tok-b"
    assert ("GET", f"/repos/{owner}/{CI_NAME}", None) in gs.fakes[token].calls
