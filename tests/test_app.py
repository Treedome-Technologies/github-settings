"""
test_app

The CI run: read-only GitHub App tokens from the environment, the owners and
repos each installation sees, the run summary, and what's left to the
terminal run.
"""

import logging
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import wanted
from test_flows import ORG_REPOS, REPOS, FakeGitHub, base_answers

from github_settings import account, cli, github, repos


def app_answers() -> dict[str, Any]:
    """What each installation sees: its owner, its repos, and an org token."""
    answers = base_answers()
    answers.update(
        {
            "/users/me": {"type": "User"},
            "/repos/me/ci": {"private": True, "visibility": "private"},
            "/users/org": {"type": "Organization"},
            "/orgs/org/personal-access-tokens?per_page=100&page=1": [
                {"owner": {"login": "eve"}, "token_name": "ci"}
            ],
        }
    )
    return answers


def run_ci(
    answers: dict[str, Any], env: dict[str, str]
) -> tuple[int, list[tuple[str, str, Any]]]:
    """Runs `--ci` with one FakeGitHub per installation; returns status and calls."""
    fakes = {
        "tme": FakeGitHub(
            dict(
                answers, **{f"{cli.INSTALLATION_REPOS}&page=1": {"repositories": REPOS}}
            ),
            {},
        ),
        "torg": FakeGitHub(
            dict(
                answers,
                **{f"{cli.INSTALLATION_REPOS}&page=1": {"repositories": ORG_REPOS}},
            ),
            {},
        ),
    }
    with (
        mock.patch.dict(
            "os.environ", {cli.RUNNER_REPO_ENV: "me/ci", **env}, clear=True
        ),
        mock.patch.object(cli, "make_api", side_effect=lambda t: fakes[t]),
        mock.patch.object(cli, "write_report"),
        mock.patch.dict(github.RUN, {"app": False}),
    ):
        status = cli.main(["--ci"])
    github.RESULTS.clear()
    sent = [
        (method, path, body)
        for fake in fakes.values()
        for (method, path), body in zip(fake.calls, fake.bodies, strict=True)
    ]
    return status, sent


def test_ci_run_checks_owners_and_repos_read_only(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """REQ-013, REQ-023, REQ-027, REQ-028: --ci checks everything, read-only."""
    caplog.set_level(logging.INFO)
    summary = tmp_path / "summary.md"
    env = {
        cli.TOKENS_ENV: "me tme\n\norg torg\n",
        "GITHUB_STEP_SUMMARY": str(summary),
    }
    status, calls = run_ci(app_answers(), env)
    assert status == 1
    # Only GETs, and GraphQL only to read the settings REST can't.
    graphql = [body for method, path, body in calls if method != "GET"]
    assert {path for method, path, _ in calls if method != "GET"} == {"/graphql"}
    assert {b["query"] for b in graphql} <= github.QUERIES
    assert repos.REPO_QUERY in {b["query"] for b in graphql}
    paths = [(method, path) for method, path, _ in calls]
    text = caplog.text
    # Each account check gets its own skip line (REQ-027), and nothing is read.
    assert f"blocked users: only allowed_blocked_users: {account.APP_SKIP}" in text
    assert f"pronouns and status: {account.APP_SKIP}" in text
    assert not any(p.startswith(("/user/", "/gists")) for _, p in paths)
    assert "repo Codespaces secrets: checked by the terminal run" in text
    assert "packages: checked by the terminal run" in text
    assert "org (organization)" in text and "me/pub (public)" in text
    assert "eve: ci (not allowlisted)" in text
    assert not any("/codespaces/secrets" in p for _, p in paths if "/repos/" in p)
    assert not any("/packages" in p for _, p in paths)
    assert "## github-settings" in summary.read_text()


def test_ci_without_a_summary_file_still_runs() -> None:
    """Outside Actions there's no run page to write to."""
    status, _ = run_ci(app_answers(), {cli.TOKENS_ENV: "me tme"})
    assert status == 1


@pytest.mark.parametrize("value", ["", "me", "me a b", "m/e tok", "\n  \n"])
def test_ci_needs_well_formed_tokens(value: str) -> None:
    """REQ-026: --ci refuses to start without one 'OWNER TOKEN' per line."""
    with (
        mock.patch.dict("os.environ", {cli.TOKENS_ENV: value}, clear=True),
        pytest.raises(SystemExit),
    ):
        cli.app_tokens()


def test_ci_apply_needs_the_policy_switch() -> None:
    """REQ-024: --ci --apply parses, but a policy without allow_ci_apply refuses."""
    assert cli.parse_args(["--ci", "--apply"]).apply is True
    assert cli.parse_args(["--ci"]).ci is True
    with mock.patch("sys.stderr"), pytest.raises(SystemExit):
        cli.parse_args(["--ci", "--check-api"])
    with pytest.raises(SystemExit, match="allow_ci_apply"):
        cli.main(["--ci", "--apply"])


def test_summary_shows_failures_with_names_escaped(tmp_path: Path) -> None:
    """REQ-043: names from GitHub can't add links or HTML to the run page."""
    github.heading("me/<b>[x](y)", "public")
    github.item("fail", "a|b", ["*d*"])
    github.item("pass", "ok")
    path = tmp_path / "s.md"
    github.write_summary(str(path))
    github.RESULTS.clear()
    text = path.read_text()
    assert "`me/<b>[x](y)`" in text
    assert "`a\\|b`" in text and "`*d*`" in text
    assert "| 1 | 1 | 0 |" in text


def test_summary_code_spans_survive_backticks_and_newlines() -> None:
    """REQ-043: backticks and newlines can't end the code span early."""
    assert github.markdown("a`b\nc") == "`a'b c`"
    assert github.markdown("") == ""


def test_summary_says_nothing_needs_attention(tmp_path: Path) -> None:
    """A clean run's summary says so."""
    github.heading("me", "personal account")
    github.item("pass", "ok")
    path = tmp_path / "s.md"
    github.write_summary(str(path))
    github.RESULTS.clear()
    assert "Nothing." in path.read_text()


def test_allowed_actions_pass_only_in_their_repo() -> None:
    """REQ-010: a repo's allowlisted actions pass there, and only there."""
    text = "uses: actions/checkout@abc\nuses: evil/x@main\n"
    allowed = frozenset({"actions/checkout"})
    assert repos.bad_uses(text, "octo-user", "octo-user", allowed) == ["evil/x@main"]
    assert repos.bad_uses(text, "octo-user", "octo-user") == [
        "actions/checkout@abc",
        "evil/x@main",
    ]


UNREAD_BY_APP = (
    "merge settings and ruleset bypass lists: checked by the terminal run "
    "(reading them needs write access)"
)


@pytest.mark.parametrize("app", [True, False])
def test_app_run_skips_what_needs_write_access_to_read(
    app: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-027: GitHub hides merge settings (contents:write) and ruleset bypass
    lists (write access to the ruleset) from the read-only app, so the app run
    doesn't compare them; the terminal run still does."""
    monkeypatch.setitem(github.RUN, "app", app)
    info = {
        k: v
        for k, v in wanted.REPO_SETTINGS().items()
        if not k.startswith(("allow_", "squash_", "delete_branch"))
    }
    found = repos.check_step(
        lambda *_: None, "/repos/me/r", info, "PATCH", "", dict(wanted.REPO_SETTINGS())
    )
    assert (found == []) is app
    assert info["has_wiki"] is False  # fields the app can read stay checked
    wrong = repos.check_step(
        lambda *_: None,
        "/repos/me/r",
        {**info, "has_wiki": True},
        "PATCH",
        "",
        dict(wanted.REPO_SETTINGS()),
    )
    assert "has_wiki: want False, have True" in wrong
    body = repos.tag_ruleset_body()
    shown = {k: v for k, v in body.items() if k != "bypass_actors"}

    def api(_method: str, path: str) -> Any:
        return [{"name": body["name"], "id": 1}] if path.endswith("rulesets") else shown

    assert (
        repos.check_step(api, "/repos/me/r", {}, "RULESET", "/rulesets", body) == []
    ) is app


def test_app_run_says_what_it_leaves_to_the_terminal(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """REQ-027: the app run names the checks it leaves to the terminal run."""
    caplog.set_level(logging.INFO)
    run_ci(app_answers(), {cli.TOKENS_ENV: "me tme\norg torg"})
    assert UNREAD_BY_APP in caplog.text
    assert "Copilot code review policy: checked by the terminal run" in caplog.text


def test_app_run_without_preferences_says_so_once(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """REQ-007: the app run's account leaves preferences out in one line too."""
    caplog.set_level(logging.INFO)
    path = tmp_path / "policy.toml"
    off = wanted.TEST_POLICY.replace(
        "check_preferences = true", "check_preferences = false"
    )
    path.write_text(off, encoding="utf-8")
    monkeypatch.setattr(cli, "POLICY_PATH", str(path))
    run_ci(app_answers(), {cli.TOKENS_ENV: "me tme"})
    assert caplog.text.count(github.PREFERENCES_OFF) == 1 + len(REPOS)
    assert f"pronouns and status: {account.APP_SKIP}" not in caplog.text


def test_summary_leaves_out_a_skipped_repo(tmp_path: Path) -> None:
    """REQ-011: a repo the policy skips gets no row on the run page either."""
    github.RESULTS.clear()
    github.CURRENT.update({"node": None, "section": ""})
    github.left_out("me/fork", "fork, skip_forks")
    assert github.RESULTS[0]["kind"] == "skipped"
    path = tmp_path / "s.md"
    github.write_summary(str(path))
    github.RESULTS.clear()
    github.CURRENT.update({"node": None, "section": ""})
    assert "me/fork" not in path.read_text()
