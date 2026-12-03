"""
test_flows

Runs whole check and apply passes against a fake GitHub, so every owner, repo
kind and section is exercised end to end without a network or token.
"""

import base64
import logging
from typing import Any
from unittest import mock

import pytest

from github_settings import cli, github, repos
from github_settings.github import ApiError


def repo(name: str, **kw: Any) -> dict[str, Any]:
    """A GET /repos response for OWNER/REPO, public and personal unless overridden."""
    owner, short = name.split("/")
    info: dict[str, Any] = {
        "full_name": name,
        "name": short,
        "visibility": "public",
        "archived": False,
        "fork": False,
        "default_branch": "main",
        "description": "d",
        "owner": {"login": owner, "type": "Organization" if owner == "org" else "User"},
    }
    info.update(kw)
    return info


REPOS = [
    repo("me/pub"),
    repo("me/priv", visibility="private"),
    repo("me/fork", fork=True),
    repo("me/old", archived=True),
]
ORG_REPOS = [repo("org/r"), repo("org/p", visibility="private")]


class FakeGitHub:
    """
    Answers like GitHub: exact paths from `answers`, errors from `errors`,
    and otherwise an empty page for paged lists and {} for everything else.
    Records every call and its body.
    """

    def __init__(self, answers: dict[str, Any], errors: dict[str, int]) -> None:
        self.answers = answers
        self.errors = errors
        self.calls: list[tuple[str, str]] = []
        self.bodies: list[Any] = []

    def __call__(self, method: str, path: str, body: Any = None) -> Any:
        self.calls.append((method, path))
        self.bodies.append(body)
        for prefix, status in self.errors.items():
            if path.startswith(prefix):
                raise ApiError(status, "boom")
        if method != "GET":
            return {}
        if path in self.answers:
            return self.answers[path]
        return [] if "&page=" in path else {}


def base_answers() -> dict[str, Any]:
    """The account, one org, and their repos."""
    answers: dict[str, Any] = {
        "/user": {"login": "me", "two_factor_authentication": True},
        "/user/memberships/orgs?state=active&per_page=100": [
            {"organization": {"login": "org"}, "role": "admin"},
            {"organization": {"login": "other"}, "role": "member"},
        ],
        "/user/repos?affiliation=owner&per_page=100&page=1": REPOS,
        "/orgs/org/repos?type=all&per_page=100&page=1": ORG_REPOS,
    }
    for info in REPOS + ORG_REPOS:
        answers[f"/repos/{info['full_name']}"] = info
    return answers


def run(argv: list[str], answers: dict[str, Any], errors: dict[str, int]) -> int:
    """Runs cli.main against a FakeGitHub, writing the report to a temp file."""
    fake = FakeGitHub(answers, errors)
    with (
        mock.patch.object(cli, "get_token", return_value="t"),
        mock.patch.object(cli, "make_api", return_value=fake),
        mock.patch.object(cli, "write_report"),
    ):
        status = cli.main(argv)
    github.RESULTS.clear()
    return status


@pytest.mark.parametrize("argv", [[], ["--apply"]])
def test_whole_run_covers_every_owner_and_repo_kind(
    argv: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    """REQ-001, REQ-002, REQ-010: both modes cover account, org and repos."""
    caplog.set_level(logging.INFO)
    assert run(argv, base_answers(), {}) == 1
    text = caplog.text
    for name in (
        "me (personal account)",
        "org (organization)",
        "me/pub (public)",
        "me/priv (private)",
        "me/fork (",
        "me/old (public)",
        "org/p",
    ):
        assert name in text
    assert (repos.ARCHIVED_LABEL in text) == bool(argv)


def test_api_errors_are_logged_and_the_run_goes_on(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """REQ-015, REQ-002: a failing call fails its line, not the run."""
    errors = {
        "/repos/me/pub/rulesets": 500,
        "/orgs/org/actions": 403,
        "/repos/me/fork/actions": 403,
        "/orgs/org/code-security": 404,
    }
    assert run(["--apply"], base_answers(), errors) == 1
    assert run([], base_answers(), errors) == 1
    assert "boom" in caplog.text


def test_existing_things_are_found_and_updated(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """REQ-014: existing rulesets, configurations and files are read."""
    caplog.set_level(logging.INFO)
    answers = base_answers()
    workflow = "uses: actions/checkout@v4\n"
    answers.update(
        {
            "/orgs/org": {"default_repository_branch": "main"},
            "/orgs/org/code-security/configurations": [
                {"name": "GitHub recommended", "id": 1}
            ],
            "/repos/me/pub/rulesets": [
                {"name": "default-branch", "id": 5},
                {"name": "tags", "id": 6},
            ],
            "/repos/me/pub/rulesets/6": {"name": "tags", "rules": []},
            "/repos/me/pub/rulesets/5": {
                "name": "default-branch",
                "rules": [{"type": "copilot_code_review"}],
            },
            "/repos/me/pub/contents/.github/workflows": [
                {"type": "dir", "name": "sub", "path": ".github/workflows/sub"},
                {
                    "type": "file",
                    "name": "README.md",
                    "path": ".github/workflows/README.md",
                },
                {"type": "file", "name": "x.yml", "path": ".github/workflows/x.yml"},
            ],
            "/repos/me/pub/contents/.github/workflows/x.yml": {
                "content": base64.b64encode(workflow.encode()).decode()
            },
        }
    )
    errors = {
        "/repos/me/priv/contents/.github/workflows": 404,
        "/repos/org/r/contents/.github/workflows": 500,
        "/repos/me/pub/vulnerability-alerts": 404,
        "/repos/me/priv/immutable-releases": 500,
    }
    fake = FakeGitHub(answers, errors)
    with (
        mock.patch.object(cli, "get_token", return_value="t"),
        mock.patch.object(cli, "make_api", return_value=fake),
        mock.patch.object(cli, "write_report"),
    ):
        assert cli.main(["--apply"]) == 1
        assert cli.main([]) == 1
    github.RESULTS.clear()
    rulesets = [(m, p) for m, p in fake.calls if p.startswith("/repos/me/pub/rulesets")]
    assert ("PUT", "/repos/me/pub/rulesets/5") in rulesets
    assert ("PUT", "/repos/me/pub/rulesets/6") in rulesets
    assert not any(m == "POST" for m, _ in rulesets)
    assert ("PUT", "/orgs/org/code-security/configurations/1/defaults") in fake.calls
    assert "rulesets requesting Copilot code review" in caplog.text
    assert "enabled: want True, have False" in caplog.text


def test_apply_one_repo_touches_nothing_else() -> None:
    """REQ-012: --apply OWNER/REPO covers only that repo."""
    answers = base_answers()
    fake = FakeGitHub(answers, {})
    with (
        mock.patch.object(cli, "get_token", return_value="t"),
        mock.patch.object(cli, "make_api", return_value=fake),
        mock.patch.object(cli, "write_report"),
    ):
        cli.main(["--apply", "me/priv"])
    github.RESULTS.clear()
    touched = {p for _, p in fake.calls if p.startswith("/repos/")}
    assert all(p.startswith("/repos/me/priv") for p in touched)
    assert not any(p.startswith("/orgs/") for _, p in fake.calls)


def test_report_path_is_in_the_current_directory() -> None:
    """REQ-037: the report is report.html in the current directory."""
    assert cli.REPORT_PATH == "report.html"
