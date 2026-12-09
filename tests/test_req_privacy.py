"""Requirement tests REQ-037: where the report goes."""

import json
import re
from pathlib import Path

import pytest
from conftest import Harness
from fakegh import ME, FakeGitHub
from wanted import TEST_POLICY

import github_settings.cli as cli
import github_settings.github as gh

ROOT = Path(__file__).parent.parent


def world(argv: list[str]) -> FakeGitHub:
    """The fake a run's token reaches: an installation for --ci, else a classic
    token's, whose answers carry its scopes."""
    return FakeGitHub(installation=ME) if "--ci" in argv else FakeGitHub()


@pytest.mark.parametrize(
    "argv", [[], ["--apply"], ["--apply", "octo-user/pub"], ["--ci"]]
)
def test_report_written_only_to_report_html(gs: Harness, argv: list[str]) -> None:
    """REQ-037: the report goes only to report.html in the current directory.

    The run starts in a fresh directory with its policy elsewhere; the report
    lands in the directory, not beside the policy or in the repo. No other
    file is written, apart from the --ci run summary. It's gitignored here.
    """
    work = gs.tmp / "work"
    work.mkdir()
    elsewhere = gs.tmp / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "policy.toml").write_text(TEST_POLICY, encoding="utf-8")
    gs.mp.chdir(work)
    asked: list[str] = []

    def write_report(path: str, title: str) -> None:
        asked.append(path)
        gh.write_report(path, title)

    gs.mp.setattr(cli, "write_report", write_report)
    fake = world(argv)
    if "--ci" in argv:
        gs.ci("octo-user tok-a")
    shim = gs.wire(lambda token: fake)
    files = gs.written_files()
    gs.run([*argv, "--policy", str(elsewhere / "policy.toml")], make_api=gh.make_api)
    assert [Path(p).resolve() for p in asked] == [(work / "report.html").resolve()]
    assert (work / "report.html").exists()
    extra = {gs.summary.resolve()} if "--ci" in argv else set()
    assert set(files) == {(work / "report.html").resolve()} | extra
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert "report.html" in ignored
    assert not [d for *_, d in shim.requests if d and b"<html" in d.lower()]


def test_report_never_sent(gs: Harness) -> None:
    """REQ-037: a check run sends only GraphQL query bodies, none with the report."""
    fake = FakeGitHub()
    shim = gs.wire(lambda token: fake)
    gs.run([], make_api=gh.make_api)
    report = gs.report.read_bytes()
    bodies = [d for *_, d in shim.requests if d]
    assert bodies
    assert all(set(json.loads(d)) <= {"query", "variables"} for d in bodies)
    for d in bodies:
        assert b"<html" not in d.lower()
        assert d not in report


@pytest.mark.parametrize("argv", [["--apply"], ["--ci"]])
def test_report_never_sent_by_any_run(gs: Harness, argv: list[str]) -> None:
    """REQ-037: no request of an --apply or --ci run carries the report."""
    fake = world(argv)
    if "--ci" in argv:
        gs.ci("octo-user tok-a")
    shim = gs.wire(lambda token: fake)
    gs.run(argv, make_api=gh.make_api)
    report = gs.report.read_text(encoding="utf-8")
    data = report[report.index("const DATA") :].split("\n", 1)[0]
    assert len(data) > 100
    bodies = [d.decode() for *_, d in shim.requests if d]
    assert bodies if "--apply" in argv else True
    for body in bodies:
        assert "<html" not in body.lower()
        assert "const DATA" not in body
    assert all(r[0].startswith("https://api.github.com/") for r in shim.requests)


def test_daily_check_publishes_report_only_as_artifact() -> None:
    """REQ-037: in action.yml only the upload-artifact step touches report.html.

    The report stays with its own run; it isn't sent anywhere else. That the
    run's repo is private is REQ-038's, which the tool itself checks.
    """
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    steps = re.split(r"\n    - ", text.split("\n  steps:", 1)[1])
    touching = [s for s in steps if "report" in s]
    assert len(touching) == 1
    step = touching[0]
    assert re.search(r"uses: actions/upload-artifact@[0-9a-f]{40}", step)
    assert re.search(r"^\s+path: report\.html$", step, re.M)
    assert not re.search(r"^\s+(run|uses): .*report", text, re.M)
