"""Shared fixtures: no network for any test, a loaded test policy, and an
isolated run (test_req_*.py)."""

import builtins
import getpass
import http.client
import io
import logging
import os
import socket
import sys
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fakegh import CI_REPO, ME, ORG, FakeGitHub, Run, Shim
from wanted import POLICY_FILE, TEST_POLICY

import github_settings.cli as cli
import github_settings.github as gh
import github_settings.policy as policy

REAL_URLOPEN = urllib.request.urlopen
REAL_REPORT_PATH = cli.REPORT_PATH
REAL_GET_TOKEN = cli.get_token
SRC = Path(__file__).parent.parent / "src"
TOKEN = "ghp_SENTINELtoken0123456789abcdefABCDEF"  # noqa: S105 (a fake)


class TTY(io.StringIO):
    """A stdin that says it's a terminal."""

    def isatty(self) -> bool:
        """Always a terminal."""
        return True


class FakeResponse(io.BytesIO):
    """Just enough of http.client.HTTPResponse for urllib."""

    def __init__(
        self, status: int, headers: dict[str, str], body: bytes = b"{}"
    ) -> None:
        super().__init__(body)
        self.status = self.code = status
        self.reason = "Found" if status == 302 else "OK"
        self.headers = self.msg = http.client.HTTPMessage()
        for k, v in headers.items():
            self.headers[k] = v

    def info(self) -> http.client.HTTPMessage:
        """The headers."""
        return self.headers

    def getheader(self, name: str, default: str | None = None) -> str | None:
        """One header."""
        return self.headers.get(name, default)


Sent = tuple[str, str, dict[str, str]]  # host, path, headers


class Harness:
    """Runs cli.main in isolation: fake GitHub, report in tmp_path, no network."""

    def __init__(
        self, mp: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp: Path
    ) -> None:
        self.mp, self.caplog, self.tmp = mp, caplog, tmp
        self.report = tmp / "report.html"
        self.summary = tmp / "summary.md"
        self.reports: list[str] = []  # paths main asked to write the report to
        self.fakes: dict[str, FakeGitHub] = {}
        self.writes: list[bool] = []  # the writes flag of each make_api call
        self.api_ready = False  # test_req_api: snapshots moved to tmp, baselined

    def run(
        self,
        argv: list[str],
        fake: FakeGitHub | None = None,
        make_api: Callable[[str], Any] | None = None,
    ) -> Run:
        """Runs main with a fake api, a fake make_api or the real one (gh.make_api)."""
        self.caplog.clear()
        gh.RESULTS.clear()
        gh.CURRENT.update({"node": None, "section": ""})
        given = make_api
        real = given is gh.make_api

        def wrapped(token: str, writes: bool = False) -> Any:
            self.writes.append(writes)
            if real:
                return gh.make_api(token, writes=writes)
            return fake if given is None else given(token)

        if given is not None or fake is not None:
            self.mp.setattr(cli, "make_api", wrapped)
        rc = cli.main(argv)
        return Run(rc, "\n".join(r.getMessage() for r in self.caplog.records))

    def ci(
        self,
        tokens: str = f"{ME} tok-a\n{ORG} tok-b",
        world: Callable[[str], FakeGitHub] = lambda owner: FakeGitHub(
            installation=owner
        ),
    ) -> Callable[[str], Any]:
        """Sets up a --ci environment; returns a make_api giving each token's fake."""
        self.mp.setattr(sys, "stdin", io.StringIO())
        self.mp.setenv("GITHUB_SETTINGS_TOKENS", tokens)
        self.mp.setenv("GITHUB_REPOSITORY", CI_REPO)
        self.mp.setenv("GITHUB_STEP_SUMMARY", str(self.summary))
        self.fakes.clear()

        def make(token: str) -> FakeGitHub:
            if token not in self.fakes:
                owner = ME if token.endswith("a") else ORG
                self.fakes[token] = world(owner)
            return self.fakes[token]

        return make

    def http(self, respond: Callable[[list[Sent]], FakeResponse]) -> list[Sent]:
        """Real urlopen over a fake http.client: respond(sent so far) answers each."""
        sent: list[Sent] = []

        def request(
            conn: Any,
            method: str,
            url: str,
            body: Any = None,
            headers: Any = None,
            **kw: Any,
        ) -> None:
            sent.append((conn.host, url, dict(headers or {})))

        for cls in (http.client.HTTPSConnection, http.client.HTTPConnection):
            self.mp.setattr(cls, "request", request)
            self.mp.setattr(cls, "getresponse", lambda conn: respond(sent))
            self.mp.setattr(cls, "connect", lambda conn: None)
        self.mp.setattr(urllib.request, "urlopen", REAL_URLOPEN)
        return sent

    def written_files(self) -> list[Path]:
        """Records every file opened for writing from now on, by any means."""
        files: list[Path] = []
        real_open, real_io_open, real_os_open = builtins.open, io.open, os.open

        def note(file: Any, writing: bool) -> None:
            if writing and isinstance(file, str | bytes | os.PathLike):
                files.append(Path(os.fsdecode(file)).resolve())

        def opener(file: Any, mode: str = "r", *args: Any, **kw: Any) -> Any:
            note(file, any(c in mode for c in "wax+"))
            return real_open(file, mode, *args, **kw)

        def io_opener(file: Any, mode: str = "r", *args: Any, **kw: Any) -> Any:
            note(file, any(c in mode for c in "wax+"))
            return real_io_open(file, mode, *args, **kw)

        def os_opener(path: Any, flags: int, *args: Any, **kw: Any) -> int:
            note(
                path, bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND))
            )
            return real_os_open(path, flags, *args, **kw)

        self.mp.setattr(builtins, "open", opener)
        self.mp.setattr(io, "open", io_opener)
        self.mp.setattr(os, "open", os_opener)
        return files

    def confine_writes(self) -> None:
        """From now on, opening a file for writing outside tmp fails."""
        tmp = self.tmp.resolve()
        real_open, real_io_open, real_os_open = builtins.open, io.open, os.open

        def check(file: Any, writing: bool) -> None:
            if writing and isinstance(file, str | bytes | os.PathLike):
                path = Path(os.fsdecode(file)).resolve()
                if not path.is_relative_to(tmp) and path != Path(os.devnull):
                    raise PermissionError(f"test refuses a write to {path}")

        def opener(file: Any, mode: str = "r", *args: Any, **kw: Any) -> Any:
            check(file, any(c in mode for c in "wax+"))
            return real_open(file, mode, *args, **kw)

        def io_opener(file: Any, mode: str = "r", *args: Any, **kw: Any) -> Any:
            check(file, any(c in mode for c in "wax+"))
            return real_io_open(file, mode, *args, **kw)

        def os_opener(path: Any, flags: int, *args: Any, **kw: Any) -> int:
            check(
                path, bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND))
            )
            return real_os_open(path, flags, *args, **kw)

        self.mp.setattr(builtins, "open", opener)
        self.mp.setattr(io, "open", io_opener)
        self.mp.setattr(os, "open", os_opener)

    def overlay_src(self) -> Path:
        """From now on, files the run writes under src/ go to a twin in tmp, and
        reads of them come from the twin once it exists; returns the twin root."""
        src = SRC.resolve()
        over = self.tmp / "src-overlay"
        real_open, real_io_open, real_os_open = builtins.open, io.open, os.open
        real_replace, real_rename = os.replace, os.rename

        def mapped(file: Any, writing: bool) -> Any:
            if not isinstance(file, str | bytes | os.PathLike):
                return file
            path = Path(os.fsdecode(file)).resolve()
            if not path.is_relative_to(src):
                return file
            twin = over / path.relative_to(src)
            if writing:
                twin.parent.mkdir(parents=True, exist_ok=True)
                return str(twin)
            return str(twin) if twin.exists() else file

        def opener(file: Any, mode: str = "r", *args: Any, **kw: Any) -> Any:
            writing = any(c in mode for c in "wax+")
            return real_open(mapped(file, writing), mode, *args, **kw)

        def io_opener(file: Any, mode: str = "r", *args: Any, **kw: Any) -> Any:
            writing = any(c in mode for c in "wax+")
            return real_io_open(mapped(file, writing), mode, *args, **kw)

        def os_opener(path: Any, flags: int, *args: Any, **kw: Any) -> int:
            writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND))
            return real_os_open(mapped(path, writing), flags, *args, **kw)

        def replace(a: Any, b: Any, *args: Any, **kw: Any) -> None:
            real_replace(mapped(a, False), mapped(b, True), *args, **kw)

        def rename(a: Any, b: Any, *args: Any, **kw: Any) -> None:
            real_rename(mapped(a, False), mapped(b, True), *args, **kw)

        self.mp.setattr(builtins, "open", opener)
        self.mp.setattr(io, "open", io_opener)
        self.mp.setattr(os, "open", os_opener)
        self.mp.setattr(os, "replace", replace)
        self.mp.setattr(os, "rename", rename)
        return over

    def wire(self, pick: Callable[[str], FakeGitHub]) -> Shim:
        """Puts the real make_api on the wire to fakes, via urlopen."""
        shim = Shim(pick)
        self.mp.setattr(urllib.request, "urlopen", shim)
        return shim

    def typed(self, value: str = TOKEN) -> list[str]:
        """Makes the hidden prompt answer value; returns the prompts shown."""
        prompts: list[str] = []

        def fake_getpass(prompt: str = "", stream: Any = None) -> str:
            prompts.append(prompt)
            return value

        def no_input(*args: object) -> str:
            raise AssertionError("input() used for the token")

        self.mp.setattr(getpass, "getpass", fake_getpass)
        if callable(getattr(cli, "getpass", None)):
            self.mp.setattr(cli, "getpass", fake_getpass)
        self.mp.setattr("builtins.input", no_input)
        return prompts


@pytest.fixture(autouse=True)
def test_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test: the test policy is loaded afresh, and is cli's default."""
    policy.load(POLICY_FILE)
    monkeypatch.setattr(cli, "POLICY_PATH", str(POLICY_FILE))


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test: urlopen and internet sockets fail, whatever the code does."""

    def refuse(*args: object, **kw: object) -> Any:
        raise OSError("network blocked in tests")

    real_connect = socket.socket.connect

    def connect(self: socket.socket, address: Any) -> None:
        if self.family != socket.AF_UNIX:
            refuse()
        real_connect(self, address)

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture
def gs(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> Iterator[Harness]:
    """An isolated run: module state reset, network blocked, report in tmp_path."""
    from github_settings import orgs, repos

    for m in (cli, gh, repos, orgs):
        monkeypatch.setitem(m.RUN, "app", False)

    def no_network(*args: object, **kw: object) -> None:
        raise AssertionError("network used")

    h = Harness(monkeypatch, caplog, tmp_path)

    def write_report(path: str, title: str) -> None:
        h.reports.append(path)
        gh.write_report(str(h.report), title)

    monkeypatch.setattr(urllib.request, "urlopen", no_network)
    monkeypatch.setattr(cli, "write_report", write_report)
    monkeypatch.setattr(cli, "get_token", lambda: TOKEN)
    monkeypatch.setattr(sys, "stdin", TTY())
    monkeypatch.setenv("NO_COLOR", "1")
    for var in (
        "GITHUB_SETTINGS_TOKENS",
        "GITHUB_STEP_SUMMARY",
        "GITHUB_TOKEN",
        "GITHUB_REPOSITORY",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "POLICY_PATH", "policy.toml")
    (tmp_path / "policy.toml").write_text(TEST_POLICY, encoding="utf-8")
    caplog.set_level(logging.DEBUG)
    yield h
    gh.RESULTS.clear()
    gh.CURRENT.update({"node": None, "section": ""})
