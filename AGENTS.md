# AGENTS.md

Guidance for anyone, human or AI, working on github-settings. It's the only AI guidance file.

## Start here
- [README.md](README.md): what it is, how to run it, and which permission each part needs.
- [docs/requirements.md](docs/requirements.md): what it must do, with `REQ-` IDs in reading order (permanent from the first release).
- [docs/architecture.md](docs/architecture.md): how it's built, trust boundaries, threat model, design decisions.
- [docs/test-plan.md](docs/test-plan.md): how each requirement is tested.
- [SETTINGS.md](SETTINGS.md): every GitHub setting, its category and what it does; a test fails if it and the code disagree.

Keep these current in the same change as the code, in the present tense, short.

## Principles
- **Security first, then privacy.** Never weaken the visibility guard, the host guard, the terminal-only admin token, or the CI run's read-only default (applying from CI stays an opt-in the docs advise against). No secrets in the repo, and nothing of the owner's in the tool: their values live only in their own private repo (`policy.toml` and the workflow that calls `action.yml`).
- **Simplicity first.** Standard library only at runtime.
- **Requirements drive tests.** Each requirement has tests that cite its `REQ-` ID.

## Develop
```sh
python3 -m venv .venv && . .venv/bin/activate
curl -fsSLo .venv/shared-requirements-dev.txt https://raw.githubusercontent.com/nathanzm/.github/main/python/requirements-dev.txt
pip install --require-hashes --only-binary :all: -r .venv/shared-requirements-dev.txt
ruff format && ruff check && mypy
pytest --cov --cov-branch --cov-report=term-missing --cov-fail-under=100
```
- Layout: code in `src/github_settings/`, `./github-settings` runs it from a checkout. Requirement tests in `tests/test_req_*.py` (written from the requirements alone, by someone other than the code's author), unit and whole-run tests in the other `tests/test_*.py`. No test touches the network; GitHub is faked.
- Dev tools: the shared, hashed set in `nathanzm/.github` (`python/requirements-dev.txt`), the same file the CI gate installs; it's bumped there. A tool only this repo needs goes in its own hashed `requirements-dev.txt` (extras only); one that other repos use too goes in the shared set.
- **Coverage is 100% line and branch.** Exclude a line only with an inline comment giving the reason.
- Code style: ruff and mypy strict, warnings as errors; every function has a docstring; output goes through the `github_settings` logger. LF line endings.
- A new setting goes in the code, SETTINGS.md (with what it does) and `policy.example.toml` together; wanted values live in the policy file, never in the code. Tests use the example policy (`tests/wanted.py`).

## CI
`.github/workflows/ci.yml` calls `standards.yml` in the owner's `.github` repo at `@main` (gitleaks, the vendor-file ban, actionlint, the Python gate); `standards / result` is the only required check. `action.yml` is the daily read-only check as an action, run from a scheduled workflow in the user's private repo. `.github/dependabot.yml` covers the actions pinned in `action.yml`, with a 7-day cooldown.
