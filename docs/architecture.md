# Architecture

## Overview
A command-line tool: `cli` loads and validates the policy file, asks for the token (or, with `--ci`, reads read-only app tokens), then walks owner by owner. For each it builds the wanted settings from the policy, reads (and with `--apply`, writes) them through the `github` API layer, logs a checklist, and writes an HTML report. `apicheck` keeps the API snapshot that every GitHub answer is checked against, and builds it from GitHub's published REST API description.

## Components
| Component | Responsibility |
|---|---|
| `src/github_settings/cli.py` | Arguments, token prompt, the owner-by-owner walk, summary and report |
| `src/github_settings/policy.py` | Loads the policy file, validates it against `policy.example.toml`, and resolves each repo's values through the layers |
| `policy.example.toml` | The policy schema, with generic values |
| `src/github_settings/repos.py` | Repo plans, rulesets, read-only repo checks, required checks from CI |
| `src/github_settings/orgs.py` | Org plan and checks |
| `src/github_settings/account.py` | Account checks |
| `src/github_settings/github.py` | API calls with the host, read-only and visibility guards, the GraphQL helper, comparison helpers, checklist output, report writer |
| `src/github_settings/apicheck.py` | Downloads GitHub's REST API description, builds and compares the API snapshot, records unknown answer fields |
| `src/github_settings/api_snapshot.json` | The API snapshot: answer fields per GET template, watched write endpoints, request-body fields per watched PUT and PATCH |
| `src/github_settings/report_template.html` | The self-contained report page |
| `github-settings` | Runs the package from a checkout |
| `action.yml` | The daily check as a composite action: `--ci` with the caller's tokens and policy, then `--check-api` with no token, then uploads the report; called from a scheduled workflow in the user's private repo |
| `.github/workflows/ci.yml` | The standard CI gate through the owner's `.github` repo's `standards.yml` |

## Data flow
1. `policy.load` reads the policy file and refuses to start, naming every offending key, unless it matches `policy.example.toml`'s keys and types. The token comes from the prompt; `make_api` wraps it in a function that refuses unsafe requests. GraphQL goes through the same function as a POST to `/graphql`.
2. The account, orgs (`/user/memberships/orgs`, admin only) and repos are listed from the API; repos the policy skips get one line each.
3. For each, `plan()` / `org_plan()` give the managed calls from the policy (a repo's values through `policy.for_repo`); `report` compares them, `run` sends them (an archived repo is only compared).
4. Audits read everything else and return what's wrong; each line is logged and kept in `RESULTS`.
5. Each GET answer's fields are checked against the API snapshot; unknown ones fail under **GitHub API** at the end of the run.
6. `write_report` fills the template with `RESULTS` as JSON, and the run prints its path.

`--check-api` and `--update-api-snapshot` skip all of that: they download the description, build a snapshot from it, and compare it with or write it to `api_snapshot.json`.

## Trust boundaries and threat model
| Boundary | Untrusted input | Threats | Mitigation |
|---|---|---|---|
| Terminal | Token, arguments | Token leaked to disk or logs; a crafted repo name reshaping API paths | Hidden prompt, memory only, terminal required (REQ-031 to REQ-034); OWNER/REPO validation (REQ-013) |
| Policy file | Every wanted value and switch | A typo or stale key silently changing nothing, or changing the wrong thing; values sent to GitHub | Strict validation against the example before any request: missing, unknown and mistyped keys refuse the run (REQ-027); override names must be OWNER/REPO, and skip_checks must name a check; values only ever go in request bodies, which the visibility guard still checks |
| GitHub API | Every response | A name or path from GitHub sending the token elsewhere; an accidental visibility, archive, rename, transfer or delete | Host guard (REQ-030); change guard (REQ-035): no visibility or archive keys in any body or GraphQL variables, no `name` in a repo's PATCH, no DELETE of a repo or org, no repo transfer, only the five standard methods; branch, environment and budget IDs URL-quoted |
| GitHub GraphQL API | Answers and errors; names in variables | A check sending a mutation; a mutation renaming, archiving or changing visibility; a name reshaping the query; an error read as success | Only the tool's fixed documents, every value in variables, any other document refused (REQ-035); the repo query always, the repo mutation only with `--apply` (REQ-010), its input limited to the repo's ID and the settings REQ-017 allows (REQ-035); a GET never has a body or goes to `/graphql` (REQ-010); `errors` or missing `data` fails the line (REQ-015) |
| GitHub's REST API description | The downloaded description (raw.githubusercontent.com) | A token sent to another host; a huge or crafted file | Downloaded outside `make_api` with no token or auth header, no redirect followed off api.github.com (REQ-030); size cap and timeout; parsed with `json.loads` only, `$ref`s resolved locally with depth limits |
| Report | Names and messages from GitHub | Script injection in the HTML page | Data embedded as JSON with `</` escaped and rendered as text (REQ-036) |
| Run page | Names and messages from GitHub | Links, images or HTML in the run summary | HTML and Markdown characters escaped (REQ-036) |
| CI | The app private keys (repo secrets); the workflow | A stolen key minting tokens; a workflow change that writes | Private, read-only apps (no write permission exists to misuse); 1-hour tokens revoked at job end; `--ci --apply` refused unless the policy sets `allow_ci_apply` (REQ-019); actions pinned to commit SHAs; only allowlisted actions in this repo |
| CI with `allow_ci_apply` | Write-capable app keys | A leaked key, or any workflow on any branch (on GitHub Free a private repo has no environments, so the key is a plain secret), changing or deleting every repo the app reaches | Off by default and in the example; a warning line first (REQ-020); README → Security advises against it and names the safer setups: apply from the terminal, or an environment with a required reviewer (public repos or paid plans) |
| CI | The repo running the daily check | Run logs and the report artifact made public when that repo is public | `--ci` reads `GITHUB_REPOSITORY` with the token of its owner before any check, and refuses unless it's private; unset, malformed, no matching token or a failed read refuse too (REQ-038) |
| CI | The same keys, read side | A leaked key reads every private repo's code (Contents: read on all repos, which the workflow-file check needs), secret and variable names, and settings | Keys only as secrets of this private repo, which has no collaborators; `drift.yml` runs only on schedule or by hand, never on pull requests; Dependabot runs get no secrets; tokens last 1 hour; revoke a key in the app's settings to cut it off |

## Design decisions
- **Read-only apps in CI, classic PAT at the terminal:** the daily run reads repos and orgs with installation tokens; an app that applies settings would need Administration: write, which can also delete repos and change visibility, so `--apply` stays at the terminal unless the policy opts in with `allow_ci_apply`. Installation tokens can't read account settings or packages, and a user token that could would put a long-lived credential acting as the owner into CI, so those stay in the terminal run.
- **One private app per account**: a private app installs only on its owner, and each gets just the permissions its account needs.
- **Standard library only**, `urllib` instead of `gh`, so nothing else holds the token.
- **One policy file, schema by example:** every wanted value, allowlist and switch is in TOML, so the tool holds nothing of its owner's. `policy.example.toml` is the schema (keys and value types; an empty array is an array of strings), so there's no separate schema to keep in step. Repo values come in layers: `[repo]`, then `[repo_for.LAYER]` by owner type, visibility and both, then `[repos."OWNER/REPO"]`; tables merge, other values replace. That one mechanism covers what used to be special lists (template, vault and issue repos, per-repo allowlists).
- **Code or policy:** every wanted value is in the policy, the security baseline included (empty allowlists for webhooks, runners, teams and the like; GitHub's default OIDC claim; rulesets active with no bypass; two-factor and private email; Pages over HTTPS). The code keeps only facts about GitHub: API endpoints and the snapshot lists, what GitHub Free offers where, the Actions app ID, CodeQL's languages, the ruleset names, package types, the by-hand settings' pages. `repo.skip_checks` exempts a named repo from a check whose acceptable values aren't known ahead (the shared workflow repos), visibly.
- **Every setting has a right value and prints every run**; a new setting goes in the code, SETTINGS.md and `policy.example.toml` together, or a test fails. Labels name the setting, not its value, so they stay true whatever the policy says.
- **Required checks** are the policy's `required_checks` plus the repo's own jobs from its `ci_workflow`'s latest run (else its ruleset), pinned to the GitHub Actions app (`integration_id` 15368); jobs under `ignored_check_prefixes` never count.
- **GitHub Free:** rulesets, secret scanning, CodeQL, private vulnerability reporting, the actions allowlist and fork-PR approval apply to public repos only, whatever the policy says.
- **`diff()` compares only the keys the tool sets**, and lists without order.
- **GraphQL only where REST can't** (REQ-016, REQ-017): who can create issues and the Sponsor button (read and set), and Discussions (set; read from the REST repo answer, whose `node_id` the mutation uses). One query per repo reads both GraphQL-only fields; `updateRepository` sets each. The API guard sends only these two fixed documents, matched exactly, rather than parsing what the caller sends.
- **Org budgets matched by product:** each product's org-wide `ProductPricing` budget is updated in place, or created when missing, so a re-run adds no duplicates.
- **Your public org membership is an org line**, read with the org app in the daily run too.
- **Forks and archived repos** are covered like every repo unless `skip_forks` / `skip_archived` leave them out; an archived repo is read-only, so `--apply` only checks it.
- **API snapshot from GitHub's OpenAPI description**, committed and diffed daily: a new field or write endpoint fails a run instead of going unnoticed. Live answers can carry fields the description lacks, so those go in `API_EXTRA_FIELDS`.

## Dependencies
| Dependency | Why | License |
|---|---|---|
| None at runtime | | |
| ruff, mypy, pytest, pytest-cov (dev) | The standard Python gate | MIT |
