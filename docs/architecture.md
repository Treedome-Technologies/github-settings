# Architecture

## Overview
A command-line tool: `cli` loads and validates the policy file, asks for the token (or, with `--ci`, reads read-only app tokens), then walks owner by owner. For each it builds the wanted settings from the policy, reads (and with `--apply`, writes) them through the `github` API layer, logs a checklist in three sections (Managed, Reported, Preferences), and writes an HTML report. `apicheck` keeps the REST and GraphQL snapshots that GitHub's APIs are checked against, and builds them from GitHub's published REST API description and GraphQL schema.

## Components
| Component | Responsibility |
|---|---|
| `src/github_settings/cli.py` | Arguments, token prompt, the owner-by-owner walk, summary and report |
| `src/github_settings/policy.py` | Loads the policy file, validates it against `policy.example.toml`, and resolves each repo's values through the layers |
| `policy.example.toml` | The policy schema, with generic values |
| `src/github_settings/repos.py` | Repo plans (managed and preference steps), rulesets, the code security configuration attachment, read-only repo checks, required checks from CI |
| `src/github_settings/orgs.py` | Org plans and checks, the org's code security configuration, budgets, Dependabot repository access |
| `src/github_settings/account.py` | Account checks and profile; the one skip line per account check in CI |
| `src/github_settings/github.py` | API calls with the host, read-only, GraphQL and visibility guards, the GraphQL helpers and fixed documents, the plan-limit table, the step and audit runners, comparison helpers, checklist output, report writer |
| `src/github_settings/apicheck.py` | Downloads GitHub's REST API description and GraphQL schema, builds and compares both snapshots, records unknown answer fields |
| `src/github_settings/api_snapshot.json` | The REST snapshot: answer fields per GET template, watched write endpoints, request-body fields per watched PUT and PATCH |
| `src/github_settings/graphql_snapshot.json` | The GraphQL snapshot: the fields of each watched type, the input fields of each watched mutation |
| `src/github_settings/report_template.html` | The self-contained report page |
| `github-settings` | Runs the package from a checkout |
| `action.yml` | The daily check as a composite action: `--ci` with the caller's tokens and policy, then `--check-api` with no token, then uploads the report; called from a scheduled workflow in the user's private repo |
| `.github/workflows/ci.yml` | The standard CI gate through the owner's `.github` repo's `standards.yml` |

## Data flow
1. `policy.load` reads the policy file and refuses to start, naming every offending key, unless it matches `policy.example.toml`'s keys and types. The token comes from the prompt; `make_api` wraps it in a function that refuses unsafe requests, and `naming_paths` makes every refusal name its path. GraphQL goes through the same function as a POST to `/graphql`.
2. The account, orgs (`/user/memberships/orgs`, admin only) and repos are listed from the API; repos the policy skips get one line each.
3. For each, `plan()` / `org_plan()` give the managed steps from the policy (a repo's values through `policy.for_repo`); `run_steps` checks them, or with `--apply` sends them (an archived repo is only checked).
4. Audits read the reported settings and return what's wrong (`run_audits`); each line is logged and kept in `RESULTS`.
5. `preferences()` runs the preference steps (`preference_plan()` / `org_preference_plan()`, applied where an API can) and audits, or with `check_preferences = false` prints one line and reads nothing (REQ-006).
6. A refusal that `PLAN_LIMITS` lists for its endpoint becomes a skip line naming what the plan needs (REQ-004); any other failure fails only its line (REQ-020).
7. Each GET answer's fields are checked against the REST snapshot; unknown ones fail under **GitHub API** at the end of the run (REQ-025).
8. `write_report` fills the template with `RESULTS` as JSON, and the run prints its path.

`--check-api` and `--update-api-snapshot` skip all of that: they download the description and the schema, build both snapshots, and compare them with, or write them to, the committed files (REQ-026 and REQ-027).

## Trust boundaries and threat model
| Boundary | Untrusted input | Threats | Mitigation |
|---|---|---|---|
| Terminal | Token, arguments | Token leaked to disk or logs; a crafted repo name reshaping API paths | Hidden prompt, memory only, terminal required (REQ-032 and REQ-033); OWNER/REPO validation (REQ-015) |
| Policy file | Every wanted value and switch | A typo or stale key silently changing nothing, or changing the wrong thing; values sent to GitHub | Strict validation against the example before any request: missing, unknown and mistyped keys refuse the run (REQ-028); override names must be OWNER/REPO, and skip_checks must name a check; values only ever go in request bodies, which the visibility guard still checks |
| GitHub API | Every response | A name or path from GitHub sending the token elsewhere; an accidental visibility, archive, rename, transfer or delete | Host guard (REQ-031); change guard (REQ-034): no visibility or archive keys in any body or GraphQL variables, no `name` in a repo's PATCH, no DELETE of a repo or org, no repo transfer, only the five standard methods; branch, environment, secret and budget names URL-quoted |
| GitHub GraphQL API | Answers and errors; names in variables | A check sending a mutation; a mutation renaming, archiving or changing visibility; a name reshaping the query; an error read as success | Only the tool's fixed documents (`QUERIES`), every value in variables, any other document refused (REQ-034); queries always, the repo mutation only with `--apply` (REQ-012), its input limited to the repo's ID and the settings REST can't change (REQ-034); a GET never has a body or goes to `/graphql` (REQ-012); `errors` or missing `data` fails the line (REQ-020) |
| GitHub's REST API description and GraphQL schema | The downloaded description (raw.githubusercontent.com) and schema (docs.github.com) | A token sent to another host; a huge or crafted file | Downloaded outside `make_api` with no token or auth header, no redirect followed off api.github.com (REQ-031); size caps and timeout; the description parsed with `json.loads` only, `$ref`s resolved locally with depth and size limits; the schema read by a small tokenizer that only collects names |
| Report | Names and messages from GitHub | Script injection in the HTML page | Data embedded as JSON with `</` escaped and rendered as text (REQ-035) |
| Run page | Names and messages from GitHub | Links, images or HTML in the run summary | HTML and Markdown characters escaped (REQ-035) |
| CI | The app private keys (repo secrets); the workflow | A stolen key minting tokens; a workflow change that writes | Private, read-only apps (no write permission exists to misuse); 1-hour tokens revoked at job end; `--ci --apply` refused unless the policy sets `allow_ci_apply` (REQ-022); actions pinned to commit SHAs; only allowlisted actions in this repo |
| CI with `allow_ci_apply` | Write-capable app keys | A leaked key, or any workflow on any branch (on GitHub Free a private repo has no environments, so the key is a plain secret), changing or deleting every repo the app reaches | Off by default and in the example; a warning line first (REQ-022); README → Security advises against it and names the safer setups: apply from the terminal, or an environment with a required reviewer (public repos or paid plans) |
| CI | The repo running the daily check | Run logs and the report artifact made public when that repo is public | `--ci` reads `GITHUB_REPOSITORY` with the token of its owner before any check, and refuses unless it's private; unset, malformed, no matching token or a failed read refuse too (REQ-037) |
| CI | The same keys, read side | A leaked key reads every private repo's code (Contents: read on all repos, which the workflow-file check needs), secret and variable names, and settings | Keys only as secrets of this private repo, which has no collaborators; `drift.yml` runs only on schedule or by hand, never on pull requests; Dependabot runs get no secrets; tokens last 1 hour; revoke a key in the app's settings to cut it off |

## Design decisions
- **Read-only apps in CI, classic PAT at the terminal:** the daily run reads repos and orgs with installation tokens; an app that applies settings would need Administration: write, which can also delete repos and change visibility, so `--apply` stays at the terminal unless the policy opts in with `allow_ci_apply`. Installation tokens can't read account settings or packages, and a user token that could would put a long-lived credential acting as the owner into CI, so those stay in the terminal run; the app run prints one skip line per account check instead (REQ-021).
- **One private app per account**: a private app installs only on its owner, and each gets just the permissions its account needs.
- **Standard library only**, `urllib` instead of `gh`, so nothing else holds the token.
- **One policy file, schema by example:** every wanted value, allowlist and switch is in TOML, so the tool holds nothing of its owner's. `policy.example.toml` is the schema (keys and value types; an empty array is an array of strings), so there's no separate schema to keep in step. Repo values come in layers: `[repo]`, then `[repo_for.LAYER]` by owner type, visibility and both, then `[repos."OWNER/REPO"]`; tables merge, other values replace.
- **Code or policy:** every wanted value is in the policy, the security baseline included. The code keeps only facts about GitHub: API endpoints, the GraphQL documents and the snapshot lists, the plan-limit refusals, the Actions app ID, CodeQL's languages, the ruleset names, package types, and the pages for settings no API can change. `repo.skip_checks` exempts a named repo from a check whose acceptable values aren't known ahead, visibly.
- **Three kinds of setting, from SETTINGS.md:** managed settings are checked and applied with `--apply`; reported ones are checked against the policy's allowlists; preferences are checked and applied where an API can, and `check_preferences = false` leaves them all out without reading them. There's no by-hand checklist: a setting no API can read isn't printed (REQ-005).
- **Every plan, one tool (REQ-001, REQ-004):** every setting applies wherever an API can read it; where GitHub refuses one for the account's or org's plan, the refusal `PLAN_LIMITS` lists for that endpoint (the exact status and message, seen with a read-only probe) turns into a skip line naming what the plan needs. A bare "Not Found" is listed only for the org endpoints that answer a plan limit that way. Any other refusal fails, so an unlisted refusal is noticed rather than hidden.
- **Labels name the setting, not its value**, so they stay true whatever the policy says; a new setting goes in the code, SETTINGS.md and `policy.example.toml` together, or a test fails.
- **Required checks** are the policy's `required_checks` plus the repo's own jobs from its `ci_workflow`'s latest run (else its ruleset), pinned to the GitHub Actions app (`integration_id` 15368); jobs under `ignored_check_prefixes` never count.
- **Org code security configuration (REQ-017 to REQ-019):** found by name, created when missing, otherwise updated in place; kept enforced and the default for new repos. Each org repo is attached with its own ID, and only when it isn't attached already, since every attach starts an enablement that GitHub limits per org; the attachment is read back after it, and a `failed` status fails. Archived repos aren't attached, and a private repo of an org on the Free plan (`plan.name` from GET /orgs/ORG) skips by plan, in check and apply runs alike, when the policy's configuration enables a paid feature (`advanced_security`, `code_scanning*` or `secret_scanning*`: Code Security or Secret Protection on private repos). An org repo's security settings are checked through that attachment.
- **Org OIDC is check-only:** the REST API sets an org's subject claims only through a custom template and can't go back to the default, so a difference fails with the page to change it on. Only GitHub's "no template" 404 reads as the default claim.
- **Copilot Spaces collaborators** are read per Space for the org and the account; the Spaces list pages by cursor, so a full first page fails with a "more not read" entry rather than silently stopping.
- **`diff()` compares only the keys the tool sets**, and lists without order.
- **GraphQL only where REST can't:** repo settings like who can create issues, the Sponsor button and Discussions, and org, user and repo reads REST lacks (verified domains, IP allow lists, SAML, the announcement banner, profile and pinned items). Each read is one fixed query; `updateRepository` is the only mutation. The API guard sends only these fixed documents, matched exactly, rather than parsing what the caller sends.
- **Org budgets matched by product:** each product's org-wide `ProductPricing` budget is updated in place, or created when missing, so a re-run adds no duplicates.
- **Your public org membership is an org line**, read with the org app in the daily run too.
- **Forks and archived repos** are covered like every repo unless `skip_forks` / `skip_archived` leave them out; an archived repo is read-only, so `--apply` only checks it.
- **Snapshots from GitHub's published REST description and GraphQL schema**, committed and diffed daily: a new field, endpoint, type or mutation input fails a run instead of going unnoticed. REST categories that hold content or data, never settings, are listed in `UNWATCHED_CATEGORIES` with the reason for each. Live answers can carry fields the description lacks, so those go in `API_EXTRA_FIELDS`. The REST snapshot also records whether each watched read is available to GitHub Apps, and a test runs the daily check against the fake and fails any request to a read the snapshot marks unavailable, so the app run skips every read apps can't make instead of finding it in a live run. What's watched (constants in the code, not the policy):
  - **REST:** the answer fields of the `API_READS` endpoints, and the PUT, PATCH and DELETE endpoints under `WATCHED_PREFIXES` in every category except the data-only ones in `UNWATCHED_CATEGORIES`.
  - **GraphQL:** the fields of `Repository`, `Organization` and `User`, the setting types they return (`WATCHED_TYPES`), and the input fields of the mutations matching `WATCHED_MUTATIONS`.

## Dependencies
| Dependency | Why | License |
|---|---|---|
| None at runtime | | |
| ruff, mypy, pytest, pytest-cov (dev) | The standard Python gate | MIT |
