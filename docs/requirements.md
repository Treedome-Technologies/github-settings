# Requirements

Keywords: **SHALL** (mandatory), **SHALL NOT** (prohibited), **SHOULD** / **SHOULD NOT** (recommended / discouraged), and **MAY** (optional), as in RFC 2119 and RFC 8174. They're normative only in uppercase.

Each row holds one requirement with one keyword, so it can be tested on its own. Keep two in one row only when they're directly related and splitting them would add nothing, such as a SHALL and the SHALL NOT that closes its loophole. IDs run in reading order. Until the first release, renumber them to keep that order and update every citation; from the first release on they're permanent: never reuse or renumber them, and mark a dropped requirement "Removed" instead of deleting its row.

## 1. Scope
- **Purpose:** keep every GitHub setting of one account, the orgs it administers, and their repos at a known secure value, and show what no API can read.
- **Users:** the account owner, at a terminal; a daily workflow that checks, read-only unless the policy allows it to apply.
- **Policy:** the TOML file holding every wanted value and allowlist: the file given with `--policy PATH`, else `policy.toml` in the current directory. The repo ships `policy.example.toml` with generic values.
- **Full run:** a run without `--ci`, `--apply OWNER/REPO`, `--check-api` or `--update-api-snapshot`.
- **Out of scope:** changing visibility, archiving, renaming, transferring or deleting anything; unattended changes unless the policy allows them; settings GitHub Free doesn't offer.

## 2. Functional requirements

### 2.1 Coverage
*As the owner, I want one run to cover everything I own, so that nothing drifts unseen.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-001 | In a full run, the tool SHALL check the token user's account, every org that user administers, and every repo either one owns. | |
| REQ-002 | After accepting its arguments, the tool SHALL exit 0 when no line fails, and 1 otherwise. | A check that errors fails; a skipped check doesn't |
| REQ-003 | In a run without `--ci`, `--check-api` or `--update-api-snapshot`, the tool SHALL print each SETTINGS.md setting exactly once for each account, org and repo it covers that the setting applies to. | Under Managed, Reported, By hand or Preferences |
| REQ-004 | In a full run, the tool SHALL check every setting GitHub Free offers the account, its orgs and their repos, and SHALL list each one no API can read as a by-hand check. | SETTINGS.md is the inventory; REQ-024 and REQ-025 catch settings GitHub adds |
| REQ-005 | The tool SHALL treat every repo alike, except where the policy gives a setting different values for public and private repos, for account and org repos, or for a named repo. | Forks and templates included |
| REQ-006 | For each list setting (people, keys, secrets, variables, apps, packages, gists), the tool SHALL fail every entry the policy doesn't allow. | |
| REQ-007 | Every wanted value SHALL come from the policy. | |
| REQ-008 | When the policy says to skip forks, or archived repos, the tool SHALL leave those repos out of the run, printing one line naming each. | `skip_forks`, `skip_archived` |
| REQ-009 | The tool SHALL NOT try to change an archived repo. | GitHub refuses; it's still checked unless skipped |

### 2.2 Check and apply
*As the owner, I want to check by default and change only on request, so that a run is safe to start.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-010 | Without `--apply`, the tool SHALL NOT change anything. | |
| REQ-011 | With `--apply`, the tool SHALL change every setting an API can change that differs from the policy, in every account, org and repo the run covers. | |
| REQ-012 | With `--apply OWNER/REPO`, the tool SHALL change only that repo. | |
| REQ-013 | When `--apply` is given a value, the tool SHALL refuse to start unless that value is a valid `OWNER/REPO` name. | Bare `--apply` takes no value (REQ-011) |
| REQ-014 | `--apply` SHALL update a repo's existing ruleset of the same name instead of creating another. | |
| REQ-015 | When a GitHub request fails (an HTTP error, a network error or timeout, or an answer that isn't JSON), the tool SHALL fail only that check or step and carry on with the rest. | |
| REQ-016 | The tool SHALL read a setting through GraphQL only when GitHub's published REST API description has no way to read it. | Checked against the API snapshot |
| REQ-017 | The tool SHALL change a setting through GraphQL only when GitHub's published REST API description has no way to change it. | Checked against the API snapshot |

### 2.3 Daily check
*As the owner, I want drift found without remembering to run anything, so that a new or changed repo can't go unnoticed for long.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-018 | With `--ci`, the tool SHALL check every owner and repo its app tokens can reach. | |
| REQ-019 | The tool SHALL refuse to start with `--ci` and `--apply` together unless the policy sets `allow_ci_apply` to true. | Not recommended: the CI then holds a credential that can change, and delete, every repo it reaches (README → Security) |
| REQ-020 | With `--ci` and `--apply`, the tool SHALL print a warning first that the run holds a write-capable credential. | |
| REQ-021 | With `--ci`, the tool SHALL refuse to start unless `GITHUB_SETTINGS_TOKENS` has at least one `OWNER TOKEN` line and no other non-blank lines. | |
| REQ-022 | With `--ci`, the tool SHALL print skip lines naming the checks its app tokens can't read. | |
| REQ-023 | With `--ci`, the tool SHALL add each owner's and repo's pass, fail, by-hand and skip counts, and every failed line with its details, to the run's summary page. | |

### 2.4 GitHub changes
*As the owner, I want to hear when GitHub adds or changes a setting, so that the checks don't fall behind.*

Watched: the answer fields of the `API_READS` endpoints, and the PUT, PATCH and DELETE endpoints under `WATCHED_PREFIXES` in `WATCHED_CATEGORIES` (constants in the code, not the policy).

| ID | Requirement | Notes |
|---|---|---|
| REQ-024 | The tool SHALL fail any field in an answer from a watched endpoint that is neither in the API snapshot nor in `API_EXTRA_FIELDS`. | The snapshot is built from GitHub's published REST API description |
| REQ-025 | The daily check SHALL fail when GitHub's published REST API description differs from the API snapshot in any watched endpoint, answer field or request-body field. | The request-body fields are the top-level keys each watched PUT and PATCH endpoint accepts |
| REQ-026 | The tool SHALL rebuild the API snapshot from GitHub's published REST API description on request. | |

### 2.5 Policy
*As the owner, I want my values in one plain file that the tool checks strictly, so that nothing takes effect that I haven't seen.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-027 | Every run but `--check-api` and `--update-api-snapshot` SHALL refuse to start, naming each offending key, when the policy is missing or isn't valid TOML, lacks a key the tool uses, has a key it doesn't use, or has a value of the wrong type. | A new setting needs its key added from the example before the next run |
| REQ-028 | `policy.example.toml` SHALL hold every key the tool uses, and pass REQ-027. | |
| REQ-029 | `policy.example.toml` SHALL leave every allowlist empty except for the `{owner}` and `{me}` placeholders, leave every per-repo override empty, skip neither forks nor archived repos, and leave `allow_ci_apply` false. | Nothing of the owner's is published; the placeholders stand for the repo's owner and the tool's user (e.g. `{owner}/*` allows that account's own actions) |

## 3. Non-functional requirements

### 3.1 Security
| ID | Requirement | Notes |
|---|---|---|
| REQ-030 | The tool SHALL send tokens only to `https://api.github.com`, including after a redirect. | |
| REQ-031 | Outside `--ci`, the tool SHALL take a token only from a hidden terminal prompt. | |
| REQ-032 | Outside `--ci`, a run that needs a token SHALL refuse to start unless standard input is a terminal. | |
| REQ-033 | The tool SHALL NOT log any token. | |
| REQ-034 | The tool SHALL NOT write any token to disk. | |
| REQ-035 | The tool SHALL NOT change any repo's visibility or archive state, and SHALL NOT rename, transfer or delete anything. | Done by hand only. Turning a setting off with a DELETE request (e.g. Dependabot security updates) isn't deleting anything. Enforced by refusing: `private`, `visibility` and `archived` in any request body or GraphQL variables; `name` in a repo's PATCH body; in `updateRepository`, any input but the repo's ID and the settings REQ-017 allows; any GraphQL document but the tool's own; a DELETE of a repo or org itself (including through `/repositories/{id}` and `/organizations/{id}`); a transfer (`POST /repos/{owner}/{repo}/transfer`); and any method but GET, POST, PUT, PATCH and DELETE |
| REQ-036 | The report and the run summary SHALL show text from GitHub literally, never as HTML, Markdown or script. | Text from GitHub can come from other people; as markup it could run script or fake a pass |

### 3.2 Privacy
| ID | Requirement | Notes |
|---|---|---|
| REQ-037 | The tool SHALL write the report only to `report.html` in the current directory, and SHALL NOT send it anywhere. | Gitignored |
| REQ-038 | With `--ci`, the tool SHALL refuse to start unless it confirms that the repo running it (`GITHUB_REPOSITORY`) isn't public. | Fails closed: a public repo's run logs and the report artifact are public |

### 3.3 Logging
None. Output is the checklist itself, through the `github_settings` logger.

### 3.4 Reliability
None beyond REQ-014 and REQ-015.

### 3.5 Performance
None. A run takes a few minutes of API calls.

### 3.6 Compatibility
None. Python 3.14 standard library, GitHub REST API version `2022-11-28`.

### 3.7 Operations
Daily through `action.yml`, called from a scheduled workflow in a private repo; by hand on each new repo, to apply, and monthly for the account.
