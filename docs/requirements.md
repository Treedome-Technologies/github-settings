# Requirements

Keywords: **SHALL** (mandatory), **SHALL NOT** (prohibited), **SHOULD** / **SHOULD NOT** (recommended / discouraged), and **MAY** (optional), as in RFC 2119 and RFC 8174. They're normative only in uppercase.

Each row holds one requirement with one keyword, so it can be tested on its own. Keep two in one row only when they're directly related and splitting them would add nothing, such as a SHALL and the SHALL NOT that closes its loophole. IDs run in reading order. Until the first release, renumber them to keep that order and update every citation; from the first release on they're permanent: never reuse or renumber them, and mark a dropped requirement "Removed" instead of deleting its row.

## 1. Scope
- **Purpose:** keep every GitHub setting of one account, the orgs it administers, and their repos at a known secure value.
- **Users:** the account owner, at a terminal; a daily workflow that checks, read-only unless the policy allows it to apply.
- **Policy:** the TOML file holding every wanted value and allowlist: the file given with `--policy PATH`, else `policy.toml` in the current directory. The repo ships `policy.example.toml` with generic values.
- **Full run:** a run without `--ci`, `--apply OWNER/REPO`, `--check-api` or `--update-api-snapshot`.
- **Preferences:** settings that don't affect security or privacy. A setting that controls who can see something is a security or privacy setting; what the owner chooses to publish is a preference. SETTINGS.md marks each one.
- **Out of scope:** changing visibility, archiving, renaming, transferring or deleting anything; unattended changes unless the policy allows them; settings that neither GitHub's REST nor its GraphQL API can read (SETTINGS.md → Not readable by any API).

## 2. Functional requirements

### 2.1 Coverage
*As the owner, I want one run to cover everything I own, so that nothing drifts unseen.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-001 | In a full run, the tool SHALL check the token user's account, every org that user administers, and every repo either one owns. | |
| REQ-002 | After accepting its arguments, the tool SHALL exit 0 when no line fails, and 1 otherwise. | A check that errors fails; a skipped check doesn't |
| REQ-003 | In a run without `--ci`, `--check-api` or `--update-api-snapshot`, the tool SHALL print each setting SETTINGS.md lists as checked exactly once for each account, org and repo it covers that the setting applies to, except those REQ-007 leaves out. | Under Managed, Reported or Preferences |
| REQ-004 | In a full run, the tool SHALL check every setting of the account, its orgs and their repos that GitHub's REST or GraphQL API can read, regardless of the owner's plan. | SETTINGS.md is the inventory; REQ-029 to REQ-031 catch settings GitHub adds |
| REQ-005 | When GitHub refuses to read or change a setting with a status and message the tool lists for that endpoint as a plan limit, the tool SHALL print a skip line naming the setting and the plan limit, and SHALL NOT fail it. The same SHALL hold when GitHub answers a read but the answer shows the owner lacks the plan the setting needs: an org on GitHub Free or Team for members viewing dependency insights (Enterprise Cloud), and an org whose Copilot seat management is "unconfigured" for the Copilot policies (Copilot Business). | GitHub answers plan limits with 402, 403, 404 or 405 depending on the endpoint. A bare 404 counts only on the endpoints where GitHub answers a plan limit that way; any other refusal fails (REQ-002). On those plans GitHub still answers these two with values, but the settings pages don't exist, so nobody can change them. Copilot's `plan_type` reads "business" even with no subscription, so it can't tell (probe, 2026-12-07). Any other plan name is checked |
| REQ-006 | SETTINGS.md SHOULD list each setting no API can read in a section of its own, and the tool SHALL NOT print it. | |
| REQ-007 | When the policy sets `check_preferences` to false, the tool SHALL leave out every Preferences setting, printing one line per account, org and repo saying so. | Security and privacy settings are always checked |
| REQ-008 | The tool SHALL treat every repo alike, except where the policy gives a setting different values for public and private repos, for account and org repos, or for a named repo. | Forks and templates included |
| REQ-009 | For each list setting (people, keys, secrets, variables, apps, packages, gists), the tool SHALL fail every entry the policy doesn't allow. | |
| REQ-010 | Every wanted value SHALL come from the policy. | |
| REQ-011 | When the policy says to skip forks, or archived repos, the tool SHALL leave those repos out of the run, printing one line naming each. | `skip_forks`, `skip_archived` |
| REQ-012 | The tool SHALL NOT try to change an archived repo. | GitHub refuses; it's still checked unless skipped |

### 2.2 Check and apply
*As the owner, I want to check by default and change only on request, so that a run is safe to start.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-013 | Without `--apply`, the tool SHALL NOT change anything. | |
| REQ-014 | With `--apply`, the tool SHALL change every setting an API can change that differs from the policy, in every account, org and repo the run covers. | |
| REQ-015 | With `--apply OWNER/REPO`, the tool SHALL change only that repo. | |
| REQ-016 | When `--apply` is given a value, the tool SHALL refuse to start unless that value is a valid `OWNER/REPO` name. | Bare `--apply` takes no value (REQ-014) |
| REQ-017 | `--apply` SHALL update a repo's existing ruleset of the same name instead of creating another. | |
| REQ-018 | For each org, `--apply` SHALL create the code security configuration the policy names when the org lacks it, and SHALL change each of its fields that differs from the policy. | GitHub's global policy instead of per-repo settings. Malware alerts have no API field: turn them on by hand once after the tool creates the configuration |
| REQ-019 | `--apply` SHALL keep that configuration enforced, the org's default for new repos, and attached to every org repo the run covers that isn't archived. | Attaching to a private repo on GitHub Free is refused as "Not purchased", a plan skip (REQ-005); a check run skips that repo the same way when the org's plan is Free and the configuration has paid features |
| REQ-020 | The tool SHALL check an org repo's security settings that the code security configuration sets through that configuration and its attachment, and SHALL NOT change them on the repo itself. | Personal repos have no configurations and keep their own settings |
| REQ-021 | When a GitHub request fails (an HTTP error, a network error or timeout, or an answer that isn't JSON), the tool SHALL fail only that check or step and carry on with the rest. | |
| REQ-022 | The tool SHALL use GitHub's GraphQL API only for settings the REST API can't read or change. | |

### 2.3 Daily check
*As the owner, I want drift found without remembering to run anything, so that a new or changed repo can't go unnoticed for long.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-023 | With `--ci`, the tool SHALL check every owner and repo its app tokens can reach. | |
| REQ-024 | The tool SHALL refuse to start with `--ci` and `--apply` together unless the policy sets `allow_ci_apply` to true. | Not recommended: the CI then holds a credential that can change, and delete, every repo it reaches (README → Security) |
| REQ-025 | With `--ci` and `--apply`, the tool SHALL print a warning first that the run holds a write-capable credential. | |
| REQ-026 | With `--ci`, the tool SHALL refuse to start unless `GITHUB_SETTINGS_TOKENS` has at least one `OWNER TOKEN` line and no other non-blank lines. | |
| REQ-027 | With `--ci`, the tool SHALL print skip lines naming the checks its app tokens can't read. | |
| REQ-028 | With `--ci`, the tool SHALL add each owner's and repo's pass, fail and skip counts, and every failed line with its details, to the run's summary page. | |

### 2.4 GitHub changes
*As the owner, I want to hear when GitHub adds or changes a setting, so that the checks don't fall behind.*

Watched (constants in the code, not the policy):
- **REST:** the answer fields of the `API_READS` endpoints, and the PUT, PATCH and DELETE endpoints under `WATCHED_PREFIXES` in every category except the data-only ones in `UNWATCHED_CATEGORIES`.
- **GraphQL:** the fields of `Repository`, `Organization` and `User`, the setting types they return (`WATCHED_TYPES`), and the input fields of the mutations matching `WATCHED_MUTATIONS`.

| ID | Requirement | Notes |
|---|---|---|
| REQ-029 | The tool SHALL fail any field in an answer from a watched REST endpoint that is neither in the API snapshot nor in `API_EXTRA_FIELDS`. | The snapshot is built from GitHub's published REST API description |
| REQ-030 | The daily check SHALL fail when GitHub's published REST API description differs from the API snapshot in any watched endpoint or field. | |
| REQ-031 | The daily check SHALL fail when GitHub's published GraphQL schema differs from the GraphQL snapshot in any watched type's fields or watched mutation's input fields. | |
| REQ-032 | The tool SHALL rebuild the REST and GraphQL snapshots from GitHub's published REST API description and GraphQL schema on request. | |

### 2.5 Policy
*As the owner, I want my values in one plain file that the tool checks strictly, so that nothing takes effect that I haven't seen.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-033 | Every run but `--check-api` and `--update-api-snapshot` SHALL refuse to start, naming each offending key, when the policy is missing or isn't valid TOML, lacks a key the tool uses, has a key it doesn't use, or has a value of the wrong type. | A new setting needs its key added from the example before the next run |
| REQ-034 | `policy.example.toml` SHALL hold every key the tool uses, and pass REQ-033. | |
| REQ-035 | `policy.example.toml` SHALL leave every allowlist empty except for the `{owner}` and `{me}` placeholders, leave every per-repo override empty, skip neither forks nor archived repos, leave `allow_ci_apply` false, and set `check_preferences` to true. | Nothing of the owner's is published; the placeholders stand for the repo's owner and the tool's user (e.g. `{owner}/*` allows that account's own actions) |

## 3. Non-functional requirements

### 3.1 Security
| ID | Requirement | Notes |
|---|---|---|
| REQ-036 | The tool SHALL send tokens only to `https://api.github.com`, including after a redirect. | |
| REQ-037 | Outside `--ci`, the tool SHALL take a token only from a hidden terminal prompt. | |
| REQ-038 | Outside `--ci`, a run that needs a token SHALL refuse to start unless standard input is a terminal. | |
| REQ-039 | The tool SHALL NOT log any token. | |
| REQ-040 | The tool SHALL NOT write any token to disk. | |
| REQ-041 | The tool SHALL NOT send a request body with a top-level `private`, `visibility` or `archived` key. | Visibility is changed by hand only |
| REQ-042 | Without `--apply`, the tool SHALL send GraphQL queries only, never mutations. | Checks stay read-only |
| REQ-043 | The report and the run summary SHALL show text from GitHub literally, never as HTML, Markdown or script. | Text from GitHub can come from other people; as markup it could run script or fake a pass |

### 3.2 Privacy
| ID | Requirement | Notes |
|---|---|---|
| REQ-044 | The tool SHALL write the report only to `report.html` in the current directory, and SHALL NOT send it anywhere. | Gitignored |
| REQ-045 | With `--ci`, the tool SHALL refuse to start unless it confirms that the repo running it (`GITHUB_REPOSITORY`) isn't public. | Fails closed: a public repo's run logs and the report artifact are public |

### 3.3 Logging
None. Output is the checklist itself, through the `github_settings` logger.

### 3.4 Reliability
None beyond REQ-017 and REQ-021.

### 3.5 Performance
None. A run takes a few minutes of API calls.

### 3.6 Compatibility
None. Python 3.14 standard library, GitHub REST API version `2022-11-28`.

### 3.7 Operations
Daily through `action.yml`, called from a scheduled workflow in a private repo; by hand on each new repo, to apply, and monthly for the account.
