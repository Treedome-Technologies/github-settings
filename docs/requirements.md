# Requirements

Keywords: **SHALL** (mandatory), **SHALL NOT** (prohibited), **SHOULD** / **SHOULD NOT** (recommended / discouraged), and **MAY** (optional), as in RFC 2119 and RFC 8174. They're normative only in uppercase.

Each row holds one requirement with one keyword, so it can be tested on its own. Keep two in one row only when they're directly related and splitting them would add nothing, such as a SHALL and the SHALL NOT that closes its loophole. IDs run in reading order. Until the first release, renumber them to keep that order and update every citation; from the first release on they're permanent: never reuse or renumber them, and mark a dropped requirement "Removed" instead of deleting its row.

## 1. Scope
- **Purpose:** keep every GitHub setting of one account, the orgs it administers, and their repos at a known secure value.
- **Users:** the account owner, at a terminal; a daily workflow that checks, read-only unless the policy allows it to apply.
- **Policy:** the TOML file holding every wanted value and allowlist: the file given with `--policy PATH`, else `policy.toml` in the current directory.
- **Example policy:** the policy the repo ships with generic values (`policy.example.toml`).
- **Settings inventory:** the list of every setting, with what the tool does with it and the plan it needs (`SETTINGS.md`).
- **Runs:** a *check run* changes nothing (the default). An *apply run* changes what differs from the policy: everywhere (`--apply`), or in a *single-repo apply run* only one repo (`--apply OWNER/REPO`). The *daily check* runs in a workflow with app tokens (`--ci`). The *API check* compares GitHub's published API with the tool's snapshots (`--check-api`), and the *snapshot update* rebuilds them (`--update-api-snapshot`).
- **Full run:** a check or apply run over everything: not the daily check, a single-repo apply run, the API check or the snapshot update.
- **Preferences:** settings that don't affect security or privacy. A setting that controls who can see something is a security or privacy setting; what the owner chooses to publish is a preference. The settings inventory marks each one.
- **Out of scope:** changing visibility, archiving, renaming, transferring or deleting anything; unattended changes unless the policy allows them; settings that neither GitHub's REST nor its GraphQL API can read (settings inventory → Not readable by any API).

## 2. Functional requirements

### 2.1 Coverage
*As the owner, I want one run to cover everything I own, so that nothing drifts unseen.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-001 | In a full run, the tool SHALL check the token user's account, every org that user administers, and every repo either one owns. | |
| REQ-002 | After accepting its arguments, the tool SHALL exit with a success status when no check fails, and with a failure status otherwise. | Exit status 0 and 1. A check that errors fails; a skipped check doesn't |
| REQ-003 | In every run except the daily check, the API check and the snapshot update, the tool SHALL print each setting the settings inventory lists as checked exactly once for each account, org and repo it covers that the setting applies to, except those REQ-007 leaves out. | Runs without `--ci`, `--check-api` or `--update-api-snapshot`. Under Managed, Reported or Preferences |
| REQ-004 | In a full run, the tool SHALL check every setting of the account, its orgs and their repos that GitHub's REST or GraphQL API can read, regardless of the owner's plan. | The settings inventory (`SETTINGS.md`) is the list; REQ-029 to REQ-031 catch settings GitHub adds |
| REQ-005 | When GitHub refuses to read or change a setting in a way known to mean the owner's plan lacks it, or answers in a way that shows the plan lacks it, the tool SHALL print a skip line naming the setting and the plan it needs, and SHALL NOT fail it. | A refusal counts only when its status and message match, exactly, one the tool lists for that endpoint as a plan limit (`PLAN_LIMITS`); GitHub answers plan limits with 402, 403, 404 or 405 depending on the endpoint, and a bare 404 counts only where GitHub answers a plan limit that way. Any other refusal fails (REQ-002). Answers that show the plan: an org on GitHub Free or Team (`plan.name` "free" or "team") for members viewing dependency insights, which needs Enterprise Cloud; an org whose Copilot seat management is "unconfigured" (`seat_management_setting`) for the Copilot policies, which need Copilot Business. GitHub still answers these two with values, but their settings pages don't exist on those plans. Copilot's `plan_type` reads "business" even with no subscription, so it can't tell (probe, 2026-12-07). Any other plan name is checked |
| REQ-006 | The settings inventory SHOULD list each setting no API can read in a section of its own, and the tool SHALL NOT print it. | |
| REQ-007 | When the policy turns preference checks off, the tool SHALL leave out every Preferences setting, printing one line per account, org and repo saying so. | `check_preferences = false`. Security and privacy settings are always checked |
| REQ-008 | The tool SHALL treat every repo alike, except where the policy gives a setting different values for public and private repos, for account and org repos, or for a named repo. | Forks and templates included |
| REQ-009 | For each list setting (people, keys, secrets, variables, apps, packages, gists), the tool SHALL fail every entry the policy doesn't allow. | |
| REQ-010 | Every wanted value SHALL come from the policy. | |
| REQ-011 | When the policy says to skip forks, or archived repos, the tool SHALL leave those repos out of the run, printing one line naming each. | `skip_forks`, `skip_archived` |
| REQ-012 | The tool SHALL NOT try to change an archived repo. | GitHub refuses; it's still checked unless skipped |

### 2.2 Check and apply
*As the owner, I want to check by default and change only on request, so that a run is safe to start.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-013 | Except in an apply run, the tool SHALL NOT change anything. | Without `--apply` |
| REQ-014 | In an apply run over everything, the tool SHALL change every setting an API can change that differs from the policy, in every account, org and repo the run covers. | `--apply` with no value |
| REQ-015 | In a single-repo apply run, the tool SHALL change only that repo. | `--apply OWNER/REPO` |
| REQ-016 | When asked to apply to a single repo, the tool SHALL refuse to start unless the repo is given as a valid owner and repo name. | `--apply OWNER/REPO`; bare `--apply` takes no value (REQ-014) |
| REQ-017 | In an apply run, the tool SHALL update a repo's existing ruleset of the same name instead of creating another. | |
| REQ-018 | For each org, an apply run SHALL create the code security configuration the policy names when the org lacks it, and SHALL change each of its fields that differs from the policy. | GitHub's global policy instead of per-repo settings. Malware alerts have no API field: turn them on by hand once after the tool creates the configuration |
| REQ-019 | An apply run SHALL keep that configuration enforced, the org's default for new repos, and attached to every org repo the run covers that isn't archived. | Attaching to a private repo on GitHub Free is refused as "Not purchased", a plan skip (REQ-005); a check run skips that repo the same way when the org's plan is Free and the configuration has paid features |
| REQ-020 | The tool SHALL check an org repo's security settings that the code security configuration sets through that configuration and its attachment, and SHALL NOT change them on the repo itself. | Personal repos have no configurations and keep their own settings |
| REQ-021 | When a request to GitHub fails, the tool SHALL fail only that check or step and carry on with the rest. | An HTTP error, a network error or timeout, or an answer that isn't JSON |
| REQ-022 | The tool SHALL use GitHub's GraphQL API only for settings the REST API can't read or change. | |

### 2.3 Daily check
*As the owner, I want drift found without remembering to run anything, so that a new or changed repo can't go unnoticed for long.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-023 | In the daily check, the tool SHALL check every owner and repo its app tokens can reach. | `--ci` |
| REQ-024 | The tool SHALL refuse to apply in the daily check unless the policy allows it. | `--ci --apply` needs `allow_ci_apply = true`. Not recommended: the CI then holds a credential that can change, and delete, every repo it reaches (README → Security) |
| REQ-025 | When applying in the daily check, the tool SHALL first print a warning that the run holds a write-capable credential. | |
| REQ-026 | In the daily check, the tool SHALL refuse to start unless its list of app tokens names at least one owner with its token, and holds nothing else. | `GITHUB_SETTINGS_TOKENS`: one `OWNER TOKEN` per line; blank lines are allowed |
| REQ-027 | In the daily check, the tool SHALL print skip lines naming the checks its app tokens can't read. | |
| REQ-028 | In the daily check, the tool SHALL add each owner's and repo's pass, fail and skip counts, and every failed line with its details, to the run's summary page. | The GitHub Actions job summary |

### 2.4 GitHub changes
*As the owner, I want to hear when GitHub adds or changes a setting, so that the checks don't fall behind.*

Watched (constants in the code, not the policy):
- **REST:** the answer fields of the `API_READS` endpoints, and the PUT, PATCH and DELETE endpoints under `WATCHED_PREFIXES` in every category except the data-only ones in `UNWATCHED_CATEGORIES`.
- **GraphQL:** the fields of `Repository`, `Organization` and `User`, the setting types they return (`WATCHED_TYPES`), and the input fields of the mutations matching `WATCHED_MUTATIONS`.

| ID | Requirement | Notes |
|---|---|---|
| REQ-029 | The tool SHALL fail any field in an answer from a watched REST endpoint that is neither in the API snapshot nor in the tool's list of known extra fields. | `API_EXTRA_FIELDS`. The snapshot is built from GitHub's published REST API description |
| REQ-030 | The daily check SHALL fail when GitHub's published REST API description differs from the API snapshot in any watched endpoint or field. | |
| REQ-031 | The daily check SHALL fail when GitHub's published GraphQL schema differs from the GraphQL snapshot in any watched type's fields or watched mutation's input fields. | |
| REQ-032 | The tool SHALL rebuild the REST and GraphQL snapshots from GitHub's published REST API description and GraphQL schema on request. | |

### 2.5 Policy
*As the owner, I want my values in one plain file that the tool checks strictly, so that nothing takes effect that I haven't seen.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-033 | Every run except the API check and the snapshot update SHALL refuse to start, naming each offending entry, when the policy is missing or isn't valid TOML, lacks an entry the tool uses, has an entry it doesn't use, or has a value of the wrong type. | A new setting needs its key added from the example before the next run |
| REQ-034 | The example policy SHALL hold every entry the tool uses, and pass REQ-033. | `policy.example.toml` |
| REQ-035 | The example policy SHALL leave every allowlist empty except for the placeholders for the repo's owner and the tool's user, leave every per-repo override empty, skip neither forks nor archived repos, keep applying in the daily check off, and keep preference checks on. | `{owner}` and `{me}` (e.g. `{owner}/*` allows that account's own actions); `allow_ci_apply = false`, `check_preferences = true`. Nothing of the owner's is published |

## 3. Non-functional requirements

### 3.1 Security
| ID | Requirement | Notes |
|---|---|---|
| REQ-036 | The tool SHALL send tokens only to GitHub's API, including after a redirect. | `https://api.github.com` |
| REQ-037 | Outside the daily check, the tool SHALL take a token only from a hidden terminal prompt. | |
| REQ-038 | Outside the daily check, a run that needs a token SHALL refuse to start unless it is run at a terminal. | Standard input must be a terminal |
| REQ-039 | The tool SHALL NOT log any token. | |
| REQ-040 | The tool SHALL NOT write any token to disk. | |
| REQ-041 | The tool SHALL NOT send any request that changes a repo's visibility or archives it. | No request body with a top-level `private`, `visibility` or `archived` key. Visibility is changed by hand only |
| REQ-042 | Except in an apply run, the tool SHALL send GraphQL queries only, never mutations. | Checks stay read-only |
| REQ-043 | The report and the run summary SHALL show text from GitHub literally, never as HTML, Markdown or script. | Text from GitHub can come from other people; as markup it could run script or fake a pass |

### 3.2 Privacy
| ID | Requirement | Notes |
|---|---|---|
| REQ-044 | The tool SHALL write the report only to the current directory, and SHALL NOT send it anywhere. | `report.html`, gitignored |
| REQ-045 | In the daily check, the tool SHALL refuse to start unless it confirms that the repo running it isn't public. | `GITHUB_REPOSITORY`. Fails closed: a public repo's run logs and the report artifact are public |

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
