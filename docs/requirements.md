# Requirements

Keywords: **SHALL** (mandatory), **SHALL NOT** (prohibited), **SHOULD** / **SHOULD NOT** (recommended / discouraged), and **MAY** (optional), as in RFC 2119 and RFC 8174. They're normative only in uppercase.

Each row holds one requirement with one keyword, so it can be tested on its own. Keep two in one row only when they're directly related and splitting them would add nothing, such as a SHALL and the SHALL NOT that closes its loophole. IDs run in reading order. Until the first release, renumber them to keep that order and update every citation; from the first release on they're permanent: never reuse or renumber them, and mark a dropped requirement "Removed" instead of deleting its row. A requirement that makes an exception to another starts its notes with "An exception to REQ-x."

## 1. Scope
- **Purpose:** keep every GitHub setting of one account, the orgs it administers, and their repos at a known secure value.
- **Users:** the account owner, at a terminal; a daily workflow that checks, read-only unless the policy allows it to apply.
- **Policy:** the TOML file holding every wanted value and allowlist: the file given with `--policy PATH`, else `policy.toml` in the current directory.
- **Example policy:** the policy the repo ships with generic values (`policy.example.toml`).
- **Settings inventory:** the list of every setting, with what the tool does with it and the plan it needs (`SETTINGS.md`).
- **Runs:** a *check run* changes nothing (the default). An *apply run* changes what differs from the policy: everywhere (`--apply`), or in a *single-repo apply run* only one repo (`--apply OWNER/REPO`). The *daily check* runs in a workflow with app tokens (`--ci`). The *API check* compares GitHub's published API descriptions with what the tool knows of them (`--check-api`), and the *API update* records them anew (`--update-api-snapshot`).
- **Full run:** a check or apply run over everything: not the daily check, a single-repo apply run, the API check or the API update.
- **Preferences:** settings that don't affect security or privacy. A setting that controls who can see something is a security or privacy setting; what the owner chooses to publish is a preference. The settings inventory marks each one.
- **Out of scope:** changing visibility, archiving, renaming, transferring or deleting anything; unattended changes unless the policy allows them; settings that neither GitHub's REST nor its GraphQL API can read (settings inventory → Not readable by any API).

## 2. Functional requirements

### 2.1 Coverage
*As the owner, I want one run to cover everything I own, so that nothing drifts unseen.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-001 | In a full run, the tool SHALL check every setting GitHub's APIs can read, whatever the owner's plan, of the token user's account, every org that user administers, and every repo either one owns. | The settings inventory (`SETTINGS.md`) lists what GitHub's REST and GraphQL APIs can read; REQ-026 and REQ-027 catch settings GitHub adds |
| REQ-002 | After accepting its arguments, the tool SHALL exit with a success status when no check fails, and with a failure status otherwise. | Exit status 0 and 1. A check that errors fails; a skipped check doesn't |
| REQ-003 | In every run except the daily check, the API check and the API update, the tool SHALL print each setting the settings inventory lists as checked exactly once for each account, org and repo it covers that the setting applies to, except those REQ-006 leaves out. | Runs without `--ci`, `--check-api` or `--update-api-snapshot`. Under Managed, Reported or Preferences |
| REQ-004 | When GitHub refuses to read or change a setting in a way known to mean the owner's plan lacks it, or answers in a way that shows the plan lacks it, the tool SHALL print a skip line naming the setting and the plan it needs, and SHALL NOT fail it. | An exception to REQ-020. A refusal counts only when its status and message match, exactly, one the tool lists for that endpoint as a plan limit (`PLAN_LIMITS`); GitHub answers plan limits with 402, 403, 404 or 405 depending on the endpoint, and a bare 404 counts only where GitHub answers a plan limit that way. Any other refusal fails (REQ-002). Answers that show the plan: an org on GitHub Free or Team (`plan.name` "free" or "team") for members viewing dependency insights, which needs Enterprise Cloud; an org whose Copilot seat management is "unconfigured" (`seat_management_setting`) for the Copilot policies, which need Copilot Business. GitHub still answers these two with values, but their settings pages don't exist on those plans. Copilot's `plan_type` reads "business" even with no subscription, so it can't tell. Any other plan name is checked |
| REQ-005 | The settings inventory SHOULD list each setting no API can read in a section of its own, and the tool SHALL NOT print it. | |
| REQ-006 | When the policy turns preference checks off, the tool SHALL leave out every Preferences setting, printing one line per account, org and repo saying so. | `check_preferences = false`. Security and privacy settings are always checked |
| REQ-007 | The tool SHALL treat every repo alike, except where the policy gives a setting different values for public and private repos, for account and org repos, or for a named repo. | Forks and templates included |
| REQ-008 | For each list setting (people, keys, secrets, variables, apps, packages, gists), the tool SHALL fail every entry the policy doesn't allow. | |
| REQ-009 | The tool SHALL take the value it wants for each GitHub setting, and each allowlist, from the policy, never from its own code. | The code keeps only facts about GitHub (architecture.md → Code or policy) |
| REQ-010 | When the policy says to skip forks, or archived repos, the tool SHALL leave those repos out of the run, printing one line naming each. | `skip_forks`, `skip_archived` |
| REQ-011 | The tool SHALL NOT try to change an archived repo. | GitHub refuses; it's still checked unless skipped |

### 2.2 Check and apply
*As the owner, I want to check by default and change only on request, so that a run is safe to start.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-012 | Except in an apply run, the tool SHALL NOT change anything. | Without `--apply`: no REST writes and no GraphQL mutations |
| REQ-013 | In an apply run over everything, the tool SHALL change every setting an API can change that differs from the policy, in every account, org and repo the run covers. | `--apply` with no value |
| REQ-014 | In a single-repo apply run, the tool SHALL change only that repo. | `--apply OWNER/REPO` |
| REQ-015 | When asked to apply to a single repo, the tool SHALL refuse to start unless the repo is given as a valid owner and repo name. | `--apply OWNER/REPO`; bare `--apply` takes no value (REQ-013) |
| REQ-016 | In an apply run, the tool SHALL update a repo's existing ruleset of the same name instead of creating another. | |
| REQ-017 | For each org, an apply run SHALL create the code security configuration the policy names when the org lacks it, and SHALL change each of its fields that differs from the policy. | GitHub's global policy instead of per-repo settings. Malware alerts have no API field: turn them on by hand once after the tool creates the configuration |
| REQ-018 | An apply run SHALL keep that configuration enforced, the org's default for new repos, and attached to every org repo the run covers that isn't archived. | Attaching to a private repo on GitHub Free is refused as "Not purchased", a plan skip (REQ-004); a check run skips that repo the same way when the org's plan is Free and the configuration has paid features |
| REQ-019 | The tool SHALL check an org repo's security settings that the code security configuration sets through that configuration and its attachment, and SHALL NOT change them on the repo itself. | Personal repos have no configurations and keep their own settings |
| REQ-020 | When a request to GitHub fails, the tool SHALL fail only that check or step and carry on with the rest, unless another requirement says otherwise. | An HTTP error, a network error or timeout, or an answer that isn't JSON |
| REQ-021 | When an org has turned off a feature whose secrets or variables lists GitHub then won't read, the tool SHALL leave those lists out of their checks, say so on each line affected, and check the lines' other lists as usual. | An exception to REQ-020. Agents: off when `copilot_cloud_agent_repos` is "none", and its lists aren't requested. Codespaces: off for private repos when GitHub answers 404 on the org's or an org repo's Codespaces secrets list, because the API has no read for that setting. Any other 404 fails, including on a personal account. REQ-033's scope check rules out a missing scope as the cause |

### 2.3 Daily check
*As the owner, I want drift found without remembering to run anything, so that a new or changed repo can't go unnoticed for long.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-022 | In the daily check, the tool SHALL check every owner and repo its app tokens can reach, printing a skip line for each check they can't read. | An exception to REQ-020. `--ci` |
| REQ-023 | The tool SHALL NOT apply in the daily check unless the policy allows it, and SHALL print a warning first when it does. | `--ci --apply` needs `allow_ci_apply = true`; the warning says the run holds a write-capable credential. Not recommended: the CI then holds a credential that can change, and delete, every repo it reaches (README → Security) |
| REQ-024 | In the daily check, the tool SHALL refuse to start unless its list of app tokens names at least one owner with its token, holds nothing else, and every token is a GitHub App installation token. | `GITHUB_SETTINGS_TOKENS`: one `OWNER TOKEN` per line; blank lines are allowed. A token counts as an installation token when GitHub answers its installation's repo list (`GET /installation/repositories`), checked before any other request; a personal token is refused naming its owner's line. A personal token in CI would be a long-lived credential acting as its owner (README → Security) |
| REQ-025 | In the daily check, the tool SHALL add each owner's and repo's pass, fail and skip counts, and every failed line with its details, to the run's summary page. | The GitHub Actions job summary |

### 2.4 GitHub changes
*As the owner, I want to hear when GitHub adds or changes a setting, so that the checks don't fall behind.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-026 | The tool SHALL fail any field it doesn't know in GitHub's answer to a watched read. | Watched reads are the `API_READS` endpoints; known fields are those in the REST snapshot, built from GitHub's published REST API description, or in `API_EXTRA_FIELDS` |
| REQ-027 | The daily check SHALL fail when GitHub's published description of its REST or GraphQL API differs from what the tool knows of it in anything the tool watches. | Compared with the REST and GraphQL snapshots, including whether each watched read is available to GitHub Apps (`enabledForGitHubApps`); what's watched is in architecture.md → Design decisions → Snapshots |
| REQ-028 | On request, the tool SHALL update what it knows of GitHub's REST and GraphQL APIs from GitHub's published descriptions. | The API update (`--update-api-snapshot`) rebuilds both snapshots |

### 2.5 Policy
*As the owner, I want my values in one plain file that the tool checks strictly, so that nothing takes effect that I haven't seen.*

| ID | Requirement | Notes |
|---|---|---|
| REQ-029 | Every run except the API check and the API update SHALL refuse to start, naming each offending entry, when the policy is missing or can't be read, lacks an entry the tool uses, has an entry it doesn't use, or has a value of the wrong type. | Not valid TOML can't be read. A new setting needs its key added from the example before the next run |
| REQ-030 | The example policy SHALL hold every entry the tool uses, and pass REQ-029. | `policy.example.toml` |
| REQ-031 | The example policy SHOULD leave every allowlist empty except for the placeholders for the repo's owner and the tool's user, leave every per-repo override empty, skip neither forks nor archived repos, keep applying in the daily check off, and keep preference checks on. | `{owner}` and `{me}` (e.g. `{owner}/*` allows that account's own actions); `allow_ci_apply = false`, `check_preferences = true`. Nothing of the owner's is published |

## 3. Non-functional requirements

### 3.1 Security
| ID | Requirement | Notes |
|---|---|---|
| REQ-032 | The tool SHALL send tokens only to GitHub's API, including after a redirect. | `https://api.github.com` |
| REQ-033 | Outside the daily check, the tool SHALL take a token only from a hidden prompt, SHALL refuse to start a run that needs one unless it's run at a terminal, and SHALL refuse to start when the token lacks a scope the tool needs, naming each. | Standard input must be a terminal. Scopes from GitHub's `X-OAuth-Scopes` answer header, read on the first request; needed: `repo`, `admin:org`, `admin:org_hook`, `user`, `read:public_key`, `read:ssh_signing_key`, `read:gpg_key`, `read:packages`, `gist`, `codespace` (README → token table), each also met by its parent scope (e.g. `write:packages` for `read:packages`). A token without the header (not a classic token) is refused |
| REQ-034 | The tool SHALL NOT log any token or write one to disk. | |
| REQ-035 | The tool SHALL NOT send any request that changes a repo's visibility or archives it. | No request body with a top-level `private`, `visibility` or `archived` key. Visibility is changed by hand only |
| REQ-036 | The report and the run summary SHALL show text from GitHub literally, never as HTML, Markdown or script. | Text from GitHub can come from other people; as markup it could run script or fake a pass |

### 3.2 Privacy
| ID | Requirement | Notes |
|---|---|---|
| REQ-037 | The tool SHALL write the report only to the current directory, and SHALL NOT send it anywhere. | `report.html`, gitignored |
| REQ-038 | In the daily check, the tool SHALL refuse to start unless it confirms that the repo running it isn't public. | `GITHUB_REPOSITORY`. Fails closed: a public repo's run logs and the report artifact are public |

### 3.3 Logging
None. Output is the checklist itself, through the `github_settings` logger.

### 3.4 Reliability
None beyond REQ-016 and REQ-020.

### 3.5 Performance
None. A run takes a few minutes of API calls.

### 3.6 Compatibility
None. Python 3.14 standard library, GitHub REST API version `2022-11-28`.

### 3.7 Operations
Daily through `action.yml`, called from a scheduled workflow in a private repo; by hand on each new repo, to apply, and monthly for the account.
