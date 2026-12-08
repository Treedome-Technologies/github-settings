# github-settings

Checks, and with `--apply` sets, every setting of your GitHub account, every organization you administer, and all their repos that GitHub's REST or GraphQL API can read, on any plan. [SETTINGS.md](SETTINGS.md) lists the settings no API can read, so you can check those by hand. A daily workflow checks repos and orgs read-only; you run it yourself on every new repo, to apply, and monthly for the account settings.

## Install

Python 3.14, standard library only. Nothing to install.

## Use

```bash
./github-settings                      # check everything (read-only)
./github-settings --apply              # change what differs, then check the rest
./github-settings --apply OWNER/REPO   # apply to that one repo only
./github-settings --ci                 # CI only: check with read-only app tokens
./github-settings --policy PATH        # use PATH instead of ./policy.toml
./github-settings --check-api          # compare GitHub's API description with the snapshot
./github-settings --update-api-snapshot  # rebuild the snapshot from GitHub's API description
```

It reads the policy first (see below), then asks for the token (hidden) every run, keeps it only in memory, and refuses to start without a terminal, so AI sessions can't run it. It goes owner by owner: your account and its repos, then each org you administer (found through the API) and its repos. Forks and archived repos are covered like any repo, unless the policy skips them (one line each); an archived repo is only checked, never changed. Every line prints on every run, in three sections:

| Section | What it is |
|---|---|
| **Managed** | Applied with `--apply`, checked otherwise |
| **Reported** | Read and checked; fix by hand where it says so. People, keys, secrets, variables, apps, packages and gists must be on the policy's `allowed_*` lists (names only, never values) |
| **Preferences** | Settings that don't affect security or privacy, each with a right value; applied with `--apply` where the API can change them. `check_preferences = false` leaves them out, with one skip line per account, org and repo |

Marks: [✔] pass, [✘] fail (with what differs), [-] skipped (with why: the policy, the app tokens, or a feature your plan lacks). Lines follow GitHub's settings sidebar order. The run ends with a summary per owner and repo. It writes `report.html` in the current directory (gitignored here) and prints its path. It exits 1 when anything fails. Set `NO_COLOR=1` to turn colors off.

### Policy
Every wanted value, allowlist and switch lives in one TOML file: `policy.toml` in the current directory, or the file given with `--policy PATH`. The tool itself holds nothing of yours. Start from [policy.example.toml](policy.example.toml), which is also the schema: a policy must have exactly its keys, with values of the same types (an empty array there is an array of strings), or the run refuses to start and names every offending key. A key added to the example in an update must be added to your policy before the next run. `--check-api` and `--update-api-snapshot` need no policy.

- `[account]`, `[org]` and `[repo]` hold the values for your account, every org you administer and every repo, including the `allowed_*` lists.
- `[repo_for.LAYER]` changes part of `[repo]` for a kind of repo: `user`, `organization`, `public`, `private`, or a pair such as `user_public`. `[repos."OWNER/REPO"]` changes it for one repo (names ignore case), and `skip = true` leaves that repo out. Later wins: `[repo]`, owner type, visibility, the pair, then the repo's own table. A table here merges into the one it changes; anything else replaces it.
- `skip_forks` and `skip_archived` leave every fork or archived repo out. `repo.skip_checks` leaves named reported checks out for the repos it applies to, each with a skip line.
- `check_preferences` checks the settings that don't affect security or privacy; false leaves them out.
- `allow_ci_apply` lets `--ci --apply` change settings from CI. Leave it off (see Security).

Kept in the code are only facts about GitHub: the API endpoints and snapshot lists, how each endpoint answers when a plan lacks a feature, the GitHub Actions app ID, CodeQL's language names, the two ruleset names and package types. The security baseline is policy too, and the example holds the strict one: empty allowlists for webhooks, self-hosted runners, environments, autolinks, interaction limits, teams, blocked users, pending invites, org roles, private registries, custom properties, extra rulesets and classic branch protection; GitHub's default OIDC claim; rulesets active with no bypass actors; two-factor on and a private email; Pages over HTTPS. `repo.skip_checks` leaves named checks out for a repo whose acceptable values aren't known ahead, such as a shared workflow repo.

### GitHub API changes
[api_snapshot.json](src/github_settings/api_snapshot.json) is the API snapshot: the answer fields of the GETs that return settings (`API_READS` in `apicheck.py`), every PUT, PATCH and DELETE endpoint under repos, orgs and the account in every category but `UNWATCHED_CATEGORIES` (content and data, never settings, each with its reason), and the request-body fields of those PUTs and PATCHes. It's built from GitHub's published [REST API description](https://github.com/github/rest-api-description). [graphql_snapshot.json](src/github_settings/graphql_snapshot.json) is the GraphQL snapshot: the fields of the repository, organization and user objects and the other types the tool reads (`WATCHED_ROOT_TYPES` and `WATCHED_TYPES`), and the input fields of the mutations that change repo and org settings (`WATCHED_MUTATIONS`). It's built from GitHub's published [GraphQL schema](https://docs.github.com/public/fpt/schema.docs.graphql). Every run fails a field in a GitHub REST answer that the snapshot doesn't know, under **GitHub API**. `--check-api` downloads the description and the schema (no token) and fails every endpoint, answer field, request-body field, GraphQL type, field, mutation and input field added or gone. After handling a change (a new setting goes in the code, SETTINGS.md and policy.example.toml), run `--update-api-snapshot`, which rebuilds both, and commit them. A field GitHub sends but its description lacks goes in `API_EXTRA_FIELDS`. Neither option needs a token or a terminal.

Every setting, its category and what it does: [SETTINGS.md](SETTINGS.md). Every wanted value: your policy file.

### Daily check
[action.yml](action.yml) is the daily check as an action: `--ci` with read-only app tokens, then `--check-api` even when the check fails, with the report kept as the run's `report.html` artifact (90 days). It covers every repo and org setting, but no account settings, packages, merge settings or ruleset bypass lists (an app can't read them read-only; the terminal run checks them). The run page lists every [✘] line, and a failing run notifies whoever last changed the workflow's cron line, by web or email as set under Settings → Notifications → System → Actions.

Run it from a **private** repo of your own that holds your `policy.toml`, with this tool as a git submodule pinned to a commit you've reviewed (Dependabot's `gitsubmodule` updates bump it). `--ci` refuses to start unless it confirms that the repo running it (`GITHUB_REPOSITORY`, which Actions sets) isn't public, since a public repo's run logs and artifacts are public: one of its app tokens must belong to that repo's owner and read it as private. A scheduled workflow there, with one token step per account or org:

```yaml
on:
  schedule:
    - cron: "23 7 * * *"
  workflow_dispatch:
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>
        with:
          submodules: true
          persist-credentials: false
      - id: me
        uses: actions/create-github-app-token@<sha>
        with:
          client-id: ${{ vars.SETTINGS_APP_CLIENT_ID }}
          private-key: ${{ secrets.SETTINGS_APP_PRIVATE_KEY }}
          owner: YOUR-LOGIN
      - uses: ./github-settings   # the submodule's path
        with:
          tokens: |-
            YOUR-LOGIN ${{ steps.me.outputs.token }}
```

## Permissions

| What | Credential | Access |
|---|---|---|
| Repo and org settings, rulesets, workflow files, secret and variable names, org budgets, your public org membership | Classic PAT, typed at the prompt | **`repo`** and **`admin:org`**: write-capable; `--apply` needs them, and checking reads through them. Who can create issues, the Sponsor button and Discussions go through GitHub's GraphQL API with the same token (`repo`), since REST can't change them |
| Org webhooks | same PAT | `admin:org_hook`: write-capable, only read |
| Account: email privacy, 2FA, profile, blocked users | same PAT | **`user`**: write-capable, only read. Reading blocked users needs the whole scope |
| Account keys: SSH, signing, GPG | same PAT | `read:public_key`, `read:ssh_signing_key`, `read:gpg_key` only: read-only |
| Packages (account and orgs) | same PAT | `write:packages` → `read:packages` only: read-only |
| Gists, public and secret | same PAT | **`gist`**: write-capable, only read |
| Account Codespaces secrets | same PAT | **`codespace`**: write-capable, only read |
| Daily check: every repo and org setting above (org budgets through Administration, your public membership through Members), plus the org's fine-grained token lists | Two private GitHub Apps, one per account (a private app installs only on its owner) | Read-only permissions listed below; each run mints 1-hour installation tokens. Can't read account settings, packages, repo and org Codespaces secrets, merge settings or ruleset bypass lists (GitHub shows the last three only with write access), custom property apps (admin access only), Actions policies, org rulesets, the pull request creation cap and its bypass list, Code quality, repo custom secret patterns (GitHub lets an app read these only with write access), the org's announcement banner, verified and approved domains, IP allow lists or email notification restriction (no app permission covers these) |

Create the PAT at **Settings → Developer settings → Personal access tokens → Tokens (classic)**, with an expiry, keep it in a password manager, and tick only the boxes above. The everyday `gh` login is never read.

### The apps
Create two apps: one under your account (**Settings → Developer settings → GitHub Apps → New GitHub App**) and one under the org (**org Settings → Developer settings → GitHub Apps**). For each:
- **Homepage URL:** this repo. **Webhook:** untick *Active*. **Where can this GitHub App be installed?** *Only on this account*.
- **Repository permissions, all Read-only:** Actions, Administration, Agent secrets, Agent variables, Code scanning alerts, Contents, Copilot agent settings, Custom properties, Dependabot secrets, Environments, Metadata, Pages, Secret scanning alerts, Secrets, Variables, Webhooks.
- **Organization permissions, all Read-only** (org app only): Administration, Agent secrets, Agent variables, Blocking users, Copilot Spaces, Copilot agent settings, Copilot content exclusion, Custom organization roles, Custom properties, GitHub Copilot Business, Issue Fields, Issue Types, Members, Network configurations, Organization dependabot secrets, Organization codespaces secrets, Organization private registries, Personal access tokens, Personal access token requests, Secrets, Self-hosted runners, Variables, Webhooks.
- **Account permissions:** none.
- Generate a private key, then **Install App** on its account with **All repositories**.

In the repo that runs the daily check, under **Settings → Secrets and variables → Actions**, add each app's Client ID as a variable and each `.pem` file's contents as a secret, under the names your workflow uses, and allowlist those names for that repo in your policy. Then delete the `.pem` files, or keep them in a password manager. No app has write access: changes stay at your terminal with `--apply`.

## Guarantees

- Never changes visibility: requests with a top-level `private`, `visibility` or `archived` key (for GraphQL, in its variables or their `input`) are refused before they're sent.
- A check can't change anything: without `--apply`, every request but a GET or one of the tool's own GraphQL queries is refused before it's sent. A GET never has a body or goes to GraphQL.
- Sends GraphQL only its own fixed documents, matched exactly: read-only queries for the settings REST can't read (a repo's issue creation policy and Sponsor button, merge queue and social preview; an org's domains, IP allow lists, notification restriction, SAML and announcement banner; your pronouns and status, pinned items and saved replies), and with `--apply` the `updateRepository` mutation, whose input may hold only the repo's ID and the three settings REST can't change.
- Never renames, transfers or deletes: a repo's PATCH with `name`, a DELETE of a repo or org itself (also through the `/repositories/{id}` and `/organizations/{id}` aliases), and any request to GitHub's transfer endpoint (`/repos/{owner}/{repo}/transfer`) are refused before they're sent.
- Sends only GET, POST, PUT, PATCH and DELETE; any other method is refused.
- The CI run never runs in a public repo: `--ci` reads the repo in `GITHUB_REPOSITORY` before any check and refuses to start unless it's private, failing closed when the variable is unset or malformed, no token's owner matches, or the read fails.
- By default the CI run can't change anything: `--ci --apply` refuses to start unless the policy sets `allow_ci_apply`, and the apps above are read-only.
- Sends the token only to `https://api.github.com`: a path that could change the host is refused.
- Safe to re-run: every write is idempotent; rulesets and the code security configuration are matched by name and org budgets by product, and updated in place; a repo is attached to the configuration only when it isn't already.
- A failed step is logged and the run carries on, then exits 1.

## Security

Keep `allow_ci_apply` off and apply from your terminal. Turning it on means:

- **CI holds a write-capable credential.** To apply, the apps need write permissions, and an app with Administration: write can change, and delete, every repo it's installed on. Anyone who gets a token from that run gets that power for its hour.
- **On GitHub Free, the key is a plain secret.** Private repos have no environments there, so the app's private key is a repository secret that any workflow on any branch of that repo can read: anyone who can push a branch there can read it.
- **The private key is the app.** Whoever holds it can mint installation tokens with all of the app's permissions, on every account it's installed on, until you revoke the key.
- The run prints a warning first, but that changes none of the above.

Safer: apply from the terminal (the default), or keep the key in an environment with a required reviewer, so each write run waits for your approval (environments need a public repo or a paid plan).

## Develop

See [AGENTS.md](AGENTS.md).

## License

[MIT](LICENSE).
