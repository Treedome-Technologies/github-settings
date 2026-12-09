# Settings inventory

Every setting of a GitHub account, the organizations it administers and their repos that GitHub's REST or GraphQL API can read, on any plan, and what it does. The wanted values, and the owner's reasons for them, live in the policy (see the README). Every row prints on every run under its category:

- **managed**: a security or privacy setting the tool applies with `--apply` and checks otherwise.
- **reported**: a security or privacy setting the tool reads and passes or fails. A setting the API can read but not change says where to fix it by hand. Lists of people, secrets, variables, apps, packages, gists and keys fail on any name missing from the policy's `allowed_*` lists.
- **preference**: a setting that doesn't affect security or privacy (what you choose to publish, not who can see it). It's checked like the others, and applied with `--apply` where the API can change it. A policy with `check_preferences = false` leaves every preference row out, with one skip line per account, org and repo.

The "Setting" column is the text the tool prints. `tests/test_github_settings.py` fails if this table and the tool disagree. The "Plan" column says what a setting needs beyond GitHub Free. Where the plan lacks it, GitHub refuses the read or change and the tool prints a skip line instead of failing (REQ-004).

Built from GitHub's REST API description, its GraphQL schema, a read-only probe of a Free account and org, and a walk of every settings page. A new field or write endpoint in GitHub's REST API, or a change to a watched GraphQL type, fails the daily check until it's handled here and in the API snapshots (see the README). Settings no API can read are in their own section at the end; the tool doesn't print them.

Applies to: every repo of that kind, forks and archived repos included (archived repos are only checked); `repo.skip_checks` can leave a reported check or preference out for a repo, with a skip line. The "only allowed_…" lists are empty in the example, so anything found fails. Wanted values in backticks are policy keys.

| Area | Setting | Category | Applies to | What it does | Plan |
|---|---|---|---|---|---|
| Repo | merge, branch and feature settings | managed | all repos | Merge methods and squash commit message, head-branch deletion, the update-branch button, auto-merge, issues, wiki, projects and web sign-off (`repo.settings`); personal repos also get secret scanning and push protection (`repo.security_and_analysis`), which find and block leaked passwords and keys. Org repos get those from the code security configuration. | Free; private repos: auto-merge and wiki need Pro or Team, secret scanning needs Secret Protection |
| Repo | who can open pull requests | managed | personal public | Whether pull requests are on and who can open them (`repo.pull_requests`), for example only collaborators. | Free |
| Repo | who can create issues | managed | public repos | Who can open an issue: anyone, or collaborators only (`repo.issue_creation_policy`). Set through GraphQL (the REST API can't read or change it). | Free |
| Repo | Sponsor button | managed | all repos | Whether the repo shows a Sponsor button (`repo.sponsor_button`). Set through GraphQL (the REST API can't read or change it). | Free |
| Repo | Discussions | managed | all repos | Whether the repo has a Discussions forum tab (`repo.discussions`). Read through REST; set through GraphQL (REST can't change it). | Free |
| Repo | release immutability | managed | personal repos | Whether a published release's files and tag can be changed afterward (`repo.release_immutability`). Org repos get it from the org, which GitHub then won't let a repo override. | Free |
| Repo | Actions permissions | managed | personal repos, org public | Whether Actions run, which actions may run (any, or an allowlist) and whether each must be pinned to a full commit SHA (`repo.actions`). An org's private repos follow the org. | Free; private repos: an allowlist needs Pro or Team |
| Repo | allowed action sources | managed | all repos | The allowlist behind an Actions policy of "selected": GitHub-owned actions, Marketplace verified creators, and name patterns such as the owner's own (`repo.allowed_action_sources`); a skip line when the policy isn't "selected". | Free; private repos: Pro or Team |
| Repo | Actions policies: only allowed_actions_policies | reported | all repos | Rules that let workflows run on triggers GitHub otherwise restricts, such as `pull_request_target`. | Free |
| Repo | Actions logs and artifacts retention | managed | all repos | How many days workflow logs and artifacts are kept (`repo.retention_days`). | Free |
| Repo | Actions cache retention and storage limits | preference | all repos | How long the Actions cache keeps entries and how much it may hold (`repo.actions_cache`). | a payment method |
| Repo | fork PR workflow approval | managed | public repos | Which outside contributors' pull request workflows wait for approval before running (`repo.fork_pr_approval`). | Free |
| Repo | fork PR workflows in private repos | managed | personal private | Whether pull requests from forks of a private repo run workflows, and with a write token or secrets (`repo.fork_pr_private`). | Free |
| Repo | Actions token permissions | managed | all repos | The default permissions of the workflow token, and whether workflows can approve pull requests (`repo.workflow_permissions`). | Free |
| Repo | code security configuration | managed | org repos | Whether the repo is attached to the org's code security configuration (`org.code_security_configuration`), which sets its Dependabot, secret scanning, CodeQL and private vulnerability reporting. | Free; private repos: the configuration's paid features need Secret Protection or Code Security |
| Repo | private vulnerability reporting | managed | personal public | A private 'report a security bug' button for outsiders (`repo.private_vulnerability_reporting`). | Free |
| Repo | Dependabot alerts | managed | personal repos | Alerts for dependencies with known vulnerabilities, with the dependency graph (`repo.dependabot_alerts`). | Free |
| Repo | Dependabot security updates | managed | personal repos | Pull requests that bump vulnerable dependencies to fixed versions (`repo.dependabot_security_updates`). | Free |
| Repo | Dependabot runner | managed | all repos | Whether Dependabot jobs run on GitHub-hosted or self-hosted runners (`repo.dependabot_runner`). | Free |
| Repo | CodeQL default setup | managed | personal repos | GitHub's code scanner on every push and pull request (`repo.codeql_setup`). Languages come from the repo's code (plus actions), because default setup adds new languages on its own but keeps scanning removed ones, which then fail. | Free; private repos: Code Security |
| Repo | AI Scan | managed | public repos | GitHub's AI scan of the repo's code for vulnerabilities, which uses AI credits (`repo.ai_scan`). | Free on public repos |
| Repo | custom secret patterns: only allowed_secret_patterns | reported | all repos | Secret scanning patterns of your own. | Secret Protection |
| Repo | Copilot code review data access | managed | all repos | Whether Copilot code review may use MCP servers and other repos' code as context (`repo.copilot_review_access`). | Free |
| Repo | Copilot code review settings | preference | all repos | Copilot code review's severity filter and whether it follows custom instructions (`repo.copilot_review_preferences`). | Free |
| Repo | Copilot cloud agent configuration (change by hand: Settings → Copilot → Cloud agent) | reported | all repos | The coding agent's workflow approval, firewall and allowlists, automations, write-access triggers, whether it has an MCP configuration, and its enabled tools (`repo.copilot_cloud_agent`). | Free |
| Repo | Code quality | preference | org repos | GitHub's code quality checks, which cost Actions minutes (`repo.code_quality`). | Free |
| Repo | ruleset on default branch | managed | all repos | The default branch's ruleset: the rules in `repo.branch_rules`, a pull request rule (`repo.pull_request_rule`, `repo.required_approvals`), required status checks reported by GitHub Actions (`repo.required_checks` plus the repo's own jobs from `repo.ci_workflow`'s latest run), the code scanning gate (`repo.code_scanning_gate`), and the enforcement and bypass actors in `repo.ruleset_enforcement` and `repo.ruleset_bypass_actors`. | Free; private repos: Pro or Team |
| Repo | ruleset on tags | managed | all repos | The tags' ruleset, with the rules in `repo.tag_rules`, such as no deleting or moving a tag, and the same enforcement and bypass actors. | Free; private repos: Pro or Team |
| Repo | merge queue | reported | org repos | Whether the default branch has a merge queue (`repo.merge_queue`). Read through GraphQL. | Team |
| Repo | default branch name (rename by hand: Settings → General) | reported | all repos | The default branch's name (`repo.default_branch`). | Free |
| Repo | private forks (Settings → General) | reported | org private | Whether members can fork the private repo (`repo.allow_private_forks`). | Free |
| Repo | who can open pull requests (Settings → General → Features) | reported | org private, org public, personal private | Whether pull requests are on and who can open them (`repo.pull_requests`), where the tool doesn't apply it. | Free |
| Repo | pull request creation cap | managed | public repos | The most open pull requests someone without write access may have at once, an anti-spam limit (`repo.pr_creation_cap`). | Free on public repos |
| Repo | pull request cap bypass: only allowed_pr_cap_bypass | reported | public repos | Users exempt from the pull request creation cap. | Free on public repos |
| Repo | collaborators and invites: only allowed_collaborators | reported | all repos | People with direct access, or invited, besides the owner (and org members). | Free |
| Repo | teams with access: only allowed_teams | reported | org repos | Teams granted access to the repo. | Free |
| Repo | temporary interaction limits: only allowed_interaction_limits | reported | public repos | A temporary limit on who can comment or open issues and pull requests, an emergency switch against spam. | Free |
| Repo | classic branch protection: only allowed_classic_protection | reported | all repos | Old-style branch protection rules, which stack with the rulesets (the stricter wins). | Free; private repos: Pro or Team |
| Repo | rulesets: only the two managed ones and allowed_rulesets | reported | all repos | Rulesets besides the tool's two, which would add rules of their own. | Free; private repos: Pro or Team |
| Repo | rulesets requesting Copilot code review: only allowed_copilot_review_rulesets | reported | all repos | Rulesets that start a Copilot review on every pull request. | Free; private repos: Pro or Team |
| Repo | workflows call only shared workflows and allowed_workflow_actions; ci_workflow calls ci_calls | reported | all repos | Every `uses:` in the repo's workflows: reusable workflows only from the owner's or your `repo.shared_workflows_repo` at `repo.shared_workflows_ref`, or an allowed action; and `repo.ci_workflow` calls `repo.ci_calls`, when set. | Free |
| Repo | workflow access from other repos (Settings → Actions → General → Access) | reported | private repos | Whether other repos can call this private repo's workflows and actions (`repo.workflow_access`). | Free |
| Repo | self-hosted runners: only allowed_runners | reported | all repos | Runners on your own machines, which would run pull request code there. | Free |
| Repo | OIDC subject claim (Settings → Actions → OIDC) | reported | all repos | GitHub's default subject claim or a custom template, which changes what cloud providers trust a workflow as (`repo.oidc_default_subject`), and whether the claim uses immutable IDs that survive a rename (`repo.oidc_immutable_subject`). | Free |
| Repo | webhooks: only allowed_webhooks, each verifying TLS | reported | all repos | Webhooks, which send the repo's events to an outside website; one with TLS verification off (`insecure_ssl`) fails. | Free |
| Repo | environments: only allowed_environments | reported | all repos | Deployment environments, which hold deploy targets and their secrets. | Free; private repos: Pro or Team |
| Repo | environment branch policies and protection rules: only allowed_environment_rules | reported | all repos | Which branches may deploy to each environment, and the checks a deployment waits for. | Free; private repos: Pro or Team |
| Repo | Pages: HTTPS enforced if there's a site | reported | all repos | Whether a Pages website, if the repo has one, is served only over HTTPS (`repo.pages_https_enforced`). | Free; private repos: Pro or Team |
| Repo | deploy keys: only allowed_deploy_keys | reported | all repos | SSH keys that let one machine read or write the repo. | Free |
| Repo | repo secrets (Actions, Dependabot, Codespaces, Agents, environments): only allowed_secrets | reported | all repos | Secret names (never values) stored in the repo. In an org repo, an org's cloud agent being off, or a 404 on Codespaces secrets (Codespaces off), leaves that list out, said on the line. | Free |
| Repo | repo variables (Actions, Agents, environments): only allowed_variables | reported | all repos | Variables, plain text anyone with read access sees. In an org repo, an org's cloud agent being off leaves the Agents list out, said on the line. | Free |
| Repo | autolinks: only allowed_autolinks | reported | all repos | Autolinks, which turn text like TICKET-123 into links to an outside site. | Free |
| Repo | required fields set (Settings → General) | preference | all repos | Repo fields that must be set, such as the description (`repo.filled`). | Free |
| Repo | template repository (Settings → General) | preference | all repos | Whether the repo offers 'Use this template' (`repo.is_template`). | Free |
| Repo | social preview | preference | public repos | Whether the repo uses a custom image when its link is shared (`repo.custom_social_preview`). Read through GraphQL. | Free |
| Repo | topics: only allowed_topics | preference | all repos | Topics, which make the repo easier to find. | Free |
| Repo | custom property values: only allowed_custom_property_values (Settings → Custom properties) | preference | org repos | Custom property values on the repo. | Free |
| Org | member and repository settings | managed | org | Base permission, and what members can create, fork or use: repos, Pages sites, private forks, deploy keys; web sign-off; org and repo projects (`org.settings`). | Free |
| Org | your public membership | managed | org | Whether your membership shows on your profile (`org.public_membership`). The daily run checks it with the org app when it also has your account's token. | Free |
| Org | public members: only you and allowed_public_members | reported | org | Members who show their membership on their profile. | Free |
| Org | budgets | managed | org | A budget per product in `org.budget_products`, with the amount and whether usage stops (`org.budget`). Budgets are matched by product and updated in place, or created where a product has none. | Free |
| Org | release immutability | managed | org | Which org repos have immutable releases, and which ones when that's "selected" (`org.immutable_releases`). | Free |
| Org | Actions permissions | managed | org | Which repos may run Actions, which actions, and whether each must be SHA-pinned (`org.actions`). | Free |
| Org | repos allowed to run Actions: only allowed_actions_repos | reported | org | The repos that may run Actions when that's "selected"; a skip line otherwise. | Free |
| Org | allowed action sources | managed | org | The allowlist behind an Actions policy of "selected" (`org.allowed_action_sources`); a skip line when the policy isn't "selected". | Free |
| Org | Actions policies: only allowed_actions_policies | reported | org | Rules that let workflows run on triggers GitHub otherwise restricts, such as `pull_request_target`. | Free |
| Org | Actions logs and artifacts retention | managed | org | The org-wide default retention, in days (`org.retention_days`). | Free |
| Org | Actions cache retention and storage limits | preference | org | The org-wide defaults for how long the Actions cache keeps entries and how much it may hold (`org.actions_cache`). | a payment method |
| Org | fork PR workflow approval | managed | org | Which outside contributors' pull request workflows wait for approval (`org.fork_pr_approval`). | Free |
| Org | fork PR workflows in private repos | managed | org | Whether forks of the org's private repos run workflows, with a write token or secrets, and whether they wait for approval (`org.fork_pr_private`). The other three exist only while fork workflows run: when `run_workflows_from_fork_pull_requests` is false, GitHub hides them and reads them back as false, so leave them false or unset. | Free |
| Org | Actions token permissions | managed | org | The org-wide default workflow token permissions (`org.workflow_permissions`). | Free |
| Org | self-hosted runners | managed | org | Which repos may use self-hosted runners (`org.self_hosted_runners`). | Free |
| Org | self-hosted runners and runner groups: only allowed_runners and allowed_runner_groups | reported | org | Runners on your own machines, and the groups that decide which repos reach them. | Free |
| Org | GitHub-hosted larger runners and network configurations: only allowed_hosted_runners | reported | org | Larger runners GitHub hosts for the org, and private networks they join. | Team |
| Org | code security configuration | managed | org | The org's own code security configuration (`org.code_security_configuration`): created when missing, its fields kept as the policy says, enforced so repos can't override it, and made the default for new repos. Every org repo is attached to it (see the repo row). | Free; private repos: Secret Protection or Code Security for its paid features |
| Org | push protection resource link | managed | org | A custom help link on push protection's block message (`org.push_protection_custom_link`); when it's off, a leftover URL fails the check and is cleared by hand (Settings → Advanced Security → Global settings). | Free |
| Org | AI Scan | managed | org | Whether GitHub's AI scan runs on the org's repos (`org.ai_scan`). | Free on public repos |
| Org | custom secret patterns: only allowed_secret_patterns | reported | org | Secret scanning patterns of the org's own, and overrides of how GitHub's and the org's patterns behave, by name. | Secret Protection |
| Org | Dependabot repository access | managed | org | Which of the org's repos Dependabot may read to update dependencies: the default level (`org.dependabot_repository_access`) and only the private repos in `org.allowed_dependabot_repos`. | Free; the default level needs Enterprise Cloud (internal repos) |
| Org | Copilot cloud agent repository access | managed | org | Which repos Copilot's coding agent may work in (`org.copilot_cloud_agent_repos`). | Free |
| Org | Copilot policies (change by hand: Settings → Copilot → Policies) | reported | org | Copilot suggestions matching public code, chat in the IDE and on github.com, the CLI and who manages seats (`org.copilot_policies`). | Copilot Business; skipped while seat management is "unconfigured", where the Policies page isn't shown |
| Org | Copilot code review policy | managed | org | Whether members may use Copilot code review, and the runner it uses: GitHub-hosted or labeled, and whether repos may change it (`org.copilot_code_review`). | Copilot Business |
| Org | Copilot code review default effort | preference | org | How thoroughly Copilot reviews by default (`org.copilot_review.effort`; "" for GitHub's default). | Copilot Business |
| Org | Copilot content exclusion: only allowed_content_exclusions | reported | org | Files Copilot is told to ignore. | Copilot Business |
| Org | org rulesets: only allowed_org_rulesets | reported | org | Rulesets set on the whole org, which add rules to every repo they target. | Team |
| Org | owners: only you and allowed_owners | reported | org | Who can administer the org. | Free |
| Org | members: only allowed_members | reported | org | Members who aren't owners. | Free |
| Org | outside collaborators: only allowed_outside_collaborators | reported | org | People outside the org with access to its repos. | Free |
| Org | pending invites: only allowed_invites | reported | org | Invitations waiting to be accepted. | Free |
| Org | teams: only allowed_teams | reported | org | Teams, which grant access. | Free |
| Org | organization roles: only allowed_role_holders (Settings → Organization roles) | reported | org | Roles such as security manager, which grant access beyond the base permission. | Free |
| Org | members_can_delete_repositories (by hand: Settings → Member privileges) | reported | org | Whether members can delete or transfer repos (`org.manual_settings`). | Free |
| Org | members_can_change_repo_visibility (by hand: Settings → Member privileges) | reported | org | Whether members can make a repo public or private (`org.manual_settings`). | Free |
| Org | members_can_create_teams (by hand: Settings → Member privileges) | reported | org | Whether members can create teams (`org.manual_settings`). | Free |
| Org | members_can_delete_issues (by hand: Settings → Member privileges) | reported | org | Whether members can delete issues (`org.manual_settings`). | Free |
| Org | members_can_view_dependency_insights (by hand: Settings → Member privileges) | reported | org | Whether members can see the org's dependency insights (`org.manual_settings`). | Enterprise Cloud; skipped on Free and Team, where the option isn't shown |
| Org | blocked users: only allowed_blocked_users | reported | org | Users the org blocked, a response to abuse. | Free |
| Org | temporary interaction limits: only allowed_interaction_limits | reported | org | An org-wide temporary interaction limit. | Free |
| Org | pull request creation cap | managed | org | The most open pull requests someone without write access may have at once in the org's public repos (`org.pr_creation_cap`). | Free |
| Org | default branch name for new repos (by hand: Settings → Repository → General) | reported | org | The branch name new org repos start on (`org.default_branch`). | Free |
| Org | org webhooks: only allowed_webhooks, each verifying TLS | reported | org | Webhooks sending the org's events to an outside website; one with TLS verification off fails. | Free |
| Org | two_factor_requirement_enabled (by hand: Settings → Authentication security) | reported | org | Whether everyone in the org must use two-factor authentication (`org.manual_settings`). | Free |
| Org | members without two-factor authentication: only allowed_without_2fa | reported | org | Anyone in the org with no second login factor. | Free |
| Org | members with insecure two-factor methods (text messages): only allowed_insecure_2fa | reported | org | Anyone using text-message codes, which SIM swaps can hijack. | Free |
| Org | secrets (Actions, Dependabot, Codespaces, Agents): only allowed_secrets | reported | org | Org secret names (never values). The cloud agent being off, or a 404 on Codespaces secrets (Codespaces off), leaves that list out, said on the line. | Free |
| Org | variables (Actions, Agents): only allowed_variables | reported | org | Org variables, plain text shared with repos. The cloud agent being off leaves the Agents list out, said on the line. | Free |
| Org | secrets and variables reaching selected repos: only allowed_secret_repos | reported | org | For each org secret or variable shared with selected repos, which repos those are. Leaves out Agents and Codespaces lists as the org secrets line does. | Free |
| Org | Dependabot private registries: only allowed_private_registries (Settings → Secrets and variables → Private registries) | reported | org | Private registries, which store credentials Dependabot uses. | Free |
| Org | OIDC subject claim | managed | org | GitHub's default subject claim or a custom template for the org's workflows (`org.oidc_default_subject`). | Free |
| Org | OIDC custom property claims: only allowed_oidc_properties | reported | org | Custom properties added to the org's OIDC tokens, which cloud providers may trust. | Free |
| Org | packages: only allowed_packages | reported | org | The org's packages, each with its own visibility. The app can't read packages, so only the terminal run checks them. | Free |
| Org | fine-grained tokens and requests with org access: only allowed_tokens (app run) | reported | org | Fine-grained tokens that can reach the org, or ask to; only a GitHub App can read these lists, so the daily app run checks them and the terminal run skips them. | Free |
| Org | installed GitHub Apps: only the org's own, or in allowed_apps | reported | org | Apps installed on the org. | Free |
| Org | custom property apps: only allowed_property_apps | reported | org | Outside apps allowed to set the org's custom property values. | Free |
| Org | verified and approved domains: only allowed_domains | reported | org | Domains the org verified, which mark its emails and Pages sites as its own. Read through GraphQL. | Free |
| Org | IP allow lists: off, or only allowed_ip_entries | reported | org | Whether only listed addresses may reach the org, for people and for installed apps. Read through GraphQL. | Enterprise Cloud |
| Org | email notification restriction | reported | org | Whether the org's notifications go only to verified domains (`org.notification_restriction`). Read through GraphQL. | Enterprise Cloud |
| Org | SAML single sign-on | reported | org | Whether members log in through an outside identity provider (`org.saml`). Read through GraphQL. | Enterprise Cloud |
| Org | Copilot Spaces collaborators: only allowed_space_collaborators | reported | org | People and teams who can see or edit the org's Copilot Spaces, as "SPACE: ACTOR". | Free |
| Org | profile (Settings → General) | preference | org | Profile fields that must be set, and that must be empty (`org.profile_filled`, `org.profile_empty`). | Free |
| Org | member privilege preferences (Settings → Member privileges) | preference | org | Whether comments show full names, and whether readers can start discussions (`org.privilege_preferences`). | Free |
| Org | issue types and fields: only allowed_issue_types and allowed_issue_fields | preference | org | The kinds of issues, and the extra fields on them, the org's repos offer. | Free |
| Org | custom properties: only allowed_custom_properties (Settings → Repository → Custom properties) | preference | org | Custom properties defined for the org's repos. | Free |
| Org | announcement banner | preference | org | A banner shown across the org's pages (`org.announcement_banner`). Read through GraphQL. | Enterprise Cloud |
| Personal | primary email visibility (Settings → Emails → Keep my email addresses private) | reported | account | Whether the primary email is private, so commits made on github.com use the noreply address (`account.email_visibility`). | Free |
| Personal | public email addresses: only allowed_public_emails | reported | account | Email addresses shown publicly. | Free |
| Personal | notification email: only allowed_notification_emails | reported | account | Where GitHub sends your account's email. | Free |
| Personal | two-factor authentication | reported | account | A second factor to log in (`account.two_factor_authentication`). | Free |
| Personal | SSH authentication keys: only allowed_ssh_keys | reported | account | Keys that can push as you. | Free |
| Personal | SSH signing keys: only allowed_signing_keys | reported | account | Keys that can make commits show as Verified. | Free |
| Personal | GPG keys: only allowed_gpg_keys | reported | account | GPG keys that can sign as you. | Free |
| Personal | organization memberships and invitations: only orgs you administer and allowed_org_memberships | reported | account | Orgs you're in or invited to; a surprise one could be a phishing invite. | Free |
| Personal | repo invitations: only allowed_repo_invitations | reported | account | Invitations to other people's repos, waiting for you. | Free |
| Personal | blocked users: only allowed_blocked_users | reported | account | Users you blocked. Reading the list needs the `user` token scope; the daily app run skips it. | Free |
| Personal | temporary interaction limits: only allowed_interaction_limits | reported | account | An account-wide temporary interaction limit. | Free |
| Personal | Codespaces secrets: only allowed_codespaces_secrets | reported | account | Your Codespaces secret names (never values). Needs the `codespace` token scope; the daily app run skips it. | Free |
| Personal | Copilot Spaces collaborators: only allowed_space_collaborators | reported | account | People and teams who can see or edit your Copilot Spaces, as "SPACE: ACTOR". | Free |
| Personal | packages: only allowed_packages | reported | account | Your packages, each with its own visibility. | Free |
| Personal | public gists: only allowed_public_gists | reported | account | Gists published to everyone. | Free |
| Personal | secret gists: only allowed_secret_gists | reported | account | Unlisted gists anyone with the link can read. Needs the `gist` token scope; the daily app run skips it. | Free |
| Personal | profile (Settings → Public profile) | preference | account | Profile fields with exact values, that must be set, and that must be empty (`account.profile_equal`, `account.profile_filled`, `account.profile_empty`). | Free |
| Personal | pronouns and status | preference | account | Your pronouns and status message (`account.pronouns`, `account.status`). Read through GraphQL. | Free |
| Personal | pinned items: only allowed_pinned_items | preference | account | Repos and gists pinned to your profile. Read through GraphQL. | Free |
| Personal | social accounts: only allowed_social_accounts | preference | account | Links to your other accounts on your profile. | Free |
| Personal | saved replies: only allowed_saved_replies | preference | account | Saved comment replies. Read through GraphQL. | Free |
| Personal | issue types and fields: only allowed_issue_types and allowed_issue_fields | preference | account | The kinds of issues, and the extra fields on them, your repos offer. | Free |

## Not readable by any API

Neither GitHub's REST nor its GraphQL API can read these, so the tool doesn't print them. Check them by hand, for example when you set up an account, org or repo. The suggested values are the ones the tool used to print. Some need a paid plan; see GitHub's settings page.

### Personal account
| Page → setting | Suggested | What it does |
|---|---|---|
| Public profile → Include private contributions on my profile | on | Whether the activity graph counts private work. |
| Public profile → Make profile private and hide activity | off | Whether the profile and activity are hidden. |
| Public profile → achievements | GitHub's default | Badges shown on the profile. |
| Notifications → Dependabot alerts, email digest, security campaign emails | email on | How Dependabot alerts reach you. |
| Billing and licensing → Budgets and alerts → every budget (Actions, Packages, Codespaces, Copilot) | $0 | Spending limits per product. |
| Emails → Block command line pushes that expose my email | on | Whether a push with your real address in a commit is refused. |
| Emails → backup email address | set | A second address for account recovery. |
| Password and authentication → two-factor methods and recovery codes | a passkey or security key plus an authenticator app; recovery codes stored safely | Your second factors. |
| Sessions → web and GitHub Mobile sessions | only ones you recognize | Devices logged in as you. |
| SSH and GPG keys → Vigilant mode | on | Whether unsigned commits claiming to be you show as Unverified. |
| Repositories → default branch name | main | The branch name new repos start on. |
| Codespaces → GPG verification | off | Whether Codespaces can sign commits as you. |
| Codespaces → Trusted repositories, settings sync | none | Repos whose Codespaces get your settings sync or signing. |
| Copilot → Suggestions matching public code | Block | Whether Copilot suggests code matching public repos, which could carry another license. |
| Copilot → Allow GitHub to use my data for AI model training | Disabled | Whether your code and prompts train models. |
| Copilot → Copilot access to Bing, and every other feature toggle | Disabled | Whether Copilot Chat sends questions to web search, and the rest of Copilot's features. |
| Copilot → Cloud agent → Repository access | No repositories | Repos where Copilot's coding agent can work. |
| Copilot → Cloud agent → Partner agents, Agent Merge, Cloud Sandbox paid usage | off | Third-party agents and paid agent features on your quota. |
| Code security → enable for new repositories (dependency graph, Dependabot alerts and security updates, grouped security updates) | on | Security features new repos start with, before the tool's next run. |
| Code security → Push protection for yourself | on | Whether you're blocked from pushing a secret to any public repo. |
| Code security → private vulnerability reporting for new public repositories | on | Whether new public repos get private vulnerability reporting. |
| Applications → installed and authorized GitHub Apps and OAuth apps | only ones you use | Apps that can act as you. |
| Security log → recent events | nothing unexpected | Your account's security events, such as a new key or token. |
| Developer settings → personal access tokens | nothing unused; only with an expiry | Your tokens and their expiry. |
| Developer settings → GitHub Apps and OAuth Apps you own | only ones you use | Apps registered under your account. |
| Account → successor | set, if you want one | Who can manage your repos if you can't. |
| Moderation → Blocked users → warn me about blocked users; code review limits | on; GitHub's default | Warnings and limits on your own repos' reviews. |
| Appearance, accessibility, notification preferences, scheduled reminders, feature previews, jobs and trending settings | GitHub's defaults | How GitHub looks and notifies you. |

### Organization
| Page → setting | Suggested | What it does |
|---|---|---|
| Member privileges → App access requests → who can request apps | no one | Who can ask owners to install apps. |
| Member privileges → GitHub Apps → Allow repository admins to install GitHub Apps for their repositories | off | Whether repo admins can install apps. |
| Member privileges → commit comments | on (default) | Whether comments on commits are allowed. |
| Member privileges → projects base permission, project visibility change | No access | Members' access to org projects. |
| Member privileges → sponsors updates | off | Email updates from accounts the org sponsors. |
| Moderation → Moderators → moderators | none | Who else can block users or hide comments for the org. |
| Discussions → Enable discussions for this organization | off | An org-wide discussion forum. |
| Authentication security → Only allow secure two-factor methods | on | Whether members must use passkeys, security keys, an authenticator app or GitHub Mobile, not text messages. |
| Third-party access → OAuth application policy → Third-party application access policy | restricted | Whether an OAuth app needs the org's approval to reach org data. |
| Third-party access → Personal access tokens → fine-grained tokens, classic tokens | Require administrator approval; classic tokens stay allowed (this tool uses one) | Whether fine-grained tokens need approval to reach the org, and whether classic tokens can. |
| Third-party access → Personal access tokens → maximum lifetime | 366 days (default) | The longest a token with org access can live. |
| Advanced Security → Global settings → Copilot Autofix, agentic autofix | on, off | AI-suggested fixes for CodeQL findings, org-wide. |
| Advanced Security → Global settings → Grouped security updates | on | Grouped Dependabot pull requests, org-wide. |
| Advanced Security → Global settings → keep scheduled scans running, expand CodeQL, extended query suite | GitHub's defaults; extended suite off | How CodeQL runs across the org. |
| Advanced Security → Global settings → Dependabot rules | low-impact preset on, malware preset off | Rules that dismiss or snooze Dependabot alerts automatically. |
| Advanced Security → Global settings → AI Scan for pull requests, Scan for AI applications | off | AI scans that use credits. |
| Advanced Security → code security configuration → Malware alerts | on | Alerts for packages known to be malware. The configuration API has no field for it, so turn it on once after the tool creates the configuration. |
| Repository → General → default labels; branch renames | GitHub's defaults | The issue labels new repos start with, and who can rename branches. |
| Packages → package creation visibility, default package settings | GitHub's defaults | Who can publish packages, and their access defaults. |
| Copilot → automations, partner agents, Internet access | off | Copilot features beyond the readable policies. |
| Actions → custom images, standard hosted runners, live debugging on self-hosted runners | GitHub's defaults | Actions features beyond the readable settings. |
| Actions → OIDC → Use immutable subject claim | on | Whether the org's OIDC tokens use immutable IDs that survive a rename. GitHub's API answers without it once it's ticked, and can set it only by replacing the default claim with a custom template. |
| Billing → billing managers, included usage alerts | none; on | Who sees billing, and usage warnings. |
| Audit log → display IP addresses | on | Whether the audit log shows where actions came from. |
| Product guidance emails, in-product messages, scheduled reminders | GitHub's defaults | Messages from GitHub. |
| People → mannequins | none | Placeholders for imported users, who could reclaim the imported work. GitHub refuses to list them even to the owner. |

### Repos
| Page → setting | Suggested | What it does |
|---|---|---|
| General → Pushes → Limit how many branches and tags can be updated in a single push | off | A cap on how many refs one push may update. |
| General → Archives → Include Git LFS objects in archives | off | Whether source downloads include Git LFS files, which count against bandwidth. |
| General → Features → Preserve this repository | on | Whether a public repo may be included in GitHub's long-term archive. |
| General → Issues → Auto-close issues with merged linked pull requests | on | Whether a pull request that says 'fixes #12' closes issue 12 when merged. |
| General → allow commit comments; Used-by counter | on | Comments on commits, and the dependents count on the repo page. |
| Moderation options → Code review limits → Limit to users explicitly granted read or higher access | on | Whether only people with access can approve or request changes on pull requests. |
| Moderation options → Reported content → accept content reports from | prior contributors and collaborators | Who can flag abusive comments to the owner. |
| Copilot → Code review → Allow Copilot to approve pull requests | off | Whether a Copilot review can approve a pull request and count toward merge requirements. |
| Copilot → Code review → Block reviews requested with an external Copilot license | on | Whether others can start Copilot reviews on the repo with their own license. |
| Copilot → agent suggestions automation level | GitHub's default | How much Copilot suggests on its own. |
| Advanced Security → Code scanning → Copilot Autofix, agentic autofix | on, off | AI-suggested fixes for CodeQL findings. |
| Advanced Security → Code scanning → check-runs failure threshold | GitHub's default | Which alert severities fail a code scanning check. |
| Advanced Security → access to alerts | admins only | Who besides admins sees security alerts. |
| Advanced Security → Malware alerts | on | Alerts for packages known to be malware. Org repos get it from the code security configuration. |
| Advanced Security → Grouped security updates | on | Whether one Dependabot pull request fixes several vulnerable dependencies. |
| Advanced Security → Dependabot rules | GitHub presets on | Rules that dismiss or snooze Dependabot alerts automatically. |
| Advanced Security → Private vulnerability reporting → Require a CWE assignment, rate limits | off, default limits | What reporters must fill in, and GitHub's rate limits on reports. |
| Codespaces → prebuilds | none | Codespaces built ahead of time. |
| Email notifications → push notification addresses | none | Addresses that get an email for every push, which sends commit contents outside GitHub. |

## Forks and archived repos
Covered like every repo, unless the policy's `skip_forks` or `skip_archived` leaves them out (one line each). An archived repo is never changed: `--apply` only checks it, since GitHub refuses changes.

## Not settings
Actions on things rather than settings: change visibility (never done by the tool), archive, transfer, rename, delete, export account data, change username. Content rather than settings: issues, pull requests, runs, alerts, Copilot Spaces' contents and metrics, and files in the repo (issue templates, CODEOWNERS, security policy, funding links). Another level's setting seen from a repo, such as the org secrets a repo can use, is checked at its own level.
