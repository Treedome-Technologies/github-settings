# Settings inventory

Every GitHub setting found in GitHub's docs for a Free personal account, a Free organization and their public and private repos, how github-settings accounts for it, and what it does. The wanted values, and the owner's reasons for them, live in the policy (see the README). Every setting has a right value, and every row prints on every run under its category:

- **managed**: the tool applies it with `--apply` and checks it otherwise.
- **reported**: the tool reads it and passes or fails it. A setting the API can read but not change says where to fix it by hand. Lists of people, secrets, variables, apps, packages, gists and keys fail on any name missing from the policy's `allowed_*` lists.
- **by hand**: a security setting no API can read, so it's printed with its wanted value for you to check.
- **preference**: a setting that isn't about security, with a right value all the same: checked where the API can read it, otherwise printed with its wanted value for you to check.

The "Setting" column is the text the tool prints (for by-hand and preference rows: page → setting). `tests/test_github_settings.py` fails if this table and the tool disagree.

Built from GitHub's REST reference and settings docs, which lag behind the UI and were only partly readable: some org member-privilege pages, the Copilot cloud-agent repo settings, interaction limits' pull request limits, and Copilot's review effort and file paths are thin. Walk the settings pages once with this file open and add anything missing. A new field or write endpoint in GitHub's REST API fails a run until it's handled here and in the API snapshot (see the README).

Applies to: every repo of that kind, forks and archived repos included (archived repos are only checked); `repo.skip_checks` can leave a reported check or preference out for a repo, with a skip line. The "only allowed_…" lists are empty in the example, so anything found fails. Wanted values in backticks are policy keys.

| Area | Setting | Category | Applies to | What it does |
|---|---|---|---|---|
| Repo | merge, branch and feature settings | managed | all repos | Merge methods and squash commit message, head-branch deletion, the update-branch button, auto-merge, issues, wiki, projects and web sign-off (`repo.settings`); public repos also get secret scanning and push protection (`repo.security_and_analysis`), which find and block leaked passwords and keys. |
| Repo | who can open pull requests | managed | personal public | Whether pull requests are on and who can open them (`repo.pull_requests`), for example only collaborators. |
| Repo | who can create issues | managed | public repos | Who can open an issue: anyone, or collaborators only (`repo.issue_creation_policy`). Set through GraphQL (the REST API can't read or change it). |
| Repo | Sponsor button | managed | all repos | Whether the repo shows a Sponsor button (`repo.sponsor_button`). Set through GraphQL (the REST API can't read or change it). |
| Repo | Discussions | managed | all repos | Whether the repo has a Discussions forum tab (`repo.discussions`). Read through REST; set through GraphQL (REST can't change it). |
| Repo | release immutability | managed | personal repos | Whether a published release's files and tag can be changed afterward (`repo.release_immutability`). Org repos get it from the org, which GitHub then won't let a repo override. |
| Repo | Actions permissions | managed | personal private, public repos | Whether Actions run, which actions may run (any, or an allowlist) and whether each must be pinned to a full commit SHA (`repo.actions`). An org's private repos follow the org; private repos can't use an allowlist on GitHub Free. |
| Repo | allowed action sources | managed | public repos | The allowlist behind an Actions policy of "selected": GitHub-owned actions, Marketplace verified creators, and name patterns such as the owner's own (`repo.allowed_action_sources`); a skip line when the policy isn't "selected". |
| Repo | Actions logs and artifacts retention | managed | all repos | How many days workflow logs and artifacts are kept (`repo.retention_days`). |
| Repo | fork PR workflow approval | managed | public repos | Which outside contributors' pull request workflows wait for approval before running (`repo.fork_pr_approval`). |
| Repo | fork PR workflows in private repos | managed | personal private | Whether pull requests from forks of a private repo run workflows, and with a write token or secrets (`repo.fork_pr_private`). |
| Repo | Actions token permissions | managed | all repos | The default permissions of the workflow token, and whether workflows can approve pull requests (`repo.workflow_permissions`). |
| Repo | private vulnerability reporting | managed | public repos | A private 'report a security bug' button for outsiders (`repo.private_vulnerability_reporting`). |
| Repo | Dependabot alerts | managed | all repos | Alerts for dependencies with known vulnerabilities, with the dependency graph (`repo.dependabot_alerts`). |
| Repo | Dependabot security updates | managed | all repos | Pull requests that bump vulnerable dependencies to fixed versions (`repo.dependabot_security_updates`). |
| Repo | CodeQL default setup | managed | public repos | GitHub's code scanner on every push and pull request (`repo.codeql_setup`). Languages come from the repo's code (plus actions), because default setup adds new languages on its own but keeps scanning removed ones, which then fail. |
| Repo | ruleset on default branch | managed | public repos | The default branch's ruleset: the rules in `repo.branch_rules`, a pull request rule (`repo.pull_request_rule`, `repo.required_approvals`), required status checks reported by GitHub Actions (`repo.required_checks` plus the repo's own jobs from `repo.ci_workflow`'s latest run), the code scanning gate (`repo.code_scanning_gate`), and the enforcement and bypass actors in `repo.ruleset_enforcement` and `repo.ruleset_bypass_actors`. |
| Repo | ruleset on tags | managed | public repos | The tags' ruleset, with the rules in `repo.tag_rules`, such as no deleting or moving a tag, and the same enforcement and bypass actors. |
| Repo | default branch name (rename by hand: Settings → General) | reported | all repos | The default branch's name (`repo.default_branch`). |
| Repo | private forks (Settings → General) | reported | org private | Whether members can fork the private repo (`repo.allow_private_forks`). |
| Repo | who can open pull requests (Settings → General → Features) | reported | org private, org public, personal private | Whether pull requests are on and who can open them (`repo.pull_requests`), where the tool doesn't apply it. |
| Repo | collaborators and invites: only allowed_collaborators | reported | all repos | People with direct access, or invited, besides the owner (and org members). |
| Repo | teams with access: only allowed_teams | reported | org repos | Teams granted access to the repo. |
| Repo | temporary interaction limits: only allowed_interaction_limits | reported | public repos | A temporary limit on who can comment or open issues and pull requests, an emergency switch against spam. |
| Repo | classic branch protection: only allowed_classic_protection | reported | public repos | Old-style branch protection rules, which stack with the rulesets (the stricter wins). |
| Repo | rulesets: only the two managed ones and allowed_rulesets | reported | public repos | Rulesets besides the tool's two, which would add rules of their own. |
| Repo | rulesets requesting Copilot code review: only allowed_copilot_review_rulesets | reported | public repos | Rulesets that start a Copilot review on every pull request. |
| Repo | workflows call only shared workflows and allowed_workflow_actions; ci_workflow calls ci_calls | reported | all repos | Every `uses:` in the repo's workflows: reusable workflows only from the owner's or your `repo.shared_workflows_repo` at `repo.shared_workflows_ref`, or an allowed action; and `repo.ci_workflow` calls `repo.ci_calls`, when set. |
| Repo | workflow access from other repos (Settings → Actions → General → Access) | reported | private repos | Whether other repos can call this private repo's workflows and actions (`repo.workflow_access`). |
| Repo | self-hosted runners: only allowed_runners | reported | all repos | Runners on your own machines, which would run pull request code there. |
| Repo | OIDC subject claim (Settings → Actions → OIDC) | reported | all repos | GitHub's default subject claim or a custom template, which changes what cloud providers trust a workflow as (`repo.oidc_default_subject`). |
| Repo | webhooks: only allowed_webhooks | reported | all repos | Webhooks, which send the repo's events to an outside website. |
| Repo | environments: only allowed_environments | reported | all repos | Deployment environments, which hold deploy targets and their secrets. |
| Repo | Pages: HTTPS enforced if there's a site | reported | all repos | Whether a Pages website, if the repo has one, is served only over HTTPS (`repo.pages_https_enforced`). |
| Repo | deploy keys: only allowed_deploy_keys | reported | all repos | SSH keys that let one machine read or write the repo. |
| Repo | repo secrets (Actions, Dependabot, Codespaces): only allowed_secrets | reported | all repos | Secret names (never values) stored in the repo. |
| Repo | repo variables (Actions, environments): only allowed_variables | reported | all repos | Variables, plain text anyone with read access sees. |
| Repo | autolinks: only allowed_autolinks | reported | all repos | Autolinks, which turn text like TICKET-123 into links to an outside site. |
| Repo | General → Pushes → Limit how many branches and tags can be updated in a single push | by hand | all repos | A cap on how many refs one push may update. |
| Repo | General → Archives → Include Git LFS objects in archives | by hand | all repos | Whether source downloads include Git LFS files, which count against bandwidth. |
| Repo | Moderation options → Code review limits → Limit to users explicitly granted read or higher access | by hand | public repos | Whether only people with access can approve or request changes on pull requests. |
| Repo | Moderation options → Reported content → accept content reports from | by hand | public repos | Who can flag abusive comments to the owner. |
| Repo | Copilot → Code review → Allow Copilot to approve pull requests | by hand | all repos | Whether a Copilot review can approve a pull request. |
| Repo | Copilot → Code review → Allow Copilot approvals to count toward merge requirements | by hand | all repos | Whether a Copilot approval satisfies the ruleset. |
| Repo | Copilot → Code review → Block reviews requested with an external Copilot license | by hand | all repos | Whether others can start Copilot reviews on the repo with their own license. |
| Repo | Advanced Security → Code scanning → Copilot Autofix | by hand | public repos | AI-suggested fixes for CodeQL findings. |
| Repo | Email notifications → push notification addresses | by hand | all repos | Addresses that get an email for every push, which sends commit contents outside GitHub. |
| Repo | required fields set (Settings → General) | preference | all repos | Repo fields that must be set, such as the description (`repo.filled`). |
| Repo | template repository (Settings → General) | preference | all repos | Whether the repo offers 'Use this template' (`repo.is_template`). |
| Repo | custom property values: only allowed_custom_property_values (Settings → Custom properties) | preference | org repos | Custom property values on the repo. |
| Repo | General → Social preview | preference | public repos | The image shown when the repo's link is shared. |
| Repo | General → Features → Preserve this repository | preference | all repos | Whether a public repo may be included in GitHub's long-term archive. |
| Repo | General → Issues → Auto-close issues with merged linked pull requests | preference | all repos | Whether a pull request that says 'fixes #12' closes issue 12 when merged. |
| Repo | Codespaces → prebuilds | preference | all repos | Codespaces built ahead of time. |
| Repo | Advanced Security → Private vulnerability reporting → Require a CWE assignment, rate limits | preference | public repos | What reporters must fill in, and GitHub's rate limits on reports. |
| Repo | Advanced Security → Automatic dependency submission | preference | all repos | Dependency submission for builds whose dependencies lock files don't show. |
| Repo | Advanced Security → Dependabot rules | preference | all repos | Rules that dismiss or snooze Dependabot alerts automatically. |
| Repo | Advanced Security → Grouped security updates | preference | all repos | Whether one Dependabot pull request fixes several vulnerable dependencies. |
| Org | member and repository settings | managed | org | Base permission, and what members can create, fork or use: repos, Pages sites, private forks, deploy keys; web sign-off; org and repo projects (`org.settings`). |
| Org | your public membership | managed | org | Whether your membership shows on your profile (`org.public_membership`). The daily run checks it with the org app when it also has your account's token. |
| Org | budgets | managed | org | A budget per product in `org.budget_products`, with the amount and whether usage stops (`org.budget`). Budgets are matched by product and updated in place, or created where a product has none. |
| Org | release immutability | managed | org | Which org repos have immutable releases (`org.immutable_releases`). |
| Org | Actions permissions | managed | org | Which repos may run Actions, which actions, and whether each must be SHA-pinned (`org.actions`). |
| Org | Actions logs and artifacts retention | managed | org | The org-wide default retention, in days (`org.retention_days`). |
| Org | fork PR workflow approval | managed | org | Which outside contributors' pull request workflows wait for approval (`org.fork_pr_approval`). |
| Org | fork PR workflows in private repos | managed | org | Whether forks of the org's private repos run workflows, and with a write token or secrets (`org.fork_pr_private`). |
| Org | Actions token permissions | managed | org | The org-wide default workflow token permissions (`org.workflow_permissions`). |
| Org | self-hosted runners | managed | org | Which repos may use self-hosted runners (`org.self_hosted_runners`). |
| Org | default code security configuration for new repos | managed | org | The code security configuration (`org.default_security_configuration`) made the default for the new repos in `org.default_configuration_for`. |
| Org | push protection resource link | managed | org | A custom help link on push protection's block message (`org.push_protection_custom_link`); when it's off, a leftover URL fails the check and is cleared by hand (Settings → Advanced Security → Global settings). |
| Org | owners: only you and allowed_owners | reported | org | Who can administer the org. |
| Org | members: only allowed_members | reported | org | Members who aren't owners. |
| Org | outside collaborators: only allowed_outside_collaborators | reported | org | People outside the org with access to its repos. |
| Org | pending invites: only allowed_invites | reported | org | Invitations waiting to be accepted. |
| Org | teams: only allowed_teams | reported | org | Teams, which grant access. |
| Org | organization roles: only allowed_role_holders (Settings → Organization roles) | reported | org | Roles such as security manager, which grant access beyond the base permission. |
| Org | members_can_delete_repositories (by hand: Settings → Member privileges) | reported | org | Whether members can delete or transfer repos (`org.manual_settings`). |
| Org | members_can_change_repo_visibility (by hand: Settings → Member privileges) | reported | org | Whether members can make a repo public or private (`org.manual_settings`). |
| Org | members_can_create_teams (by hand: Settings → Member privileges) | reported | org | Whether members can create teams (`org.manual_settings`). |
| Org | members_can_delete_issues (by hand: Settings → Member privileges) | reported | org | Whether members can delete issues (`org.manual_settings`). |
| Org | blocked users: only allowed_blocked_users | reported | org | Users the org blocked, a response to abuse. |
| Org | temporary interaction limits: only allowed_interaction_limits | reported | org | An org-wide temporary interaction limit. |
| Org | default branch name for new repos (by hand: Settings → Repository → General) | reported | org | The branch name new org repos start on (`org.default_branch`). |
| Org | org webhooks: only allowed_webhooks | reported | org | Webhooks sending the org's events to an outside website. |
| Org | two_factor_requirement_enabled (by hand: Settings → Authentication security) | reported | org | Whether everyone in the org must use two-factor authentication (`org.manual_settings`). |
| Org | members without two-factor authentication: only allowed_without_2fa | reported | org | Anyone in the org with no second login factor. |
| Org | members with insecure two-factor methods (text messages): only allowed_insecure_2fa | reported | org | Anyone using text-message codes, which SIM swaps can hijack. |
| Org | secrets (Actions, Dependabot, Codespaces): only allowed_secrets | reported | org | Org secret names (never values). |
| Org | Actions variables: only allowed_variables | reported | org | Org variables, plain text shared with repos. |
| Org | Dependabot private registries: only allowed_private_registries (Settings → Secrets and variables → Private registries) | reported | org | Private registries, which store credentials Dependabot uses. |
| Org | OIDC subject claim (Settings → Actions → OIDC) | reported | org | GitHub's default subject claim or a custom template for the org's workflows (`org.oidc_default_subject`). |
| Org | packages: only allowed_packages | reported | org | The org's packages, each with its own visibility. The app can't read packages, so only the terminal run checks them. |
| Org | fine-grained tokens and requests with org access: only allowed_tokens (app run) | reported | org | Fine-grained tokens that can reach the org, or ask to; only a GitHub App can read these lists, so the daily app run checks them and the terminal run leaves them by hand. |
| Org | installed GitHub Apps: only the org's own, or in allowed_apps | reported | org | Apps installed on the org. |
| Org | Member privileges → App access requests → who can request apps | by hand | org | Who can ask owners to install apps. |
| Org | Member privileges → GitHub Apps → Allow repository admins to install GitHub Apps for their repositories | by hand | org | Whether repo admins can install apps. |
| Org | Moderation → Moderators → moderators | by hand | org | Who else can block users or hide comments for the org. |
| Org | Discussions → Enable discussions for this organization | by hand | org | An org-wide discussion forum. |
| Org | Authentication security → Only allow secure two-factor methods | by hand | org | Whether members must use passkeys, security keys, an authenticator app or GitHub Mobile, not text messages. |
| Org | Advanced Security → Global settings → Copilot Autofix | by hand | org | AI-suggested fixes for CodeQL findings, org-wide. |
| Org | Third-party access → OAuth application policy → Third-party application access policy | by hand | org | Whether an OAuth app needs the org's approval to reach org data. |
| Org | Third-party access → Personal access tokens → fine-grained tokens | by hand | org | Whether fine-grained tokens need approval to reach the org, and whether classic tokens can. |
| Org | Third-party access → Personal access tokens → maximum lifetime | by hand | org | The longest a token with org access can live. |
| Org | Third-party access → Personal access tokens → Active tokens and Pending requests | by hand | org | Tokens that reach the org, or ask to; only a GitHub App can read these lists. |
| Org | profile (Settings → General) | preference | org | Profile fields that must be set, and that must be empty (`org.profile_filled`, `org.profile_empty`). |
| Org | member privilege preferences (Settings → Member privileges) | preference | org | Whether comments show full names, and whether readers can start discussions (`org.privilege_preferences`). |
| Org | Member privileges → commit comments | preference | org | Whether comments on commits are allowed. |
| Org | Member privileges → projects base permission | preference | org | Members' access to org projects. |
| Org | Member privileges → sponsors updates | preference | org | Email updates from accounts the org sponsors. |
| Org | Repository → General → default labels | preference | org | The issue labels new repos start with. |
| Org | Repository → topics | preference | org | Topics on the org's repos. |
| Org | custom properties: only allowed_custom_properties (Settings → Repository → Custom properties) | preference | org | Custom properties defined for the org's repos. |
| Org | Packages → default package settings | preference | org | Package access defaults. |
| Org | Pages → verified domains | preference | org | Domains verified for the org's Pages sites. |
| Org | Advanced Security → Global settings → Grouped security updates | preference | org | Grouped Dependabot pull requests, org-wide. |
| Org | Advanced Security → Global settings → Dependabot on Actions runners | preference | org | Whether Dependabot jobs run on GitHub's Actions runners. |
| Org | Advanced Security → Global settings → Recommend the extended query suite for repositories enabling default setup | preference | org | Which CodeQL query suite new default setups get. |
| Org | Audit log → display IP addresses | preference | org | Whether the audit log shows where actions came from. |
| Personal | primary email visibility (Settings → Emails → Keep my email addresses private) | reported | account | Whether the primary email is private, so commits made on github.com use the noreply address (`account.email_visibility`). |
| Personal | two-factor authentication | reported | account | A second factor to log in (`account.two_factor_authentication`). |
| Personal | SSH authentication keys: only allowed_ssh_keys | reported | account | Keys that can push as you. |
| Personal | SSH signing keys: only allowed_signing_keys | reported | account | Keys that can make commits show as Verified. |
| Personal | GPG keys: only allowed_gpg_keys | reported | account | GPG keys that can sign as you. |
| Personal | organization memberships: only orgs you administer and allowed_org_memberships | reported | account | Orgs you're in; a surprise one could be a phishing invite. |
| Personal | temporary interaction limits: only allowed_interaction_limits | reported | account | An account-wide temporary interaction limit. |
| Personal | packages: only allowed_packages | reported | account | Your packages, each with its own visibility. |
| Personal | public gists: only allowed_public_gists | reported | account | Gists published to everyone. |
| Personal | Public profile → Include private contributions on my profile | by hand | account | Whether the activity graph counts private work. |
| Personal | Public profile → Make profile private and hide activity | by hand | account | Whether the profile and activity are hidden. |
| Personal | Notifications → Dependabot alerts | by hand | account | How Dependabot alerts reach you. |
| Personal | Billing and licensing → Budgets and alerts → every budget (Actions, Packages, Codespaces, Copilot) | by hand | account | Spending limits per product. |
| Personal | Emails → Block command line pushes that expose my email | by hand | account | Whether a push with your real address in a commit is refused. |
| Personal | Emails → backup email address | by hand | account | A second address for account recovery. |
| Personal | Password and authentication → two-factor methods | by hand | account | Your second factors and recovery codes. |
| Personal | Sessions → web and GitHub Mobile sessions | by hand | account | Devices logged in as you. |
| Personal | SSH and GPG keys → Vigilant mode | by hand | account | Whether unsigned commits claiming to be you show as Unverified. |
| Personal | Moderation → Blocked users → blocked users | by hand | account | Users you blocked; reading this list needs a token scope that can also edit your profile, so it's checked by hand. |
| Personal | Repositories → default branch name | by hand | account | The branch name new repos start on. |
| Personal | Codespaces → GPG verification | by hand | account | Whether Codespaces can sign commits as you. |
| Personal | Codespaces → Trusted repositories | by hand | account | Repos whose Codespaces get your settings sync or signing. |
| Personal | Codespaces → secrets | by hand | account | Codespaces secrets; reading them needs a token scope that can also write, so this one stays by hand. |
| Personal | Copilot → Suggestions matching public code | by hand | account | Whether Copilot suggests code matching public repos, which could carry another license. |
| Personal | Copilot → Allow GitHub to use my data for AI model training | by hand | account | Whether your code and prompts train models. |
| Personal | Copilot → Copilot access to Bing | by hand | account | Whether Copilot Chat sends questions to web search. |
| Personal | Copilot → Cloud agent → Repository access | by hand | account | Repos where Copilot's coding agent can work. |
| Personal | Copilot → Cloud agent → Partner agents | by hand | account | Whether third-party agents can run through your Copilot quota. |
| Personal | Code security → enable for new repositories (dependency graph, Dependabot alerts and security updates) | by hand | account | Security features new repos start with, before the tool's next run. |
| Personal | Code security → Push protection for yourself | by hand | account | Whether you're blocked from pushing a secret to any public repo. |
| Personal | Code security → private vulnerability reporting for new public repositories | by hand | account | Whether new public repos get private vulnerability reporting. |
| Personal | Applications → installed and authorized GitHub Apps and OAuth apps | by hand | account | Apps that can act as you. |
| Personal | Security log → recent events | by hand | account | Your account's security events, such as a new key or token. |
| Personal | Developer settings → personal access tokens | by hand | account | Your tokens and their expiry. |
| Personal | Developer settings → GitHub Apps and OAuth Apps you own | by hand | account | Apps registered under your account. |
| Personal | Your gists → secret gists | by hand | account | Unlisted gists anyone with the link can read; reading them needs the gist scope, which can also write. |
| Personal | profile (Settings → Public profile) | preference | account | Profile fields with exact values, that must be set, and that must be empty (`account.profile_equal`, `account.profile_filled`, `account.profile_empty`). |
| Personal | Public profile → pronouns, status, achievements | preference | account | Profile extras. |
| Personal | Appearance → theme, tab size, contrast | preference | account | How GitHub looks. |
| Personal | Accessibility → link underlines, hovercards, character keys, command palette, autoplay | preference | account | Accessibility options. |
| Personal | Notifications → watching, participating, Actions and email preferences | preference | account | Notification options. |
| Personal | Codespaces → region, idle timeout, editor, retention, dotfiles | preference | account | Codespaces defaults. |
| Personal | Saved replies → replies | preference | account | Saved comment replies. |
| Personal | Scheduled reminders → reminders | preference | account | Reminders about pull requests. |
| Personal | Feature preview → previews | preference | account | Preview features. |

## Not on GitHub Free
Not settable on these plans, so not listed above. If the plan changes, revisit:
- Private repos: rulesets, classic branch protection, secret scanning and push protection (and validity checks, generic patterns, AI-detected secrets), CodeQL and Copilot Autofix, AI Scan, private vulnerability reporting, the Actions allowlist, Environments.
- Orgs: owner-only outside collaborator invites (needs Enterprise Cloud; every repo is still checked for no outside collaborators), dependency insights visibility (not on a Free org's Member privileges page), org-wide rulesets, custom security configurations with paid features, Codespaces access policy, Actions cache retention and size limits (these need a payment method), Copilot policies (need a Copilot Business plan), audit log streaming, IP allow lists.
- Repos: merge queue, the ruleset "evaluate" mode.

## Forks and archived repos
Covered like every repo, unless the policy's `skip_forks` or `skip_archived` leaves them out (one line each). An archived repo is never changed: `--apply` only checks it, since GitHub refuses changes.

## Not settings
Actions on things rather than settings: change visibility (never done by the tool), archive, transfer, rename, delete, export account data, change username.
