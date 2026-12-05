"""
test_github_settings

The checks' logic, each against a faked API: the guards, comparisons, plans,
required checks, workflow rules, the audit-added checks and the SETTINGS.md
inventory. Classes cite the requirements they test.
"""

import base64
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import wanted

from github_settings import account, cli, github, orgs, policy, repos
from github_settings.github import Api

######################################################################################
#                                Functions / Classes                                 #
######################################################################################


class FakeApi:
    """
    FakeApi

    Returns canned responses keyed by (method, path) and records every call.

    Args:
        responses (dict): (method, path) -> response, or an ApiError to raise.
    """

    def __init__(self, responses: dict[tuple[str, str], Any]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, str, Any]] = []

    def __call__(self, method: str, path: str, body: Any = None) -> Any:
        self.calls.append((method, path, body))
        result = self.responses.get((method, path))
        if isinstance(result, Exception):
            raise result
        return result


class VisibilityGuardTests(unittest.TestCase):
    """REQ-041: The tool must never change visibility, however it's called."""

    def test_api_refuses_visibility_keys(self) -> None:
        api = github.make_api("t", writes=True)
        for key in github.FORBIDDEN_KEYS:
            with self.assertRaises(ValueError):
                api("PATCH", "/repos/o/r", {key: False})

    def test_no_planned_body_touches_visibility(self) -> None:
        bodies = [
            b
            for _, _, _, b in repos.plan(
                "o", True, False, list(wanted.DEFAULT_CHECKS()), 1
            )
            if b
        ]
        bodies += [
            b
            for _, _, _, b in repos.plan(
                "o", False, False, list(wanted.DEFAULT_CHECKS()), 0
            )
            if b
        ]
        bodies += [b for _, _, _, b in orgs.org_plan("o")]
        for body in (b for b in bodies if isinstance(b, dict)):
            self.assertFalse(github.FORBIDDEN_KEYS & body.keys())


class DiffTests(unittest.TestCase):
    """REQ-010: diff() decides what --report calls drift."""

    def test_matching_subset_has_no_diff(self) -> None:
        self.assertEqual(
            github.diff(
                {"a": 1, "b": {"c": [2, 1]}}, {"a": 1, "extra": 0, "b": {"c": [1, 2]}}
            ),
            [],
        )

    def test_mismatch_and_missing_are_reported_with_paths(self) -> None:
        self.assertEqual(
            github.diff({"a": 1, "b": {"c": True}}, {"a": 2, "b": {}}),
            ["a: want 1, have 2", "b.c: want True, have None"],
        )

    def test_list_items_match_whatever_their_key_order(self) -> None:
        self.assertEqual(
            github.diff({"c": [{"a": 1, "b": 2}]}, {"c": [{"b": 2, "a": 1}]}), []
        )

    def test_tag_ruleset_as_github_returns_it_has_no_drift(self) -> None:
        # GitHub drops update_allows_fetch_and_merge when it's false.
        have = {
            **repos.tag_ruleset_body(),
            "rules": [{"type": "deletion"}, {"type": "update"}],
        }
        self.assertEqual(
            github.diff(
                repos.ruleset_view(repos.tag_ruleset_body()), repos.ruleset_view(have)
            ),
            [],
        )

    def test_ruleset_drift_is_found(self) -> None:
        want = repos.ruleset_view(repos.ruleset_body(list(wanted.DEFAULT_CHECKS()), 1))
        have = repos.ruleset_view(repos.ruleset_body(list(wanted.DEFAULT_CHECKS()), 0))
        self.assertEqual(
            github.diff(want, have),
            ["rules.pull_request.required_approving_review_count: want 1, have 0"],
        )


class PlanTests(unittest.TestCase):
    """REQ-010: who gets which Actions policy (GitHub Free differs)."""

    def paths(self, is_public: bool, is_org: bool) -> dict[str, Any]:
        return {
            path: body
            for _, _, path, body in repos.plan(
                "o", is_public, is_org, list(wanted.DEFAULT_CHECKS()), 0
            )
        }

    def test_every_personal_repo_requires_sha_pinning(self) -> None:
        for is_public in (True, False):
            self.assertTrue(
                self.paths(is_public, False)["/actions/permissions"][
                    "sha_pinning_required"
                ]
            )

    def test_org_private_repos_take_the_org_actions_policy(self) -> None:
        self.assertNotIn("/actions/permissions", self.paths(False, True))

    def test_org_repos_take_release_immutability_from_the_org(self) -> None:
        # GitHub answers 409 to the repo request once the org enforces it.
        for is_public in (True, False):
            self.assertIn("/immutable-releases", self.paths(is_public, False))
            self.assertNotIn("/immutable-releases", self.paths(is_public, True))


class SummaryTests(unittest.TestCase):
    """The closing summary counts every line of the run, per owner, repo and in "
    "total."""

    def test_totals(self) -> None:
        def items(*states: str) -> list[dict[str, str]]:
            return [{"state": st} for st in states]

        fake = [
            {
                "name": "me",
                "items": items("pass", "skip"),
                "repos": [
                    {
                        "name": "me/r",
                        "items": items("pass", "fail", "skip"),
                        "repos": [],
                    }
                ],
            },
            {"name": "org", "items": items("pass"), "repos": []},
        ]
        with (
            mock.patch.object(github, "RESULTS", fake),
            self.assertLogs(github.log) as logs,
        ):
            total = github.summary()
        self.assertEqual(total, {"pass": 3, "fail": 1, "skip": 2})
        lines = [r.getMessage() for r in logs.records]
        self.assertTrue(
            any(line.endswith("  me/r") and "[✘]   1" in line for line in lines)
        )
        self.assertIn("WARNING", [r.levelname for r in logs.records])
        # The legend comes first and names every checkbox.
        legend = lines[2]
        for mark, _ in github.MARKS.values():
            self.assertIn(mark, legend)
        self.assertIn("a feature your plan lacks", legend)
        self.assertNotIn("[ ]", legend)


class CodeqlLanguagesTests(unittest.TestCase):
    """REQ-010: CodeQL scans exactly the repo's languages, plus actions."""

    def test_languages_follow_the_code(self) -> None:
        api = FakeApi(
            {
                ("GET", "/repos/o/r/languages"): {
                    "Python": 9,
                    "C": 3,
                    "C++": 2,
                    "Shell": 1,
                    "HTML": 1,
                }
            }
        )
        self.assertEqual(
            repos.codeql_languages(api, "o/r"), ["actions", "c-cpp", "python"]
        )

    def test_no_code_is_actions_only(self) -> None:
        self.assertEqual(repos.codeql_languages(FakeApi({}), "o/r"), ["actions"])

    def test_plan_sends_the_languages(self) -> None:
        body = next(
            b
            for label, _, _, b in repos.plan("o", True, False, [], 0, languages=["go"])
            if label == "CodeQL default setup"
        )
        self.assertEqual(body["languages"], ["go"])


class WorkflowUsesTests(unittest.TestCase):
    """REQ-010: Repos may only call the shared .github reusable workflows at @main."""

    def test_only_shared_workflows_at_main_pass(self) -> None:
        text = """jobs:
  baseline:
    uses: octo-user/.github/.github/workflows/baseline.yml@main
  token:
    uses: "org/.github/.github/workflows/token.yml@main"  # org's own
  pinned:
    uses: octo-user/.github/.github/workflows/python.yml@v1
  direct:
    steps:
      - uses: actions/checkout@abc123
"""
        self.assertEqual(
            repos.bad_uses(text, "org", "octo-user"),
            [
                "octo-user/.github/.github/workflows/python.yml@v1",
                "actions/checkout@abc123",
            ],
        )

    def workflows(self, files: dict[str, str]) -> FakeApi:
        """A FakeApi serving these {name: text} workflow files for o/r."""
        responses: dict[tuple[str, str], Any] = {
            ("GET", "/repos/o/r/contents/.github/workflows"): [
                {"type": "file", "name": n, "path": f".github/workflows/{n}"}
                for n in files
            ]
        }
        for n, text in files.items():
            responses[("GET", f"/repos/o/r/contents/.github/workflows/{n}")] = {
                "content": base64.b64encode(text.encode()).decode()
            }
        return FakeApi(responses)

    def test_ci_must_call_standards(self) -> None:
        good = (
            "jobs:\n  standards:\n"
            "    uses: octo-user/.github/.github/workflows/standards.yml@main\n"
        )
        pol = dict(policy.POLICY["repo"], ci_calls="standards.yml")
        self.assertEqual(
            repos.workflow_problems(
                self.workflows({"ci.yml": good}), "o/r", "o", "octo-user", pol
            ),
            [],
        )
        old = (
            "jobs:\n  baseline:\n"
            "    uses: octo-user/.github/.github/workflows/baseline.yml@main\n"
        )
        missing = ["ci.yml: doesn't call standards.yml from .github at @main"]
        self.assertEqual(
            repos.workflow_problems(
                self.workflows({"ci.yml": old}), "o/r", "o", "octo-user", pol
            ),
            missing,
        )
        # The call only counts from ci.yml, the workflow the ruleset's checks come from.
        self.assertEqual(
            repos.workflow_problems(
                self.workflows({"other.yml": good}), "o/r", "o", "octo-user", pol
            ),
            missing,
        )
        # Without ci_calls there's no such rule.
        self.assertEqual(
            repos.workflow_problems(
                self.workflows({"other.yml": good}), "o/r", "o", "octo-user"
            ),
            [],
        )


def no_api(*args: Any) -> Any:
    """An API that's never called: listing labels reads nothing."""
    raise AssertionError("no API call expected")


def script_settings() -> set[tuple[str, str, str]]:
    """Every (area, setting, category) the tool prints, across all repo kinds."""
    found = set()
    for is_public in (True, False):
        for is_org in (True, False):
            found |= {
                ("Repo", label, "managed")
                for label, *_ in repos.plan("o", is_public, is_org, [], 0)
            }
            info = {
                "name": "r",
                "visibility": "public" if is_public else "private",
                "owner": {"login": "o", "type": "Organization" if is_org else "User"},
            }
            found |= {
                ("Repo", label, "reported")
                for label, _ in repos.repo_audits(no_api, "o/r", info)
            }
            found |= {
                ("Repo", label, "preference")
                for label, _ in repos.repo_preference_audits(no_api, "o/r", info)
            }
            found |= {
                ("Repo", label, "preference")
                for label, *_ in repos.preference_plan("o/r", is_public, is_org)
            }
    found |= {("Org", label, "managed") for label, *_ in orgs.org_plan("o", "me")}
    found |= {("Org", label, "reported") for label, _ in orgs.org_audits(no_api, "o")}
    with mock.patch.dict(github.RUN, {"app": True}):
        found |= {
            ("Org", label, "reported") for label, _ in orgs.org_audits(no_api, "o")
        }
    found |= {
        ("Org", label, "preference")
        for label, _ in orgs.org_preference_audits(no_api, "o")
    }
    found |= {
        ("Org", label, "preference") for label, *_ in orgs.org_preference_plan("o")
    }
    found |= {
        ("Personal", label, "reported")
        for label, _ in account.personal_audits(no_api, {})
    }
    found |= {
        ("Personal", label, "preference")
        for label, _ in account.personal_preference_audits(no_api, {})
    }
    return found


def fake_api(responses: dict[str, Any]) -> Api:
    """Answers GET paths from a dict; any other path is a 404."""

    def api(method: str, path: str, body: Any = None) -> Any:
        if path in responses:
            return responses[path]
        raise github.ApiError(404, "Not Found")

    return api


class NewChecksTests(unittest.TestCase):
    """REQ-008, REQ-009: the audit-added checks find what they look for."""

    def test_classic_protection_skips_ruleset_only_branches(self) -> None:
        api = fake_api(
            {
                "/repos/o/r/branches?protected=true&per_page=100&page=1": [
                    {"name": "main"},
                    {"name": "rel/1"},
                ],
                "/repos/o/r/branches/rel%2F1/protection": {},
            }
        )
        self.assertEqual(repos.classic_protection(api, "/repos/o/r"), ["rel/1"])

    def test_other_rulesets(self) -> None:
        api = fake_api(
            {
                "/repos/o/r/rulesets": [
                    {"name": repos.RULESET_NAME},
                    {"name": repos.TAG_RULESET_NAME},
                    {"name": "extra"},
                ]
            }
        )
        self.assertEqual(repos.other_rulesets(api, "/repos/o/r"), ["extra"])

    def test_repo_and_environment_variables(self) -> None:
        api = fake_api(
            {
                "/repos/o/r/actions/variables?per_page=100": {
                    "variables": [{"name": "A"}]
                },
                "/repos/o/r/agents/variables?per_page=100": {
                    "variables": [{"name": "C"}]
                },
                "/repos/o/r/environments": {"environments": [{"name": "prod"}]},
                "/repos/o/r/environments/prod/variables?per_page=100": {
                    "variables": [{"name": "B"}]
                },
            }
        )
        self.assertEqual(repos.repo_variables(api, "/repos/o/r"), ["A", "C", "prod/B"])

    def test_repo_and_environment_secrets(self) -> None:
        responses = {
            f"/repos/o/r/{kind}/secrets?per_page=100": {"secrets": [{"name": kind}]}
            for kind in ("actions", "dependabot", "agents", "codespaces")
        }
        responses["/repos/o/r/environments"] = {"environments": [{"name": "a b"}]}
        responses["/repos/o/r/environments/a%20b/secrets?per_page=100"] = {
            "secrets": [{"name": "S"}]
        }
        found = repos.repo_secrets(fake_api(responses), "/repos/o/r")
        self.assertEqual(
            found, ["actions", "dependabot", "agents", "codespaces", "a b/S"]
        )
        with mock.patch.dict(github.RUN, {"app": True}):
            found = repos.repo_secrets(fake_api(responses), "/repos/o/r")
        self.assertNotIn("codespaces", found)

    def test_environment_rules(self) -> None:
        env = "/repos/o/r/environments"
        api = fake_api(
            {
                env: {"environments": [{"name": "prod"}, {"name": "dev"}]},
                f"{env}/prod/deployment-branch-policies?per_page=100": {
                    "branch_policies": [{"name": "main"}]
                },
                f"{env}/prod/deployment_protection_rules": {
                    "custom_deployment_protection_rules": [
                        {"app": {"slug": "gate"}},
                        {},
                    ]
                },
            }
        )
        self.assertEqual(
            repos.environment_rules(api, "/repos/o/r"),
            ["prod: branch main", "prod: rule gate", "prod: rule None"],
        )

    def test_role_holders_and_no_roles_feature(self) -> None:
        base = "/orgs/o/organization-roles"
        api = fake_api(
            {
                base: {"roles": [{"id": 7, "name": "security_manager"}]},
                f"{base}/7/users?per_page=100&page=1": [{"login": "eve"}],
                f"{base}/7/teams?per_page=100&page=1": [{"slug": "sec"}],
            }
        )
        self.assertEqual(
            orgs.role_holders(api, "o"),
            ["security_manager: eve", "security_manager: team sec"],
        )
        self.assertEqual(orgs.role_holders(fake_api({}), "o"), [])

    def test_packages_outside_the_allowlist(self) -> None:
        responses: dict[str, Any] = {
            f"/user/packages?package_type={k}&per_page=100&page=1": []
            for k in github.PACKAGE_TYPES
        }
        responses["/user/packages?package_type=npm&per_page=100&page=1"] = [
            {"name": "ok", "visibility": "public"},
            {"name": "new", "visibility": "public"},
        ]
        found = github.unallowed_packages(
            fake_api(responses), "/user", "me", github.PACKAGE_TYPES, {"me:npm/ok"}
        )
        self.assertEqual(found, ["me:npm/new (public, not allowlisted)"])

    def test_archived_repo_is_checked_but_never_changed(self) -> None:
        # REQ-012: --apply only checks an archived repo.
        info = {
            "name": "r",
            "archived": True,
            "visibility": "public",
            "owner": {"login": "o", "type": "User"},
        }
        api = FakeApi({("GET", "/repos/o/r"): info})
        with mock.patch.object(repos, "item") as item:
            repos.run(api, "o/r", [], 0)
        # Managed settings and preferences alike are only read.
        self.assertEqual(
            [c for c in api.calls if c[0] != "GET" and c[1] != "/graphql"], []
        )
        self.assertIn(mock.call("skip", repos.ARCHIVED_LABEL), item.call_args_list)


class SettingsInventoryTests(unittest.TestCase):
    """REQ-003: SETTINGS.md and the script list the same settings."""

    def test_inventory_matches_script(self) -> None:
        text = (Path(__file__).resolve().parent.parent / "SETTINGS.md").read_text()
        rows = set()
        for line in text.splitlines():
            cells = [c.strip() for c in line.strip("|").split("|")]
            if line.startswith("| ") and cells[0] in ("Repo", "Org", "Personal"):
                rows.add(tuple(cells[:3]))
                self.assertTrue(cells[4], f"no purpose for {cells[1]}")
        self.assertEqual(
            rows - script_settings(), set(), "in SETTINGS.md but not the script"
        )
        self.assertEqual(
            script_settings() - rows, set(), "in the script but not SETTINGS.md"
        )


class TargetsTests(unittest.TestCase):
    """REQ-010: targets() works out each repo's required checks and approvals."""

    def setUp(self) -> None:
        # The owner's kind of setup: one shared check, old prefixes ignored, and
        # an approval in orgs.
        repo = dict(
            policy.POLICY["repo"],
            required_checks=["standards / result"],
            ignored_check_prefixes=[
                "standards / ",
                "baseline / ",
                "python / ",
                "actionlint / ",
            ],
        )
        patcher = mock.patch.dict(
            policy.POLICY,
            {"repo": repo, "repo_for": {"organization": {"required_approvals": 1}}},
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_checks_from_latest_ci_run_and_org_approval(self) -> None:
        api = FakeApi(
            {
                ("GET", "/repos/org/r"): {
                    "default_branch": "main",
                    "owner": {"type": "Organization"},
                },
                (
                    "GET",
                    "/repos/org/r/actions/workflows/ci.yml/runs"
                    "?branch=main&status=completed&per_page=1",
                ): {"workflow_runs": [{"id": 5}]},
                ("GET", "/repos/org/r/actions/runs/5/jobs?per_page=100"): {
                    "jobs": [
                        {"name": "standards / result"},
                        {"name": "standards / python"},
                        {"name": "baseline / secrets"},
                        {"name": "python / python"},
                        {"name": "integration"},
                    ]
                },
            }
        )
        # Only `result` from standards.yml is required, plus the repo's own jobs;
        # the old shared workflows' jobs (still on main before the switch) drop out.
        self.assertEqual(
            repos.targets(api, "org/r"),
            ([*policy.POLICY["repo"]["required_checks"], "integration"], 1),
        )

    def test_no_ci_run_keeps_ruleset_and_personal_needs_no_approval(self) -> None:
        # The old shared workflows' checks drop out, so moving to standards.yml can't
        # deadlock.
        current = repos.ruleset_body(
            ["baseline / secrets", "actionlint / actionlint", "e2e"], 0
        )
        api = FakeApi(
            {
                ("GET", "/repos/me/r"): {
                    "default_branch": "main",
                    "owner": {"type": "User"},
                },
                (
                    "GET",
                    "/repos/me/r/actions/workflows/ci.yml/runs"
                    "?branch=main&status=completed&per_page=1",
                ): github.ApiError(404, "no ci"),
                ("GET", "/repos/me/r/rulesets"): [
                    {"id": 9, "name": repos.RULESET_NAME}
                ],
                ("GET", "/repos/me/r/rulesets/9"): dict(current, id=9),
            }
        )
        self.assertEqual(
            repos.targets(api, "me/r"),
            ([*policy.POLICY["repo"]["required_checks"], "e2e"], 0),
        )


class OrgManualSettingsTests(unittest.TestCase):
    """REQ-010: Browser-only org settings point to the page where they're changed."""

    def test_each_setting_names_its_settings_page(self) -> None:
        labels = {key: label for label, key, _ in orgs.manual_labels()}
        self.assertEqual(
            labels["two_factor_requirement_enabled"],
            "two_factor_requirement_enabled (by hand: Settings → Authentication "
            "security)",
        )
        self.assertEqual(
            labels["members_can_create_teams"],
            "members_can_create_teams (by hand: Settings → Member privileges)",
        )

    def test_settings_not_on_free_are_not_checked(self) -> None:
        # Owner-only outside collaborator invites need Enterprise Cloud, and the
        # Free org's Member privileges page has no dependency insights option.
        org = {
            "members_can_invite_outside_collaborators": True,
            "members_can_view_dependency_insights": True,
            "display_commenter_full_name_setting_enabled": False,
            "readers_can_create_discussions": True,
        }
        self.assertNotIn(
            "members_can_invite_outside_collaborators",
            {key for _, key, _ in orgs.manual_labels()},
        )
        audits = dict(orgs.org_preference_audits(lambda *_: org, "o"))
        self.assertEqual(
            audits["member privilege preferences (Settings → Member privileges)"](),
            [],
        )


class OutputTests(unittest.TestCase):
    """REQ-013, REQ-015, REQ-016: check by default; colors only on a terminal."""

    def test_check_is_default_and_apply_is_opt_in(self) -> None:
        self.assertIsNone(cli.parse_args([]).apply)
        self.assertIs(cli.parse_args(["--apply"]).apply, True)
        self.assertEqual(cli.parse_args(["--apply", "me/repo.x"]).apply, "me/repo.x")

    def test_apply_refuses_anything_but_owner_repo(self) -> None:
        for bad in ("repo", "me/../x", "me/..", "me/r?x=1", "a/b/c", ""):
            with (
                self.subTest(bad=bad),
                mock.patch("sys.stderr"),
                self.assertRaises(SystemExit),
            ):
                cli.parse_args(["--apply", bad])

    def test_apply_one_covers_any_repo_the_policy_doesnt_skip(self) -> None:
        # REQ-008, REQ-011: forks and archived repos like any repo, unless skipped.
        def info(**kw: Any) -> dict[str, Any]:
            return dict({"full_name": "me/r", "archived": False, "fork": False}, **kw)

        with (
            mock.patch.object(cli, "cover_repo", return_value=1) as cover,
            mock.patch.object(cli, "left_out") as left,
        ):
            for kind in ({}, {"fork": True}, {"archived": True}):
                self.assertEqual(
                    cli.apply_one(lambda *a, k=kind: info(**k), "me/r", "me"), 1
                )
            self.assertEqual(cover.call_count, 3)
            left.assert_not_called()
            with mock.patch.dict(policy.POLICY, {"skip_forks": True}):
                self.assertEqual(
                    cli.apply_one(lambda *a: info(fork=True), "me/r", "me"), 0
                )
            left.assert_called_once_with("me/r", "fork, skip_forks")
            self.assertEqual(cover.call_count, 3)

    def test_no_color_off_a_terminal_or_with_no_color(self) -> None:
        with mock.patch("sys.stdout.isatty", return_value=False):
            self.assertEqual(github.paint("32", "x"), "x")
        with (
            mock.patch("sys.stdout.isatty", return_value=True),
            mock.patch.dict("os.environ", {"NO_COLOR": "1"}),
        ):
            self.assertEqual(github.paint("32", "x"), "x")
        with (
            mock.patch("sys.stdout.isatty", return_value=True),
            mock.patch.dict("os.environ", {}, clear=True),
        ):
            self.assertEqual(github.paint("32", "x"), "\033[32mx\033[0m")


class TokenTests(unittest.TestCase):
    """REQ-038: The token is only ever typed at a terminal."""

    def test_no_terminal_no_run(self) -> None:
        with (
            mock.patch("sys.stdin.isatty", return_value=False),
            self.assertRaises(SystemExit),
        ):
            cli.get_token()


if __name__ == "__main__":
    unittest.main()
