"""Run the pin-update workflow's shell steps against a throwaway repository and a stub `gh`.

The steps under test decide whether a set of newer releases is pushed,
proposed, commented on or left alone, and which issues are opened, so they are
exercised for real (bash, git, jq and the real scripts/update_pins.py) rather
than read. Nothing here touches the network or GitHub.
"""

import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from asec import registry, watch

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "pin-updates.yml"
WATCH_WORKFLOW = ROOT / ".github" / "workflows" / "tool-watch.yml"

BRANCH = "pin-updates/weekly"
NO_PR_TITLE = "Pinned tools have updates: review pin-updates/weekly"
REVIEW_TITLE = "Pinned sources need review"
FAILURE_TITLE = "Weekly pin update is failing"

A, B = "a" * 40, "b" * 40
PINS = {"schema": 2, "pins": {
    "action": {"kind": "git-tag", "repo": "o/action", "tag": "v4.0.0", "commit": A},
    "agent": {"kind": "git-tag", "repo": "o/agent", "tag": "v2.0.0", "commit": B, "update": "manual",
              "note": "Read the licence first."},
}}

# A stand-in for the GitHub CLI: records every call, keeps the last text it was given, answers reads from files.
STUB_GH = r"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$STUB/calls"
keep() { while [ $# -gt 0 ]; do if [ "$1" = --body-file ]; then cat "$2" > "$STUB/last_body"; fi; shift; done; }
case "$1 $2" in
  "auth setup-git") ;;
  "pr list") cat "$STUB/open_pr" ;;
  "pr view") cat "$STUB/pr_text" ;;
  "pr comment") keep "$@"; cat "$STUB/last_body" >> "$STUB/pr_text" ;;
  "pr create") keep "$@"; exit "$(cat "$STUB/pr_create_rc")" ;;
  "issue list") cat "$STUB/issues.json" ;;
  "issue comment" | "issue create") keep "$@" ;;
  "issue close") ;;
  *) echo "stub gh: unexpected call: $*" >&2; exit 64 ;;
esac
"""


def job(name, workflow=WORKFLOW):
    """Return the text of one job of the workflow."""
    text = workflow.read_text(encoding="utf-8")
    body = text.split(f"\n  {name}:\n", 1)[1]
    return re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]


def step_script(job_name, step, workflow=WORKFLOW):
    """Return the `run` script of the step with this name in this job."""
    lines = job(job_name, workflow).splitlines()
    start = lines.index(f"      - name: {step}")
    run = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip())
    body = []
    for line in lines[run + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body)) + "\n"


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def release(number, **more):
    """A plan that moves the action to its release 4.0.<number>."""
    return {"date": "2026-03-01", "set": {"action": {"tag": f"v4.0.{number}", "commit": f"{number:040x}"}, **more}}


@unittest.skipUnless(all(shutil.which(tool) for tool in ("bash", "git", "jq", "python3")),
                     "needs bash, git, jq and python3")
class PinUpdateSteps(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.stub = self.tmp / "stub"
        self.stub.mkdir()
        gh = self.tmp / "bin" / "gh"
        gh.parent.mkdir()
        gh.write_text(STUB_GH)
        gh.chmod(0o755)
        (self.stub / "calls").write_text("")
        (self.stub / "open_pr").write_text("")  # no open pull request
        (self.stub / "pr_text").write_text("")
        (self.stub / "pr_create_rc").write_text("0")
        (self.stub / "issues.json").write_text("[]")

        # A default branch holding the real updater and a small set of pins, as on GitHub.
        git(self.tmp, "init", "-q", "--bare", "-b", "main", "origin.git")
        self.origin = self.tmp / "origin.git"
        seed = self.tmp / "seed"
        (seed / "scripts").mkdir(parents=True)
        (seed / "references").mkdir()
        shutil.copy(ROOT / "scripts" / "update_pins.py", seed / "scripts")
        (seed / "references" / "pins.json").write_text(json.dumps(PINS, indent=2) + "\n")
        (seed / "ci.yml").write_text(f"uses: o/action@{A} # v4.0.0\n")
        git(seed, "init", "-q", "-b", "main")
        self.identify(seed)
        git(seed, "add", "-A")
        git(seed, "commit", "-q", "-m", "seed")
        git(seed, "remote", "add", "origin", str(self.origin))
        git(seed, "push", "-q", "origin", "main")
        self.runs = 0

    @staticmethod
    def identify(repo):
        git(repo, "config", "user.name", "test")
        git(repo, "config", "user.email", "test@example.invalid")
        git(repo, "config", "commit.gpgsign", "false")

    def calls(self, prefix=""):
        return [c for c in (self.stub / "calls").read_text().splitlines() if c.startswith(prefix)]

    def last_body(self):
        return (self.stub / "last_body").read_text()

    def remote(self, what="%(objectname)"):
        out = git(self.tmp, "--git-dir", str(self.origin), "for-each-ref", f"--format={what}", f"refs/heads/{BRANCH}")
        return out or None

    def environment(self, runner_temp, **more):
        return {**os.environ, "PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}", "STUB": str(self.stub),
                "RUNNER_TEMP": str(runner_temp), "GITHUB_SERVER_URL": "https://github.example",
                "GITHUB_REPOSITORY": "owner/repo", "GITHUB_RUN_ID": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "BRANCH": BRANCH, "BASE": "main", "PROPOSAL_TITLE": "Update pinned tools",
                "NO_PR_TITLE": NO_PR_TITLE, "REVIEW_TITLE": REVIEW_TITLE, "FAILURE_TITLE": FAILURE_TITLE, **more}

    def stage(self, plan, job_name="propose"):
        """The step that applies a plan, in a fresh checkout. Returns (exit code, output, checkout, temp)."""
        self.runs += 1
        work, runner_temp = self.tmp / f"run{self.runs}", self.tmp / f"temp{self.runs}"
        git(self.tmp, "clone", "-q", str(self.origin), str(work))
        self.identify(work)
        runner_temp.mkdir()
        (runner_temp / "github_output").write_text("")
        text = plan if isinstance(plan, str) else json.dumps(plan)
        env = self.environment(runner_temp, PLAN=base64.b64encode(text.encode()).decode(),
                               GITHUB_OUTPUT=str(runner_temp / "github_output"))
        result = subprocess.run(["bash", "-c", step_script(job_name, "Apply the planned update")], cwd=work, env=env,
                                capture_output=True, text=True, check=False)
        return result.returncode, result.stdout + result.stderr, work, runner_temp

    def propose(self, plan, dry_run=False):
        """One run of the privileged job for this plan. Returns (the name of the release set, what it printed)."""
        code, out, work, runner_temp = self.stage(plan)
        self.assertEqual(code, 0, out)
        handed = dict(line.split("=", 1) for line in (runner_temp / "github_output").read_text().splitlines())
        self.assertEqual(list(handed), ["applied_key"])
        env = self.environment(runner_temp, KEY=handed["applied_key"], DRY_RUN="true" if dry_run else "false")
        result = subprocess.run(["bash", "-c", step_script("propose", "Open or update the proposal")], cwd=work,
                                env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return handed["applied_key"], result.stdout

    def test_first_sighting_pushes_the_update_and_opens_a_pull_request(self):
        key, _ = self.propose(release(1))
        self.assertEqual(key, "action@v4.0.1")
        self.assertEqual(self.remote("%(contents:subject)|%(contents:body)").strip(),
                         "Update pinned tools|Release set: action@v4.0.1")
        pushed = git(self.tmp, "--git-dir", str(self.origin), "show", f"{BRANCH}:ci.yml")
        self.assertEqual(pushed, f"uses: o/action@{1:040x} # v4.0.1")
        changed = git(self.tmp, "--git-dir", str(self.origin), "diff", "--name-only", "main", BRANCH)
        self.assertEqual(changed.split(), ["ci.yml", "references/pins.json"])
        self.assertEqual(len(self.calls("pr create")), 1)
        self.assertEqual(self.calls("issue"), [])
        body = self.last_body()
        self.assertIn("- **action**: v4.0.0 → v4.0.1 ([what changed](https://github.com/o/action/compare/"
                      "v4.0.0...v4.0.1)).", body)
        self.assertIn("https://github.example/owner/repo/actions/runs/1", body)
        self.assertIn("Release set: `action@v4.0.1`", body)

    def test_declined_releases_are_not_proposed_again_in_later_weeks(self):
        self.propose(release(1))
        declined = self.remote()  # the owner closed the PR without merging; the branch stays
        for day in ("2026-03-08", "2026-03-15"):
            _, out = self.propose({**release(1), "date": day})
            self.assertIn("already on", out)
        self.assertEqual(self.remote(), declined)
        self.assertEqual(len(self.calls("pr create")), 1)

    def test_a_newer_release_after_a_decline_is_proposed(self):
        self.propose(release(1))
        declined = self.remote()
        self.propose(release(2))
        self.assertNotEqual(self.remote(), declined)
        self.assertEqual(len(self.calls("pr create")), 2)

    def test_an_open_pull_request_for_the_same_releases_is_left_alone(self):
        key, _ = self.propose(release(1))
        pushed = self.remote()
        (self.stub / "open_pr").write_text("7\n")
        (self.stub / "pr_text").write_text(f"Release set: `{key}`\n")
        for day in ("2026-03-08", "2026-03-15"):
            self.propose({**release(1), "date": day})
        self.assertEqual(self.calls("pr comment"), [])
        self.assertEqual(self.remote(), pushed)

    def test_an_open_pull_request_hears_of_newer_releases_once_and_keeps_its_branch(self):
        key, _ = self.propose(release(1))
        pushed = self.remote()
        (self.stub / "open_pr").write_text("7\n")
        (self.stub / "pr_text").write_text(f"Release set: `{key}`\n")
        for day in ("2026-03-08", "2026-03-15", "2026-03-22"):
            self.propose({**release(2), "date": day})
        self.assertEqual(len(self.calls("pr comment")), 1)
        self.assertEqual(self.remote(), pushed)  # review edits on the branch are never overwritten

    def test_without_permission_to_open_pull_requests_one_issue_tracks_the_update(self):
        (self.stub / "pr_create_rc").write_text("1")
        self.propose(release(1))
        self.assertEqual(len(self.calls("issue create")), 1)
        self.assertIn("compare/main...pin-updates/weekly", self.last_body())
        # Newer releases while that issue is open: comment on it, never a second issue.
        (self.stub / "issues.json").write_text(json.dumps([
            {"number": 4, "title": NO_PR_TITLE + " (please)", "author": {"is_bot": True}},
            {"number": 5, "title": NO_PR_TITLE, "author": {"is_bot": False}},
            {"number": 9, "title": NO_PR_TITLE, "author": {"is_bot": True}},
        ]))
        self.propose(release(2))
        self.assertEqual(len(self.calls("issue create")), 1)
        self.assertEqual([c.split()[2] for c in self.calls("issue comment")], ["9"])

    def test_a_dry_run_changes_nothing(self):
        _, out = self.propose(release(1), dry_run=True)
        self.assertIsNone(self.remote())
        self.assertIn("dry run, not executing: git push", out)
        self.assertIn("dry run, not executing: gh pr create", out)
        self.assertEqual([c for c in self.calls() if c.split()[1] in ("create", "comment", "close")], [])

    def test_a_plan_that_may_not_be_applied_stops_the_job_before_anything_is_written(self):
        for plan in (release(1, agent={"tag": "v2.1.0", "commit": "c" * 40}),      # needs a person's review
                     {"date": "2026-03-01", "set": {"action": {"tag": "v5.0.0", "commit": "c" * 40}}},  # new major
                     {"date": "2026-03-01", "set": {"action": {"tag": "v3.9.9", "commit": "c" * 40}}},  # older
                     {"date": "2026-03-01", "set": {"action": {"tag": "v4.0.0", "commit": "c" * 40}}},  # not newer
                     {"date": "2026-03-01", "set": {"action": {"tag": "v4.0.1", "commit": "$(touch owned)"}}},
                     {"date": "2026-03-01", "set": {"other": {"tag": "v4.0.1", "commit": "c" * 40}}},
                     {"date": "2026-03-01", "set": {}},                             # nothing to apply
                     "not a plan"):
            for job_name in ("propose", "test"):
                with self.subTest(plan=plan, job=job_name):
                    code, out, work, runner_temp = self.stage(plan, job_name)
                    self.assertNotEqual(code, 0, out)
                    self.assertIn("::error::the planned update could not be applied", out)
                    self.assertEqual((runner_temp / "github_output").read_text(), "")
                    self.assertEqual(git(work, "status", "--porcelain"), "")
                    self.assertFalse((work / "owned").exists())
        self.assertIsNone(self.remote())
        self.assertEqual(self.calls(), [])

    def test_the_step_that_holds_the_token_refuses_an_update_with_no_name(self):
        _, _, work, runner_temp = self.stage(release(1))
        for key in ("", "action@v4.0.1 && id", "action@v4.0.1\nx"):
            env = self.environment(runner_temp, KEY=key, DRY_RUN="false")
            result = subprocess.run(["bash", "-c", step_script("propose", "Open or update the proposal")], cwd=work,
                                    env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0, key)
        self.assertEqual(self.calls(), [])
        self.assertIsNone(self.remote())

    def test_the_test_job_applies_the_same_plan_to_the_same_tree(self):
        _, _, tested, _ = self.stage(release(1), "test")
        _, _, proposed, _ = self.stage(release(1), "propose")
        self.assertEqual(git(tested, "diff"), git(proposed, "diff"))
        self.assertIn("v4.0.1", git(tested, "diff"))

    # -- the issue that lists what needs a person

    SUMMARY = ("### Updated\n- **action**: v4.0.0 → v4.0.1.\n\n### Needs a person to review (not applied)\n"
               "- **agent**: v2.0.0 → v2.1.0. Reason: marked for manual review. Read the licence first.\n"
               "  After reviewing: `python3 scripts/update_pins.py --apply --accept agent`\n\n"
               "0 of 2 pins are current.\n")

    def review(self, key, issues, expect=0):
        (self.stub / "issues.json").write_text(json.dumps(issues))
        (self.stub / "calls").write_text("")
        self.runs += 1
        runner_temp = self.tmp / f"temp{self.runs}"
        runner_temp.mkdir()
        env = self.environment(runner_temp, REVIEW_KEY=key, SUMMARY=base64.b64encode(self.SUMMARY.encode()).decode())
        result = subprocess.run(["bash", "-c", step_script("report", "List the pins that need review")],
                                cwd=self.tmp, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, expect, result.stdout + result.stderr)
        return [c for c in self.calls() if not c.startswith("issue list")]

    def test_what_needs_review_is_listed_once(self):
        key = "agent@v2.1.0"
        self.assertEqual([c.split()[1] for c in self.review(key, [])], ["create"])
        body = self.last_body()
        self.assertIn("- **agent**: v2.0.0 → v2.1.0. Reason: marked for manual review.", body)
        self.assertIn("--accept agent", body)
        self.assertNotIn("**action**", body)          # what was applied is in the pull request, not here
        self.assertIn(f"Review key: `{key}`", body)
        listed = {"title": REVIEW_TITLE, "author": {"is_bot": True}, "comments": []}
        for state, where in (("OPEN", "body"), ("CLOSED", "body"), ("CLOSED", "comment")):
            issue = {**listed, "number": 3, "state": state, "body": "", "comments": []}
            if where == "body":
                issue["body"] = f"Review key: `{key}`"
            else:
                issue["comments"] = [{"body": f"Review key: `{key}`"}]
            self.assertEqual(self.review(key, [issue]), [], f"{state} {where}")

    def test_a_newer_release_is_added_to_the_open_issue_or_opens_a_new_one(self):
        old = {"title": REVIEW_TITLE, "author": {"is_bot": True}, "body": "Review key: `agent@v2.1.0`", "comments": []}
        calls = self.review("agent@v2.2.0", [{**old, "number": 3, "state": "OPEN"}])
        self.assertEqual([c.split()[:3] for c in calls], [["issue", "comment", "3"]])
        calls = self.review("agent@v2.2.0", [{**old, "number": 3, "state": "CLOSED"}])
        self.assertEqual([c.split()[:2] for c in calls], [["issue", "create"]])

    def test_only_the_bots_own_issue_with_exactly_this_title_counts(self):
        key = "agent@v2.1.0"
        others = [
            {"number": 1, "title": REVIEW_TITLE + " soon", "author": {"is_bot": True}, "state": "OPEN",
             "body": f"Review key: `{key}`", "comments": []},
            {"number": 2, "title": REVIEW_TITLE, "author": {"is_bot": False}, "state": "OPEN",
             "body": f"Review key: `{key}`", "comments": []},
        ]
        self.assertEqual([c.split()[:2] for c in self.review(key, others)], [["issue", "create"]])

    def test_a_key_that_is_not_a_list_of_releases_is_refused(self):
        for key in ("", "agent@v2.1.0 `x`", "agent@v2.1.0\nmore", "$(id)"):
            self.assertEqual(self.review(key, [], expect=1), [], key)

    # -- the health issue

    def report(self, plan, test, propose, issues):
        (self.stub / "issues.json").write_text(json.dumps(issues))
        (self.stub / "calls").write_text("")
        env = self.environment(self.tmp, PLAN=plan, TEST=test, PROPOSE=propose)
        result = subprocess.run(["bash", "-c", step_script("report", "Open, update or close the failure issue")],
                                cwd=self.tmp, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return [c for c in self.calls() if not c.startswith("issue list")]

    def test_a_failure_in_any_job_opens_one_issue_then_comments_on_it(self):
        for results in (("failure", "skipped", "skipped"), ("success", "failure", "skipped"),
                        ("success", "success", "failure"), ("success", "timed_out", "skipped")):
            self.assertEqual([c.split()[1] for c in self.report(*results, [])], ["create"], results)
        tracked = [{"number": 3, "title": FAILURE_TITLE, "author": {"is_bot": True}}]
        self.assertEqual([c.split()[:3] for c in self.report("success", "failure", "skipped", tracked)],
                         [["issue", "comment", "3"]])

    def test_recovery_closes_only_the_bots_own_exact_issue(self):
        issues = [
            {"number": 1, "title": FAILURE_TITLE + " on my fork", "author": {"is_bot": True}},
            {"number": 2, "title": FAILURE_TITLE, "author": {"is_bot": False}},
            {"number": 3, "title": FAILURE_TITLE, "author": {"is_bot": True}},
        ]
        for results in (("success", "success", "success"), ("success", "skipped", "skipped")):
            calls = self.report(*results, issues)
            self.assertEqual([c.split()[:3] for c in calls], [["issue", "comment", "3"], ["issue", "close", "3"]])

    def test_a_healthy_run_with_no_issue_and_a_cancelled_run_do_nothing(self):
        self.assertEqual(self.report("success", "success", "success", []), [])
        self.assertEqual(self.report("success", "skipped", "skipped", []), [])
        tracked = [{"number": 3, "title": FAILURE_TITLE, "author": {"is_bot": True}}]
        self.assertEqual(self.report("success", "cancelled", "skipped", tracked), [])
        self.assertEqual(self.report("cancelled", "skipped", "skipped", tracked), [])


class PinUpdateShape(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_no_token_is_granted_by_default(self):
        self.assertIn("\npermissions: {}\n", self.text)

    def test_the_jobs_that_read_upstream_answers_or_run_new_releases_cannot_write(self):
        for name in ("plan", "test"):
            body = job(name)
            self.assertIn("contents: read", body, name)
            self.assertNotRegex(body, r":\s*write\b", name)
            self.assertIn("persist-credentials: false", body, name)
            self.assertNotIn("GH_TOKEN", body, name)
            self.assertNotIn("github.token", body, name)
            self.assertNotIn("secrets.", body, name)

    def test_the_job_that_runs_new_releases_hands_nothing_on(self):
        self.assertNotIn("outputs:", job("test"))
        self.assertNotIn("GITHUB_OUTPUT", job("test"))
        for name in ("propose", "report"):
            self.assertNotIn("needs.test.outputs", job(name), name)

    def test_new_releases_are_installed_and_run_only_after_the_plan_is_applied(self):
        body = job("test")
        order = [body.index(marker) for marker in ("update_pins.py --apply --plan", "scripts/asec tools install",
                                                   "scripts/asec tools verify", "scripts/asec tools check")]
        self.assertEqual(order, sorted(order))

    def test_the_privileged_job_asks_no_upstream_and_runs_no_tool(self):
        body = job("propose")
        self.assertRegex(body, r"needs: \[plan, test\]")
        calls = re.findall(r"python3 scripts/update_pins\.py[^\n]*", body)
        self.assertTrue(calls)
        for call in calls:
            self.assertIn("--plan ", call, call)
        for line in body.splitlines():
            if "scripts/asec" in line:
                self.assertTrue(line.strip().startswith("echo "), line)   # only named in the text it writes
        for word in ("apt-get", "pip ", "go install", "curl ", "wget ", "docker "):
            self.assertNotIn(word, body, word)

    def test_only_the_step_that_proposes_holds_the_token_that_can_write(self):
        body = job("propose")
        self.assertEqual(body.count("github.token"), 1)
        before, after = body.split("- name: Open or update the proposal")
        self.assertNotIn("GH_TOKEN", before)
        self.assertIn("GH_TOKEN: ${{ github.token }}", after)

    def test_the_job_that_writes_issues_checks_out_nothing(self):
        body = job("report")
        self.assertNotIn("actions/checkout", body)
        self.assertNotIn("python3", body)
        self.assertEqual(re.findall(r"^      (\w[\w-]*): (?:read|write)\b", body, re.M), ["issues"])

    def test_a_dry_run_and_a_run_from_another_branch_change_nothing(self):
        self.assertIn("DRY_RUN: ${{ inputs.dry_run == true || github.ref_name != "
                      "github.event.repository.default_branch }}", job("propose"))
        self.assertIn("if: always() && inputs.dry_run != true && github.ref_name == "
                      "github.event.repository.default_branch", job("report"))


class TheTwoWeeklyJobs(unittest.TestCase):
    """Between them the pin update and the release watch look after every pinned tool, and no tool twice."""

    def setUp(self):
        self.tools = registry.load()
        pins = json.loads((ROOT / "references" / "pins.json").read_text(encoding="utf-8"))["pins"]
        self.moved = sorted({tool for pin in pins.values() for tool in pin.get("tools", [])})
        self.adopted = {tool.id: tool for tool in self.tools.tools.values() if tool.status == "adopted"}

    def test_the_pin_update_names_only_adopted_tools(self):
        self.assertTrue(self.moved)
        for tool in self.moved:
            self.assertIn(tool, self.adopted, f"references/pins.json names {tool}, which is not an adopted tool")

    def test_every_tool_the_pin_update_can_move_is_named_in_the_pins_file(self):
        # A tool pinned to a Go module, a Git tag or an action release that pins.json leaves out would only be
        # reported by the watch, and its new releases would never be installed and tested before being proposed.
        for tool in self.adopted.values():
            install = tool.install
            movable = install["method"] in ("go-install", "git", "github-action") \
                or (install["method"] == "manual" and bool(install.get("repository")))
            with self.subTest(tool=tool.id):
                self.assertEqual(tool.id in self.moved, movable,
                                 "add it to references/pins.json" if movable else "the updater cannot move it")

    def test_the_watch_can_ask_about_every_pinned_tool_the_pin_update_leaves(self):
        def tags(url):
            raise AssertionError(f"a tool the pin update moves was asked about: {url}")
        rows = watch.outdated(self.tools, skip=self.moved, tag_lister=tags,
                              json_fetcher=lambda url: {"Version": "v0.0.1", "info": {"version": "0.0.1"}})
        pinned = {tool.id for tool in self.adopted.values() if watch._pinned(tool)}
        self.assertEqual({row["tool"] for row in rows if row["pinned"]}, pinned - set(self.moved))
        self.assertEqual(set(self.moved) - pinned, set())
        for row in rows:
            if row["pinned"]:
                self.assertIn(row["state"], (watch.CURRENT, watch.NEWER), row)

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("bash", "jq")), "needs bash and jq")
    def test_the_watch_leaves_out_exactly_the_tools_the_pin_update_names(self):
        for name, pins, expected in (
                ("the real pins", (ROOT / "references" / "pins.json").read_text(encoding="utf-8"), self.moved),
                ("no tools", json.dumps({"schema": 2, "pins": {"action": {"kind": "git-tag"}}}), [])):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                (work / "references").mkdir()
                (work / "references" / "pins.json").write_text(pins, encoding="utf-8")
                (work / "scripts").mkdir()
                stub = work / "scripts" / "asec"
                stub.write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/argv"\n'
                                'echo \'{"rows": [], "report": "", "fingerprint": ""}\'\n')
                stub.chmod(0o755)
                (work / "temp").mkdir()
                env = {**os.environ, "RUNNER_TEMP": str(work / "temp"), "GITHUB_OUTPUT": str(work / "temp" / "out"),
                       "GITHUB_STEP_SUMMARY": str(work / "temp" / "summary")}
                result = subprocess.run(["bash", "-c", step_script("check", "Ask upstreams", WATCH_WORKFLOW)],
                                        cwd=work, env=env, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                argv = (work / "temp" / "argv").read_text(encoding="utf-8").split("\n")[:-1]
                self.assertEqual(argv, ["tools", "outdated", "--json", "--except", *expected])


if __name__ == "__main__":
    unittest.main()
