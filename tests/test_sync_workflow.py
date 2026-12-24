"""Run the sync workflow's shell steps against a throwaway repository and a stub `gh`.

The steps under test decide whether an upstream change is pushed, proposed,
commented on or left alone, so they are exercised for real (bash, git and jq)
rather than read. Nothing here touches the network or GitHub.
"""

import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "upstream-security-review.yml"

BRANCH = "upstream-sync/security-review"
NO_PR_TITLE = "Upstream /security-review changed: review upstream-sync/security-review"
FAILURE_TITLE = "Upstream /security-review sync is failing"

# A stand-in for the GitHub CLI: records every call and answers reads from files.
STUB_GH = r"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$STUB/calls"
case "$1 $2" in
  "auth setup-git") ;;
  "pr list") cat "$STUB/open_pr" ;;
  "pr view") cat "$STUB/pr_text" ;;
  "pr comment") while [ $# -gt 0 ]; do [ "$1" = --body-file ] && cat "$2" >> "$STUB/pr_text"; shift; done ;;
  "pr create") exit "$(cat "$STUB/pr_create_rc")" ;;
  "issue list") cat "$STUB/issues.json" ;;
  "issue comment" | "issue create" | "issue close") ;;
  *) echo "stub gh: unexpected call: $*" >&2; exit 64 ;;
esac
"""


def step_script(name):
    """Return the `run` script of the workflow step with this name."""
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = lines.index(f"      - name: {name}")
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


@unittest.skipUnless(all(shutil.which(tool) for tool in ("bash", "git", "jq")), "needs bash, git and jq")
class SyncWorkflowSteps(unittest.TestCase):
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

        # A default branch holding the real sync script and lock, as on GitHub.
        git(self.tmp, "init", "-q", "--bare", "-b", "main", "origin.git")
        self.origin = self.tmp / "origin.git"
        seed = self.tmp / "seed"
        (seed / "scripts").mkdir(parents=True)
        shutil.copy(ROOT / "scripts" / "upstream_sync.py", seed / "scripts")
        shutil.copytree(ROOT / "references" / "upstream", seed / "references" / "upstream")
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

    def remote_branch(self):
        out = git(self.tmp, "--git-dir", str(self.origin), "for-each-ref", "--format=%(objectname)",
                  f"refs/heads/{BRANCH}")
        return out or None

    def propose(self, body_sha, retrieved, dry_run=False):
        """One scheduled run that found the built-in prompt at body_sha, on the given day."""
        self.runs += 1
        work = self.tmp / f"run{self.runs}"
        git(self.tmp, "clone", "-q", str(self.origin), str(work))
        self.identify(work)
        lock_path = work / "references" / "upstream" / "sources.json"
        lock = json.loads(lock_path.read_text())
        lock["sources"]["builtin"].update(body_sha256=body_sha, version=f"9.0.{self.runs}", retrieved=retrieved)
        lock_path.write_text(json.dumps(lock, indent=2) + "\n")
        runner_temp = self.tmp / f"temp{self.runs}"
        runner_temp.mkdir()
        (runner_temp / "summary.md").write_text("- builtin: **changed**\n")
        fingerprint = subprocess.run(
            ["python3", "scripts/upstream_sync.py", "fingerprint"], cwd=work, check=True,
            capture_output=True, text=True).stdout.strip()
        env = {
            **os.environ, "PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}", "STUB": str(self.stub),
            "BRANCH": BRANCH, "BASE": "main", "PROPOSAL_TITLE": "Sync Anthropic /security-review upstream",
            "NO_PR_TITLE": NO_PR_TITLE, "DRY_RUN": "true" if dry_run else "false", "FINGERPRINT": fingerprint,
            "RUNNER_TEMP": str(runner_temp), "GITHUB_SERVER_URL": "https://github.example",
            "GITHUB_REPOSITORY": "owner/repo", "GIT_CONFIG_GLOBAL": os.devnull,
        }
        result = subprocess.run(["bash", "-c", step_script("Open or update the proposal")], cwd=work, env=env,
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return fingerprint, result.stdout

    def test_first_sighting_pushes_the_branch_and_opens_a_pull_request(self):
        self.propose("1" * 64, "2026-03-01")
        self.assertIsNotNone(self.remote_branch())
        self.assertEqual(len(self.calls("pr create")), 1)
        self.assertEqual(self.calls("issue"), [])

    def test_declined_state_is_not_proposed_again_on_later_days(self):
        self.propose("1" * 64, "2026-03-01")
        declined = self.remote_branch()  # the owner closed the PR without merging; the branch stays
        for day in ("2026-03-02", "2026-03-03"):
            _, out = self.propose("1" * 64, day)
            self.assertIn("already on", out)
        self.assertEqual(self.remote_branch(), declined)
        self.assertEqual(len(self.calls("pr create")), 1)

    def test_newer_state_after_a_decline_is_proposed(self):
        self.propose("1" * 64, "2026-03-01")
        declined = self.remote_branch()
        self.propose("2" * 64, "2026-03-02")
        self.assertNotEqual(self.remote_branch(), declined)
        self.assertEqual(len(self.calls("pr create")), 2)

    def test_open_pull_request_with_the_same_state_is_left_alone(self):
        fingerprint, _ = self.propose("1" * 64, "2026-03-01")
        pushed = self.remote_branch()
        (self.stub / "open_pr").write_text("7\n")
        (self.stub / "pr_text").write_text(f"Upstream fingerprint: `{fingerprint}`\n")
        for day in ("2026-03-02", "2026-03-03"):
            self.propose("1" * 64, day)
        self.assertEqual(self.calls("pr comment"), [])
        self.assertEqual(self.remote_branch(), pushed)

    def test_open_pull_request_hears_of_a_newer_state_once_and_keeps_its_branch(self):
        fingerprint, _ = self.propose("1" * 64, "2026-03-01")
        pushed = self.remote_branch()
        (self.stub / "open_pr").write_text("7\n")
        (self.stub / "pr_text").write_text(f"Upstream fingerprint: `{fingerprint}`\n")
        for day in ("2026-03-02", "2026-03-03", "2026-03-04"):
            self.propose("2" * 64, day)
        self.assertEqual(len(self.calls("pr comment")), 1)
        self.assertEqual(self.remote_branch(), pushed)  # review edits on the branch are never overwritten

    def test_without_permission_to_open_pull_requests_one_issue_tracks_the_change(self):
        (self.stub / "pr_create_rc").write_text("1")
        self.propose("1" * 64, "2026-03-01")
        self.assertEqual(len(self.calls("issue create")), 1)
        # A newer state while that issue is open: comment on it, never a second issue.
        (self.stub / "issues.json").write_text(json.dumps([
            {"number": 4, "title": NO_PR_TITLE + " (please)", "author": {"is_bot": True}},
            {"number": 5, "title": NO_PR_TITLE, "author": {"is_bot": False}},
            {"number": 9, "title": NO_PR_TITLE, "author": {"is_bot": True}},
        ]))
        self.propose("2" * 64, "2026-03-02")
        self.assertEqual(len(self.calls("issue create")), 1)
        self.assertEqual([c.split()[2] for c in self.calls("issue comment")], ["9"])

    def test_dry_run_changes_nothing(self):
        _, out = self.propose("1" * 64, "2026-03-01", dry_run=True)
        self.assertIsNone(self.remote_branch())
        self.assertIn("dry run, not executing: git push", out)
        self.assertIn("dry run, not executing: gh pr create", out)
        self.assertEqual([c for c in self.calls() if c.split()[1] in ("create", "comment", "close")], [])

    # -- the health issue

    def report(self, check, propose, issues):
        (self.stub / "issues.json").write_text(json.dumps(issues))
        (self.stub / "calls").write_text("")
        env = {
            **os.environ, "PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}", "STUB": str(self.stub),
            "FAILURE_TITLE": FAILURE_TITLE, "CHECK": check, "PROPOSE": propose,
            "GITHUB_SERVER_URL": "https://github.example", "GITHUB_REPOSITORY": "owner/repo", "GITHUB_RUN_ID": "1",
        }
        result = subprocess.run(["bash", "-c", step_script("Open, update or close the failure issue")],
                                cwd=self.tmp, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return [c for c in self.calls() if not c.startswith("issue list")]

    def test_failure_opens_one_issue_then_comments_on_it(self):
        self.assertEqual([c.split()[1] for c in self.report("failure", "skipped", [])], ["create"])
        tracked = [{"number": 3, "title": FAILURE_TITLE, "author": {"is_bot": True}}]
        self.assertEqual([c.split()[:3] for c in self.report("success", "failure", tracked)],
                         [["issue", "comment", "3"]])

    def test_recovery_closes_only_the_bots_own_exact_issue(self):
        issues = [
            {"number": 1, "title": FAILURE_TITLE + " on my fork", "author": {"is_bot": True}},
            {"number": 2, "title": FAILURE_TITLE, "author": {"is_bot": False}},
            {"number": 3, "title": FAILURE_TITLE, "author": {"is_bot": True}},
        ]
        calls = self.report("success", "skipped", issues)
        self.assertEqual([c.split()[:3] for c in calls], [["issue", "comment", "3"], ["issue", "close", "3"]])

    def test_healthy_run_with_no_issue_and_cancelled_run_do_nothing(self):
        self.assertEqual(self.report("success", "success", []), [])
        self.assertEqual(self.report("cancelled", "skipped", []), [])


class SyncWorkflowShape(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_no_token_is_granted_by_default(self):
        self.assertIn("\npermissions: {}\n", self.text)

    def test_the_job_that_reads_upstream_bytes_cannot_write(self):
        check = self.text.split("\n  check:\n")[1].split("\n  propose:\n")[0]
        self.assertIn("contents: read", check)
        self.assertNotRegex(check.split("steps:")[0], r":\s*write\b")
        self.assertIn("persist-credentials: false", check)
        self.assertNotIn("GH_TOKEN", check)

    def test_the_privileged_job_never_runs_the_upstream_check(self):
        propose = self.text.split("\n  propose:\n")[1].split("\n  report:\n")[0]
        self.assertNotIn("upstream_sync.py check", propose)
        self.assertIn("upstream_sync.py verify --base", propose)

    def test_actions_are_pinned_to_full_commit_ids(self):
        import re
        uses = re.findall(r"uses: (\S+)", self.text)
        self.assertTrue(uses)
        for ref in uses:
            self.assertRegex(ref, r"@[0-9a-f]{40}$", ref)


if __name__ == "__main__":
    unittest.main()
