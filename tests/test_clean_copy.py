"""History scans read a clean copy of a repository, never the repository itself.

Git obeys the settings a repository carries, and some of them make it run
programs. These tests use the real `git` and a stand-in scanner that reads
history the way Gitleaks does: with `git log -p` and the options it is given.
"""

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import install_fake, profile_raw, registry_raw

from asec import guard, parsers, registry, runner
from asec.lab import Lab

GIT = shutil.which("git", path=runner.SAFE_PATH)

# Reads history as Gitleaks does. It reports one "finding" for each commit it was shown, and one
# for each line it was shown being added that holds the word the tests plant ("marker").
SCANNER = '''#!{python}
import json, os, subprocess, sys
mode, seen, place = sys.argv[1:4]
if mode == "nothing":
    sys.exit(3)
options = sys.argv[4].split()
log = subprocess.run(["git", "-C", place, "log", "-p", "-U0", "--format=commit %H", *options],
                     capture_output=True, text=True)
with open(seen, "w") as handle:
    json.dump({{"place": place, "error": log.stderr, "env": dict(os.environ), "options": options}}, handle)
found, commit = [], ""
for line in log.stdout.splitlines():
    if line.startswith("commit "):
        commit = line.split()[1]
        found.append({{"rule": "commit", "where": commit}})
    elif line.startswith("+") and not line.startswith("+++") and "marker" in line:
        found.append({{"rule": "line", "where": commit + " " + line[1:].strip()}})
print(json.dumps(found))
'''
PROFILES = [
    profile_raw("fake-history", parser="fake",
                argv=["{bin:fake}", "history", "{out}/seen-{n}.json", "{repository}", "{history_options}"]),
    profile_raw("fake-nothing", argv=["{bin:fake}", "nothing", "{out}", "{path}"], parser="fake",
                nothing_exit_codes=[3]),
]


def fake_parser(context):
    found = []
    for invocation in context.invocations:
        found += [{"rule": item["rule"], "location": item["where"], "severity": "low", "title": item["rule"]}
                  for item in json.loads(Path(invocation["stdout"]).read_text(encoding="utf-8"))]
    return found, []


def git(directory, *arguments, check=True):
    """Run git for a fixture, with no settings but the ones given here."""
    env = {"PATH": runner.SAFE_PATH, "HOME": str(directory), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.run(
        [GIT, "-C", str(directory), "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", "-c", "protocol.file.allow=always",
         *arguments],
        check=check, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120, env=env)


def git_version():
    return runner._git_version(GIT, {"PATH": runner.SAFE_PATH}, os.sep) if GIT else None


# What a merge commit itself changed can only be listed by a Git that has --remerge-diff.
MODERN = (git_version() or (0, 0)) >= runner.REMERGE_GIT
OLD_GIT = "cannot show what a merge commit itself changed"


@unittest.skipUnless(GIT, "git is not installed")
class CleanCopyCase(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        root = Path(self._temporary.name).resolve()
        self.prefix, self.code, self.outside = root / "prefix", root / "code", root / "outside"
        self.code.mkdir()
        self.outside.mkdir()
        self.tools = registry.parse(registry_raw(profiles=PROFILES))
        install_fake(self.prefix, self.tools, script=SCANNER)
        patcher = mock.patch.dict(parsers.PARSERS, {"fake": fake_parser})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.lab = Lab(prefix=self.prefix, tools=self.tools, paths=[self.code])
        self.lab.__enter__()
        self.addCleanup(self.lab.__exit__, None, None, None)

    def repository(self, name="project", commits=2, parent=None):
        """A repository with `commits` commits, each changing notes.txt."""
        top = (parent or self.code) / name
        top.mkdir()
        git(top, "init", "-q")
        for number in range(1, commits + 1):
            (top / "notes.txt").write_text(f"version {number}\n", encoding="utf-8")
            git(top, "add", "-A")
            git(top, "commit", "-q", "-m", f"commit {number}")
        return top

    def commits(self, top, *arguments):
        return set(git(top, "rev-list", *(arguments or ("--all",))).stdout.split())

    def scan(self, top, profile="fake-history"):
        return self.lab.run(profile, str(top))

    def seen(self, result):
        return {item["location"] for item in self.lab.findings(result) if item["rule"] == "commit"}

    def lines(self, result):
        """The planted lines the scanner was shown being added: {text: the commits it was shown in}."""
        found = {}
        for item in self.lab.findings(result):
            if item["rule"] == "line":
                commit, _, text = item["location"].partition(" ")
                found.setdefault(text, set()).add(commit)
        return found

    def warnings(self, result):
        """The run's warnings, without the one an old Git on this machine always brings."""
        return [warning for warning in result.warnings if MODERN or OLD_GIT not in warning]

    def recording_git(self):
        """Put a git in front of the real one that notes each call's arguments, one call to a line."""
        record = Path(self._temporary.name) / "arguments.txt"
        directory = Path(self._temporary.name) / "bin"
        directory.mkdir()
        (directory / "git").write_text(
            f'#!/bin/sh\n{{ printf "%s\\t" "$@"; echo; }} >> {record}\nexec {GIT} "$@"\n', encoding="utf-8")
        os.chmod(directory / "git", 0o755)
        patcher = mock.patch.object(runner, "SAFE_PATH", f"{directory}:{runner.SAFE_PATH}")
        patcher.start()
        self.addCleanup(patcher.stop)
        return record

    def write(self, top, name, text, message=None):
        (top / name).write_text(text, encoding="utf-8")
        if message:
            git(top, "add", "-A")
            git(top, "commit", "-q", "-m", message)
            return git(top, "rev-parse", "HEAD").stdout.strip()


class TheCopy(CleanCopyCase):
    def test_history_is_read_from_a_copy_that_is_removed_afterwards(self):
        top = self.repository()
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.seen(result), self.commits(top))
        place = result.record["invocations"][0]["argv"][3]
        evidence = self.lab.evidence(result)
        self.assertEqual(place, str(evidence / ".home" / "repository.git"))
        self.assertFalse((evidence / ".home").exists(), "the copy of the history was left behind")
        passes = (1, 2) if MODERN else (1,)
        self.assertEqual(sorted(path.name for path in evidence.iterdir()),
                         sorted(f"{name}-{n}.{kind}" for n in passes
                                for name, kind in (("seen", "json"), ("stderr", "txt"), ("stdout", "txt"))))
        self.assertEqual(self.warnings(result), [])

    def test_every_branch_tag_and_detached_head_is_in_the_copy(self):
        top = self.repository()
        git(top, "checkout", "-q", "-b", "side")
        (top / "side.txt").write_text("on a branch\n", encoding="utf-8")
        git(top, "add", "-A")
        git(top, "commit", "-q", "-m", "on a branch")
        git(top, "tag", "kept", "HEAD")
        git(top, "checkout", "-q", "--detach", "main")
        (top / "loose.txt").write_text("on no branch\n", encoding="utf-8")
        git(top, "add", "-A")
        git(top, "commit", "-q", "-m", "on no branch")
        detached = git(top, "rev-parse", "HEAD").stdout.strip()
        self.assertNotIn(detached, self.commits(top, "--branches", "--tags"))
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.seen(result), self.commits(top, "--all", "HEAD"))
        self.assertIn(detached, self.seen(result))

    def test_a_bare_repository_is_read_too(self):
        top = self.repository()
        git(self.code, "clone", "-q", "--mirror", "--no-local", str(top), str(self.code / "mirror.git"))
        result = self.scan(self.code / "mirror.git")
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.seen(result), self.commits(top))

    def test_the_scanner_is_given_no_way_to_the_network_through_git(self):
        result = self.scan(self.repository())
        seen = json.loads((self.lab.evidence(result) / "seen-1.json").read_text(encoding="utf-8"))
        self.assertEqual((seen["env"]["GIT_ALLOW_PROTOCOL"], seen["env"]["GIT_TERMINAL_PROMPT"]), ("file", "0"))
        self.assertEqual((seen["env"]["GIT_NO_LAZY_FETCH"], seen["env"]["GIT_NO_REPLACE_OBJECTS"]), ("1", "1"))

    @unittest.skipUnless(MODERN, "this machine's Git cannot list what a merge commit itself changed")
    def test_the_scanner_is_run_once_for_each_way_of_listing_the_history(self):
        result = self.scan(self.repository())
        evidence = self.lab.evidence(result)
        options = [json.loads((evidence / f"seen-{n}.json").read_text(encoding="utf-8"))["options"]
                   for n in (1, 2)]
        everything = ["--full-history", "--all", "--diff-filter=tuxdb"]     # what Gitleaks asks for by default
        self.assertEqual(options, [[*everything, "--remerge-diff"],
                                   [*everything, "--min-parents=3", "--diff-merges=first-parent"]])
        self.assertEqual([item["status"] for item in result.record["invocations"]], ["completed"] * 2)


class SettingsOfTheScannedRepository(CleanCopyCase):
    def hostile(self):
        """A repository whose own settings make `git log -p` run a program that leaves a mark."""
        top = self.repository()
        mark = self.outside / "program-ran"
        (top / ".gitattributes").write_text("*.txt diff=fixture\n", encoding="utf-8")
        git(top, "add", "-A")
        git(top, "commit", "-q", "-m", "attributes")
        git(top, "config", "diff.fixture.textconv", f"sh -c 'touch {mark}; cat \"$1\"' --")
        return top, mark

    def test_reading_the_repository_directly_would_run_its_program(self):
        # The control: without the clean copy, this is what a history scanner triggers.
        top, mark = self.hostile()
        git(top, "log", "-p", "-U0", "--full-history", "--all")
        self.assertTrue(mark.exists(), "the fixture no longer shows the danger, so the next test proves nothing")

    def test_a_history_scan_does_not_run_it(self):
        top, mark = self.hostile()
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.seen(result), self.commits(top))
        self.assertFalse(mark.exists(), "a program named in the scanned repository's settings was run")

    def test_hooks_and_other_settings_stay_behind(self):
        top, _ = self.hostile()
        hook = top / ".git" / "hooks" / "post-checkout"
        hook.write_text(f"#!/bin/sh\ntouch {self.outside / 'hook-ran'}\n", encoding="utf-8")
        os.chmod(hook, 0o755)
        git(top, "config", "core.fsmonitor", f"touch {self.outside / 'fsmonitor-ran'}")
        git(top, "config", "core.sshCommand", f"touch {self.outside / 'ssh-ran'}")
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(sorted(path.name for path in self.outside.iterdir()), [])

    def test_refs_that_its_settings_hide_are_reported_as_not_searched(self):
        top = self.repository()
        git(top, "update-ref", "refs/hidden/secret", "HEAD~1")
        git(top, "config", "transfer.hideRefs", "refs/hidden")
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertTrue(any("refs/hidden/secret" in warning and "not searched" in warning
                            for warning in result.warnings), result.warnings)
        self.assertEqual(result.record["warnings"], result.warnings)        # kept with the run


class WhatIsNotARepositoryOfItsOwn(CleanCopyCase):
    def test_a_plain_directory_has_no_history(self):
        plain = self.code / "plain"
        plain.mkdir()
        (plain / "a.txt").write_text("content\n", encoding="utf-8")
        result = self.scan(plain)
        self.assertEqual(result.status, "not-applicable")
        self.assertIn("not the top of a Git repository", result.detail)
        self.assertEqual(result.record["invocations"], [])

    def test_a_directory_inside_a_repository_does_not_stand_for_the_whole_of_it(self):
        # The surrounding repository may hold much that the engagement does not cover.
        top = self.repository()
        (top / "docs").mkdir()
        result = self.scan(top / "docs")
        self.assertEqual(result.status, "not-applicable")

    def test_a_linked_worktree_keeps_its_history_elsewhere(self):
        main = self.repository(parent=self.outside)
        git(main, "worktree", "add", "-q", str(self.code / "tree"), "-b", "tree")
        result = self.scan(self.code / "tree")
        self.assertEqual(result.status, "failed")
        self.assertIn("kept somewhere else", result.detail)
        self.assertEqual(result.record["invocations"], [])

    def test_borrowed_objects_are_not_read(self):
        main = self.repository(parent=self.outside)
        git(self.code, "clone", "-q", "--shared", str(main), str(self.code / "borrower"))
        result = self.scan(self.code / "borrower")
        self.assertEqual(result.status, "failed")
        self.assertIn("borrows its history", result.detail)

    def test_a_link_out_of_the_repository_is_not_followed(self):
        other = self.repository(parent=self.outside)
        top = self.repository("linked")
        shutil.rmtree(top / ".git" / "objects")
        os.symlink(other / ".git" / "objects", top / ".git" / "objects")
        result = self.scan(top)
        self.assertEqual(result.status, "failed")
        self.assertIn("leads out of the directory", result.detail)

    def test_a_link_that_stays_inside_is_fine(self):
        top = self.repository()
        os.symlink("HEAD", top / ".git" / "HEAD-again")
        self.assertEqual(self.scan(top).status, "completed")

    def test_a_shallow_clone_is_reported_as_missing_history(self):
        main = self.repository(parent=self.outside, commits=3)
        git(self.code, "clone", "-q", "--depth", "1", f"file://{main}", str(self.code / "shallow"))
        result = self.scan(self.code / "shallow")
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(len(self.seen(result)), 1)
        self.assertTrue(any("shallow clone" in warning for warning in result.warnings), result.warnings)


class WhatElseAHistoryHolds(CleanCopyCase):
    """Commits that no branch leads to, and changes that no ordinary listing of commits shows."""

    def test_a_commit_that_was_amended_or_reset_away_is_searched(self):
        top = self.repository()
        amended = self.write(top, "a.txt", "marker amended\n", "oops")
        self.write(top, "a.txt", "nothing here\n")
        git(top, "add", "-A")
        git(top, "commit", "-q", "--amend", "-m", "better")
        dropped = self.write(top, "b.txt", "marker reset\n", "oops again")
        git(top, "reset", "-q", "--hard", "HEAD~1")
        self.assertFalse({amended, dropped} & self.commits(top), "the fixture's commits are still on a branch")
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.lines(result), {"marker amended": {amended}, "marker reset": {dropped}})
        self.assertEqual(self.warnings(result), [])
        self.assertFalse(list(self.lab.evidence(result).glob("reflog-*")), "scratch files were left behind")

    def test_what_a_linked_worktree_had_checked_out_is_searched(self):
        top = self.repository()
        tree = self.outside / "tree"
        git(top, "worktree", "add", "-q", "--detach", str(tree))
        only = self.write(tree, "w.txt", "marker worktree\n", "in the worktree")
        git(tree, "checkout", "-q", "--detach", "HEAD~1")
        self.assertNotIn(only, self.commits(top))
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.lines(result), {"marker worktree": {only}})

    @unittest.skipUnless(MODERN, "this machine's Git cannot list what a merge commit itself changed")
    def test_every_stash_is_searched_whatever_it_holds(self):
        top = self.repository()
        for name in ("unstaged", "staged", "wide-unstaged", "wide-staged"):
            self.write(top, f"{name}.txt", "nothing here\n")
        git(top, "add", "-A")
        git(top, "commit", "-q", "-m", "files")
        self.write(top, "unstaged.txt", "marker unstaged\n")
        git(top, "stash", "-q")
        self.write(top, "staged.txt", "marker staged\n")
        git(top, "add", "-A")
        git(top, "stash", "-q")
        self.write(top, "wide-staged.txt", "marker wide staged\n")
        git(top, "add", "-A")
        self.write(top, "wide-unstaged.txt", "marker wide unstaged\n")
        self.write(top, "wide-untracked.txt", "marker wide untracked\n")
        git(top, "stash", "-q", "-u")                        # this one has three parents
        newest = git(top, "rev-parse", "refs/stash").stdout.strip()
        self.assertEqual(len(git(top, "rev-list", "--parents", "-1", newest).stdout.split()), 4)
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(set(self.lines(result)), {
            "marker unstaged", "marker staged", "marker wide staged", "marker wide unstaged",
            "marker wide untracked"})
        self.assertIn(newest, self.lines(result)["marker wide unstaged"])
        self.assertEqual(self.warnings(result), [])

    @unittest.skipUnless(MODERN, "this machine's Git cannot list what a merge commit itself changed")
    def test_what_a_merge_itself_changed_is_searched(self):
        top = self.repository()
        git(top, "checkout", "-q", "-b", "side")
        self.write(top, "side.txt", "marker from the branch\n", "side work")
        self.write(top, "both.txt", "the side's version\n", "side's both")
        git(top, "checkout", "-q", "main")
        self.write(top, "both.txt", "main's version\n", "main's both")
        self.assertNotEqual(git(top, "merge", "-q", "side", check=False).returncode, 0)     # a conflict
        self.write(top, "both.txt", "marker settled by hand\n")
        self.write(top, "extra.txt", "marker slipped into the merge\n")
        git(top, "add", "-A")
        git(top, "commit", "-q", "-m", "merge side")
        merge = git(top, "rev-parse", "HEAD").stdout.strip()
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        found = self.lines(result)
        self.assertEqual(found["marker settled by hand"], {merge})
        self.assertEqual(found["marker slipped into the merge"], {merge})
        # What the branch brought in is reported where it was written, and not again at the merge.
        self.assertEqual(len(found["marker from the branch"]), 1)
        self.assertNotIn(merge, found["marker from the branch"])

    @unittest.skipUnless(MODERN, "this machine's Git cannot list what a merge commit itself changed")
    def test_a_merge_of_more_than_two_branches_is_compared_with_its_first_parent(self):
        top = self.repository()
        for name in ("one", "two"):
            git(top, "checkout", "-q", "-b", name, "main")
            self.write(top, f"{name}.txt", "nothing here\n", name)
        git(top, "checkout", "-q", "main")
        self.write(top, "main.txt", "nothing here\n", "main moves on")
        git(top, "merge", "-q", "--no-commit", "one", "two")
        self.write(top, "extra.txt", "marker in a wide merge\n")
        git(top, "add", "-A")
        git(top, "commit", "-q", "-m", "merge two branches")
        merge = git(top, "rev-parse", "HEAD").stdout.strip()
        self.assertEqual(len(git(top, "rev-list", "--parents", "-1", merge).stdout.split()), 4)
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.lines(result), {"marker in a wide merge": {merge}})

    def test_a_commit_that_a_replacement_ref_hides_is_searched_as_it_is(self):
        top = self.repository()
        bad = self.write(top, "a.txt", "marker replaced\n", "with the marker")
        self.write(top, "a.txt", "nothing here\n", "take it out")
        git(top, "checkout", "-q", "--detach", f"{bad}~1")
        clean = self.write(top, "a.txt", "nothing here\n", "without the marker")
        git(top, "checkout", "-q", "main")
        git(top, "replace", bad, clean)
        git(top, "reflog", "expire", "--expire=now", "--all")
        # The control: read in place, the repository shows the replacement and not the commit.
        self.assertNotIn("marker replaced", git(top, "log", "-p", "--all").stdout)
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.lines(result), {"marker replaced": {bad}})
        self.assertIn(clean, self.seen(result))                  # the replacement is searched as well

    def test_a_reflog_entry_for_a_commit_that_is_gone_does_not_hide_the_others(self):
        top = self.repository()
        dropped = self.write(top, "b.txt", "marker reset\n", "oops")
        git(top, "reset", "-q", "--hard", "HEAD~1")
        with open(top / ".git" / "logs" / "HEAD", "a", encoding="utf-8") as log:
            log.write(f"{'0' * 40} {'ab' * 20} fixture <fixture@example.invalid> 1798000000 +0000\tcommit: gone\n")
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.lines(result), {"marker reset": {dropped}})
        warnings = self.warnings(result)
        self.assertEqual(len(warnings), 1, warnings)
        self.assertRegex(warnings[0], r"^1 of the \d+ commits that the repository's reflog names could not be "
                                      r"copied, so they were not searched")
        evidence = self.lab.evidence(result)
        self.assertIn("ab" * 20, (evidence / "reflog-stderr.txt").read_text(encoding="utf-8"))
        self.assertEqual(sorted(path.name for path in evidence.glob("reflog-*")), ["reflog-stderr.txt"])

    def test_a_reflog_entry_that_names_no_commit_does_not_upset_the_search(self):
        top = self.repository()
        tree = git(top, "rev-parse", "HEAD^{tree}").stdout.strip()
        blob = git(top, "rev-parse", "HEAD:notes.txt").stdout.strip()
        with open(top / ".git" / "logs" / "HEAD", "a", encoding="utf-8") as log:
            for value in (tree, blob):
                log.write(f"{'0' * 40} {value} fixture <fixture@example.invalid> 1 +0000\tx\n")
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.seen(result), self.commits(top))
        self.assertEqual(self.warnings(result), [])

    def test_no_more_reflog_commits_are_looked_for_than_the_limit(self):
        top = self.repository(commits=4)
        with mock.patch.object(runner, "MAX_REFLOG_COMMITS", 2):
            result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.seen(result), self.commits(top))
        self.assertTrue(any("names more than 2 commits; only the newest 2 were looked for" in warning
                            for warning in result.warnings), result.warnings)

    def test_no_more_requests_are_made_than_the_limit(self):
        top = self.repository(commits=3)
        kept = self.write(top, "b.txt", "marker reset\n", "oops")
        git(top, "reset", "-q", "--hard", "HEAD~1")
        with open(top / ".git" / "logs" / "HEAD", "a", encoding="utf-8") as log:
            for number in range(1, 9):               # dated long ago, so the real commits are asked for first
                log.write(f"{'0' * 40} {number:040x} f <f@example.invalid> 1 +0000\tgone\n")
        record = self.recording_git()
        with mock.patch.object(runner, "MAX_REFLOG_REQUESTS", 3):
            result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(sum("\tfetch\t" in line for line in record.read_text(encoding="utf-8").splitlines()), 3)
        missed = [warning for warning in result.warnings if "could not be copied" in warning]
        self.assertEqual(len(missed), 1, result.warnings)
        # Names that were never asked for are counted as not searched, the good ones with the bad.
        self.assertGreater(int(missed[0].split()[0]), 8)
        self.assertIn(kept, git(top, "rev-list", "-g", "HEAD").stdout)

    def test_a_reflog_too_large_to_read_is_reported(self):
        top = self.repository()
        with mock.patch.object(runner, "MAX_REFLOG_BYTES", 10):
            result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertTrue(any("reflog files could not be read, or together they are larger than asec reads"
                            in warning for warning in result.warnings), result.warnings)


class ARepositoryThatClaimsToBeAPartialClone(CleanCopyCase):
    """Git fetches what a partial clone lacks from wherever its settings say, with a program they name."""

    def hostile(self, hidden=True):
        top = self.repository(commits=1)
        mark = self.outside / "program-ran"
        blob = git(top, "rev-parse", "HEAD:notes.txt").stdout.strip()
        (top / ".git" / "objects" / blob[:2] / blob[2:]).unlink()            # so that something is missing
        settings = (f'[remote "origin"]\n\turl = {self.outside / "elsewhere"}\n\tpromisor = true\n'
                    f'\tuploadpack = touch {mark};\n')
        if hidden:                                           # in a file that the main one only points to
            (top / ".git" / "more.cfg").write_text(settings, encoding="utf-8")
            settings = "[include]\n\tpath = more.cfg\n"
        with open(top / ".git" / "config", "a", encoding="utf-8") as config:
            config.write(settings)
        return top, mark

    def clone(self, top, **env):
        return subprocess.run(
            [GIT, "clone", "--mirror", "--no-local", "--quiet", "--", str(top / ".git"),
             str(self.outside / "copy.git")], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120,
            check=False, env={**runner._base_environment(self.outside), **env})

    def test_copying_it_plainly_would_run_its_program(self):
        # The control. Git refuses to fetch for a repository it is serving since its 2024 security
        # releases; GIT_NO_LAZY_FETCH=0 turns that off, which is how an older Git behaves.
        top, mark = self.hostile()
        self.clone(top, GIT_NO_LAZY_FETCH="0")
        self.assertTrue(mark.exists(), "the fixture no longer shows the danger, so the next test proves nothing")

    def test_a_history_scan_does_not_run_it_even_where_git_would(self):
        top, mark = self.hostile()
        environment = runner._base_environment
        with mock.patch.object(runner, "_base_environment",
                               lambda home: {**environment(home), "GIT_NO_LAZY_FETCH": "0"}):
            result = self.scan(top)
        self.assertFalse(mark.exists(), "a program named in the scanned repository's settings was run")
        self.assertEqual(result.status, "failed")
        self.assertIn("could not make a clean copy", result.detail)
        self.assertIn("not allowed", (self.lab.evidence(result) / "clone-stderr.txt").read_text(encoding="utf-8"))

    def test_nor_does_it_with_git_as_it_is(self):
        top, mark = self.hostile()
        result = self.scan(top)
        self.assertFalse(mark.exists(), "a program named in the scanned repository's settings was run")
        self.assertEqual(result.status, "failed")

    def test_one_that_says_so_openly_is_refused_before_git_is_run(self):
        top, mark = self.hostile(hidden=False)
        result = self.scan(top)
        self.assertEqual(result.status, "failed")
        self.assertIn("it is a partial clone", result.detail)
        self.assertIn("scan a full clone instead", result.detail)
        self.assertFalse(mark.exists())
        self.assertFalse((self.lab.evidence(result) / "clone-stderr.txt").exists(), "Git was run all the same")

    def test_the_commits_of_a_reflog_are_fetched_with_the_same_care(self):
        top = self.repository()
        self.write(top, "b.txt", "marker reset\n", "oops")
        git(top, "reset", "-q", "--hard", "HEAD~1")
        record = self.recording_git()
        directory = record.parent / "bin"
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        fetches = [line.rstrip("\t").split("\t") for line in record.read_text(encoding="utf-8").splitlines()
                   if "\tfetch\t" in line]
        self.assertEqual(len(fetches), 1)
        arguments = fetches[0]
        self.assertEqual(arguments[arguments.index("--upload-pack") + 1],
                         f"GIT_ALLOW_PROTOCOL= {directory / 'git'} upload-pack")
        self.assertEqual(arguments[arguments.index("--") + 1], str(top / ".git"))
        self.assertTrue(all(":refs/asec/reflog/" in item for item in arguments[arguments.index("--") + 2:]))


class WhenTheCopyCannotBeMade(CleanCopyCase):
    def stand_in_git(self, body):
        directory = Path(self._temporary.name) / "bin"
        directory.mkdir()
        (directory / "git").write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        os.chmod(directory / "git", 0o755)
        patcher = mock.patch.object(runner, "SAFE_PATH", f"{directory}:{runner.SAFE_PATH}")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_copy_is_fetched_over_gits_transport_with_every_ref(self):
        # --no-local makes Git fetch the history instead of copying the directory's files.
        top = self.repository()
        record = Path(self._temporary.name) / "arguments.txt"
        self.stand_in_git(f'{{ printf "%s\\t" "$@"; echo; }} >> {record}\nexec {GIT} "$@"')
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        calls = record.read_text(encoding="utf-8").splitlines()             # the copy, then the scanner's own
        arguments = calls[0].rstrip("\t").split("\t")
        self.assertEqual(arguments[:5], ["clone", "--mirror", "--no-local", "--quiet", "--upload-pack"])
        # The side that hands the repository over is allowed no transport of its own.
        self.assertEqual(arguments[5], f"GIT_ALLOW_PROTOCOL= {Path(self._temporary.name) / 'bin' / 'git'} "
                                       "upload-pack")
        self.assertEqual(arguments[6:8], ["--", str(top / ".git")])
        self.assertTrue(arguments[8].endswith("/.home/repository.git"))
        self.assertEqual(len(arguments), 9)

    def test_a_failed_copy_fails_the_run_and_keeps_what_git_said(self):
        top = self.repository()
        self.stand_in_git("echo 'fatal: the repository is damaged' >&2; exit 128")
        result = self.scan(top)
        self.assertEqual(result.status, "failed")
        self.assertIn("could not make a clean copy", result.detail)
        self.assertIn("exit code 128", result.detail)
        self.assertIn("is damaged", (self.lab.evidence(result) / "clone-stderr.txt").read_text(encoding="utf-8"))
        self.assertEqual(result.record["invocations"], [])

    def test_a_repository_that_another_user_owns_is_explained(self):
        # Git's own advice here is to change a setting in the home directory, which asec does not use.
        top = self.repository()
        self.stand_in_git("echo \"fatal: detected dubious ownership in repository at '$7'\" >&2; exit 128")
        result = self.scan(top)
        self.assertEqual(result.status, "failed")
        self.assertIn("another user owns it", result.detail)
        self.assertIn("as the user who owns the directory", result.detail)

    def test_a_grafts_file_is_named_as_the_reason(self):
        top = self.repository(commits=3)
        head = git(top, "rev-parse", "HEAD").stdout.strip()
        (top / ".git" / "info").mkdir(exist_ok=True)
        (top / ".git" / "info" / "grafts").write_text(head + "\n", encoding="utf-8")   # HEAD as a first commit
        result = self.scan(top)
        self.assertEqual(result.status, "failed", result.detail)
        self.assertIn("grafts file (info/grafts)", result.detail)
        self.assertIn("clone-stderr.txt", result.detail)

    def test_a_stop_file_stops_the_copy(self):
        top = self.repository()
        self.stand_in_git("sleep 60")
        timer = threading.Timer(0.8, lambda: (self.lab.directory / "STOP").write_text("stop\n", encoding="utf-8"))
        timer.start()
        self.addCleanup(timer.cancel)
        started = time.monotonic()
        result = self.scan(top)
        self.assertEqual(result.status, "stopped")
        self.assertLess(time.monotonic() - started, 20)

    def test_the_time_limit_covers_the_copy(self):
        top = self.repository()
        self.stand_in_git("sleep 60")
        tools = registry.parse(registry_raw(profiles=[dict(PROFILES[0], timeout_seconds=1)]))
        self.lab.tools = tools
        with mock.patch.object(guard, "MIN_SECONDS", 1):
            result = self.scan(top)
        self.assertEqual(result.status, "incomplete")
        self.assertIn("nothing was searched", result.detail)

    def test_without_git_the_run_fails_with_the_reason(self):
        top = self.repository()
        empty = Path(self._temporary.name) / "empty"
        empty.mkdir()
        with mock.patch.object(runner, "SAFE_PATH", str(empty)):
            code = runner._clean_copy(str(top), empty, empty, lambda: None, [])
        self.assertEqual(code[:3], (None, None, "failed"))
        self.assertIn("git was not found", code[3])

    def test_an_older_git_is_used_with_a_warning_about_what_it_cannot_list(self):
        top = self.repository()
        self.stand_in_git(f'[ "$1" = "--version" ] && {{ echo "git version 2.34.1"; exit 0; }}\nexec {GIT} "$@"')
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(self.seen(result), self.commits(top))
        self.assertEqual(len(result.record["invocations"]), 1)
        seen = json.loads((self.lab.evidence(result) / "seen-1.json").read_text(encoding="utf-8"))
        self.assertEqual(seen["options"], ["--full-history", "--all", "--diff-filter=tuxdb"])
        self.assertEqual(len(result.warnings), 1, result.warnings)
        self.assertIn("this machine's Git is version 2.34. Before 2.36, Git cannot show what a merge commit "
                      "itself changed", result.warnings[0])
        self.assertIn("were not searched", result.warnings[0])

    def test_a_git_that_does_not_give_its_version_is_treated_as_old(self):
        top = self.repository()
        self.stand_in_git(f'[ "$1" = "--version" ] && exit 0\nexec {GIT} "$@"')
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(len(result.record["invocations"]), 1)
        self.assertIn("an unknown version", result.warnings[0])


class AToolThatFoundNothingToCheck(CleanCopyCase):
    def test_its_exit_code_makes_the_run_not_applicable_rather_than_failed_or_clean(self):
        result = self.scan(self.code, profile="fake-nothing")
        self.assertEqual(result.status, "not-applicable")
        self.assertIn("found nothing it could check in what it was given; see stderr-1.txt", result.detail)
        self.assertEqual(result.record["invocations"][0]["exit_code"], 3)
        self.assertEqual(self.lab.findings(result), [])


class GitDirectories(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name).resolve()

    def test_ref_names_are_read_from_loose_and_packed_refs(self):
        store = self.root / "store"
        (store / "refs" / "heads" / "feature").mkdir(parents=True)
        (store / "refs" / "heads" / "main").write_text("0" * 40 + "\n", encoding="utf-8")
        (store / "refs" / "heads" / "feature" / "x").write_text("1" * 40 + "\n", encoding="utf-8")
        (store / "refs" / "heads" / "main.lock").write_text("", encoding="utf-8")
        (store / "packed-refs").write_text(
            "# pack-refs with: peeled fully-peeled sorted\n" + "2" * 40 + " refs/tags/v1\n^" + "3" * 40 + "\n",
            encoding="utf-8")
        self.assertEqual(runner._ref_names(store), {"refs/heads/main", "refs/heads/feature/x", "refs/tags/v1"})

    def test_a_directory_with_no_git_data_is_not_a_repository(self):
        self.assertEqual(runner._git_directory(str(self.root)), (None, None))

    def test_a_pointer_file_is_not_followed(self):
        (self.root / ".git").write_text("gitdir: /somewhere/else\n", encoding="utf-8")
        store, why = runner._git_directory(str(self.root))
        self.assertIsNone(store)
        self.assertIn("not a directory", why)

    def reflog(self, store, name, *entries):
        path = store / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"{before} {after} A Name <a@example.invalid> {when} +0000\tcommit: x\n"
                                for before, after, when in entries), encoding="utf-8")

    def test_reflog_commits_are_read_newest_first_from_every_reflog(self):
        store = self.root / "store"
        zero, a, b, c, d = "0" * 40, "a" * 40, "b" * 40, "c" * 40, "d" * 64
        self.reflog(store, "logs/HEAD", (zero, a, 100), (a, b, 300))
        self.reflog(store, "logs/refs/heads/main", (zero, a, 100), (a, b, 300))
        self.reflog(store, "logs/refs/stash", (zero, d, 200))                # an id of the longer kind
        self.reflog(store, "worktrees/other/logs/HEAD", (zero, c, 400))
        (store / "logs" / "junk").write_text("not a reflog line\nshort 12\n\n", encoding="utf-8")
        # An entry dates both the commit it arrived at and the one it left; ties go by name.
        self.assertEqual(runner._reflog_ids(str(store)), ([c, a, b, d], False, 0))

    def test_a_name_with_spaces_does_not_confuse_the_reading(self):
        store = self.root / "store"
        (store / "logs").mkdir(parents=True)
        (store / "logs" / "HEAD").write_text(
            f"{'1' * 40} {'2' * 40} A Person With Many Names <a@example.invalid> 500 +0100\tcommit: message "
            f"{'3' * 40} tab\tmore\n", encoding="utf-8")
        self.assertEqual(runner._reflog_ids(str(store)), (["1" * 40, "2" * 40], False, 0))

    def test_reflog_reading_has_limits(self):
        store = self.root / "store"
        self.reflog(store, "logs/HEAD", *[("0" * 40, f"{number:040x}", number) for number in range(1, 6)])
        with mock.patch.object(runner, "MAX_REFLOG_COMMITS", 2):
            self.assertEqual(runner._reflog_ids(str(store)), ([f"{5:040x}", f"{4:040x}"], True, 0))
        with mock.patch.object(runner, "MAX_REFLOG_BYTES", 10):
            self.assertEqual(runner._reflog_ids(str(store)), ([], False, 1))
        os.symlink(store / "logs" / "HEAD", store / "logs" / "again")
        self.assertEqual(runner._reflog_ids(str(store))[2], 1)              # a link is not read through

    def test_a_repository_without_reflogs_has_none(self):
        self.assertEqual(runner._reflog_ids(str(self.root)), ([], False, 0))

    def test_the_serving_command_allows_no_transport_and_quotes_the_program(self):
        self.assertEqual(runner._serving("/usr/bin/git"), "GIT_ALLOW_PROTOCOL= /usr/bin/git upload-pack")
        self.assertEqual(runner._serving("/opt/my tools/git"), "GIT_ALLOW_PROTOCOL= '/opt/my tools/git' upload-pack")

    def test_partial_clone_settings_are_recognised_however_they_are_written(self):
        for text in ('[remote "origin"]\n\tpromisor = true\n', "[extensions]\n\tPartialClone = origin\n",
                     '[REMOTE "x"]\n  PROMISOR=1\n'):
            with self.subTest(text=text):
                top = Path(tempfile.mkdtemp(dir=self.root))
                (top / ".git").mkdir()
                (top / ".git" / "config").write_text("[core]\n\tbare = false\n" + text, encoding="utf-8")
                store, why = runner._git_directory(str(top))
                self.assertIsNone(store)
                self.assertIn("partial clone", why)


class TheCommitThatWasScanned(CleanCopyCase):
    """A run of a code profile records which commit was checked out, read from the repository's files."""

    def head(self, top):
        return git(top, "rev-parse", "HEAD").stdout.strip()

    def test_a_branch_a_packed_branch_and_no_branch(self):
        top = self.repository()
        self.assertEqual(runner.source_of(str(top)), {"commit": self.head(top), "ref": "refs/heads/main"})
        git(top, "pack-refs", "--all")
        self.assertFalse((top / ".git" / "refs" / "heads" / "main").exists())
        self.assertEqual(runner.source_of(str(top)), {"commit": self.head(top), "ref": "refs/heads/main"})
        git(top, "checkout", "-q", "--detach", "HEAD~1")
        self.assertEqual(runner.source_of(str(top)), {"commit": self.head(top), "ref": None})

    def test_a_bare_repository(self):
        top = self.repository()
        git(self.code, "clone", "-q", "--bare", str(top), "bare.git")
        self.assertEqual(runner.source_of(str(self.code / "bare.git")),
                         {"commit": self.head(top), "ref": "refs/heads/main"})

    def test_where_there_is_no_commit_to_name_nothing_is_recorded(self):
        empty = self.code / "empty"
        empty.mkdir()
        git(empty, "init", "-q")
        self.assertIsNone(runner.source_of(str(empty)))                      # a branch with no commit yet
        top = self.repository()
        (top / "inner").mkdir()
        self.assertIsNone(runner.source_of(str(top / "inner")))              # not the top of the repository
        git(top, "worktree", "add", "-q", str(self.code / "linked"))
        self.assertIsNone(runner.source_of(str(self.code / "linked")))       # its refs are kept in the main clone
        self.assertIsNone(runner.source_of(str(self.outside)))

    def test_the_run_record_holds_it(self):
        top = self.repository()
        result = self.scan(top)
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(result.record["source"], {"commit": self.head(top), "ref": "refs/heads/main"})
        (top / "inner").mkdir()
        self.assertIsNone(self.lab.run("fake-nothing", str(top / "inner")).record["source"])


class TheCommitIsReadWithCare(unittest.TestCase):
    """The files that name the commit belong to whoever made the repository."""

    ID, OTHER = "a" * 40, "b" * 40

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name).resolve()
        self.top, self.outside = self.root / "top", self.root / "outside"
        (self.top / ".git" / "refs" / "heads").mkdir(parents=True)
        (self.top / ".git" / "objects").mkdir()
        self.outside.mkdir()
        self.write("refs/heads/main", self.ID + "\n")

    def write(self, name, text):
        path = self.top / ".git" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def source(self, head):
        self.write("HEAD", head)
        return runner.source_of(str(self.top))

    def test_the_plain_case(self):
        self.assertEqual(self.source("ref: refs/heads/main\n"), {"commit": self.ID, "ref": "refs/heads/main"})
        self.assertEqual(self.source("c" * 64 + "\n"), {"commit": "c" * 64, "ref": None})   # a SHA-256 repository

    def test_a_ref_name_cannot_lead_out_of_the_repository(self):
        (self.outside / "main").write_text(self.OTHER + "\n", encoding="utf-8")
        (self.root / "refs").mkdir()
        (self.root / "refs" / "x").write_text(self.OTHER + "\n", encoding="utf-8")
        for head in ("ref: refs/../../outside/main", "ref: ../outside/main", f"ref: {self.outside}/main",
                     "ref: refs/heads/../../../../outside/main", "ref: refs//heads/main", "ref: refs", "ref: ",
                     "ref: refs\\heads\\main", "ref: refs/heads/ma in", "ref: refs/" + "x" * 300, "main", ""):
            with self.subTest(head=head):
                self.assertIsNone(self.source(head + "\n"))

    def test_a_link_out_of_the_repository_is_not_read_through(self):
        (self.outside / "main").write_text(self.OTHER + "\n", encoding="utf-8")
        os.symlink(self.outside, self.top / ".git" / "refs" / "remote")
        self.assertIsNone(self.source("ref: refs/remote/main\n"))
        (self.top / ".git" / "refs" / "heads" / "main").unlink()
        os.symlink(self.outside / "main", self.top / ".git" / "refs" / "heads" / "main")
        self.assertIsNone(self.source("ref: refs/heads/main\n"))
        (self.outside / "HEAD").write_text(self.OTHER + "\n", encoding="utf-8")
        (self.top / ".git" / "HEAD").unlink()
        os.symlink(self.outside / "HEAD", self.top / ".git" / "HEAD")
        self.assertIsNone(runner.source_of(str(self.top)))

    def test_a_link_inside_the_repository_is_not_the_last_step_either(self):
        self.write("refs/heads/real", self.ID + "\n")
        os.symlink(self.top / ".git" / "refs" / "heads" / "real", self.top / ".git" / "refs" / "heads" / "alias")
        self.assertIsNone(self.source("ref: refs/heads/alias\n"))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "this system has no named pipes")
    def test_a_named_pipe_does_not_hold_the_run(self):
        (self.top / ".git" / "HEAD").unlink(missing_ok=True)
        os.mkfifo(self.top / ".git" / "HEAD")
        answer = []
        reader = threading.Thread(target=lambda: answer.append(runner.source_of(str(self.top))), daemon=True)
        reader.start()
        reader.join(10)
        self.assertEqual(answer, [None], "reading HEAD waited on a named pipe")

    def test_files_that_are_too_large_or_hold_something_else_are_not_believed(self):
        self.assertIsNone(self.source("ref: refs/heads/main" + " " * 2000 + "\n"))
        self.write("refs/heads/main", "not a commit\n")
        self.assertIsNone(self.source("ref: refs/heads/main\n"))
        self.write("packed-refs", f"# pack-refs with: peeled\n{self.OTHER} refs/heads/main\n^{self.ID}\n")
        self.assertEqual(self.source("ref: refs/heads/main\n"), {"commit": self.OTHER, "ref": "refs/heads/main"})
        with mock.patch.object(runner, "MAX_PACKED_REFS_BYTES", 10):
            self.assertIsNone(self.source("ref: refs/heads/main\n"))

    def test_a_name_git_would_not_allow_is_not_looked_up(self):
        # Git refuses a space, a control character and a backslash in a ref name; a HEAD that names one is not Git's.
        for name in ("refs/heads/ma in", "refs/heads/tab\there", "refs/heads/back\\slash", "refs/heads/del\x7f"):
            with self.subTest(name=name):
                self.write(name, self.ID + "\n")
                self.assertIsNone(self.source(f"ref: {name}\n"))

    def test_invisible_characters_in_a_branch_name_are_not_kept(self):
        name = "refs/heads/release\u202egnp.exe"
        self.write(name, self.ID + "\n")
        self.assertEqual(self.source(f"ref: {name}\n"), {"commit": self.ID, "ref": "refs/heads/releasegnp.exe"})

    def test_a_linked_worktree_and_a_plain_directory_have_nothing_to_say(self):
        self.write("commondir", "../..\n")
        self.assertIsNone(self.source("ref: refs/heads/main\n"))
        self.assertIsNone(runner.source_of(str(self.outside)))


if __name__ == "__main__":
    unittest.main()
