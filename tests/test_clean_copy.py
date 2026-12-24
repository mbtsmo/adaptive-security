"""History scans read a clean copy of a repository, never the repository itself.

Git obeys the settings a repository carries, and some of them make it run
programs. These tests use the real `git` and a stand-in scanner that reads
history the way Gitleaks does, with `git log -p`.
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

# Reads history as Gitleaks does and reports one "finding" for each commit it was shown.
SCANNER = '''#!{python}
import json, os, subprocess, sys
mode, out, place = sys.argv[1:4]
if mode == "nothing":
    sys.exit(3)
log = subprocess.run(["git", "-C", place, "log", "-p", "-U0", "--full-history", "--all"],
                     capture_output=True, text=True)
with open(os.path.join(out, "seen.json"), "w") as handle:
    json.dump({{"place": place, "error": log.stderr, "env": dict(os.environ)}}, handle)
print(json.dumps([{{"rule": "commit", "where": line.split()[1]}} for line in log.stdout.splitlines()
                  if line.startswith("commit ")]))
'''
PROFILES = [
    profile_raw("fake-history", argv=["{bin:fake}", "history", "{out}", "{repository}"], parser="fake"),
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
        return {item["location"] for item in self.lab.findings(result)}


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
        self.assertEqual(sorted(path.name for path in evidence.iterdir()),
                         ["seen.json", "stderr-1.txt", "stdout-1.txt"])
        self.assertEqual(result.warnings, [])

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
        seen = json.loads((self.lab.evidence(result) / "seen.json").read_text(encoding="utf-8"))
        self.assertEqual((seen["env"]["GIT_ALLOW_PROTOCOL"], seen["env"]["GIT_TERMINAL_PROMPT"]), ("file", "0"))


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
        self.assertEqual(arguments[:5], ["clone", "--mirror", "--no-local", "--quiet", "--"])
        self.assertEqual(arguments[5], str(top / ".git"))
        self.assertTrue(arguments[6].endswith("/.home/repository.git"))
        self.assertEqual(len(arguments), 7)

    def test_a_failed_copy_fails_the_run_and_keeps_what_git_said(self):
        top = self.repository()
        self.stand_in_git("echo 'fatal: detected dubious ownership' >&2; exit 128")
        result = self.scan(top)
        self.assertEqual(result.status, "failed")
        self.assertIn("could not make a clean copy", result.detail)
        self.assertIn("exit code 128", result.detail)
        self.assertIn("dubious ownership",
                      (self.lab.evidence(result) / "clone-stderr.txt").read_text(encoding="utf-8"))
        self.assertEqual(result.record["invocations"], [])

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
        self.assertEqual(code[:2], (None, "failed"))
        self.assertIn("git was not found", code[2])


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


if __name__ == "__main__":
    unittest.main()
