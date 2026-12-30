"""The command line from end to end, with a stand-in tool: what is printed and which code is returned."""

import contextlib
import io
import json
import os
import signal
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import ROOT, install_fake, profile_raw, registry_raw
from tests.test_runner import fake_parser

from asec import catalogue, cli, parsers, registry, watch
from asec.lab import Lab

PROFILES = [
    profile_raw(parser="fake"),
    profile_raw("fake-quiet", argv=["{bin:fake}", "quiet", "{out}", "{path}"], parser="fake"),
]


class CommandLine(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        root = Path(self._temporary.name).resolve()
        self.prefix, self.code = root / "prefix", root / "code"
        self.code.mkdir()
        self.tools = registry.parse(registry_raw(profiles=PROFILES))
        self.binary = install_fake(self.prefix, self.tools)
        for patcher in (mock.patch.dict(parsers.PARSERS, {"fake": fake_parser}),
                        mock.patch.object(registry, "load", return_value=self.tools)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.lab = Lab(prefix=self.prefix, tools=self.tools, paths=[self.code])
        self.lab.__enter__()
        self.addCleanup(self.lab.__exit__, None, None, None)

    def asec(self, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--workspace", str(self.lab.workspace.root), *arguments])
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def run_scan(self, profile="fake-scan", target=None):
        return self.asec("run", "lab", profile, target or str(self.code), "--tools-dir", str(self.prefix))

    def finding_id(self):
        _, out, _ = self.asec("findings", "list", "lab", "--all")
        return next(word for word in out.split() if word.startswith("F-"))

    def test_a_run_prints_the_decision_the_result_and_the_findings(self):
        code, out, _ = self.run_scan()
        self.assertEqual(code, cli.OK, out)
        self.assertIn(f"ALLOWED  fake-scan against {self.code}", out)
        self.assertIn("COMPLETED  run ", out)
        self.assertIn("new findings (1):", out)
        self.assertIn("evidence     ", out)
        code, out, _ = self.run_scan()
        self.assertIn("seen again: 1 finding\n", out)

    def test_a_clean_run_says_what_clean_means(self):
        code, out, _ = self.run_scan("fake-quiet")
        self.assertEqual(code, cli.OK)
        self.assertIn("no findings. This covers only what the profile checks", out)

    def test_a_refused_run_returns_its_own_code_and_gives_the_reason(self):
        with tempfile.TemporaryDirectory() as elsewhere:
            code, out, _ = self.run_scan(target=elsewhere)
        self.assertEqual(code, cli.REFUSED)
        self.assertIn("REFUSED  fake-scan", out)
        self.assertNotIn("COMPLETED", out)

    def test_a_blocked_run_is_not_reported_as_a_pass(self):
        with open(self.binary, "a", encoding="utf-8") as handle:
            handle.write("# changed\n")
        code, out, _ = self.run_scan()
        self.assertEqual(code, cli.BLOCKED)
        self.assertIn("A blocked run is not a pass.", out)

    def test_scope_check_answers_without_running_or_recording_a_run(self):
        code, out, _ = self.asec("scope", "check", "lab", "fake-scan", str(self.code))
        self.assertEqual(code, cli.OK)
        self.assertIn("ALLOWED", out)
        code, out, _ = self.asec("scope", "check", "lab", "fake-scan", "/somewhere/else")
        self.assertEqual(code, cli.REFUSED)
        self.assertEqual(self.asec("runs", "list", "lab")[1].strip(), "No runs yet.")

    def test_stop_blocks_runs_until_someone_resumes_with_a_reason(self):
        self.assertEqual(self.asec("stop", "lab", "--reason", "the site slowed down")[0], cli.OK)
        code, out, _ = self.run_scan()
        self.assertEqual(code, cli.REFUSED)
        self.assertIn("STOP", out)
        code, _, err = self.asec("resume", "lab")
        self.assertEqual(code, cli.USAGE)
        self.assertIn("--reason", err)
        self.assertEqual(self.asec("resume", "lab", "--reason", "owner confirmed the site recovered")[0], cli.OK)
        self.assertEqual(self.run_scan()[0], cli.OK)

    def test_runs_are_listed_and_shown_by_the_start_of_their_id(self):
        self.run_scan()
        self.run_scan("fake-quiet")
        code, out, _ = self.asec("runs", "list", "lab")
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 4)
        self.assertIn("fake-quiet", lines[2])                     # newest first
        run_id = lines[3].split()[0]
        code, out, _ = self.asec("runs", "show", "lab", run_id[:-1])
        self.assertEqual(code, cli.OK)
        self.assertIn("profile   fake-scan (passive) with fake v1.2.3", out)
        self.assertIn(f"{self.binary} report", out)
        code, _, err = self.asec("runs", "show", "lab", "2")
        self.assertEqual(code, cli.ERROR)
        self.assertIn("matches 2 runs", err)

    def test_a_run_of_a_repository_shows_the_commit_it_was_at(self):
        # The files a repository names its commit in, written by hand: Git is not needed to read them.
        commit = "0123456789abcdef0123456789abcdef01234567"
        (self.code / ".git" / "refs" / "heads").mkdir(parents=True)
        (self.code / ".git" / "objects").mkdir()
        (self.code / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (self.code / ".git" / "refs" / "heads" / "main").write_text(commit + "\n", encoding="utf-8")
        self.run_scan("fake-quiet")
        run_id = self.asec("runs", "list", "lab")[1].strip().splitlines()[-1].split()[0]
        out = self.asec("runs", "show", "lab", run_id)[1]
        self.assertIn(f"  source    commit {commit} (refs/heads/main) when the run began", out)
        (self.code / ".git" / "HEAD").write_text(commit + "\n", encoding="utf-8")
        self.run_scan("fake-quiet")
        newest = self.asec("runs", "list", "lab")[1].strip().splitlines()[2].split()[0]
        self.assertIn(f"commit {commit} (no branch checked out)", self.asec("runs", "show", "lab", newest)[1])

    def test_a_run_of_a_plain_directory_shows_no_commit(self):
        self.run_scan("fake-quiet")
        run_id = self.asec("runs", "list", "lab")[1].strip().splitlines()[-1].split()[0]
        self.assertNotIn("source", self.asec("runs", "show", "lab", run_id)[1])

    def test_decisions_about_findings_follow_the_rules(self):
        self.run_scan()
        finding = self.finding_id()
        code, out, _ = self.asec("findings", "show", "lab", finding[:6])
        self.assertEqual(code, cli.OK)
        self.assertIn(finding, out)
        code, _, err = self.asec("findings", "set", "lab", finding, "false-positive")
        self.assertEqual(code, cli.ERROR)
        self.assertIn("note", err)
        code, _, err = self.asec("findings", "set", "lab", finding, "verified")
        self.assertEqual(code, cli.ERROR)                                 # the last run still found it
        code, out, _ = self.asec("findings", "set", "lab", finding, "accepted", "--note",
                                 "Test fixture; the owner accepted it on 2026-12-24.")
        self.assertEqual(code, cli.OK, out)
        self.assertNotIn(finding, self.asec("findings", "list", "lab")[1])
        self.assertIn("accepted", self.asec("findings", "list", "lab", "--all")[1])

    def test_an_unknown_engagement_profile_or_option_is_an_error_not_a_crash(self):
        for arguments, text in ((("run", "nope", "fake-scan", str(self.code)), "no engagement"),
                                (("run", "lab", "nope", str(self.code)), "no profile"),
                                (("run", "lab", "fake-scan", str(self.code), "--option", "broken"), "name=value"),
                                (("findings", "show", "lab", "F-000000000000"), "F-000000000000")):
            with self.subTest(arguments=arguments):
                code, _, err = self.asec(*arguments)
                self.assertEqual(code, cli.ERROR)
                self.assertIn(text, err)

    def test_tools_and_profiles_are_listed(self):
        code, out, _ = self.asec("tools", "--tools-dir", str(self.prefix), "list")
        self.assertEqual(code, cli.OK)
        self.assertRegex(out, r"fake\s+adopted\s+v1\.2\.3\s+MIT\s+ready")
        code, out, _ = self.asec("tools", "--tools-dir", str(self.prefix), "verify")
        self.assertEqual(code, cli.OK)
        with open(self.binary, "a", encoding="utf-8") as handle:
            handle.write("# changed\n")
        code, out, _ = self.asec("tools", "--tools-dir", str(self.prefix), "verify")
        self.assertEqual(code, cli.ERROR)
        self.assertIn("NOT OK", out)
        self.assertRegex(self.asec("tools", "--tools-dir", str(self.prefix), "list")[1], r"needs install")
        code, out, _ = self.asec("profiles", "list")
        self.assertIn("fake-scan", out)
        code, out, _ = self.asec("profiles", "show", "fake-scan")
        self.assertIn("requests  none to the target", out)

    def test_outdated_reports_as_a_table_or_as_json_and_changes_nothing(self):
        rows = [{"tool": "fake", "name": "Fake scanner", "pinned": "v1.2.3", "latest": "v1.3.0", "commit": None,
                 "state": "newer", "note": ""}]
        before = json.dumps(registry.load().tools["fake"].install, sort_keys=True)
        with mock.patch.object(watch, "outdated", return_value=rows):
            code, out, _ = self.asec("tools", "outdated")
            self.assertEqual(code, cli.OK)
            self.assertIn("Nothing was changed.", out)
            code, out, _ = self.asec("tools", "outdated", "--json")
        data = json.loads(out)
        self.assertEqual((data["fingerprint"], data["rows"]), (watch.fingerprint(rows), rows))
        self.assertIn("| Fake scanner (`fake`) | `v1.2.3` | `v1.3.0` |", data["report"])
        self.assertEqual(json.dumps(registry.load().tools["fake"].install, sort_keys=True), before)

    def test_outdated_can_leave_tools_out_and_refuses_a_name_the_registry_does_not_have(self):
        with mock.patch.object(watch, "outdated", return_value=[]) as asked:
            self.assertEqual(self.asec("tools", "outdated", "--json", "--except", "fake")[0], cli.OK)
            self.assertEqual((asked.call_args.args[1], asked.call_args.kwargs), (None, {"skip": ["fake"]}))
            self.assertEqual(self.asec("tools", "outdated", "--json", "--except")[0], cli.OK)   # nothing to leave out
            self.assertEqual(asked.call_args.kwargs, {"skip": []})
            asked.reset_mock()
            for argv in (("--except", "fake", "fakee"), ("fakee",)):
                code, out, err = self.asec("tools", "outdated", *argv)
                self.assertEqual(code, cli.ERROR)
                self.assertIn("the registry has no tool named fakee", out + err)
            asked.assert_not_called()

    def test_the_report_is_printed_or_written(self):
        self.run_scan()
        code, out, _ = self.asec("report", "lab", "--stdout")
        self.assertEqual(code, cli.OK)
        self.assertTrue(out.startswith("# Security test report: Detector fixtures\n"))
        code, out, _ = self.asec("report", "lab", "--format", "html")
        self.assertEqual(code, cli.OK)
        path = Path(out.splitlines()[0].removeprefix("Wrote "))
        self.assertEqual((path.suffix, path.parent.parent.name), (".html", "reports"))
        self.assertTrue(path.read_text(encoding="utf-8").startswith("<!DOCTYPE html>"))
        self.assertIn("Keep it private.", out)
        code, _, err = self.asec("report", "lab", "--output", str(ROOT / "leak.md"))
        self.assertEqual(code, cli.ERROR)
        self.assertIn("public", err)
        self.assertFalse((ROOT / "leak.md").exists())

    def test_the_catalogue_is_printed_from_the_registry(self):
        code, out, _ = self.asec("tools", "doc")
        self.assertEqual(code, cli.OK)
        self.assertEqual(out, catalogue.markdown(self.tools))
        self.assertIn("| `fake-scan` | passive | Fake scanner | path |", out)


class EndingSignals(unittest.TestCase):
    @unittest.skipUnless(hasattr(signal, "SIGHUP"), "needs POSIX signals")
    def test_a_request_to_end_is_treated_like_an_interrupt_and_then_put_back(self):
        for number in (signal.SIGTERM, signal.SIGHUP):
            before = signal.getsignal(number)
            with self.assertRaises(KeyboardInterrupt), cli._ending_signals_interrupt():
                os.kill(os.getpid(), number)
                time.sleep(5)                                   # the handler runs here
            self.assertEqual(signal.getsignal(number), before)


if __name__ == "__main__":
    unittest.main()
