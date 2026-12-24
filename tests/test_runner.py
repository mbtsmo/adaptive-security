"""The runner, driven with a stand-in tool: what a run records, and every way it can end early."""

import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import ROOT, install_fake, profile_raw, registry_raw

from asec import audit, findings, guard, parsers, registry, runner, supervise
from asec.lab import Lab

NETWORK = profile_raw(
    "fake-net", risk="active", layer="network", target_kinds=["ip", "cidr"], excludes=True,
    requests={"mode": "rate", "default_rate": 5, "per_host": 10},
    argv=["{bin:fake}", "targets", "{out}", "{targets_file}", "{exclude_file}", "{rate}"])
SERVICE = profile_raw(
    "fake-service", risk="safe", layer="application", target_kinds=["host", "ip"], per_address=True,
    default_port=8443, requests={"mode": "estimate", "estimate": 5, "peak_rate": 1},
    argv=["{bin:fake}", "quiet", "{out}", "{address}", "{hostport}"])
OUTSIDE = profile_raw("fake-outside", argv=["{bin:fake}", "env", "{out}", "{path}"],
                      external_services=["api.example.com"])
PROFILES = [
    profile_raw(parser="fake"),
    profile_raw("fake-quiet", argv=["{bin:fake}", "quiet", "{out}", "{path}"], parser="fake",
                own_settings=[".fakeignore", "**/fake.toml"]),
    profile_raw("fake-garbage", argv=["{bin:fake}", "garbage", "{out}", "{path}"], parser="fake"),
    profile_raw("fake-env", argv=["{bin:fake}", "env", "{out}", "{path}"], env={"FAKE_HOME": "{home}"}),
    profile_raw("fake-sleep", argv=["{bin:fake}", "sleep", "{out}", "{path}"], timeout_seconds=1),
    profile_raw("fake-wait", argv=["{bin:fake}", "sleep", "{out}", "{path}"]),
    profile_raw("fake-pid", argv=["{bin:fake}", "pid", "{out}", "{path}"]),
    profile_raw("fake-child", argv=["{bin:fake}", "child", "{out}", "{path}"]),
    profile_raw("fake-spew", argv=["{bin:fake}", "spew", "{out}", "{path}"]),
    profile_raw("fake-fail", argv=["{bin:fake}", "fail", "{out}", "{path}"], parser="fake"),
    profile_raw("fake-files", argv=["{bin:fake}", "quiet", "{out}", "{files:conf/*.yml}"]),
    profile_raw("fake-blank", argv=["{bin:fake}", "blank", "{out}", "{blank}", "{path}"]),
    NETWORK, SERVICE, OUTSIDE,
]


def fake_parser(context):
    found = []
    for invocation in context.invocations:
        try:
            data = json.loads(Path(invocation["stdout"]).read_text(encoding="utf-8"))
        except ValueError:
            raise parsers.ParseError("the fake report is not valid JSON") from None
        found += [{"rule": item["rule"], "location": item["where"], "severity": "low", "title": item["rule"]}
                  for item in data]
    return found, []


class RunnerCase(unittest.TestCase):
    lab_options = types.MappingProxyType({})

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        root = Path(self._temporary.name).resolve()
        self.prefix, self.code = root / "prefix", root / "code"
        self.code.mkdir()
        (self.code / "a.txt").write_text("content\n", encoding="utf-8")
        self.tools = registry.parse(registry_raw(profiles=PROFILES))
        self.binary = install_fake(self.prefix, self.tools)
        patcher = mock.patch.dict(parsers.PARSERS, {"fake": fake_parser})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.lab = Lab(prefix=self.prefix, tools=self.tools, paths=[self.code], services=["api.example.com"],
                       **self.lab_options)
        self.lab.__enter__()
        self.addCleanup(self.lab.__exit__, None, None, None)

    def run_profile(self, profile="fake-scan", target=None, **options):
        return self.lab.run(profile, target or str(self.code), **options)

    def events(self):
        return [entry["event"] for entry in audit.AuditLog(self.lab.directory / audit.FILE_NAME).entries()]

    def run_records(self):
        return runner.load_runs(self.lab.directory)


class CompletedRun(RunnerCase):
    def test_a_run_is_recorded_with_its_evidence_and_findings(self):
        result = self.run_profile()
        self.assertEqual((result.status, result.detail), ("completed", ""))
        record = json.loads((self.lab.directory / "runs" / f"{result.run_id}.json").read_text(encoding="utf-8"))
        self.assertEqual((record["profile"], record["tool"], record["pin"], record["status"]),
                         ("fake-scan", "fake", "v1.2.3", "completed"))
        self.assertEqual(record["invocations"][0]["exit_code"], 0)
        self.assertEqual(record["invocations"][0]["argv"][0], str(self.binary))
        self.assertNotIn("stdout", record["invocations"][0])
        self.assertEqual(len(record["findings"]["new"]), 1)
        stored = findings.load(self.lab.directory)
        self.assertEqual((stored[0]["rule"], stored[0]["status"], stored[0]["first_run"]),
                         ("demo", "lead", result.run_id))
        evidence = self.lab.evidence(result)
        listed = {item["file"]: item for item in record["evidence"]}
        self.assertEqual(set(listed), {"stdout-1.txt", "stderr-1.txt"})
        self.assertEqual(listed["stdout-1.txt"]["bytes"], (evidence / "stdout-1.txt").stat().st_size)
        self.assertEqual((evidence / "stdout-1.txt").stat().st_mode & 0o777, 0o600)
        self.assertFalse((evidence / ".home").exists())

    def test_the_start_and_the_end_of_a_run_are_in_the_audit_log(self):
        result = self.run_profile()
        self.assertEqual(self.events()[-3:], ["guard.allowed", "run.started", "run.finished"])
        last = list(audit.AuditLog(self.lab.directory / audit.FILE_NAME).entries())[-1]
        self.assertEqual((last["data"]["run"], last["data"]["status"], last["data"]["findings_new"]),
                         (result.run_id, "completed", 1))
        self.assertTrue(audit.AuditLog(self.lab.directory / audit.FILE_NAME).verify().ok)

    def test_a_second_run_sees_the_finding_again(self):
        first, second = self.run_profile(), self.run_profile()
        self.assertEqual((len(first.new), first.again, second.new, len(second.again)), (1, [], [], 1))
        self.assertEqual([record["id"] for record in self.run_records()], [second.run_id, first.run_id])

    def test_a_quiet_run_marks_the_earlier_finding_as_absent(self):
        self.run_profile()
        self.assertIsNone(findings.load(self.lab.directory)[0]["absent_since"])
        # Another profile, even a clean one, says nothing about what the first one found.
        quiet = self.run_profile("fake-quiet")
        self.assertEqual(quiet.status, "completed")
        self.assertIsNone(findings.load(self.lab.directory)[0]["absent_since"])

    def test_a_tool_can_be_handed_a_blank_settings_file(self):
        # For a scanner that would otherwise take its settings from the project it scans.
        result = self.run_profile("fake-blank")
        self.assertEqual(result.status, "completed", result.detail)
        evidence = self.lab.evidence(result)
        seen = json.loads((evidence / "blank.json").read_text(encoding="utf-8"))
        self.assertEqual(seen, {"path": str(evidence / ".home" / "blank"), "size": 0})
        self.assertFalse((evidence / ".home").exists(), "the throwaway directory was left behind")

    def test_the_tool_runs_with_a_scrubbed_environment_and_no_input(self):
        secret = {"AWS_SECRET_ACCESS_KEY": "do-not-leak", "GITHUB_TOKEN": "do-not-leak",
                  "HTTPS_PROXY": "http://proxy.example.com:3128", "LD_PRELOAD": "/tmp/x.so",
                  "PYTHONPATH": "/tmp/evil"}
        with mock.patch.dict(os.environ, secret):
            result = self.run_profile("fake-env")
        seen = json.loads((self.lab.evidence(result) / "env.json").read_text(encoding="utf-8"))
        self.assertEqual(set(seen["env"]) - {"LC_CTYPE"},
                         {"PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR", "NO_COLOR", "FAKE_HOME",
                          "GIT_TERMINAL_PROMPT", "GIT_ALLOW_PROTOCOL", "GIT_NO_LAZY_FETCH",
                          "GIT_NO_REPLACE_OBJECTS"})
        # Git, if a tool runs it, may not ask for a password or fetch anything over the network, may not
        # fetch what a repository lacks, and shows commits as they are, not as replacement refs say.
        self.assertEqual((seen["env"]["GIT_TERMINAL_PROMPT"], seen["env"]["GIT_ALLOW_PROTOCOL"]), ("0", "file"))
        self.assertEqual((seen["env"]["GIT_NO_LAZY_FETCH"], seen["env"]["GIT_NO_REPLACE_OBJECTS"]), ("1", "1"))
        self.assertEqual(seen["env"]["PATH"], runner.SAFE_PATH)
        self.assertEqual(seen["env"]["HOME"], str(self.lab.evidence(result) / ".home"))
        self.assertEqual(seen["env"]["FAKE_HOME"], seen["env"]["HOME"])
        self.assertEqual(seen["cwd"], str(self.lab.evidence(result)))
        self.assertEqual(seen["stdin"], "")
        self.assertNotIn("do-not-leak", json.dumps(seen))

    def test_only_a_profile_approved_to_reach_a_service_gets_the_proxy(self):
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.example.com:3128"}):
            result = self.run_profile("fake-outside")
        seen = json.loads((self.lab.evidence(result) / "env.json").read_text(encoding="utf-8"))
        self.assertEqual(seen["env"]["HTTPS_PROXY"], "http://proxy.example.com:3128")

    def test_a_project_with_its_own_settings_for_the_tool_gets_a_warning(self):
        self.assertEqual(self.run_profile("fake-quiet").warnings, [])
        (self.code / ".fakeignore").write_text("a.txt\n", encoding="utf-8")
        (self.code / "deep" / "er").mkdir(parents=True)
        (self.code / "deep" / "er" / "fake.toml").write_text("", encoding="utf-8")
        (self.code / ".git").mkdir()
        (self.code / ".git" / "fake.toml").write_text("", encoding="utf-8")
        warnings = self.run_profile("fake-quiet").warnings
        self.assertEqual(len(warnings), 1)
        self.assertIn("own settings for Fake scanner (.fakeignore, deep/er/fake.toml)", warnings[0])


class RunsThatDoNotStart(RunnerCase):
    def test_a_tool_that_is_not_installed_blocks_the_run(self):
        (self.prefix / "manifest.json").unlink()
        result = self.run_profile()
        self.assertEqual(result.status, "blocked")
        self.assertIn("is not installed", result.detail)
        self.assertNotIn("run.started", self.events())

    def test_a_tool_that_was_changed_blocks_the_run(self):
        with open(self.binary, "a", encoding="utf-8") as handle:
            handle.write("# changed\n")
        result = self.run_profile()
        self.assertEqual(result.status, "blocked")
        self.assertIn("has changed since it was installed", result.detail)
        self.assertEqual(self.run_records(), [])

    def test_a_path_outside_the_scope_is_refused_and_the_refusal_is_logged(self):
        with tempfile.TemporaryDirectory() as elsewhere:
            result = self.run_profile(target=elsewhere)
        self.assertEqual(result.status, "refused")
        self.assertEqual(self.events()[-1], "guard.refused")
        self.assertEqual(self.run_records(), [])

    def test_a_stop_file_refuses_new_runs(self):
        (self.lab.directory / "STOP").write_text("stop\n", encoding="utf-8")
        result = self.run_profile()
        self.assertEqual(result.status, "refused")
        self.assertIn("STOP", result.detail)

    def test_two_runs_cannot_overlap_in_one_engagement(self):
        with runner._try_lock(self.lab.directory / ".run.lock") as held:
            self.assertTrue(held)
            result = self.run_profile()
        self.assertEqual(result.status, "blocked")
        self.assertIn("another run is in progress", result.detail)
        self.assertEqual(self.run_profile().status, "completed")

    def test_a_service_the_engagement_has_not_approved_is_refused(self):
        with Lab(prefix=self.prefix, tools=self.tools, paths=[self.code]) as lab:
            result = lab.run("fake-outside", str(self.code))
        self.assertEqual(result.status, "refused")
        self.assertIn("api.example.com", result.detail)

    def test_an_unknown_profile_is_an_error(self):
        with self.assertRaises(registry.RegistryError):
            self.run_profile("no-such-profile")


class RunsThatEndEarly(RunnerCase):
    def test_a_failing_exit_code_fails_the_run(self):
        result = self.run_profile("fake-fail")
        self.assertEqual(result.status, "failed")
        self.assertIn("exited with code 7", result.detail)
        self.assertEqual(self.events()[-1], "run.finished")

    def test_a_report_that_cannot_be_read_fails_the_run(self):
        result = self.run_profile("fake-garbage")
        self.assertEqual(result.status, "failed")
        self.assertIn("report could not be read", result.detail)

    def test_the_time_limit_stops_the_tool(self):
        started = time.monotonic()
        with mock.patch.object(guard, "MIN_SECONDS", 1):       # the guard refuses runs this short
            result = self.run_profile("fake-sleep")
        self.assertEqual(result.status, "incomplete")
        self.assertIn("time limit of 1 seconds ran out", result.detail)
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(result.record["invocations"][0]["ended"], "time")

    def test_a_stop_file_stops_a_running_tool(self):
        timer = threading.Timer(0.8, lambda: (self.lab.directory / "STOP").write_text("stop\n", encoding="utf-8"))
        timer.start()
        self.addCleanup(timer.cancel)
        started = time.monotonic()
        result = self.run_profile("fake-wait")
        self.assertEqual(result.status, "stopped")
        self.assertIn("STOP file", result.detail)
        self.assertLess(time.monotonic() - started, 20)

    def test_runaway_output_stops_the_tool(self):
        with mock.patch.object(runner, "MAX_OUTPUT_BYTES", 200_000):
            result = self.run_profile("fake-spew")
        self.assertEqual(result.status, "incomplete")
        self.assertIn("more output than is allowed", result.detail)

    def test_a_process_the_tool_leaves_behind_is_ended_with_it(self):
        result = self.run_profile("fake-child")
        self.assertEqual(result.status, "completed")
        child = int((self.lab.evidence(result) / "child.pid").read_text(encoding="utf-8"))
        for _ in range(50):
            try:
                os.kill(child, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            self.fail(f"the child process {child} is still running")

    def test_a_tool_that_cannot_be_started_fails_the_run_with_the_reason(self):
        directory = Path(self._temporary.name)
        for missing in ("/nonexistent/asec-test-tool", str(self.code / "a.txt")):      # absent; not executable
            code, ended, _ = runner._execute([missing], {"PATH": runner.SAFE_PATH}, str(directory),
                                             directory / "out.txt", directory / "err.txt", lambda: None)
            self.assertIsNone(code)
            self.assertIn(f"could not start {missing}", ended)

    def test_no_matching_file_is_not_applicable_rather_than_clean(self):
        result = self.run_profile("fake-files")
        self.assertEqual(result.status, "not-applicable")
        (self.code / "conf").mkdir()
        (self.code / "conf" / "real.yml").write_text("a: 1\n", encoding="utf-8")
        os.symlink("/etc/hostname", self.code / "conf" / "link.yml")
        result = self.run_profile("fake-files")
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.record["invocations"][0]["argv"][3:], [str(self.code / "conf" / "real.yml")])


class NetworkRuns(RunnerCase):
    lab_options = types.MappingProxyType({
        "exclusions": [{"type": "cidr", "value": "127.0.0.2", "reason": "fixture"}],
        "scope": [{"id": "v6", "type": "cidr", "value": "::1/128", "environment": "local", "max_risk": "active"}]})

    def setUp(self):
        super().setUp()
        script = '''#!{python}
import json, sys
if sys.argv[1] == "quiet":
    print("[]")
    sys.exit(0)
print(json.dumps([{{"rule": "saw", "where": "|".join(
    [open(sys.argv[3]).read().strip(), open(sys.argv[4]).read().strip(), sys.argv[5]])}}]))
'''
        install_fake(self.prefix, self.tools, script=script)
        self.tools = registry.parse(registry_raw(profiles=[dict(NETWORK, parser="fake"), SERVICE]))
        self.lab.tools = self.tools

    def test_targets_exclusions_and_rate_reach_the_tool_from_the_guard(self):
        result = self.lab.run("fake-net", "127.0.0.0/30", rate=3)
        self.assertEqual(result.status, "completed", result.detail)
        location = findings.load(self.lab.directory)[0]["location"]
        self.assertEqual(location, "127.0.0.0/30|127.0.0.2/32|3")

    def test_a_rate_above_the_limit_is_cut_to_it(self):
        result = self.lab.run("fake-net", "127.0.0.1", rate=100_000)
        self.assertEqual(findings.load(self.lab.directory)[0]["location"].rsplit("|", 1)[1], "300")
        self.assertEqual(result.record["decision"]["rate"], 300)

    def test_a_port_on_a_network_target_is_an_error(self):
        result = self.lab.run("fake-net", "127.0.0.1:80")
        self.assertEqual(result.status, "failed")
        self.assertIn("without a port", result.detail)

    def test_an_address_family_the_tools_were_not_verified_on_is_not_called_tested(self):
        result = self.lab.run("fake-service", "[::1]:8443")
        self.assertEqual(result.status, "incomplete")
        self.assertIn("only IPv6 addresses", result.detail)
        self.assertTrue(any("not tested: ::1" in warning for warning in result.warnings))

    def test_each_address_is_one_command_with_the_default_port(self):
        result = self.lab.run("fake-service", "127.0.0.1")
        self.assertEqual(result.status, "completed", result.detail)
        self.assertEqual(result.record["invocations"][0]["argv"][3:], ["127.0.0.1", "127.0.0.1:8443"])


class Helpers(unittest.TestCase):
    def test_a_rate_becomes_whole_numbers_that_never_exceed_it(self):
        self.assertEqual([runner.rate_pair(rate) for rate in (300, 2.9, 1, 0.5, 0.3, 0.01)],
                         [(300, 1), (2, 1), (1, 1), (1, 2), (1, 4), (1, 100)])

    def test_file_patterns_cannot_leave_the_directory(self):
        with tempfile.TemporaryDirectory() as root:
            for pattern in ("/etc/*", "../*", "a/../../b"):
                with self.subTest(pattern=pattern), self.assertRaises(runner.RunError):
                    runner._expand_files(pattern, root)

    def tree(self):
        """A directory to scan, beside a directory that is not part of it."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        top = Path(temporary.name).resolve()
        root, outside = top / "root", top / "outside"
        for directory in (root / "a" / "b", root / ".git" / "x", outside / "c"):
            directory.mkdir(parents=True)
        for path in (root / "action.yml", root / "a" / "action.yml", root / "a" / "b" / "action.yml",
                     root / "a" / "other.yml", root / ".git" / "x" / "action.yml", outside / "action.yml",
                     outside / "c" / "action.yml"):
            path.write_text("x\n", encoding="utf-8")
        return root, outside

    def test_a_name_can_be_matched_at_any_depth(self):
        root, _ = self.tree()
        found = runner._expand_files("**/action.yml", root)
        self.assertEqual([os.path.relpath(path, root) for path in found],
                         ["action.yml", "a/action.yml", "a/b/action.yml"])          # and never under .git

    def test_a_link_is_never_handed_to_a_tool(self):
        root, outside = self.tree()
        os.symlink(outside / "action.yml", root / "a" / "b" / "linked.yml")           # a file outside
        os.symlink(outside / "c", root / "linked")                                    # a directory outside
        os.symlink(root / "a" / "other.yml", root / "inside.yml")                     # even one that stays inside
        os.symlink(outside, root / "a" / "out")
        self.assertEqual([os.path.relpath(path, root) for path in runner._expand_files("**/action.yml", root)],
                         ["action.yml", "a/action.yml", "a/b/action.yml"])
        self.assertEqual(runner._expand_files("a/b/*.yml", root), [str(root / "a" / "b" / "action.yml")])
        self.assertEqual(runner._expand_files("*.yml", root), [str(root / "action.yml")])
        self.assertEqual(runner._expand_files("linked/*.yml", root), [])
        self.assertEqual(runner._expand_files("a/out/*.yml", root), [])

    def profile(self, *patterns):
        tools = registry.parse(registry_raw(profiles=[
            profile_raw(argv=["{bin:fake}", "report", *(f"{{files:{pattern}}}" for pattern in patterns)])]))
        return tools.profile("fake-scan")

    def test_a_file_that_two_patterns_match_is_passed_once(self):
        root, _ = self.tree()
        warnings = []
        argv = runner._build(self.profile("*.yml", "**/action.yml", "a/*.yml"), {"bin:fake": "/x/fake"},
                             types.SimpleNamespace(path=str(root)), warnings)
        self.assertEqual([os.path.relpath(path, root) for path in argv[2:]],
                         ["action.yml", "a/action.yml", "a/b/action.yml", "a/other.yml"])
        self.assertEqual(warnings, [])

    def test_no_match_at_all_means_there_is_nothing_to_run(self):
        root, _ = self.tree()
        self.assertIsNone(runner._build(self.profile("*.toml", "**/nothing.yml"), {"bin:fake": "/x/fake"},
                                        types.SimpleNamespace(path=str(root)), []))

    def test_more_files_than_may_be_passed_are_cut_with_a_warning(self):
        root, _ = self.tree()
        warnings = []
        with mock.patch.object(runner, "MAX_FILES", 2):
            argv = runner._build(self.profile("**/action.yml", "a/*.yml"), {"bin:fake": "/x/fake"},
                                 types.SimpleNamespace(path=str(root)), warnings)
        self.assertEqual(len(argv[2:]), 2)
        self.assertEqual(warnings, ["more than 2 files matched; only the first 2 were checked"])

    def test_the_worst_outcome_of_several_commands_wins(self):
        self.assertEqual(runner._worst(["completed", "failed", "incomplete"]), "incomplete")
        self.assertEqual(runner._worst(["completed", "stopped", "failed"]), "stopped")
        self.assertEqual(runner._worst(["completed", "failed"]), "failed")
        self.assertEqual(runner._worst(["completed"]), "completed")



def alive(pid):
    """False once a process is gone, or has ended and only waits to be collected."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return True
    return state != "Z"


def gone(pid, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not alive(pid):
            return True
        time.sleep(0.05)
    return False


def wait_for_pid(path, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        with contextlib.suppress(OSError, ValueError):
            return int(Path(path).read_text(encoding="utf-8"))
        time.sleep(0.05)
    raise AssertionError(f"{path} was never written")


HELPER = """
import sys
sys.path.insert(0, sys.argv[1])
from asec import runner
out = sys.argv[3]
runner._execute([sys.argv[2], "pid", out], {"PATH": runner.SAFE_PATH}, out, out + "/o.txt", out + "/e.txt",
                lambda: None)
"""


class NeverLeftRunning(RunnerCase):
    """However a run ends, the tool it started has been stopped."""

    def when_started(self, action):
        """Call `action` once the stand-in tool is running. Returns a dict that gets its process id."""
        seen = {}

        def watch():
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                for path in self.lab.workspace.evidence.glob("lab/*/tool.pid"):
                    with contextlib.suppress(OSError, ValueError):
                        seen["pid"] = int(path.read_text(encoding="utf-8"))
                        action()
                        return
                time.sleep(0.05)

        threading.Thread(target=watch, daemon=True).start()
        return seen

    def test_an_interrupt_stops_the_tool_and_the_run_is_still_recorded(self):
        seen = self.when_started(lambda: os.kill(os.getpid(), signal.SIGINT))
        result = self.run_profile("fake-pid")
        self.assertEqual((result.status, result.detail), ("stopped", runner.INTERRUPTED))
        self.assertTrue(gone(seen["pid"]), "the tool outlived the interrupt")
        self.assertEqual(self.events()[-2:], ["run.started", "run.finished"])
        self.assertEqual(self.run_records()[0]["status"], "stopped")
        self.assertEqual(self.run_profile().status, "completed")          # and the engagement is not left locked

    def test_whoever_started_a_run_can_cancel_it(self):
        asked = threading.Event()
        seen = self.when_started(asked.set)
        result = self.run_profile("fake-pid", cancel=asked.is_set)
        self.assertEqual((result.status, result.detail), ("stopped", runner.INTERRUPTED))
        self.assertEqual(result.record["invocations"][0]["ended"], "stopped")
        self.assertTrue(gone(seen["pid"]), "the tool outlived the cancellation")

    @unittest.skipUnless(sys.platform.startswith("linux"), "relies on a Linux kernel feature")
    def test_the_tool_is_ended_when_asec_itself_is_killed(self):
        out = Path(self._temporary.name) / "killed"
        out.mkdir()
        helper = subprocess.Popen([sys.executable, "-c", HELPER, str(ROOT), str(self.binary), str(out)],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(helper.wait)
        self.addCleanup(helper.kill)
        pid = wait_for_pid(out / "tool.pid")

        def end():
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGKILL)

        self.addCleanup(end)
        self.assertTrue(alive(pid))
        helper.kill()                                   # SIGKILL: asec gets no chance to tidy up
        helper.wait()
        self.assertTrue(gone(pid), "the tool was left running after asec was killed")


class Supervisor(unittest.TestCase):
    def call(self, *arguments):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            return supervise.main(["supervise.py", *arguments]), errors.getvalue()

    def test_it_explains_itself_when_called_wrongly(self):
        for arguments in ((), ("123",), ("not-a-number", "/bin/true")):
            code, errors = self.call(*arguments)
            self.assertEqual(code, 2)
            self.assertIn("usage:", errors)

    def test_it_starts_nothing_once_asec_is_gone(self):
        code, errors = self.call(str(os.getpid()), "/bin/true")       # this process is not its own parent
        self.assertEqual(code, supervise.CANNOT_START)
        self.assertIn("was not started", errors)

    def test_a_command_that_cannot_run_is_reported(self):
        code, errors = self.call(str(os.getppid()), "/nonexistent/asec-test-tool")
        self.assertEqual(code, supervise.CANNOT_START)
        self.assertIn("could not start /nonexistent/asec-test-tool", errors)


if __name__ == "__main__":
    unittest.main()
