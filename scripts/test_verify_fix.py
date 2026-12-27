"""Offline tests for verify_fix.py. Run: python3 -m unittest discover -s scripts"""

import contextlib
import io
import json
import re
import sys
import unittest

import verify_fix as v

# Built at run time so no credential-looking literal is stored in this repository.
FAKE_TOKEN = "gh" + "p_" + "Z9y8" * 9


def python(code):
    return [sys.executable, "-c", code]


class RunCheck(unittest.TestCase):
    def check(self, command, expect="1 passed", timeout=30):
        return v.run_check(command, re.compile(expect), timeout)[:3]

    def test_exit_zero_with_run_proof_passes(self):
        self.assertEqual(self.check(python("print('1 passed')")), ("pass", "exit-0", 0))

    def test_exit_zero_without_run_proof_fails(self):
        self.assertEqual(self.check(python("print('no tests found')")), ("fail", "check-did-not-run", 0))

    def test_failing_check_that_ran_is_a_plain_failure(self):
        code = "import sys; print('0 passed, 1 failed'); sys.exit(1)"
        self.assertEqual(self.check(python(code), expect="1 failed"), ("fail", "exit-nonzero", 1))

    def test_crash_before_the_check_ran_is_not_a_real_failure(self):
        self.assertEqual(self.check(python("import sys; sys.exit(3)"), expect="1 failed"),
                         ("fail", "check-did-not-run", 3))

    def test_missing_command_is_not_run(self):
        status, reason, code = self.check(["adaptive-security-no-such-command"])
        self.assertEqual((status, code), ("not-run", None))
        self.assertIn("command-not-started", reason)

    def test_timeout_is_an_error(self):
        status, reason, _ = self.check(python("import time; time.sleep(30)"), timeout=1)
        self.assertEqual((status, reason), ("error", "timeout after 1 seconds"))


class CommandLine(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = v.main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_record_holds_the_result_and_hides_secrets(self):
        code, out, err = self.run_main("--finding", "N8", "--expect", "1 passed", "--",
                                       *python(f"print('token {FAKE_TOKEN}'); print('1 passed')"))
        record = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual((record["finding"], record["phase"], record["status"], record["exit_code"]),
                         ("N8", "after", "pass", 0))
        self.assertNotIn(FAKE_TOKEN, out)
        self.assertIn("[REDACTED:github-token]", record["log_tail"])
        self.assertIn("N8 after: pass (exit-0)", err)

    def test_before_phase_expects_a_real_failure(self):
        failing = python("import sys; print('1 failed'); sys.exit(1)")
        self.assertEqual(self.run_main("--finding", "N8", "--expect", "1 failed", "--phase", "before",
                                       "--", *failing)[0], 0)
        passing = python("print('1 passed')")
        self.assertEqual(self.run_main("--finding", "N8", "--expect", "1 passed", "--phase", "before",
                                       "--", *passing)[0], 1)
        crashed = python("import sys; sys.exit(1)")
        self.assertEqual(self.run_main("--finding", "N8", "--expect", "1 failed", "--phase", "before",
                                       "--", *crashed)[0], 1)

    def test_after_phase_failure_and_usage_errors(self):
        self.assertEqual(self.run_main("--finding", "N8", "--expect", "1 passed", "--",
                                       *python("print('no tests')"))[0], 1)
        self.assertEqual(self.run_main("--finding", "N8", "--expect", "1 passed")[0], 2)
        self.assertEqual(self.run_main("--finding", "N8", "--expect", "(", "--", "true")[0], 2)


if __name__ == "__main__":
    unittest.main()
