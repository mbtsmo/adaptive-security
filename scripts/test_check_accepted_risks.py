"""Offline tests for check_accepted_risks.py. Run: python3 -m unittest discover -s scripts"""

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import check_accepted_risks as r

RISK = {"finding": "L3", "summary": "No rate limit on /health", "reason": "Internal only until March",
        "approver": "Owner", "created": "2026-12-01", "expires": "2027-02-15"}


def document(*risks):
    return json.dumps({"schema": 1, "risks": list(risks)})


class Validation(unittest.TestCase):
    def assert_invalid(self, text, fragment):
        with self.assertRaisesRegex(r.RiskFileError, fragment):
            r.validate(text)

    def test_complete_entry_is_valid(self):
        self.assertEqual(r.validate(document(RISK)), [RISK])

    def test_every_field_is_required(self):
        for field in r.FIELDS:
            self.assert_invalid(document({k: v for k, v in RISK.items() if k != field}), f"{field} is required")
        self.assert_invalid(document({**RISK, "reason": "  "}), "reason is required")

    def test_expiry_must_follow_creation_within_ninety_days(self):
        self.assert_invalid(document({**RISK, "expires": "2026-12-01"}), "must be after created")
        self.assert_invalid(document({**RISK, "expires": "2027-03-02"}), "more than 90 days")
        self.assertTrue(r.validate(document({**RISK, "expires": "2027-03-01"})))  # exactly 90 days

    def test_unknown_fields_duplicates_and_bad_dates_are_rejected(self):
        self.assert_invalid(document({**RISK, "permanent": "yes"}), "unknown field")
        self.assert_invalid(document(RISK, RISK), "more than once")
        self.assert_invalid(document({**RISK, "expires": "next year"}), "YYYY-MM-DD")
        self.assert_invalid(json.dumps({"schema": 1, "risks": [], "note": "x"}), "no other keys")
        self.assert_invalid("{", "not valid JSON")

    def test_one_bad_entry_invalidates_the_whole_file(self):
        self.assert_invalid(document(RISK, {**RISK, "finding": "M1", "approver": ""}), "approver is required")


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.repo)
        (self.repo / "security").mkdir()

    def write(self, text):
        (self.repo / r.DEFAULT_PATH).write_text(text)

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = r.main(["--repo", str(self.repo), *argv])
        return code, out.getvalue(), err.getvalue()

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.email=t@example.com", "-c", "user.name=t",
                        *args], check=True, capture_output=True)

    def test_active_expired_and_future_entries(self):
        self.write(document(RISK, {**RISK, "finding": "N4", "created": "2027-01-10", "expires": "2027-02-01"}))
        code, out, _ = self.run_main("--today", "2026-12-25")
        self.assertEqual(code, 0)
        self.assertIn("ACTIVE  L3  expires 2027-02-15 (52 days)", out)
        self.assertIn("1 active, 0 expired, 1 not yet active.", out)
        code, out, _ = self.run_main("--today", "2027-02-16")
        self.assertEqual(code, 1)
        self.assertIn("EXPIRED  L3", out)

    def test_the_expiry_day_itself_still_counts(self):
        self.write(document(RISK))
        self.assertEqual(self.run_main("--today", "2027-02-15")[0], 0)
        self.assertEqual(self.run_main("--today", "2027-02-16")[0], 1)

    def test_invalid_file_accepts_nothing(self):
        self.write(document({**RISK, "approver": ""}))
        code, out, err = self.run_main("--json")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["active"], [])
        self.assertIn("Nothing is accepted", err)

    def test_missing_file_means_nothing_is_accepted(self):
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("nothing is accepted", out)

    def test_ref_reads_the_base_branch_not_the_change_under_review(self):
        self.git("init", "-q", "-b", "main")
        self.write(document())
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        self.write(document(RISK))  # the change under review tries to accept its own finding
        code, out, _ = self.run_main("--ref", "main", "--today", "2026-12-25", "--json")
        self.assertEqual((code, json.loads(out)["active"]), (0, []))
        code, out, _ = self.run_main("--today", "2026-12-25", "--json")
        self.assertEqual([x["finding"] for x in json.loads(out)["active"]], ["L3"])

    def test_ref_without_the_file_and_unknown_ref(self):
        self.git("init", "-q", "-b", "main")
        (self.repo / "README").write_text("x")
        self.git("add", "README")
        self.git("commit", "-q", "-m", "base")
        self.write(document(RISK))
        code, out, _ = self.run_main("--ref", "main", "--json")
        self.assertEqual((code, json.loads(out)["file_present"]), (0, False))
        self.assertEqual(self.run_main("--ref", "no-such-branch")[0], 2)


if __name__ == "__main__":
    unittest.main()
