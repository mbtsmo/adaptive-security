"""The findings store: what counts as the same finding, and what counts as fixed."""

import tempfile
import unittest
from pathlib import Path

from tests.helpers import IN_WINDOW

from asec import audit, findings
from asec.findings import FindingError


def item(rule="open-port", location="198.51.100.20:22", **changes):
    found = {"rule": rule, "title": f"{rule} at {location}", "severity": "medium", "location": location,
             "description": "d", "detail": {"port": 22}, "references": ["https://example.com/advice"]}
    found.update(changes)
    return findings.normalise(found, tool="asec", profile="net-ports", target="198.51.100.20",
                              domains=["Domain and edge"])


def run(run_id, status="completed", **changes):
    record = {"id": run_id, "profile": "net-ports", "target": "198.51.100.20", "status": status, "options": {},
              "warnings": []}
    record.update(changes)
    return record


class Store(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.directory = Path(self._temporary.name)

    def record(self, run_record, *found):
        return findings.record_run(self.directory, run_record, list(found), now=IN_WINDOW)

    def only(self):
        stored = findings.load(self.directory)
        self.assertEqual(len(stored), 1)
        return stored[0]

    def test_a_new_finding_starts_as_a_lead(self):
        new, again = self.record(run("r1"), item())
        self.assertEqual((len(new), again), (1, []))
        stored = self.only()
        self.assertEqual((stored["status"], stored["seen_count"], stored["first_run"]), ("lead", 1, "r1"))
        self.assertRegex(stored["id"], r"^F-[0-9a-f]{12}$")

    def test_the_same_rule_and_place_is_the_same_finding(self):
        self.record(run("r1"), item())
        new, again = self.record(run("r2"), item(title="worded differently", severity="high"))
        self.assertEqual((new, len(again)), ([], 1))
        stored = self.only()
        self.assertEqual((stored["seen_count"], stored["severity"], stored["runs"]), (2, "high", ["r1", "r2"]))

    def test_another_place_or_rule_is_another_finding(self):
        self.record(run("r1"), item(), item(location="198.51.100.20:23"), item(rule="weak-cipher"))
        self.assertEqual(len(findings.load(self.directory)), 3)

    def test_one_item_reported_twice_in_a_run_counts_once(self):
        self.record(run("r1"), item(), item())
        self.assertEqual(self.only()["seen_count"], 1)

    def test_it_cannot_be_verified_while_the_latest_run_still_finds_it(self):
        self.record(run("r1"), item())
        with self.assertRaises(FindingError) as caught:
            findings.set_status(self.directory, self.only()["id"], "verified", actor="tester")
        self.assertIn("Run that check again", str(caught.exception))

    def test_it_can_be_verified_after_a_completed_run_no_longer_finds_it(self):
        self.record(run("r1"), item())
        self.record(run("r2"))
        self.assertEqual(self.only()["absent_since"]["run"], "r2")
        updated = findings.set_status(self.directory, self.only()["id"], "verified", actor="tester",
                                      now=IN_WINDOW)
        self.assertEqual(updated["status"], "verified")
        self.assertEqual(updated["history"][-1]["by"], "tester")

    def test_an_unfinished_run_proves_nothing(self):
        self.record(run("r1"), item())
        for status in ("incomplete", "failed", "stopped", "not-applicable"):
            self.record(run(f"r-{status}", status=status))
        self.assertIsNone(self.only()["absent_since"])

    def test_a_run_with_other_options_proves_nothing(self):
        self.record(run("r1", options={"ports": "22,3306"}), item())
        self.record(run("r2", options={"ports": "80"}))
        self.assertIsNone(self.only()["absent_since"])
        self.record(run("r3", options={"ports": "22,3306"}))
        self.assertEqual(self.only()["absent_since"]["run"], "r3")

    def test_a_run_of_another_profile_or_target_proves_nothing(self):
        self.record(run("r1"), item())
        self.record(run("r2", profile="tls-full"))
        self.record(run("r3", target="198.51.100.21"))
        self.assertIsNone(self.only()["absent_since"])

    def test_absence_in_a_run_with_warnings_needs_a_reason_to_count(self):
        self.record(run("r1"), item())
        self.record(run("r2", warnings=["the directory has its own settings for Gitleaks (.gitleaksignore)"]))
        identifier = self.only()["id"]
        with self.assertRaises(FindingError) as caught:
            findings.set_status(self.directory, identifier, "verified", actor="tester")
        self.assertIn("had warnings", str(caught.exception))
        findings.set_status(self.directory, identifier, "verified", actor="tester",
                            note="The ignore file lists one test fixture only; the key was revoked.")
        self.assertEqual(self.only()["status"], "verified")

    def test_a_fixed_finding_that_comes_back_is_reopened(self):
        self.record(run("r1"), item())
        identifier = self.only()["id"]
        findings.set_status(self.directory, identifier, "fixed", actor="tester")
        self.record(run("r2"), item())
        stored = self.only()
        self.assertEqual(stored["status"], "reopened")
        self.assertIsNone(stored["absent_since"])
        self.assertIn("found again by run r2", stored["history"][-1]["note"])

    def test_an_accepted_finding_stays_accepted_when_seen_again(self):
        self.record(run("r1"), item())
        identifier = self.only()["id"]
        findings.set_status(self.directory, identifier, "accepted", actor="tester",
                            note="Owner accepted on 2027-01-06: port is firewalled upstream.")
        self.record(run("r2"), item())
        self.assertEqual(self.only()["status"], "accepted")

    def test_dismissing_a_finding_needs_a_reason(self):
        self.record(run("r1"), item())
        identifier = self.only()["id"]
        for status in ("false-positive", "accepted"):
            with self.subTest(status=status), self.assertRaises(FindingError):
                findings.set_status(self.directory, identifier, status, actor="tester", note="no")

    def test_statuses_a_run_sets_cannot_be_set_by_hand(self):
        self.record(run("r1"), item())
        for status in ("lead", "reopened", "nonsense"):
            with self.subTest(status=status), self.assertRaises(FindingError):
                findings.set_status(self.directory, self.only()["id"], status, actor="tester")

    def test_a_decision_is_written_to_the_audit_log(self):
        self.record(run("r1"), item())
        findings.set_status(self.directory, self.only()["id"], "confirmed", actor="tester")
        entries = list(audit.AuditLog(self.directory / audit.FILE_NAME).entries())
        self.assertEqual((entries[-1]["event"], entries[-1]["data"]["status"]), ("finding.status", "confirmed"))

    def test_a_finding_is_found_by_the_start_of_its_id(self):
        self.record(run("r1"), item(), item(rule="other"))
        identifier = findings.load(self.directory)[0]["id"]
        self.assertEqual(findings.get(self.directory, identifier[:8])["id"], identifier)
        with self.assertRaises(FindingError):
            findings.get(self.directory, "F-")
        with self.assertRaises(FindingError):
            findings.get(self.directory, "F-000000000000")

    def test_the_summary_counts_open_findings_only(self):
        self.record(run("r1"), item(), item(rule="b", severity="high"), item(rule="c", severity="high"))
        closed = next(entry for entry in findings.load(self.directory) if entry["rule"] == "c")
        findings.set_status(self.directory, closed["id"], "fixed", actor="tester")
        self.assertEqual(findings.summary(findings.load(self.directory)),
                         {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0})


class Cleaning(unittest.TestCase):
    def test_tool_text_is_made_safe_to_show(self):
        hostile = "ok\x1b[31m red\x00\u202e reversed\u200b\nsecond line\ttabbed"
        self.assertEqual(findings.clean(hostile), "ok[31m red reversed second line tabbed")
        self.assertEqual(len(findings.clean("x" * 5000, 100)), 100)

    def test_a_finding_keeps_only_bounded_plain_values(self):
        stored = item(title="t" * 1000, severity="catastrophic", references=["javascript:alert(1)", "https://ok.test/"],
                      detail={"list": list(range(100)), "nested": {"a": 1}, "flag": True, "n": None})
        self.assertEqual(len(stored["title"]), 200)
        self.assertEqual(stored["severity"], "info")
        self.assertEqual(stored["references"], ["https://ok.test/"])
        self.assertEqual(len(stored["detail"]["list"]), 30)
        self.assertIsInstance(stored["detail"]["nested"], str)
        self.assertIs(stored["detail"]["flag"], True)

    def test_the_id_depends_on_tool_rule_and_place_only(self):
        self.assertEqual(item()["id"], item(title="other", severity="low")["id"])
        self.assertNotEqual(item()["id"], item(location="elsewhere")["id"])
        self.assertTrue(findings.valid_id(item()["id"]))
        self.assertFalse(findings.valid_id("F-xyz"))


if __name__ == "__main__":
    unittest.main()
