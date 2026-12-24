"""The audit log shows when a record was changed, removed or reordered."""

import json
import tempfile
import threading
import unittest
from pathlib import Path

from tests import helpers  # noqa: F401

from asec.audit import ZERO, AuditLog
from asec.errors import AuditError


class Chain(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.path = Path(self._temporary.name) / "audit.jsonl"
        self.log = AuditLog(self.path)

    def fill(self, count=4):
        for number in range(count):
            self.log.append("test.event", {"number": number}, actor="tester@host")

    def lines(self):
        return self.path.read_text().splitlines()

    def rewrite(self, lines):
        self.path.write_text("".join(line + "\n" for line in lines))

    def test_an_empty_log_verifies_and_has_the_zero_head(self):
        check = self.log.verify()
        self.assertTrue(check.ok)
        self.assertEqual((check.count, check.head), (0, ZERO))

    def test_entries_are_numbered_and_linked(self):
        self.fill(3)
        entries = self.log.entries()
        self.assertEqual([entry["seq"] for entry in entries], [1, 2, 3])
        self.assertEqual(entries[0]["prev"], ZERO)
        self.assertEqual(entries[1]["prev"], entries[0]["hash"])
        self.assertEqual(self.log.head(), entries[2]["hash"])
        self.assertTrue(entries[0]["ts"].endswith("Z"))

    def test_a_changed_entry_is_detected(self):
        self.fill()
        lines = self.lines()
        entry = json.loads(lines[1])
        entry["data"]["number"] = 99
        lines[1] = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        self.rewrite(lines)
        check = self.log.verify()
        self.assertFalse(check.ok)
        self.assertIn("line 2 was changed", check.problems[0])
        self.assertEqual(check.count, 1)

    def test_a_removed_entry_is_detected(self):
        self.fill()
        lines = self.lines()
        del lines[1]
        self.rewrite(lines)
        self.assertFalse(self.log.verify().ok)

    def test_reordered_entries_are_detected(self):
        self.fill()
        lines = self.lines()
        lines[1], lines[2] = lines[2], lines[1]
        self.rewrite(lines)
        self.assertFalse(self.log.verify().ok)

    def test_a_forged_entry_with_a_recomputed_hash_breaks_the_next_link(self):
        from asec.audit import _hash
        self.fill()
        lines = self.lines()
        entry = json.loads(lines[1])
        entry["data"]["number"] = 99
        entry["hash"] = _hash(entry)
        lines[1] = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        self.rewrite(lines)
        check = self.log.verify()
        self.assertFalse(check.ok)
        self.assertIn("line 3 does not follow", check.problems[0])

    def test_a_cut_off_tail_still_verifies_so_the_head_must_be_kept_elsewhere(self):
        self.fill()
        head_before = self.log.head()
        self.rewrite(self.lines()[:2])
        check = self.log.verify()
        self.assertTrue(check.ok)
        self.assertNotEqual(check.head, head_before)

    def test_an_interrupted_write_stops_everything_until_repaired(self):
        self.fill(2)
        with open(self.path, "a") as stream:
            stream.write('{"seq": 3, "ts"')
        self.assertFalse(self.log.verify().ok)
        with self.assertRaises(AuditError):
            self.log.append("test.event", {})
        with self.assertRaises(AuditError):
            self.log.entries()

    def test_nothing_is_appended_to_a_damaged_log(self):
        self.fill()
        lines = self.lines()
        lines[0] = lines[0].replace("test.event", "test.other")
        self.rewrite(lines)
        with self.assertRaises(AuditError) as caught:
            self.log.append("test.event", {})
        self.assertIn("nothing runs", str(caught.exception))
        self.assertEqual(len(self.lines()), 4)

    def test_extra_or_missing_fields_are_detected(self):
        self.fill(1)
        entry = json.loads(self.lines()[0])
        entry["extra"] = True
        self.rewrite([json.dumps(entry)])
        self.assertFalse(self.log.verify().ok)

    def test_last_finds_the_newest_matching_event(self):
        self.log.append("a", {"n": 1})
        self.log.append("b", {"n": 2})
        self.log.append("a", {"n": 3})
        self.assertEqual(self.log.last("a")["data"]["n"], 3)
        self.assertEqual(self.log.last("b", "c")["data"]["n"], 2)
        self.assertIsNone(self.log.last("c"))

    def test_concurrent_writers_keep_one_unbroken_chain(self):
        def work(worker):
            for number in range(15):
                AuditLog(self.path).append("test.concurrent", {"worker": worker, "number": number})

        threads = [threading.Thread(target=work, args=(worker,)) for worker in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        check = self.log.verify()
        self.assertTrue(check.ok, check.problems)
        self.assertEqual(check.count, 90)

    def test_the_file_is_private_to_its_owner(self):
        self.fill(1)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
