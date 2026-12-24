"""Offline checks that the dynamic-testing pins agree everywhere they appear."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "references" / "DYNAMIC-TESTING.md").read_text()
INSTALL = (ROOT / "scripts" / "install_dynamic_tools.sh").read_text()
ZAP = (ROOT / "references" / "templates" / "zap-baseline.yml").read_text()


def assignment(name):
    match = re.search(rf'^{name}="([^"]+)"$', INSTALL, re.M)
    if not match:
        raise AssertionError(f"{name} missing from install_dynamic_tools.sh")
    return match.group(1)


class DynamicPins(unittest.TestCase):
    def test_install_pins_are_documented(self):
        for name in ("NUCLEI_VERSION", "NUCLEI_TEMPLATES_TAG", "NUCLEI_TEMPLATES_COMMIT",
                     "TESTSSL_TAG", "TESTSSL_COMMIT"):
            self.assertIn(assignment(name), GUIDE, name)

    def test_commits_are_full_shas(self):
        for name in ("NUCLEI_TEMPLATES_COMMIT", "TESTSSL_COMMIT"):
            self.assertRegex(assignment(name), r"^[0-9a-f]{40}$")

    def test_zap_action_is_pinned_to_the_documented_commit(self):
        uses = re.search(r"uses: zaproxy/action-baseline@([0-9a-f]{40})", ZAP)
        self.assertIsNotNone(uses, "action must be pinned to a full commit SHA")
        self.assertIn(uses.group(1), GUIDE)

    def test_zap_image_is_pinned_by_digest(self):
        self.assertRegex(ZAP, r"docker_name: \S+@sha256:[0-9a-f]{64}")

    def test_pentagi_is_pinned_to_a_full_commit_and_kept_off_production(self):
        self.assertRegex(GUIDE, r"`vxcontrol/pentagi` v[0-9.]+, commit `[0-9a-f]{40}`")
        self.assertIn("never production", GUIDE)
        self.assertIn("Leave `DOCKER_SOCKET` empty", GUIDE)

    def test_zap_template_cannot_write_or_file_issues(self):
        self.assertIn("contents: read", ZAP)
        self.assertIn("allow_issue_writing: false", ZAP)


if __name__ == "__main__":
    unittest.main()
