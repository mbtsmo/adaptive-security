"""Offline tests for update_pins.py. Run: python3 -m unittest discover -s scripts"""

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import update_pins as u

A, B, C, D = "a" * 40, "b" * 40, "c" * 40, "d" * 40
DIGEST_1, DIGEST_2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64

PINS = {"schema": 1, "pins": {
    "engine": {"kind": "go-module", "module": "example.com/engine/v3", "version": "v3.1.0",
               "anchors": ["ENGINE_VERSION="]},
    "templates": {"kind": "git-tag", "repo": "o/templates", "tag": "v1.2.3", "commit": A,
                  "anchors": ["TEMPLATES_TAG="]},
    "agent": {"kind": "git-tag", "repo": "o/agent", "tag": "v2.0.0", "commit": B, "anchors": ["agent@"],
              "update": "manual", "note": "Read the licence first."},
    "image": {"kind": "container", "registry": "r.example", "image": "o/img", "tag": "stable",
              "digest": DIGEST_1},
    "guide": {"kind": "git-head", "repo": "o/guide", "commit": C, "update": "manual"},
}}
FILES = {
    "install.sh": f'ENGINE_VERSION="v3.1.0"\nTEMPLATES_TAG="v1.2.3"\nTEMPLATES_COMMIT="{A}"\nOTHER="v1.2.3"\n',
    "GUIDE.md": (f"| Templates | v1.2.3, commit `{A}` |\n| Agent | v2.0.0, commit `{B}` |\n"
                 f"Source agent@v2.0.0. See v1.2.30 for history.\n[skill](https://x/o/guide/blob/{C}/a.md)\n"),
    "workflow.yml": (f"# image resolved to a digest on 2026-01-01.\n"
                     f"docker_name: r.example/o/img@{DIGEST_1}\n"),
    "references/upstream/copy.md": f"vendored text mentioning {A} and v1.2.3\n",
}


class FakeLookups:
    def __init__(self, **overrides):
        self.tags = {"o/templates": {"v1.2.3": A}, "o/agent": {"v2.0.0": B}}
        self.heads = {"o/guide": C}
        self.go = ["v3.0.0", "v3.1.0"]
        self.digest = DIGEST_1
        self.fail = None
        self.__dict__.update(overrides)

    def git_tags(self, repo):
        if self.fail == repo:
            raise u.PinError(f"cannot reach {repo}")
        return self.tags[repo]

    def git_head(self, repo):
        return self.heads[repo]

    def go_versions(self, module):
        return self.go

    def container_digest(self, registry, image, tag):
        return self.digest


class UpdatePins(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        for rel, text in {**FILES, "references/pins.json": json.dumps(PINS)}.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        subprocess.run(["git", "-C", str(self.root), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", "-A"], check=True)

    def run_main(self, lookups, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = u.main(list(argv), lookups=lookups, root=self.root)
        return code, out.getvalue() + err.getvalue()

    def read(self, rel):
        return (self.root / rel).read_text()

    def pins(self):
        return json.loads(self.read("references/pins.json"))["pins"]

    def unchanged(self):
        return all(self.read(rel) == text for rel, text in FILES.items()) and self.pins() == PINS["pins"]

    def test_everything_current(self):
        code, out = self.run_main(FakeLookups(), "--apply")
        self.assertEqual(code, 0)
        self.assertIn("5 of 5 pins are current", out)
        self.assertTrue(self.unchanged())

    def test_report_only_changes_nothing(self):
        lookups = FakeLookups(tags={"o/templates": {"v1.2.3": A, "v1.3.0": D}, "o/agent": {"v2.0.0": B}})
        code, out = self.run_main(lookups)
        self.assertEqual(code, 2)
        self.assertIn("templates**: v1.2.3 → v1.3.0", out)
        self.assertTrue(self.unchanged())

    def test_minor_release_is_applied_everywhere_it_is_pinned(self):
        lookups = FakeLookups(tags={"o/templates": {"v1.2.3": A, "v1.3.0": D, "v1.2.9": C},
                                    "o/agent": {"v2.0.0": B}})
        code, _ = self.run_main(lookups, "--apply")
        self.assertEqual(code, 2)
        self.assertEqual(self.read("install.sh"),
                         f'ENGINE_VERSION="v3.1.0"\nTEMPLATES_TAG="v1.3.0"\nTEMPLATES_COMMIT="{D}"\nOTHER="v1.2.3"\n')
        guide = self.read("GUIDE.md")
        self.assertIn(f"| Templates | v1.3.0, commit `{D}` |", guide)
        self.assertIn("See v1.2.30 for history", guide)  # a longer version number is left alone
        self.assertEqual((self.pins()["templates"]["tag"], self.pins()["templates"]["commit"]), ("v1.3.0", D))
        self.assertEqual(self.read("references/upstream/copy.md"), FILES["references/upstream/copy.md"])

    def test_pre_release_and_malformed_tags_are_ignored(self):
        lookups = FakeLookups(tags={"o/templates": {"v1.2.3": A}, "o/agent": {"v2.0.0": B}})
        self.assertEqual(u.newest(["v1.2.3", "v1.3.0-rc1", "v.9.0.0", "v2.0dev-snapshot-1", "nightly"]), "v1.2.3")
        self.assertEqual(self.run_main(lookups, "--apply")[0], 0)

    def test_major_version_waits_for_review_then_applies_when_accepted(self):
        lookups = FakeLookups(tags={"o/templates": {"v1.2.3": A, "v2.0.0": D}, "o/agent": {"v2.0.0": B}})
        code, out = self.run_main(lookups, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("new major version", out)
        self.assertTrue(self.unchanged())
        self.run_main(lookups, "--apply", "--accept", "templates")
        self.assertEqual(self.pins()["templates"]["tag"], "v2.0.0")

    def test_manual_pins_wait_for_review(self):
        lookups = FakeLookups(tags={"o/templates": {"v1.2.3": A}, "o/agent": {"v2.0.0": B, "v2.1.0": D}},
                              heads={"o/guide": D})
        code, out = self.run_main(lookups, "--apply", "--outputs", str(self.root / "outputs.txt"))
        self.assertEqual(code, 2)
        self.assertIn("Read the licence first.", out)
        self.assertIn("--accept agent", out)
        self.assertTrue(self.unchanged())
        self.assertEqual(self.read("outputs.txt"),
                         f"applied=false\nreview=true\nreview_key=agent@v2.1.0,guide@{D[:12]}\n")
        self.run_main(lookups, "--apply", "--accept", "agent", "guide")
        guide = self.read("GUIDE.md")
        self.assertIn(f"| Agent | v2.1.0, commit `{D}` |", guide)
        self.assertIn("Source agent@v2.1.0.", guide)
        self.assertIn(f"/o/guide/blob/{D}/a.md", guide)

    def test_a_moved_release_tag_is_never_applied_on_its_own(self):
        lookups = FakeLookups(tags={"o/templates": {"v1.2.3": D}, "o/agent": {"v2.0.0": B}})
        code, out = self.run_main(lookups, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("a release tag should never move", out)
        self.assertTrue(self.unchanged())

    def test_go_module_updates_within_its_major_version(self):
        code, _ = self.run_main(FakeLookups(go=["v3.1.0", "v3.2.1", "v3.2.0"]), "--apply")
        self.assertEqual(code, 2)
        self.assertIn('ENGINE_VERSION="v3.2.1"', self.read("install.sh"))
        self.assertEqual(self.pins()["engine"]["version"], "v3.2.1")

    def test_container_digest_and_its_date_are_updated(self):
        self.run_main(FakeLookups(digest=DIGEST_2), "--apply")
        text = self.read("workflow.yml")
        self.assertIn(f"docker_name: r.example/o/img@{DIGEST_2}", text)
        self.assertNotIn("2026-01-01", text)

    def test_a_failed_lookup_is_an_error_and_applies_nothing(self):
        lookups = FakeLookups(go=["v3.1.0", "v3.9.0"], fail="o/templates")
        code, out = self.run_main(lookups, "--apply")
        self.assertEqual(code, 1)
        self.assertIn("cannot reach o/templates", out)
        self.assertTrue(self.unchanged())

    def test_accepting_an_unknown_pin_is_an_error(self):
        self.assertEqual(self.run_main(FakeLookups(), "--apply", "--accept", "nope")[0], 1)


class RealPins(unittest.TestCase):
    def test_every_pinned_value_appears_in_the_repository(self):
        pins = json.loads(u.PINS_PATH.read_text())["pins"]
        corpus = "".join(path.read_text(encoding="utf-8", errors="ignore") for path in u.tracked_files(u.ROOT)
                         if path.is_file())
        for name, pin in pins.items():
            for field in ("version", "tag", "commit", "digest"):
                if field in pin and not (field == "tag" and pin["kind"] == "container"):
                    self.assertIn(pin[field], corpus, f"{name}.{field} is pinned in pins.json but used nowhere")


if __name__ == "__main__":
    unittest.main()
