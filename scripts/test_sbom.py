"""Offline tests for sbom.py. Run: python3 -m unittest discover -s scripts"""

import base64
import contextlib
import hashlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import sbom

INTEGRITY = "sha512-" + base64.b64encode(hashlib.sha512(b"tarball").digest()).decode()
LOCK = {
    "name": "demo", "version": "1.0.0", "lockfileVersion": 3,
    "packages": {
        "": {"name": "demo", "version": "1.0.0"},
        "node_modules/left": {"version": "1.2.3", "resolved": "https://registry.npmjs.org/left/-/left-1.2.3.tgz",
                              "integrity": INTEGRITY},
        "node_modules/@scope/tool": {"version": "2.0.0", "dev": True, "integrity": INTEGRITY},
        "node_modules/a/node_modules/left": {"version": "1.2.3", "dev": True, "integrity": INTEGRITY},
        "node_modules/a": {"version": "0.1.0", "optional": True,
                           "resolved": "git+ssh://git@example.com/a.git#abc"},
        "node_modules/alias": {"name": "real-name", "version": "3.0.0"},
        "packages/workspace": {"version": "9.9.9"},
        "node_modules/workspace": {"link": True, "resolved": "packages/workspace"},
    },
}


class Sbom(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / "package-lock.json").write_text(json.dumps(LOCK))

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = sbom.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_components_cover_installed_packages_only(self):
        doc = sbom.generate(self.root / "package-lock.json")
        refs = [c["bom-ref"] for c in doc["components"]]
        self.assertEqual(refs, ["pkg:npm/%40scope/tool@2.0.0", "pkg:npm/a@0.1.0",
                                "pkg:npm/left@1.2.3", "pkg:npm/real-name@3.0.0"])
        self.assertEqual(doc["metadata"]["component"], {"type": "application", "name": "demo", "version": "1.0.0"})

    def test_scope_hash_group_and_non_registry_source(self):
        by_ref = {c["bom-ref"]: c for c in sbom.generate(self.root / "package-lock.json")["components"]}
        left = by_ref["pkg:npm/left@1.2.3"]
        self.assertEqual(left["scope"], "required")  # also installed as a dev copy; the wider use wins
        self.assertEqual(left["hashes"], [{"alg": "SHA-512", "content": hashlib.sha512(b"tarball").hexdigest()}])
        self.assertNotIn("externalReferences", left)
        tool = by_ref["pkg:npm/%40scope/tool@2.0.0"]
        self.assertEqual((tool["group"], tool["name"], tool["scope"]), ("@scope", "tool", "excluded"))
        git = by_ref["pkg:npm/a@0.1.0"]
        self.assertEqual((git["scope"], git["externalReferences"][0]["type"]), ("optional", "distribution"))

    def test_output_depends_only_on_the_lockfile(self):
        first = self.run_main("generate", str(self.root))[1]
        self.assertEqual(first, self.run_main("generate", str(self.root / "package-lock.json"))[1])
        self.assertEqual(json.loads(first)["specVersion"], "1.6")

    def test_old_or_missing_lockfiles_are_errors(self):
        (self.root / "package-lock.json").write_text(json.dumps({"lockfileVersion": 1, "dependencies": {}}))
        code, _, err = self.run_main("generate", str(self.root))
        self.assertEqual(code, 2)
        self.assertIn("version 2 or 3", err)
        (self.root / "package-lock.json").unlink()
        (self.root / "yarn.lock").write_text("")
        code, _, err = self.run_main("generate", str(self.root))
        self.assertEqual(code, 2)
        self.assertIn("yarn.lock", err)

    def test_find_reports_presence_by_name_and_version(self):
        out_dir = self.root / "sboms"
        out_dir.mkdir()
        self.run_main("generate", str(self.root), "-o", str(out_dir / "demo.cdx.json"))
        self.assertEqual(self.run_main("find", "left", str(out_dir))[0], 1)
        self.assertEqual(self.run_main("find", "left@1.2.3", str(out_dir))[0], 1)
        self.assertEqual(self.run_main("find", "left@9.9.9", str(out_dir))[0], 0)
        code, out, _ = self.run_main("find", "@scope/tool@2.0.0", str(out_dir / "demo.cdx.json"))
        self.assertEqual(code, 1)
        self.assertIn("@scope/tool@2.0.0 (excluded)", out)
        self.assertEqual(self.run_main("find", "@scope/absent", str(out_dir))[0], 0)

    def test_find_never_treats_an_unreadable_inventory_as_absent(self):
        bad = self.root / "bad.cdx.json"
        bad.write_text("{}")
        self.assertEqual(self.run_main("find", "left", str(bad))[0], 2)
        empty = self.root / "none"
        empty.mkdir()
        self.assertEqual(self.run_main("find", "left", str(empty))[0], 2)


if __name__ == "__main__":
    unittest.main()
