"""Offline tests for update_pins.py. Run: python3 -m unittest discover -s scripts"""

import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import update_pins as u

A, B, C, D = "a" * 40, "b" * 40, "c" * 40, "d" * 40
DIGEST_1, DIGEST_2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64
SUM_1, SUM_2 = "h1:" + "s" * 43 + "=", "h1:" + "t" * 43 + "="

PINS = {"schema": 2, "pins": {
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
        self.tags = {"o/templates": {"v1.2.3": A}, "o/agent": {"v2.0.0": B}, "o/action": {"v4.0.0": C},
                     "o/scan": {"v0.9.0": B}}
        self.heads = {"o/guide": C}
        self.go = ["v3.0.0", "v3.1.0"]
        self.sums = {}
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
        return self.go[module] if isinstance(self.go, dict) else self.go

    def go_sum(self, module, version):
        if version not in self.sums:
            raise u.PinError(f"no hash for {module}@{version}")
        return self.sums[version]

    def container_digest(self, registry, image, tag):
        return self.digest


class Repository(unittest.TestCase):
    """A throwaway repository holding the given files."""

    def make(self, files):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        for rel, text in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", "-A"], check=True)

    def run_main(self, lookups, *argv, **options):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = u.main(list(argv), lookups=lookups, root=self.root, **options)
        return code, out.getvalue() + err.getvalue()

    def read(self, rel):
        return (self.root / rel).read_text(encoding="utf-8")


class UpdatePins(Repository):
    def setUp(self):
        self.make({**FILES, "references/pins.json": json.dumps(PINS)})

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
        self.assertEqual(u.newest(["v1.2.3", "v1.3.0-rc1", "v.9.0.0", "v2.0dev-snapshot-1", "nightly", "v9.9.9\n"]),
                         "v1.2.3")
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
                         f"applied=false\napplied_key=\nreview=true\nreview_key=agent@v2.1.0,guide@{D[:12]}\n")
        self.run_main(lookups, "--apply", "--accept", "agent", "guide")
        guide = self.read("GUIDE.md")
        self.assertIn(f"| Agent | v2.1.0, commit `{D}` |", guide)
        self.assertIn("Source agent@v2.1.0.", guide)
        self.assertIn(f"/o/guide/blob/{D}/a.md", guide)

    def test_a_branch_head_waits_for_review_even_when_nothing_marks_it_manual(self):
        pins = json.loads(json.dumps(PINS))
        del pins["pins"]["guide"]["update"]
        self.make({**FILES, "references/pins.json": json.dumps(pins)})
        before = {rel: self.read(rel) for rel in [*FILES, "references/pins.json"]}
        code, out = self.run_main(FakeLookups(heads={"o/guide": D}), "--apply",
                                  "--outputs", str(self.root / "outputs.txt"))
        self.assertEqual(code, 2)
        self.assertIn("### Needs a person to review (not applied)", out)
        self.assertIn("Reason: marked for manual review.", out)
        self.assertEqual({rel: self.read(rel) for rel in before}, before)
        self.assertEqual(self.read("outputs.txt"),
                         f"applied=false\napplied_key=\nreview=true\nreview_key=guide@{D[:12]}\n")

    def test_a_moved_release_tag_is_never_applied_on_its_own(self):
        lookups = FakeLookups(tags={"o/templates": {"v1.2.3": D}, "o/agent": {"v2.0.0": B}})
        code, out = self.run_main(lookups, "--apply")
        self.assertEqual(code, 2)
        self.assertIn("a release tag should never move", out)
        self.assertTrue(self.unchanged())

    def test_the_outputs_name_the_set_of_releases_that_was_applied(self):
        lookups = FakeLookups(tags={"o/templates": {"v1.2.3": A, "v1.3.0": D}, "o/agent": {"v2.0.0": B}},
                              go=["v3.1.0", "v3.2.0"], digest=DIGEST_2)
        self.run_main(lookups, "--outputs", str(self.root / "report.txt"))
        self.assertEqual(self.read("report.txt"), "applied=false\napplied_key=\nreview=false\nreview_key=\n")
        self.run_main(lookups, "--apply", "--outputs", str(self.root / "outputs.txt"))
        self.assertEqual(self.read("outputs.txt"),
                         "applied=true\napplied_key=engine@v3.2.0,image@sha256:222222222222,templates@v1.3.0\n"
                         "review=false\nreview_key=\n")

    def test_a_value_that_does_not_look_like_what_it_should_be_is_never_written(self):
        odd = ("v1.3.0\nreview=true", "$(id)", "d" * 39, "D" * 40, D + "\n", "", None)
        for commit in odd:
            lookups = FakeLookups(tags={"o/templates": {"v1.2.3": A, "v1.3.0": commit}, "o/agent": {"v2.0.0": B}})
            code, out = self.run_main(lookups, "--apply", "--outputs", str(self.root / "outputs.txt"))
            self.assertEqual(code, 1, repr(commit))
            self.assertIn("the upstream gave a commit that does not look like one", out)
            self.assertFalse((self.root / "outputs.txt").exists())
            self.assertTrue(self.unchanged())
        for digest in ("sha256:" + "1" * 63, "sha512:" + "1" * 64, "sha256:" + "G" * 64, DIGEST_2 + "\nx=1"):
            code, out = self.run_main(FakeLookups(digest=digest), "--apply")
            self.assertEqual(code, 1, digest)
            self.assertIn("the upstream gave a digest that does not look like one", out)
            self.assertTrue(self.unchanged())
        code, out = self.run_main(FakeLookups(heads={"o/guide": "not-a-commit"}), "--apply", "--accept", "guide")
        self.assertEqual((code, self.unchanged()), (1, True), out)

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

    def test_a_pins_file_of_another_layout_is_refused(self):
        (self.root / "references" / "pins.json").write_text(json.dumps({**PINS, "schema": 1}), encoding="utf-8")
        code, out = self.run_main(FakeLookups(), "--apply")
        self.assertEqual(code, 1)
        self.assertIn("unsupported pins file", out)


# Laid out by hand, as the real registry is. The traps: a second tool at the same release, a note and a
# profile that mention that release, and a profile whose id is also a tool's.
REGISTRY = f"""{{
  "schema": 1,
  "tools": [
    {{
      "id": "engine",
      "install": {{
        "method": "go-install",
        "module": "example.com/Engine/v3",
        "version": "v3.1.0",
        "h1": "{SUM_1}",
        "binary": "engine"
      }}
    }},
    {{
      "id": "templates",
      "install": {{
        "method": "git",
        "url": "https://github.com/o/templates",
        "tag": "v1.2.3",
        "commit": "{A}",
        "directory": "templates"
      }},
      "network": "Data only. Read at v1.2.3 by the engine."
    }},
    {{
      "id": "linter",
      "install": {{"method": "git", "url": "https://github.com/o/linter", "tag": "v1.2.3", "commit": "{C}"}}
    }},
    {{
      "id": "scan-a",
      "install": {{
        "method": "github-action",
        "repository": "o/scan",
        "tag": "v0.9.0",
        "commit": "{B}",
        "image": {{
          "name": "r.example/o/img",
          "digest": "{DIGEST_1}"
        }}
      }}
    }},
    {{
      "id": "scan-b",
      "install": {{
        "method": "manual",
        "repository": "o/scan-b",
        "tag": "v0.9.0",
        "commit": "{D}",
        "image": {{
          "name": "r.example/o/img",
          "digest": "{DIGEST_1}"
        }}
      }}
    }}
  ],
  "profiles": [
    {{
      "id": "templates",
      "tool": "engine",
      "note": "Measured with the templates at \\"tag\\": \\"v1.2.3\\"."
    }}
  ]
}}
"""
REGISTRY_PINS = {"schema": 2, "pins": {
    "engine": {"kind": "go-module", "module": "example.com/Engine/v3", "tools": ["engine"]},
    "templates": {"kind": "git-tag", "repo": "o/templates", "tools": ["templates"]},
    "scan": {"kind": "git-tag", "repo": "o/scan", "tools": ["scan-a"]},
    "image": {"kind": "container", "registry": "r.example", "image": "o/img", "tag": "stable",
              "tools": ["scan-a", "scan-b"]},
    "action": {"kind": "git-tag", "repo": "o/action", "tag": "v4.0.0", "commit": C},
}}
REGISTRY_FILES = {
    "tools/registry.json": REGISTRY,
    "references/TOOLS.md": "generated from the registry\n",
    "references/pins.json": json.dumps(REGISTRY_PINS, indent=2) + "\n",
    "template.yml": f"uses: o/scan@{B} # v0.9.0\ndocker_name: r.example/o/img@{DIGEST_1}\n",
    "ci.yml": f"uses: o/action@{C} # v4.0.0\n",
}


class RegistryPins(Repository):
    """Pins that tools/registry.json states: read from there and written back there, nowhere else."""

    def setUp(self):
        self.make(REGISTRY_FILES)
        self.regenerated = []

    def apply(self, lookups, *argv, files=None):
        for rel, text in (files or {}).items():
            (self.root / rel).write_text(text, encoding="utf-8")
        return self.run_main(lookups, "--apply", *argv, catalogue=self.regenerated.append)

    def tools(self):
        return {tool["id"]: tool["install"] for tool in json.loads(self.read("tools/registry.json"))["tools"]}

    def changed_lines(self):
        before, after = REGISTRY.splitlines(), self.read("tools/registry.json").splitlines()
        self.assertEqual(len(before), len(after))
        return [(before[n].strip(), after[n].strip()) for n in range(len(before)) if before[n] != after[n]]

    def untouched(self):
        return all(self.read(rel) == text for rel, text in REGISTRY_FILES.items()) and not self.regenerated

    def test_every_pin_is_current(self):
        code, out = self.apply(FakeLookups())
        self.assertEqual((code, self.untouched()), (0, True), out)
        self.assertIn("5 of 5 pins are current", out)

    def test_a_new_release_is_written_to_the_registry_and_the_page_is_regenerated(self):
        lookups = FakeLookups(tags={**FakeLookups().tags, "o/templates": {"v1.2.3": A, "v1.3.0": D}})
        code, out = self.apply(lookups)
        self.assertEqual(code, 2, out)
        self.assertEqual(self.changed_lines(), [('"tag": "v1.2.3",', '"tag": "v1.3.0",'),
                                                (f'"commit": "{A}",', f'"commit": "{D}",')])
        self.assertEqual((self.tools()["templates"]["tag"], self.tools()["linter"]["tag"]), ("v1.3.0", "v1.2.3"))
        self.assertEqual(self.regenerated, [self.root])
        # The pins file states nothing about a registry tool, before or after.
        self.assertEqual(self.read("references/pins.json"), REGISTRY_FILES["references/pins.json"])

    def test_report_only_changes_nothing(self):
        lookups = FakeLookups(tags={**FakeLookups().tags, "o/templates": {"v1.2.3": A, "v1.3.0": D}})
        code, out = self.run_main(lookups, catalogue=self.regenerated.append)
        self.assertEqual(code, 2)
        self.assertIn("templates**: v1.2.3 → v1.3.0", out)
        self.assertTrue(self.untouched())

    def test_a_go_module_moves_with_the_hash_the_installer_checks(self):
        code, out = self.apply(FakeLookups(go=["v3.1.0", "v3.2.0"], sums={"v3.2.0": SUM_2}))
        self.assertEqual(code, 2, out)
        self.assertEqual(self.changed_lines(), [('"version": "v3.1.0",', '"version": "v3.2.0",'),
                                                (f'"h1": "{SUM_1}",', f'"h1": "{SUM_2}",')])

    def test_a_go_module_without_a_recorded_hash_is_not_moved(self):
        code, out = self.apply(FakeLookups(go=["v3.1.0", "v3.2.0"]))
        self.assertEqual(code, 1)
        self.assertIn("no hash for example.com/Engine/v3@v3.2.0", out)
        self.assertTrue(self.untouched())

    def test_an_image_two_tools_share_moves_in_both_and_in_the_template(self):
        code, out = self.apply(FakeLookups(digest=DIGEST_2))
        self.assertEqual(code, 2, out)
        tools = self.tools()
        self.assertEqual((tools["scan-a"]["image"]["digest"], tools["scan-b"]["image"]["digest"]), (DIGEST_2, DIGEST_2))
        self.assertEqual(len(self.changed_lines()), 2)
        self.assertEqual(self.read("template.yml"),
                         f"uses: o/scan@{B} # v0.9.0\ndocker_name: r.example/o/img@{DIGEST_2}\n")
        self.assertEqual(self.regenerated, [self.root])

    def test_an_action_a_tool_names_moves_in_the_registry_and_where_it_is_used(self):
        lookups = FakeLookups(tags={**FakeLookups().tags, "o/scan": {"v0.9.0": B, "v0.9.1": A}})
        code, out = self.apply(lookups)
        self.assertEqual(code, 2, out)
        self.assertEqual((self.tools()["scan-a"]["tag"], self.tools()["scan-a"]["commit"]), ("v0.9.1", A))
        self.assertEqual(self.tools()["scan-b"]["tag"], "v0.9.0")     # another tool at the same release number
        self.assertIn(f"uses: o/scan@{A} # v0.9.1\n", self.read("template.yml"))

    def test_a_pin_stated_in_the_pins_file_still_moves_there_and_leaves_the_registry_alone(self):
        lookups = FakeLookups(tags={**FakeLookups().tags, "o/action": {"v4.0.0": C, "v4.1.0": D}})
        code, out = self.apply(lookups)
        self.assertEqual(code, 2, out)
        pins = json.loads(self.read("references/pins.json"))["pins"]
        self.assertEqual((pins["action"]["tag"], pins["action"]["commit"]), ("v4.1.0", D))
        self.assertNotIn("tag", pins["templates"])
        self.assertEqual(self.read("ci.yml"), f"uses: o/action@{D} # v4.1.0\n")
        self.assertEqual(self.read("tools/registry.json"), REGISTRY)
        self.assertEqual(self.regenerated, [])

    def test_several_pins_move_in_one_run(self):
        tags = {**FakeLookups().tags, "o/templates": {"v1.2.3": A, "v1.2.4": D}, "o/action": {"v4.0.0": C, "v4.0.1": A}}
        code, out = self.apply(FakeLookups(tags=tags, go=["v3.1.0", "v3.1.1"], sums={"v3.1.1": SUM_2}, digest=DIGEST_2))
        self.assertEqual(code, 2, out)
        self.assertEqual(len(self.changed_lines()), 6)
        self.assertEqual(self.regenerated, [self.root])
        self.assertIn("1 of 5 pins are current", out)

    def test_a_moved_tag_waits_for_review_and_then_only_the_commit_changes(self):
        lookups = FakeLookups(tags={**FakeLookups().tags, "o/templates": {"v1.2.3": D}})
        code, out = self.apply(lookups)
        self.assertEqual(code, 2)
        self.assertIn("a release tag should never move", out)
        self.assertTrue(self.untouched())
        self.apply(lookups, "--accept", "templates")
        self.assertEqual(self.changed_lines(), [(f'"commit": "{A}",', f'"commit": "{D}",')])

    def refused(self, message, pins=None, registry=None, lookups=None):
        files = {}
        if pins is not None:
            files["references/pins.json"] = json.dumps({"schema": 2, "pins": pins})
        if registry is not None:
            files["tools/registry.json"] = registry
        newer = FakeLookups(tags={**FakeLookups().tags, "o/templates": {"v1.2.3": A, "v1.3.0": D}})
        code, out = self.apply(lookups or newer, files=files)
        self.assertEqual(code, 1, out)
        self.assertIn(message, out)
        self.assertEqual(self.regenerated, [])
        for rel, text in {**REGISTRY_FILES, **files}.items():
            self.assertEqual(self.read(rel), text, rel)

    def test_a_pin_stated_twice_is_refused(self):
        pins = {"templates": {**REGISTRY_PINS["pins"]["templates"], "tag": "v1.2.3"}}
        self.refused("its tag is stated in tools/registry.json; remove it from pins.json", pins=pins)

    def test_a_tool_the_registry_does_not_have_is_refused(self):
        self.refused("tools/registry.json has no tool 'gone'",
                     pins={"templates": {"kind": "git-tag", "repo": "o/templates", "tools": ["gone"]}})

    def test_a_pin_that_names_no_tool_is_refused(self):
        self.refused('"tools" must list at least one tool',
                     pins={"templates": {"kind": "git-tag", "repo": "o/templates", "tools": []}})

    def test_a_tool_taken_from_somewhere_else_is_refused(self):
        self.refused("takes the tool 'templates' from o/templates, not from o/fork",
                     pins={"templates": {"kind": "git-tag", "repo": "o/fork", "tools": ["templates"]}})

    def test_a_tool_pinned_in_another_way_is_refused(self):
        self.refused("does not pin the tool 'templates' as a go-module",
                     pins={"templates": {"kind": "go-module", "module": "example.com/x", "tools": ["templates"]}})

    def test_a_kind_the_registry_cannot_state_is_refused(self):
        self.refused("a git-head pin cannot be stated in tools/registry.json",
                     pins={"templates": {"kind": "git-head", "repo": "o/templates", "tools": ["templates"]}})

    def test_tools_that_should_share_a_value_but_do_not_are_refused(self):
        self.refused("the tools scan-a, scan-b do not agree",
                     registry=REGISTRY.replace(DIGEST_1, DIGEST_2, 1))

    def test_a_registry_that_cannot_be_read_is_refused(self):
        self.refused("cannot read the tools in tools/registry.json", registry=REGISTRY[:-20])

    def test_a_value_that_is_not_where_it_is_expected_exactly_once_is_refused(self):
        # A tool's entry that states its release twice, so a plain text edit could not know which to change.
        twice = REGISTRY.replace('"directory": "templates"',
                                 '"directory": "templates",\n        "was": {"tag": "v1.2.3"}')
        self.refused('expected "tag": "v1.2.3" exactly once under the tool \'templates\'', registry=twice)

    def test_only_an_entry_among_the_tools_is_edited(self):
        with self.assertRaisesRegex(u.PinError, "the tool 'missing' was not found"):
            u.set_in_registry(REGISTRY, "missing", {"tag": "v1.2.3"}, {"tag": "v1.3.0"})
        # "templates" is then the id of a profile only, and a profile is never a pin.
        renamed = REGISTRY.replace('"id": "templates",\n      "install"', '"id": "renamed",\n      "install"')
        with self.assertRaisesRegex(u.PinError, "the tool 'templates' was not found"):
            u.set_in_registry(renamed, "templates", {"tag": "v1.2.3"}, {"tag": "v1.3.0"})

    def test_an_edit_that_changes_anything_but_the_pins_is_refused(self):
        wanted = {"templates": {"tag": "v1.3.0", "commit": D}}
        good = u.set_in_registry(REGISTRY, "templates", {"tag": "v1.2.3", "commit": A}, wanted["templates"])
        u.check_registry_edit(REGISTRY, good, wanted)
        for bad in (good.replace('"tag": "v1.2.3", "commit"', '"tag": "v1.3.0", "commit"'),   # the other tool there
                    good.replace("Data only.", "Data."),                                      # other text
                    good.replace('"tag\\": \\"v1.2.3', '"tag\\": \\"v1.3.0'),                       # a profile's note
                    good[:-4],                                                                # no longer JSON
                    REGISTRY):                                                                # nothing changed
            self.assertNotEqual(bad, good)
            with self.assertRaisesRegex(u.PinError, "would change more than the pins"):
                u.check_registry_edit(REGISTRY, bad, wanted)

    def test_a_page_that_cannot_be_regenerated_is_an_error_that_says_what_to_run(self):
        def broken(root):
            raise u.PinError("tools/registry.json was updated, but references/TOOLS.md could not be regenerated")
        lookups = FakeLookups(tags={**FakeLookups().tags, "o/templates": {"v1.2.3": A, "v1.3.0": D}})
        code, out = self.run_main(lookups, "--apply", catalogue=broken)
        self.assertEqual(code, 1)
        self.assertIn("references/TOOLS.md could not be regenerated", out)

    def test_the_generator_is_asecs_own_and_its_failure_is_reported(self):
        (self.root / "scripts").mkdir()
        (self.root / "scripts" / "asec").write_text("import sys\nsys.exit(3)\n", encoding="utf-8")
        with self.assertRaisesRegex(u.PinError, "scripts/asec tools doc --write"):
            u.regenerate_catalogue(self.root)
        (self.root / "scripts" / "asec").write_text(
            "import pathlib, sys\npathlib.Path('ran.txt').write_text(' '.join(sys.argv[1:]))\n", encoding="utf-8")
        u.regenerate_catalogue(self.root)
        self.assertEqual(self.read("ran.txt"), "tools doc --write")


class NoLookups:
    """Stands where the lookups would be when no upstream may be asked."""

    def __getattr__(self, name):
        raise AssertionError(f"an upstream was asked ({name})")


NEWER = dict(tags={"o/templates": {"v1.2.3": A, "v1.3.0": D}, "o/agent": {"v2.0.0": B}}, go=["v3.1.0", "v3.2.0"],
             digest=DIGEST_2)
PLAN = {"date": "2026-02-03", "set": {"engine": {"version": "v3.2.0"}, "templates": {"tag": "v1.3.0", "commit": D},
                                      "image": {"digest": DIGEST_2}}}


class Plans(Repository):
    """A written plan: the same update again on another checkout, with no upstream asked."""

    def setUp(self):
        self.make({**FILES, "references/pins.json": json.dumps(PINS)})
        self.plan_file = Path(tempfile.mkdtemp()) / "plan.json"
        self.addCleanup(shutil.rmtree, self.plan_file.parent)

    def tree(self):
        return {rel: self.read(rel) for rel in [*FILES, "references/pins.json"]}

    def with_plan(self, plan, *argv):
        self.plan_file.write_text(plan if isinstance(plan, str) else json.dumps(plan), encoding="utf-8")
        return self.run_main(NoLookups(), "--apply", "--plan", str(self.plan_file), *argv)

    def refused(self, message, plan, *argv):
        before = self.tree()
        code, out = self.with_plan(plan, *argv)
        self.assertEqual(code, 1, out)
        self.assertIn(message, out)
        self.assertEqual(self.tree(), before)

    def test_a_run_writes_down_what_it_applied_and_nothing_it_left_for_review(self):
        lookups = FakeLookups(**{**NEWER, "heads": {"o/guide": D},
                                 "tags": {**NEWER["tags"], "o/agent": {"v2.0.0": B, "v2.1.0": D}}})
        code, _ = self.run_main(lookups, "--apply", "--write-plan", str(self.plan_file))
        self.assertEqual(code, 2)
        written = json.loads(self.plan_file.read_text(encoding="utf-8"))
        self.assertRegex(written.pop("date"), r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(written, {"set": PLAN["set"]})

    def test_a_plan_makes_the_same_change_again_without_asking_an_upstream(self):
        self.run_main(FakeLookups(**NEWER), "--apply", "--write-plan", str(self.plan_file))
        first, plan = self.tree(), self.plan_file.read_text(encoding="utf-8")
        self.make({**FILES, "references/pins.json": json.dumps(PINS)})      # another checkout of the same commit
        self.assertNotEqual(self.tree(), first)
        code, out = self.with_plan(plan, "--outputs", str(self.root / "outputs.txt"))
        self.assertEqual(code, 2, out)
        self.assertEqual(self.tree(), first)
        self.assertEqual(self.read("outputs.txt"),
                         "applied=true\napplied_key=engine@v3.2.0,image@sha256:222222222222,templates@v1.3.0\n"
                         "review=false\nreview_key=\n")
        self.assertIn("- **templates**: v1.2.3 → v1.3.0 ([what changed](https://github.com/o/templates/compare/"
                      "v1.2.3...v1.3.0)).", out)
        self.assertNotIn("pins are current", out)     # a plan does not know about the pins it leaves alone

    def test_the_date_of_a_plan_is_the_date_that_is_written(self):
        self.with_plan(PLAN)
        self.assertIn("# image resolved to a digest on 2026-02-03.", self.read("workflow.yml"))

    def test_a_plan_without_apply_reports_and_changes_nothing(self):
        before = self.tree()
        self.plan_file.write_text(json.dumps(PLAN), encoding="utf-8")
        code, out = self.run_main(NoLookups(), "--plan", str(self.plan_file))
        self.assertEqual((code, self.tree()), (2, before))
        self.assertIn("### Newer releases (safe to update)", out)

    def test_a_plan_is_held_to_what_a_lookup_could_have_decided(self):
        def one(name, new):
            return {"date": "2026-02-03", "set": {name: new}}
        for message, plan in (
                ("the plan names no pin: nope", one("nope", {"tag": "v9.9.9", "commit": D})),
                ("v1.2.2 is not newer than the pinned v1.2.3", one("templates", {"tag": "v1.2.2", "commit": D})),
                ("v1.2.3 is not newer than the pinned v1.2.3", one("templates", {"tag": "v1.2.3", "commit": D})),
                ("gave a tag that does not look like one", one("templates", {"tag": "v1.3.0-rc1", "commit": D})),
                ("gave a tag that does not look like one", one("templates", {"tag": "main", "commit": D})),
                ("gave a commit that does not look like one", one("templates", {"tag": "v1.3.0", "commit": "d" * 39})),
                ("gave a commit that does not look like one", one("templates", {"tag": "v1.3.0", "commit": D + "\n"})),
                ("gave a commit that does not look like one", one("templates", {"tag": "v1.3.0", "commit": ["x"]})),
                ("a git-tag pin cannot be given tag", one("templates", {"tag": "v1.3.0"})),
                ("a git-tag pin cannot be given digest", one("templates", {"digest": DIGEST_2})),
                ("an update cannot set 'note'", one("templates", {"tag": "v1.3.0", "commit": D, "note": "x"})),
                ("an update cannot set 'kind'", one("templates", {"kind": "git-head", "commit": D})),
                ("an update cannot set 'update'", one("agent", {"update": "auto"})),
                ("an update must name the values it sets", one("templates", {})),
                ("an update must name the values it sets", one("templates", "v1.3.0")),
                ("the update changes nothing", one("image", {"digest": DIGEST_1})),
                ("the update changes nothing", one("guide", {"commit": C})),
                ("v4.0.0 is not a newer release of the pinned v3.1.0", one("engine", {"version": "v4.0.0"})),
                ("v3.0.9 is not a newer release of the pinned v3.1.0", one("engine", {"version": "v3.0.9"})),
                ("a go-module pin cannot be given h1, version", one("engine", {"version": "v3.2.0", "h1": SUM_2})),
                ("a container pin cannot be given commit", one("image", {"commit": D})),
                ("is not a plan this script wrote", {"set": {}}),
                ("is not a plan this script wrote", {"date": "2026-02-03", "set": []}),
                ("is not a plan this script wrote", {"date": "3 February", "set": {}}),
                ("is not a plan this script wrote", {"date": "2026-02-03\n", "set": {}}),
                ("is not a plan this script wrote", {**PLAN, "run": "id"}),
                ("is not a plan this script wrote", [PLAN]),
                ("cannot read the plan", "{not json"),
        ):
            with self.subTest(message=message, plan=plan):
                self.refused(message, plan)

    def test_a_plan_cannot_apply_what_needs_a_persons_review(self):
        def one(name, new):
            return {"date": "2026-02-03", "set": {name: new}}
        for reason, name, new in (("new major version", "templates", {"tag": "v2.0.0", "commit": D}),
                                  ("marked for manual review", "agent", {"tag": "v2.1.0", "commit": D}),
                                  ("a release tag should never move", "templates", {"commit": D}),
                                  ("marked for manual review", "guide", {"commit": D})):
            with self.subTest(name=name, new=new):
                self.refused(f"the plan holds an update that needs a person's review: {name}", one(name, new))
                self.refused(reason, one(name, new))
                # One safe update in the same plan does not carry the other through.
                both = {"date": "2026-02-03", "set": {"image": {"digest": DIGEST_2}, name: new}}
                self.refused("needs a person's review", both)
        code, out = self.with_plan(one("agent", {"tag": "v2.1.0", "commit": D}), "--accept", "agent")
        self.assertEqual(code, 2, out)
        self.assertIn("Source agent@v2.1.0.", self.read("GUIDE.md"))

    def test_a_missing_plan_is_an_error(self):
        code, out = self.run_main(NoLookups(), "--apply", "--plan", str(self.plan_file.parent / "none.json"))
        self.assertEqual(code, 1)
        self.assertIn("cannot read the plan", out)


class RegistryPlans(Repository):
    def setUp(self):
        self.make(REGISTRY_FILES)
        self.plan_file = Path(tempfile.mkdtemp()) / "plan.json"
        self.addCleanup(shutil.rmtree, self.plan_file.parent)

    def test_a_plan_moves_registry_pins_with_the_hash_and_regenerates_the_page(self):
        lookups = FakeLookups(tags={**FakeLookups().tags, "o/templates": {"v1.2.3": A, "v1.3.0": D}},
                              go=["v3.1.0", "v3.2.0"], sums={"v3.2.0": SUM_2}, digest=DIGEST_2)
        self.run_main(lookups, "--apply", "--write-plan", str(self.plan_file), catalogue=lambda root: None)
        first = {rel: self.read(rel) for rel in REGISTRY_FILES}
        self.assertEqual(json.loads(self.plan_file.read_text(encoding="utf-8"))["set"]["engine"],
                         {"version": "v3.2.0", "h1": SUM_2})
        self.make(REGISTRY_FILES)
        regenerated = []
        code, out = self.run_main(NoLookups(), "--apply", "--plan", str(self.plan_file), catalogue=regenerated.append)
        self.assertEqual(code, 2, out)
        self.assertEqual({rel: self.read(rel) for rel in REGISTRY_FILES}, first)
        self.assertEqual(regenerated, [self.root])

    def test_a_go_module_with_a_recorded_hash_cannot_move_without_one(self):
        self.plan_file.write_text(json.dumps({"date": "2026-02-03", "set": {"engine": {"version": "v3.2.0"}}}),
                                  encoding="utf-8")
        code, out = self.run_main(NoLookups(), "--apply", "--plan", str(self.plan_file), catalogue=lambda root: None)
        self.assertEqual(code, 1)
        self.assertIn("a go-module pin cannot be given version", out)
        self.assertEqual(self.read("tools/registry.json"), REGISTRY)


class ChecksumDatabase(unittest.TestCase):
    ANSWER = (f"123\nexample.com/Engine/v3 v3.2.0 {SUM_2}\nexample.com/Engine/v3 v3.2.0/go.mod {SUM_1}\n\n"
              "go.sum database tree\n456\nabc=\n")

    def ask(self, body):
        with mock.patch.object(u, "http_get", return_value=(body.encode(), {})) as get:
            try:
                return u.Lookups().go_sum("example.com/Engine/v3", "v3.2.0"), get.call_args.args[0]
            except u.PinError as error:
                return error, get.call_args.args[0]

    def test_the_hash_of_the_module_itself_is_taken_not_the_one_of_its_go_mod(self):
        found, url = self.ask(self.ANSWER)
        self.assertEqual(found, SUM_2)
        self.assertEqual(url, "https://sum.golang.org/lookup/example.com/!engine/v3@v3.2.0")

    def test_the_proxy_is_asked_for_releases_with_the_same_spelling_of_the_module(self):
        with mock.patch.object(u, "http_get", return_value=(b"v3.2.0\nv3.2.1-rc1\nnot a version\nv3.1.0\n", {})) as get:
            self.assertEqual(u.Lookups().go_versions("example.com/Engine/v3"), ["v3.2.0", "v3.1.0"])
        self.assertEqual(get.call_args.args[0], "https://proxy.golang.org/example.com/!engine/v3/@v/list")

    def test_an_answer_without_a_well_formed_hash_for_that_version_is_an_error(self):
        for body in ("", "not found\n", self.ANSWER.replace("v3.2.0 h1", "v3.2.1 h1"),
                     self.ANSWER.replace(SUM_2, "h1:short="), self.ANSWER.replace(SUM_2, SUM_2 + " extra")):
            self.assertIsInstance(self.ask(body)[0], u.PinError, body)


def bumped(release):
    """The next patch release after `release`."""
    head, _, last = release.rpartition(".")
    return f"{head}.{int(last) + 1}"


class RealPins(unittest.TestCase):
    PINS = json.loads(u.PINS_PATH.read_text(encoding="utf-8"))["pins"]

    def test_every_pin_is_stated_once_and_is_in_use(self):
        resolved = u.resolve(self.PINS, u.ROOT)        # refuses a registry pin that pins.json repeats
        corpus = "".join(path.read_text(encoding="utf-8", errors="ignore") for path in u.tracked_files(u.ROOT)
                         if path.is_file())
        for name, pin in self.PINS.items():
            if "tools" in pin:
                for field in u.IN_REGISTRY[pin["kind"]]:
                    self.assertTrue(resolved[name][field], f"{name}.{field}")
                continue
            for field in ("version", "tag", "commit", "digest"):
                if field in pin and not (field == "tag" and pin["kind"] == "container"):
                    self.assertIn(pin[field], corpus, f"{name}.{field} is pinned in pins.json but used nowhere")

    def test_the_pins_file_is_laid_out_as_the_script_writes_it(self):
        text = u.PINS_PATH.read_text(encoding="utf-8")
        self.assertEqual(text, json.dumps(json.loads(text), indent=2) + "\n")

    @unittest.skipIf(sys.version_info < (3, 11), "asec, which regenerates TOOLS.md and holds the pin tests, needs 3.11")
    def test_moving_every_pin_at_once_leaves_a_repository_that_passes_its_own_pin_tests(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        listed = subprocess.run(["git", "-C", str(u.ROOT), "ls-files", "-z"], check=True, capture_output=True)
        for rel in filter(None, listed.stdout.decode("utf-8").split("\0")):
            if (u.ROOT / rel).is_file():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(u.ROOT / rel, root / rel)
        subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)

        resolved = u.resolve(self.PINS, root)
        fresh = iter(f"{number:040x}" for number in range(1, 100))
        lookups = FakeLookups(tags={}, heads={}, go={}, digest=DIGEST_2)
        for pin in resolved.values():
            if pin["kind"] == "git-tag":
                lookups.tags[pin["repo"]] = {pin["tag"]: pin["commit"], bumped(pin["tag"]): next(fresh)}
            elif pin["kind"] == "git-head":
                lookups.heads[pin["repo"]] = next(fresh)
            elif pin["kind"] == "go-module":
                lookups.go[pin["module"]] = [pin["version"], bumped(pin["version"])]
                lookups.sums[bumped(pin["version"])] = SUM_2
        manual = [name for name, pin in self.PINS.items() if pin.get("update") == "manual"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = u.main(["--apply", "--accept", *manual], lookups=lookups, root=root)
        self.assertEqual(code, 2, out.getvalue())
        self.assertIn(f"0 of {len(self.PINS)} pins are current", out.getvalue())

        moved = u.resolve(json.loads((root / "references" / "pins.json").read_text(encoding="utf-8"))["pins"], root)
        for name, pin in resolved.items():
            for field in ("version", "tag", "commit", "digest", "h1"):
                if field in pin and not (field == "tag" and pin["kind"] == "container"):
                    self.assertNotEqual(moved[name][field], pin[field], f"{name}.{field} did not move")
        # Nothing but the places a pin is stated or used may have changed.
        status = subprocess.run(["git", "-C", str(root), "status", "--porcelain"], check=True, capture_output=True,
                                text=True).stdout
        changed = sorted(line[3:] for line in status.splitlines() if line[:2] != "A ")
        for rel in changed:
            self.assertRegex(rel, r"^(tools/registry\.json|references/(TOOLS|DYNAMIC-TESTING|SECURITY-REVIEW)\.md|"
                                  r"references/pins\.json|references/templates/zap-[\w-]+\.yml|"
                                  r"\.github/workflows/[\w-]+\.yml)$")
        self.assertIn("tools/registry.json", changed)
        self.assertIn("references/TOOLS.md", changed)
        # The repository's own tests of its pins (one statement each, templates and workflows in step) still pass.
        tests = subprocess.run([sys.executable, "-B", "-m", "unittest", "tests.test_dynamic_pins"], cwd=root,
                               capture_output=True, text=True, check=False)
        self.assertEqual(tests.returncode, 0, tests.stderr[-3000:])
        self.assertTrue(re.search(r"Ran \d+ tests", tests.stderr), tests.stderr[-500:])


if __name__ == "__main__":
    unittest.main()
