"""Offline checks that every pin is stated once, in the registry, and that what repeats it agrees."""

import re
import unittest

from tests.helpers import ROOT

from asec import catalogue, registry

TOOLS = registry.load()
GUIDE = (ROOT / "references" / "DYNAMIC-TESTING.md").read_text(encoding="utf-8")
TEMPLATES = ROOT / "references" / "templates"
BASELINE = (TEMPLATES / "zap-baseline.yml").read_text(encoding="utf-8")
FULL_SCAN = (TEMPLATES / "zap-full-scan.yml").read_text(encoding="utf-8")


class Catalogue(unittest.TestCase):
    def test_the_catalogue_page_is_what_the_registry_generates(self):
        page = (ROOT / catalogue.FILE).read_text(encoding="utf-8")
        self.assertEqual(page, catalogue.markdown(TOOLS),
                         f"{catalogue.FILE} is out of date; run: scripts/asec tools doc --write")

    def test_every_adopted_pin_is_on_the_page_in_full(self):
        page = (ROOT / catalogue.FILE).read_text(encoding="utf-8")
        for tool in TOOLS.tools.values():
            if tool.status != "adopted":
                continue
            for key in ("version", "commit", "minimum_version"):
                if key in tool.install:
                    self.assertIn(tool.install[key], page, f"{tool.id} {key}")

    def test_no_other_document_or_script_repeats_a_pin(self):
        # A pin written in a second place goes stale there. The registry and the generated page hold them.
        pins = set()
        for tool in TOOLS.tools.values():
            install = tool.install
            pins.update(install[key] for key in ("commit", "h1") if key in install)
            if "image" in install:
                pins.add(install["image"]["digest"])
        allowed = {ROOT / "tools" / "registry.json", ROOT / catalogue.FILE,
                   TEMPLATES / "zap-baseline.yml", TEMPLATES / "zap-full-scan.yml"}
        for path in [*ROOT.glob("*.md"), *ROOT.glob("references/*.md"), *ROOT.glob("scripts/*"),
                     *ROOT.glob("asec/*.py"), *ROOT.glob(".github/workflows/*.yml")]:
            if path in allowed or not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            repeated = sorted(pin for pin in pins if pin in text)
            self.assertEqual(repeated, [], f"{path.relative_to(ROOT)} repeats a pin from the registry")


class WorkflowTemplates(unittest.TestCase):
    def check(self, text, tool_id):
        install = TOOLS.tools[tool_id].install
        uses = re.findall(r"uses: (\S+)@(\S+) # (\S+)", text)
        self.assertEqual(uses, [(install["repository"], install["commit"], install["tag"])])
        image = install["image"]
        self.assertIn(f"docker_name: {image['name']}@{image['digest']}\n", text)
        self.assertEqual(len(re.findall(r"^permissions:\n  contents: read\n", text, re.M)), 1)
        self.assertNotIn("write", re.sub(r"allow_issue_writing: false", "", text.split("\njobs:")[1]))
        self.assertIn("allow_issue_writing: false", text)
        self.assertIn("fail_action: false", text)
        self.assertRegex(text, r"timeout-minutes: \d+")
        self.assertNotIn("secrets.", text)
        self.assertNotIn("pull_request", text)

    def test_the_baseline_template_uses_the_registry_pins(self):
        self.check(BASELINE, "zap-baseline")
        self.assertIn("target: ${{ vars.ZAP_TARGET_URL }}", BASELINE)

    def test_the_full_scan_template_uses_the_registry_pins(self):
        self.check(FULL_SCAN, "zap-full-scan")

    def test_the_full_scan_cannot_be_scheduled_or_aimed_by_whoever_starts_it(self):
        triggers = FULL_SCAN.split("\non:\n")[1].split("\npermissions:")[0]
        self.assertNotIn("schedule", triggers)
        self.assertNotIn("push", triggers)
        self.assertIn("workflow_dispatch", triggers)
        self.assertIn("target: ${{ vars.ZAP_STAGING_URL }}", FULL_SCAN)
        self.assertNotIn("target: ${{ inputs.", FULL_SCAN)
        self.assertNotIn("${{ inputs.", FULL_SCAN.split("run: |")[1])       # inputs reach the shell as data only
        self.assertLess(FULL_SCAN.index("Refuse anything but a confirmed staging target"),
                        FULL_SCAN.index("uses: zaproxy/action-full-scan"))


class ThisRepositorysWorkflows(unittest.TestCase):
    """What every workflow here must keep to, whichever one is edited next."""

    WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))

    def test_there_are_workflows_to_check(self):
        self.assertGreaterEqual(len(self.WORKFLOWS), 4)

    def test_every_action_is_pinned_to_a_full_commit_with_its_release_beside_it(self):
        for path in self.WORKFLOWS:
            lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if "uses:" in line]
            self.assertTrue(lines, path.name)
            for line in lines:
                self.assertRegex(line, r"^(- )?uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$", path.name)

    def test_one_action_is_pinned_to_one_commit_everywhere(self):
        seen = {}
        for path in self.WORKFLOWS:
            for name, commit in re.findall(r"uses: (\S+)@([0-9a-f]{40})", path.read_text(encoding="utf-8")):
                seen.setdefault(name, set()).add(commit)
        self.assertEqual({name: commits for name, commits in seen.items() if len(commits) > 1}, {})

    def test_no_job_gets_a_token_it_was_not_given_by_name(self):
        for path in self.WORKFLOWS:
            text = path.read_text(encoding="utf-8")
            self.assertEqual(len(re.findall(r"^permissions: \{\}$", text, re.M)), 1, path.name)
            jobs = re.split(r"^  (?=[\w-]+:\n)", text.split("\njobs:\n")[1], flags=re.M)
            for job in filter(None, jobs):
                name = job.split(":")[0]
                self.assertRegex(job, r"\n    permissions:\n", f"{path.name}: {name}")
                self.assertRegex(job, r"\n    timeout-minutes: \d+\n", f"{path.name}: {name}")
                self.assertNotIn("write-all", job)

    def test_a_checkout_never_leaves_its_token_behind(self):
        for path in self.WORKFLOWS:
            text = path.read_text(encoding="utf-8")
            self.assertEqual(text.count("uses: actions/checkout@"), text.count("persist-credentials: false"), path.name)

    def test_the_linter_is_installed_by_hash_and_nothing_else_is_installed_with_pip(self):
        pinned = (ROOT / ".github" / "requirements-lint.txt").read_text(encoding="utf-8")
        wanted = [line for line in pinned.splitlines() if line.strip() and not line.startswith("#")]
        self.assertRegex(wanted[0], r"^ruff==\d+\.\d+\.\d+ \\$")
        self.assertGreaterEqual(len(wanted), 2)
        for line in wanted[1:]:
            self.assertRegex(line, r"^    --hash=sha256:[0-9a-f]{64}( \\)?$")
        self.assertFalse(wanted[-1].endswith("\\"))
        installs = []
        for path in self.WORKFLOWS:
            text = re.sub(r"\s*\n\s+", " ", path.read_text(encoding="utf-8"))      # a folded command reads as one line
            installs += re.findall(r"pip3? install[^\n]*?(?= - name:|$)", text)
        self.assertEqual(len(installs), 1, installs)
        for option in ("--require-hashes", "--no-deps", "--only-binary :all:", "-r .github/requirements-lint.txt"):
            self.assertIn(option, installs[0])


class Guide(unittest.TestCase):
    def test_pentagi_is_kept_off_production(self):
        self.assertIn("never production", GUIDE)
        self.assertIn("Leave `DOCKER_SOCKET` empty", GUIDE)

    def test_the_guide_names_the_pentagi_release_in_the_registry(self):
        tag = TOOLS.tools["pentagi"].install["tag"]
        self.assertIn(f"pentagi@{tag}", GUIDE)

    def test_the_guide_points_at_the_catalogue_for_pins(self):
        self.assertTrue("TOOLS.md" in GUIDE and "scripts/asec tools check" in GUIDE)


class Wrappers(unittest.TestCase):
    def test_the_old_script_names_only_hand_over_to_asec(self):
        for name, command in (("install_dynamic_tools.sh", "tools install"),
                              ("check_dynamic_detectors.sh", "tools check")):
            text = (ROOT / "scripts" / name).read_text(encoding="utf-8")
            code = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
            self.assertEqual(code[-1], f'exec "$here/asec" {command} "$@"', name)
            self.assertNotRegex(text, r"\b(curl|wget|git clone|go install|pip install)\b", name)


if __name__ == "__main__":
    unittest.main()
