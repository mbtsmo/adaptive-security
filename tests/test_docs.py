"""The guides: what they name exists, their examples are valid, and their commands are ones asec has."""

import contextlib
import io
import json
import re
import shlex
import unittest
from pathlib import Path

from asec import cli, engagement, registry

ROOT = Path(__file__).resolve().parent.parent
GUIDES = sorted(path for path in [*ROOT.glob("*.md"), *ROOT.glob("references/*.md"), *ROOT.glob(".github/*.md")]
                if path.name != "LICENSE.md")
# A guide is referred to by its file name, in capitals, as in "see ENGAGEMENTS.md".
NAMED = re.compile(r"(?<![\w/.-])([A-Z][A-Z0-9-]*\.md)\b")
# Files a guide may name that are not part of this repository.
ELSEWHERE = {"CLAUDE.md", "AGENTS.md"}
LINK = re.compile(r"\]\(([^)\s]+)\)")
COMMAND = re.compile(r"^\s{4,}(scripts/asec\s.+)$")


def text_of(path):
    return path.read_text(encoding="utf-8")


def commands():
    """Every asec command a guide shows on a line of its own, as (guide, line number, arguments)."""
    for path in GUIDES:
        lines = text_of(path).splitlines()
        for number, line in enumerate(lines, 1):
            match = COMMAND.match(line)
            if match:
                shown, following = match.group(1), number
                while shown.endswith("\\"):                              # the command goes on in the next line
                    shown, following = shown[:-1] + lines[following].strip(), following + 1
                shown = re.split(r"\s{2,}#", shown)[0]                    # a trailing remark is not part of it
                yield path, number, shlex.split(shown)[1:]


class WhatTheGuidesName(unittest.TestCase):
    def test_there_are_guides_to_check(self):
        names = {path.name for path in GUIDES}
        self.assertLessEqual({"SKILL.md", "README.md", "TOOLKIT.md", "ENGAGEMENTS.md", "NETWORK-TESTING.md",
                              "CODE-SCANNING.md", "TOOL-INTAKE.md", "TOOLS.md"}, names)

    def test_every_guide_that_is_named_exists(self):
        for path in GUIDES:
            for name in sorted(set(NAMED.findall(text_of(path))) - ELSEWHERE):
                with self.subTest(guide=path.name, names=name):
                    self.assertTrue(any((ROOT / place / name).is_file() for place in ("", "references", ".github")),
                                    f"{path.name} names {name}, which is not in this repository")

    def test_every_link_inside_the_repository_leads_to_a_file(self):
        for path in GUIDES:
            for target in LINK.findall(text_of(path)):
                if re.match(r"[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
                    continue                                              # a web address, or a place on the same page
                with self.subTest(guide=path.name, link=target):
                    self.assertTrue((path.parent / target.split("#")[0]).exists(),
                                    f"{path.name} links to {target}, which does not exist")

    def test_every_guide_is_named_by_another(self):
        # A guide nobody points to is a guide nobody finds.
        for path in GUIDES:
            if path.name in ("SKILL.md", "README.md") or path.parent.name == ".github":
                continue
            with self.subTest(guide=path.name):
                self.assertTrue(any(path.name in text_of(other) for other in GUIDES if other != path),
                                f"no other guide names {path.name}")


class TheExamplesInTheGuides(unittest.TestCase):
    def test_the_example_engagement_is_one_asec_accepts(self):
        blocks = re.findall(r"```json\n(.*?)\n```", text_of(ROOT / "references" / "ENGAGEMENTS.md"), re.DOTALL)
        examples = [json.loads(block) for block in blocks if '"schema"' in block]
        self.assertTrue(examples, "ENGAGEMENTS.md has no complete example")
        for raw in examples:
            with self.subTest(example=raw.get("id")):
                parsed, problems, _ = engagement.validate(raw)
                self.assertEqual(problems, [])
                self.assertIsNotNone(parsed)

    def test_every_command_shown_is_one_asec_accepts(self):
        parser = cli.build_parser()
        shown = list(commands())
        self.assertGreater(len(shown), 20, "the guides show too few commands for this test to mean anything")
        for path, number, arguments in shown:
            with self.subTest(guide=path.name, line=number, command=" ".join(arguments)):
                errors = io.StringIO()
                try:
                    with contextlib.redirect_stderr(errors), contextlib.redirect_stdout(io.StringIO()):
                        parser.parse_args(arguments)
                except SystemExit as stop:
                    if stop.code not in (0, None):                         # --help stops with 0
                        self.fail(f"{path.name}:{number}: asec does not accept this: {errors.getvalue().strip()}")

    def test_every_profile_a_command_runs_is_in_the_registry(self):
        profiles = registry.load().profiles
        ran = [(path, number, arguments) for path, number, arguments in commands() if arguments[:1] == ["run"]]
        self.assertTrue(ran)
        for path, number, arguments in ran:
            positional = [argument for argument in arguments[1:] if not argument.startswith("-")]
            with self.subTest(guide=path.name, line=number):
                self.assertIn(positional[1], profiles, f"{path.name}:{number} runs a profile that does not exist")

    def test_every_profile_is_explained_in_a_guide_written_by_hand(self):
        written = "\n".join(text_of(path) for path in GUIDES if path.name != "TOOLS.md")
        for profile in registry.load().profiles:
            with self.subTest(profile=profile):
                self.assertIn(f"`{profile}`", written, f"no guide but the generated TOOLS.md mentions {profile}")


if __name__ == "__main__":
    unittest.main()
