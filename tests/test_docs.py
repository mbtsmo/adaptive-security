"""The guides: what they name exists, their examples are valid, and their commands are ones asec has."""

import contextlib
import io
import json
import re
import shlex
import unittest
from pathlib import Path

from asec import catalogue, cli, engagement, registry, report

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


class WhereTheVendoredCopyCameFrom(unittest.TestCase):
    def test_the_review_guide_links_to_the_commit_the_lock_records(self):
        lock = json.loads(text_of(ROOT / "references" / "upstream" / "sources.json"))["sources"]["public"]
        linked = set(re.findall(rf"https://github\.com/{re.escape(lock['repository'])}/blob/([0-9a-f]{{40}})/",
                                text_of(ROOT / "references" / "SECURITY-REVIEW.md")))
        self.assertEqual(linked, {lock["commit"]},
                         "SECURITY-REVIEW.md links to the vendored command at a commit other than the one in "
                         "sources.json. When adopting an upstream update, move the links under Provenance "
                         "(Upstream tracking, step 3).")


class TheFiguresInTheGuides(unittest.TestCase):
    """A figure a guide states is computed here from the program, so that changing one shows up in the other."""

    def setUp(self):
        self.tools = registry.load()
        self.profiles = self.tools.profiles

    def test_the_number_of_domains_the_profiles_inform_is_the_real_one(self):
        rows = catalogue.coverage(self.tools, report.domain_names())
        real = (sum(1 for _, profiles in rows if profiles), len(rows))
        stated = []
        for path in GUIDES:
            for informed, total in re.findall(r"(\d+) of the (\d+)\s+(?:coverage\s+)?domains",
                                              text_of(path).replace("\n", " ")):
                stated.append((path.name, (int(informed), int(total))))
        self.assertGreaterEqual(len(stated), 2, "the guides no longer say how much the profiles cover")
        for name, figures in stated:
            with self.subTest(guide=name):
                self.assertEqual(figures, real)

    def test_a_name_that_looks_like_a_profile_is_one(self):
        # A guide that names a profile which was renamed or removed sends its reader to nothing.
        known = set(self.profiles) | set(self.tools.tools)
        families = {profile.split("-")[0] for profile in self.profiles}
        for path in GUIDES:
            for name in sorted(set(re.findall(r"`([a-z][a-z0-9]*(?:-[a-z0-9]+)+)`", text_of(path)))):
                if name.split("-")[0] in families:
                    with self.subTest(guide=path.name, name=name):
                        self.assertIn(name, known)

    def test_the_readme_lists_every_profile_and_no_other(self):
        table = re.search(r"\| For \| Profiles \| Tools \|\n(?:\|.*\n)+", text_of(ROOT / "README.md"))
        self.assertIsNotNone(table, "the README's table of profiles is gone")
        listed = re.findall(r"`([a-z][a-z0-9-]*)`", table.group(0))
        self.assertEqual(sorted(listed), sorted(self.profiles))

    def test_the_limits_the_guides_quote_are_the_program_s(self):
        # ENGAGEMENTS.md, OPERATIONS.md and DYNAMIC-TESTING.md state a new engagement's limits, and
        # which profiles fit inside them. If this fails, those three guides need the new figures.
        self.assertEqual(engagement.DEFAULT_LIMITS,
                         {"requests_per_second": 1.0, "max_requests_per_run": 100, "concurrency": 1})

        def fits(profile):
            requests = profile.requests
            return (requests.get("estimate", 0) <= engagement.DEFAULT_LIMITS["max_requests_per_run"]
                    and requests.get("peak_rate", 0) <= engagement.DEFAULT_LIMITS["requests_per_second"]
                    and "per_host" not in requests)

        quiet = {name for name, profile in self.profiles.items() if profile.risk in ("passive", "safe")
                 and profile.layer != "code"}
        self.assertEqual({name for name in quiet if fits(self.profiles[name])}, {"http-headers", "dns-email"})
        self.assertEqual(quiet - {"http-headers", "dns-email"}, {"tls-certificate", "ssh-audit"})
        self.assertEqual(self.profiles["tls-certificate"].requests,
                         {"mode": "estimate", "estimate": 60, "peak_rate": 5})
        self.assertEqual(self.profiles["ssh-audit"].requests["peak_rate"], 5)
        for guide in ("OPERATIONS.md", "DYNAMIC-TESTING.md"):
            with self.subTest(guide=guide):
                said = text_of(ROOT / "references" / guide).replace("\n", " ")
                self.assertRegex(said, r"`http-headers` and `dns-email` fit")
                self.assertRegex(said, r"about 60\s+requests")


if __name__ == "__main__":
    unittest.main()
