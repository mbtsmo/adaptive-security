"""The engagement report: what it claims about coverage, and that text from tools stays text."""

import base64
import hashlib
import html.parser
import os
import re
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import ROOT, install_fake, profile_raw, registry_raw

from asec import audit, findings, jsonio, parsers, registry, report
from asec.lab import Lab

HOSTILE = ('<img src=x onerror=alert(1)> [click me](http://evil.example/) ![pixel](http://evil.example/p.png) '
           '| cell `code` <script>alert(2)</script>\n# heading\n\n- item <a href="http://evil.example/">here</a>')
PROFILES = [
    profile_raw(parser="hostile", coverage_domains=["Cryptography and secrets", "Source control and CI/CD"]),
    profile_raw("fake-quiet", argv=["{bin:fake}", "quiet", "{out}", "{path}"], parser="plain",
                own_settings=[".fakeignore"], coverage_domains=["Dependencies and registries"]),
    profile_raw("fake-fail", argv=["{bin:fake}", "fail", "{out}", "{path}"],
                coverage_domains=["Hosts, containers and orchestration"]),
]


def hostile_parser(_context):
    return [{"rule": "demo`rule", "location": "a.txt:1 " + HOSTILE, "severity": "high", "title": HOSTILE,
             "description": HOSTILE, "detail": {"note": HOSTILE, "list": [HOSTILE, "plain"]},
             "references": ["https://example.com/advisory", "javascript:alert(3)", HOSTILE]},
            {"rule": "second", "location": "b.txt:2", "severity": "low", "title": "A second finding"}], []


def plain_parser(_context):
    return [], []


class Tags(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags, self.attributes, self.text, self.style, self._in_style = set(), set(), [], "", False

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        self.attributes.update(name for name, _ in attrs)
        self._in_style = tag == "style"
        if tag == "meta" and dict(attrs).get("http-equiv") == "Content-Security-Policy":
            self.policy = dict(attrs)["content"]

    def handle_endtag(self, tag):
        self._in_style = False

    def handle_data(self, data):
        if self._in_style:
            self.style += data
        else:
            self.text.append(data)


class ReportCase(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        root = Path(self._temporary.name).resolve()
        self.prefix, self.code = root / "prefix", root / "code"
        self.code.mkdir()
        self.tools = registry.parse(registry_raw(profiles=PROFILES))
        install_fake(self.prefix, self.tools)
        patcher = mock.patch.dict(parsers.PARSERS, {"hostile": hostile_parser, "plain": plain_parser})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.lab = Lab(prefix=self.prefix, tools=self.tools, paths=[self.code])
        self.lab.__enter__()
        self.addCleanup(self.lab.__exit__, None, None, None)

    def collect(self):
        return report.collect(self.lab.workspace, "lab", tools=self.tools)

    def state(self, data, domain):
        return next(row for row in data["coverage"] if row["domain"] == domain)


class Coverage(ReportCase):
    def test_the_domains_are_the_catalogue_in_its_order(self):
        names = report.domain_names()
        self.assertEqual(len(names), 29)
        self.assertEqual((names[0], names[-1]), ("Inventory and architecture", "Other surfaces discovered"))
        self.assertEqual([row["domain"] for row in self.collect()["coverage"]], names)

    def test_before_any_run_nothing_is_checked(self):
        data = self.collect()
        self.assertEqual(self.state(data, "Cryptography and secrets")["state"], report.AVAILABLE)
        self.assertEqual(self.state(data, "Business logic")["state"], report.MANUAL)
        self.assertEqual(data["counts"]["runs"], 0)
        text = report.markdown(data)
        self.assertIn("no run has completed, so this says nothing about the systems yet", text)
        self.assertIn("No runs yet.", text)
        self.assertIn("No run has completed.", report.page(data))

    def test_a_domain_is_checked_in_part_only_by_a_run_that_completed(self):
        self.assertEqual(self.lab.run("fake-fail", str(self.code)).status, "failed")
        data = self.collect()
        row = self.state(data, "Hosts, containers and orchestration")
        self.assertEqual((row["state"], row["not_completed"][0]["status"]), (report.ATTEMPTED, "failed"))
        self.assertEqual(self.lab.run("fake-scan", str(self.code)).status, "completed")
        data = self.collect()
        for domain in ("Cryptography and secrets", "Source control and CI/CD"):
            row = self.state(data, domain)
            self.assertEqual(row["state"], report.CHECKED)
            self.assertEqual(len(row["open_findings"]), 2)
        self.assertEqual(self.state(data, "Dependencies and registries")["state"], report.AVAILABLE)
        self.assertEqual(self.state(data, "Business logic")["state"], report.MANUAL)
        text = report.markdown(data)
        self.assertIn("Tools checked part of 2 of the 29 coverage domains.", text)
        self.assertIn("| Business logic | Needs a person | no tool here checks this | - |", text)
        self.assertIn("| Cryptography and secrets | Checked in part | `fake-scan` (1 target) | 2 |", text)
        self.assertIn("`fake-fail` (failed)", text)
        self.assertIn("| path-1 | path |", text)
        self.assertRegex(text, r"\| path-1 \| path \| [^|]+ \| - \| passive \| `fake-scan` \|")

    def test_the_newest_run_of_a_check_is_the_one_that_counts(self):
        self.lab.run("fake-scan", str(self.code))
        with open(self.prefix / "bin" / "fake", "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\nexit 9\n")
        with mock.patch("asec.install.verify", return_value=[]):         # stands in for a tool that now fails
            self.assertEqual(self.lab.run("fake-scan", str(self.code)).status, "failed")
        self.assertEqual(self.state(self.collect(), "Cryptography and secrets")["state"], report.ATTEMPTED)

    def test_what_the_latest_runs_could_not_check_is_listed(self):
        (self.code / ".fakeignore").write_text("*\n", encoding="utf-8")
        self.assertEqual(self.lab.run("fake-quiet", str(self.code)).status, "completed")
        data = self.collect()
        self.assertEqual(len(data["not_checked"]), 1)
        self.assertIn("its own settings", data["not_checked"][0]["text"])
        self.assertIn("## What the latest runs could not check", report.markdown(data))
        self.assertIn("What the latest runs could not check", report.page(data))

    def test_closed_findings_are_left_out_unless_asked_for(self):
        self.lab.run("fake-scan", str(self.code))
        second = next(item for item in findings.load(self.lab.directory) if item["rule"] == "second")
        findings.set_status(self.lab.directory, second["id"], "accepted", note="Accepted by the owner for the test.")
        data = self.collect()
        self.assertEqual(data["counts"]["open"], 1)
        self.assertNotIn(second["id"], report.markdown(data))
        self.assertIn("Left out because they are verified, accepted or false positives: 1.", report.markdown(data))
        self.assertIn(second["id"], report.markdown(data, include_closed=True))
        self.assertNotIn(second["id"], report.page(data))
        self.assertIn(second["id"], report.page(data, include_closed=True))

    def test_a_damaged_audit_log_is_reported_not_hidden(self):
        self.lab.run("fake-scan", str(self.code))
        log = self.lab.directory / audit.FILE_NAME
        lines = log.read_text(encoding="utf-8").splitlines(keepends=True)
        log.write_text("".join(lines[:1] + lines[2:]), encoding="utf-8")
        data = self.collect()
        self.assertFalse(data["audit"]["ok"])
        self.assertIn("The audit log is DAMAGED", report.markdown(data))
        self.assertIn("The audit log is damaged.", report.page(data))


class TheCommitOfAScan(ReportCase):
    """A run of code names the commit it was at; the report shows the start of it beside the target."""

    ID = "0123456789abcdef0123456789abcdef01234567"

    def with_source(self, source):
        result = self.lab.run("fake-quiet", str(self.code))
        path = self.lab.workspace.engagement_dir("lab") / "runs" / f"{result.run_id}.json"
        record = jsonio.read_json(path)
        self.assertIn("source", record)
        record["source"] = source
        jsonio.write_json(path, record)
        return self.collect()

    def test_it_is_shown_beside_the_target(self):
        data = self.with_source({"commit": self.ID, "ref": "refs/heads/main"})
        self.assertEqual(data["runs"][0]["commit"], self.ID)
        # The folder's name is made up afresh for each test, and Markdown escapes some of what it may hold.
        self.assertIn(f"{report.md(str(self.code))} at commit `0123456789ab` |", report.markdown(data))
        self.assertIn(' at commit <span class="mono">0123456789ab</span>', report.page(data))

    def test_a_run_without_one_shows_none(self):
        data = self.with_source(None)
        self.assertIsNone(data["runs"][0]["commit"])
        self.assertNotIn("at commit", report.markdown(data))
        self.assertNotIn("at commit", report.page(data))

    def test_a_record_that_was_changed_by_hand_cannot_put_markup_there(self):
        for source in ({"commit": "<script>alert(1)</script>"}, {"commit": "`x` | y"}, {"commit": self.ID + "\n| x"},
                       {"commit": 7}, {"commit": self.ID.upper()}, "abc", ["x"], {"ref": "refs/heads/main"}):
            with self.subTest(source=source):
                data = self.with_source(source)
                self.assertIsNone(data["runs"][0]["commit"])
                self.assertNotIn("at commit", report.markdown(data))
                self.assertNotIn("at commit", report.page(data))


class TextFromToolsStaysText(ReportCase):
    def setUp(self):
        super().setUp()
        self.lab.run("fake-scan", str(self.code))
        self.data = self.collect()

    def test_markdown_cannot_be_given_markup_links_images_or_table_cells(self):
        text = report.markdown(self.data)
        self.assertIn("click me", text)                                   # it is shown, as text
        for pattern in (r"(?<!\\)<", r"(?<!\\)\]\(", r"(?<!\\)!\[", r"(?<!\\)`code", r"(?m)^# heading", r"(?m)^- item"):
            self.assertIsNone(re.search(pattern, text.replace("`fake-scan`", "")), pattern)
        self.assertNotIn("javascript:", text)
        table = [line for line in text.split("## Findings")[1].split("\n\n")[1].splitlines()]
        cells = {len(re.findall(r"(?<!\\)\|", line)) for line in table}
        self.assertEqual(cells, {6}, "a finding added or removed a table cell")

    def test_html_has_no_script_link_image_or_inline_style_and_allows_nothing_else(self):
        page = report.page(self.data)
        seen = Tags()
        seen.feed(page)
        self.assertFalse(seen.tags & {"script", "img", "a", "iframe", "object", "embed", "link", "form", "base"},
                         seen.tags)
        self.assertFalse({name for name in seen.attributes if name.startswith("on")}
                         | (seen.attributes & {"href", "src", "style", "srcdoc", "action"}), seen.attributes)
        self.assertIn("click me", " ".join(seen.text))
        self.assertIn("<script>alert(2)</script>", " ".join(seen.text))       # as text, after decoding
        self.assertNotIn("javascript:", page)
        digest = base64.b64encode(hashlib.sha256(seen.style.encode("utf-8")).digest()).decode("ascii")
        self.assertEqual(seen.policy, f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; "
                                      "form-action 'none'")

    def test_only_web_addresses_are_kept_as_references(self):
        stored = next(item for item in self.data["findings"] if item["rule"] == "demo`rule")
        self.assertEqual(stored["references"], ["https://example.com/advisory"])


class Writing(ReportCase):
    def test_a_report_is_written_inside_the_workspace_for_its_owner_only(self):
        data = self.collect()
        path = report.default_path(self.lab.workspace, "lab", data["generated"], "md")
        self.assertEqual(path.parent, self.lab.workspace.root / "reports" / "lab")
        written = report.write(self.lab.workspace, path, report.render(data, "md"))
        self.assertEqual(stat.S_IMODE(os.stat(written).st_mode), 0o600)
        self.assertTrue(written.read_text(encoding="utf-8").startswith("# Security test report: "))
        # Both directories made on the way are private too, not only the last one.
        for directory in (written.parent, written.parent.parent):
            self.assertEqual(stat.S_IMODE(os.stat(directory).st_mode), 0o700, directory)

    def test_a_report_is_never_written_into_the_public_toolkit(self):
        for place in (ROOT / "report.md", ROOT / "references" / "report.html"):
            with self.assertRaisesRegex(report.ReportError, "public"):
                report.write(self.lab.workspace, place, "text")
            self.assertFalse(place.exists())

    def test_only_known_formats_are_rendered(self):
        with self.assertRaisesRegex(report.ReportError, "md or html"):
            report.render(self.collect(), "pdf")


if __name__ == "__main__":
    unittest.main()
