"""The release watcher: what counts as a newer release, and that nothing fetched is trusted."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import registry_raw, tool_raw

from asec import registry, watch


def tools_with(**install):
    return registry.parse(registry_raw(tools=[tool_raw(install=install)]))


GO = {"method": "go-install", "module": "example.com/fake", "package": "example.com/fake/cmd/fake",
      "version": "v1.2.3", "h1": "h1:" + "A" * 43 + "=", "binary": "fake"}


class Versions(unittest.TestCase):
    def test_only_plain_release_numbers_count(self):
        self.assertEqual([watch.version_key(text) for text in ("v3.11.1", "3.2", "1.2.3.4", "v10.5.3")],
                         [(3, 11, 1), (3, 2), (1, 2, 3, 4), (10, 5, 3)])
        for text in ("v3.11.1-rc1", "v3", "latest", "", None, "v1.2.3\n", "1.2.3; rm -rf /", "v1.2.3+build",
                     "nightly-2026", "1.2.3.4.5", "v1..2"):
            with self.subTest(text=text):
                self.assertIsNone(watch.version_key(text))

    def test_versions_compare_as_numbers(self):
        self.assertGreater(watch.version_key("v3.11.1"), watch.version_key("v3.9.9"))
        self.assertGreater(watch.version_key("v10.0"), watch.version_key("v9.99.99"))

    def test_the_newest_tag_is_chosen_by_number_and_pre_releases_are_ignored(self):
        tags = {"v1.9.0": "a" * 40, "v1.10.0": "b" * 40, "v2.0.0-rc1": "c" * 40, "nightly": "d" * 40}
        self.assertEqual(watch._newest(tags), ("v1.10.0", "b" * 40))
        self.assertEqual(watch._newest({"nightly": "d" * 40}), (None, None))


class Upstreams(unittest.TestCase):
    def rows(self, tools, **fetchers):
        return watch.outdated(tools, **fetchers)

    def test_a_go_module_is_asked_at_the_module_proxy(self):
        asked = []

        def fetch(url):
            asked.append(url)
            return {"Version": "v1.3.0", "Time": "2026-12-01T00:00:00Z"}
        row = self.rows(tools_with(**GO), json_fetcher=fetch)[0]
        self.assertEqual(asked, ["https://proxy.golang.org/example.com/fake/@latest"])
        self.assertEqual((row["pinned"], row["latest"], row["state"]), ("v1.2.3", "v1.3.0", "newer"))

    def test_the_same_or_an_older_release_is_current(self):
        for version in ("v1.2.3", "v1.2.0", "v0.9"):
            with self.subTest(version=version):
                row = self.rows(tools_with(**GO), json_fetcher=lambda url, v=version: {"Version": v})[0]
                self.assertEqual(row["state"], "current")

    def test_an_answer_that_is_not_a_plain_version_is_unknown(self):
        for answer in ({"Version": "v2.0.0-rc1"}, {"Version": "$(reboot)"}, {}, [], "text", None,
                       {"Version": ["v9.9.9"]}):
            with self.subTest(answer=answer):
                row = self.rows(tools_with(**GO), json_fetcher=lambda url, a=answer: a)[0]
                self.assertEqual((row["state"], row["latest"]), ("unknown", None))

    def test_an_upstream_that_cannot_be_reached_is_unknown_not_current(self):
        def fetch(url):
            raise watch.WatchError(f"{url}: timed out")
        row = self.rows(tools_with(**GO), json_fetcher=fetch)[0]
        self.assertEqual(row["state"], "unknown")
        self.assertIn("timed out", row["note"])

    def test_a_git_tool_is_asked_for_its_tags(self):
        tools = tools_with(method="git", url="https://example.com/fake.git", tag="v1.2.3", commit="0" * 40,
                           directory="fake")
        row = self.rows(tools, tag_lister=lambda url: {"v1.2.3": "0" * 40, "v1.4.0": "1" * 40})[0]
        self.assertEqual((row["latest"], row["commit"], row["state"]), ("v1.4.0", "1" * 40, "newer"))

    def test_only_adopted_tools_are_watched_and_a_selection_narrows_it(self):
        shipped = registry.load()
        rows = watch.outdated(shipped, json_fetcher=lambda url: {"Version": "v0.0.1", "info": {"version": "0.0.1"}},
                              tag_lister=lambda url: {})
        self.assertEqual({row["tool"] for row in rows},
                         {tool.id for tool in shipped.tools.values() if tool.status == "adopted"})
        by_tool = {row["tool"]: row for row in rows}
        self.assertEqual(by_tool["asec"]["state"], "not-watched")
        self.assertEqual(by_tool["nmap"]["state"], "not-watched")
        only = watch.outdated(shipped, ["gitleaks"], json_fetcher=lambda url: {"Version": "v0.0.1"})
        self.assertEqual([row["tool"] for row in only], ["gitleaks"])
        asked = []
        rest = watch.outdated(shipped, skip=["gitleaks", "nuclei", "nuclei-templates"], tag_lister=lambda url: {},
                              json_fetcher=lambda url: asked.append(url) or {"Version": "v0.0.1"})
        self.assertEqual({row["tool"] for row in rest},
                         {row["tool"] for row in rows} - {"gitleaks", "nuclei", "nuclei-templates"})
        self.assertFalse([url for url in asked if "gitleaks" in url or "nuclei" in url],
                         "a skipped tool was asked about")
        both = watch.outdated(shipped, ["gitleaks", "zizmor"], skip=["gitleaks"],
                              json_fetcher=lambda url: {"info": {"version": "0.0.1"}})
        self.assertEqual([row["tool"] for row in both], ["zizmor"])


class Reports(unittest.TestCase):
    ROWS = (
        {"tool": "a", "name": "Tool A", "pinned": "v1.0.0", "latest": "v1.1.0", "commit": "a" * 40,
         "state": "newer", "note": ""},
        {"tool": "b", "name": "Tool B", "pinned": "2.0", "latest": "2.0", "commit": None, "state": "current",
         "note": ""},
        {"tool": "c", "name": "Tool C", "pinned": "3.0", "latest": None, "commit": None, "state": "unknown",
         "note": "timed out"},
        {"tool": "d", "name": "Tool D", "pinned": "v4.0.0", "latest": "v4.0.1", "commit": None, "state": "newer",
         "note": ""},
    )

    def test_the_fingerprint_names_the_set_of_updates(self):
        rows = [dict(row) for row in self.ROWS]
        first = watch.fingerprint(rows)
        self.assertRegex(first, r"^[0-9a-f]{16}$")
        self.assertEqual(watch.fingerprint(list(reversed(rows))), first)
        rows[3]["latest"] = "v4.0.2"
        self.assertNotEqual(watch.fingerprint(rows), first)
        rows[2]["note"] = "another failure"                     # what could not be checked is not news
        self.assertEqual(watch.fingerprint([row for row in rows if row["state"] != "newer"]), "")

    def test_the_report_lists_only_newer_releases(self):
        text = watch.report([dict(row) for row in self.ROWS])
        self.assertIn("| Tool A (`a`) | `v1.0.0` | `v1.1.0` | `" + "a" * 40 + "` |", text)
        self.assertIn("| Tool D (`d`) | `v4.0.0` | `v4.0.1` | look it up when pinning |", text)
        self.assertNotIn("Tool B", text)
        self.assertIn("Could not be checked this time: `c`.", text)
        self.assertIn("Nothing has been changed.", text)


class RemoteTags(unittest.TestCase):
    """Against a real local repository, so the parsing of `git ls-remote` is not guessed."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.repo = Path(self._temporary.name) / "upstream"
        self.repo.mkdir()
        self.git("init", "--quiet", "--initial-branch", "main")
        (self.repo / "a.txt").write_text("one\n", encoding="utf-8")
        self.git("add", "a.txt")
        self.git("commit", "--quiet", "-m", "one")
        self.first = self.git("rev-parse", "HEAD")
        self.git("tag", "v1.0.0")
        (self.repo / "a.txt").write_text("two\n", encoding="utf-8")
        self.git("commit", "--quiet", "-am", "two")
        self.second = self.git("rev-parse", "HEAD")
        self.git("tag", "-a", "v1.1.0", "-m", "annotated")
        self.git("tag", "v2.0.0-beta")

    def git(self, *arguments):
        done = subprocess.run(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false",
             "-c", "tag.gpgsign=false", *arguments],
            cwd=self.repo, check=True, capture_output=True, text=True)
        return done.stdout.strip()

    def test_tags_map_to_commits_and_annotated_tags_are_followed(self):
        tags = watch.list_tags(str(self.repo))
        self.assertEqual(tags["v1.0.0"], self.first)
        self.assertEqual(tags["v1.1.0"], self.second)          # the commit, not the tag object
        self.assertNotEqual(self.git("rev-parse", "v1.1.0"), self.second)
        self.assertEqual(watch._newest(tags), ("v1.1.0", self.second))

    def test_a_repository_that_is_not_there_is_an_error(self):
        with self.assertRaises(watch.WatchError):
            watch.list_tags(str(self.repo / "missing"))

    def test_lines_that_are_not_tags_are_ignored(self):
        output = "\n".join(["notahash\trefs/tags/v9.0.0", f"{'a' * 40}\trefs/heads/v8.0.0",
                            f"{'b' * 40}\trefs/tags/v1.0.0", "garbage", f"{'c' * 39}\trefs/tags/v7.0.0"])
        done = subprocess.CompletedProcess([], 0, stdout=output, stderr="")
        with mock.patch.object(watch.subprocess, "run", return_value=done):
            self.assertEqual(watch.list_tags("https://example.com/x.git"), {"v1.0.0": "b" * 40})


if __name__ == "__main__":
    unittest.main()
