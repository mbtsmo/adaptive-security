"""The installer: pins are enforced by hash, and a changed tool is never trusted."""

import dataclasses
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import install_fake, profile_raw, registry_raw, tool_raw

from asec import install as installer, registry
from asec.errors import InstallError

FAKE_GO = '''#!{python}
import os, shutil, sys
args = sys.argv[1:]
log = os.environ["FAKE_GO_LOG"]
with open(log, "a") as handle:
    handle.write(" ".join(args) + "\\n")
if args[0] == "install":
    name = args[1].split("@")[0].rsplit("/", 1)[-1]
    with open(os.path.join(os.environ["GOBIN"], name), "w") as handle:
        handle.write(os.environ.get("FAKE_GO_BODY", "built"))
    for key in ("GOFLAGS", "GOPRIVATE", "GOINSECURE", "GONOSUMDB", "GONOPROXY"):
        assert os.environ[key] == "", key
    assert os.environ["GOSUMDB"] == "sum.golang.org"
elif args[:2] == ["version", "-m"]:
    print(args[2] + ": go1.25.0")
    print("\\tpath\\t" + os.environ["FAKE_GO_PACKAGE"])
    print("\\tmod\\t" + os.environ["FAKE_GO_MODULE"] + "\\t" + os.environ["FAKE_GO_VERSION"]
          + "\\t" + os.environ["FAKE_GO_H1"])
'''


class Prefix(unittest.TestCase):
    def test_the_named_directory_wins(self):
        self.assertEqual(installer.default_prefix({"ASEC_TOOLS": "/srv/tools", "PREFIX": "/x"}), Path("/srv/tools"))
        self.assertEqual(installer.default_prefix({"PREFIX": "/srv/other"}), Path("/srv/other"))

    def test_the_fallback_is_under_home_when_opt_cannot_be_written(self):
        with mock.patch.object(installer, "SYSTEM_PREFIX", Path("/proc/nowhere/tools")):
            self.assertEqual(installer.default_prefix({"HOME": "/home/someone"}),
                             Path("/home/someone/.local/share/adaptive-security-tools"))


class Verify(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.prefix = Path(self._temporary.name)
        self.tools = registry.parse(registry_raw())
        self.tool = self.tools.tools["fake"]

    def test_a_tool_that_was_never_installed_is_reported(self):
        problems = installer.verify(self.prefix, self.tool)
        self.assertEqual(len(problems), 1)
        self.assertIn("is not installed", problems[0])
        self.assertIn("asec tools install fake", problems[0])

    def test_an_intact_tool_has_no_problems(self):
        install_fake(self.prefix, self.tools)
        self.assertEqual(installer.verify(self.prefix, self.tool), [])

    def test_a_changed_file_is_reported(self):
        binary = install_fake(self.prefix, self.tools)
        with open(binary, "a", encoding="utf-8") as handle:
            handle.write("# one more line\n")
        self.assertIn("has changed since it was installed", installer.verify(self.prefix, self.tool)[0])

    def test_a_missing_file_is_reported(self):
        install_fake(self.prefix, self.tools).unlink()
        self.assertIn("is missing", installer.verify(self.prefix, self.tool)[0])

    def test_a_moved_pin_is_reported(self):
        install_fake(self.prefix, self.tools)
        newer = registry.parse(registry_raw(tools=[tool_raw(
            install=dict(tool_raw()["install"], version="v1.2.4"))]))
        problem = installer.verify(self.prefix, newer.tools["fake"])[0]
        self.assertIn("installed at v1.2.3", problem)
        self.assertIn("pins v1.2.4", problem)

    def test_a_manifest_that_cannot_be_read_blocks_every_tool(self):
        install_fake(self.prefix, self.tools)
        (self.prefix / "manifest.json").write_text("{not json", encoding="utf-8")
        self.assertIn("cannot be read", installer.verify(self.prefix, self.tool)[0])

    def test_the_bundled_checks_need_no_install(self):
        self.assertEqual(installer.verify(self.prefix, registry.load().tools["asec"]), [])

    def test_a_tool_that_runs_elsewhere_is_never_reported_as_ready(self):
        self.assertTrue(installer.verify(self.prefix, registry.load().tools["zap-baseline"]))

    def test_an_unknown_command_is_an_error(self):
        with self.assertRaises(InstallError):
            installer.command_path(self.tools, self.prefix, "no-such-command")
        path, tool = installer.command_path(self.tools, self.prefix, "fake")
        self.assertEqual((path, tool.id), (self.prefix / "bin" / "fake", "fake"))


class InstallGo(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        root = Path(self._temporary.name)
        self.prefix = root / "prefix"
        self.log = root / "go.log"
        (root / "path").mkdir()
        go = root / "path" / "go"
        go.write_text(FAKE_GO.format(python=sys.executable), encoding="utf-8")
        os.chmod(go, 0o755)
        self.tools = registry.parse(registry_raw())
        install = self.tools.tools["fake"].install
        environment = {"PATH": f"{root / 'path'}{os.pathsep}{os.environ['PATH']}", "FAKE_GO_LOG": str(self.log),
                       "FAKE_GO_PACKAGE": install["package"], "FAKE_GO_MODULE": install["module"],
                       "FAKE_GO_VERSION": install["version"], "FAKE_GO_H1": install["h1"],
                       "GOFLAGS": "-mod=mod", "GOPRIVATE": "example.com", "GOINSECURE": "example.com"}
        patcher = mock.patch.dict(os.environ, environment)
        patcher.start()
        self.addCleanup(patcher.stop)

    def commands(self):
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def install(self):
        return installer.install(self.tools, self.prefix)[0]

    def test_a_build_with_the_pinned_hash_is_installed_and_recorded(self):
        result = self.install()
        self.assertEqual((result.status, result.detail), ("installed", "v1.2.3, module hash verified"))
        self.assertEqual(self.commands()[0], "install example.com/fake/cmd/fake@v1.2.3")
        self.assertEqual(installer.verify(self.prefix, self.tools.tools["fake"]), [])
        self.assertEqual([path.name for path in self.prefix.iterdir() if path.name.startswith(".build-")], [])

    def test_a_build_with_another_hash_is_refused_and_leaves_nothing_behind(self):
        with mock.patch.dict(os.environ, {"FAKE_GO_H1": "h1:" + "B" * 43 + "="}):
            result = self.install()
        self.assertEqual(result.status, "failed")
        self.assertIn("is not the pinned one", result.detail)
        self.assertFalse((self.prefix / "bin" / "fake").exists())
        self.assertIn("is not installed", installer.verify(self.prefix, self.tools.tools["fake"])[0])

    def test_a_build_of_another_package_is_refused(self):
        with mock.patch.dict(os.environ, {"FAKE_GO_PACKAGE": "example.com/other/cmd/fake"}):
            self.assertEqual(self.install().status, "failed")

    def test_an_intact_install_is_not_rebuilt(self):
        self.install()
        before = len(self.commands())
        result = self.install()
        self.assertEqual(result.status, "present")
        self.assertEqual(len(self.commands()), before)

    def test_a_binary_that_was_changed_is_rebuilt_even_if_it_still_claims_the_pin(self):
        self.install()
        binary = self.prefix / "bin" / "fake"
        with open(binary, "a", encoding="utf-8") as handle:
            handle.write("tampered")
        self.assertTrue(installer.verify(self.prefix, self.tools.tools["fake"]))
        result = self.install()
        self.assertEqual(result.status, "installed")
        self.assertEqual(binary.read_text(encoding="utf-8"), "built")
        self.assertEqual(installer.verify(self.prefix, self.tools.tools["fake"]), [])

    def test_without_go_the_install_is_blocked_not_failed(self):
        with mock.patch.object(installer.shutil, "which", return_value=None):
            result = self.install()
        self.assertEqual(result.status, "blocked")
        self.assertIn("Go is needed", result.detail)

    def test_only_adopted_session_tools_are_installed(self):
        tools = registry.parse(registry_raw(
            tools=[tool_raw(), tool_raw("later", status="candidate", licence={"spdx": None}, detector=None),
                   tool_raw("elsewhere", runs_in="github-actions", detector=None,
                            install={"method": "github-action", "repository": "example/action", "tag": "v1.0.0",
                                     "commit": "a" * 40})]))
        self.assertEqual([result.tool for result in installer.install(tools, self.prefix)], ["fake"])
        named = installer.install(tools, self.prefix, ["fake", "later", "elsewhere"])
        self.assertEqual({result.tool: result.status for result in named},
                         {"fake": "present", "later": "blocked", "elsewhere": "not-here"})


def git(directory, *arguments):
    return subprocess.run(["git", "-C", str(directory), "-c", "user.name=fixture", "-c", "user.email=f@x.test",
                           "-c", "commit.gpgsign=false", *arguments], check=True, capture_output=True,
                          text=True, stdin=subprocess.DEVNULL).stdout.strip()


class InstallGit(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        root = Path(self._temporary.name)
        self.prefix = root / "prefix"
        self.upstream = root / "upstream"
        self.upstream.mkdir()
        git(self.upstream, "init", "-q")
        (self.upstream / "tool.sh").write_text("#!/bin/sh\necho one\n", encoding="utf-8")
        git(self.upstream, "add", "-A")
        git(self.upstream, "commit", "-q", "-m", "one")
        self.first = git(self.upstream, "rev-parse", "HEAD")
        (self.upstream / "tool.sh").write_text("#!/bin/sh\necho two\n", encoding="utf-8")
        git(self.upstream, "commit", "-q", "-am", "two")
        self.second = git(self.upstream, "rev-parse", "HEAD")

    def tools_at(self, commit):
        raw = tool_raw("checkout", install={"method": "git", "url": "https://example.com/checkout.git",
                                            "tag": "v1.0.0", "commit": commit, "directory": "checkout",
                                            "links": {"tool.sh": "tool.sh"}})
        parsed = registry.parse(registry_raw(
            tools=[raw], profiles=[profile_raw(tool="checkout", argv=["{bin:tool.sh}", "{path}"])]))
        tool = parsed.tools["checkout"]
        # The registry only accepts https URLs; the test points the same tool at a repository on disk.
        local = dataclasses.replace(tool, install=dict(tool.install, url=str(self.upstream)))
        return registry.Registry(tools={"checkout": local}, profiles=parsed.profiles, path=None)

    def test_the_pinned_commit_is_checked_out_and_linked(self):
        tools = self.tools_at(self.first)
        result = installer.install(tools, self.prefix)[0]
        self.assertEqual(result.status, "installed", result.detail)
        self.assertEqual((self.prefix / "bin" / "tool.sh").read_text(encoding="utf-8"), "#!/bin/sh\necho one\n")
        self.assertEqual(installer.verify(self.prefix, tools.tools["checkout"]), [])
        self.assertEqual(installer.install(tools, self.prefix)[0].status, "present")

    def test_an_existing_checkout_moves_when_the_pin_moves(self):
        installer.install(self.tools_at(self.first), self.prefix)
        newer = self.tools_at(self.second)
        self.assertIn("pins", installer.verify(self.prefix, newer.tools["checkout"])[0])
        self.assertEqual(installer.install(newer, self.prefix)[0].status, "installed")
        self.assertEqual((self.prefix / "bin" / "tool.sh").read_text(encoding="utf-8"), "#!/bin/sh\necho two\n")
        self.assertEqual(installer.verify(self.prefix, newer.tools["checkout"]), [])

    def test_an_edited_checkout_is_reported_and_replaced(self):
        tools = self.tools_at(self.first)
        installer.install(tools, self.prefix)
        (self.prefix / "checkout" / "tool.sh").write_text("#!/bin/sh\necho changed\n", encoding="utf-8")
        problems = installer.verify(self.prefix, tools.tools["checkout"])
        self.assertTrue(any("has changed" in problem or "local changes" in problem for problem in problems))
        self.assertEqual(installer.install(tools, self.prefix)[0].status, "installed")
        self.assertEqual(installer.verify(self.prefix, tools.tools["checkout"]), [])

    def test_an_added_file_in_the_checkout_is_reported(self):
        tools = self.tools_at(self.first)
        installer.install(tools, self.prefix)
        (self.prefix / "checkout" / "extra.sh").write_text("echo extra\n", encoding="utf-8")
        self.assertTrue(any("local changes" in problem
                            for problem in installer.verify(self.prefix, tools.tools["checkout"])))

    def test_a_commit_the_remote_does_not_have_fails_cleanly(self):
        result = installer.install(self.tools_at("c" * 40), self.prefix)[0]
        self.assertEqual(result.status, "failed")
        self.assertFalse((self.prefix / "checkout").exists())
        self.assertEqual([path.name for path in self.prefix.iterdir() if path.name.startswith(".checkout-")], [])


class Manifest(unittest.TestCase):
    def test_an_empty_prefix_has_an_empty_manifest(self):
        with tempfile.TemporaryDirectory() as prefix:
            self.assertEqual(installer.read_manifest(prefix), {"schema": 1, "tools": {}})

    def test_a_manifest_of_the_wrong_shape_is_refused(self):
        with tempfile.TemporaryDirectory() as prefix:
            (Path(prefix) / "manifest.json").write_text(json.dumps({"tools": []}), encoding="utf-8")
            with self.assertRaises(InstallError):
                installer.read_manifest(prefix)


if __name__ == "__main__":
    unittest.main()
