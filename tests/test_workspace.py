"""The workspace is private and separate from the public toolkit repository."""

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path

from tests import helpers

from asec import cli, workspace
from asec.errors import WorkspaceError


class WorkspaceRules(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.base = Path(self._temporary.name).resolve()

    def test_it_cannot_be_created_inside_the_toolkit_repository(self):
        for place in (helpers.ROOT / "private-ws", helpers.ROOT, helpers.ROOT / "tests" / "ws"):
            with self.assertRaises(WorkspaceError) as caught:
                workspace.init(place)
            self.assertIn("which is public", str(caught.exception))
            self.assertFalse((place / workspace.MARKER).exists())

    def test_a_link_into_the_toolkit_does_not_get_around_that(self):
        link = self.base / "looks-private"
        os.symlink(helpers.ROOT, link)
        with self.assertRaises(WorkspaceError):
            workspace.init(link / "ws")

    def test_a_new_workspace_is_private_and_ignores_evidence(self):
        space, notes = workspace.init(self.base / "ws")
        self.assertEqual(space.root.stat().st_mode & 0o777, 0o700)
        ignored = (space.root / ".gitignore").read_text()
        self.assertIn("evidence/", ignored)
        self.assertIn("engagements/*/authorization/", ignored)
        self.assertTrue(any("private Git repository" in note for note in notes))
        again, notes = workspace.init(self.base / "ws")
        self.assertEqual(again.root, space.root)
        self.assertIn("already a workspace", notes[0])

    def test_it_will_not_take_over_a_directory_that_has_other_files(self):
        (self.base / "busy").mkdir()
        (self.base / "busy" / "notes.txt").write_text("x")
        with self.assertRaises(WorkspaceError):
            workspace.init(self.base / "busy")

    def test_a_workspace_inside_a_git_repository_is_pointed_out(self):
        (self.base / "repo" / ".git").mkdir(parents=True)
        _, notes = workspace.init(self.base / "repo" / "ws")
        self.assertIn("is private before you commit", notes[0])

    def test_finding_a_workspace(self):
        space, _ = workspace.init(self.base / "ws")
        (space.root / "engagements" / "deep").mkdir()
        self.assertEqual(workspace.find(cwd=space.root / "engagements" / "deep", environ={}).root, space.root)
        self.assertEqual(workspace.find(environ={workspace.ENV_VARIABLE: str(space.root)}, cwd="/").root,
                         space.root)
        self.assertEqual(workspace.find(str(space.root), environ={}, cwd="/").root, space.root)
        with self.assertRaises(WorkspaceError):
            workspace.find(environ={}, cwd=self.base)
        with self.assertRaises(WorkspaceError):
            workspace.find(str(self.base), environ={})

    def test_engagement_ids_cannot_climb_out_of_the_workspace(self):
        space, _ = workspace.init(self.base / "ws")
        for bad in ("../other", "a/b", "..", "A", "", "x" * 80, None, "demo\n", "demo\x00", " demo"):
            with self.assertRaises(WorkspaceError):
                space.engagement_dir(bad)


class CommandLine(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name).resolve() / "ws"

    def run_cli(self, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--workspace", str(self.root), *arguments])
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def test_a_draft_is_created_listed_and_reported_as_unfinished(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["init", str(self.root)]), cli.OK)
        code, out, _ = self.run_cli("engagement", "new", "demo", "--kind", "client", "--name", "Demo")
        self.assertEqual(code, cli.OK)
        code, out, _ = self.run_cli("engagement", "validate", "demo")
        self.assertEqual(code, cli.ERROR)
        self.assertIn("authorization.reference: must be filled in", out)
        code, out, _ = self.run_cli("engagement", "list")
        self.assertIn("invalid", out)
        code, _, err = self.run_cli("engagement", "activate", "demo", "--confirm", "demo",
                                    "--attested-by", "A Person")
        self.assertEqual(code, cli.ERROR)
        self.assertIn("The engagement file has problems", err)
        code, _, err = self.run_cli("engagement", "show", "missing")
        self.assertEqual(code, cli.ERROR)
        self.assertIn("there is no engagement called 'missing'", err)

    def test_audit_verify_reports_damage_with_an_error_code(self):
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(["init", str(self.root)])
        self.run_cli("engagement", "new", "demo", "--kind", "internal", "--name", "Demo")
        code, out, _ = self.run_cli("audit", "verify", "demo")
        self.assertEqual(code, cli.OK)
        self.assertIn("1 entries, chain intact", out)
        log = self.root / "engagements" / "demo" / "audit.jsonl"
        log.write_text(log.read_text().replace("engagement.created", "engagement.creates"))
        code, out, _ = self.run_cli("audit", "verify", "demo")
        self.assertEqual(code, cli.ERROR)
        self.assertIn("DAMAGED", out)

    def test_no_command_prints_help_and_fails(self):
        code, out, _ = self.run_cli()
        self.assertEqual(code, cli.USAGE)
        self.assertIn("usage: asec", out)


if __name__ == "__main__":
    unittest.main()
