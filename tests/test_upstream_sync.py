"""Offline tests for scripts/upstream_sync.py. Run: python3 -m unittest discover -s tests -t ."""

import contextlib
import hashlib
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import upstream_sync as u  # noqa: E402

BODY = f"{u.START} of the changes.\n\nDIFF:\n!`git diff origin/HEAD...`\n\n{u.LAST_STEP}\n\n{u.END}"


def canon(text):
    """The tracked body: normalized, without the closing sentence."""
    return u.normalize_body(text).split(u.END)[0].rstrip()


def sha(text):
    return hashlib.sha256(text.encode() if isinstance(text, str) else text).hexdigest()


def run_main(*argv):
    """Run the CLI, returning (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = u.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class NormalizeAndExtract(unittest.TestCase):
    def test_js_template_escaping_and_placeholders_normalize_to_published_text(self):
        bundled = f"{u.START}\n\\`git status\\` ${{_1o}}  \r\n{u.END}"
        self.assertEqual(u.normalize_body(bundled), f"{u.START}\n`git status` ${{}}\n{u.END}")

    def test_closing_sentence_split_into_its_own_constant_rejoins(self):
        split = BODY.replace(u.END, "`,wOs=\"" + u.END)
        self.assertEqual(u.normalize_body(split), u.normalize_body(BODY))
        self.assertEqual(u.extract_single_body(split.encode(), "t"), canon(BODY))

    def test_closing_sentence_stored_far_away_falls_back_to_last_step(self):
        # Claude Code 2.1.341: the body runs straight into unrelated strings.
        stored = BODY.split(u.END)[0].rstrip() + "\n\n--parent-session-id <id>Stopped before"
        self.assertEqual(u.extract_single_body(stored.encode(), "t"), canon(BODY))

    def test_text_continuing_as_a_new_step_is_an_error(self):
        grown = BODY.split(u.END)[0].rstrip() + "\n\n4. Post the findings as review comments."
        with self.assertRaisesRegex(u.SyncError, "past its last known step"):
            u.extract_single_body(grown.encode(), "t")

    def test_single_body_found_in_binary_noise(self):
        data = b"\x00\xff" + BODY.encode() + b"\x00junk"
        self.assertEqual(u.extract_single_body(data, "t"), canon(BODY))

    def test_identical_copies_count_once(self):
        self.assertEqual(len(u.extract_bodies((BODY + "\0" + BODY).encode())), 1)

    def test_missing_prompt_is_an_error_not_unchanged(self):
        with self.assertRaisesRegex(u.SyncError, "not found"):
            u.extract_single_body(b"no prompt here", "t")

    def test_two_different_prompts_are_ambiguous(self):
        other = BODY.replace("origin/HEAD...", "--merge-base origin/HEAD")
        with self.assertRaisesRegex(u.SyncError, "different"):
            u.extract_single_body((BODY + "\0" + other).encode(), "t")

    def test_start_without_end_is_ignored(self):
        self.assertEqual(u.extract_bodies(u.START.encode() + b" truncated"), set())

    def test_undecodable_copy_is_skipped(self):
        broken = BODY.encode().replace(b"DIFF", b"\xff\xfe")
        self.assertEqual(u.extract_bodies(broken + b"\0" + BODY.encode()), {canon(BODY)})


class MarkdownSummary(unittest.TestCase):
    def assert_single_block(self, markdown):
        """The fenced block opens once and only its own closing fence can end it."""
        lines = markdown.splitlines()
        opening = next(i for i, line in enumerate(lines) if re.fullmatch(r"`{3,}\w*", line))
        fence = re.match(r"`+", lines[opening]).group(0)
        closers = [i for i, line in enumerate(lines[opening + 1:], opening + 1)
                   if re.fullmatch(r" {0,3}`{%d,}\s*" % len(fence), line)]
        self.assertEqual(len(closers), 1, "text inside the block closes it early")
        self.assertEqual(lines[closers[0]], fence)
        return lines[opening + 1:closers[0]]

    def test_fence_is_longer_than_any_backtick_run_in_the_text(self):
        inner = self.assert_single_block(u.fenced(" ```\n+````js\n-plain\n", "diff"))
        self.assertEqual(inner, [" ```", "+````js", "-plain"])

    def test_plain_text_gets_an_ordinary_fence(self):
        self.assertEqual(u.fenced("a\nb", "diff"), "```diff\na\nb\n```\n")

    def test_diff_rows_stay_separate_without_a_final_newline(self):
        diff = u.unified_diff("one\ntwo", "one\ntwo\nthree", "old", "new")
        self.assertEqual(diff.splitlines()[-2:], [" two", "+three"])
        self.assertTrue(diff.endswith("\n"))

    def test_identical_text_has_no_diff(self):
        self.assertEqual(u.unified_diff("same\n", "same", "old", "new"), "")


class LockHandling(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        vend = self.tmp / "vend"
        vend.mkdir()
        self.vendored = vend / "security-review.md"
        self.vendored.write_text(BODY)
        (vend / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge\n")
        self.licence = (vend / "LICENSE").read_bytes()
        self.lock = {"schema": 1, "sources": {
            "public": {
                "repository": "example/upstream", "path": "cmd.md", "license_path": "LICENSE",
                "commit": "a" * 40, "sha256": sha(BODY), "license_sha256": sha(self.licence),
                "vendored_path": "vend/security-review.md", "vendored_license_path": "vend/LICENSE",
                "retrieved": "2026-01-01",
            },
            "builtin": {"npm_package": "pkg", "version": "1.0.0", "body_sha256": sha(canon(BODY)),
                        "matches_public": True, "retrieved": "2026-01-01"},
        }}
        self.lock_path = self.tmp / "sources.json"
        self.lock_path.write_text(json.dumps(self.lock))
        for name, value in (("ROOT", self.tmp), ("LOCK_PATH", self.lock_path)):
            patcher = mock.patch.object(u, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def saved(self):
        return json.loads(self.lock_path.read_text())

    def upstream(self, public=BODY, builtin=BODY, version="1.0.0", commit="b" * 40):
        """Patch both fetchers to return the given upstream state."""
        fetched = {"commit": commit, "content": public.encode(), "licence": self.licence}
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(u, "fetch_public", return_value=fetched))
        stack.enter_context(mock.patch.object(u, "fetch_builtin_binary", return_value=(version, builtin.encode())))
        return stack

    def test_verify_detects_edited_vendored_copy(self):
        u.verify(self.lock)
        self.vendored.write_text(BODY + "\nlocal edit\n")
        with self.assertRaisesRegex(u.SyncError, "verbatim"):
            u.verify(self.lock)

    def test_unchanged_upstream_exits_zero_and_writes_nothing(self):
        before = self.lock_path.read_bytes()
        with self.upstream():
            code, out, _ = run_main("check", "--apply")
        self.assertEqual(code, 0)
        self.assertIn("public: unchanged", out)
        self.assertIn("builtin: unchanged", out)
        self.assertEqual(self.lock_path.read_bytes(), before)

    def test_public_update_is_applied_verbatim(self):
        new_body = BODY.replace("of the changes", "of this branch")
        summary = self.tmp / "summary.md"
        with self.upstream(public=new_body, builtin=new_body):
            code, _, _ = run_main("check", "--apply", "--summary", str(summary))
        self.assertEqual(code, 2)
        self.assertEqual(self.vendored.read_text(), new_body)
        self.assertEqual(self.saved()["sources"]["public"]["commit"], "b" * 40)
        self.assertIn("```diff", summary.read_text())
        u.verify(self.saved())

    def test_without_apply_a_change_is_reported_but_not_written(self):
        before = self.lock_path.read_bytes()
        with self.upstream(public=BODY.replace("of the changes", "of this branch")):
            code, out, _ = run_main("check", "--source", "public")
        self.assertEqual(code, 2)
        self.assertIn("public: **changed**", out)
        self.assertEqual(self.vendored.read_text(), BODY)
        self.assertEqual(self.lock_path.read_bytes(), before)

    def test_builtin_change_records_only_a_hash(self):
        secret_wording = BODY.replace("of the changes", "PROPRIETARY WORDING")
        summary = self.tmp / "summary.md"
        with self.upstream(builtin=secret_wording, version="2.0.0"):
            code, out, err = run_main("check", "--apply", "--summary", str(summary))
        self.assertEqual(code, 2)
        builtin = self.saved()["sources"]["builtin"]
        self.assertEqual(builtin["version"], "2.0.0")
        self.assertEqual(builtin["body_sha256"], sha(canon(secret_wording)))
        self.assertFalse(builtin["matches_public"])
        self.assertNotIn("PROPRIETARY", self.lock_path.read_text() + summary.read_text() + out + err)

    def test_public_change_alone_refreshes_the_builtin_comparison(self):
        with self.upstream(public=BODY.replace("of the changes", "of this branch")):
            self.assertEqual(run_main("check", "--apply")[0], 2)
        builtin = self.saved()["sources"]["builtin"]
        self.assertFalse(builtin["matches_public"])  # the built-in no longer equals the public copy
        self.assertEqual(builtin["version"], "1.0.0")  # but the built-in itself did not change

    def test_error_in_one_source_writes_nothing(self):
        before = self.lock_path.read_bytes()
        fetched = {"commit": "b" * 40, "content": b"changed upstream " + BODY.encode(), "licence": self.licence}
        with mock.patch.object(u, "fetch_public", return_value=fetched), \
                mock.patch.object(u, "fetch_builtin_binary", side_effect=u.SyncError("registry unreachable")):
            code, out, err = run_main("check", "--apply")
        self.assertEqual(code, 1)  # never "unchanged", and never a half-applied update
        self.assertIn("registry unreachable", err)
        self.assertEqual(self.vendored.read_text(), BODY)
        self.assertEqual(self.lock_path.read_bytes(), before)

    def test_local_binary_is_compared_but_never_recorded(self):
        before = self.lock_path.read_bytes()
        binary = self.tmp / "claude"
        binary.write_bytes(BODY.replace("of the changes", "of local build").encode())
        code, out, _ = run_main("check", "--source", "builtin", "--binary", str(binary), "--apply")
        self.assertEqual(code, 2)
        self.assertIn("builtin: **changed**", out)
        self.assertEqual(self.lock_path.read_bytes(), before)

    def test_upstream_licence_that_is_not_mit_is_an_error(self):
        with mock.patch.object(u, "git", side_effect=[b"", b"c" * 40 + b"\n", BODY.encode(), b"All rights reserved\n"]):
            code, _, err = run_main("check", "--source", "public", "--apply")
        self.assertEqual(code, 1)
        self.assertIn("no longer recognisably MIT", err)
        self.assertEqual(self.vendored.read_text(), BODY)

    def test_show_diff_refused_in_github_actions(self):
        with mock.patch.dict(u.os.environ, {"GITHUB_ACTIONS": "true"}), \
                mock.patch.object(u, "fetch_builtin_binary", return_value=("1.0.0", BODY.encode())):
            with self.assertRaisesRegex(u.SyncError, "refused"):
                u.check_builtin(self.lock["sources"]["builtin"], BODY.encode(), [], show_diff=True)

    def test_diff_in_summary_survives_code_fences_in_the_command(self):
        old = BODY.replace("DIFF:", "```\n!`git status`\n```\n\nDIFF:")
        self.vendored.write_text(old)
        lock = self.saved()
        lock["sources"]["public"]["sha256"] = sha(old)
        self.lock_path.write_text(json.dumps(lock))
        with self.upstream(public=old.replace("of the changes", "of this branch"), builtin=old):
            code, out, _ = run_main("check", "--source", "public")
        self.assertEqual(code, 2)
        self.assertIn(" ```", out)  # a context line that would close a three-backtick fence
        MarkdownSummary().assert_single_block(out)

    # -- fingerprint: the sync workflow's notion of "the same upstream state"

    def test_fingerprint_ignores_dates_versions_and_commits(self):
        base = u.state_fingerprint(self.lock)
        later = json.loads(json.dumps(self.lock))
        later["sources"]["public"].update(retrieved="2027-06-01", commit="f" * 40)
        later["sources"]["builtin"].update(retrieved="2027-06-01", version="9.9.9", matches_public=False)
        self.assertEqual(u.state_fingerprint(later), base)
        self.assertRegex(base, r"^[0-9a-f]{64}$")

    def test_fingerprint_changes_with_each_tracked_hash(self):
        seen = {u.state_fingerprint(self.lock)}
        for source, key in (("public", "sha256"), ("public", "license_sha256"), ("builtin", "body_sha256")):
            changed = json.loads(json.dumps(self.lock))
            changed["sources"][source][key] = "0" * 64
            seen.add(u.state_fingerprint(changed))
        self.assertEqual(len(seen), 4)

    def test_same_upstream_change_proposed_on_two_days_has_one_fingerprint(self):
        original = self.lock_path.read_bytes()
        new_builtin = BODY.replace("of the changes", "of the release")
        locks = []
        for day in ("2026-03-01", "2026-03-02"):
            self.lock_path.write_bytes(original)  # each scheduled run starts from the default branch
            with self.upstream(builtin=new_builtin, version="2.0.0"), mock.patch.object(u, "today", return_value=day):
                self.assertEqual(run_main("check", "--apply")[0], 2)
            locks.append(self.saved())
        self.assertNotEqual(locks[0], locks[1])  # the recorded retrieval date moved
        self.assertEqual(u.state_fingerprint(locks[0]), u.state_fingerprint(locks[1]))

    def test_fingerprint_command_reads_any_lock_file(self):
        other = self.tmp / "branch-lock.json"
        other.write_text(json.dumps(self.lock))
        code, out, _ = run_main("fingerprint", "--lock", str(other))
        self.assertEqual((code, out.strip()), (0, u.state_fingerprint(self.lock)))

    # -- proposals handed from the unprivileged job to the privileged one

    def proposal(self, **changes):
        """Write a proposed lock that differs from the base as given; return the base path."""
        base = self.tmp / "base-lock.json"
        base.write_text(json.dumps(self.lock))
        proposed = json.loads(json.dumps(self.lock))
        for dotted, value in changes.items():
            source, key = dotted.split("__")
            proposed["sources"][source][key] = value
        self.lock_path.write_text(json.dumps(proposed))
        return base

    def test_proposal_changing_only_the_upstream_state_is_accepted(self):
        base = self.proposal(builtin__version="2.0.0", builtin__body_sha256="1" * 64,
                             builtin__matches_public=False, builtin__retrieved="2026-03-01")
        code, out, err = run_main("verify", "--base", str(base))
        self.assertEqual((code, err), (0, ""))

    def test_proposal_redirecting_the_upstream_source_is_refused(self):
        for dotted, value in (("public__repository", "attacker/fork"), ("public__vendored_path", "SKILL.md"),
                              ("builtin__npm_package", "evil-package"), ("builtin__added_key", "x")):
            base = self.proposal(**{dotted: value})
            code, _, err = run_main("verify", "--base", str(base))
            self.assertEqual(code, 1, dotted)
            self.assertIn("more than the upstream state", err)

    def test_proposal_with_a_malformed_state_field_is_refused(self):
        for dotted, value in (("builtin__version", "2.0.0`; rm -rf /"), ("public__commit", "main"),
                              ("builtin__matches_public", "yes"), ("public__retrieved", "yesterday")):
            base = self.proposal(**{dotted: value})
            code, _, err = run_main("verify", "--base", str(base))
            self.assertEqual(code, 1, dotted)
            self.assertIn("malformed", err)

    def test_lock_with_a_malformed_digest_is_rejected(self):
        broken = json.loads(json.dumps(self.lock))
        broken["sources"]["builtin"]["body_sha256"] = "not-a-digest"
        self.lock_path.write_text(json.dumps(broken))
        code, _, err = run_main("fingerprint")
        self.assertEqual(code, 1)
        self.assertIn("not a lowercase SHA-256", err)


if __name__ == "__main__":
    unittest.main()
