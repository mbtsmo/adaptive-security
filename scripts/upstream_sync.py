#!/usr/bin/env python3
"""Detect and stage updates to Anthropic's /security-review for adaptive-security.

Tracked sources are pinned in references/upstream/sources.json:

  public   The MIT-licensed security-review.md published in
           anthropics/claude-code-security-review. It is vendored verbatim with
           its licence; --apply rewrites the vendored copy and the lock.
  builtin  The /security-review prompt bundled in Claude Code. Claude Code is
           proprietary, so its text is never written to this repository or to a
           public log. Only the Claude Code version it was read from and a
           SHA-256 of its normalized body (without the closing sentence, which
           Claude Code chooses at run time) are recorded.

Downloaded code is never executed. Any fetch, integrity, parse or ambiguity
failure is an error (exit 1), never "unchanged". --apply is all-or-nothing:
nothing is written unless every requested source was checked successfully.

`fingerprint` prints an identifier for the upstream state a lock describes. It
covers only the content hashes, so the same upstream state has the same
fingerprint on every run; the sync workflow uses it to avoid proposing a state
that is already proposed or was declined.

Exit codes: 0 all checked sources match the lock; 2 at least one source changed
(with --apply the lock and vendored files were updated); 1 error.
"""

import argparse
import base64
import datetime
import difflib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK_PATH = ROOT / "references" / "upstream" / "sources.json"

# The tracked body of the command runs from START up to its closing sentence
# END, which is left out: since Claude Code 2.1.329 the closing sentence is
# chosen at run time and stored apart from the body. Where END is not stored
# next to the body (2.1.341 and later), the body ends with its last known step,
# LAST_STEP, provided nothing that looks like another step or section follows.
START = "You are a senior security engineer conducting a focused security review"
END = "Your final reply must contain the markdown report and nothing else."
LAST_STEP = "3. Filter out any vulnerabilities where the sub-task reported a confidence less than 8."
MAX_BODY_BYTES = 200_000
MAX_TARBALL_BYTES = 600 * 1024 * 1024
MIT_MARKERS = ("MIT License", "Permission is hereby granted, free of charge")
MAX_DIFF_CHARS = 40_000  # keeps a pull request body under GitHub's 65,536-character limit
HTTP_TIMEOUT = 120


class SyncError(Exception):
    pass


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def today():
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


_SHA256 = re.compile(r"^[0-9a-f]{64}\Z")


def load_lock(path=None):
    path = Path(path) if path else LOCK_PATH
    with open(path, encoding="utf-8") as f:
        lock = json.load(f)
    if not isinstance(lock, dict) or lock.get("schema") != 1:
        raise SyncError(f"unsupported lock schema in {path}")
    try:
        digests = (lock["sources"]["public"]["sha256"], lock["sources"]["public"]["license_sha256"],
                   lock["sources"]["builtin"]["body_sha256"])
    except (KeyError, TypeError):
        raise SyncError(f"{path} lacks a pinned public or builtin source") from None
    if not all(isinstance(d, str) and _SHA256.match(d) for d in digests):
        raise SyncError(f"{path} holds a digest that is not a lowercase SHA-256")
    return lock


def write_atomic(path, data):
    """Write bytes through a temporary file so an interrupted run leaves no torn file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def save_lock(lock):
    text = json.dumps(lock, indent=2, ensure_ascii=False) + "\n"
    write_atomic(LOCK_PATH, text.encode("utf-8"))


def state_fingerprint(lock):
    """Identify the upstream state a lock describes, independent of when it was read.

    Only the content hashes take part. The retrieval date, the upstream commit
    and the Claude Code version are left out: they change from run to run (or
    release to release) while the reviewed content stays the same, and a
    fingerprint that moved with them would make every run look like news.
    """
    sources = lock["sources"]
    state = {
        "builtin": {"body_sha256": sources["builtin"]["body_sha256"]},
        "public": {key: sources["public"][key] for key in ("sha256", "license_sha256")},
    }
    return sha256_bytes(json.dumps(state, sort_keys=True, separators=(",", ":")).encode())


def fenced(text, info=""):
    """Wrap text in a Markdown code fence that the text itself cannot close.

    The vendored command contains ``` fences of its own, and a diff context
    line is one space plus the original line: still a valid closing fence. The
    fence used here is longer than any run of backticks in the text.
    """
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    if not text.endswith("\n"):
        text += "\n"
    return f"{fence}{info}\n{text}{fence}\n"


def unified_diff(old, new, fromfile, tofile):
    """A unified diff as one string, one line per row whatever the inputs' line
    endings or missing final newline (which difflib would otherwise glue together)."""
    rows = list(difflib.unified_diff(old.splitlines(), new.splitlines(),
                                     fromfile=fromfile, tofile=tofile, lineterm=""))
    return "\n".join(rows) + "\n" if rows else ""


def http_get(url, limit):
    req = urllib.request.Request(url, headers={"User-Agent": "adaptive-security-upstream-sync"})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
        if resp.status != 200:
            raise SyncError(f"GET {url}: HTTP {resp.status}")
        buf = io.BytesIO()
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            buf.write(chunk)
            if buf.tell() > limit:
                raise SyncError(f"GET {url}: response exceeds {limit} bytes")
        return buf.getvalue()


def git(cwd, *args):
    result = subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, timeout=600, check=False,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"},
    )
    if result.returncode != 0:
        raise SyncError(f"git {' '.join(args)}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


# ---------------------------------------------------------------------------
# Prompt normalization and extraction


_PLACEHOLDER = re.compile(r"\$\{[A-Za-z_$][\w$]*\}")
# From Claude Code 2.1.329 the closing sentence is a separate minified constant
# appended at run time: the template literal ends, then `,name="<END>`.
_SPLIT_END = re.compile(r"`\s*,\s*[A-Za-z_$][\w$]*\s*=\s*\"(?=" + re.escape(END) + ")")


def normalize_body(text):
    """Normalize a command body so bundled and published copies compare equal.

    Rejoins a closing sentence stored as its own constant, undoes JavaScript
    template-literal escaping, replaces minified ${name} interpolations (whose
    names change between builds) with ${}, and strips trailing whitespace.
    """
    text = _SPLIT_END.sub("", text)
    text = text.replace("\r\n", "\n").replace("\\`", "`").replace("\\$", "$")
    text = _PLACEHOLDER.sub("${}", text)
    return "\n".join(line.rstrip() for line in text.split("\n"))


_NEXT_SECTION = re.compile(r"\s*(?:\d+\.\s|[A-Z][A-Z /&-]{3,}:)")


def _body_at(data, pos):
    """Return the normalized body starting at pos, or None if none is there."""
    end, last = END.encode(), LAST_STEP.encode()
    stop = data.find(end, pos, pos + MAX_BODY_BYTES)
    if stop >= 0:
        raw, tail = data[pos:stop + len(end)], b""
    else:
        stop = data.find(last, pos, pos + MAX_BODY_BYTES)
        if stop < 0:
            return None
        stop += len(last)
        raw, tail = data[pos:stop], data[stop:stop + 200]
    try:
        text = normalize_body(raw.decode("utf-8"))
    except UnicodeDecodeError:
        return None
    if _NEXT_SECTION.match(tail.decode("utf-8", errors="replace")):
        raise SyncError("the /security-review prompt continues past its last known step; "
                        "review it manually and update LAST_STEP")
    cut = text.rfind(END)
    return (text[:cut] if cut >= 0 else text).rstrip()


def extract_bodies(data):
    """Return the distinct normalized command bodies found in a text or binary."""
    bodies = set()
    pos = data.find(START.encode())
    while pos >= 0:
        body = _body_at(data, pos)
        if body is not None:
            bodies.add(body)
        pos = data.find(START.encode(), pos + 1)
    return bodies


def extract_single_body(data, label):
    bodies = extract_bodies(data)
    if not bodies:
        raise SyncError(
            f"{label}: /security-review prompt not found. It may have been renamed, "
            "rewritten or moved to a plugin; review manually before trusting the lock."
        )
    if len(bodies) > 1:
        raise SyncError(f"{label}: {len(bodies)} different /security-review prompts found; cannot choose one")
    return bodies.pop()


# ---------------------------------------------------------------------------
# Public MIT source


def fetch_public(src):
    with tempfile.TemporaryDirectory() as tmp:
        url = f"https://github.com/{src['repository']}.git"
        git(tmp, "clone", "--quiet", "--filter=blob:none", "--no-checkout", url, "repo")
        repo = os.path.join(tmp, "repo")
        commit = git(repo, "log", "-1", "--format=%H", "HEAD", "--", src["path"]).decode().strip()
        if not commit:
            raise SyncError(f"public: {src['path']} has no history in {src['repository']}")
        try:
            content = git(repo, "show", f"HEAD:{src['path']}")
        except SyncError:
            raise SyncError(f"public: {src['path']} is absent at upstream HEAD; it may have moved") from None
        licence = git(repo, "show", f"HEAD:{src['license_path']}")
    licence_text = licence.decode("utf-8", errors="replace")
    if not all(marker in licence_text for marker in MIT_MARKERS):
        raise SyncError("public: upstream licence is no longer recognisably MIT; review before vendoring")
    return {"commit": commit, "content": content, "licence": licence}


def check_public(src, notes):
    """Compare the public source with the lock. Return the fetched state when it
    changed (for apply_public), or None when it matches. Writes nothing."""
    new = fetch_public(src)
    vendored = ROOT / src["vendored_path"]
    changed = (
        sha256_bytes(new["content"]) != src["sha256"]
        or sha256_bytes(new["licence"]) != src["license_sha256"]
    )
    if not changed:
        notes.append(f"- public: unchanged (file last changed in `{src['commit'][:12]}`).")
        return None

    content_changed = sha256_bytes(new["content"]) != src["sha256"]
    old_text = vendored.read_text(encoding="utf-8") if vendored.exists() else ""
    diff = unified_diff(old_text, new["content"].decode("utf-8", errors="replace"),
                        f"security-review.md@{src['commit'][:12]}",
                        f"security-review.md@{new['commit'][:12]}")
    compare = f"https://github.com/{src['repository']}/compare/{src['commit']}...{new['commit']}"
    notes.append(f"- public: **changed** `{src['commit'][:12]}` → `{new['commit'][:12]}` ([compare]({compare})).")
    if sha256_bytes(new["licence"]) != src["license_sha256"]:
        notes.append("  - Upstream LICENSE text changed (still MIT); review the new notice.")
    if diff:
        shown = diff[:MAX_DIFF_CHARS] + ("\n… truncated\n" if len(diff) > MAX_DIFF_CHARS else "")
        notes.append("\n<details><summary>security-review.md diff</summary>\n\n"
                     + fenced(shown, "diff") + "</details>\n")
    elif content_changed:
        notes.append("  - No line differs: the change is in line endings or the final newline.")
    return new


def apply_public(src, new):
    write_atomic(ROOT / src["vendored_path"], new["content"])
    write_atomic(ROOT / src["vendored_license_path"], new["licence"])
    src.update({
        "commit": new["commit"],
        "sha256": sha256_bytes(new["content"]),
        "license_sha256": sha256_bytes(new["licence"]),
        "retrieved": today(),
    })


# ---------------------------------------------------------------------------
# Built-in Claude Code source


def fetch_builtin_binary(src):
    pkg = src["npm_package"]
    meta = json.loads(http_get(f"https://registry.npmjs.org/{pkg}/latest", 5 * 1024 * 1024))
    version, tarball_url, integrity = meta["version"], meta["dist"]["tarball"], meta["dist"]["integrity"]
    algo, _, expected = integrity.partition("-")
    if algo != "sha512":
        raise SyncError(f"builtin: unsupported npm integrity algorithm {algo!r}")
    tarball = http_get(tarball_url, MAX_TARBALL_BYTES)
    if base64.b64encode(hashlib.sha512(tarball).digest()).decode() != expected:
        raise SyncError(f"builtin: {pkg}@{version} tarball failed npm integrity check")
    candidates = []
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as tar:
        for member in tar.getmembers():
            if member.isfile() and member.size > 1024 * 1024:
                data = tar.extractfile(member).read()
                if START.encode() in data:
                    candidates.append(data)
    if not candidates:
        raise SyncError(f"builtin: no file in {pkg}@{version} contains the /security-review prompt")
    return version, b"".join(candidates)


def check_builtin(src, public_content, notes, binary=None, show_diff=False):
    """Compare the built-in prompt with the lock. Return (changed, update), where
    update holds the lock fields main() records when applying. Writes nothing.

    public_content is the public command to compare against: the vendored copy,
    or the newly fetched one when the public source changed in the same run.
    """
    if binary:
        data = Path(binary).read_bytes()
        version = f"local file {Path(binary).name}"
    else:
        version, data = fetch_builtin_binary(src)
    body = extract_single_body(data, f"builtin ({version})")
    body_sha = sha256_bytes(body.encode("utf-8"))

    public_body = extract_single_body(public_content, "public copy")
    matches_public = body == public_body

    if show_diff:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            raise SyncError("--show-diff is refused in GitHub Actions: logs of a public repository are public")
        print(unified_diff(public_body, body, "public body", f"built-in body ({version})"))

    if body_sha == src["body_sha256"]:
        notes.append(f"- builtin: unchanged in Claude Code {version} "
                     f"({'matches' if matches_public else 'differs from'} the vendored public copy).")
        # The public copy may have changed in this run, so the comparison can move.
        return False, {"matches_public": matches_public}

    notes.append(
        f"- builtin: **changed** since Claude Code {src['version']}; now read from {version}. "
        f"It {'matches' if matches_public else 'differs from'} the vendored public copy. "
        "The text is not reproduced here (Claude Code is proprietary). Run "
        "`python3 scripts/upstream_sync.py check --source builtin --show-diff` locally to review it, "
        "then update `known_differences_from_public` in the lock."
    )
    return True, {
        "version": version,
        "body_sha256": body_sha,
        "matches_public": matches_public,
        "retrieved": today(),
    }


# ---------------------------------------------------------------------------
# Offline verification


# The only lock fields a sync may change, with the shape each must have.
SYNC_FIELDS = {
    "public": {
        "commit": re.compile(r"^[0-9a-f]{40}\Z"),
        "sha256": _SHA256,
        "license_sha256": _SHA256,
        "retrieved": re.compile(r"^\d{4}-\d{2}-\d{2}\Z"),
    },
    "builtin": {
        "version": re.compile(r"^[0-9][0-9A-Za-z.+-]{0,40}\Z"),
        "body_sha256": _SHA256,
        "matches_public": bool,
        "retrieved": re.compile(r"^\d{4}-\d{2}-\d{2}\Z"),
    },
}


def verify_proposal(base, lock):
    """Raise unless lock differs from base only in the upstream state.

    The sync workflow's privileged job runs this on a proposal produced by its
    unprivileged job: where upstream is fetched from and where it is vendored
    to must come from the reviewed default branch, never from the proposal.
    """
    def frozen(candidate):
        candidate = json.loads(json.dumps(candidate))
        for name, fields in SYNC_FIELDS.items():
            for key in fields:
                candidate["sources"][name].pop(key, None)
        return candidate

    if frozen(base) != frozen(lock):
        raise SyncError("the proposed lock changes more than the upstream state (hashes, commit, version, date)")
    for name, fields in SYNC_FIELDS.items():
        for key, shape in fields.items():
            value = lock["sources"][name].get(key)
            ok = isinstance(value, bool) if shape is bool else isinstance(value, str) and shape.match(value)
            if not ok:
                raise SyncError(f"the proposed lock has a malformed {name}.{key}")


def verify(lock):
    src = lock["sources"]["public"]
    for key, path_key in (("sha256", "vendored_path"), ("license_sha256", "vendored_license_path")):
        path = ROOT / src[path_key]
        if sha256_bytes(path.read_bytes()) != src[key]:
            raise SyncError(f"{src[path_key]} does not match its pinned SHA-256; vendored files must stay verbatim")
    extract_single_body((ROOT / src["vendored_path"]).read_bytes(), "vendored public copy")
    print("verify: vendored upstream files match sources.json")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="compare upstream sources with the lock")
    check.add_argument("--source", choices=("public", "builtin", "all"), default="all")
    check.add_argument("--apply", action="store_true", help="update the lock and vendored files on change")
    check.add_argument("--summary", help="write a Markdown summary to this file")
    check.add_argument("--binary", help="read the built-in prompt from this local Claude Code file instead of npm")
    check.add_argument("--show-diff", action="store_true",
                       help="print the built-in body diff to stdout (local use only; never in public CI)")
    verify_cmd = sub.add_parser("verify", help="check vendored files against the lock (offline)")
    verify_cmd.add_argument("--base", help="also require that the lock differs from this earlier lock "
                                           "only in the upstream state (used on sync proposals)")
    fingerprint = sub.add_parser("fingerprint", help="print the identifier of a lock's upstream state (offline)")
    fingerprint.add_argument("--lock", help="read this lock file instead of the repository's")
    args = parser.parse_args(argv)

    try:
        if args.command == "fingerprint":
            print(state_fingerprint(load_lock(args.lock)))
            return 0
        lock = load_lock()
        if args.command == "verify":
            if args.base:
                verify_proposal(load_lock(args.base), lock)
            verify(lock)
            return 0
        sources = lock["sources"]
        notes, changed = [], False
        public_update = builtin_update = None
        if args.source in ("public", "all"):
            public_update = check_public(sources["public"], notes)
            changed |= public_update is not None
        if args.source in ("builtin", "all"):
            public_content = (public_update["content"] if public_update
                              else (ROOT / sources["public"]["vendored_path"]).read_bytes())
            builtin_changed, builtin_update = check_builtin(
                sources["builtin"], public_content, notes, binary=args.binary, show_diff=args.show_diff)
            changed |= builtin_changed
        # Every requested source was read without error: only now write anything.
        if changed and args.apply:
            if public_update:
                apply_public(sources["public"], public_update)
            if builtin_update and not args.binary:  # a local file is only ever compared
                sources["builtin"].update(builtin_update)
            if public_update or (builtin_update and not args.binary):
                save_lock(lock)
        summary = "\n".join(notes) + "\n"
        print(summary, end="")
        if args.summary:
            Path(args.summary).write_text(summary, encoding="utf-8")
        return 2 if changed else 0
    except (SyncError, OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
