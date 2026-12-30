#!/usr/bin/env python3
"""Run a check for a finding and record what happened.

  verify_fix.py --finding N8 --expect "1 passed" [--phase before] -- npm test

"Fixed" is a recorded result, not a claim. This runs the command, then writes
a JSON record with one of four statuses:

  pass     the command exited 0 and its output matched --expect
  fail     it exited non-zero, or exited 0 without matching --expect
           (reason check-did-not-run: nothing proves the check executed)
  not-run  the command could not be started
  error    it did not finish (timeout)

--expect is a regular expression for text only a real run prints, such as the
test runner's own "N passed" line. A fix is verified by two records for the
same command: --phase before on the unfixed code (expected: fail) and the
default --phase after on the fixed code (expected: pass).

The command runs as given, with your permissions: use it only on code and
tests you trust, inside the isolation the programme already requires.

Exit codes: 0 the expected result for the phase (after: pass; before: the
check ran and failed); 1 anything else; 2 usage error.
"""

import argparse
import contextlib
import datetime
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import secret_patterns

LOG_TAIL_CHARS = 2000


def git_state(cwd):
    """Return (commit, uncommitted changes) or (None, None) outside a repository."""
    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=cwd, capture_output=True, text=True, timeout=30,
                              check=False)
        if head.returncode != 0:
            return None, None
        status = subprocess.run(["git", "status", "--porcelain"], cwd=cwd, capture_output=True, text=True,
                                timeout=60, check=False)
        return head.stdout.strip(), bool(status.stdout.strip()) if status.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None, None


def run_check(command, expect, timeout, cwd="."):
    """Run command and return (status, reason, exit code, output)."""
    try:
        process = subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, start_new_session=True)
    except (FileNotFoundError, PermissionError, NotADirectoryError) as exc:
        return "not-run", f"command-not-started: {exc.strerror}", None, ""
    try:
        raw, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):  # it ended on its own in the meantime
            os.killpg(process.pid, signal.SIGKILL)
        raw, _ = process.communicate()
        return "error", f"timeout after {timeout} seconds", None, raw.decode("utf-8", errors="replace")
    output = raw.decode("utf-8", errors="replace")
    if not expect.search(output):
        return "fail", "check-did-not-run", process.returncode, output
    if process.returncode == 0:
        return "pass", "exit-0", 0, output
    return "fail", "exit-nonzero", process.returncode, output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--finding", required=True, help="the finding this check belongs to, e.g. N8")
    parser.add_argument("--expect", required=True,
                        help="regular expression the output must match to prove the check ran")
    parser.add_argument("--phase", choices=("before", "after"), default="after",
                        help="before: on the unfixed code, the check should fail; after (default): it should pass")
    parser.add_argument("--timeout", type=int, default=600, help="seconds before the run is stopped (default 600)")
    parser.add_argument("-o", "--output", help="file to write the record to (default: standard output)")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="-- followed by the command to run")
    args = parser.parse_args(argv)

    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("give the command to run after --")
    try:
        expect = re.compile(args.expect)
    except re.error as exc:
        parser.error(f"--expect is not a valid regular expression: {exc}")

    commit, dirty = git_state(".")
    started = datetime.datetime.now(datetime.timezone.utc)
    clock = time.monotonic()
    status, reason, exit_code, output = run_check(command, expect, args.timeout)
    record = {
        "schema": 1,
        "finding": args.finding,
        "phase": args.phase,
        "status": status,
        "reason": reason,
        "command": [secret_patterns.redact(word) for word in command],
        "expect": args.expect,
        "exit_code": exit_code,
        "commit": commit,
        "uncommitted_changes": dirty,
        "started": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "duration_seconds": round(time.monotonic() - clock, 2),
        "log_tail": secret_patterns.redact(output[-LOG_TAIL_CHARS:]),
    }
    text = json.dumps(record, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    print(f"{args.finding} {args.phase}: {status} ({reason})", file=sys.stderr)

    if args.phase == "before":
        return 0 if (status, reason) == ("fail", "exit-nonzero") else 1
    return 0 if status == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
