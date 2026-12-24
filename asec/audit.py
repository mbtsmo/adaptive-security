"""An append-only record of every decision, chained so that edits show.

Each line is one JSON object. It carries the hash of the line before it and a
hash of itself, so changing, removing or reordering an earlier line breaks the
chain from that point on. Cutting lines off the end leaves a shorter chain
that still verifies; to detect that, keep the head hash somewhere else (a
commit, a ticket, a message to the client) and compare it later.

The log shows that records were not altered after the fact. It cannot stop
someone with write access to the file from replacing the whole of it.
"""

import contextlib
import getpass
import json
import os
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import jsonio, timeutil
from .errors import AuditError

ZERO = "0" * 64
FILE_NAME = "audit.jsonl"
_FIELDS = ("seq", "ts", "event", "actor", "data", "prev", "hash")


def default_actor():
    try:
        user = getpass.getuser()
    except (KeyError, OSError):
        user = "unknown"
    return f"{user}@{socket.gethostname()}"


@contextlib.contextmanager
def locked(path):
    """Hold an exclusive lock on `path` for the length of the block."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            import fcntl
        except ImportError:  # Windows
            import msvcrt
            msvcrt.locking(descriptor, msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def _hash(entry):
    body = {key: entry[key] for key in _FIELDS if key != "hash"}
    return jsonio.sha256_hex(jsonio.canonical(body))


@dataclass
class Verification:
    ok: bool
    count: int
    head: str
    problems: list = field(default_factory=list)


class AuditLog:
    def __init__(self, path):
        self.path = Path(path)

    def _lines(self):
        # A reader does not take the writers' lock, so that a log on read-only storage can
        # still be checked. It can therefore catch an entry while it is being written; a short
        # wait tells that apart from a write that really was cut off.
        for attempt in range(4):
            try:
                data = self.path.read_bytes()
            except FileNotFoundError:
                return []
            if not data:
                return []
            if data.endswith(b"\n"):
                break
            if attempt < 3:
                time.sleep(0.02)
        if not data.endswith(b"\n"):
            raise AuditError(f"{self.path} ends in the middle of a line; a write was interrupted. "
                             "Run 'asec audit verify' and repair the file before going on.")
        return data[:-1].split(b"\n")

    def verify(self):
        """Walk the whole chain. Never raises for a damaged log; reports it."""
        problems = []
        try:
            lines = self._lines()
        except AuditError as error:
            return Verification(False, 0, ZERO, [str(error)])
        previous, count = ZERO, 0
        for number, line in enumerate(lines, start=1):
            try:
                entry = json.loads(line)
            except ValueError:
                problems.append(f"line {number} is not valid JSON")
                break
            if not isinstance(entry, dict) or set(entry) != set(_FIELDS):
                problems.append(f"line {number} does not have the expected fields")
                break
            if entry["seq"] != number:
                problems.append(f"line {number} carries the sequence number {entry['seq']!r}")
                break
            if entry["prev"] != previous:
                problems.append(f"line {number} does not follow the line before it; "
                                "a line was changed, removed or reordered")
                break
            if entry["hash"] != _hash(entry):
                problems.append(f"line {number} was changed after it was written")
                break
            previous, count = entry["hash"], number
        return Verification(not problems, count, previous, problems)

    def entries(self):
        """Every entry, after checking the chain."""
        check = self.verify()
        if not check.ok:
            raise AuditError(f"{self.path}: {check.problems[0]}")
        return [json.loads(line) for line in self._lines()]

    def head(self):
        check = self.verify()
        if not check.ok:
            raise AuditError(f"{self.path}: {check.problems[0]}")
        return check.head

    def append(self, event, data, *, actor=None, now=None):
        """Add one entry. Refuses when the existing chain does not verify."""
        with locked(self.path.with_name(self.path.name + ".lock")):
            check = self.verify()
            if not check.ok:
                raise AuditError(
                    f"{self.path}: {check.problems[0]}. Nothing more is recorded, and nothing "
                    "runs, until the log is repaired.")
            entry = {
                "seq": check.count + 1,
                "ts": timeutil.iso(now or timeutil.now_utc()),
                "event": event,
                "actor": actor or default_actor(),
                "data": data,
                "prev": check.head,
            }
            entry["hash"] = _hash(entry)
            line = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                              allow_nan=False)
            try:
                descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(descriptor, "a", encoding="utf-8", newline="\n") as stream:
                    stream.write(line + "\n")
                    stream.flush()
                    os.fsync(stream.fileno())
            except OSError as error:
                raise AuditError(f"cannot write {self.path}: {error}") from None
            return entry

    def last(self, *events):
        """The newest entry whose event is one of `events`, or None."""
        for entry in reversed(self.entries()):
            if entry["event"] in events:
                return entry
        return None
