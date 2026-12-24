"""Reading and writing JSON files safely."""

import contextlib
import hashlib
import json
import os
import tempfile
from pathlib import Path

from .errors import AsecError


def canonical(value):
    """The one byte string that stands for `value` when it is hashed."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path, chunk=1 << 20):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while block := handle.read(chunk):
            digest.update(block)
    return digest.hexdigest()


def _reject_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError(f"the key {key!r} appears twice")
        seen[key] = value
    return seen


def read_json(path):
    """Load a JSON file, refusing duplicate keys and non-finite numbers.

    A duplicate key is refused because two readers could disagree about which
    value counts, and the file decides what may be tested.
    """
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise AsecError(f"{path} does not exist") from None
    except (OSError, UnicodeDecodeError) as error:
        raise AsecError(f"cannot read {path}: {error}") from None

    def no_constant(name):
        raise ValueError(f"{name} is not allowed")

    try:
        return json.loads(text, object_pairs_hook=_reject_duplicates,
                          parse_constant=no_constant)
    except ValueError as error:
        raise AsecError(f"{path} is not valid JSON: {error}") from None


def private_dirs(path):
    """Create `path` and any missing directories above it, each for its owner only.

    `Path.mkdir(parents=True, mode=...)` gives the mode to the last directory
    alone, and leaves the ones it creates on the way readable by everyone.
    """
    path = Path(path)
    missing = []
    for candidate in (path, *path.parents):
        if candidate.exists():
            break
        missing.append(candidate)
    for directory in reversed(missing):
        with contextlib.suppress(FileExistsError):
            directory.mkdir(mode=0o700)
    return path


def write_json(path, value, *, mode=0o600):
    """Write `value` to `path` so that a reader never sees half a file."""
    text = json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    write_text_atomic(path, text, mode=mode)


def write_text_atomic(path, text, *, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
