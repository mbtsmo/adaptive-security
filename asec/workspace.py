"""The private workspace: where engagement records, runs and evidence live.

The toolkit repository is public. A workspace holds the names of client
systems, signed authorizations and findings, so it is always a separate
directory, and `asec init` refuses to create one inside the toolkit.
"""

import os
import re
from pathlib import Path

from . import jsonio, timeutil
from .errors import WorkspaceError

MARKER = "asec.json"
SCHEMA = 1
TOOLKIT_ROOT = Path(__file__).resolve().parent.parent
ENV_VARIABLE = "ASEC_WORKSPACE"
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}\Z")

GITIGNORE = """\
# Raw tool output can hold credentials, personal data and exploit detail.
# It stays out of Git; run records keep the hash of every evidence file.
evidence/

# Signed authorization documents. The engagement file records their SHA-256.
# Remove this line only if this repository is private and may hold them.
engagements/*/authorization/

# Lock files and emergency stop markers are local state.
*.lock
STOP
"""


class Workspace:
    def __init__(self, root):
        self.root = Path(root)

    @property
    def engagements(self):
        return self.root / "engagements"

    @property
    def evidence(self):
        return self.root / "evidence"

    def engagement_dir(self, engagement_id):
        if not isinstance(engagement_id, str) or not _ID.match(engagement_id):
            raise WorkspaceError(
                f"{engagement_id!r} is not an engagement id (2 to 63 lower-case letters, digits or hyphens)")
        return self.engagements / engagement_id

    def existing_engagement_dir(self, engagement_id):
        directory = self.engagement_dir(engagement_id)
        if not (directory / "engagement.json").is_file():
            known = ", ".join(self.engagement_ids()) or "none yet"
            raise WorkspaceError(f"there is no engagement called {engagement_id!r} (known: {known})")
        return directory

    def engagement_ids(self):
        if not self.engagements.is_dir():
            return []
        return sorted(item.name for item in self.engagements.iterdir()
                      if (item / "engagement.json").is_file())

    def evidence_dir(self, engagement_id, run_id):
        return self.evidence / engagement_id / run_id


def _inside(path, parent):
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def git_root(path):
    """The Git work tree that holds `path`, or None."""
    for candidate in (path, *path.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def init(path):
    """Create a workspace at `path`. Returns (Workspace, notes for the person)."""
    root = Path(os.path.realpath(os.path.expanduser(str(path))))
    toolkit = Path(os.path.realpath(TOOLKIT_ROOT))
    if _inside(root, toolkit):
        raise WorkspaceError(
            f"{root} is inside the toolkit repository, which is public. A workspace holds client "
            "names, authorizations and findings; create it somewhere private instead.")
    notes = []
    if (root / MARKER).is_file():
        notes.append(f"{root} is already a workspace; nothing was changed")
        return Workspace(root), notes
    if root.exists() and any(root.iterdir()):
        raise WorkspaceError(f"{root} exists and is not empty; choose a new or empty directory")
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    for name in ("engagements", "evidence"):
        (root / name).mkdir(mode=0o700, exist_ok=True)
    jsonio.write_json(root / MARKER, {"schema": SCHEMA, "kind": "asec-workspace",
                                      "created": timeutil.iso(timeutil.now_utc())})
    jsonio.write_text_atomic(root / ".gitignore", GITIGNORE, mode=0o644)
    repository = git_root(root)
    if repository is not None:
        notes.append(f"{root} is inside the Git repository {repository}. Make sure that repository "
                     "is private before you commit anything from this workspace.")
    else:
        notes.append("To keep a history of engagements and run records, make this directory a "
                     "private Git repository. Raw evidence is already excluded by .gitignore.")
    return Workspace(root), notes


def find(explicit=None, *, environ=None, cwd=None):
    """The workspace named explicitly, by ASEC_WORKSPACE, or holding the current directory."""
    environ = os.environ if environ is None else environ
    named = explicit or environ.get(ENV_VARIABLE)
    if named:
        root = Path(os.path.realpath(os.path.expanduser(str(named))))
        if not (root / MARKER).is_file():
            raise WorkspaceError(f"{root} is not a workspace; create one with: asec init {named}")
        return Workspace(root)
    start = Path(os.path.realpath(cwd or os.getcwd()))
    for candidate in (start, *start.parents):
        if (candidate / MARKER).is_file():
            return Workspace(candidate)
    raise WorkspaceError(
        "no workspace found. Create one with 'asec init <directory>', then work inside it, "
        f"pass --workspace, or set {ENV_VARIABLE}.")
