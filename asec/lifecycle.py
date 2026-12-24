"""Creating, activating, suspending, closing and stopping an engagement.

Activation is the step where a person states that written authorization
exists for exactly what the file describes. It is recorded with a hash of the
permission-bearing parts of the file, so any later edit to the scope, the
dates or the limits puts the engagement back to needing review.
"""

import os
from pathlib import Path

from . import audit, engagement as engagement_module, jsonio, timeutil
from .errors import AsecError, InvalidEngagement
from .guard import STOP_FILE


def _log(directory):
    return audit.AuditLog(Path(directory) / audit.FILE_NAME)


def create(workspace, engagement_id, kind, name):
    """Write a draft engagement for a person to fill in. Returns its directory."""
    if kind not in engagement_module.KINDS:
        raise AsecError(f"kind must be one of {', '.join(engagement_module.KINDS)}")
    directory = workspace.engagement_dir(engagement_id)
    if directory.exists():
        raise AsecError(f"{directory} already exists")
    jsonio.private_dirs(directory.parent)
    directory.mkdir(mode=0o700)
    (directory / "authorization").mkdir(mode=0o700)
    jsonio.write_json(directory / engagement_module.FILE_NAME,
                      engagement_module.template(engagement_id, kind, name))
    _log(directory).append("engagement.created", {"kind": kind, "name": name})
    return directory


def _write_status(directory, raw, status):
    updated = dict(raw)
    updated["status"] = status
    jsonio.write_json(Path(directory) / engagement_module.FILE_NAME, updated)


def activate(directory, *, confirm, attested_by, now=None):
    """Mark the engagement active. Returns the audit entry that records it."""
    directory = Path(directory)
    now = now or timeutil.now_utc()
    raw, engagement, problems, warnings = engagement_module.read(directory)
    if engagement is None:
        raise InvalidEngagement(problems)
    if engagement.status == "closed":
        raise AsecError("a closed engagement cannot be activated again; create a new one")
    if confirm != engagement.id:
        raise AsecError(f"to activate, repeat the engagement id: --confirm {engagement.id}")
    if not isinstance(attested_by, str) or len(attested_by.strip()) < 3:
        raise AsecError("say who confirms the authorization: --attested-by \"Full Name\"")
    log = _log(directory)
    last = log.last("engagement.activated", "engagement.suspended", "engagement.closed")
    digest = engagement.permission_digest()
    if engagement.status == "active" and last and last["event"] == "engagement.activated" \
            and last["data"].get("permission_sha256") == digest:
        raise AsecError("the engagement is already active and unchanged")
    today = now.astimezone(engagement.tz()).date()
    auth = engagement.authorization
    if today > auth.valid_until:
        raise AsecError(f"the authorization ended on {auth.valid_until.isoformat()}; it needs renewing")
    if auth.signed_on > today:
        raise AsecError(f"the authorization is dated {auth.signed_on.isoformat()}, which is in the future")
    problem = engagement_module.document_problem(engagement)
    if problem:
        raise AsecError(problem)
    _write_status(directory, raw, "active")
    return log.append("engagement.activated", {
        "permission_sha256": digest,
        "kind": engagement.kind,
        "attested_by": attested_by.strip(),
        "authorization": {
            "reference": auth.reference,
            "authorized_by": auth.authorized_by,
            "signed_on": auth.signed_on.isoformat(),
            "valid_from": auth.valid_from.isoformat(),
            "valid_until": auth.valid_until.isoformat(),
            "document_sha256": auth.document_sha256,
        },
        "scope": [{"id": entry.id, "type": entry.type, "value": entry.value,
                   "environment": entry.environment, "max_risk": entry.max_risk}
                  for entry in engagement.scope],
        "exclusions": [{"type": item.type, "value": item.value} for item in engagement.exclusions],
        "warnings": list(warnings),
    }, now=now)


def _end(directory, status, event, reason, now):
    directory = Path(directory)
    if not isinstance(reason, str) or len(reason.strip()) < 3:
        raise AsecError("give a reason")
    raw = jsonio.read_json(directory / engagement_module.FILE_NAME)
    if raw.get("status") == "closed":
        raise AsecError("the engagement is already closed")
    _write_status(directory, raw, status)
    return _log(directory).append(event, {"reason": reason.strip()}, now=now)


def suspend(directory, reason, *, now=None):
    return _end(directory, "suspended", "engagement.suspended", reason, now)


def close(directory, reason, *, now=None):
    return _end(directory, "closed", "engagement.closed", reason, now)


def stop(directory, reason, *, now=None):
    """Create the STOP file. Nothing runs for this engagement while it exists."""
    directory = Path(directory)
    now = now or timeutil.now_utc()
    marker = directory / STOP_FILE
    marker.write_text(f"{timeutil.iso(now)} {reason.strip() or 'stopped'}\n", encoding="utf-8")
    return _log(directory).append("engagement.stopped", {"reason": reason.strip()}, now=now)


def resume(directory, reason, *, now=None):
    """Remove the STOP file after a person has decided it is safe to go on."""
    directory = Path(directory)
    if not isinstance(reason, str) or len(reason.strip()) < 3:
        raise AsecError("say why it is safe to go on")
    marker = directory / STOP_FILE
    if not marker.exists():
        raise AsecError("there is no STOP file for this engagement")
    os.unlink(marker)
    return _log(directory).append("engagement.resumed", {"reason": reason.strip()}, now=now)
