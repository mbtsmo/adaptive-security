"""The findings of an engagement: what tools reported, and what people decided about it.

A tool reports leads. A lead becomes anything else only when a person says so,
and every change is kept with who made it and why. Text that came from a tool
or from a target is data: it is cut to size, stripped of control characters and
never treated as an instruction.
"""

import re
import unicodedata
from pathlib import Path

from . import audit, jsonio, timeutil
from .errors import AsecError

FILE_NAME = "findings.json"
SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("lead", "confirmed", "fixed", "verified", "reopened", "false-positive", "accepted")
OPEN = ("lead", "confirmed", "reopened")
STATUS_MEANING = {
    "lead": "reported by a tool; nobody has confirmed it yet",
    "confirmed": "a person checked it and it is real",
    "fixed": "the owner says it is fixed; not yet tested again",
    "verified": "a later run of the same check no longer finds it",
    "reopened": "it was fixed or verified, and a later run found it again",
    "false-positive": "a person checked it and it is not real",
    "accepted": "the owner accepts the risk",
}
NEEDS_NOTE = ("false-positive", "accepted")
_KEEP_RUNS = 20
_LIMITS = {"title": 200, "description": 2000, "location": 300, "rule": 200}
_ID = re.compile(r"^F-[0-9a-f]{12}\Z")


class FindingError(AsecError):
    """A finding could not be found or changed."""


def clean(value, limit=500):
    """Tool output as safe, bounded text: one line, no control or invisible characters."""
    text = value if isinstance(value, str) else str(value)
    kept = []
    for char in text:
        category = unicodedata.category(char)
        if char in "\n\r\t":
            kept.append(" ")
        elif category[0] != "C":                  # drops control, format, surrogate and private-use
            kept.append(char)
    text = re.sub(r" {2,}", " ", "".join(kept)).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def finding_id(tool, rule, location):
    digest = jsonio.sha256_hex(jsonio.canonical([str(tool), str(rule), str(location)]))
    return f"F-{digest[:12]}"


def _clean_detail(detail):
    cleaned = {}
    for key, value in list((detail or {}).items())[:20]:
        if isinstance(value, (list, tuple)):
            cleaned[clean(key, 60)] = [clean(item, 300) for item in list(value)[:30]]
        elif isinstance(value, (bool, int, float)) or value is None:
            cleaned[clean(key, 60)] = value
        else:
            cleaned[clean(key, 60)] = clean(value, 500)
    return cleaned


def normalise(found, *, tool, profile, target, domains):
    """One reported item as a stored record, without status or history."""
    severity = found.get("severity")
    if severity not in SEVERITIES:
        severity = "info"
    rule = clean(found.get("rule", ""), _LIMITS["rule"])
    location = clean(found.get("location", ""), _LIMITS["location"])
    return {
        "id": finding_id(tool, rule, location),
        "rule": rule,
        "title": clean(found.get("title", rule), _LIMITS["title"]),
        "severity": severity,
        "tool": tool,
        "profile": profile,
        "target": target,
        "location": location,
        "description": clean(found.get("description", ""), _LIMITS["description"]),
        "detail": _clean_detail(found.get("detail")),
        "references": [clean(item, 300) for item in list(found.get("references") or [])[:10]
                       if isinstance(item, str) and item.startswith(("https://", "http://"))],
        "coverage_domains": list(domains),
    }


def _path(directory):
    return Path(directory) / FILE_NAME


def load(directory):
    """Every finding of the engagement, oldest first."""
    path = _path(directory)
    if not path.exists():
        return []
    stored = jsonio.read_json(path)
    if not isinstance(stored, dict) or not isinstance(stored.get("findings"), list):
        raise FindingError(f"{path} is not a findings file")
    return stored["findings"]


def _save(directory, findings):
    jsonio.write_json(_path(directory), {"schema": 1, "findings": findings})


def record_run(directory, run, found, *, now=None):
    """Merge what a run reported into the store. Returns (new ids, ids seen again).

    A finding that a completed run of the same profile, target and options no
    longer reports is marked as absent since that run. A run made with other
    options proves nothing about it: it may simply not have looked there.
    Nothing is closed on its own.
    """
    now = timeutil.iso(now or timeutil.now_utc())
    directory = Path(directory)
    options = dict(run.get("options") or {})
    with audit.locked(directory / ".findings.lock"):
        findings = load(directory)
        by_id = {item["id"]: item for item in findings}
        new, again = [], []
        for item in found:
            existing = by_id.get(item["id"])
            if existing is None:
                record = dict(item, status="lead", first_seen=now, last_seen=now, first_run=run["id"],
                              runs=[run["id"]], seen_count=1, absent_since=None, history=[], options=options)
                findings.append(record)
                by_id[record["id"]] = record
                new.append(record["id"])
                continue
            if run["id"] in existing["runs"]:
                continue                                          # the same item twice in one run
            for key in ("title", "severity", "description", "detail", "references", "coverage_domains"):
                existing[key] = item[key]
            existing["last_seen"] = now
            existing["options"] = options
            existing["runs"] = (existing["runs"] + [run["id"]])[-_KEEP_RUNS:]
            existing["seen_count"] += 1
            existing["absent_since"] = None
            if existing["status"] in ("fixed", "verified"):
                existing["history"].append({"at": now, "by": "asec", "from": existing["status"],
                                            "to": "reopened", "note": f"found again by run {run['id']}"})
                existing["status"] = "reopened"
            again.append(existing["id"])
        if run["status"] == "completed":
            seen = {item["id"] for item in found}
            for stored in findings:
                if stored["profile"] == run["profile"] and stored["target"] == run["target"] \
                        and stored.get("options", {}) == options \
                        and stored["id"] not in seen and stored["absent_since"] is None:
                    # Warnings are kept: a run that could not check everything is weaker proof of a fix.
                    stored["absent_since"] = {"run": run["id"], "at": now,
                                              "warnings": list(run.get("warnings") or [])[:5]}
        _save(directory, findings)
    return new, again


def get(directory, finding):
    """One finding, by its id or by an unambiguous start of it."""
    matches = [item for item in load(directory)
               if item["id"] == finding or (len(finding) >= 6 and item["id"].startswith(finding))]
    if not matches:
        raise FindingError(f"there is no finding {finding!r}")
    if len(matches) > 1:
        raise FindingError(f"{finding!r} matches {len(matches)} findings; give more of the id")
    return matches[0]


def set_status(directory, finding, status, *, note="", actor=None, now=None):
    """Record a person's decision about a finding. Returns the updated finding."""
    if status not in STATUSES:
        raise FindingError(f"status must be one of: {', '.join(STATUSES)}")
    if status in ("lead", "reopened"):
        raise FindingError(f"{status!r} is set by a run, not by hand")
    note = clean(note or "", 1000)
    if status in NEEDS_NOTE and len(note) < 10:
        raise FindingError(f"say why in a note: who decided that this is {status}, and on what grounds")
    directory = Path(directory)
    now = timeutil.iso(now or timeutil.now_utc())
    actor = actor or audit.default_actor()
    with audit.locked(directory / ".findings.lock"):
        findings = load(directory)
        wanted = get(directory, finding)["id"]
        item = next(item for item in findings if item["id"] == wanted)
        if status == "verified" and item["absent_since"] is None:
            raise FindingError(
                f"{item['id']} was found by the latest run of {item['profile']} against {item['target']}. "
                "Run that check again; it can be marked verified once a completed run no longer finds it. "
                "Use 'fixed' for a fix that has not been tested again.")
        doubts = (item["absent_since"] or {}).get("warnings") or []
        if status == "verified" and doubts and len(note) < 10:
            raise FindingError(
                f"the run that no longer found {item['id']} had warnings ({doubts[0]}). Say in a note why "
                "they do not explain its absence, or run the check again without them.")
        if status == item["status"]:
            raise FindingError(f"{item['id']} is already {status}")
        item["history"].append({"at": now, "by": actor, "from": item["status"], "to": status, "note": note})
        item["status"] = status
        _save(directory, findings)
    audit.AuditLog(directory / audit.FILE_NAME).append(
        "finding.status", {"finding": item["id"], "status": status, "note": note}, actor=actor)
    return item


def summary(findings):
    """Counts of the findings that are still open, by severity."""
    counts = dict.fromkeys(SEVERITIES, 0)
    for item in findings:
        if item["status"] in OPEN:
            counts[item["severity"]] += 1
    return counts


def sort_key(item):
    return (SEVERITIES.index(item["severity"]), STATUSES.index(item["status"]), item["title"].lower())


def valid_id(text):
    return isinstance(text, str) and bool(_ID.match(text))
