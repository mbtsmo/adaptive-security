#!/usr/bin/env python3
"""Validate the accepted-risks file and report which acceptances still count.

A finding the owner decided to live with is recorded in one committed file
(default security/accepted-risks.json):

  {"schema": 1, "risks": [
    {"finding": "L3", "summary": "what the finding is",
     "reason": "why it is accepted for now", "approver": "who decided",
     "created": "2026-12-01", "expires": "2027-02-15"}]}

Every field is required. An acceptance lasts at most 90 days from `created`,
then the finding counts as open again until someone renews it. If the file is
invalid in any way, nothing in it is accepted.

A change under review must not accept its own findings: pass --ref with the
base branch (for example origin/main) to read the file from there instead of
from the working tree.

Exit codes: 0 valid and nothing has expired; 1 valid, at least one acceptance
has expired; 2 the file is invalid or could not be read (nothing is accepted).
"""

import argparse
import datetime
import json
import subprocess
import sys
from pathlib import Path

DEFAULT_PATH = "security/accepted-risks.json"
FIELDS = ("finding", "summary", "reason", "approver", "created", "expires")
MAX_DAYS = 90


class RiskFileError(Exception):
    pass


def read_file(path, ref, repo):
    """Return the file's text, or None if it does not exist."""
    if ref is None:
        target = Path(repo) / path
        return target.read_text(encoding="utf-8") if target.is_file() else None
    exists = subprocess.run(["git", "-C", repo, "cat-file", "-e", f"{ref}:{path}"], capture_output=True, check=False)
    if exists.returncode != 0:
        known = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
                               capture_output=True, check=False)
        if known.returncode != 0:
            raise RiskFileError(f"{ref} is not a commit in {repo}")
        return None
    shown = subprocess.run(["git", "-C", repo, "show", f"{ref}:{path}"], capture_output=True, check=False)
    if shown.returncode != 0:
        raise RiskFileError(f"could not read {path} at {ref}")
    return shown.stdout.decode("utf-8")


def parse_date(value, label, errors):
    try:
        return datetime.date.fromisoformat(value)
    except (TypeError, ValueError):
        errors.append(f"{label} must be a date written as YYYY-MM-DD")
        return None


def validate(text):
    """Return the list of risk entries, or raise RiskFileError naming every problem."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise RiskFileError(f"not valid JSON: {exc}") from None
    if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(data.get("risks"), list) \
            or set(data) != {"schema", "risks"}:
        raise RiskFileError('must be {"schema": 1, "risks": [...]} with no other keys')
    errors, seen = [], set()
    for number, risk in enumerate(data["risks"], 1):
        label = f"entry {number}"
        if not isinstance(risk, dict):
            errors.append(f"{label} must be an object")
            continue
        if isinstance(risk.get("finding"), str) and risk["finding"].strip():
            label = f"entry {number} ({risk['finding']})"
        for field in FIELDS:
            if not isinstance(risk.get(field), str) or not risk[field].strip():
                errors.append(f"{label}: {field} is required")
        extra = sorted(set(risk) - set(FIELDS))
        if extra:
            errors.append(f"{label}: unknown field(s) {', '.join(extra)}")
        if risk.get("finding") in seen:
            errors.append(f"{label}: finding is listed more than once")
        seen.add(risk.get("finding"))
        created = parse_date(risk.get("created"), f"{label}: created", errors)
        expires = parse_date(risk.get("expires"), f"{label}: expires", errors)
        if created and expires:
            if expires <= created:
                errors.append(f"{label}: expires must be after created")
            elif (expires - created).days > MAX_DAYS:
                errors.append(f"{label}: expires is more than {MAX_DAYS} days after created")
    if errors:
        raise RiskFileError("; ".join(errors))
    return data["risks"]


def classify(risks, today):
    """Split entries into active, expired and not yet active."""
    result = {"active": [], "expired": [], "not_yet_active": []}
    for risk in risks:
        created = datetime.date.fromisoformat(risk["created"])
        expires = datetime.date.fromisoformat(risk["expires"])
        state = "not_yet_active" if today < created else "expired" if today > expires else "active"
        result[state].append({**risk, "days_left": (expires - today).days})
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("path", nargs="?", default=DEFAULT_PATH, help=f"file to check (default: {DEFAULT_PATH})")
    parser.add_argument("--repo", default=".", help="repository folder (default: current folder)")
    parser.add_argument("--ref", help="read the file from this git ref, such as origin/main")
    parser.add_argument("--today", help="date to evaluate against, YYYY-MM-DD (default: today, UTC)")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    args = parser.parse_args(argv)

    source = f"{args.path} at {args.ref}" if args.ref else args.path
    try:
        today = datetime.date.fromisoformat(args.today) if args.today \
            else datetime.datetime.now(datetime.timezone.utc).date()
        text = read_file(args.path, args.ref, args.repo)
        result = classify(validate(text), today) if text is not None else classify([], today)
    except (RiskFileError, OSError, ValueError) as exc:
        if args.json:
            print(json.dumps({"valid": False, "source": source, "error": str(exc), "active": []}, indent=2))
        print(f"error: {source}: {exc}. Nothing is accepted.", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"valid": True, "source": source, "file_present": text is not None, **result}, indent=2))
    else:
        if text is None:
            print(f"{source} does not exist: nothing is accepted.")
        for state, label in (("expired", "EXPIRED"), ("active", "ACTIVE"), ("not_yet_active", "NOT YET ACTIVE")):
            for risk in result[state]:
                when = f"expired {risk['expires']}" if state == "expired" \
                    else f"expires {risk['expires']} ({risk['days_left']} days)"
                print(f"{label}  {risk['finding']}  {when}  approved by {risk['approver']}: {risk['reason']}")
        print(f"{len(result['active'])} active, {len(result['expired'])} expired, "
              f"{len(result['not_yet_active'])} not yet active.")
    return 1 if result["expired"] else 0


if __name__ == "__main__":
    sys.exit(main())
