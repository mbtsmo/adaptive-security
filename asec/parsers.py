"""Turn each tool's own report into findings.

Every parser reads the file the tool wrote and returns (findings, warnings).
A finding is a dict with rule, title, severity, location, description, detail
and references. A warning is something the tool could not check: it means the
run is not a clean result for that part.

There is no Nmap parser, on purpose. See the licence note for nmap in
tools/registry.json.
"""

import json
import os
import re
from pathlib import Path

MAX_REPORT_BYTES = 64 * 1024 * 1024
MAX_FINDINGS = 5000


class ParseError(Exception):
    """A report was missing or was not in the form the tool is known to write."""


class NothingToCheck(Exception):
    """The tool ran, but the target held nothing of the kind it examines."""


def _read(path, *, required=True):
    path = Path(path)
    if not path.is_file():
        if required:
            raise ParseError(f"{path.name} was not written")
        return None
    if path.stat().st_size > MAX_REPORT_BYTES:
        raise ParseError(f"{path.name} is larger than {MAX_REPORT_BYTES // (1024 * 1024)} MB")
    return path.read_text(encoding="utf-8", errors="replace")


def _log(context, *, stdout=False):
    """What the tool wrote while it ran: its error stream, and its output stream too when its report is a file."""
    parts = []
    for item in context.invocations:
        parts.append(_read(context.out / f"stderr-{item['n']}.txt", required=False) or "")
        if stdout and item.get("stdout"):
            parts.append(_read(item["stdout"], required=False) or "")
    return "\n".join(parts)


def _named(names, limit=3):
    """`a, b, c and 4 more`: a list of names short enough for a warning."""
    names = sorted(set(names))
    return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")


def _json(path, *, required=True):
    text = _read(path, required=required)
    if text is None:
        return None
    if not text.strip():
        raise ParseError(f"{Path(path).name} is empty")
    try:
        return json.loads(text)
    except ValueError as error:
        raise ParseError(f"{Path(path).name} is not valid JSON ({error})") from None


def _text(value):
    return value if isinstance(value, str) else ("" if value is None else str(value))


def _list(value):
    if isinstance(value, list):
        return value
    return [] if value is None else [value]


def _service(context, address, port):
    """How a finding names a network service: by the host that was asked for, when there was one.

    A finding's identity includes this text. A host's address can change between
    runs, and a finding that moved with it must not look like a fixed one, so
    the address goes in the finding's detail instead.
    """
    host = getattr(context.target, "host", None)
    return f"{host}:{port}" if host else f"{address}:{port}"


def _inside(context, file):
    """A path a tool reported, relative to the scanned directory when it lies inside it.

    Tools run with the evidence directory as their working directory, so a
    relative path is relative to that. A finding's identity includes this path,
    so the same file must come out the same wherever the checkout happens to be.
    """
    if not file:
        return file
    path = os.path.normpath(file if os.path.isabs(file) else os.path.join(str(context.out), file))
    given = os.path.normpath(str(context.target.path))
    for root in (given, os.path.realpath(given)):
        if path == root:
            return "."
        if path.startswith(root + os.sep):
            return path[len(root) + 1:]
    return file


# -- Nuclei ------------------------------------------------------------------

_NUCLEI_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
                    "info": "info", "unknown": "info"}


def nuclei(context):
    text = _read(context.out / "nuclei.jsonl", required=False)
    findings, warnings = [], []
    if text is None:                                   # Nuclei writes the file only when something matched
        return findings, warnings
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError:
            warnings.append(f"line {number} of nuclei.jsonl could not be read")
            continue
        if not isinstance(item, dict):
            continue
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        template = _text(item.get("template-id")) or "unknown-template"
        matcher = _text(item.get("matcher-name"))
        where = _text(item.get("matched-at")) or _text(item.get("url")) or _text(item.get("host"))
        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        findings.append({
            "rule": template + (f":{matcher}" if matcher else ""),
            "title": _text(info.get("name")) or template,
            "severity": _NUCLEI_SEVERITY.get(_text(info.get("severity")).lower(), "info"),
            "location": where,
            "description": _text(info.get("description")),
            "detail": {
                "template": template,
                "matcher": matcher or None,
                "addresses": [_text(item.get("ip"))] if item.get("ip") else [],
                "type": _text(item.get("type")) or None,
                "tags": [_text(tag) for tag in _list(info.get("tags"))],
                "cve": [_text(cve) for cve in _list(classification.get("cve-id"))],
                "extracted": [_text(value) for value in _list(item.get("extracted-results"))][:5],
            },
            "references": [_text(link) for link in _list(info.get("reference"))],
        })
    return findings, warnings


# -- testssl.sh --------------------------------------------------------------

_TESTSSL_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
_TESTSSL_NOT_CHECKED = ("WARN", "FATAL")
# Said on every run on a machine without GOST engine support; it is about this machine, not the target.
_TESTSSL_ABOUT_THIS_MACHINE = ("engine_problem",)


def testssl(context):
    findings, warnings = [], []
    for invocation in context.invocations:
        report = context.out / f"testssl-{invocation['n']}.json"
        data = _json(report)
        if not isinstance(data, list):
            raise ParseError(f"{report.name} is not a testssl.sh report")
        for item in data:
            if not isinstance(item, dict):
                continue
            check = _text(item.get("id"))
            severity = _text(item.get("severity")).upper()
            address = _text(item.get("ip")).rsplit("/", 1)[-1] or _text(invocation.get("address"))
            service = _service(context, address, _text(item.get("port")) or invocation.get("port"))
            text = _text(item.get("finding"))
            if check in _TESTSSL_ABOUT_THIS_MACHINE:
                continue
            if severity in _TESTSSL_NOT_CHECKED:
                warnings.append(f"{service} ({address}) {check}: {text}"[:300])
            elif severity in _TESTSSL_SEVERITY:
                findings.append({
                    "rule": check,
                    "title": f"TLS: {check.replace('_', ' ')}",
                    "severity": _TESTSSL_SEVERITY[severity],
                    "location": service,
                    "description": text,
                    "detail": {"check": check, "addresses": [address] if address else [],
                               "cve": _text(item.get("cve")) or None,
                               "cwe": _text(item.get("cwe")) or None, "hint": _text(item.get("hint")) or None},
                })
    return findings, warnings


# -- ssh-audit ---------------------------------------------------------------

_SSH_KINDS = {"kex": "key exchange", "key": "host key", "enc": "cipher", "mac": "message authentication"}


def ssh_audit(context):
    findings, warnings = [], []
    for invocation in context.invocations:
        address = _text(invocation["address"])
        service = _service(context, address, invocation["port"])
        text = _read(invocation["stdout"])
        if not text.strip():
            warnings.append(f"{service} ({address}): ssh-audit wrote no report "
                            f"(exit code {invocation['exit_code']})")
            continue
        try:
            data = json.loads(text)
        except ValueError:
            raise ParseError(f"the ssh-audit report for {service} is not valid JSON") from None
        if not isinstance(data, dict):
            raise ParseError(f"the ssh-audit report for {service} is not an object")
        grouped = {"fail": [], "warn": []}
        for kind, label in _SSH_KINDS.items():
            for entry in _list(data.get(kind)):
                if not isinstance(entry, dict):
                    continue
                notes = entry.get("notes") if isinstance(entry.get("notes"), dict) else {}
                for level in grouped:
                    reasons = [_text(reason) for reason in _list(notes.get(level))]
                    if reasons:
                        grouped[level].append(f"{label} {_text(entry.get('algorithm'))}: {'; '.join(reasons)}")
        banner = data.get("banner") if isinstance(data.get("banner"), dict) else {}
        software = _text(banner.get("raw")) or None
        if grouped["fail"]:
            findings.append({
                "rule": "ssh-broken-algorithms", "severity": "medium", "location": service,
                "title": f"SSH server offers {len(grouped['fail'])} algorithms ssh-audit marks as failed",
                "description": "The server accepts algorithms that ssh-audit rates as broken or unsafe. "
                               "Remove them from the server configuration.",
                "detail": {"software": software, "addresses": [address], "algorithms": grouped["fail"]},
            })
        if grouped["warn"]:
            findings.append({
                "rule": "ssh-weak-algorithms", "severity": "low", "location": service,
                "title": f"SSH server offers {len(grouped['warn'])} algorithms ssh-audit warns about",
                "description": "The server accepts algorithms that ssh-audit rates as weak.",
                "detail": {"software": software, "addresses": [address], "algorithms": grouped["warn"]},
            })
        for cve in _list(data.get("cves")):
            if isinstance(cve, dict) and cve.get("name"):
                findings.append({
                    "rule": f"ssh-cve:{_text(cve.get('name'))}", "severity": "medium", "location": service,
                    "title": f"SSH software matches {_text(cve.get('name'))}",
                    "description": _text(cve.get("description")),
                    "detail": {"software": software, "addresses": [address], "cvss": cve.get("cvssv2")},
                })
    return findings, warnings


# -- Gitleaks ----------------------------------------------------------------

_GITLEAKS_COMMITS = re.compile(r"\b(\d+) commits scanned\.")
_GITLEAKS_BYTES = re.compile(r"\bscanned ~(\d+) bytes\b")
_GITLEAKS_TOO_LARGE = re.compile(r"\bWRN skipping file: too large\b.*?\bpath=(.+?)\s*$", re.MULTILINE)
_GITLEAKS_COMPLAINT = re.compile(r"^\S+ (?:WRN|ERR) (.+?)\s*$", re.MULTILINE)
# Said on every scan that finds something, so it is not news.
_GITLEAKS_ROUTINE = ("skipping file: too large", "leaks found:")


def gitleaks(context):
    # A scan of history is made in passes, each with a report of its own, named after --report-path.
    data = []
    for item in context.invocations or [{}]:
        argv = item.get("argv") or []
        named = argv[argv.index("--report-path") + 1] if "--report-path" in argv[:-1] else "gitleaks.json"
        report = context.out / os.path.basename(named)
        try:
            part = _json(report)
            if not isinstance(part, list):
                raise ParseError(f"{report.name} is not a Gitleaks report")
        except ParseError:
            if item.get("status", "completed") == "completed":
                raise
            continue                                    # the run already says that this pass did not finish
        data += part
    # An empty report does not say that anything was read. The proof is taken from the tool's log:
    # commits for a history scan, bytes for a scan of files. If a later version words its log
    # differently, a clean scan comes out as "not applicable" rather than as a false all-clear,
    # and the detector check fails.
    log = _log(context)
    history = any("git" in (item.get("argv") or [])[1:2] for item in context.invocations)
    read = sum(int(count) for count in (_GITLEAKS_COMMITS if history else _GITLEAKS_BYTES).findall(log))
    # What the tool left out or complained about is in its log only: the report does not mention it.
    warnings = []
    large = {_inside(context, path.strip('"')) for path in _GITLEAKS_TOO_LARGE.findall(log)}
    if large:
        warnings.append(f"Gitleaks skipped {len(large)} file{'' if len(large) == 1 else 's'} larger than its "
                        f"size limit, so {'it was' if len(large) == 1 else 'they were'} not searched: "
                        f"{_named(large)}")
    complaints = [text for text in _GITLEAKS_COMPLAINT.findall(log) if not text.startswith(_GITLEAKS_ROUTINE)]
    if complaints:
        more = f" (and {len(complaints) - 3} more lines in its log)" if len(complaints) > 3 else ""
        warnings.append("Gitleaks reported a problem, so the search may be partial: "
                        + "; ".join(complaints[:3]) + more)
    if not read and not data:
        why = "; " + warnings[0] if warnings else ""
        raise NothingToCheck(("Gitleaks did not report scanning any commit, so no history was searched"
                              if history else
                              "Gitleaks did not report reading anything, so nothing was searched") + why)
    findings = []
    for item in data:
        if not isinstance(item, dict):
            continue
        # Secret and Match are never read: a report made without --redact would hold the secret itself.
        file = _inside(context, _text(item.get("File")))
        commit = _text(item.get("Commit"))
        line = item.get("StartLine")
        location = f"{file}:{line}" + (f" (commit {commit[:12]})" if commit else "")
        # Git's listing of a change made while a merge conflict was settled has a line that Gitleaks
        # does not know, and the file's name then comes out with the listing's b/ still on it.
        settled = (" If the repository has no file of this name, read the name without its leading b/: "
                   "that is how it comes out for a change made while a merge conflict was being settled."
                   if history and file.startswith("b/") else "")
        findings.append({
            "rule": f"secret:{_text(item.get('RuleID'))}",
            "title": f"Secret in {file}: {_text(item.get('Description')) or _text(item.get('RuleID'))}",
            "severity": "high",
            "location": location,
            "description": "Gitleaks matched a credential pattern here. Treat it as exposed: its owner revokes "
                           "and replaces it first. Removing it from the file"
                           + (", or from history," if commit else "") + " does not make it safe again." + settled,
            "detail": {"rule": _text(item.get("RuleID")), "file": file, "line": line,
                       "commit": commit or None, "date": _text(item.get("Date")) or None,
                       "entropy": item.get("Entropy") if isinstance(item.get("Entropy"), (int, float)) else None},
        })
    return findings, warnings


# -- OSV-Scanner -------------------------------------------------------------

def _cvss_severity(score):
    try:
        number = float(score)
    except (TypeError, ValueError):
        return None
    if number >= 9:
        return "critical"
    if number >= 7:
        return "high"
    if number >= 4:
        return "medium"
    return "low" if number > 0 else None


_OSV_SCANNED = re.compile(r"^Scanned .+ file and found (\d+) packages?\s*$", re.MULTILINE)
_OSV_UNREADABLE = re.compile(r"^Error running \S+ extractor: (.+?)(?:: could not extract\b.*)?\s*$", re.MULTILINE)


def osv_scanner(context):
    data = _json(context.out / "osv.json")
    if not isinstance(data, dict) or not isinstance(data.get("results", []), list):
        raise ParseError("osv.json is not an OSV-Scanner report")
    findings, warnings = [], []
    root = str(context.target.path).rstrip("/") + "/"
    for result in data.get("results") or []:
        source = result.get("source") if isinstance(result.get("source"), dict) else {}
        lockfile = _text(source.get("path"))
        lockfile = lockfile[len(root):] if lockfile.startswith(root) else lockfile
        for entry in _list(result.get("packages")):
            package = entry.get("package") if isinstance(entry.get("package"), dict) else {}
            name, version = _text(package.get("name")), _text(package.get("version"))
            summaries = {_text(v.get("id")): v for v in _list(entry.get("vulnerabilities")) if isinstance(v, dict)}
            for group in _list(entry.get("groups")):
                if not isinstance(group, dict):
                    continue
                ids = [_text(value) for value in _list(group.get("ids"))]
                if not ids:
                    continue
                aliases = sorted({_text(alias) for value in ids
                                  for alias in _list(summaries.get(value, {}).get("aliases"))})
                first = summaries.get(ids[0], {})
                severity = _cvss_severity(group.get("max_severity"))
                findings.append({
                    "rule": f"vulnerable-dependency:{ids[0]}",
                    "title": f"{name} {version}: {_text(first.get('summary')) or ids[0]}",
                    "severity": severity or "medium",
                    "location": f"{lockfile} ({name} {version})",
                    "description": "This version has a published vulnerability. Upgrade to a fixed version."
                                   + ("" if severity else " OSV gives no score for it; it is listed as medium "
                                                          "until someone rates it."),
                    "detail": {"package": name, "version": version, "ecosystem": _text(package.get("ecosystem")),
                               "ids": ids, "aliases": aliases, "score": _text(group.get("max_severity")) or None},
                    "references": [f"https://osv.dev/vulnerability/{ids[0]}"],
                })
    # A clean report says nothing about what was read, so the proof that packages were checked is
    # taken from the tool's log. If a later version words it differently, a clean scan comes out as
    # "not applicable" rather than as a false all-clear, and the detector check fails.
    log = _log(context, stdout=True)
    packages = sum(int(count) for count in _OSV_SCANNED.findall(log))
    # A lockfile it cannot read is left out with a line in the log and nothing in the report.
    # It names the file from the top of the file system, without the leading slash.
    unreadable = {_inside(context, "/" + path.lstrip("/")) for path in _OSV_UNREADABLE.findall(log)}
    if unreadable:
        warnings.append(f"OSV-Scanner could not read {len(unreadable)} "
                        f"file{'' if len(unreadable) == 1 else 's'}, so the packages listed there were not "
                        f"checked: {_named(unreadable)}")
    if not packages and not findings:
        raise NothingToCheck("OSV-Scanner did not report reading any lockfile or manifest, so no package "
                             "was checked" + ("; " + warnings[-1] if unreadable else ""))
    return findings, warnings


# -- actionlint --------------------------------------------------------------

def actionlint(context):
    findings = []
    for invocation in context.invocations:
        text = _read(invocation["stdout"])
        try:
            data = json.loads(text) if text.strip() else []
        except ValueError:
            raise ParseError("the actionlint report is not valid JSON") from None
        if not isinstance(data, list):
            raise ParseError("the actionlint report is not a list")
        for item in data:
            if not isinstance(item, dict):
                continue
            file = _inside(context, _text(item.get("filepath")))
            message = _text(item.get("message"))
            untrusted = "untrusted" in message
            findings.append({
                "rule": f"actionlint:{_text(item.get('kind'))}",
                "title": ("Untrusted input used in a workflow script" if untrusted else
                          f"Workflow problem ({_text(item.get('kind'))})") + f" in {file}",
                "severity": "high" if untrusted else "low",
                "location": f"{file}:{item.get('line')}:{item.get('column')}",
                "description": message,
                "detail": {"kind": _text(item.get("kind")), "file": file, "line": item.get("line")},
            })
    return findings, []


# -- zizmor ------------------------------------------------------------------

_ZIZMOR_SEVERITY = {"high": "high", "medium": "medium", "low": "low", "informational": "info",
                    "unknown": "low"}
_ZIZMOR_AUDITED = re.compile(r"^.*\bINFO\b.*\bcompleted (.+?)\s*$", re.MULTILINE)


def zizmor(context):
    findings = []
    for invocation in context.invocations:
        text = _read(invocation["stdout"])
        try:
            data = json.loads(text) if text.strip() else []
        except ValueError:
            raise ParseError("the zizmor report is not valid JSON") from None
        if not isinstance(data, list):
            raise ParseError("the zizmor report is not a list")
        for item in data:
            if not isinstance(item, dict):
                continue
            determinations = item.get("determinations") if isinstance(item.get("determinations"), dict) else {}
            place, snippet = "", ""
            for location in _list(item.get("locations")):
                try:
                    key = location["symbolic"]["key"]
                    local = key.get("Local") or {}
                    path = _inside(context, _text(local.get("given_path") or local.get("verbatim_path")))
                    start = location["concrete"]["location"]["start_point"]
                    place = f"{path}:{int(start['row']) + 1}"
                    snippet = _text(location["symbolic"].get("annotation"))
                    break
                except (KeyError, TypeError, ValueError):
                    continue
            ident = _text(item.get("ident"))
            findings.append({
                "rule": f"zizmor:{ident}",
                "title": f"Workflow weakness: {_text(item.get('desc')) or ident}",
                "severity": _ZIZMOR_SEVERITY.get(_text(determinations.get("severity")).lower(), "low"),
                "location": place or "workflow",
                "description": snippet or _text(item.get("desc")),
                "detail": {"audit": ident, "confidence": _text(determinations.get("confidence")) or None},
                "references": [_text(item.get("url"))],
            })
    # zizmor passes over a file it cannot read as what its name says it is, with a line in its log
    # and nothing in its report. It also logs each file it finished, so the files the runner handed
    # it are checked off against that list. If a later version words its log differently, every
    # file comes out as unconfirmed rather than as audited, and the detector check fails.
    given = {os.path.normpath(argument) for invocation in context.invocations
             for argument in (invocation.get("argv") or [])[1:]
             if os.path.isabs(argument) and _inside(context, argument) != argument}
    audited = {os.path.normpath(path) for path in _ZIZMOR_AUDITED.findall(_log(context))}
    missed = {_inside(context, path) for path in given - audited}
    warnings = []
    if given and not given & audited:
        if not findings:
            raise NothingToCheck("zizmor did not report auditing any of the files it was given, so nothing "
                                 "was checked")
        warnings.append("zizmor did not say which files it audited, so it is not confirmed that it read all "
                        f"{len(given)} it was given")
    elif missed:
        warnings.append(f"zizmor could not read {len(missed)} of the {len(given)} files it was given, so "
                        f"{'it was' if len(missed) == 1 else 'they were'} not audited: {_named(missed)}")
    return findings, warnings


def merge(findings):
    """One finding for each rule and place; the addresses it was seen at are collected."""
    merged = {}
    for item in findings:
        key = (item.get("rule"), item.get("location"))
        first = merged.setdefault(key, item)
        if first is not item:
            seen = first.setdefault("detail", {}).setdefault("addresses", [])
            seen += [address for address in (item.get("detail") or {}).get("addresses", []) if address not in seen]
    return list(merged.values())


PARSERS = {
    "nuclei": nuclei,
    "testssl": testssl,
    "ssh-audit": ssh_audit,
    "gitleaks": gitleaks,
    "osv-scanner": osv_scanner,
    "actionlint": actionlint,
    "zizmor": zizmor,
}


def parse(name, context):
    """Findings and warnings from the reports of one run."""
    findings, warnings = PARSERS[name](context)
    findings = merge(findings)
    if len(findings) > MAX_FINDINGS:
        warnings.append(f"the tool reported {len(findings):,} items; only the first {MAX_FINDINGS:,} are kept")
        findings = findings[:MAX_FINDINGS]
    return findings, warnings
