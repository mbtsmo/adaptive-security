"""The report of an engagement: what was tested, what was found, and what was not tested.

`collect` gathers everything into one plain structure; the renderers turn it
into Markdown or a self-contained HTML page. The structure is also what the
local dashboard shows.

Two rules shape it:

  * A scan never completes a coverage domain. A domain is "checked in part"
    when a profile that informs it ran to completion, and the report names the
    profile so a reader can see how narrow that part is. Domains that no tool
    here touches are listed as needing a person.
  * Every word that came from a tool or from a target is data. It is escaped
    before it is written, so a hostile banner or header cannot add a link, an
    image or markup to the report.
"""

import base64
import hashlib
import html
import re
from pathlib import Path

from . import __version__, audit, engagement as engagement_module, findings as findings_module, jsonio
from . import registry as registry_module, runner, timeutil, workspace as workspace_module
from .errors import AsecError, InvalidEngagement

CHECKED, ATTEMPTED, AVAILABLE, MANUAL = "checked-in-part", "attempted", "not-run", "needs-a-person"
STATE_TEXT = {
    CHECKED: "Checked in part",
    ATTEMPTED: "Started, not completed",
    AVAILABLE: "Not run",
    MANUAL: "Needs a person",
}
FORMATS = ("md", "html")
_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
COMMIT_SHOWN = 12                           # characters of a commit id shown in a table; the run record has all of it


class ReportError(AsecError):
    """A report could not be built or written."""


def domain_names(root=None):
    """The coverage domains, in catalogue order, read from references/COVERAGE.md."""
    path = Path(root or registry_module.ROOT) / "references" / "COVERAGE.md"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ReportError(f"cannot read the coverage catalogue {path}: {error}") from None
    if "## Domain catalogue" not in text:
        raise ReportError(f"{path} has no 'Domain catalogue' section")
    section = text.split("## Domain catalogue", 1)[1].split("\n## ", 1)[0]
    names = [name for name in re.findall(r"^\| ([^|]+?) \|", section, re.MULTILINE)
             if name != "Domain" and not set(name) <= set("-: ")]
    if not names:
        raise ReportError(f"{path} lists no domains")
    return names


def _latest_runs(runs):
    """The newest run for each profile, target and set of options."""
    latest = {}
    for record in runs:                                    # newest first
        key = (record["profile"], record["target"], tuple(sorted((record.get("options") or {}).items())))
        latest.setdefault(key, record)
    return list(latest.values())


def _coverage(domains, tools, runs, findings):
    rows = []
    for domain in domains:
        profiles = [profile.id for profile in tools.profiles.values() if domain in profile.coverage_domains]
        completed, started = [], []
        for record in _latest_runs(runs):
            if record["profile"] not in profiles:
                continue
            entry = {"profile": record["profile"], "target": record["target"], "run": record["id"],
                     "finished": record["finished"], "status": record["status"],
                     "warnings": len(record.get("warnings") or [])}
            (completed if record["status"] == runner.COMPLETED else started).append(entry)
        if completed:
            state = CHECKED
        elif started:
            state = ATTEMPTED
        else:
            state = AVAILABLE if profiles else MANUAL
        open_findings = [item["id"] for item in findings
                         if item["status"] in findings_module.OPEN and domain in item["coverage_domains"]]
        rows.append({"domain": domain, "state": state, "profiles": profiles, "completed": completed,
                     "not_completed": started, "open_findings": open_findings})
    return rows


def collect(space, engagement_id, *, tools=None, now=None):
    """Everything a report says about one engagement, as plain data."""
    directory = space.existing_engagement_dir(engagement_id)
    _, engagement, problems, _ = engagement_module.read(directory)
    if engagement is None:
        raise InvalidEngagement(problems)
    tools = tools or registry_module.load()
    runs = runner.load_runs(directory)
    findings = sorted(findings_module.load(directory), key=findings_module.sort_key)
    check = audit.AuditLog(directory / audit.FILE_NAME).verify()
    authorization = engagement.authorization
    by_severity = {severity: 0 for severity in findings_module.SEVERITIES}
    by_status = {status: 0 for status in findings_module.STATUSES}
    for item in findings:
        by_status[item["status"]] += 1
        if item["status"] in findings_module.OPEN:
            by_severity[item["severity"]] += 1
    not_checked = [{"run": record["id"], "profile": record["profile"], "target": record["target"],
                    "text": warning}
                   for record in _latest_runs(runs) for warning in record.get("warnings") or []]
    return {
        "generated": timeutil.iso(now or timeutil.now_utc()),
        "toolkit": __version__,
        "engagement": {
            "id": engagement.id, "name": engagement.name, "kind": engagement.kind, "status": engagement.status,
            "timezone": engagement.timezone,
            "authorization": {"reference": authorization.reference, "authorized_by": authorization.authorized_by,
                              "signed_on": str(authorization.signed_on),
                              "valid_from": str(authorization.valid_from),
                              "valid_until": str(authorization.valid_until)},
            "scope": [{"id": entry.id, "type": entry.type, "value": entry.value,
                       "environment": entry.environment, "max_risk": entry.max_risk, "note": entry.note,
                       "completed": sorted({record["profile"] for record in runs
                                            if record.get("entry") == entry.id
                                            and record["status"] == runner.COMPLETED})}
                      for entry in engagement.scope],
            "exclusions": [{"type": item.type, "value": item.value, "reason": item.reason}
                           for item in engagement.exclusions],
        },
        "audit": {"ok": check.ok, "entries": check.count, "problems": list(check.problems)},
        "runs": [{"id": record["id"], "profile": record["profile"], "target": record["target"],
                  "status": record["status"], "detail": record.get("detail") or "",
                  "started": record["started"], "finished": record["finished"],
                  "tool": record["tool"], "pin": record["pin"], "risk": record["risk"],
                  "warnings": list(record.get("warnings") or []), "notes": list(record.get("notes") or []),
                  "commit": _commit(record),
                  "findings": len(record["findings"]["new"]) + len(record["findings"]["again"])}
                 for record in runs],
        "findings": findings,
        "counts": {"open_by_severity": by_severity, "by_status": by_status,
                   "open": sum(by_severity.values()), "runs": len(runs),
                   "runs_completed": sum(1 for record in runs if record["status"] == runner.COMPLETED)},
        "coverage": _coverage(domain_names(), tools, runs, findings),
        "not_checked": not_checked,
    }


# -- Markdown ----------------------------------------------------------------

_MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!|<>~])")


def count(number, noun, plural=None):
    return f"{number:,} {noun if number == 1 else plural or noun + 's'}"


def _commit(record):
    """The commit a run of code names, or None. A run record is a file, so what it holds is checked."""
    source = record.get("source")
    commit = source.get("commit") if isinstance(source, dict) else None
    return commit if isinstance(commit, str) and _COMMIT.match(commit) else None


def _at_commit(run, shape):
    """" at commit <the start of its id>" for a run that names one, with the id put into `shape`."""
    return " at commit " + shape.format(run["commit"][:COMMIT_SHOWN]) if run.get("commit") else ""


def md(value):
    """Untrusted text made inert in Markdown.

    Nothing in it can become markup, an image, embedded HTML or a link whose
    text hides where it leads. A bare address stays readable as text, and some
    viewers make such text clickable; it still shows exactly where it goes.
    Callers put a fixed label in front of it, so it never starts a line.
    """
    text = findings_module.clean("" if value is None else value, 2000)
    text = text.replace("&", "&amp;")
    return _MARKDOWN_SPECIAL.sub(r"\\\1", text)


def _md_table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines


def _open_first(findings, include_closed):
    shown = [item for item in findings if include_closed or item["status"] in (*findings_module.OPEN, "fixed")]
    return shown, len(findings) - len(shown)


def _detail_lines(detail):
    lines = []
    for key, value in (detail or {}).items():
        if value in (None, "", []):
            continue
        if isinstance(value, list):
            shown = "; ".join(md(item) for item in value[:10])
            if len(value) > 10:
                shown += f"; and {len(value) - 10} more"
        else:
            shown = md(value)
        lines.append(f"  - {md(key)}: {shown}")
    return lines


def markdown(data, *, include_closed=False):
    engagement, counts = data["engagement"], data["counts"]
    authorization = engagement["authorization"]
    severities = counts["open_by_severity"]
    lines = [
        f"# Security test report: {md(engagement['name'])}",
        "",
        f"Engagement `{engagement['id']}` ({engagement['kind']}, {engagement['status']}). "
        f"Generated {data['generated']} by asec {data['toolkit']}.",
        "",
        "> This report holds the names of systems and what was found on them. Keep it private.",
        "",
        "## Summary",
        "",
    ]
    if counts["open"]:
        parts = [f"{severities[name]} {name}" for name in findings_module.SEVERITIES if severities[name]]
        lines.append(f"{count(counts['open'], 'open finding')}: {', '.join(parts)}. "
                     f"Leads that nobody has confirmed yet: {counts['by_status']['lead']}.")
    else:
        lines.append("No open findings." if counts["runs_completed"] else
                     "No open findings, and no run has completed, so this says nothing about the systems yet.")
    checked = sum(1 for row in data["coverage"] if row["state"] == CHECKED)
    lines += [
        "",
        f"Runs made: {counts['runs']}; completed: {counts['runs_completed']}. "
        f"Tools checked part of {checked} of the {len(data['coverage'])} coverage domains. "
        "No scan completes a domain: a clean result covers only what the profile that produced it checks, "
        "and the rest of each domain needs the review described in COVERAGE.md.",
        "",
        "## Authorization and scope",
        "",
        f"- Authorized by {md(authorization['authorized_by'])}, reference {md(authorization['reference'])}, "
        f"signed {authorization['signed_on']}.",
        f"- Valid from {authorization['valid_from']} until {authorization['valid_until']} "
        f"({md(engagement['timezone'])}).",
        "",
        *_md_table(("Scope entry", "Type", "Value", "Environment", "Highest risk class", "Completed checks"),
                   [(md(entry["id"]), entry["type"], md(entry["value"]), entry["environment"] or "-",
                     entry["max_risk"] or "passive",
                     ", ".join(f"`{name}`" for name in entry["completed"]) or "none yet")
                    for entry in engagement["scope"]]),
    ]
    if engagement["exclusions"]:
        lines += ["", "Excluded from testing:", ""]
        lines += [f"- {item['type']} {md(item['value'])}: {md(item['reason'])}"
                  for item in engagement["exclusions"]]
    shown, hidden = _open_first(data["findings"], include_closed)
    lines += ["", "## Findings", ""]
    if not shown:
        lines.append("None to show.")
    else:
        lines += _md_table(("Finding", "Severity", "Status", "Title", "Where"),
                           [(item["id"], item["severity"], item["status"], md(item["title"]),
                             md(item["location"])) for item in shown])
    if hidden:
        lines += ["", f"Left out because they are verified, accepted or false positives: {hidden}. "
                      "Add --all to include them."]
    for item in shown:
        lines += ["", f"### {item['id']}: {md(item['title'])}", "",
                  f"- Severity {item['severity']}; status {item['status']} "
                  f"({findings_module.STATUS_MEANING[item['status']]}).",
                  f"- Where: {md(item['location'])}",
                  f"- Source: {md(item['tool'])}, rule {md(item['rule'])}, profile `{item['profile']}`.",
                  f"- First seen {item['first_seen']}, last seen {item['last_seen']}, "
                  f"seen in {count(item['seen_count'], 'run')}."]
        if item.get("absent_since"):
            lines.append(f"- Not reported by run {item['absent_since']['run']} on {item['absent_since']['at']}.")
        if item["description"]:
            lines.append(f"- What the tool reported: {md(item['description'])}")
        detail = _detail_lines(item.get("detail"))
        if detail:
            lines += ["- Detail:", *detail]
        if item.get("references"):
            lines.append("- References: " + ", ".join(md(link) for link in item["references"][:5]))
        for change in item.get("history") or []:
            lines.append(f"- {change['at']}: {md(change['by'])} changed {change['from']} to {change['to']}"
                         + (f". {md(change['note'])}" if change.get("note") else ""))
    lines += ["", "## Coverage", "",
              "Each row is one domain of COVERAGE.md. \"Checked in part\" means the named profiles ran to "
              "completion; it does not mean the domain is covered.", ""]
    rows = []
    for row in data["coverage"]:
        if row["completed"]:
            targets = {}
            for entry in row["completed"]:
                targets.setdefault(entry["profile"], set()).add(entry["target"])
            what = ", ".join(f"`{name}` ({count(len(found), 'target')})" for name, found in sorted(targets.items()))
        elif row["not_completed"]:
            what = ", ".join(sorted({f"`{entry['profile']}` ({entry['status']})"
                                     for entry in row["not_completed"]}))
        elif row["profiles"]:
            what = "available: " + ", ".join(f"`{name}`" for name in row["profiles"])
        else:
            what = "no tool here checks this"
        rows.append((md(row["domain"]), STATE_TEXT[row["state"]], what, len(row["open_findings"]) or "-"))
    lines += _md_table(("Domain", "State", "Profiles", "Open findings"), rows)
    if data["not_checked"]:
        lines += ["", "## What the latest runs could not check", ""]
        lines += [f"- `{item['profile']}` against {md(item['target'])}: {md(item['text'])}"
                  for item in data["not_checked"]]
    lines += ["", "## Runs", ""]
    if data["runs"]:
        lines += _md_table(("Run", "Profile", "Target", "Result", "Tool", "Findings", "Not checked"),
                           [(f"`{run['id']}`", f"`{run['profile']}`", md(run["target"]) + _at_commit(run, "`{}`"),
                             run["status"],
                             f"{md(run['tool'])} {md(run['pin'])}", run["findings"], len(run["warnings"]) or "-")
                            for run in data["runs"]])
    else:
        lines.append("No runs yet.")
    check = data["audit"]
    lines += ["", "## Audit log", "",
              f"{check['entries']} entries; the hash chain is intact." if check["ok"] else
              "The audit log is DAMAGED: " + "; ".join(md(problem) for problem in check["problems"])
              + ". Treat every record of this engagement with care until that is explained."]
    return "\n".join(lines) + "\n"


# -- writing -----------------------------------------------------------------

def default_path(space, engagement_id, generated, form):
    stamp = generated.replace("-", "").replace(":", "")
    return space.root / "reports" / engagement_id / f"{stamp}-report.{form}"


def write(space, path, text):
    """Write a report, refusing a place inside the public toolkit repository."""
    path = Path(path).expanduser()
    resolved = Path(str(path.parent.resolve())) / path.name
    toolkit = workspace_module.TOOLKIT_ROOT.resolve()
    if workspace_module._inside(resolved, toolkit):
        raise ReportError(f"{resolved} is inside the toolkit repository, which is public. "
                          "A report names systems and findings; write it somewhere private.")
    jsonio.private_dirs(resolved.parent)
    jsonio.write_text_atomic(resolved, text, mode=0o600)
    return resolved


def render(data, form, *, include_closed=False):
    if form == "md":
        return markdown(data, include_closed=include_closed)
    if form == "html":
        return page(data, include_closed=include_closed)
    raise ReportError(f"a report can be written as {' or '.join(FORMATS)}, not {form!r}")


# -- HTML ---------------------------------------------------------------------
#
# One file, no scripts, no images, no web fonts and no links. The page's own
# policy allows nothing but its one style block, named by hash, so even markup
# that slipped through could load nothing and run nothing.

WEB = Path(__file__).resolve().parent / "web"
SEVERITY_GLYPH = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}
STATUS_GLYPH = {"lead": "open", "confirmed": "open", "reopened": "open", "fixed": "closed",
                "verified": "good", "false-positive": "closed", "accepted": "closed"}
RUN_GLYPH = {runner.COMPLETED: "good", runner.INCOMPLETE: "warn", runner.FAILED: "bad", runner.STOPPED: "warn",
             runner.NOT_APPLICABLE: "none"}
COVERAGE_GLYPH = {CHECKED: "part", ATTEMPTED: "warn", AVAILABLE: "closed", MANUAL: "none"}
PAGE_STYLE = """
.report { max-width: 1000px; margin: 0 auto; padding: 36px 20px 72px; }
.report > header p { margin-top: 6px; }
.report section > h2 { margin-bottom: 14px; }
.finding h3 { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; }
.finding h3 .id { font-family: var(--mono); font-size: 13px; color: var(--ink-2); font-weight: 500; }
.finding .chips { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0 14px; }
.finding .history { margin-top: 12px; }
footer { color: var(--ink-2); font-size: 13px; border-top: 1px solid var(--line); padding-top: 16px; }
"""


def esc(value, limit=2000):
    """Untrusted text as inert HTML text or attribute value."""
    return html.escape(findings_module.clean("" if value is None else value, limit), quote=True)


def _chip(glyph, text):
    return f'<span class="chip"><span class="glyph g-{glyph}"></span>{esc(text)}</span>'


def _html_table(caption, header, rows, numeric=()):
    """`rows` hold cells that are already safe HTML, built here from escaped text."""
    def cells(tag, row):
        return "".join(f'<{tag}{" class=num" if index in numeric else ""}>{cell}</{tag}>'
                       for index, cell in enumerate(row))
    body = "".join(f"<tr>{cells('td', row)}</tr>" for row in rows)
    return (f'<div class="table-wrap"><table><caption class="visually-hidden">{esc(caption)}</caption>'
            f"<thead><tr>{cells('th scope=col', header)}</tr></thead><tbody>{body}</tbody></table></div>"
            ).replace("</th scope=col>", "</th>")


def _tile(label, value, glyph=None, hint=""):
    mark = f'<span class="glyph g-{glyph}"></span>' if glyph else ""
    return (f'<div class="tile"><div class="label">{mark}{esc(label)}</div>'
            f'<div class="value">{esc(value)}</div>'
            + (f'<div class="hint">{esc(hint)}</div>' if hint else "") + "</div>")


def _meter(part, whole, label):
    share = 0 if whole <= 0 else max(0.0, min(100.0, 100.0 * part / whole))
    return (f'<svg class="meter" role="img" aria-label="{esc(label)}" height="8" preserveAspectRatio="none">'
            f'<rect class="track" width="100%" height="8" rx="4"></rect>'
            f'<rect class="fill" width="{share:.2f}%" height="8" rx="4"></rect></svg>')


def _finding_html(item):
    facts = [("Where", esc(item["location"])),
             ("Source", f"{esc(item['tool'])}, rule <code>{esc(item['rule'])}</code>, "
                        f"profile <code>{esc(item['profile'])}</code>"),
             ("Seen", f"first {esc(item['first_seen'])}, last {esc(item['last_seen'])}, "
                      f"in {esc(count(item['seen_count'], 'run'))}")]
    if item.get("absent_since"):
        facts.append(("No longer reported", f"by run <code>{esc(item['absent_since']['run'])}</code> on "
                                            f"{esc(item['absent_since']['at'])}"))
    if item["description"]:
        facts.append(("What the tool reported", esc(item["description"])))
    for key, value in (item.get("detail") or {}).items():
        if value in (None, "", []):
            continue
        if isinstance(value, list):
            shown = "; ".join(esc(entry, 300) for entry in value[:10])
            if len(value) > 10:
                shown += f"; and {len(value) - 10} more"
        else:
            shown = esc(value, 500)
        facts.append((esc(key, 60), shown))
    if item.get("references"):
        facts.append(("References", "<br>".join(f"<span class=mono>{esc(link, 300)}</span>"
                                                for link in item["references"][:5])))
    history = "".join(
        f"<li>{esc(change['at'])}: {esc(change['by'])} changed {esc(change['from'])} to {esc(change['to'])}"
        + (f". {esc(change['note'])}" if change.get("note") else "") + "</li>"
        for change in item.get("history") or [])
    return (
        f'<article class="card finding"><h3><span>{esc(item["title"])}</span>'
        f'<span class="id">{esc(item["id"])}</span></h3><div class="chips">'
        + _chip(SEVERITY_GLYPH[item["severity"]], item["severity"])
        + _chip(STATUS_GLYPH[item["status"]], item["status"])
        + f'<span class="small muted">{esc(findings_module.STATUS_MEANING[item["status"]])}</span></div>'
        + '<dl class="facts">' + "".join(f"<dt>{name}</dt><dd>{value}</dd>" for name, value in facts) + "</dl>"
        + (f'<ul class="history small muted">{history}</ul>' if history else "") + "</article>")


def page(data, *, include_closed=False):
    """The report as one self-contained HTML file."""
    engagement, counts = data["engagement"], data["counts"]
    authorization, severities = engagement["authorization"], counts["open_by_severity"]
    coverage = data["coverage"]
    states = {state: sum(1 for row in coverage if row["state"] == state) for state in STATE_TEXT}
    shown, hidden = _open_first(data["findings"], include_closed)

    parts = [
        "<header><h1>Security test report: " + esc(engagement["name"]) + "</h1>"
        f'<p class="muted">Engagement <code>{esc(engagement["id"])}</code> ({esc(engagement["kind"])}, '
        f'{esc(engagement["status"])}). Generated {esc(data["generated"])} by asec {esc(data["toolkit"])}.</p>'
        "</header>",
        '<div class="callout"><strong>Keep this report private.</strong>'
        "It names systems and what was found on them.</div>",
    ]

    summary = ['<section class="stack"><h2>Summary</h2>',
               '<div class="hero"><span class="figure">' + esc(f"{counts['open']:,}") + "</span>"
               '<span class="caption">' + esc("open finding" if counts["open"] == 1 else "open findings")
               + f"; {esc(counts['by_status']['lead'])} not yet confirmed by a person</span></div>",
               '<div class="tiles">'
               + "".join(_tile(name, f"{severities[name]:,}", SEVERITY_GLYPH[name])
                         for name in findings_module.SEVERITIES) + "</div>"]
    if not counts["runs_completed"]:
        summary.append('<div class="callout warn"><strong>No run has completed.</strong>'
                       "So far this report says nothing about the systems.</div>")
    summary.append(f"<p>Runs made: {counts['runs']:,}; completed: {counts['runs_completed']:,}. "
                   "A clean result covers only what the profile that produced it checks.</p></section>")
    parts.append("".join(summary))

    scope_rows = [(esc(entry["id"]), esc(entry["type"]), f'<span class="mono">{esc(entry["value"])}</span>',
                   esc(entry["environment"] or "-"), esc(entry["max_risk"] or "passive"),
                   ", ".join(f"<code>{esc(name)}</code>" for name in entry["completed"]) or "none yet")
                  for entry in engagement["scope"]]
    section = ['<section class="stack"><h2>Authorization and scope</h2><dl class="facts">',
               f"<dt>Authorized by</dt><dd>{esc(authorization['authorized_by'])}</dd>",
               f"<dt>Reference</dt><dd>{esc(authorization['reference'])}</dd>",
               f"<dt>Signed</dt><dd>{esc(authorization['signed_on'])}</dd>",
               f"<dt>Valid</dt><dd>{esc(authorization['valid_from'])} until {esc(authorization['valid_until'])} "
               f"({esc(engagement['timezone'])})</dd></dl>",
               _html_table("Scope", ("Scope entry", "Type", "Value", "Environment", "Highest risk class",
                                     "Completed checks"), scope_rows)]
    if engagement["exclusions"]:
        section.append("<h3>Excluded from testing</h3><ul>" + "".join(
            f'<li>{esc(item["type"])} <span class="mono">{esc(item["value"])}</span>: {esc(item["reason"])}</li>'
            for item in engagement["exclusions"]) + "</ul>")
    parts.append("".join(section) + "</section>")

    section = ['<section class="stack"><h2>Findings</h2>']
    if shown:
        section.append(_html_table(
            "Findings", ("Finding", "Severity", "Status", "Title", "Where"),
            [(f'<span class="mono nowrap">{esc(item["id"])}</span>',
              _chip(SEVERITY_GLYPH[item["severity"]], item["severity"]),
              _chip(STATUS_GLYPH[item["status"]], item["status"]), esc(item["title"]), esc(item["location"]))
             for item in shown]))
    else:
        section.append("<p>None to show.</p>")
    if hidden:
        section.append(f'<p class="muted">Left out because they are verified, accepted or false positives: '
                       f"{hidden:,}.</p>")
    section += [_finding_html(item) for item in shown]
    parts.append("".join(section) + "</section>")

    rows = []
    for row in coverage:
        if row["completed"]:
            targets = {}
            for entry in row["completed"]:
                targets.setdefault(entry["profile"], set()).add(entry["target"])
            what = ", ".join(f"<code>{esc(name)}</code> ({esc(count(len(found), 'target'))})"
                             for name, found in sorted(targets.items()))
        elif row["not_completed"]:
            what = ", ".join(sorted({f"<code>{esc(entry['profile'])}</code> ({esc(entry['status'])})"
                                     for entry in row["not_completed"]}))
        elif row["profiles"]:
            what = "available: " + ", ".join(f"<code>{esc(name)}</code>" for name in row["profiles"])
        else:
            what = "no tool here checks this"
        rows.append((esc(row["domain"]), _chip(COVERAGE_GLYPH[row["state"]], STATE_TEXT[row["state"]]), what,
                     esc(len(row["open_findings"]) or "-")))
    checked = states[CHECKED]
    parts.append(
        '<section class="stack"><h2>Coverage</h2>'
        f"<p>Tools checked part of {checked} of the {len(coverage)} coverage domains. No scan completes a domain: "
        "the rest of each one needs the review described in COVERAGE.md.</p>"
        + _meter(checked, len(coverage), f"{checked} of {len(coverage)} domains checked in part")
        + '<div class="tiles">' + "".join(
            _tile(STATE_TEXT[state], f"{states[state]:,}", COVERAGE_GLYPH[state]) for state in STATE_TEXT)
        + "</div>" + _html_table("Coverage by domain", ("Domain", "State", "Profiles", "Open findings"), rows,
                                 numeric=(3,)) + "</section>")

    if data["not_checked"]:
        parts.append('<section class="stack"><h2>What the latest runs could not check</h2><ul>' + "".join(
            f'<li><code>{esc(item["profile"])}</code> against <span class="mono">{esc(item["target"])}</span>: '
            f'{esc(item["text"])}</li>' for item in data["not_checked"]) + "</ul></section>")

    section = ['<section class="stack"><h2>Runs</h2>']
    if data["runs"]:
        section.append(_html_table(
            "Runs", ("Run", "Profile", "Target", "Result", "Tool", "Findings", "Not checked"),
            [(f'<span class="mono">{esc(run["id"])}</span>', f"<code>{esc(run['profile'])}</code>",
              f'<span class="mono">{esc(run["target"])}</span>' + _at_commit(run, '<span class="mono">{}</span>'),
              _chip(RUN_GLYPH.get(run["status"], "none"), run["status"]),
              f"{esc(run['tool'])} {esc(run['pin'])}", esc(run["findings"]), esc(len(run["warnings"]) or "-"))
             for run in data["runs"]], numeric=(5, 6)))
    else:
        section.append("<p>No runs yet.</p>")
    parts.append("".join(section) + "</section>")

    check = data["audit"]
    if check["ok"]:
        audit_text = (f'<div class="callout good"><strong>The audit log is intact.</strong>'
                      f"{esc(count(check['entries'], 'entry', 'entries'))}; the hash chain was verified.</div>")
    else:
        audit_text = ('<div class="callout bad"><strong>The audit log is damaged.</strong>'
                      + "; ".join(esc(problem) for problem in check["problems"])
                      + ". Treat every record of this engagement with care until that is explained.</div>")
    parts.append(f'<section class="stack"><h2>Audit log</h2>{audit_text}</section>')
    parts.append(f"<footer>asec {esc(data['toolkit'])}. Text from tools and from the systems tested is shown "
                 "as plain text and is never a link.</footer>")

    style = (WEB / "base.css").read_text(encoding="utf-8") + PAGE_STYLE
    digest = base64.b64encode(hashlib.sha256(style.encode("utf-8")).digest()).decode("ascii")
    policy = f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    return ("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            f"<meta http-equiv=\"Content-Security-Policy\" content=\"{policy}\">\n"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            "<meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"robots\" content=\"noindex\">\n"
            f"<title>Security test report: {esc(engagement['name'], 120)}</title>\n"
            f"<style>{style}</style>\n</head>\n<body>\n<main class=\"report stack-lg\">\n"
            + "\n".join(parts) + "\n</main>\n</body>\n</html>\n")
