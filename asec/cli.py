"""The command line. Each command prints plain text and returns an exit code.

Exit codes: 0 done, 1 error, 2 wrong usage, 3 refused by the scope guard,
4 blocked (something needed is missing, so the result is not a pass).
"""

import argparse
import contextlib
import json
import signal
import sys

from . import (__version__, audit, catalogue, detectors, engagement as engagement_module,
               findings as findings_module,
               guard, install as installer, lifecycle, registry, report, runner, watch, workspace)
from .errors import AsecError, InvalidEngagement

OK, ERROR, USAGE, REFUSED, BLOCKED = 0, 1, 2, 3, 4


def _out(text=""):
    print(text)


def _count(number, noun, plural=None):
    """'1 file', '3 files': the number with the right form of the noun."""
    return f"{number:,} {noun if number == 1 else plural or noun + 's'}"


def _workspace(args):
    return workspace.find(getattr(args, "workspace", None))


def _table(rows, header):
    widths = [max(len(str(row[index])) for row in [header, *rows]) for index in range(len(header))]

    def line(cells):
        return "  ".join(str(cell).ljust(width) for cell, width in zip(cells, widths, strict=True)).rstrip()

    return "\n".join([line(header), "  ".join("-" * width for width in widths), *map(line, rows)])


# -- workspace ---------------------------------------------------------------

def cmd_init(args):
    space, notes = workspace.init(args.directory)
    _out(f"Workspace: {space.root}")
    for note in notes:
        _out(f"Note: {note}")
    return OK


# -- engagements -------------------------------------------------------------

def _state(directory, engagement):
    """The status as the guard sees it, which can differ from what the file says."""
    if engagement is None:
        return "invalid"
    try:
        problem = guard.activation(audit.AuditLog(directory / audit.FILE_NAME), engagement)
    except AsecError:
        return f"{engagement.status} (audit log damaged)"
    if engagement.status == "active" and problem:
        return "active in the file, but not usable"
    return engagement.status


def cmd_engagement_new(args):
    space = _workspace(args)
    directory = lifecycle.create(space, args.id, args.kind, args.name)
    _out(f"Draft written: {directory / engagement_module.FILE_NAME}")
    _out("Fill it in, then check it with:  asec engagement validate " + args.id)
    return OK


def cmd_engagement_list(args):
    space = _workspace(args)
    rows = []
    for engagement_id in space.engagement_ids():
        directory = space.engagement_dir(engagement_id)
        try:
            raw, engagement, _, _ = engagement_module.read(directory)
        except AsecError:
            rows.append((engagement_id, "unreadable", "", "", ""))
            continue
        auth = raw.get("authorization", {}) if isinstance(raw, dict) else {}
        rows.append((engagement_id, _state(directory, engagement), raw.get("kind", ""),
                     auth.get("valid_until", ""), raw.get("name", "")))
    if not rows:
        _out("No engagements yet. Start one with:  asec engagement new <id> --kind client --name \"...\"")
        return OK
    _out(_table(rows, ("id", "state", "kind", "valid until", "name")))
    return OK


def _print_problems(problems, warnings):
    for problem in problems:
        _out(f"  problem: {problem}")
    for warning in warnings:
        _out(f"  warning: {warning}")


def cmd_engagement_validate(args):
    space = _workspace(args)
    directory = space.existing_engagement_dir(args.id)
    _, engagement, problems, warnings = engagement_module.read(directory)
    if engagement is None:
        _out(f"{args.id}: {_count(len(problems), 'problem')} to fix")
        _print_problems(problems, warnings)
        return ERROR
    problem = engagement_module.document_problem(engagement)
    if problem:
        _out(f"{args.id}: {problem}")
        return ERROR
    _out(f"{args.id}: the file is valid")
    _print_problems([], warnings)
    return OK


def cmd_engagement_show(args):
    space = _workspace(args)
    directory = space.existing_engagement_dir(args.id)
    _, engagement, problems, warnings = engagement_module.read(directory)
    if engagement is None:
        _out(f"{args.id}: the file has problems")
        _print_problems(problems, warnings)
        return ERROR
    auth = engagement.authorization
    _out(f"{engagement.name}  [{engagement.id}]")
    _out(f"  kind           {engagement.kind}")
    _out(f"  state          {_state(directory, engagement)}")
    _out(f"  authorized by  {auth.authorized_by}")
    _out(f"  reference      {auth.reference}")
    _out(f"  valid          {auth.valid_from} to {auth.valid_until} ({engagement.timezone})")
    if engagement.windows:
        for window in engagement.windows:
            start = f"{window.start // 60:02d}:{window.start % 60:02d}"
            end = f"{window.end // 60:02d}:{window.end % 60:02d}"
            _out(f"  testing hours  {' '.join(window.days)}  {start} to {end}")
    else:
        _out("  testing hours  any time inside the dates")
    limits = engagement.limits
    _out(f"  limits         {limits.requests_per_second:g} a second, "
         f"{_count(limits.max_requests_per_run, 'request')} a run, {limits.concurrency} at a time")
    _out()
    rows = [(entry.id, entry.type, entry.value, entry.environment or "-", entry.max_risk or "-")
            for entry in engagement.scope]
    _out(_table(rows, ("scope", "type", "value", "environment", "highest risk")))
    if engagement.exclusions:
        _out()
        _out(_table([(item.type, item.value, item.reason) for item in engagement.exclusions],
                    ("excluded", "value", "reason")))
    stops = guard.stop_files(directory, space.root)
    if stops:
        _out()
        _out(f"STOP file present: {', '.join(map(str, stops))}")
    _print_problems([], warnings)
    return OK


def cmd_engagement_activate(args):
    space = _workspace(args)
    directory = space.existing_engagement_dir(args.id)
    entry = lifecycle.activate(directory, confirm=args.confirm, attested_by=args.attested_by)
    data = entry["data"]
    _out(f"{args.id} is active.")
    _out(f"  {data['attested_by']} confirmed written authorization {data['authorization']['reference']!r}")
    _out(f"  valid {data['authorization']['valid_from']} to {data['authorization']['valid_until']}")
    _out(f"  {_count(len(data['scope']), 'scope entry', 'scope entries')}, "
         f"{_count(len(data['exclusions']), 'exclusion')}")
    for warning in data["warnings"]:
        _out(f"  warning: {warning}")
    _out(f"  audit entry {entry['seq']}, hash {entry['hash'][:16]}")
    return OK


def cmd_engagement_suspend(args):
    lifecycle.suspend(_workspace(args).existing_engagement_dir(args.id), args.reason)
    _out(f"{args.id} is suspended. Activate it again when testing may go on.")
    return OK


def cmd_engagement_close(args):
    lifecycle.close(_workspace(args).existing_engagement_dir(args.id), args.reason)
    _out(f"{args.id} is closed.")
    return OK


def cmd_stop(args):
    lifecycle.stop(_workspace(args).existing_engagement_dir(args.id), args.reason or "stopped")
    _out(f"STOP file written. Nothing runs for {args.id} until:  asec resume {args.id} --reason \"...\"")
    return OK


def cmd_resume(args):
    lifecycle.resume(_workspace(args).existing_engagement_dir(args.id), args.reason)
    _out(f"STOP file removed for {args.id}.")
    return OK


# -- scope -------------------------------------------------------------------

def print_decision(decision):
    if decision.allowed:
        _out(f"ALLOWED  {decision.profile} against {decision.target}")
        _out(f"  scope entry  {decision.entry} ({decision.environment or 'local directory'})")
        if decision.addresses and decision.addresses != [decision.target]:
            _out(f"  addresses    {', '.join(decision.addresses)}")
        if decision.exclude:
            _out(f"  must skip    {', '.join(decision.exclude)}")
        if decision.rate is not None:
            _out(f"  rate         {decision.rate:g} a second, at most {decision.max_requests:,} requests")
        _out(f"  time limit   {decision.time_limit} seconds")
    else:
        _out(f"REFUSED  {decision.profile} against {decision.target or decision.requested}")
        for reason in decision.reasons:
            _out(f"  - {reason}")
    for note in decision.notes:
        _out(f"  note: {note}")


def cmd_scope_check(args):
    space = _workspace(args)
    directory = space.existing_engagement_dir(args.id)
    tools = registry.load()
    profile = tools.profile(args.profile)
    decision = guard.authorize(directory, profile, args.target, tool_status=tools.status_of(profile),
                               workspace_root=space.root, dry_run=True, rate=args.rate)
    print_decision(decision)
    return OK if decision.allowed else REFUSED


# -- runs --------------------------------------------------------------------

def _options(pairs):
    options = {}
    for pair in pairs or []:
        name, equals, value = pair.partition("=")
        if not equals or not name:
            raise AsecError(f"write an option as name=value, not {pair!r}")
        options[name] = value
    return options


def _finding_line(item):
    return f"  {item['id']}  {item['severity']:<8} {item['status']:<14} {item['title']}"


def cmd_run(args):
    space = _workspace(args)
    result = runner.run(space, args.id, args.profile, args.target, rate=args.rate,
                        options=_options(args.option), prefix=_prefix(args))
    if result.decision is not None:
        print_decision(result.decision)
    if result.status == runner.REFUSED:
        if result.decision is None or result.decision.allowed:
            _out(f"REFUSED  {result.detail}")
        return REFUSED
    if result.status == runner.BLOCKED:
        _out(f"BLOCKED  {result.detail}")
        _out("Nothing was run. A blocked run is not a pass.")
        return BLOCKED
    record = result.record
    _out()
    _out(f"{result.status.upper()}  run {result.run_id}")
    if result.detail:
        _out(f"  {result.detail}")
    for warning in result.warnings:
        _out(f"  not checked: {warning}")
    for note in result.notes:
        _out(f"  note: {note}")
    _out(f"  evidence     {space.root / record['evidence_dir']} ({_count(len(record['evidence']), 'file')})")
    stored = {item["id"]: item for item in findings_module.load(space.existing_engagement_dir(args.id))}
    if result.new:
        _out(f"  new findings ({len(result.new)}):")
        for item in sorted((stored[key] for key in result.new), key=findings_module.sort_key):
            _out("  " + _finding_line(item))
    if result.again:
        _out(f"  seen again: {report.count(len(result.again), 'finding')}")
    if not result.new and not result.again:
        if result.status == runner.COMPLETED:
            _out("  no findings. This covers only what the profile checks; see: asec profiles show "
                 + args.profile)
        elif result.status == runner.NOT_APPLICABLE:
            _out("  nothing was checked, so this is not a clean result")
        else:
            _out("  no findings so far, but the run did not complete, so this is not a clean result")
    if result.status == runner.COMPLETED:
        return OK
    return OK if result.status == runner.NOT_APPLICABLE else ERROR


def cmd_runs_list(args):
    directory = _workspace(args).existing_engagement_dir(args.id)
    records = runner.load_runs(directory)[: args.limit]
    if not records:
        _out("No runs yet.")
        return OK
    rows = [(record["id"], record["status"], record["target"],
             len(record["findings"]["new"]) + len(record["findings"]["again"]),
             len(record["warnings"])) for record in records]
    _out(_table(rows, ("run", "status", "target", "findings", "not checked")))
    return OK


def cmd_runs_show(args):
    space = _workspace(args)
    directory = space.existing_engagement_dir(args.id)
    matches = [record for record in runner.load_runs(directory) if record["id"].startswith(args.run_id)]
    if len(matches) != 1:
        raise AsecError(f"{args.run_id!r} matches {len(matches)} runs; see: asec runs list {args.id}")
    record = matches[0]
    _out(f"{record['id']}  {record['status']}")
    _out(f"  profile   {record['profile']} ({record['risk']}) with {record['tool']} {record['pin']}")
    _out(f"  target    {record['target']}  [{record['entry']}, {record['environment'] or 'local directory'}]")
    source = record.get("source")
    if isinstance(source, dict) and source.get("commit"):
        _out(f"  source    commit {source['commit']}"
             + (f" ({source['ref']})" if source.get("ref") else " (no branch checked out)")
             + " when the run began; files changed since that commit were scanned as they were")
    _out(f"  when      {record['started']} to {record['finished']}, by {record['actor']}")
    if record["detail"]:
        _out(f"  detail    {record['detail']}")
    for warning in record["warnings"]:
        _out(f"  not checked: {warning}")
    for note in record.get("notes", []):
        _out(f"  note: {note}")
    for invocation in record["invocations"]:
        _out(f"  command {invocation['n']}: exit {invocation['exit_code']} after {invocation['seconds']} s"
             + (f", ended early ({invocation['ended']})" if invocation["ended"] else ""))
        _out("    " + " ".join(invocation["argv"]))
    _out(f"  evidence  {space.root / record['evidence_dir']}")
    for item in record["evidence"]:
        _out(f"    {item['sha256'][:16]}  {item['bytes']:>10,}  {item['file']}")
    return OK


# -- findings ----------------------------------------------------------------

def cmd_findings_list(args):
    directory = _workspace(args).existing_engagement_dir(args.id)
    items = findings_module.load(directory)
    shown = [item for item in items
             if (args.all or item["status"] in findings_module.OPEN)
             and (not args.severity or item["severity"] in args.severity)]
    counts = findings_module.summary(items)
    _out("Open: " + ", ".join(f"{counts[severity]} {severity}" for severity in findings_module.SEVERITIES))
    for item in sorted(shown, key=findings_module.sort_key):
        _out(_finding_line(item))
        _out(f"      {item['location']}")
    if not shown:
        _out("  nothing to show" + ("" if args.all else " (closed findings are listed with --all)"))
    return OK


def cmd_findings_show(args):
    directory = _workspace(args).existing_engagement_dir(args.id)
    item = findings_module.get(directory, args.finding)
    _out(f"{item['id']}  {item['severity']}  {item['status']}: {findings_module.STATUS_MEANING[item['status']]}")
    _out(f"  {item['title']}")
    _out(f"  where      {item['location']}")
    _out(f"  found by   {item['profile']} ({item['tool']}) against {item['target']}")
    _out(f"  seen       {item['seen_count']} times, first {item['first_seen']}, last {item['last_seen']}")
    if item["absent_since"]:
        _out(f"  not found by run {item['absent_since']['run']} ({item['absent_since']['at']})")
    if item["description"]:
        _out(f"  {item['description']}")
    for key, value in item["detail"].items():
        if value in (None, [], ""):
            continue
        if isinstance(value, list):
            _out(f"  {key}:")
            for entry in value:
                _out(f"    - {entry}")
        else:
            _out(f"  {key}: {value}")
    for link in item["references"]:
        _out(f"  see {link}")
    _out(f"  covers     {', '.join(item['coverage_domains'])}")
    for change in item["history"]:
        _out(f"  {change['at']}  {change['from']} -> {change['to']} by {change['by']}"
             + (f": {change['note']}" if change["note"] else ""))
    return OK


def cmd_findings_set(args):
    directory = _workspace(args).existing_engagement_dir(args.id)
    item = findings_module.set_status(directory, args.finding, args.status, note=args.note or "")
    _out(f"{item['id']} is now {item['status']}: {findings_module.STATUS_MEANING[item['status']]}")
    return OK


# -- audit -------------------------------------------------------------------

def cmd_report(args):
    space = _workspace(args)
    data = report.collect(space, args.id)
    text = report.render(data, args.format, include_closed=args.all)
    if args.stdout:
        sys.stdout.write(text)
        return OK
    path = report.write(space, args.output or report.default_path(space, args.id, data["generated"], args.format),
                        text)
    _out(f"Wrote {path}")
    _out("It names systems and what was found on them. Keep it private.")
    return OK


def cmd_audit_verify(args):
    directory = _workspace(args).existing_engagement_dir(args.id)
    check = audit.AuditLog(directory / audit.FILE_NAME).verify()
    if check.ok:
        _out(f"{args.id}: {_count(check.count, 'entry', 'entries')}, chain intact")
        _out(f"  head {check.head}")
        _out("  Keep this head hash somewhere else to be able to show later that nothing was cut off.")
        return OK
    _out(f"{args.id}: the audit log is DAMAGED after entry {check.count}")
    for problem in check.problems:
        _out(f"  - {problem}")
    return ERROR


def cmd_audit_show(args):
    directory = _workspace(args).existing_engagement_dir(args.id)
    entries = audit.AuditLog(directory / audit.FILE_NAME).entries()
    for entry in entries[-args.last:] if args.last else entries:
        data = entry["data"]
        detail = data.get("requested") or data.get("reason") or data.get("attested_by") or ""
        _out(f"{entry['seq']:>5}  {entry['ts']}  {entry['event']:<22} {entry['actor']}  {detail}")
    return OK


# -- tools and profiles ------------------------------------------------------

def _prefix(args):
    return installer.default_prefix() if not getattr(args, "tools_dir", None) else \
        installer.Path(args.tools_dir).expanduser().resolve()


def cmd_tools_list(args):
    tools = registry.load()
    prefix = _prefix(args)
    rows = []
    for tool in tools.tools.values():
        if tool.status != "adopted":
            state = "not adopted"
        elif tool.runs_in != "session":
            state = {"github-actions": "runs in GitHub Actions", "owner-vm": "runs on the owner's machine"}[
                tool.runs_in]
        else:
            state = "ready" if not installer.verify(prefix, tool) else "needs install"
        rows.append((tool.id, tool.status, tool.pin or "-", tool.licence.get("spdx") or "to verify", state))
    _out(_table(rows, ("tool", "status", "pin", "licence", "here")))
    _out()
    _out(f"Tools directory: {prefix}")
    return OK


def cmd_tools_install(args):
    tools = registry.load()
    prefix = _prefix(args)
    _out(f"Installing into {prefix}")

    def report(result):
        _out(f"  {result.tool:<18} {result.status:<10} {result.detail}")

    results = installer.install(tools, prefix, args.tool or None, system_packages=args.system_packages,
                                report=report)
    if any(result.status == installer.FAILED for result in results):
        return ERROR
    if any(result.status == installer.BLOCKED for result in results):
        _out("Some tools are blocked. A blocked tool is not installed; nothing that needs it will run.")
        return BLOCKED
    return OK


def cmd_tools_verify(args):
    tools = registry.load()
    prefix = _prefix(args)
    bad = 0
    for tool in tools.install_order(args.tool or None):
        if tool.runs_in != "session":
            continue
        problems = installer.verify(prefix, tool)
        _out(f"  {tool.id:<18} {'ok' if not problems else 'NOT OK'}")
        for problem in problems:
            _out(f"      {problem}")
        bad += bool(problems)
    return ERROR if bad else OK


def cmd_tools_check(args):
    tools = registry.load()
    prefix = _prefix(args)
    _out(f"Checking detectors with the tools in {prefix}")
    _out("Fixtures run on this machine only; nothing is sent to any other system"
         + (", except package names to api.osv.dev for the OSV-Scanner check." if not args.tool
            or "osv-scanner" in args.tool else "."))

    def report(check):
        _out(f"  {check.status:<8} {check.tool:<12} {check.name}" + (f": {check.detail}" if check.detail else ""))

    checks = detectors.check(tools, prefix, args.tool or None, quick=args.quick, report=report)
    counts = {status: sum(1 for check in checks if check.status == status)
              for status in (detectors.PASS, detectors.FAIL, detectors.BLOCKED)}
    _out(f"{counts[detectors.PASS]} passed, {counts[detectors.FAIL]} failed, {counts[detectors.BLOCKED]} blocked")
    if counts[detectors.FAIL]:
        _out("A failed check means a clean scan from that tool cannot be trusted. Do not use it until this passes.")
        return ERROR
    if counts[detectors.BLOCKED]:
        _out("A blocked check is not a pass: that tool has not been shown to work on this machine.")
        return BLOCKED
    return OK


def cmd_tools_outdated(args):
    tools = registry.load()
    unknown = sorted((set(args.tool) | set(args.skip)) - set(tools.tools))
    if unknown:
        raise AsecError(f"the registry has no tool named {', '.join(unknown)}; see: asec tools list")
    rows = watch.outdated(tools, args.tool or None, skip=args.skip)
    if args.json:
        _out(json.dumps({"fingerprint": watch.fingerprint(rows), "rows": rows,
                         "report": watch.report(rows) if watch.fingerprint(rows) else ""}, indent=2))
        return OK
    _out(_table([(row["tool"], row["pinned"] or "-", row["latest"] or "-", row["state"], row["note"])
                 for row in rows], ("tool", "pinned", "latest", "state", "note")))
    if any(row["state"] == watch.NEWER for row in rows):
        _out()
        _out("Nothing was changed. To adopt a newer release, follow references/TOOL-INTAKE.md.")
    return OK


def cmd_tools_doc(args):
    tools = registry.load()
    text = catalogue.markdown(tools)
    if not args.write:
        sys.stdout.write(text)
        return OK
    path = tools.path.parent.parent / catalogue.FILE
    path.write_text(text, encoding="utf-8")
    _out(f"Wrote {path}")
    return OK


def cmd_profiles_list(args):
    tools = registry.load()
    rows = [(profile.id, profile.risk, profile.layer, " ".join(profile.target_kinds),
             tools.tools[profile.tool].name, profile.title) for profile in tools.profiles.values()]
    _out(_table(rows, ("profile", "risk", "layer", "takes", "tool", "what it does")))
    _out()
    for risk in engagement_module.RISKS:
        _out(f"  {risk:<8} {engagement_module.RISK_MEANING[risk]}")
    return OK


def cmd_profiles_show(args):
    tools = registry.load()
    profile = tools.profile(args.profile)
    tool = tools.tools[profile.tool]
    _out(f"{profile.title}  [{profile.id}]")
    _out(f"  {profile.description}")
    _out(f"  risk      {profile.risk}: {engagement_module.RISK_MEANING[profile.risk]}")
    _out(f"  layer     {profile.layer}; takes {', '.join(profile.target_kinds)} targets")
    _out(f"  tool      {tool.name} {tool.pin} ({tool.licence.get('spdx') or 'licence to verify'})")
    _out(f"  requests  {catalogue.requests_text(profile)}")
    if profile.external_services:
        _out(f"  sends data to {', '.join(profile.external_services)}; the engagement must approve it")
    if profile.argv:
        _out("  command   " + " ".join(profile.argv))
    for name, text in profile.options.items():
        _out(f"  option    {name}: {text}")
    if profile.notes:
        _out(f"  note      {profile.notes}")
    _out(f"  covers    {', '.join(profile.coverage_domains)}")
    return OK


def cmd_gui(args):
    from . import gui                       # only this command needs the web server
    return gui.serve(_workspace(args), port=args.port, prefix=_prefix(args), open_browser=args.open, out=_out)


# -- parser ------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="asec",
        description="Run pinned security tools against targets you are authorized to test.",
        epilog="Every run goes through the scope guard and is written to the engagement's audit log.")
    parser.add_argument("--version", action="version", version=f"asec {__version__}")
    parser.add_argument("--workspace", metavar="DIR",
                        help="the private workspace (default: $ASEC_WORKSPACE, or the one holding "
                             "the current directory)")
    commands = parser.add_subparsers(dest="command", metavar="command")

    sub = commands.add_parser("init", help="create a private workspace")
    sub.add_argument("directory")
    sub.set_defaults(run=cmd_init)

    group = commands.add_parser("engagement", help="create, check and activate engagements")
    actions = group.add_subparsers(dest="action", metavar="action", required=True)
    sub = actions.add_parser("new", help="write a draft to fill in")
    sub.add_argument("id")
    sub.add_argument("--kind", choices=engagement_module.KINDS, required=True)
    sub.add_argument("--name", required=True)
    sub.set_defaults(run=cmd_engagement_new)
    sub = actions.add_parser("list", help="list engagements")
    sub.set_defaults(run=cmd_engagement_list)
    for name, handler, text in (("validate", cmd_engagement_validate, "check the file"),
                                ("show", cmd_engagement_show, "show scope, dates and state")):
        sub = actions.add_parser(name, help=text)
        sub.add_argument("id")
        sub.set_defaults(run=handler)
    sub = actions.add_parser("activate", help="state that written authorization exists, and switch on")
    sub.add_argument("id")
    sub.add_argument("--confirm", required=True, metavar="ID", help="repeat the engagement id")
    sub.add_argument("--attested-by", required=True, metavar="NAME",
                     help="the person confirming the authorization")
    sub.set_defaults(run=cmd_engagement_activate)
    for name, handler, text in (("suspend", cmd_engagement_suspend, "pause; can be activated again"),
                                ("close", cmd_engagement_close, "end for good")):
        sub = actions.add_parser(name, help=text)
        sub.add_argument("id")
        sub.add_argument("--reason", required=True)
        sub.set_defaults(run=handler)

    group = commands.add_parser("scope", help="ask the guard about a target without running anything")
    actions = group.add_subparsers(dest="action", metavar="action", required=True)
    sub = actions.add_parser("check", help="would this profile be allowed against this target now?")
    sub.add_argument("id", help="engagement id")
    sub.add_argument("profile")
    sub.add_argument("target")
    sub.add_argument("--rate", type=float, metavar="N", help="requests a second to ask for")
    sub.set_defaults(run=cmd_scope_check)

    group = commands.add_parser("audit", help="inspect an engagement's audit log")
    actions = group.add_subparsers(dest="action", metavar="action", required=True)
    sub = actions.add_parser("verify", help="check the hash chain")
    sub.add_argument("id")
    sub.set_defaults(run=cmd_audit_verify)
    sub = actions.add_parser("show", help="list entries")
    sub.add_argument("id")
    sub.add_argument("--last", type=int, default=20, metavar="N", help="how many (0 for all)")
    sub.set_defaults(run=cmd_audit_show)

    sub = commands.add_parser("run", help="run a profile against a target, if the scope guard allows it")
    sub.add_argument("id", help="engagement id")
    sub.add_argument("profile")
    sub.add_argument("target")
    sub.add_argument("--rate", type=float, metavar="N",
                     help="requests a second, for profiles that take a rate (never above the approved rate)")
    sub.add_argument("--option", action="append", metavar="NAME=VALUE", help="an option the profile lists")
    sub.add_argument("--tools-dir", metavar="DIR", help="where the tools are installed")
    sub.set_defaults(run=cmd_run)

    group = commands.add_parser("runs", help="what has been run")
    actions = group.add_subparsers(dest="action", metavar="action", required=True)
    sub = actions.add_parser("list", help="the runs of an engagement, newest first")
    sub.add_argument("id")
    sub.add_argument("--limit", type=int, default=30)
    sub.set_defaults(run=cmd_runs_list)
    sub = actions.add_parser("show", help="one run: command, result and evidence files")
    sub.add_argument("id")
    sub.add_argument("run_id", help="the run id, or the start of it")
    sub.set_defaults(run=cmd_runs_show)

    group = commands.add_parser("findings", help="what the runs found, and what was decided about it")
    actions = group.add_subparsers(dest="action", metavar="action", required=True)
    sub = actions.add_parser("list", help="open findings, most severe first")
    sub.add_argument("id")
    sub.add_argument("--all", action="store_true", help="include fixed, verified, accepted and false positives")
    sub.add_argument("--severity", action="append", choices=findings_module.SEVERITIES)
    sub.set_defaults(run=cmd_findings_list)
    sub = actions.add_parser("show", help="one finding in full")
    sub.add_argument("id")
    sub.add_argument("finding", help="the finding id, or the start of it")
    sub.set_defaults(run=cmd_findings_show)
    sub = actions.add_parser("set", help="record a decision about a finding")
    sub.add_argument("id")
    sub.add_argument("finding")
    sub.add_argument("status", choices=[status for status in findings_module.STATUSES
                                        if status not in ("lead", "reopened")])
    sub.add_argument("--note", help="why; needed for false-positive and accepted")
    sub.set_defaults(run=cmd_findings_set)

    sub = commands.add_parser("report", help="write what was tested, what was found and what was not tested")
    sub.add_argument("id", help="engagement id")
    sub.add_argument("--format", choices=report.FORMATS, default="md", help="md (default) or html")
    sub.add_argument("--output", metavar="FILE", help="where to write it (default: reports/ in the workspace)")
    sub.add_argument("--stdout", action="store_true", help="print it instead of writing a file")
    sub.add_argument("--all", action="store_true", help="include verified, accepted and false-positive findings")
    sub.set_defaults(run=cmd_report)

    group = commands.add_parser("tools", help="install and check the pinned tools")
    group.add_argument("--tools-dir", metavar="DIR",
                       help="where tools are installed (default: $ASEC_TOOLS, or "
                            f"{installer.SYSTEM_PREFIX})")
    actions = group.add_subparsers(dest="action", metavar="action", required=True)
    sub = actions.add_parser("list", help="every tool in the registry and whether it is ready here")
    sub.set_defaults(run=cmd_tools_list)
    sub = actions.add_parser("install", help="install adopted tools at their pinned versions")
    sub.add_argument("tool", nargs="*", help="tool ids (default: all adopted tools that run here)")
    sub.add_argument("--system-packages", action="store_true",
                     help="allow apt-get to install the system packages a tool needs (needs root)")
    sub.set_defaults(run=cmd_tools_install)
    sub = actions.add_parser("check", help="prove each tool still finds a known problem and passes a clean "
                                           "target, using fixtures on this machine")
    sub.add_argument("tool", nargs="*", help="tool ids (default: every adopted tool that runs here)")
    sub.add_argument("--quick", action="store_true", help="skip the slower second profile of each tool")
    sub.set_defaults(run=cmd_tools_check)
    sub = actions.add_parser("outdated", help="ask upstream whether newer releases exist; changes nothing")
    sub.add_argument("tool", nargs="*", help="tool ids (default: every adopted tool)")
    sub.add_argument("--json", action="store_true", help="print the result as JSON")
    sub.add_argument("--except", dest="skip", nargs="*", default=[], metavar="TOOL",
                     help="leave these tools out (the weekly watch leaves out the ones the pin updater reports)")
    sub.set_defaults(run=cmd_tools_outdated)
    sub = actions.add_parser("doc", help="print the tool catalogue (references/TOOLS.md) from the registry")
    sub.add_argument("--write", action="store_true", help="write the file instead of printing it")
    sub.set_defaults(run=cmd_tools_doc)
    sub = actions.add_parser("verify", help="check installed tools are still the pinned ones")
    sub.add_argument("tool", nargs="*")
    sub.set_defaults(run=cmd_tools_verify)

    group = commands.add_parser("profiles", help="what can be run, and at what risk")
    actions = group.add_subparsers(dest="action", metavar="action", required=True)
    sub = actions.add_parser("list", help="every profile")
    sub.set_defaults(run=cmd_profiles_list)
    sub = actions.add_parser("show", help="one profile in full")
    sub.add_argument("profile")
    sub.set_defaults(run=cmd_profiles_show)

    sub = commands.add_parser(
        "gui", help="open the local dashboard",
        description="Serve the dashboard on 127.0.0.1 for this workspace. It prints an address that "
                    "carries a key made for this session. Engagements are still created, activated "
                    "and resumed from the command line.")
    sub.add_argument("--port", type=int, default=0, metavar="N",
                     help="the port to listen on (default: a free one chosen by the system)")
    sub.add_argument("--open", action="store_true",
                     help="also open the address in the default browser. Not on a machine you share: other "
                          "users could see the address, with its key, while the browser starts")
    sub.add_argument("--tools-dir", metavar="DIR", help="where the tools are installed")
    sub.set_defaults(run=cmd_gui)

    sub = commands.add_parser("stop", help="emergency stop: nothing runs for this engagement")
    sub.add_argument("id")
    sub.add_argument("--reason", default="")
    sub.set_defaults(run=cmd_stop)
    sub = commands.add_parser("resume", help="remove the STOP file")
    sub.add_argument("id")
    sub.add_argument("--reason", required=True)
    sub.set_defaults(run=cmd_resume)
    return parser


@contextlib.contextmanager
def _ending_signals_interrupt():
    """Treat a request to end (the terminal closing, `kill`) like Ctrl-C, so a running tool is stopped
    and its run recorded instead of being left to carry on alone."""
    previous = {}
    for name in ("SIGTERM", "SIGHUP"):
        number = getattr(signal, name, None)
        if number is None:
            continue
        with contextlib.suppress(ValueError, OSError):        # not the main thread: leave things as they are
            previous[number] = signal.signal(number, signal.default_int_handler)
    try:
        yield
    finally:
        for number, handler in previous.items():
            with contextlib.suppress(ValueError, OSError, TypeError):
                signal.signal(number, handler)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "run", None):
        parser.print_help()
        return USAGE
    with _ending_signals_interrupt():
        return _dispatch(args)


def _dispatch(args):
    try:
        return args.run(args)
    except InvalidEngagement as error:
        print("The engagement file has problems:", file=sys.stderr)
        for problem in error.problems:
            print(f"  - {problem}", file=sys.stderr)
        return ERROR
    except AsecError as error:
        print(f"asec: {error}", file=sys.stderr)
        return ERROR
    except KeyboardInterrupt:
        print("asec: interrupted", file=sys.stderr)
        return 130
