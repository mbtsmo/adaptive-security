"""The command line. Each command prints plain text and returns an exit code.

Exit codes: 0 done, 1 error, 2 wrong usage, 3 refused by the scope guard,
4 blocked (something needed is missing, so the result is not a pass).
"""

import argparse
import sys

from . import __version__, audit, engagement as engagement_module, guard, lifecycle, registry, workspace
from .errors import AsecError, InvalidEngagement

OK, ERROR, USAGE, REFUSED, BLOCKED = 0, 1, 2, 3, 4


def _out(text=""):
    print(text)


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
        _out(f"{args.id}: {len(problems)} problem(s) to fix")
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
    _out(f"  limits         {limits.requests_per_second:g} requests a second, "
         f"{limits.max_requests_per_run:,} a run, {limits.concurrency} at a time")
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
    _out(f"  {len(data['scope'])} scope entries, {len(data['exclusions'])} exclusions")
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
                               workspace_root=space.root, dry_run=True)
    print_decision(decision)
    return OK if decision.allowed else REFUSED


# -- audit -------------------------------------------------------------------

def cmd_audit_verify(args):
    directory = _workspace(args).existing_engagement_dir(args.id)
    check = audit.AuditLog(directory / audit.FILE_NAME).verify()
    if check.ok:
        _out(f"{args.id}: {check.count} entries, chain intact")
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

    sub = commands.add_parser("stop", help="emergency stop: nothing runs for this engagement")
    sub.add_argument("id")
    sub.add_argument("--reason", default="")
    sub.set_defaults(run=cmd_stop)
    sub = commands.add_parser("resume", help="remove the STOP file")
    sub.add_argument("id")
    sub.add_argument("--reason", required=True)
    sub.set_defaults(run=cmd_resume)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "run", None):
        parser.print_help()
        return USAGE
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
