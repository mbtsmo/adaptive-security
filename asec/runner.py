"""Run one profile against one target, under the scope guard, and keep the evidence.

Order of events, none of which can be skipped:

 1. One run at a time for an engagement.
 2. The tool must be installed and unchanged since it was installed at its pin.
 3. The scope guard decides, and its decision is written to the audit log.
 4. The command is built from the registry with the values the guard checked.
    It runs with no shell, no input, a scrubbed environment and its own
    throwaway home directory, and is stopped at the time limit, when a STOP
    file appears, and when asec itself is interrupted or ends.
 5. Everything the tool wrote is hashed and listed in the run record.
 6. Reports are parsed into findings.

A run that was cut short, that could not test an address, or whose report could
not be read is never reported as completed.
"""

import contextlib
import glob
import ipaddress
import math
import os
import secrets
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import (audit, builtins, dns, findings as findings_module, guard, install as installer, jsonio,
               parsers, registry as registry_module, timeutil)
from .errors import AsecError, AuditError
from .targets import parse_path, parse_target

COMPLETED, INCOMPLETE, FAILED, STOPPED = "completed", "incomplete", "failed", "stopped"
REFUSED, BLOCKED, NOT_APPLICABLE = "refused", "blocked", "not-applicable"
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
PROXY_VARIABLES = ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
                   "SSL_CERT_FILE", "SSL_CERT_DIR")
MAX_OUTPUT_BYTES = 512 * 1024 * 1024
MAX_FILES = 2000
POLL_SECONDS = 0.25
SUPERVISOR = Path(__file__).resolve().parent / "supervise.py"


class RunError(AsecError):
    """The run was asked for in a way that cannot work."""


@dataclass
class RunResult:
    status: str
    detail: str = ""
    run_id: str | None = None
    decision: object = None
    record: dict | None = None
    new: list = field(default_factory=list)
    again: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    notes: list = field(default_factory=list)


@dataclass
class ParseContext:
    out: Path
    target: object
    profile: object
    invocations: list


@contextlib.contextmanager
def _try_lock(path):
    """Take a lock without waiting. Yields whether it was taken."""
    path = Path(path)
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    held = False
    try:
        try:
            import fcntl
        except ImportError:                                 # Windows
            import msvcrt
            try:
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
                held = True
            except OSError:
                held = False
            try:
                yield held
            finally:
                if held:
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        else:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held = True
            except OSError:
                held = False
            try:
                yield held
            finally:
                if held:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def new_run_id(profile_id, now):
    return f"{now.strftime('%Y%m%dT%H%M%SZ')}-{profile_id}-{secrets.token_hex(2)}"


def rate_pair(rate):
    """`rate` a second as (count, seconds) of whole numbers that never exceeds it."""
    if rate >= 1:
        return math.floor(rate), 1
    return 1, math.ceil(1 / rate)


def _templates(profile):
    return [*profile.argv, *profile.env.values(), *profile.copy.keys(), *profile.copy.values()]


def _uses(profile, name):
    return any(name in registry_module.placeholders(text) for text in _templates(profile))


def tools_needed(tools, profile, prefix):
    """The tools a profile runs or reads: its own, the ones it requires, and any it names."""
    needed = {profile.tool: tools.tools[profile.tool]}
    for required in tools.tools[profile.tool].requires:
        needed[required] = tools.tools[required]
    for text in _templates(profile):
        for name in registry_module.placeholders(text):
            kind, _, argument = name.partition(":")
            if kind == "tool":
                needed[argument] = tools.tools[argument]
            elif kind == "bin":
                tool = installer.command_path(tools, prefix, argument)[1]
                needed[tool.id] = tool
    return list(needed.values())


class _Values(dict):
    """Placeholder values; `{bin:NAME}` and `{tool:NAME}` are looked up when first used."""

    def __init__(self, base, tools, prefix):
        super().__init__(base)
        self._tools, self._prefix = tools, prefix

    def __missing__(self, key):
        kind, _, name = key.partition(":")
        if kind == "bin":
            path = installer.command_path(self._tools, self._prefix, name)[0]
            if path is None:
                raise KeyError(key)
            self[key] = str(path)
        elif kind == "tool" and name in self._tools.tools and "directory" in self._tools.tools[name].install:
            self[key] = str(self._prefix / self._tools.tools[name].install["directory"])
        else:
            raise KeyError(key)
        return self[key]


def _expand_files(pattern, root):
    """Regular files under `root` that match `pattern`, which may not climb out of it.

    A pattern is a glob from the root, or `**/name` for the files of that name at
    any depth. A link is never returned, and one that leads out of the directory
    is never followed: a tool is only ever handed files that are really inside
    it. `.git` is not searched. No more than MAX_FILES + 1 files come back.
    """
    if pattern.startswith("/") or ".." in pattern.split("/"):
        raise RunError(f"the file pattern {pattern!r} must stay inside the target directory")
    root = os.path.realpath(root)
    if pattern.startswith("**/"):
        candidates = []
        for directory, folders, files in os.walk(root):
            folders[:] = sorted(name for name in folders if name != ".git")
            candidates += [os.path.join(directory, name) for name in sorted(files) if name == pattern[3:]]
            if len(candidates) > MAX_FILES:
                break
    else:
        candidates = [os.path.join(root, name) for name in sorted(glob.glob(pattern, root_dir=root))]
    found = []
    for path in candidates:
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        if os.path.realpath(path).startswith(root + os.sep):
            found.append(path)
    return found[:MAX_FILES + 1]


def _own_settings(patterns, root, limit=50):
    """Files under `root` that hold the scanned project's own settings for a tool.

    A pattern is a path from the root, or `**/name` for a file of that name at
    any depth. Links are not followed and `.git` is not searched.
    """
    root = os.path.realpath(root)
    found = [pattern for pattern in patterns
             if not pattern.startswith("**/") and os.path.isfile(os.path.join(root, pattern))]
    anywhere = {pattern[3:] for pattern in patterns if pattern.startswith("**/")}
    if anywhere:
        for directory, folders, files in os.walk(root):
            folders[:] = [name for name in folders if name != ".git"]
            found += [os.path.relpath(os.path.join(directory, name), root) for name in files if name in anywhere]
            if len(found) >= limit:
                break
    return sorted(found)[:limit]


def _build(profile, values, target, warnings):
    """The argument list for one invocation, or None when file patterns are all it had and nothing matched.

    A file that several patterns match is passed once. No more than MAX_FILES are
    passed; when there are more, a warning says so.
    """
    argv, patterns, passed, cut = [], 0, set(), False
    for template in profile.argv:
        names = registry_module.placeholders(template)
        if len(names) == 1 and names[0].startswith("files:"):
            patterns += 1
            for path in _expand_files(names[0][len("files:"):], target.path):
                if path in passed:
                    continue
                if len(passed) >= MAX_FILES:
                    cut = True
                    break
                passed.add(path)
                argv.append(path)
        else:
            argv.append(registry_module.render(template, values))
    if patterns and not passed:
        return None
    if cut:
        warnings.append(f"more than {MAX_FILES:,} files matched; only the first {MAX_FILES:,} were checked")
    return argv


def _base_environment(home):
    """What every tool starts with. Git, when a tool runs it, never asks questions and stays off the network."""
    return {"PATH": SAFE_PATH, "HOME": str(home), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
            "TMPDIR": str(home / "tmp"), "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "file"}


def _environment(profile, values, home):
    env = {**_base_environment(home), "NO_COLOR": "1"}
    if profile.external_services:
        # Only a profile that is approved to talk to an outside service may use this machine's proxy.
        # A scan of a target never goes through one: it would hand the traffic to a third party.
        for name in PROXY_VARIABLES:
            if os.environ.get(name):
                env[name] = os.environ[name]
    for name, template in profile.env.items():
        env[name] = registry_module.render(template, values)
    return env


def _terminate(process):
    def send(sig):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            if hasattr(os, "killpg"):
                os.killpg(process.pid, sig)
            else:
                process.send_signal(sig)

    send(signal.SIGTERM)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        send(getattr(signal, "SIGKILL", signal.SIGTERM))
        process.wait()
    send(getattr(signal, "SIGKILL", signal.SIGTERM))          # anything the tool left behind in its group


def _command(argv, env):
    """The command to start: on Linux, through the supervisor that ends the tool if asec is killed."""
    if not sys.platform.startswith("linux"):
        return argv
    program = shutil.which(argv[0], path=env.get("PATH", SAFE_PATH))
    if program is None:
        raise FileNotFoundError(2, "No such file or directory, or it cannot be run")
    return [sys.executable, "-I", str(SUPERVISOR), str(os.getpid()), program, *argv[1:]]


def _execute(argv, env, cwd, stdout, stderr, stop_reason):
    """Run one command. Returns (exit code or None, why it was ended or None, seconds).

    However this function is left, the tool and everything in its process group
    has been stopped first. A tool is never left running with nobody watching it.
    """
    started = time.monotonic()
    with open(stdout, "wb") as out, open(stderr, "wb") as err:
        try:
            process = subprocess.Popen(_command(argv, env), stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       env=env, cwd=cwd, start_new_session=hasattr(os, "setsid"))
        except OSError as error:
            return None, f"could not start {argv[0]}: {error.strerror or error}", 0.0
        ended = None
        try:
            while True:
                try:
                    process.wait(timeout=POLL_SECONDS)
                    break
                except subprocess.TimeoutExpired:
                    pass
                ended = stop_reason()
                if not ended and os.path.getsize(stdout) + os.path.getsize(stderr) > MAX_OUTPUT_BYTES:
                    ended = "output"
                if ended:
                    break
        finally:
            _terminate(process)             # also on Ctrl-C, and for children that outlived the tool
    return process.returncode, ended, time.monotonic() - started


def _evidence(out):
    """Every file under `out`, with its size and hash; makes them private on the way."""
    listed = []
    for path in sorted(out.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        listed.append({"file": str(path.relative_to(out)), "bytes": path.stat().st_size,
                       "sha256": jsonio.sha256_file(path)})
    return listed


def _git_directory(top):
    """Where the repository whose top directory is `top` keeps its history.

    Returns (directory, None); (None, None) when `top` is not the top of a
    repository; and (None, why) when the repository keeps history outside `top`:
    a linked worktree, a submodule, borrowed objects or a link. The scope entry
    allows a directory and what is in it, so history kept elsewhere is not read.
    """
    top = os.path.realpath(top)
    inner = os.path.join(top, ".git")
    if os.path.lexists(inner):
        if os.path.islink(inner) or not os.path.isdir(inner):
            return None, ("its .git is not a directory, so its history is kept somewhere else (a linked "
                          "worktree or a submodule); give the top directory of the main clone")
        store = inner
    elif os.path.isfile(os.path.join(top, "HEAD")) and all(
            os.path.isdir(os.path.join(top, name)) for name in ("objects", "refs")):
        store = top                                            # a bare repository
    else:
        return None, None
    if os.path.lexists(os.path.join(store, "commondir")):
        return None, "it is a linked worktree, whose history is kept in the main clone; give that directory"
    with contextlib.suppress(OSError):
        if Path(store, "objects", "info", "alternates").read_text(encoding="utf-8", errors="replace").strip():
            return None, ("it borrows its history from another repository (objects/info/alternates); "
                          "scan a full clone instead")
    for directory, folders, files in os.walk(store):
        for name in (*folders, *files):
            path = os.path.join(directory, name)
            if os.path.islink(path) and not (os.path.realpath(path) + os.sep).startswith(store + os.sep):
                return None, (f"{os.path.relpath(path, top)} is a link that leads out of the directory, so "
                              "part of its history is kept somewhere else")
    return store, None


def _ref_names(store):
    """The names of the refs kept in the Git directory `store`, read from its files."""
    names = set()
    with contextlib.suppress(OSError):
        for line in Path(store, "packed-refs").read_text(encoding="utf-8", errors="replace").splitlines():
            sha, _, name = line.partition(" ")
            if name and sha[:1] not in ("#", "^"):
                names.add(name.strip())
    for directory, _, files in os.walk(os.path.join(store, "refs")):
        names.update(os.path.relpath(os.path.join(directory, name), store).replace(os.sep, "/")
                     for name in files if not name.endswith(".lock"))
    return names


def _clean_copy(top, home, out, stop_reason, warnings):
    """Copy the history of the repository at `top` into the run's throwaway directory.

    Git obeys the settings a repository carries in its .git directory, and some
    of them make Git run programs: `git log -p`, which is how a history scanner
    reads commits, runs a text-conversion filter named there. A scanned
    repository can come from anyone, so no tool is pointed at it. Its history is
    fetched instead, which is what Git's documentation says to do with a .git
    directory that is not trusted: `git clone --no-local` copies commits and
    refs, and leaves settings and hooks behind.

    Returns (copy, None, None), or (None, status, why) when there is no copy.
    """
    store, problem = _git_directory(top)
    if problem:
        return None, FAILED, f"the history was not read: {problem}"
    if store is None:
        return None, NOT_APPLICABLE, "the directory is not the top of a Git repository, so it has no history"
    git = shutil.which("git", path=SAFE_PATH)
    if git is None:
        return None, FAILED, "git was not found in the system's own program directories"
    with contextlib.suppress(OSError):
        if Path(store, "shallow").read_text(encoding="utf-8", errors="replace").strip():
            warnings.append("the repository is a shallow clone: commits from before its cut-off are not in "
                            "it, so they were not searched")
    copy = home / "repository.git"
    stdout, stderr = out / "clone-stdout.txt", out / "clone-stderr.txt"
    code, ended, _ = _execute([git, "clone", "--mirror", "--no-local", "--quiet", "--", store, str(copy)],
                              _base_environment(home), str(out), stdout, stderr, stop_reason)
    if ended == "stopped":
        return None, STOPPED, "a STOP file appeared while the repository was being copied"
    if ended:
        return None, INCOMPLETE, "the run ended while the repository was being copied; nothing was searched"
    if code != 0:
        return None, FAILED, ("Git could not make a clean copy of the repository"
                              + ("" if code is None else f" (exit code {code})") + "; see clone-stderr.txt")
    for log in (stdout, stderr):
        with contextlib.suppress(OSError):
            if log.stat().st_size == 0:
                log.unlink()
    # A repository's settings can keep refs from being copied (hideRefs), and a ref can be broken.
    if os.path.isdir(os.path.join(store, "reftable")):
        warnings.append("the repository keeps its refs in the reftable format, which asec does not read, so it "
                        "could not confirm that every ref was copied")
    else:
        left = sorted(_ref_names(store) - _ref_names(copy))
        if left:
            shown = ", ".join(left[:3]) + (f" and {len(left) - 3} more" if len(left) > 3 else "")
            warnings.append(f"not copied from the repository: {shown}. Commits that only "
                            f"{'this ref leads' if len(left) == 1 else 'these refs lead'} to were not searched")
    return copy, None, None


def _check_options(profile, options):
    options = dict(options or {})
    for name in options:
        if name not in profile.options:
            known = ", ".join(profile.options) or "none"
            raise RunError(f"the profile {profile.id} has no option {name!r} (it takes: {known})")
    return options


def _worst(statuses):
    for status in (STOPPED, INCOMPLETE, FAILED):
        if status in statuses:
            return status
    return COMPLETED


def _run_argv(profile, tools, prefix, decision, target, out, home, stop_reason, lab, options):
    """Run an argv profile. Returns (status, detail, invocations, warnings)."""
    warnings, invocations = [], []
    exclude_file, targets_file, resolvers_file = out / "exclude.txt", out / "targets.txt", out / "resolvers.txt"

    # Tools here have been checked against IPv4 fixtures only, so IPv6 addresses are named as untested.
    if target.kind == "cidr":
        usable = [] if target.network.version == 6 else [target.network]
    else:
        checked = [ipaddress.ip_address(text) for text in decision.addresses]
        usable = [address for address in checked if address.version == 4]
    untested = [text for text in decision.addresses if ":" in text]
    if untested and profile.layer in ("network", "application"):
        warnings.append(f"not tested: {', '.join(untested)}. The {tools.tools[profile.tool].name} profiles have "
                        "only been verified over IPv4")
    if profile.layer in ("network", "application") and not usable:
        return INCOMPLETE, "the target has only IPv6 addresses, which this profile has not been verified on", \
            invocations, warnings
    if profile.layer == "network" and target.port is not None:
        raise RunError(f"give {profile.id} the address without a port; the profile chooses the ports")

    if profile.own_settings and target.path:
        present = _own_settings(profile.own_settings, target.path)
        if present:
            shown = ", ".join(present[:5]) + (f" and {len(present) - 5} more" if len(present) > 5 else "")
            warnings.append(f"the directory has its own settings for {tools.tools[profile.tool].name} ({shown}). "
                            "The tool may apply them, so this result can leave out whatever they tell it "
                            "to ignore")

    repository = None
    if _uses(profile, "repository"):
        repository, status, why = _clean_copy(target.path, home, out, stop_reason, warnings)
        if repository is None:
            return status, why, invocations, warnings

    port = target.port if target.port is not None else profile.default_port
    host = target.address_text
    count, seconds = rate_pair(decision.rate) if decision.rate else (1, 1)
    base = {
        "target": decision.target, "host": host or "", "path": target.path or "",
        "out": str(out), "home": str(home),
        "rate": f"{decision.rate:g}" if decision.rate else "", "rate_count": count, "rate_seconds": seconds,
        "concurrency": decision.concurrency or 1, "seconds": decision.time_limit,
        "exclude_file": str(exclude_file), "targets_file": str(targets_file),
        "resolvers_file": str(resolvers_file),
    }
    if repository is not None:
        base["repository"] = str(repository)
    named = host if host and ":" not in host else f"[{host}]"
    if port is not None:
        base.update(port=port, hostport=f"{named}:{port}")
    if profile.layer == "application" and target.kind in ("host", "ip"):
        # A scanner that is given a bare name has to guess the scheme, and guesses with lookups of its own.
        scheme = options.get("scheme") or ("http" if target.port == 80 else "https")
        if scheme not in ("http", "https"):
            raise RunError("the scheme option must be http or https")
        base["base_url"] = f"{scheme}://{named}" + ("" if target.port is None else f":{target.port}")

    if _uses(profile, "exclude_file"):
        exclude_file.write_text("".join(f"{item}\n" for item in decision.exclude), encoding="utf-8")
    if _uses(profile, "targets_file"):
        targets_file.write_text("".join(f"{item}\n" for item in usable), encoding="utf-8")

    with contextlib.ExitStack() as stack:
        if _uses(profile, "resolvers_file"):
            # A name server of our own that knows one name: the target's, at the addresses the guard checked.
            records = {}
            if target.host is not None:
                records[(target.host, "A")] = [str(address) for address in usable]
            stub = stack.enter_context(dns.StubServer(records))
            resolvers_file.write_text(f"127.0.0.1:{stub.port}\n", encoding="utf-8")
            if lab is not None:
                lab["stub"] = stub

        rounds = usable if profile.per_address else [None]
        for number, address in enumerate(rounds, 1):
            reason = stop_reason()
            if reason:
                invocations.append({"n": number, "address": None if address is None else str(address),
                                    "port": port, "argv": [], "exit_code": None, "ended": reason,
                                    "seconds": 0.0, "status": STOPPED if reason == "stopped" else INCOMPLETE})
                continue
            values = _Values({**base, "n": number, "address": "" if address is None else str(address)},
                             tools, prefix)
            try:
                argv = _build(profile, values, target, warnings)
                env = _environment(profile, values, home)
                env.update((lab or {}).get("env", {}))
                for wanted, source in profile.copy.items():
                    destination = Path(registry_module.render(wanted, values))
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(registry_module.render(source, values), destination)
            except (registry_module.RegistryError, OSError) as error:
                raise RunError(f"the command for {profile.id} could not be built: {error}") from None
            if argv is None:
                return NOT_APPLICABLE, "the directory has no file of the kind this profile checks", \
                    invocations, warnings
            stdout, stderr = out / f"stdout-{number}.txt", out / f"stderr-{number}.txt"
            code, ended, took = _execute(argv, env, str(out), stdout, stderr, stop_reason)
            if ended in ("stopped", "time", "output"):
                status = STOPPED if ended == "stopped" else INCOMPLETE
            elif code is None or code not in (*profile.ok_exit_codes, *profile.nothing_exit_codes):
                status = FAILED
            else:
                status = COMPLETED
            invocations.append({"n": number, "address": None if address is None else str(address),
                                "port": port, "argv": argv, "exit_code": code, "ended": ended,
                                "seconds": round(took, 2), "status": status, "stdout": stdout})
            if not ended and code in profile.nothing_exit_codes:
                return NOT_APPLICABLE, (f"{tools.tools[profile.tool].name} found nothing it could check in "
                                        f"what it was given; see {stderr.name} for what it said"), \
                    invocations, warnings

    status = _worst([item["status"] for item in invocations])
    if status == COMPLETED and untested and profile.layer in ("network", "application"):
        status = INCOMPLETE
    detail = ""
    problems = [item for item in invocations if item["status"] != COMPLETED]
    if problems:
        first = problems[0]
        where = f" for {first['address']}" if first["address"] else ""
        if first["ended"] == "time":
            detail = f"the time limit of {decision.time_limit} seconds ran out{where}; the result is partial"
        elif first["ended"] == "stopped":
            detail = "a STOP file appeared and the tool was stopped"
        elif first["ended"] == "output":
            detail = "the tool wrote more output than is allowed and was stopped"
        elif first["exit_code"] is None:
            detail = first["ended"] or "the tool could not be started"
        else:
            detail = f"the tool exited with code {first['exit_code']}{where}; see stderr-{first['n']}.txt"
    elif status == INCOMPLETE:
        detail = "some addresses were not tested"
    return status, detail, invocations, warnings


INTERRUPTED = "interrupted by the person running asec; the tool was stopped and the result is partial"


def run(workspace, engagement_id, profile_id, requested, *, rate=None, options=None, tools=None,
        prefix=None, resolver=None, now=None, lab=None, cancel=None):
    """Run `profile_id` against `requested` under the named engagement. Returns a RunResult.

    `cancel` is a callable that returns true once the person asked for this run
    to be stopped. `lab` is for the detector checks and the tests: a dict of
    settings for the built-in checks (name servers, a test certificate authority).
    """
    tools = tools or registry_module.load()
    profile = tools.profile(profile_id)
    tool = tools.tools[profile.tool]
    directory = workspace.existing_engagement_dir(engagement_id)
    prefix = Path(prefix) if prefix else installer.default_prefix()
    options = _check_options(profile, options)
    log = audit.AuditLog(directory / audit.FILE_NAME)

    with _try_lock(directory / ".run.lock") as held:
        if not held:
            return RunResult(BLOCKED, "another run is in progress for this engagement; wait for it to finish")
        problems = [problem for needed in tools_needed(tools, profile, prefix)
                    for problem in installer.verify(prefix, needed)]
        if problems:
            return RunResult(BLOCKED, "; ".join(problems))

        decision = guard.authorize(directory, profile, requested, tool_status=tool.status, rate=rate,
                                   resolver=resolver, workspace_root=workspace.root, now=now)
        if not decision.allowed:
            return RunResult(REFUSED, "; ".join(decision.reasons), decision=decision)

        started = timeutil.now_utc()
        run_id = new_run_id(profile.id, started)
        out = workspace.evidence_dir(decision.engagement, run_id)
        home = out / ".home"
        target = parse_path(decision.target) if profile.layer == "code" else parse_target(decision.target)
        deadline = time.monotonic() + decision.time_limit

        cancelled = []

        def stop_reason():
            if guard.stop_files(directory, workspace.root):
                return "stopped"
            if cancel is not None and cancel():
                cancelled.append(True)
                return "stopped"
            return "time" if time.monotonic() >= deadline else None

        try:
            log.append("run.started", {"run": run_id, "profile": profile.id, "target": decision.target,
                                       "tool": tool.id, "pin": tool.pin})
        except AuditError as error:
            return RunResult(REFUSED, f"the run could not be recorded, so it did not start: {error}",
                             decision=decision)

        jsonio.private_dirs(out.parent)
        out.mkdir(mode=0o700)
        (home / "tmp").mkdir(parents=True, mode=0o700)
        warnings, notes, invocations, found = [], [], [], []
        try:
            if profile.builtin:
                context = builtins.Context(decision=decision, target=target, out=out, options=options,
                                           stop_reason=stop_reason, **(lab or {}).get("builtin", {}))
                outcome = builtins.BUILTINS[profile.builtin](context)
                status, detail, found, warnings = outcome.status, outcome.detail, outcome.findings, \
                    outcome.warnings
                notes = outcome.notes
            else:
                status, detail, invocations, warnings = _run_argv(
                    profile, tools, prefix, decision, target, out, home, stop_reason, lab, options)
                if profile.parser and status not in (NOT_APPLICABLE,) and invocations:
                    try:
                        found, more = parsers.parse(profile.parser, ParseContext(out, target, profile,
                                                                                 invocations))
                        warnings += more
                    except parsers.NothingToCheck as error:
                        if status == COMPLETED:
                            status, detail = NOT_APPLICABLE, str(error)
                    except parsers.ParseError as error:
                        if status == COMPLETED:
                            status, detail = FAILED, f"the tool's report could not be read: {error}"
                        else:
                            warnings.append(f"the tool's report could not be read: {error}")
        except AsecError as error:
            status, detail = FAILED, str(error)
        except KeyboardInterrupt:                             # Ctrl-C, or a signal the command line maps to it
            status, detail = STOPPED, INTERRUPTED
        except Exception as error:                            # the run must still be closed and recorded
            status, detail = FAILED, f"{type(error).__name__}: {error}"
        finally:
            shutil.rmtree(home, ignore_errors=True)
        if cancelled and status == STOPPED:
            detail = INTERRUPTED

        finished = timeutil.now_utc()
        evidence = _evidence(out)
        record = {
            "schema": 1, "id": run_id, "sequence": len(load_runs(directory)) + 1,
            "engagement": decision.engagement, "profile": profile.id,
            "title": profile.title, "tool": tool.id, "pin": tool.pin, "risk": profile.risk,
            "requested": decision.requested, "target": decision.target, "entry": decision.entry,
            "environment": decision.environment, "started": timeutil.iso(started),
            "finished": timeutil.iso(finished), "status": status, "detail": detail,
            "warnings": [findings_module.clean(item, 400) for item in warnings][:50],
            "notes": [findings_module.clean(item, 400) for item in notes][:20],
            "decision": decision.record(), "options": options,
            "invocations": [{key: value for key, value in item.items() if key != "stdout"}
                            for item in invocations],
            "evidence_dir": str(out.relative_to(workspace.root)), "evidence": evidence,
            "coverage_domains": list(profile.coverage_domains), "actor": audit.default_actor(),
        }
        normalised = [findings_module.normalise(item, tool=tool.id, profile=profile.id, target=decision.target,
                                                domains=profile.coverage_domains) for item in found]
        new, again = findings_module.record_run(directory, record, normalised, now=finished)
        record["findings"] = {"new": new, "again": again}
        runs = directory / "runs"
        runs.mkdir(mode=0o700, exist_ok=True)
        jsonio.write_json(runs / f"{run_id}.json", record)
        with contextlib.suppress(AuditError):
            log.append("run.finished", {
                "run": run_id, "status": status, "detail": detail,
                "exit_codes": [item["exit_code"] for item in invocations],
                "evidence_sha256": jsonio.sha256_hex(jsonio.canonical(evidence)),
                "findings_new": len(new), "findings_again": len(again)})
        return RunResult(status, detail, run_id=run_id, decision=decision, record=record, new=new,
                         again=again, warnings=record["warnings"], notes=record["notes"])


def load_runs(directory):
    """The run records of an engagement, newest first."""
    runs = Path(directory) / "runs"
    if not runs.is_dir():
        return []
    records = []
    for path in runs.glob("*.json"):
        with contextlib.suppress(Exception):
            record = jsonio.read_json(path)
            if isinstance(record, dict) and record.get("id"):
                records.append(record)
    # Two runs can start in the same second, so the order they were made in is kept as a number.
    records.sort(key=lambda record: (record.get("sequence", 0), str(record.get("started", "")), record["id"]),
                 reverse=True)
    return records
