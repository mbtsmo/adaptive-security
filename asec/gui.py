"""A local dashboard: engagements, runs, findings and reports in a browser.

This is a web server that can start scans, so its rules are narrow and fixed:

  * It listens on 127.0.0.1 only. There is no option to listen anywhere else.
  * Every request for data or for an action must carry a secret token that is
    made fresh at each start. The token travels in a header, never in a cookie,
    so another web site cannot make the browser send it.
  * A request whose Host header is not this server's own address is refused.
    That stops a web page from reaching the server through a name that it has
    pointed at 127.0.0.1.
  * The page loads nothing from anywhere else, and its content policy allows
    nothing else. Text from tools and targets is put on the page as text.
  * It cannot create an engagement, activate one, change a scope or remove a
    STOP file. Those stay on the command line, as decisions made on purpose.
  * A run started here goes through the same runner and scope guard as
    `asec run`, and is stopped when the dashboard stops.
"""

import contextlib
import hmac
import http.server
import json
import re
import secrets
import signal
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path

from . import (__version__, audit, catalogue, engagement as engagement_module, findings as findings_module,
               guard, install as installer, lifecycle, registry as registry_module, report, runner, timeutil)
from .errors import AsecError, InvalidEngagement, WorkspaceError

HOST = "127.0.0.1"
WEB = Path(__file__).resolve().parent / "web"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/base.css": ("base.css", "text/css; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
          "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
HEADERS = {
    "Content-Security-Policy": POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}
MAX_BODY = 64 * 1024
MAX_JOBS = 4                      # runs in progress at once, across engagements
KEEP_JOBS = 50
AUDIT_SHOWN = 200
_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_NEEDS_ACKNOWLEDGING = ("active", "attack")


class Refusal(Exception):
    """A request that is answered with an error status."""

    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


@dataclass
class Job:
    id: str
    engagement: str
    profile: str
    target: str
    started: str
    cancel: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread | None = None
    finished: str | None = None
    result: dict | None = None
    error: str | None = None

    def summary(self):
        return {"id": self.id, "engagement": self.engagement, "profile": self.profile, "target": self.target,
                "started": self.started, "finished": self.finished,
                "state": "finished" if self.finished else ("stopping" if self.cancel.is_set() else "running"),
                "result": self.result, "error": self.error}


def _text(body, name, *, limit, required=True):
    value = body.get(name)
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value.strip()) or len(value) > limit:
        raise Refusal(400, f"{name} must be text of at most {limit} characters")
    return value


def _no_constants(name):
    raise ValueError(f"{name} is not allowed")


def decision_view(decision):
    view = decision.record()
    view.pop("tool_targets", None)
    return view


class Dashboard:
    """Answers requests. It holds no socket, so the tests can call it directly."""

    def __init__(self, workspace, *, prefix=None, tools=None, token=None, port=None):
        self.workspace = workspace
        self.prefix = Path(prefix) if prefix else installer.default_prefix()
        self.tools = tools or registry_module.load()
        self.token = token or secrets.token_urlsafe(32)
        self.port = port
        self.jobs = {}
        self._lock = threading.Lock()
        self._ready = (0.0, {})

    # -- the request ---------------------------------------------------------

    def _hosts(self):
        names = (HOST, "localhost")
        hosts = {f"{name}:{self.port}" for name in names}
        if self.port == 80:
            hosts.update(names)
        return hosts

    def handle(self, method, target, headers, body=b""):
        """Returns (status, content type, body bytes). Never raises."""
        try:
            return self._handle(method, target, headers, body)
        except Refusal as refusal:
            return self._json(refusal.status, {"error": refusal.message, **refusal.extra})
        except InvalidEngagement as error:
            return self._json(409, {"error": "the engagement file has problems", "problems": error.problems})
        except WorkspaceError as error:
            return self._json(404, {"error": str(error)})
        except AsecError as error:
            return self._json(400, {"error": str(error)})
        except Exception as error:                         # an answer is still owed, without the detail
            print(f"asec gui: {type(error).__name__}: {error}", file=sys.stderr)
            return self._json(500, {"error": "the dashboard hit an unexpected error; see its terminal"})

    @staticmethod
    def _json(status, value):
        text = json.dumps(value, ensure_ascii=False, allow_nan=False)
        return status, "application/json; charset=utf-8", text.encode("utf-8")

    def _handle(self, method, target, headers, body):
        if (headers.get("Host") or "").lower() not in self._hosts():
            raise Refusal(421, "this server answers only to its own address")
        if method not in ("GET", "POST"):
            raise Refusal(405, "only GET and POST are supported")
        if not isinstance(target, str) or not target.startswith("/"):
            raise Refusal(400, "the request path is not valid")
        path = target.partition("?")[0]
        if not path.startswith("/api/"):
            if method != "GET" or path not in STATIC:
                raise Refusal(404, "there is nothing here")
            name, content_type = STATIC[path]
            return 200, content_type, (WEB / name).read_bytes()

        given = headers.get("Authorization") or ""
        expected = f"Bearer {self.token}"
        if not hmac.compare_digest(given.encode("utf-8", "replace"), expected.encode("utf-8")):
            raise Refusal(401, "open the address that 'asec gui' printed; it carries the key for this session")
        origins = {f"http://{host}" for host in self._hosts()}
        if headers.get("Origin") is not None and headers.get("Origin") not in origins:
            raise Refusal(403, "requests from other sites are refused")
        if headers.get("Sec-Fetch-Site") not in (None, "same-origin"):
            raise Refusal(403, "requests from other sites are refused")
        segments = path[len("/api/"):].split("/")
        if not all(_SEGMENT.match(segment) for segment in segments):
            raise Refusal(404, "there is nothing here")

        data = None
        if method == "POST":
            if not (headers.get("Content-Type") or "").lower().startswith("application/json"):
                raise Refusal(415, "send JSON")
            if len(body) > MAX_BODY:
                raise Refusal(413, "the request is too large")
            try:
                data = json.loads(body.decode("utf-8"), parse_constant=_no_constants)
            except (ValueError, UnicodeDecodeError):
                raise Refusal(400, "the request body is not valid JSON") from None
            if not isinstance(data, dict):
                raise Refusal(400, "the request body must be a JSON object")
        return self._json(200, self._route(method, segments, data))

    def _route(self, method, segments, body):
        get, post = method == "GET", method == "POST"
        match segments:
            case ["state"] if get:
                return self.state()
            case ["tools"] if get:
                return self.tool_list()
            case ["jobs"] if get:
                return {"jobs": [job.summary() for job in self._jobs()]}
            case ["jobs", job_id] if get:
                return self._job(job_id).summary()
            case ["jobs", job_id, "cancel"] if post:
                job = self._job(job_id)
                job.cancel.set()
                return job.summary()
            case ["engagements", engagement_id] if get:
                return self.engagement(engagement_id)
            case ["engagements", engagement_id, "audit"] if get:
                return self.audit(engagement_id)
            case ["engagements", engagement_id, "runs", run_id] if get:
                return self.run_record(engagement_id, run_id)
            case ["engagements", engagement_id, "check"] if post:
                return self.check(engagement_id, body)
            case ["engagements", engagement_id, "runs"] if post:
                return self.start(engagement_id, body)
            case ["engagements", engagement_id, "stop"] if post:
                return self.stop(engagement_id, body)
            case ["engagements", engagement_id, "findings", finding_id] if post:
                return self.decide(engagement_id, finding_id, body)
            case ["engagements", engagement_id, "report"] if post:
                return self.write_report(engagement_id, body)
        raise Refusal(404, "there is nothing here")

    # -- reading -------------------------------------------------------------

    def _tool_state(self, tool):
        if tool.status != "adopted":
            return "not adopted"
        if tool.runs_in != "session":
            return {"github-actions": "runs in GitHub Actions",
                    "owner-vm": "runs on the owner's machine"}[tool.runs_in]
        checked, states = self._ready
        if time.monotonic() - checked > 30:                 # verifying re-hashes every installed file
            states = {}
            self._ready = (time.monotonic(), states)
        if tool.id not in states:
            states[tool.id] = "ready" if not installer.verify(self.prefix, tool) else "needs install"
        return states[tool.id]

    def _profiles(self):
        rows = []
        for profile in self.tools.profiles.values():
            tool = self.tools.tools[profile.tool]
            needed = runner.tools_needed(self.tools, profile, self.prefix)
            ready = tool.status == "adopted" and all(self._tool_state(item) == "ready" for item in needed)
            rows.append({
                "id": profile.id, "title": profile.title, "description": profile.description,
                "risk": profile.risk, "layer": profile.layer, "target_kinds": list(profile.target_kinds),
                "tool": tool.id, "tool_name": tool.name, "pin": tool.pin,
                "requests": catalogue.requests_text(profile), "takes_rate": profile.requests.get("mode") == "rate",
                "external_services": list(profile.external_services), "options": dict(profile.options),
                "notes": profile.notes, "coverage_domains": list(profile.coverage_domains), "ready": ready})
        return rows

    def tool_list(self):
        return {
            "prefix": str(self.prefix),
            "tools": [{"id": tool.id, "name": tool.name, "purpose": tool.purpose, "homepage": tool.homepage,
                       "status": tool.status, "pin": tool.pin, "licence": tool.licence.get("spdx") or "to verify",
                       "runs_in": tool.runs_in, "network": tool.network, "reviewed": tool.reviewed,
                       "state": self._tool_state(tool)} for tool in self.tools.tools.values()],
            "profiles": self._profiles(),
            "risks": dict(engagement_module.RISK_MEANING),
        }

    def state(self):
        rows = []
        for engagement_id in self.workspace.engagement_ids():
            directory = self.workspace.engagement_dir(engagement_id)
            row = {"id": engagement_id, "stopped": bool(guard.stop_files(directory, self.workspace.root))}
            try:
                _, engagement, problems, _ = engagement_module.read(directory)
                stored = findings_module.load(directory)
                runs = runner.load_runs(directory)
            except AsecError as error:
                engagement, problems = None, [str(error)]
            if engagement is None:
                rows.append({**row, "problems": problems})
                continue
            open_by = {severity: 0 for severity in findings_module.SEVERITIES}
            for item in stored:
                if item["status"] in findings_module.OPEN:
                    open_by[item["severity"]] += 1
            rows.append({**row, "name": engagement.name, "kind": engagement.kind, "status": engagement.status,
                         "valid_from": str(engagement.authorization.valid_from),
                         "valid_until": str(engagement.authorization.valid_until), "open": open_by,
                         "runs": len(runs),
                         "last_run": {key: runs[0][key] for key in ("id", "profile", "status", "finished")}
                         if runs else None})
        adopted = [tool for tool in self.tools.tools.values() if tool.status == "adopted" and tool.runs_in == "session"]
        return {"toolkit": __version__, "workspace": str(self.workspace.root), "engagements": rows,
                "tools": {"adopted": len(adopted),
                          "ready": sum(1 for tool in adopted if self._tool_state(tool) == "ready")},
                "jobs": [job.summary() for job in self._jobs() if not job.finished]}

    def engagement(self, engagement_id):
        directory = self.workspace.existing_engagement_dir(engagement_id)
        raw, engagement, problems, warnings = engagement_module.read(directory)
        if engagement is None:
            return {"id": engagement_id, "invalid": problems}
        data = report.collect(self.workspace, engagement_id, tools=self.tools)
        data["engagement"].update({
            "windows": raw.get("windows") or [], "contacts": raw.get("contacts") or [],
            "third_parties": raw.get("third_parties") or [], "external_services": list(engagement.external_services),
            "limits": {"requests_per_second": engagement.limits.requests_per_second,
                       "max_requests_per_run": engagement.limits.max_requests_per_run,
                       "concurrency": engagement.limits.concurrency},
            "warnings": list(warnings),
        })
        data["stopped"] = [str(path) for path in guard.stop_files(directory, self.workspace.root)]
        data["authorization_problem"] = engagement_module.document_problem(engagement)
        data["activation_problem"] = guard.activation(audit.AuditLog(directory / audit.FILE_NAME), engagement) \
            if data["audit"]["ok"] else "the audit log is damaged"
        data["profiles"] = self._profiles()
        data["risks"] = dict(engagement_module.RISK_MEANING)
        data["statuses"] = dict(findings_module.STATUS_MEANING)
        data["jobs"] = [job.summary() for job in self._jobs() if job.engagement == engagement_id and not job.finished]
        return data

    def audit(self, engagement_id):
        directory = self.workspace.existing_engagement_dir(engagement_id)
        log = audit.AuditLog(directory / audit.FILE_NAME)
        check = log.verify()
        entries = log.entries()[-AUDIT_SHOWN:] if check.ok else []
        return {"ok": check.ok, "count": check.count, "problems": list(check.problems),
                "entries": [{"seq": entry["seq"], "at": entry["ts"], "actor": entry["actor"],
                             "event": entry["event"], "data": entry["data"]} for entry in reversed(entries)]}

    def run_record(self, engagement_id, run_id):
        directory = self.workspace.existing_engagement_dir(engagement_id)
        for record in runner.load_runs(directory):
            if record["id"] == run_id:
                return record
        raise Refusal(404, f"there is no run {run_id} in {engagement_id}")

    # -- acting --------------------------------------------------------------

    def _request(self, body):
        """The profile, target, rate and options of a check or a run, validated."""
        profile = self.tools.profile(_text(body, "profile", limit=100))
        target = _text(body, "target", limit=2048).strip()
        rate = body.get("rate")
        if rate is not None and (isinstance(rate, bool) or not isinstance(rate, (int, float))):
            raise Refusal(400, "rate must be a number")
        options = body.get("options") or {}
        if not isinstance(options, dict) or len(options) > 10 or not all(
                isinstance(key, str) and isinstance(value, str) and len(key) <= 60 and len(value) <= 500
                for key, value in options.items()):
            raise Refusal(400, "options must be a small object of text values")
        return profile, target, rate, options

    def check(self, engagement_id, body):
        directory = self.workspace.existing_engagement_dir(engagement_id)
        profile, target, rate, _ = self._request(body)
        decision = guard.authorize(directory, profile, target, tool_status=self.tools.status_of(profile),
                                   workspace_root=self.workspace.root, dry_run=True, rate=rate)
        return decision_view(decision)

    def start(self, engagement_id, body):
        self.workspace.existing_engagement_dir(engagement_id)
        profile, target, rate, options = self._request(body)
        if profile.risk in _NEEDS_ACKNOWLEDGING and body.get("acknowledged_risk") != profile.risk:
            raise Refusal(400, f"{profile.id} is in the {profile.risk} class "
                               f"({engagement_module.RISK_MEANING[profile.risk]}). Confirm that before it starts.",
                          needs_acknowledgement=profile.risk)
        with self._lock:
            running = [job for job in self.jobs.values() if not job.finished]
            if any(job.engagement == engagement_id for job in running):
                raise Refusal(409, "another run is in progress for this engagement; wait for it to finish")
            if len(running) >= MAX_JOBS:
                raise Refusal(429, f"{MAX_JOBS} runs are already in progress; wait for one to finish")
            job = Job(secrets.token_hex(8), engagement_id, profile.id, target, timeutil.iso(timeutil.now_utc()))
            self.jobs[job.id] = job
            for old in sorted((item for item in self.jobs.values() if item.finished),
                              key=lambda item: item.finished)[:-KEEP_JOBS]:
                del self.jobs[old.id]
            job.thread = threading.Thread(target=self._work, args=(job, rate, options), daemon=True,
                                          name=f"asec-run-{job.id}")
            job.thread.start()
        return job.summary()

    def _work(self, job, rate, options):
        try:
            result = runner.run(self.workspace, job.engagement, job.profile, job.target, rate=rate,
                                options=options, prefix=self.prefix, tools=self.tools, cancel=job.cancel.is_set)
            job.result = {"status": result.status, "detail": result.detail, "run": result.run_id,
                          "new": list(result.new), "again": list(result.again),
                          "warnings": list(result.warnings), "notes": list(result.notes),
                          "decision": decision_view(result.decision) if result.decision is not None else None}
        except AsecError as error:
            job.error = str(error)
        except Exception as error:                         # the job must still end, and say why
            job.error = f"{type(error).__name__}: {error}"
        finally:
            job.finished = timeutil.iso(timeutil.now_utc())

    def stop(self, engagement_id, body):
        directory = self.workspace.existing_engagement_dir(engagement_id)
        reason = findings_module.clean(_text(body, "reason", limit=300, required=False), 300)
        for job in self._jobs():                            # first, so that nothing can get in its way
            if job.engagement == engagement_id:
                job.cancel.set()
        lifecycle.stop(directory, reason or "stopped from the dashboard")
        return {"stopped": True,
                "resume": f'asec resume {engagement_id} --reason "why it is safe to go on"'}

    def decide(self, engagement_id, finding_id, body):
        directory = self.workspace.existing_engagement_dir(engagement_id)
        if not findings_module.valid_id(finding_id):
            raise Refusal(404, "that is not a finding id")
        return findings_module.set_status(directory, finding_id, _text(body, "status", limit=40),
                                          note=_text(body, "note", limit=1000, required=False))

    def write_report(self, engagement_id, body):
        form = body.get("format", "md")
        if form not in report.FORMATS:
            raise Refusal(400, f"format must be one of: {', '.join(report.FORMATS)}")
        data = report.collect(self.workspace, engagement_id, tools=self.tools)
        text = report.render(data, form, include_closed=body.get("all") is True)
        path = report.write(self.workspace, report.default_path(self.workspace, engagement_id, data["generated"], form),
                            text)
        return {"path": str(path)}

    # -- jobs ----------------------------------------------------------------

    def _jobs(self):
        with self._lock:
            return sorted(self.jobs.values(), key=lambda job: job.started, reverse=True)

    def _job(self, job_id):
        with self._lock:
            job = self.jobs.get(job_id)
        if job is None:
            raise Refusal(404, "there is no such run in this session of the dashboard")
        return job

    def close(self, wait=60):
        """Stop every run that is in progress and wait for its record to be written."""
        jobs = self._jobs()
        for job in jobs:
            job.cancel.set()
        deadline = time.monotonic() + wait
        for job in jobs:
            if job.thread is not None:
                job.thread.join(max(0.0, deadline - time.monotonic()))
        return [job for job in jobs if job.thread is not None and job.thread.is_alive()]


# -- the server ---------------------------------------------------------------

class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "asec"
    sys_version = ""
    timeout = 30

    def log_message(self, *_):
        pass

    def version_string(self):
        return "asec"

    def _answer(self):
        body = b""
        length = self.headers.get("Content-Length")
        if length is not None:
            if not length.isdigit() or int(length) > MAX_BODY:
                self._send(*Dashboard._json(413, {"error": "the request is too large"}), close=True)
                return
            body = self.rfile.read(int(length))
        elif self.headers.get("Transfer-Encoding"):
            self._send(*Dashboard._json(411, {"error": "send a Content-Length"}), close=True)
            return
        self._send(*self.server.dashboard.handle(self.command, self.path, self.headers, body))

    def _send(self, status, content_type, body, close=False):
        self.send_response(status)
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _answer


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, *_):                             # a browser dropping a connection is not news
        pass


def make_server(workspace, *, port=0, prefix=None, tools=None):
    """A server bound to 127.0.0.1 and the dashboard behind it. Returns (server, dashboard)."""
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise AsecError("the port must be a number from 0 to 65535 (0 picks a free one)")
    dashboard = Dashboard(workspace, prefix=prefix, tools=tools)
    try:
        server = _Server((HOST, port), _Handler)
    except OSError as error:
        raise AsecError(f"could not listen on {HOST}:{port}: {error.strerror or error}") from None
    dashboard.port = server.server_address[1]
    server.dashboard = dashboard
    return server, dashboard


def address(dashboard):
    return f"http://{HOST}:{dashboard.port}/#key={dashboard.token}"


def serve(workspace, *, port=0, prefix=None, open_browser=False, out=print):
    server, dashboard = make_server(workspace, port=port, prefix=prefix)
    url = address(dashboard)
    out("The dashboard is running for this workspace only, on this machine only:")
    out(f"  {url}")
    out("The address carries the key for this session. Treat it like a password; it stops working")
    out("when the dashboard stops. Press Ctrl-C to stop it; runs in progress are stopped and recorded.")
    if open_browser:
        with contextlib.suppress(webbrowser.Error):
            webbrowser.open(url)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        out("")
        out("Stopping. Runs in progress are being stopped and recorded.")
    finally:
        # Stopping the runs must not itself be interrupted, or a tool could be left running.
        before = {}
        for name in ("SIGINT", "SIGTERM", "SIGHUP"):
            with contextlib.suppress(ValueError, OSError, AttributeError):    # not the main thread; no such signal
                before[getattr(signal, name)] = signal.signal(getattr(signal, name), signal.SIG_IGN)
        try:
            left = dashboard.close()
            server.server_close()
        finally:
            for number, handler in before.items():
                signal.signal(number, handler)
        for job in left:
            out(f"WARNING: the run of {job.profile} against {job.target} did not stop in time. "
                "Check for its process and stop it by hand.")
    return 0
