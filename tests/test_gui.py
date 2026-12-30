"""The local dashboard: who may talk to it, what it will do, and what it will not."""

import contextlib
import html.parser
import http.client
import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import ROOT, install_fake, profile_raw, registry_raw
from tests.test_runner import fake_parser, gone

from asec import audit, cli, findings, guard, gui, parsers, registry
from asec.errors import AsecError
from asec.lab import Lab

PORT = 8123
KEY = "k" * 43
PROFILES = [
    profile_raw(parser="fake"),
    profile_raw("fake-pid", argv=["{bin:fake}", "pid", "{out}", "{path}"]),
    profile_raw("fake-active", risk="active"),
]


class GuiCase(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        root = Path(self._temporary.name).resolve()
        self.prefix, self.code = root / "prefix", root / "code"
        self.code.mkdir()
        self.tools = registry.parse(registry_raw(profiles=PROFILES))
        install_fake(self.prefix, self.tools)
        patcher = mock.patch.dict(parsers.PARSERS, {"fake": fake_parser})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.lab = Lab(prefix=self.prefix, tools=self.tools, paths=[self.code])
        self.lab.__enter__()
        self.addCleanup(self.lab.__exit__, None, None, None)
        self.dashboard = gui.Dashboard(self.lab.workspace, prefix=self.prefix, tools=self.tools, token=KEY, port=PORT)
        self.addCleanup(self.dashboard.close)

    def raw(self, method, path, body=None, **headers):
        """One request. A header given as None is left out; `body` may be bytes or something to send as JSON."""
        sent = {"Host": f"127.0.0.1:{PORT}", "Authorization": f"Bearer {KEY}"}
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode("utf-8")
            sent["Content-Type"] = "application/json"
        sent.update({name.replace("_", "-"): value for name, value in headers.items()})
        sent = {name: value for name, value in sent.items() if value is not None}
        return self.dashboard.handle(method, path, sent, body or b"")

    def call(self, method, path, body=None, **headers):
        status, content_type, answer = self.raw(method, path, body, **headers)
        self.assertEqual(content_type, "application/json; charset=utf-8")
        return status, json.loads(answer)

    def get(self, path):
        status, data = self.call("GET", "/api/" + path)
        self.assertEqual(status, 200, data)
        return data

    def post(self, path, body=None):
        status, data = self.call("POST", "/api/" + path, body if body is not None else {})
        self.assertEqual(status, 200, data)
        return data

    def finished(self, job, seconds=30):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            current = self.get("jobs/" + job["id"])
            if current["finished"]:
                return current
            time.sleep(0.05)
        self.fail("the run did not finish")

    def entries(self):
        return audit.AuditLog(self.lab.directory / audit.FILE_NAME).entries()

    def tool_pid(self, seconds=20):
        """The process id of the stand-in tool, once the run in progress has started it."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            for path in (self.lab.workspace.evidence / "lab").glob("*/tool.pid"):
                with contextlib.suppress(OSError, ValueError):
                    return int(path.read_text(encoding="utf-8"))
            time.sleep(0.05)
        self.fail("the tool was never started")


class Access(GuiCase):
    def test_the_page_and_its_own_files_need_no_key_and_nothing_else_is_served(self):
        for path, kind in (("/", "text/html"), ("/app.js", "text/javascript"), ("/base.css", "text/css"),
                           ("/app.css", "text/css"), ("/?x=1", "text/html")):
            status, content_type, body = self.raw("GET", path, Authorization=None)
            self.assertEqual((status, content_type), (200, kind + "; charset=utf-8"), path)
            self.assertTrue(body)
        for path in ("/index.html", "/app.js/", "/../cli.py", "/%2e%2e/cli.py", "/web/app.js", "/favicon.ico",
                     "//app.js", "/gui.py", "/api", "/static/app.js"):
            self.assertEqual(self.raw("GET", path)[0], 404, path)
        self.assertEqual(self.raw("POST", "/", {})[0], 404)
        self.assertEqual(self.raw("GET", "app.js")[0], 400)

    def test_every_request_for_data_needs_the_key_in_its_header(self):
        self.assertEqual(self.call("GET", "/api/state")[0], 200)
        for given in (None, "", KEY, "Bearer", "Bearer " + "x" * 43, "Bearer " + KEY + "x", "bearer " + KEY,
                      "Basic " + KEY, "Bearer " + KEY[:-1], "Bearer \u00e9"):
            status, data = self.call("GET", "/api/state", Authorization=given)
            self.assertEqual(status, 401, given)
            self.assertNotIn("engagements", data)
        self.assertEqual(self.call("GET", f"/api/state?key={KEY}", Authorization=None)[0], 401)
        self.assertEqual(self.call("POST", "/api/engagements/lab/stop", {}, Authorization=None)[0], 401)
        self.assertFalse(guard.stop_files(self.lab.directory, self.lab.workspace.root))

    def test_a_request_under_another_name_is_refused(self):
        for host in (f"localhost:{PORT}", f"LOCALHOST:{PORT}", f"127.0.0.1:{PORT}"):
            self.assertEqual(self.call("GET", "/api/state", Host=host)[0], 200, host)
        for host in (None, "", "evil.example", f"evil.example:{PORT}", "127.0.0.1", f"127.0.0.1:{PORT + 1}",
                     f"127.0.0.1.evil.example:{PORT}", f"[::1]:{PORT}", f"0.0.0.0:{PORT}"):
            self.assertEqual(self.call("GET", "/api/state", Host=host)[0], 421, host)
            self.assertEqual(self.raw("GET", "/", Host=host)[0], 421, host)      # not even the page

    def test_requests_from_other_sites_are_refused(self):
        same = f"http://127.0.0.1:{PORT}"
        self.assertEqual(self.call("GET", "/api/state", Origin=same, Sec_Fetch_Site="same-origin")[0], 200)
        self.assertEqual(self.call("GET", "/api/state", Origin=f"http://localhost:{PORT}")[0], 200)
        for origin in ("https://evil.example", "null", f"https://127.0.0.1:{PORT}", f"http://127.0.0.1:{PORT + 1}",
                       same + ".evil.example", ""):
            self.assertEqual(self.call("POST", "/api/engagements/lab/stop", {}, Origin=origin)[0], 403, origin)
        for site in ("cross-site", "same-site", "none"):
            self.assertEqual(self.call("POST", "/api/engagements/lab/stop", {}, Sec_Fetch_Site=site)[0], 403, site)
        self.assertFalse(guard.stop_files(self.lab.directory, self.lab.workspace.root))

    def test_only_a_json_object_of_modest_size_is_taken(self):
        path = "/api/engagements/lab/check"
        self.assertEqual(self.call("POST", path, b"{}", Content_Type="text/plain")[0], 415)
        self.assertEqual(self.call("POST", path, b"{}")[0], 415)                        # no type at all
        json_type = {"Content_Type": "application/json"}
        self.assertEqual(self.call("POST", path, b"x" * (gui.MAX_BODY + 1), **json_type)[0], 413)
        for body in (b"", b"{", b"[]", b'"text"', b"\xff\xfe", b'{"profile": NaN}'):
            self.assertEqual(self.call("POST", path, body, **json_type)[0], 400, body)
        for body in ({}, {"profile": 5, "target": "x"}, {"profile": "fake-scan"},
                     {"profile": "fake-scan", "target": ""}, {"profile": "fake-scan", "target": "x" * 3000},
                     {"profile": "fake-scan", "target": "x", "rate": "9"},
                     {"profile": "fake-scan", "target": "x", "rate": True},
                     {"profile": "fake-scan", "target": "x", "options": {"a": 1}},
                     {"profile": "no-such-profile", "target": "x"}):
            self.assertEqual(self.call("POST", path, body)[0], 400, body)

    def test_other_methods_and_odd_paths_are_refused(self):
        for method in ("PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE"):
            self.assertEqual(self.call(method, "/api/state")[0], 405, method)
        for path in ("/api/", "/api/state/", "/api//state", "/api/engagements/../state", "/api/engagements/%2e%2e",
                     "/api/engagements/lab/findings/..", "/api/nothing", "/api/engagements/" + "a" * 200,
                     "/api/engagements/lab\x00", "/api/engagements/LAB"):
            self.assertEqual(self.call("GET", path)[0], 404, path)
        self.assertEqual(self.call("GET", "/api/engagements/lab/check")[0], 404)       # an action, not a page
        self.assertEqual(self.call("POST", "/api/state", {})[0], 404)

    def test_an_unexpected_error_is_answered_without_its_detail(self):
        errors = io.StringIO()
        with mock.patch.object(gui.Dashboard, "state", side_effect=RuntimeError("/secret/path was here")), \
                contextlib.redirect_stderr(errors):
            status, data = self.call("GET", "/api/state")
        self.assertEqual(status, 500)
        self.assertNotIn("secret", json.dumps(data))
        self.assertIn("/secret/path was here", errors.getvalue())                       # the operator still sees it


class Reading(GuiCase):
    def test_the_overview_lists_engagements_and_whether_the_tools_are_ready(self):
        self.finished(self.post("engagements/lab/runs", {"profile": "fake-scan", "target": str(self.code)}))
        state = self.get("state")
        self.assertEqual(state["workspace"], str(self.lab.workspace.root))
        self.assertEqual(state["tools"], {"adopted": 1, "ready": 1})
        row, = state["engagements"]
        self.assertEqual((row["id"], row["status"], row["stopped"], row["runs"]), ("lab", "active", False, 1))
        self.assertEqual(row["open"]["low"], 1)
        self.assertEqual(row["last_run"]["status"], "completed")

    def test_a_tool_that_is_not_installed_is_shown_as_such(self):
        os.unlink(self.prefix / "bin" / "fake")
        tools = self.get("tools")
        self.assertEqual(tools["tools"][0]["state"], "needs install")
        self.assertFalse(any(profile["ready"] for profile in tools["profiles"]))
        self.assertEqual(sorted(tools["risks"]), ["active", "attack", "passive", "safe"])

    def test_an_engagement_is_the_report_data_and_what_the_page_needs_beside_it(self):
        data = self.get("engagements/lab")
        for key in ("engagement", "coverage", "counts", "findings", "runs", "audit", "profiles", "risks", "statuses",
                    "stopped", "jobs", "activation_problem", "authorization_problem"):
            self.assertIn(key, data)
        self.assertEqual(len(data["coverage"]), 29)
        self.assertIsNone(data["activation_problem"])
        self.assertEqual(data["engagement"]["limits"]["requests_per_second"], 300)
        self.assertEqual([profile["id"] for profile in data["profiles"]], ["fake-scan", "fake-pid", "fake-active"])
        self.assertTrue(all(profile["ready"] for profile in data["profiles"]))

    def test_an_engagement_that_is_not_there_is_not_found(self):
        for name in ("other", "la", "lab-2"):
            status, data = self.call("GET", "/api/engagements/" + name)
            self.assertEqual(status, 404, name)
            self.assertIn("error", data)

    def test_a_broken_engagement_file_is_listed_with_what_is_wrong(self):
        path = self.lab.directory / "engagement.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        del raw["authorization"]
        path.write_text(json.dumps(raw), encoding="utf-8")
        row, = self.get("state")["engagements"]
        self.assertTrue(row["problems"])
        self.assertTrue(self.get("engagements/lab")["invalid"])
        path.write_text("{", encoding="utf-8")
        self.assertTrue(self.get("state")["engagements"][0]["problems"])
        self.assertEqual(self.call("GET", "/api/engagements/lab")[0], 400)
        started = self.post("engagements/lab/runs", {"profile": "fake-scan", "target": str(self.code)})
        result = self.finished(started)["result"]                                      # and nothing runs
        self.assertEqual((result["status"], result["run"]), ("refused", None))
        self.assertIn("not valid JSON", result["detail"])

    def test_the_audit_log_is_shown_newest_first_and_damage_is_reported(self):
        log = self.get("engagements/lab/audit")
        self.assertTrue(log["ok"])
        self.assertEqual([entry["event"] for entry in log["entries"]], ["engagement.activated", "engagement.created"])
        self.assertEqual(log["entries"][0]["seq"], 2)
        self.assertRegex(log["entries"][0]["at"], r"^\d{4}-\d\d-\d\dT")
        path = self.lab.directory / audit.FILE_NAME
        path.write_text(path.read_text(encoding="utf-8").replace("Detector fixtures", "Something else"),
                        encoding="utf-8")
        log = self.get("engagements/lab/audit")
        self.assertEqual((log["ok"], log["entries"]), (False, []))
        self.assertTrue(log["problems"])
        self.assertEqual(self.get("engagements/lab")["activation_problem"], "the audit log is damaged")


class Acting(GuiCase):
    def test_a_check_asks_the_guard_and_runs_nothing(self):
        before = len(self.entries())
        allowed = self.post("engagements/lab/check", {"profile": "fake-scan", "target": str(self.code)})
        self.assertTrue(allowed["allowed"])
        self.assertTrue(allowed["dry_run"])
        with tempfile.TemporaryDirectory() as elsewhere:
            refused = self.post("engagements/lab/check", {"profile": "fake-scan", "target": elsewhere})
        self.assertFalse(refused["allowed"])
        self.assertTrue(refused["reasons"])
        # As with 'asec scope check', the question is recorded, marked as a check and not a run.
        recorded = self.entries()[before:]
        self.assertEqual([(entry["event"], entry["data"]["dry_run"]) for entry in recorded],
                         [("guard.allowed", True), ("guard.refused", True)])
        self.assertEqual(self.get("jobs")["jobs"], [])
        self.assertEqual(self.get("engagements/lab")["runs"], [])
        self.assertFalse(self.lab.workspace.evidence.exists() and any(self.lab.workspace.evidence.iterdir()))

    def test_a_run_goes_through_the_runner_and_the_guard_and_is_recorded(self):
        started = self.post("engagements/lab/runs", {"profile": "fake-scan", "target": str(self.code)})
        self.assertEqual((started["state"], started["profile"]), ("running", "fake-scan"))
        job = self.finished(started)
        self.assertEqual((job["state"], job["error"]), ("finished", None))
        self.assertEqual((job["result"]["status"], len(job["result"]["new"])), ("completed", 1))
        self.assertTrue(job["result"]["decision"]["allowed"])
        self.assertEqual([entry["event"] for entry in self.entries()][-3:],
                         ["guard.allowed", "run.started", "run.finished"])
        record = self.get(f"engagements/lab/runs/{job['result']['run']}")
        self.assertEqual((record["profile"], record["status"]), ("fake-scan", "completed"))
        self.assertEqual(self.call("GET", "/api/engagements/lab/runs/20200101T000000Z-none-0000")[0], 404)

    def test_what_the_guard_refuses_does_not_run(self):
        with tempfile.TemporaryDirectory() as elsewhere:
            job = self.finished(self.post("engagements/lab/runs", {"profile": "fake-scan", "target": elsewhere}))
        self.assertEqual(job["result"]["status"], "refused")
        self.assertFalse(job["result"]["decision"]["allowed"])
        self.assertIsNone(job["result"]["run"])
        self.assertEqual(self.entries()[-1]["event"], "guard.refused")

    def test_a_noisy_class_of_check_must_be_confirmed_by_name(self):
        body = {"profile": "fake-active", "target": str(self.code)}
        for extra in ({}, {"acknowledged_risk": True}, {"acknowledged_risk": "passive"},
                      {"acknowledged_risk": "attack"}):
            status, data = self.call("POST", "/api/engagements/lab/runs", {**body, **extra})
            self.assertEqual((status, data["needs_acknowledgement"]), (400, "active"), extra)
        self.assertEqual(self.get("jobs")["jobs"], [])
        job = self.finished(self.post("engagements/lab/runs", {**body, "acknowledged_risk": "active"}))
        # Confirming is not permission: the scope entry allows passive checks only, and the guard says so.
        self.assertEqual(job["result"]["status"], "refused")

    def test_one_run_at_a_time_for_an_engagement_and_it_can_be_stopped(self):
        body = {"profile": "fake-pid", "target": str(self.code)}
        started = self.post("engagements/lab/runs", body)
        pid = self.tool_pid()
        status, data = self.call("POST", "/api/engagements/lab/runs", body)
        self.assertEqual(status, 409, data)
        self.assertEqual([job["id"] for job in self.get("state")["jobs"]], [started["id"]])
        self.assertEqual(self.post(f"jobs/{started['id']}/cancel")["state"], "stopping")
        job = self.finished(started)
        self.assertEqual(job["result"]["status"], "stopped")
        self.assertTrue(gone(pid))
        self.assertEqual(self.call("POST", "/api/jobs/0000000000000000/cancel", {})[0], 404)
        self.assertEqual(self.finished(self.post("engagements/lab/runs", {**body, "profile": "fake-scan"}))
                         ["result"]["status"], "completed")

    def test_no_more_than_a_few_runs_at_once(self):
        with mock.patch.object(gui, "MAX_JOBS", 0):
            status, _ = self.call("POST", "/api/engagements/lab/runs",
                                  {"profile": "fake-scan", "target": str(self.code)})
        self.assertEqual(status, 429)

    def test_the_emergency_stop_ends_the_run_and_blocks_the_next(self):
        started = self.post("engagements/lab/runs", {"profile": "fake-pid", "target": str(self.code)})
        pid = self.tool_pid()
        answer = self.post("engagements/lab/stop", {"reason": "the owner rang\nand asked"})
        self.assertIn("asec resume lab", answer["resume"])
        self.assertEqual(self.finished(started)["result"]["status"], "stopped")
        self.assertTrue(gone(pid))
        self.assertTrue((self.lab.directory / "STOP").exists())
        stopped = next(entry for entry in self.entries() if entry["event"] == "engagement.stopped")
        self.assertEqual(stopped["data"]["reason"], "the owner rang and asked")
        self.assertTrue(self.get("engagements/lab")["stopped"])
        self.assertTrue(self.get("state")["engagements"][0]["stopped"])
        again = self.finished(self.post("engagements/lab/runs", {"profile": "fake-scan", "target": str(self.code)}))
        self.assertEqual(again["result"]["status"], "refused")
        self.assertIn("STOP", " ".join(again["result"]["decision"]["reasons"]))

    def test_a_decision_about_a_finding_is_recorded_with_its_note(self):
        self.finished(self.post("engagements/lab/runs", {"profile": "fake-scan", "target": str(self.code)}))
        found, = findings.load(self.lab.directory)
        path = f"/api/engagements/lab/findings/{found['id']}"
        self.assertEqual(self.call("POST", path, {"status": "accepted"})[0], 400)                   # needs a reason
        self.assertEqual(self.call("POST", path, {"status": "lead"})[0], 400)                       # set by runs only
        self.assertEqual(self.call("POST", path, {"status": "nonsense"})[0], 400)
        self.assertEqual(self.call("POST", path, {})[0], 400)
        self.assertEqual(self.call("POST", "/api/engagements/lab/findings/F-000000000000", {"status": "fixed"})[0], 400)
        self.assertEqual(self.call("POST", "/api/engagements/lab/findings/not-an-id", {"status": "fixed"})[0], 404)
        changed = self.post(path[5:], {"status": "accepted", "note": "The owner accepts this until March."})
        self.assertEqual(changed["status"], "accepted")
        self.assertEqual(findings.load(self.lab.directory)[0]["history"][-1]["note"],
                         "The owner accepts this until March.")
        self.assertEqual(self.entries()[-1]["event"], "finding.status")

    def test_a_report_is_written_inside_the_workspace(self):
        for form in ("md", "html"):
            written = Path(self.post("engagements/lab/report", {"format": form})["path"])
            self.assertEqual((written.parent, written.suffix),
                             (self.lab.workspace.root / "reports" / "lab", "." + form))
            self.assertTrue(written.read_text(encoding="utf-8"))
        self.assertEqual(self.call("POST", "/api/engagements/lab/report", {"format": "pdf"})[0], 400)
        self.assertEqual(self.call("POST", "/api/engagements/lab/report", {"format": "md", "path": "/tmp/x"})[0], 200)
        self.assertFalse(Path("/tmp/x").exists())                                       # a path is never taken

    def test_it_cannot_create_activate_resume_or_change_scope(self):
        for path in ("engagements", "engagements/new", "engagements/lab", "engagements/lab/activate",
                     "engagements/lab/resume", "engagements/lab/scope", "engagements/lab/close",
                     "engagements/lab/suspend", "tools", "tools/install", "tools/check", "state"):
            self.assertEqual(self.call("POST", "/api/" + path, {"reason": "please", "confirm": "lab"})[0], 404, path)
        (self.lab.directory / "STOP").write_text("stopped\n", encoding="utf-8")
        self.assertEqual(self.call("POST", "/api/engagements/lab/resume", {"reason": "it is safe"})[0], 404)
        self.assertTrue((self.lab.directory / "STOP").exists())

    def test_closing_stops_every_run_and_waits_for_its_record(self):
        started = self.post("engagements/lab/runs", {"profile": "fake-pid", "target": str(self.code)})
        pid = self.tool_pid()
        self.assertEqual(self.dashboard.close(), [])
        self.assertTrue(gone(pid))
        job = self.get("jobs/" + started["id"])
        self.assertEqual((job["state"], job["result"]["status"]), ("finished", "stopped"))
        self.assertEqual(self.get("engagements/lab")["runs"][0]["status"], "stopped")


class OverTheWire(GuiCase):
    def setUp(self):
        super().setUp()
        self.server, self.served = gui.make_server(self.lab.workspace, prefix=self.prefix, tools=self.tools)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.served.close)
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]

    def ask(self, method, path, body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(connection.close)
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response, response.read()

    def test_it_listens_on_this_machine_only_with_a_fresh_key_in_the_address(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertEqual(gui.HOST, "127.0.0.1")
        address = gui.address(self.served)
        self.assertRegex(address, rf"^http://127\.0\.0\.1:{self.port}/#key=[A-Za-z0-9_-]{{43}}$")
        other, _ = gui.make_server(self.lab.workspace, prefix=self.prefix, tools=self.tools)
        self.addCleanup(other.server_close)
        self.assertNotEqual(other.dashboard.token, self.served.token)

    def test_every_answer_carries_the_protective_headers(self):
        for path, expected in (("/", 200), ("/app.js", 200), ("/api/state", 401), ("/nothing", 404)):
            response, _ = self.ask("GET", path)
            self.assertEqual(response.status, expected, path)
            policy = response.getheader("Content-Security-Policy")
            self.assertIn("default-src 'none'", policy)
            self.assertIn("script-src 'self'", policy)
            self.assertIn("frame-ancestors 'none'", policy)
            self.assertNotIn("unsafe", policy)
            self.assertEqual(response.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(response.getheader("X-Frame-Options"), "DENY")
            self.assertEqual(response.getheader("Referrer-Policy"), "no-referrer")
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            self.assertEqual(response.getheader("Server"), "asec")
            self.assertIsNone(response.getheader("Access-Control-Allow-Origin"))
            self.assertIsNone(response.getheader("Set-Cookie"))

    def test_the_key_opens_the_data_and_a_wrong_host_name_does_not(self):
        key = {"Authorization": f"Bearer {self.served.token}"}
        response, body = self.ask("GET", "/api/state", **key)
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(body)["engagements"][0]["id"], "lab")
        response, _ = self.ask("GET", "/api/state", Host="evil.example", **key)
        self.assertEqual(response.status, 421)
        response, body = self.ask("POST", "/api/engagements/lab/check",
                                  body=json.dumps({"profile": "fake-scan", "target": str(self.code)}),
                                  **{"Content-Type": "application/json"}, **key)
        self.assertEqual((response.status, json.loads(body)["allowed"]), (200, True))

    def test_a_body_that_is_too_large_is_refused_before_it_is_read(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(connection.close)
        connection.putrequest("POST", "/api/engagements/lab/check")
        connection.putheader("Content-Length", str(50 * 1024 * 1024))
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Authorization", f"Bearer {self.served.token}")
        connection.endheaders()
        response = connection.getresponse()                  # answered without the 50 MB ever being sent
        self.assertEqual(response.status, 413)
        self.assertEqual(response.getheader("Connection"), "close")
        response, _ = self.ask("POST", "/api/engagements/lab/check", **{"Transfer-Encoding": "chunked"})
        self.assertEqual(response.status, 411)

    def test_the_port_must_be_a_port(self):
        for port in (-1, 65536, True, "80", 1.5):
            with self.assertRaises(AsecError):
                gui.make_server(self.lab.workspace, port=port, prefix=self.prefix, tools=self.tools)
        with self.assertRaisesRegex(AsecError, "could not listen"):
            gui.make_server(self.lab.workspace, port=self.port, prefix=self.prefix, tools=self.tools)


class _Markup(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.inline = [], ""
        self._inside = None

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        self._inside = tag

    def handle_endtag(self, tag):
        self._inside = None

    def handle_data(self, data):
        if self._inside in ("script", "style"):
            self.inline += data.strip()


class ThePage(unittest.TestCase):
    def read(self, name):
        return (gui.WEB / name).read_text(encoding="utf-8")

    def test_every_file_it_serves_exists_and_nothing_else_is_listed(self):
        self.assertEqual(sorted(gui.STATIC), ["/", "/app.css", "/app.js", "/base.css"])
        for name, _ in gui.STATIC.values():
            self.assertTrue((gui.WEB / name).is_file(), name)

    def test_the_page_loads_only_its_own_files_and_has_nothing_inline(self):
        page = _Markup()
        page.feed(self.read("index.html"))
        self.assertEqual(page.inline, "")
        loaded = [attrs.get("src") or attrs.get("href") for tag, attrs in page.tags
                  if tag in ("script", "link", "img", "iframe", "object", "embed", "source")]
        self.assertEqual(sorted(loaded), ["/app.css", "/app.js", "/base.css"])
        for tag, attrs in page.tags:
            self.assertFalse([name for name in attrs if name.startswith("on") or name == "style"], tag)
            if tag == "a":
                self.assertTrue(attrs["href"].startswith("#/"))

    def test_the_script_puts_text_on_the_page_as_text(self):
        script = self.read("app.js")
        for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(",
                       "DOMParser", "createContextualFragment", "srcdoc", "setTimeout(\"", "setInterval(",
                       "localStorage", "document.cookie", "window.open", "location.href =", "location.assign",
                       "location.replace", "postMessage", "import("):
            self.assertNotIn(banned, script, banned)
        # Links are made in one place, which refuses any address that leaves the page.
        self.assertEqual(script.count('setAttribute("href"'), 1)
        self.assertIn('if (typeof value !== "string" || !value.startsWith("#/")) throw', script)
        self.assertEqual(re.findall(r'el\("(?:script|iframe|object|embed|img|link|base|meta)"', script), [])
        forms = re.findall(r'el\("form", \{([^}]*)', script)                                # the one form goes nowhere
        self.assertEqual(len(forms), 1)
        self.assertEqual(re.findall(r"(\w+):", forms[0]), ["class", "onsubmit"])

    def test_nothing_is_fetched_from_anywhere_else(self):
        addresses = set()
        for name in ("index.html", "app.js", "app.css", "base.css"):
            text = self.read(name)
            addresses.update(re.findall(r"(?:https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\s\"')]*", text))
            if name.endswith(".css"):
                self.assertNotIn("url(", text, name)
                self.assertNotIn("@import", text, name)
        self.assertEqual(addresses, {"http://www.w3.org/2000/svg"})                     # a namespace, never fetched
        self.assertEqual(re.findall(r"fetch\(([^,)]*)", self.read("app.js")), ['"/api/" + path'])

    def test_the_policy_allows_only_the_pages_own_files(self):
        allowed = dict(part.strip().split(" ", 1) for part in gui.POLICY.split(";"))
        self.assertEqual(allowed["default-src"], "'none'")
        for directive in ("script-src", "style-src", "connect-src", "img-src"):
            self.assertEqual(allowed[directive], "'self'")
        for directive in ("base-uri", "form-action", "frame-ancestors"):
            self.assertEqual(allowed[directive], "'none'")


class TheCommand(GuiCase):
    def test_it_serves_until_it_is_told_to_stop(self):
        environment = {**os.environ, "PYTHONUNBUFFERED": "1"}
        process = subprocess.Popen(
            [sys.executable, "-m", "asec", "--workspace", str(self.lab.workspace.root), "gui", "--port", "0",
             "--tools-dir", str(self.prefix)],
            cwd=ROOT, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(process.stdout.close)
        self.addCleanup(lambda: process.poll() is None and process.kill())
        lines = []
        reader = threading.Thread(target=lambda: [lines.append(line) for line in process.stdout], daemon=True)
        reader.start()                                      # so that a missing line fails the test, not hangs it

        def printed(pattern, seconds=30):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                found = re.search(pattern, "".join(lines))
                if found or process.poll() is not None:
                    return found or re.search(pattern, "".join(lines))
                time.sleep(0.05)
            return None

        found = printed(r"http://127\.0\.0\.1:(\d+)/#key=([A-Za-z0-9_-]+)")
        self.assertIsNotNone(found, "".join(lines))
        connection = http.client.HTTPConnection("127.0.0.1", int(found.group(1)), timeout=10)
        self.addCleanup(connection.close)
        connection.request("GET", "/api/state", headers={"Authorization": "Bearer " + found.group(2)})
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(response.read())["engagements"][0]["id"], "lab")
        connection.close()
        process.send_signal(signal.SIGTERM)
        self.assertEqual(process.wait(timeout=30), cli.OK, "".join(lines))
        reader.join(10)
        self.assertIn("Stopping.", "".join(lines))

    def test_the_command_is_listed_with_what_it_will_not_do(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["gui", "--help"])
        self.assertIn("127.0.0.1", out.getvalue())
        self.assertIn("from the command line", out.getvalue())


if __name__ == "__main__":
    unittest.main()
