"""Local fixtures and a throwaway engagement, for the detector checks and the tests.

Everything here listens on 127.0.0.1 on a port the system picks, and uses names
under .test, which never resolve on the internet. Nothing is sent anywhere else.
"""

import contextlib
import datetime as dt
import gzip
import http.server
import ipaddress
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
from pathlib import Path

from . import jsonio, lifecycle, runner, workspace as workspace_module
from .errors import AsecError

LOOPBACK = "127.0.0.1"


class LabError(AsecError):
    """A fixture could not be built on this machine."""


class Resolver:
    """Answers for the lab's own names only, always with the loopback address."""

    def __init__(self, names):
        self.names = set(names)

    def resolve(self, host):
        return [ipaddress.ip_address(LOOPBACK)] if host in self.names else []


# -- HTTP and HTTPS ----------------------------------------------------------

class HttpFixture:
    """A web server that answers from a table and remembers every request.

    `routes` maps a path to (status, headers, body). Anything else gets 404.
    """

    def __init__(self, routes=None, *, default_headers=None, certificate=None):
        self.routes = dict(routes or {})
        self.default_headers = dict(default_headers or {})
        self.certificate = certificate            # (certificate file, key file) for HTTPS
        self.requests = []
        self._lock = threading.Lock()
        self._server = None

    def _handler(self):
        fixture = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "fixture"
            sys_version = ""

            def log_message(self, *_):
                pass

            def answer(self):
                length = self.headers.get("Content-Length", "")
                if length.isdigit():
                    self.rfile.read(min(int(length), 1 << 20))
                with fixture._lock:
                    fixture.requests.append((self.command, self.path))
                status, headers, body = fixture.routes.get(self.path.split("?")[0], (404, {}, b"not found\n"))
                self.send_response(status)
                for key, value in {**fixture.default_headers, **headers}.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = answer

        return Handler

    def __enter__(self):
        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 256

            def handle_error(self, *_):          # scanners drop connections all the time
                pass

        self._server = Server((LOOPBACK, 0), self._handler())
        if self.certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*self.certificate)
            self._server.socket = context.wrap_socket(self._server.socket, server_side=True)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return self

    def __exit__(self, *_):
        self._server.shutdown()
        self._server.server_close()

    def count(self):
        with self._lock:
            return len(self.requests)


class TlsFixture:
    """A TLS listener that completes handshakes and counts connections. For TLS scanners,
    which open and drop many connections that a web server would log as errors."""

    def __init__(self, certificate):
        self.certificate = certificate
        self.connections = 0
        self._lock = threading.Lock()

    def __enter__(self):
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(*self.certificate)
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind((LOOPBACK, 0))
        self._listener.listen(128)
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def _accept(self):
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            with self._lock:
                self.connections += 1
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection):
        try:
            connection.settimeout(5)
            with self._context.wrap_socket(connection, server_side=True) as secure:
                if secure.recv(4096):
                    secure.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n")
        except (OSError, ValueError):
            pass
        finally:
            connection.close()

    def __exit__(self, *_):
        self._listener.close()


def certificates(directory, name):
    """Make throwaway certificates for `name` with the openssl command.

    Returns a dict: `self_signed`, `signed` and `aging` are (certificate, key)
    pairs, and `authority` is the certificate of the throwaway authority that
    issued `signed` and `aging`. `aging` was issued ten days ago and has one
    day left; the others are new and last two days.
    """
    openssl = shutil.which("openssl")
    if not openssl:
        raise LabError("the openssl command is needed to make test certificates")
    directory = Path(directory)

    def run(*arguments):
        done = subprocess.run([openssl, *arguments], cwd=directory, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, check=False, timeout=120)
        if done.returncode != 0:
            raise LabError(f"openssl {arguments[0]} failed: {done.stderr.strip().splitlines()[-1:]}")

    names = f"subjectAltName=DNS:{name}"
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "self.key", "-out", "self.pem",
        "-days", "2", "-subj", f"/CN={name}", "-addext", names)
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "authority.key", "-out", "authority.pem",
        "-days", "2", "-subj", "/CN=asec throwaway test authority",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "signed.key", "-out", "signed.csr",
        "-subj", f"/CN={name}")
    (directory / "signed.ext").write_text(
        f"{names}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n", encoding="utf-8")
    run("x509", "-req", "-in", "signed.csr", "-CA", "authority.pem", "-CAkey", "authority.key",
        "-CAcreateserial", "-out", "signed.pem", "-days", "2", "-extfile", "signed.ext")
    # Only `openssl ca` can date a certificate in the past, and it wants a small database.
    (directory / "issuing.cnf").write_text(
        "[ca]\ndefault_ca=throwaway\n[throwaway]\ndatabase=issued.txt\nnew_certs_dir=issued\nserial=issued.serial\n"
        "default_md=sha256\npolicy=any\nunique_subject=no\ncopy_extensions=none\n[any]\ncommonName=supplied\n",
        encoding="utf-8")
    (directory / "issued.txt").write_text("", encoding="utf-8")
    (directory / "issued.serial").write_text("1000\n", encoding="utf-8")
    (directory / "issued").mkdir(exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    run("ca", "-batch", "-notext", "-config", "issuing.cnf", "-cert", "authority.pem", "-keyfile", "authority.key",
        "-in", "signed.csr", "-out", "aging.pem", "-extfile", "signed.ext",
        "-startdate", (now - dt.timedelta(days=10)).strftime("%Y%m%d%H%M%SZ"),
        "-enddate", (now + dt.timedelta(days=1)).strftime("%Y%m%d%H%M%SZ"))
    return {"self_signed": (str(directory / "self.pem"), str(directory / "self.key")),
            "signed": (str(directory / "signed.pem"), str(directory / "signed.key")),
            "aging": (str(directory / "aging.pem"), str(directory / "signed.key")),
            "authority": str(directory / "authority.pem")}


# -- an outside service ------------------------------------------------------

class OutsideService:
    """Stands in for a service on the internet that a tool is allowed to ask.

    The tool is given this as its HTTPS proxy, and the throwaway authority that
    signed `certificate` as the only authority it trusts. Whatever host the tool
    asks to be connected to, the answer comes from here, so nothing leaves this
    machine; `hosts` records each one. Requests are then read over TLS, kept in
    `requests` as (method, path, body), and answered with what
    `answer(method, path, body)` returns, as JSON. A body that is JSON is kept as
    the object it describes. `heads` holds the headers of each request, in the
    same order.

    A tool that asks for a host the certificate is not for gives up at the
    handshake: the host is recorded, and no request is.
    """

    MAX_BODY = 32 * 1024 * 1024

    def __init__(self, certificate, answer):
        self.certificate, self.answer = certificate, answer
        self.hosts, self.requests, self.heads = [], [], []
        self._lock = threading.Lock()

    def __enter__(self):
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(*self.certificate)
        self._listener = socket.socket()
        self._listener.bind((LOOPBACK, 0))
        self._listener.listen(16)
        self.port = self._listener.getsockname()[1]
        self.proxy = f"http://{LOOPBACK}:{self.port}"
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def __exit__(self, *_):
        self._listener.close()

    def clear(self):
        """Forget what was recorded so far."""
        with self._lock:
            self.hosts.clear()
            self.requests.clear()
            self.heads.clear()

    def _accept(self):
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    @staticmethod
    def _head(stream):
        """The lines before the blank line of a request, and what was read past them."""
        data = b""
        while b"\r\n\r\n" not in data:
            more = stream.recv(65536)
            if not more or len(data) > 256 * 1024:
                return None, b""
            data += more
        head, _, rest = data.partition(b"\r\n\r\n")
        return head.decode("latin-1").split("\r\n"), rest

    def _body(self, stream, headers, rest):
        if "chunked" in headers.get("transfer-encoding", "").lower():
            body = b""
            while True:
                while b"\r\n" not in rest:
                    rest += stream.recv(65536)
                size, _, rest = rest.partition(b"\r\n")
                size = int(size.split(b";")[0], 16)
                while len(rest) < size + 2:
                    rest += stream.recv(65536)
                body, rest = body + rest[:size], rest[size + 2:]
                if size == 0 or len(body) > self.MAX_BODY:
                    break
        else:
            length = min(int(headers.get("content-length") or 0), self.MAX_BODY)
            body = rest
            while len(body) < length:
                more = stream.recv(65536)
                if not more:
                    break
                body += more
        if headers.get("content-encoding", "").lower() == "gzip":
            body = gzip.decompress(body)
        return body

    def _serve(self, connection):
        connection.settimeout(30)
        try:
            lines, _ = self._head(connection)
            if not lines or len(lines[0].split()) < 2:
                return
            with self._lock:
                self.hosts.append(lines[0].split()[1].lower())      # for a plain request, its whole URL
            if not lines[0].upper().startswith("CONNECT "):
                return
            connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            stream = self._context.wrap_socket(connection, server_side=True)
            while True:
                lines, rest = self._head(stream)
                if not lines:
                    return
                method, path = lines[0].split(" ")[:2]
                headers = {name.strip().lower(): value.strip()
                           for name, _, value in (line.partition(":") for line in lines[1:])}
                body = self._body(stream, headers, rest)
                try:
                    sent = json.loads(body) if body else None
                except ValueError:
                    sent = body
                with self._lock:
                    self.requests.append((method, path, sent))
                    self.heads.append(headers)
                raw = json.dumps(self.answer(method, path, sent)).encode("utf-8")
                stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                               + str(len(raw)).encode("ascii") + b"\r\n\r\n" + raw)
        except (OSError, ValueError):            # ssl.SSLError is an OSError: a refused handshake ends here
            pass
        finally:
            with contextlib.suppress(OSError):
                connection.close()


# -- SSH ---------------------------------------------------------------------

class SshFixture:
    """Speaks just enough SSH for an algorithm audit: a banner and the list of algorithms on offer."""

    def __init__(self, key_exchange, host_keys, ciphers, macs, banner="SSH-2.0-OpenSSH_9.6"):
        self.banner = banner
        self.lists = (key_exchange, host_keys, ciphers, ciphers, macs, macs, ["none"], ["none"], [], [])
        self.connections = 0
        self._lock = threading.Lock()

    def _packet(self):
        payload = bytes([20]) + os.urandom(16)                    # SSH_MSG_KEXINIT and its cookie
        for names in self.lists:
            raw = ",".join(names).encode("ascii")
            payload += struct.pack("!I", len(raw)) + raw
        payload += b"\x00" + struct.pack("!I", 0)
        padding = 8 - (5 + len(payload)) % 8
        if padding < 4:
            padding += 8
        return struct.pack("!IB", 1 + len(payload) + padding, padding) + payload + bytes(padding)

    def __enter__(self):
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind((LOOPBACK, 0))
        self._listener.listen(32)
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def _accept(self):
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            with self._lock:
                self.connections += 1
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection):
        try:
            connection.settimeout(3)
            connection.sendall(self.banner.encode("ascii") + b"\r\n")
            connection.recv(256)
            connection.sendall(self._packet())
            while connection.recv(4096):
                pass
        except OSError:
            pass
        finally:
            connection.close()

    def __exit__(self, *_):
        self._listener.close()


# -- plain TCP ---------------------------------------------------------------

class TcpFixture:
    """An open port that greets whoever connects, and counts them."""

    def __init__(self, greeting=b"", port=0):
        self.greeting = greeting
        self.wanted = port                         # 0 lets the system choose
        self.connections = 0
        self._lock = threading.Lock()

    def __enter__(self):
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self._listener.bind((LOOPBACK, self.wanted))
        except OSError:
            self._listener.close()
            raise
        self._listener.listen(64)
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def _accept(self):
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            with self._lock:
                self.connections += 1
            try:
                if self.greeting:
                    connection.sendall(self.greeting)
            except OSError:
                pass
            finally:
                connection.close()

    def __exit__(self, *_):
        self._listener.close()


def closed_port():
    """A port on loopback that nothing listens on right now."""
    with socket.socket() as probe:
        probe.bind((LOOPBACK, 0))
        return probe.getsockname()[1]


# -- the lab engagement ------------------------------------------------------

class Lab:
    """A throwaway workspace holding one active engagement that covers loopback only.

    `hosts` are .test names to put in scope, `paths` directories for the code
    profiles, `services` the outside services the engagement approves. `scope`
    and `exclusions` add entries as they would be written in an engagement file.
    """

    ENGAGEMENT = "lab"

    def __init__(self, *, hosts=(), paths=(), services=(), rate=300, budget=100_000, concurrency=10,
                 prefix=None, tools=None, scope=(), exclusions=()):
        for host in hosts:
            if not host.endswith(".test"):
                raise LabError(f"lab hosts must end in .test, not {host!r}")
        self.hosts, self.paths, self.services = list(hosts), [str(path) for path in paths], list(services)
        self.limits = {"requests_per_second": rate, "max_requests_per_run": budget, "concurrency": concurrency}
        self.prefix, self.tools = prefix, tools
        self.extra_scope, self.exclusions = list(scope), list(exclusions)
        self.resolver = Resolver(self.hosts)

    def __enter__(self):
        self.root = Path(tempfile.mkdtemp(prefix="asec-lab-"))
        self.work = self.root / "fixtures"
        self.work.mkdir()
        self.workspace, _ = workspace_module.init(self.root / "workspace")
        self.directory = lifecycle.create(self.workspace, self.ENGAGEMENT, "internal", "Detector fixtures")
        today = dt.datetime.now(dt.timezone.utc).date()
        raw = jsonio.read_json(self.directory / "engagement.json")
        scope = [{"id": "loopback", "type": "cidr", "value": "127.0.0.0/8", "environment": "local",
                  "max_risk": "active"}]
        scope += [{"id": f"host-{number}", "type": "host", "value": host, "environment": "local",
                   "max_risk": "active", "addresses": [LOOPBACK]} for number, host in enumerate(self.hosts, 1)]
        scope += [{"id": f"path-{number}", "type": "path", "value": path}
                  for number, path in enumerate(self.paths, 1)]
        scope += self.extra_scope
        raw.update({
            "timezone": "UTC",
            "authorization": {"reference": "fixtures on this machine", "authorized_by": "the person running asec",
                              "signed_on": str(today), "valid_from": str(today - dt.timedelta(days=1)),
                              "valid_until": str(today + dt.timedelta(days=1))},
            "contacts": [{"role": "owner", "name": "the person running asec", "phone": "+1 555 0100"}],
            "scope": scope, "exclusions": self.exclusions, "limits": self.limits,
            "external_services": self.services,
        })
        jsonio.write_json(self.directory / "engagement.json", raw)
        lifecycle.activate(self.directory, confirm=self.ENGAGEMENT, attested_by="asec detector check")
        return self

    def __exit__(self, *_):
        shutil.rmtree(self.root, ignore_errors=True)

    def run(self, profile, target, **options):
        """Run a profile through the real runner and guard. Returns the RunResult."""
        return runner.run(self.workspace, self.ENGAGEMENT, profile, target, resolver=self.resolver,
                          prefix=self.prefix, tools=self.tools, **options)

    def evidence(self, result):
        return self.workspace.root / result.record["evidence_dir"]

    def findings(self, result):
        """The rules of the findings a run reported, new or seen again."""
        from . import findings as findings_module
        wanted = set(result.new) | set(result.again)
        return [item for item in findings_module.load(self.directory) if item["id"] in wanted]
