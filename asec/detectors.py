"""Prove that each tool still detects what it is here to detect.

A scanner that finds nothing is only good news if it could have found
something. Each check below runs a registered profile, through the same scope
guard and runner a real run uses, against fixtures on this machine:

  * a known positive, which must be reported;
  * a known negative, which must stay clean; and
  * proof that the tool really reached the negative fixture, so that a tool
    which quietly did nothing cannot pass.

Results are PASS, FAIL or BLOCKED. BLOCKED means something the check needs is
missing here (the tool, a command, the network). It is not a pass.
"""

import contextlib
import json
import secrets
import shutil
import ssl
import string
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import dns, install as installer, lab as lab_module
from .errors import AsecError
from .lab import HttpFixture, Lab, SshFixture, TcpFixture, TlsFixture

PASS, FAIL, BLOCKED = "PASS", "FAIL", "BLOCKED"
GIT_CONFIG = b'[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n'
UNSAFE_METHODS = ("POST", "PUT", "DELETE", "PATCH")
BAD_WORKFLOW = """name: ci
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}"
"""
GOOD_WORKFLOW = """name: ci
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    name: build
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - run: echo ok
"""


@dataclass
class Check:
    tool: str
    name: str
    status: str
    detail: str = ""


class _Blocked(AsecError):
    """The check cannot be made on this machine."""


class _Recorder:
    def __init__(self, tool, report):
        self.tool, self.report, self.checks = tool, report, []

    def add(self, name, passed, detail=""):
        check = Check(self.tool, name, PASS if passed else FAIL, "" if passed else detail)
        self.checks.append(check)
        if self.report:
            self.report(check)
        return passed

    def ran(self, name, result):
        """Record whether a run completed; a run that did not is a failure of the check."""
        return self.add(name, result.status == "completed", f"the run was {result.status}: {result.detail}")


def _rules(lab, result):
    return [item["rule"] for item in lab.findings(result)]


def _kit(kit, **options):
    return Lab(prefix=kit["prefix"], tools=kit["tools"], **options)


# -- built-in checks ---------------------------------------------------------

def check_builtin(record, kit):
    with _kit(kit) as lab, TcpFixture(b"220 fixture ready\r\n") as listener:
        closed = lab_module.closed_port()
        result = lab.run("net-ports", lab_module.LOOPBACK, options={"ports": f"{listener.port},{closed}"})
        if record.ran("port check completes", result):
            found = [item for item in lab.findings(result) if item["rule"] == "open-ports"]
            ports = " ".join(found[0]["detail"]["ports"]) if found else ""
            record.add("port check reports an open port", str(listener.port) in ports, f"reported: {ports!r}")
            record.add("port check does not report a closed port", str(closed) not in ports,
                       f"reported: {ports!r}")
            states = json.loads((lab.evidence(result) / "ports.json").read_text())["states"]
            record.add("port check tried the closed port", states["closed"] == 1 and listener.connections >= 1,
                       f"states: {states}")

    weak = {("weak.test", "MX"): [(10, "mail.weak.test")], ("weak.test", "TXT"): ["v=spf1 +all"]}
    strong = {("strong.test", "MX"): [(10, "mail.strong.test")], ("strong.test", "TXT"): ["v=spf1 mx -all"],
              ("_dmarc.strong.test", "TXT"): ["v=DMARC1; p=reject; rua=mailto:reports@strong.test"],
              ("strong.test", "CAA"): [{"tag": "issue", "value": "authority.test"}]}
    with _kit(kit, hosts=["weak.test", "strong.test"]) as lab, dns.StubServer({**weak, **strong}) as stub:
        settings = {"builtin": {"dns_servers": [lab_module.LOOPBACK], "dns_port": stub.port}}
        result = lab.run("dns-email", "weak.test", lab=settings)
        if record.ran("DNS check completes on a weak domain", result):
            rules = _rules(lab, result)
            record.add("DNS check reports an SPF record that allows everyone", "spf-allows-all" in rules, str(rules))
            record.add("DNS check reports a missing DMARC record", "dmarc-missing" in rules, str(rules))
        result = lab.run("dns-email", "strong.test", lab=settings)
        if record.ran("DNS check completes on a well-configured domain", result):
            rules = _rules(lab, result)
            record.add("DNS check stays quiet on a well-configured domain", not rules, str(rules))
            record.add("DNS check asked for the well-configured domain's records",
                       ("_dmarc.strong.test", "TXT") in stub.asked(), str(stub.asked()))

    with _kit(kit, hosts=["bare.test", "hardened.test"]) as lab:
        made = lab_module.certificates(lab.work, "hardened.test")
        bare = {"/": (200, {"Content-Type": "text/html", "Set-Cookie": "session=fixture; Path=/"}, b"<p>ok</p>")}
        good = {"/": (200, {
            "Content-Type": "text/html", "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
            "Set-Cookie": "session=fixture; Path=/; Secure; HttpOnly; SameSite=Lax"}, b"<p>ok</p>")}
        trust = {"builtin": {"tls_context": ssl.create_default_context(cafile=made["authority"])}}
        with HttpFixture(bare) as plain, HttpFixture(good, certificate=made["signed"]) as hardened, \
                HttpFixture(good, certificate=made["self_signed"]) as untrusted:
            result = lab.run("http-headers", f"http://bare.test:{plain.port}/")
            if record.ran("header check completes on a bare site", result):
                rules = _rules(lab, result)
                for rule in ("nosniff-missing", "csp-missing", "framing-allowed", "cookie-flags:session"):
                    record.add(f"header check reports {rule}", rule in rules, str(rules))
            result = lab.run("http-headers", f"https://hardened.test:{hardened.port}/", lab=trust)
            if record.ran("header check completes on a hardened site", result):
                rules = _rules(lab, result)
                record.add("header check stays quiet on a hardened site", not rules, str(rules))
                record.add("header check asked the hardened site exactly once", hardened.count() == 1,
                           f"{hardened.count()} requests")
            result = lab.run("http-headers", f"https://hardened.test:{untrusted.port}/", lab=trust)
            if record.ran("header check completes on an untrusted certificate", result):
                record.add("header check reports a certificate it cannot verify",
                           "certificate-not-trusted" in _rules(lab, result), str(_rules(lab, result)))


# -- Nuclei ------------------------------------------------------------------

def check_nuclei(record, kit):
    with _kit(kit, hosts=["exposed.test", "clean.test"]) as lab, HttpFixture() as decoy, \
            HttpFixture() as exposed, HttpFixture() as clean:
        exposed.routes["/.git/config"] = (200, {"Content-Type": "text/plain"}, GIT_CONFIG)
        exposed.routes["/"] = (302, {"Location": f"http://{lab_module.LOOPBACK}:{decoy.port}/"}, b"")
        settings = {}
        plain = {"scheme": "http"}
        result = lab.run("web-exposure", f"exposed.test:{exposed.port}", rate=300, options=plain, lab=settings)
        if record.ran("exposure scan completes on a site with an exposed .git/config", result):
            rules = _rules(lab, result)
            record.add("Nuclei reports the exposed .git/config", any(r.startswith("git-config") for r in rules),
                       f"reported: {rules}")
            record.add("Nuclei does not follow a redirect to another host", decoy.count() == 0,
                       f"the other host received {decoy.count()} requests")
            asked = settings["stub"].asked() if "stub" in settings else []
            record.add("Nuclei looks the target up through the pinned resolver", ("exposed.test", "A") in asked,
                       f"the resolver was asked: {asked[:5]}")
        result = lab.run("web-exposure", f"clean.test:{clean.port}", rate=300, options=plain)
        if record.ran("exposure scan completes on a clean site", result):
            record.add("Nuclei stays quiet on a clean site", not _rules(lab, result), str(_rules(lab, result)))
            total = clean.count()
            unsafe = sum(1 for method, _ in clean.requests if method in UNSAFE_METHODS)
            record.add("Nuclei reached the clean site", total >= 500, f"only {total} requests arrived")
            record.add("the exposure set is almost entirely read-only requests", unsafe <= total * 0.01,
                       f"{unsafe} of {total} requests were POST, PUT, DELETE or PATCH; the profile says "
                       "nearly all are GET, so review the template set")
        if not kit["quick"]:
            before = clean.count()
            result = lab.run("web-known-exploited", f"clean.test:{clean.port}", rate=300, options=plain)
            if record.ran("known-exploited scan completes on a clean site", result):
                record.add("known-exploited scan stays quiet on a clean site", not _rules(lab, result),
                           str(_rules(lab, result)))
                record.add("known-exploited scan reached the clean site", clean.count() - before >= 300,
                           f"only {clean.count() - before} requests arrived")


# -- testssl.sh --------------------------------------------------------------

def check_testssl(record, kit):
    with _kit(kit, hosts=["tls.test"]) as lab:
        made = lab_module.certificates(lab.work, "tls.test")
        with TlsFixture(made["self_signed"]) as untrusted, TlsFixture(made["signed"]) as trusted:
            result = lab.run("tls-certificate", f"tls.test:{untrusted.port}")
            if record.ran("certificate check completes on a self-signed certificate", result):
                record.add("testssl.sh reports a self-signed certificate",
                           "cert_chain_of_trust" in _rules(lab, result), str(_rules(lab, result)))
            trust = {"env": {"ADDTL_CA_FILES": made["authority"]}}
            result = lab.run("tls-certificate", f"tls.test:{trusted.port}", lab=trust)
            if record.ran("certificate check completes on a trusted certificate", result):
                record.add("testssl.sh accepts a certificate from a trusted authority",
                           "cert_chain_of_trust" not in _rules(lab, result), str(_rules(lab, result)))
                record.add("testssl.sh reached the trusted fixture", trusted.connections >= 5,
                           f"only {trusted.connections} connections arrived")
            if not kit["quick"]:
                before = trusted.connections
                result = lab.run("tls-full", f"tls.test:{trusted.port}", lab=trust)
                if record.ran("full TLS audit completes", result):
                    record.add("full TLS audit reached the fixture", trusted.connections - before >= 50,
                               f"only {trusted.connections - before} connections arrived")


# -- ssh-audit ---------------------------------------------------------------

def check_ssh_audit(record, kit):
    weak = SshFixture(["diffie-hellman-group1-sha1", "curve25519-sha256"], ["ssh-rsa", "ssh-ed25519"],
                      ["3des-cbc", "aes256-ctr"], ["hmac-md5", "hmac-sha2-256-etm@openssh.com"])
    strong = SshFixture(["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"], ["ssh-ed25519"],
                        ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
                        ["hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"])
    with _kit(kit) as lab, weak, strong:
        result = lab.run("ssh-audit", f"{lab_module.LOOPBACK}:{weak.port}")
        if record.ran("SSH audit completes on a server with broken algorithms", result):
            record.add("ssh-audit reports broken algorithms", "ssh-broken-algorithms" in _rules(lab, result),
                       str(_rules(lab, result)))
        result = lab.run("ssh-audit", f"{lab_module.LOOPBACK}:{strong.port}")
        if record.ran("SSH audit completes on a server with modern algorithms", result):
            record.add("ssh-audit reports no broken algorithm on a modern server",
                       "ssh-broken-algorithms" not in _rules(lab, result), str(_rules(lab, result)))
            record.add("ssh-audit reached the modern server", strong.connections >= 1, "no connection arrived")


# -- Nmap --------------------------------------------------------------------

NMAP_CANDIDATE_PORTS = (8888, 8008, 8081, 8000, 8080, 9999, 10000, 5000, 3000)


def check_nmap(record, kit):
    # Nmap's report is deliberately not read (see its licence note in the registry), so the proof
    # that it scanned is taken from the fixtures: listeners on common ports must see it connect.
    with contextlib.ExitStack() as stack:
        lab = stack.enter_context(_kit(kit))
        listeners = []
        for port in NMAP_CANDIDATE_PORTS:
            with contextlib.suppress(OSError):               # the port is in use here; try the next
                listeners.append(stack.enter_context(TcpFixture(b"220 fixture ready\r\n", port=port)))
        if not listeners:
            raise _Blocked("none of the common ports used for this check is free on this machine")
        profiles = ["net-services"] if kit["quick"] else ["net-services", "net-services-scripts"]
        for profile in profiles:
            before = sum(listener.connections for listener in listeners)
            result = lab.run(profile, lab_module.LOOPBACK, rate=300)
            if record.ran(f"{profile} completes", result):
                files = {item["file"]: item["bytes"] for item in result.record["evidence"]}
                record.add(f"{profile} writes its reports", files.get("nmap.xml", 0) > 0 and
                           files.get("nmap.txt", 0) > 0, f"evidence files: {files}")
                arrived = sum(listener.connections for listener in listeners) - before
                record.add(f"{profile} reached the open fixture ports", arrived >= 1, "no connection arrived")


# -- Gitleaks ----------------------------------------------------------------

def _fake_token():
    # Made up at run time, so nothing that looks like a credential is ever stored in this repository.
    return "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


def _contains(directory, text):
    needle = text.encode()
    return [str(path) for path in Path(directory).rglob("*") if path.is_file() and needle in path.read_bytes()]


def check_gitleaks(record, kit):
    token = _fake_token()
    root = Path(tempfile.mkdtemp(prefix="asec-code-"))
    try:
        leaky, tidy, history = root / "leaky", root / "tidy", root / "history"
        for directory in (leaky, tidy, history):
            directory.mkdir()
        (leaky / "settings.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")
        (tidy / "settings.py").write_text('TOKEN = os.environ["TOKEN"]\n', encoding="utf-8")
        with _kit(kit, paths=[leaky, tidy, history]) as lab:
            result = lab.run("secrets", str(leaky))
            if record.ran("secret scan completes on a file with a token", result):
                record.add("Gitleaks reports the token", "secret:github-pat" in _rules(lab, result),
                           str(_rules(lab, result)))
                leaked = _contains(lab.workspace.root, token)
                record.add("the token itself is stored nowhere in the workspace", not leaked, f"found in {leaked}")
            result = lab.run("secrets", str(tidy))
            if record.ran("secret scan completes on a clean directory", result):
                record.add("Gitleaks stays quiet on a clean directory", not _rules(lab, result),
                           str(_rules(lab, result)))
                report = (lab.evidence(result) / "gitleaks.json").read_text().strip()
                record.add("Gitleaks wrote a report for the clean directory", report == "[]", report[:80])
            git = shutil.which("git")
            if git:
                def commit(message):
                    for arguments in (["add", "-A"], ["-c", "user.name=fixture", "-c", "user.email=fixture@test",
                                                      "-c", "commit.gpgsign=false", "commit", "-q", "-m", message]):
                        subprocess.run([git, "-C", str(history), *arguments], check=True, capture_output=True,
                                       stdin=subprocess.DEVNULL, timeout=60)
                subprocess.run([git, "-C", str(history), "init", "-q"], check=True, capture_output=True,
                               stdin=subprocess.DEVNULL, timeout=60)
                (history / "settings.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")
                commit("add settings")
                (history / "settings.py").write_text('TOKEN = os.environ["TOKEN"]\n', encoding="utf-8")
                commit("read the token from the environment")
                result = lab.run("secrets-history", str(history))
                if record.ran("history scan completes", result):
                    record.add("Gitleaks finds a token that a later commit removed",
                               "secret:github-pat" in _rules(lab, result), str(_rules(lab, result)))
                    leaked = _contains(lab.workspace.root, token)
                    record.add("the token from history is stored nowhere in the workspace", not leaked,
                               f"found in {leaked}")
    finally:
        shutil.rmtree(root, ignore_errors=True)


# -- OSV-Scanner -------------------------------------------------------------

def check_osv_scanner(record, kit):
    root = Path(tempfile.mkdtemp(prefix="asec-code-"))
    try:
        old, unknown, none = root / "old", root / "unknown", root / "none"
        for directory in (old, unknown, none):
            directory.mkdir()
        (old / "requirements.txt").write_text("jinja2==2.4.1\n", encoding="utf-8")
        (unknown / "requirements.txt").write_text("asec-detector-fixture-package==1.0.0\n", encoding="utf-8")
        with _kit(kit, paths=[old, unknown, none], services=["api.osv.dev"]) as lab:
            result = lab.run("dependencies", str(old))
            if result.status != "completed":
                stderr = lab.evidence(result) / "stderr-1.txt" if result.record else None
                tail = stderr.read_text(errors="replace").strip().splitlines()[-1:] if stderr and \
                    stderr.is_file() else []
                raise _Blocked("OSV-Scanner could not finish; it needs to reach api.osv.dev, and this check "
                               f"cannot tell an unreachable service from a broken tool ({result.detail}; {tail})")
            rules = _rules(lab, result)
            record.add("OSV-Scanner reports a package version with published vulnerabilities",
                       any(rule.startswith("vulnerable-dependency:") for rule in rules), str(rules))
            # The parser only calls a scan complete when the log shows packages were read, so a run that
            # completes with nothing found is proof that the clean lockfile was really checked.
            result = lab.run("dependencies", str(unknown))
            if record.ran("dependency scan completes on a package with no advisories", result):
                record.add("OSV-Scanner stays quiet on a package with no advisories", not _rules(lab, result),
                           str(_rules(lab, result)))
            result = lab.run("dependencies", str(none))
            record.add("a directory with no lockfile is reported as not applicable, not as clean",
                       result.status == "not-applicable", f"the run was {result.status}")
            (old / "osv-scanner.toml").write_text('[[PackageOverrides]]\nname = "jinja2"\necosystem = "PyPI"\n'
                                                  'ignore = true\nreason = "fixture"\n', encoding="utf-8")
            result = lab.run("dependencies", str(old))
            record.add("a project that tells OSV-Scanner to ignore a package gets a warning",
                       any("own settings" in warning for warning in result.warnings), str(result.warnings))
    finally:
        shutil.rmtree(root, ignore_errors=True)


# -- workflow checkers -------------------------------------------------------

def _workflow_trees(root):
    bad, good, none = root / "bad", root / "good", root / "none"
    for directory, text in ((bad, BAD_WORKFLOW), (good, GOOD_WORKFLOW)):
        (directory / ".github" / "workflows").mkdir(parents=True)
        (directory / ".github" / "workflows" / "ci.yml").write_text(text, encoding="utf-8")
    none.mkdir()
    return bad, good, none


def check_actionlint(record, kit):
    root = Path(tempfile.mkdtemp(prefix="asec-code-"))
    try:
        bad, good, none = _workflow_trees(root)
        with _kit(kit, paths=[bad, good, none]) as lab:
            result = lab.run("workflows-lint", str(bad))
            if record.ran("workflow lint completes on a workflow with script injection", result):
                titles = [item["title"] for item in lab.findings(result)]
                record.add("actionlint reports untrusted input in a script",
                           any("Untrusted input" in title for title in titles), str(titles))
            result = lab.run("workflows-lint", str(good))
            if record.ran("workflow lint completes on a clean workflow", result):
                record.add("actionlint stays quiet on a clean workflow", not _rules(lab, result),
                           str(_rules(lab, result)))
                record.add("actionlint was given the clean workflow file",
                           any(argument.endswith("good/.github/workflows/ci.yml")
                               for argument in result.record["invocations"][0]["argv"]), "the file was not passed")
            result = lab.run("workflows-lint", str(none))
            record.add("a directory with no workflows is reported as not applicable, not as clean",
                       result.status == "not-applicable", f"the run was {result.status}")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def check_zizmor(record, kit):
    root = Path(tempfile.mkdtemp(prefix="asec-code-"))
    try:
        bad, good, _ = _workflow_trees(root)
        with _kit(kit, paths=[bad, good]) as lab:
            result = lab.run("workflows-audit", str(bad))
            if record.ran("workflow audit completes on a workflow with script injection", result):
                rules = _rules(lab, result)
                record.add("zizmor reports template injection", "zizmor:template-injection" in rules, str(rules))
                record.add("zizmor reports the dangerous trigger", "zizmor:dangerous-triggers" in rules, str(rules))
            result = lab.run("workflows-audit", str(good))
            if record.ran("workflow audit completes on a clean workflow", result):
                record.add("zizmor stays quiet on a clean workflow", not _rules(lab, result),
                           str(_rules(lab, result)))
                log = (lab.evidence(result) / "stdout-1.txt").read_text(errors="replace").strip()
                record.add("zizmor wrote a report for the clean workflow", log == "[]", log[:80])
    finally:
        shutil.rmtree(root, ignore_errors=True)


DETECTORS = {
    "builtin": check_builtin,
    "nuclei": check_nuclei,
    "testssl": check_testssl,
    "ssh-audit": check_ssh_audit,
    "nmap": check_nmap,
    "gitleaks": check_gitleaks,
    "osv-scanner": check_osv_scanner,
    "actionlint": check_actionlint,
    "zizmor": check_zizmor,
}


def check(tools, prefix, tool_ids=None, *, quick=False, report=None):
    """Run the detector checks of the adopted tools, or of the ones named. Returns every Check."""
    prefix = Path(prefix)
    kit = {"tools": tools, "prefix": prefix, "quick": quick}
    checks = []
    for tool in tools.install_order(tool_ids):
        if tool.detector is None or tool.runs_in != "session":
            continue
        record = _Recorder(tool.id, report)

        def blocked(reason, record=record):
            check = Check(record.tool, "detector check", BLOCKED, reason)
            record.checks.append(check)
            if report:
                report(check)

        problems = [problem for needed in [tool, *(tools.tools[name] for name in tool.requires)]
                    for problem in installer.verify(prefix, needed)]
        if tool.status != "adopted":
            blocked(f"{tool.name} is {tool.status}, not adopted")
        elif problems:
            blocked(problems[0])
        else:
            try:
                DETECTORS[tool.detector](record, kit)
            except (_Blocked, lab_module.LabError) as error:
                blocked(str(error))
            except Exception as error:               # a crash in a check is a failed check, not a pass
                record.add("detector check runs", False, f"{type(error).__name__}: {error}")
        checks += record.checks
    return checks
