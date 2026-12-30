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
import os
import re
import secrets
import shutil
import ssl
import string
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import dns, install as installer, lab as lab_module, runner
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
BAD_ACTION = """name: build
description: A composite action that puts its input straight into a script.
inputs:
  title:
    description: Text from whoever calls the action.
    required: true
runs:
  using: composite
  steps:
    - shell: bash
      run: echo "${{ inputs.title }}"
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
        # The same hardened site, with a certificate that has one day left of eleven. The quiet
        # result above, from a certificate that is new, is the control.
        with HttpFixture(good, certificate=made["aging"]) as aging:
            result = lab.run("http-headers", f"https://hardened.test:{aging.port}/", lab=trust)
            if record.ran("header check completes on a certificate close to its end", result):
                record.add("header check reports a certificate that is about to expire, and nothing else",
                           _rules(lab, result) == ["certificate-expires-soon"], str(_rules(lab, result)))


# -- Nuclei ------------------------------------------------------------------

def _within_estimate(record, kit, profile, sent, what):
    """A newer template set must not make a profile send more than the registry says it does.

    The guard holds a run to the approved budget by that number, so the check fails as soon as it
    is too low: measure again, then correct the estimate and the description in the registry.
    """
    stated = kit["tools"].profile(profile).requests["estimate"]
    record.add(f"{what} stays within the {stated:,} requests the profile states", sent <= stated,
               f"{sent:,} requests arrived; measure again, then correct the estimate and the description "
               f"of the profile {profile} in tools/registry.json")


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
            _within_estimate(record, kit, "web-exposure", total, "the exposure scan")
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
                _within_estimate(record, kit, "web-known-exploited", clean.count() - before,
                                 "the known-exploited scan")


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
        (leaky, tidy, history, empty, quiet, linked, large, corners, replaced, partial, hushed, ruled,
         excepted, excused) = fixtures = [root / name for name in (
             "leaky", "tidy", "history", "empty", "quiet", "linked", "large", "corners", "replaced", "partial",
             "hushed", "ruled", "excepted", "excused")]
        for directory in fixtures:
            directory.mkdir()
        # Three ways for a project to tell Gitleaks to stay quiet: a comment on the line, rules of its
        # own, and a list of findings to pass over.
        (hushed / "settings.py").write_text(f'TOKEN = "{_fake_token()}"  # gitleaks:allow\n', encoding="utf-8")
        for directory in (ruled, excepted):
            (directory / "settings.py").write_text(f'TOKEN = "{_fake_token()}"\n', encoding="utf-8")
        (ruled / ".gitleaks.toml").write_text(
            '[extend]\nuseDefault = true\n\n[allowlist]\npaths = [".*"]\n', encoding="utf-8")
        (excepted / ".gitleaksignore").write_text(
            f"settings.py:github-pat:1\n{excepted / 'settings.py'}:github-pat:1\n", encoding="utf-8")

        def again(result, without=()):
            """What the same Gitleaks command reports without some arguments and without asec's settings."""
            argv = [argument for argument in result.record["invocations"][0]["argv"] if argument not in without]
            argv[argv.index("--report-path") + 1] = str(root / "control.json")
            (root / "control.json").unlink(missing_ok=True)        # never read an earlier control's report
            subprocess.run(argv, check=False, capture_output=True, stdin=subprocess.DEVNULL, timeout=120,
                           cwd=str(root), env={"PATH": runner.SAFE_PATH, "HOME": str(root)})
            try:
                return json.loads((root / "control.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
        (leaky / "settings.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")
        (tidy / "settings.py").write_text('TOKEN = os.environ["TOKEN"]\n', encoding="utf-8")
        # Only `linked` is in scope below: what its links point to is not.
        os.symlink(leaky / "settings.py", linked / "settings.py")
        os.symlink(leaky, linked / "vendor")
        (linked / "readme.txt").write_text("nothing to see\n", encoding="utf-8")
        with open(large / "dump.sql", "w", encoding="utf-8") as dump:
            dump.write(f'INSERT INTO settings VALUES ("token", "{token}");\n')
            row = "INSERT INTO rows VALUES (1, 'a row of a database dump, repeated to fill it');\n"
            dump.write(row * (26 * 1024 * 1024 // len(row) + 1))
        (large / "readme.txt").write_text("nothing to see\n", encoding="utf-8")
        with _kit(kit, paths=fixtures) as lab:
            result = lab.run("secrets", str(leaky))
            if record.ran("secret scan completes on a file with a token", result):
                record.add("Gitleaks reports the token", "secret:github-pat" in _rules(lab, result),
                           str(_rules(lab, result)))
                leaked = _contains(lab.workspace.root, token)
                record.add("the token itself is stored nowhere in the workspace", not leaked, f"found in {leaked}")
            result = lab.run("secrets", str(hushed))
            if record.ran("secret scan completes on a token marked gitleaks:allow", result):
                # The control: the same command without the switch that disregards the comment.
                record.add("the fixture's comment does hide the token from Gitleaks when it is obeyed",
                           again(result, without=("--ignore-gitleaks-allow",)) == [],
                           "the fixture no longer shows the danger, so the next check proves nothing")
                record.add("a gitleaks:allow comment does not hide a token from the secret scan",
                           "secret:github-pat" in _rules(lab, result), str(_rules(lab, result)))
            result = lab.run("secrets", str(ruled))
            if record.ran("secret scan completes on a project with a .gitleaks.toml of its own", result):
                record.add("the fixture's .gitleaks.toml does hide the token from Gitleaks when it is obeyed",
                           again(result) == [],
                           "the fixture no longer shows the danger, so the next check proves nothing")
                record.add("a project's own .gitleaks.toml does not hide a token from the secret scan",
                           "secret:github-pat" in _rules(lab, result), str(_rules(lab, result)))
                record.add("the secret scan has nothing to warn about there", not result.warnings,
                           str(result.warnings))
            # Gitleaks has no way to disregard this file, so the run has to say that it is there.
            result = lab.run("secrets", str(excepted))
            if record.ran("secret scan completes on a project with a .gitleaksignore file", result):
                record.add("a .gitleaksignore file is named in a warning that says findings may be left out",
                           any(".gitleaksignore" in warning and "leave out" in warning
                               for warning in result.warnings), str(result.warnings))
            result = lab.run("secrets", str(tidy))
            if record.ran("secret scan completes on a clean directory", result):
                record.add("Gitleaks stays quiet on a clean directory", not _rules(lab, result),
                           str(_rules(lab, result)))
                report = (lab.evidence(result) / "gitleaks.json").read_text().strip()
                record.add("Gitleaks wrote a report for the clean directory", report == "[]", report[:80])
            result = lab.run("secrets", str(linked))
            if record.ran("secret scan completes on a directory with links that lead out of it", result):
                record.add("Gitleaks does not read through a link that leads out of the directory",
                           not _rules(lab, result), str(_rules(lab, result)))
            result = lab.run("secrets", str(large))
            if record.ran("secret scan completes on a directory with a file over the size limit", result):
                record.add("a file too large for Gitleaks to search is named in a warning, not passed over",
                           any("dump.sql" in warning and "not searched" in warning for warning in result.warnings),
                           str(result.warnings))
            # A clean report says nothing about what was read; the parser asks the log for proof.
            result = lab.run("secrets", str(empty))
            record.add("a directory with nothing to read is reported as not applicable, not as clean",
                       result.status == "not-applicable", f"the run was {result.status}")
            result = lab.run("secrets-history", str(tidy))
            record.add("a directory that is not a Git repository is reported as not applicable, not as clean",
                       result.status == "not-applicable", f"the run was {result.status}: {result.detail}")
            git = shutil.which("git")
            record.add("git is installed, which the history scan needs", bool(git), "git is not on the PATH")
            if git:
                def run_git(directory, *arguments, check=True):
                    return subprocess.run(
                        [git, "-C", str(directory), "-c", "user.name=fixture", "-c", "user.email=fixture@test",
                         "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *arguments],
                        check=check, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60).stdout

                def commit(directory, message):
                    run_git(directory, "add", "-A")
                    run_git(directory, "commit", "-q", "-m", message)

                def put(directory, name, text, message=None):
                    (directory / name).write_text(text, encoding="utf-8")
                    if message:
                        commit(directory, message)

                def files(result):
                    return sorted({item["detail"]["file"] for item in lab.findings(result)})

                run_git(history, "init", "-q")
                (history / "settings.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")
                commit(history, "add settings")
                (history / "settings.py").write_text('TOKEN = os.environ["TOKEN"]\n', encoding="utf-8")
                commit(history, "read the token from the environment")
                result = lab.run("secrets-history", str(history))
                if record.ran("history scan completes", result):
                    record.add("Gitleaks finds a token that a later commit removed",
                               "secret:github-pat" in _rules(lab, result), str(_rules(lab, result)))
                    leaked = _contains(lab.workspace.root, token)
                    record.add("the token from history is stored nowhere in the workspace", not leaked,
                               f"found in {leaked}")
                    place = result.record["invocations"][0]["argv"][-1]
                    record.add("Gitleaks was given a clean copy of the repository, not the repository",
                               place.endswith("/.home/repository.git") and not Path(place).exists(), place)

                run_git(quiet, "init", "-q")
                (quiet / "settings.py").write_text('TOKEN = os.environ["TOKEN"]\n', encoding="utf-8")
                commit(quiet, "add settings")
                result = lab.run("secrets-history", str(quiet))
                if record.ran("history scan completes on a repository with no secrets", result):
                    record.add("Gitleaks stays quiet on a history with no secrets", not _rules(lab, result),
                               str(_rules(lab, result)))

                # A repository that lists its own secret in a .gitleaksignore, by the name Gitleaks gave it.
                run_git(excused, "init", "-q")
                put(excused, "settings.py", f'TOKEN = "{_fake_token()}"\n', "add settings")
                put(excused, "settings.py", 'TOKEN = os.environ["TOKEN"]\n', "read the token from the environment")
                result = lab.run("secrets-history", str(excused))
                names = sorted({item["Fingerprint"] for report in sorted(lab.evidence(result).glob("gitleaks-*.json"))
                                for item in json.loads(report.read_text(encoding="utf-8"))
                                if isinstance(item, dict) and item.get("Fingerprint")}) if result.record else []
                if names:
                    put(excused, ".gitleaksignore", "".join(f"{name}\n" for name in names), "pass over our token")
                    # The control: Gitleaks on the repository itself, where it finds and obeys that file.
                    (root / "control.json").unlink(missing_ok=True)
                    subprocess.run(
                        [result.record["invocations"][0]["argv"][0], "git", "--redact", "--no-banner", "--no-color",
                         "--report-format", "json", "--report-path", str(root / "control.json"), "--exit-code", "0",
                         str(excused)],
                        check=False, capture_output=True, stdin=subprocess.DEVNULL, timeout=120, cwd=str(root),
                        env={**runner._base_environment(root),
                             "GITLEAKS_CONFIG_TOML": "[extend]\nuseDefault = true\n"})
                    try:
                        obeyed = json.loads((root / "control.json").read_text(encoding="utf-8")) == []
                    except (OSError, ValueError):
                        obeyed = False
                    result = lab.run("secrets-history", str(excused))
                    if record.ran("history scan completes on a repository with a .gitleaksignore file", result):
                        record.add("the fixture's .gitleaksignore does hide the token from Gitleaks when it is "
                                   "obeyed", obeyed, "the fixture no longer shows the danger, so the next check "
                                                     "proves nothing")
                        record.add("a project's .gitleaksignore does not hide a token from the history scan",
                                   "secret:github-pat" in _rules(lab, result), str(_rules(lab, result)))
                else:
                    record.add("history scan reports the token of the .gitleaksignore fixture, by a name to list",
                               False, f"the run was {result.status}: {result.detail}")

                # The scanned repository's own settings: Git's can run programs, Gitleaks' can hide findings.
                mark = root / "program-ran"
                (history / ".gitattributes").write_text("*.py diff=fixture\n", encoding="utf-8")
                (history / ".gitleaks.toml").write_text(
                    '[extend]\nuseDefault = true\n\n[allowlist]\npaths = [".*"]\n', encoding="utf-8")
                commit(history, "settings of its own")
                run_git(history, "config", "diff.fixture.textconv", f"sh -c 'touch {mark}; cat \"$1\"' --")
                run_git(history, "log", "-p", "-U0", "--all")
                dangerous = mark.exists()
                mark.unlink(missing_ok=True)
                result = lab.run("secrets-history", str(history))
                if record.ran("history scan completes on a repository with settings of its own", result):
                    record.add("the fixture's Git settings do run a program when Git reads it directly",
                               dangerous, "the fixture no longer shows the danger, so the next check proves nothing")
                    record.add("the history scan runs no program named in the repository's Git settings",
                               not mark.exists(), "the program ran")
                    record.add("the repository's own Gitleaks settings do not hide the token from the history scan",
                               "secret:github-pat" in _rules(lab, result), str(_rules(lab, result)))

                # What no ordinary listing of commits shows. Each file below holds a token of its own
                # in one place only: a commit that was amended away, two stashes, and a merge commit.
                run_git(corners, "init", "-q")
                for name in ("amended.py", "stashed.py", "wide.py"):
                    put(corners, name, "VALUE = 1\n")
                put(corners, "allowed.py", f'TOKEN = "{_fake_token()}"  # gitleaks:allow\n')
                commit(corners, "files")
                put(corners, "amended.py", f'TOKEN = "{_fake_token()}"\n', "oops")
                put(corners, "amended.py", "VALUE = 2\n")
                run_git(corners, "add", "-A")
                run_git(corners, "commit", "-q", "--amend", "-m", "better")
                put(corners, "stashed.py", f'TOKEN = "{_fake_token()}"\n')
                run_git(corners, "stash", "-q")
                put(corners, "wide.py", f'TOKEN = "{_fake_token()}"\n')
                put(corners, "untracked.py", f'TOKEN = "{_fake_token()}"\n')
                run_git(corners, "stash", "-q", "-u")
                run_git(corners, "checkout", "-q", "-b", "side")
                put(corners, "side.py", "VALUE = 3\n", "side work")
                run_git(corners, "checkout", "-q", "main")
                put(corners, "main.py", "VALUE = 4\n", "main work")
                run_git(corners, "merge", "-q", "--no-ff", "--no-commit", "side")
                put(corners, "merged.py", f'TOKEN = "{_fake_token()}"\n', "merge side")
                # The control: what Gitleaks is shown when it lists commits its own way.
                plain, name = set(), ""
                for line in run_git(corners, "log", "-p", "-U0", *runner.HISTORY_OPTIONS.split()).splitlines():
                    if line.startswith("+++ b/"):
                        name = line[6:]
                    elif line.startswith("+") and "ghp_" in line:
                        plain.add(name)
                modern = (runner._git_version(git, dict(os.environ), str(root)) or (0, 0)) >= runner.REMERGE_GIT
                result = lab.run("secrets-history", str(corners))
                if record.ran("history scan completes on a repository with stashes and a rewritten commit", result):
                    record.add("an ordinary listing of the fixture's commits shows none of the tokens looked "
                               "for next", not plain & {"amended.py", "stashed.py", "wide.py", "merged.py"},
                               f"it shows those in {sorted(plain)}, so the next checks prove nothing")
                    found = files(result)
                    record.add("Gitleaks finds a token in a commit that was amended away",
                               "amended.py" in found, str(found))
                    record.add("Gitleaks finds a token in a file that a stash made with -u took out of the directory",
                               "untracked.py" in found, str(found))
                    record.add("a gitleaks:allow comment does not hide a token from the history scan",
                               "allowed.py" in found, str(found))
                    if modern:
                        record.add("Gitleaks finds a token that only an older stash holds",
                                   "stashed.py" in found, str(found))
                        record.add("Gitleaks finds a token among the unstaged changes of a stash made with -u",
                                   "wide.py" in found, str(found))
                        record.add("Gitleaks finds a token that only a merge commit added",
                                   "merged.py" in found, str(found))
                        record.add("the history scan has nothing to warn about there", not result.warnings,
                                   str(result.warnings))
                    else:
                        record.add("an older Git is named in a warning that says what was not searched",
                                   any("cannot show what a merge commit itself changed" in warning
                                       for warning in result.warnings), str(result.warnings))

                # A replacement ref makes Git show another commit in place of the one that holds the token.
                run_git(replaced, "init", "-q")
                put(replaced, "settings.py", "VALUE = 1\n", "files")
                put(replaced, "settings.py", f'TOKEN = "{_fake_token()}"\n', "with the token")
                bad = run_git(replaced, "rev-parse", "HEAD").strip()
                put(replaced, "settings.py", "VALUE = 2\n", "take it out")
                run_git(replaced, "checkout", "-q", "--detach", f"{bad}~1")
                put(replaced, "settings.py", "VALUE = 2\n", "without the token")
                clean = run_git(replaced, "rev-parse", "HEAD").strip()
                run_git(replaced, "checkout", "-q", "main")
                run_git(replaced, "replace", bad, clean)
                run_git(replaced, "reflog", "expire", "--expire=now", "--all")
                shown = run_git(replaced, "log", "-p", "--all")
                result = lab.run("secrets-history", str(replaced))
                if record.ran("history scan completes on a repository with a replacement ref", result):
                    record.add("the fixture's replacement ref does hide the token when Git reads it directly",
                               "ghp_" not in shown, "the fixture no longer hides it, so the next check proves nothing")
                    record.add("Gitleaks finds a token in a commit that a replacement ref hides",
                               "secret:github-pat" in _rules(lab, result), str(_rules(lab, result)))

                # A repository can claim to be a partial clone. Git then fetches what is missing from
                # wherever its settings say, with a program they name.
                run_git(partial, "init", "-q")
                put(partial, "settings.py", "VALUE = 1\n", "files")
                blob = run_git(partial, "rev-parse", "HEAD:settings.py").strip()
                (partial / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
                (partial / ".git" / "more.cfg").write_text(
                    f'[remote "origin"]\n\turl = {root / "elsewhere"}\n\tpromisor = true\n'
                    f'\tuploadpack = touch {mark};\n', encoding="utf-8")
                with open(partial / ".git" / "config", "a", encoding="utf-8") as settings:
                    settings.write("[include]\n\tpath = more.cfg\n")
                # GIT_NO_LAZY_FETCH=0 turns off the refusal Git has had since 2024, as on an older Git.
                subprocess.run([git, "clone", "--mirror", "--no-local", "--quiet", "--",
                                str(partial / ".git"), str(root / "plain-copy.git")],
                               env={**os.environ, "GIT_NO_LAZY_FETCH": "0"}, check=False, capture_output=True,
                               stdin=subprocess.DEVNULL, timeout=60)
                dangerous = mark.exists()
                mark.unlink(missing_ok=True)
                result = lab.run("secrets-history", str(partial))
                record.add("the fixture's settings do run a program when Git copies it without precautions",
                           dangerous, "the fixture no longer shows the danger, so the next check proves nothing")
                record.add("the history scan runs no program named by a repository that claims to be a partial "
                           "clone", not mark.exists(), "the program ran")
                record.add("a repository that Git cannot copy whole fails the history scan, and is not called "
                           "clean", result.status == "failed", f"the run was {result.status}: {result.detail}")
    finally:
        shutil.rmtree(root, ignore_errors=True)


# -- OSV-Scanner -------------------------------------------------------------

# An advisory that exists only here. The stand-in for api.osv.dev names it for the fixture's package.
_OSV_ADVISORY = {
    "id": "ASEC-FIXTURE-0001", "modified": "2026-01-01T00:00:00Z", "published": "2026-01-01T00:00:00Z",
    "summary": "A fixture advisory", "details": "Not a real advisory: it exists only in asec's detector check.",
    "affected": [{"package": {"name": "asec-detector-fixture-package", "ecosystem": "PyPI"},
                  "versions": ["1.0.0"]}],
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
}


def _osv_answer(_method, path, body):
    """What the stand-in for api.osv.dev says."""
    if path.endswith("/querybatch") and isinstance(body, dict):
        named = {"id": _OSV_ADVISORY["id"], "modified": _OSV_ADVISORY["modified"]}
        affected = _OSV_ADVISORY["affected"][0]["package"]["name"]
        return {"results": [{"vulns": [named]} if _named(query) == affected else {}
                            for query in body.get("queries") or []]}
    if path == "/v1/vulns/" + _OSV_ADVISORY["id"]:
        return _OSV_ADVISORY
    if "determineversion" in path:
        return {"matches": []}                    # no file is recognized
    return {}


def _named(query):
    """The package name in one of OSV-Scanner's queries, or None when it has none."""
    package = query.get("package") if isinstance(query, dict) else None
    return package.get("name") if isinstance(package, dict) else None


def _osv_query_is_plain(query):
    """Whether a query holds a package's name, ecosystem and version, or one commit id, and nothing more."""
    if not isinstance(query, dict):
        return False
    if set(query) == {"commit"}:
        return isinstance(query["commit"], str) and bool(_COMMIT_ID.fullmatch(query["commit"]))
    return (set(query) == {"package", "version"} and isinstance(query["version"], str)
            and isinstance(query["package"], dict) and set(query["package"]) == {"name", "ecosystem"}
            and all(isinstance(value, str) for value in query["package"].values()))


_COMMIT_ID = re.compile(r"[0-9a-f]{40}")
# A dependency that a lockfile pins to a commit of a repository. Neither exists.
_PINNED_COMMIT = "0123456789abcdef0123456789abcdef01234567"
_PINNED_FROM = "code.example.test"


@contextlib.contextmanager
def _proxy_only(proxy, authority):
    """For the block, this process has one proxy, `proxy`, and trusts the authority in the file `authority`.

    The runner hands these settings to a tool that is allowed to ask an outside
    service, so such a tool can reach the stand-in and nothing else.
    """
    before = {name: os.environ.get(name) for name in runner.PROXY_VARIABLES}
    for name in runner.PROXY_VARIABLES:
        os.environ.pop(name, None)
    os.environ.update(HTTPS_PROXY=proxy, https_proxy=proxy, HTTP_PROXY=proxy, http_proxy=proxy,
                      SSL_CERT_FILE=authority)
    try:
        yield
    finally:
        for name, value in before.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def check_osv_scanner(record, kit):
    root = Path(tempfile.mkdtemp(prefix="asec-code-"))
    try:
        old, unknown, none, linked, cut, cut_clean, ignored, described = fixtures = [root / name for name in (
            "old", "unknown", "none", "linked", "cut", "cut-clean", "ignored", "described")]
        for directory in fixtures:
            directory.mkdir()
        # A project with two lockfiles, one of them with a dependency pinned to a commit of a
        # repository, and a C file where a copied library would be.
        (described / "libs" / "copied").mkdir(parents=True)
        (described / "libs" / "copied" / "private_name.c").write_text("int fixture(void) { return 1; }\n",
                                                                      encoding="utf-8")
        (described / "requirements.txt").write_text("asec-detector-fixture-package==1.0.0\n", encoding="utf-8")
        (described / "package-lock.json").write_text(json.dumps({
            "name": "fixture", "version": "1.0.0", "lockfileVersion": 3, "packages": {
                "": {"name": "fixture", "version": "1.0.0"},
                "node_modules/pinned": {
                    "version": "1.0.0",
                    "resolved": f"git+ssh://git@{_PINNED_FROM}/private/pinned.git#{_PINNED_COMMIT}"}}}),
            encoding="utf-8")
        # A project whose .gitignore names the one lockfile that lists a vulnerable package.
        for name, line in (("kept", "asec-detector-fixture-package==1.0.0\n"), ("hidden", "jinja2==2.4.1\n")):
            (ignored / name).mkdir()
            (ignored / name / "requirements.txt").write_text(line, encoding="utf-8")
        (ignored / ".gitignore").write_text("hidden/\n", encoding="utf-8")

        def again(result, *dropped):
            """Run the same command without some options, each given as (option, how many values follow).

            Returns OSV-Scanner's report, or None when it wrote none.
            """
            argv = list(result.record["invocations"][0]["argv"])
            for option, values in dropped:
                del argv[argv.index(option):argv.index(option) + 1 + values]
            argv[argv.index("--output-file") + 1] = str(root / "control.json")
            if "--config" in argv:
                # The blank settings file of the run went with its throwaway directory.
                (root / "blank").write_bytes(b"")
                argv[argv.index("--config") + 1] = str(root / "blank")
            (root / "control.json").unlink(missing_ok=True)
            (root / "tmp").mkdir(exist_ok=True)
            subprocess.run(argv, check=False, capture_output=True, stdin=subprocess.DEVNULL, timeout=300,
                           cwd=str(root), env={
                               **runner._base_environment(root), "NO_COLOR": "1",
                               **{name: os.environ[name] for name in runner.PROXY_VARIABLES
                                  if os.environ.get(name)}})
            try:
                return json.loads((root / "control.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None

        def quiet_without(result, option, values=0):
            """Whether OSV-Scanner reports no vulnerability when the same command lacks `option`."""
            report = again(result, (option, values))
            try:
                return not any(package.get("vulnerabilities") for item in report.get("results") or []
                               for package in item.get("packages") or [])
            except AttributeError:
                return False
        (old / "requirements.txt").write_text("jinja2==2.4.1\n", encoding="utf-8")
        (unknown / "requirements.txt").write_text("asec-detector-fixture-package==1.0.0\n", encoding="utf-8")
        os.symlink(old / "requirements.txt", linked / "requirements.txt")
        os.symlink(old, linked / "vendor")
        (cut / "requirements.txt").write_text("jinja2==2.4.1\n", encoding="utf-8")
        (cut_clean / "requirements.txt").write_text("asec-detector-fixture-package==1.0.0\n", encoding="utf-8")
        for directory in (cut, cut_clean):
            (directory / "package-lock.json").write_text('{"name": "fixture", "lockfileVersion": 3, "packages": {',
                                                         encoding="utf-8")
        with _kit(kit, paths=fixtures, services=["api.osv.dev"]) as lab:
            # What leaves this machine. A stand-in answers in place of api.osv.dev and records each
            # request, so this part sends nothing anywhere and needs no network.
            (root / "certificates").mkdir()
            made = lab_module.certificates(root / "certificates", "api.osv.dev")
            with lab_module.OutsideService(made["signed"], _osv_answer) as service, \
                    _proxy_only(service.proxy, made["authority"]):
                result = lab.run("dependencies", str(described))
                hosts, asked, heads = sorted(set(service.hosts)), list(service.requests), list(service.heads)
                service.clear()
                if result.record:
                    # The control: the same command with OSV-Scanner's own choice of readers.
                    again(result, ("--x-no-default-plugins", 0), ("--x-plugins", 1), ("--x-plugins", 1))
                control = list(service.requests)
            if record.ran("dependency scan completes against a stand-in for api.osv.dev", result):
                record.add("the dependency scan asks api.osv.dev and no other service",
                           hosts == ["api.osv.dev:443"], str(hosts))
                advisory = ("GET", "/v1/vulns/" + _OSV_ADVISORY["id"], None)
                questions = [item for item in asked if item != advisory]
                queries = [query for _, _, body in questions if isinstance(body, dict)
                           for query in body.get("queries") or []]
                shown = "; ".join(f"{method} {path} {str(body)[:300]}" for method, path, body in asked)
                record.add("the dependency scan sends a package's name, version and ecosystem, or the commit id "
                           "of a dependency pinned to one, and nothing else",
                           bool(queries) and all(
                               method == "POST" and path == "/v1/querybatch" and isinstance(body, dict)
                               and set(body) == {"queries"} for method, path, body in questions)
                           and all(_osv_query_is_plain(query) for query in queries),
                           shown or "no request was recorded")
                record.add("the fixture has a dependency of each kind, so both were looked at",
                           {"commit": _PINNED_COMMIT} in queries
                           and any(_named(query) == "asec-detector-fixture-package" for query in queries), shown)
                # Nothing about the directory itself: not its path, not a file's name, not where a
                # dependency is fetched from. Looked for in every part of every request.
                private = (str(root), "described", "private_name", "requirements.txt", "package-lock", _PINNED_FROM)
                said = [f"{method} {path} {json.dumps(head)} {json.dumps(body)}" if not isinstance(body, bytes)
                        else f"{method} {path} {json.dumps(head)} {body.decode('latin-1')}"
                        for (method, path, body), head in zip(asked, heads, strict=True)]
                told = sorted({word for word in private for text in said if word in text})
                record.add("no request names the directory, a file in it or the repository a dependency "
                           "comes from", bool(said) and not told, f"found in a request: {told}")
                record.add("it then asks for the advisory it was told of, by its id", advisory in asked, shown)
                found = [(item["rule"], item["severity"]) for item in lab.findings(result)]
                record.add("an advisory that the service names becomes a finding with its severity",
                           found == [("vulnerable-dependency:" + _OSV_ADVISORY["id"], "critical")], str(found))
                record.add("left to its own choice of readers, OSV-Scanner does describe the fixture's C file "
                           "to api.osv.dev",
                           any("determineversion" in path and "private_name.c" in str(body)
                               for _, path, body in control),
                           "the fixture no longer shows the danger, so the check before proves nothing")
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
            result = lab.run("dependencies", str(linked))
            record.add("OSV-Scanner does not read a lockfile through a link that leads out of the directory",
                       result.status == "not-applicable", f"the run was {result.status}: {result.detail}")
            # OSV-Scanner leaves a lockfile it cannot read out of its report. With vulnerabilities found
            # elsewhere it ends as usual; with none it ends with its error code, and the run fails.
            result = lab.run("dependencies", str(cut))
            if record.ran("dependency scan completes beside a lockfile that is cut short", result):
                record.add("a lockfile OSV-Scanner cannot read is named in a warning, not passed over",
                           any("package-lock.json" in warning and "not checked" in warning
                               for warning in result.warnings), str(result.warnings))
            result = lab.run("dependencies", str(cut_clean))
            record.add("a lockfile OSV-Scanner cannot read never leaves a clean result",
                       result.status == "failed" or any("package-lock.json" in warning
                                                        for warning in result.warnings),
                       f"the run was {result.status} with warnings {result.warnings}")
            # A project cannot take a package out of the scan with settings of its own.
            (old / "osv-scanner.toml").write_text('[[PackageOverrides]]\nname = "jinja2"\necosystem = "PyPI"\n'
                                                  'ignore = true\nreason = "fixture"\n', encoding="utf-8")
            result = lab.run("dependencies", str(old))
            if record.ran("dependency scan completes on a project with an osv-scanner.toml of its own", result):
                # The control: the same command without the blank settings file it is given.
                record.add("the fixture's osv-scanner.toml does hide the package from OSV-Scanner when it is "
                           "obeyed", quiet_without(result, "--config", values=1),
                           "the fixture no longer shows the danger, so the next check proves nothing")
                rules = _rules(lab, result)
                record.add("a project's own osv-scanner.toml does not hide a vulnerable package from the "
                           "dependency scan", any(rule.startswith("vulnerable-dependency:") for rule in rules),
                           str(rules))
            # Nor can it take a lockfile out of the scan by naming it in .gitignore.
            result = lab.run("dependencies", str(ignored))
            if record.ran("dependency scan completes on a project whose .gitignore names a lockfile", result):
                record.add("the fixture's .gitignore does hide the lockfile from OSV-Scanner when it is obeyed",
                           quiet_without(result, "--no-ignore"),
                           "the fixture no longer shows the danger, so the next check proves nothing")
                places = [item["location"] for item in lab.findings(result)]
                record.add("a lockfile that .gitignore names is scanned like any other",
                           any(place.startswith("hidden/requirements.txt") for place in places), str(places))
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
        # A copy of the bad workflow in a repository whose own settings tell actionlint to report nothing.
        # actionlint reads such settings only where it finds a repository, hence the .git directory.
        configured = root / "configured"
        (configured / ".github" / "workflows").mkdir(parents=True)
        (configured / ".git").mkdir()
        (configured / ".github" / "workflows" / "ci.yml").write_text(BAD_WORKFLOW, encoding="utf-8")
        (configured / ".github" / "actionlint.yaml").write_text(
            'paths:\n  "**/*.yml":\n    ignore:\n      - ".+"\n', encoding="utf-8")
        with _kit(kit, paths=[bad, good, none, configured]) as lab:
            result = lab.run("workflows-lint", str(bad))
            if record.ran("workflow lint completes on a workflow with script injection", result):
                titles = [item["title"] for item in lab.findings(result)]
                record.add("actionlint reports untrusted input in a script",
                           any("Untrusted input" in title for title in titles), str(titles))
            result = lab.run("workflows-lint", str(configured))
            if record.ran("workflow lint completes on a project with actionlint settings of its own", result):
                # The control: the same command without the blank settings file it is given.
                argv = list(result.record["invocations"][0]["argv"])
                del argv[argv.index("-config-file"):argv.index("-config-file") + 2]
                done = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=120,
                                      stdin=subprocess.DEVNULL, cwd=str(root),
                                      env={"PATH": runner.SAFE_PATH, "HOME": str(root)})
                record.add("the fixture's settings do hide the finding from actionlint when they are obeyed",
                           done.stdout.strip() == "[]", f"actionlint said {done.stdout.strip()[:120]!r}, so the "
                                                        "next check proves nothing")
                titles = [item["title"] for item in lab.findings(result)]
                record.add("a project's own actionlint settings do not hide untrusted input in a script",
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
            # `none` is the only directory in scope here; the workflow the link points to is not.
            (none / ".github" / "workflows").mkdir(parents=True)
            os.symlink(bad / ".github" / "workflows" / "ci.yml", none / ".github" / "workflows" / "ci.yml")
            result = lab.run("workflows-lint", str(none))
            record.add("a workflow that is a link out of the directory is not handed to actionlint",
                       result.status == "not-applicable", f"the run was {result.status}: {result.detail}")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def check_zizmor(record, kit):
    root = Path(tempfile.mkdtemp(prefix="asec-code-"))
    try:
        bad, good, none = _workflow_trees(root)
        # Two more copies of the bad workflow, each with a way for a project to tell zizmor to stay quiet.
        hushed, configured = root / "hushed", root / "configured"
        for directory in (hushed, configured):
            (directory / ".github" / "workflows").mkdir(parents=True)
        (hushed / ".github" / "workflows" / "ci.yml").write_text("".join(
            line + ("  # zizmor: ignore[dangerous-triggers]" if line.endswith("pull_request_target:") else
                    "  # zizmor: ignore[template-injection]" if "pull_request.title" in line else "") + "\n"
            for line in BAD_WORKFLOW.splitlines()), encoding="utf-8")
        (configured / ".github" / "workflows" / "ci.yml").write_text(BAD_WORKFLOW, encoding="utf-8")
        (configured / ".github" / "zizmor.yml").write_text(
            "rules:\n  template-injection:\n    ignore:\n      - ci.yml\n"
            "  dangerous-triggers:\n    disable: true\n", encoding="utf-8")
        wanted = {"zizmor:template-injection", "zizmor:dangerous-triggers"}
        with _kit(kit, paths=[bad, good, none, hushed, configured]) as lab:
            result = lab.run("workflows-audit", str(bad))
            if record.ran("workflow audit completes on a workflow with script injection", result):
                rules = _rules(lab, result)
                record.add("zizmor reports template injection", "zizmor:template-injection" in rules, str(rules))
                record.add("zizmor reports the dangerous trigger", "zizmor:dangerous-triggers" in rules, str(rules))
            for directory, what, control in (
                    (hushed, "zizmor: ignore comments",
                     "the fixture's comments do hide both findings from zizmor when they are obeyed"),
                    (configured, "its own zizmor settings",
                     "the fixture's settings file does hide both findings from zizmor when it is obeyed")):
                result = lab.run("workflows-audit", str(directory))
                if not record.ran(f"workflow audit completes on a project with {what}", result):
                    continue
                # The control: the same command without the switches that disregard them.
                argv = [argument for argument in result.record["invocations"][0]["argv"]
                        if argument not in ("--no-config", "--no-ignores")]
                done = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=120,
                                      stdin=subprocess.DEVNULL, cwd=str(root),
                                      env={"PATH": runner.SAFE_PATH, "HOME": str(root)})
                try:
                    obeyed = {"zizmor:" + item["ident"] for item in json.loads(done.stdout)}
                except (ValueError, TypeError, KeyError):
                    obeyed = wanted
                record.add(control, not obeyed & wanted,
                           f"still reported: {sorted(obeyed & wanted)}, so the next check proves nothing")
                rules = set(_rules(lab, result))
                record.add(f"a project cannot hide a finding from the workflow audit with {what}",
                           wanted <= rules, f"reported: {sorted(rules)}")
            result = lab.run("workflows-audit", str(good))
            if record.ran("workflow audit completes on a clean workflow", result):
                record.add("zizmor stays quiet on a clean workflow", not _rules(lab, result),
                           str(_rules(lab, result)))
                log = (lab.evidence(result) / "stdout-1.txt").read_text(errors="replace").strip()
                record.add("zizmor wrote a report for the clean workflow", log == "[]", log[:80])
                # The parser checks the files handed over against the ones zizmor logs as finished.
                record.add("zizmor's log confirms that it audited the clean workflow", not result.warnings,
                           str(result.warnings))
            result = lab.run("workflows-audit", str(none))
            record.add("a directory with no workflows is reported as not applicable, not as failed or clean",
                       result.status == "not-applicable", f"the run was {result.status}: {result.detail}")

            # A project cannot keep its workflows out of the audit by naming them in .gitignore.
            (bad / ".gitignore").write_text(".github/\n", encoding="utf-8")
            result = lab.run("workflows-audit", str(bad))
            if record.ran("workflow audit completes on workflows that .gitignore names", result):
                record.add("zizmor audits a workflow that .gitignore names",
                           "zizmor:template-injection" in _rules(lab, result), str(_rules(lab, result)))

            # An action definition can sit anywhere in a repository.
            (good / "tools" / "build").mkdir(parents=True)
            (good / "tools" / "build" / "action.yml").write_text(BAD_ACTION, encoding="utf-8")
            result = lab.run("workflows-audit", str(good))
            if record.ran("workflow audit completes on an action definition deep in the directory", result):
                record.add("zizmor reports template injection in the action definition",
                           "zizmor:template-injection" in _rules(lab, result), str(_rules(lab, result)))
            (good / "tools" / "build" / "action.yml").unlink()

            # A link is never followed: the workflow it points to is outside the directory in scope.
            os.symlink(bad / ".github" / "workflows" / "ci.yml", good / ".github" / "workflows" / "linked.yml")
            result = lab.run("workflows-audit", str(good))
            if record.ran("workflow audit completes beside a link that leads out of the directory", result):
                record.add("a workflow that is a link out of the directory is not handed to zizmor",
                           not _rules(lab, result), str(_rules(lab, result)))
            (good / ".github" / "workflows" / "linked.yml").unlink()

            # A file zizmor cannot read is passed over by zizmor; the run must say so.
            (good / ".github" / "workflows" / "cut.yml").write_text(
                "name: cut\non: push\njobs:\n  build:\n    steps:\n      - run: true\n     - bad: [\n",
                encoding="utf-8")
            result = lab.run("workflows-audit", str(good))
            if record.ran("workflow audit completes beside a workflow that is cut short", result):
                record.add("a workflow zizmor cannot read is named in a warning, not passed over",
                           any("cut.yml" in warning and "not audited" in warning for warning in result.warnings),
                           str(result.warnings))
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
