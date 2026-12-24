"""Checks written in this repository, run by the runner like any other profile.

tcp-ports     which common TCP ports accept a connection
dns-email     public DNS records that protect a domain's e-mail and certificates
http-headers  security headers and cookie flags of one HTTP response, and a certificate close to its end

Each takes a Context and returns an Outcome. They connect only to the addresses
the scope guard checked, at the rate it approved, and stop when asked to.
"""

import concurrent.futures
import contextlib
import http.client
import ipaddress
import itertools
import json
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__, dns
from .errors import AsecError

USER_AGENT = f"asec/{__version__} (authorized security check)"

# Common service ports, chosen by hand for this toolkit: remote access, mail, web, file sharing,
# directory services, databases, message brokers, container and cluster control, and management consoles.
PORTS = (
    22, 80, 443, 21, 23, 25, 53, 110, 143, 445, 3389, 8080, 8443, 3306, 5432, 1433, 1521,
    135, 139, 389, 636, 88, 111, 465, 587, 993, 995, 2049, 873, 548, 515, 631,
    5900, 5985, 5986, 1723, 1080, 3268, 6379, 27017, 9200, 9300, 11211, 5672, 15672, 1883,
    2375, 2376, 2379, 6443, 10250, 4369, 5601, 9090, 9100, 3000, 5000, 7001, 8000, 8006, 8081, 8888,
    9000, 10000, 50000,
)

# Why an open port deserves a second look. Each is a lead for a person to check from the
# position the scan ran at, not a proven weakness.
EXPOSED = {
    23: ("medium", "Telnet", "Telnet sends logins and everything typed in clear text."),
    21: ("low", "FTP", "FTP sends passwords in clear text unless the client asks for TLS."),
    2375: ("high", "Docker API without TLS",
           "By convention this port serves the Docker API with no encryption and no login; "
           "whoever can reach it can control the host."),
    6379: ("medium", "Redis", "Redis is often run without a password."),
    11211: ("medium", "Memcached", "Memcached has no login by default."),
    27017: ("medium", "MongoDB", "MongoDB installations are sometimes left without access control."),
    9200: ("medium", "Elasticsearch", "Elasticsearch is sometimes left without access control."),
    2379: ("medium", "etcd", "etcd holds cluster secrets and is sometimes left without client authentication."),
    3389: ("low", "Remote Desktop", "Remote Desktop is a frequent target of password guessing."),
    5900: ("low", "VNC", "VNC is a frequent target of password guessing and is often unencrypted."),
    445: ("low", "SMB file sharing", "SMB should not be reachable from untrusted networks."),
    139: ("low", "NetBIOS session service", "NetBIOS should not be reachable from untrusted networks."),
    135: ("low", "Microsoft RPC", "Microsoft RPC should not be reachable from untrusted networks."),
    1433: ("low", "Microsoft SQL Server", "Database listeners should be reachable only by their applications."),
    1521: ("low", "Oracle database", "Database listeners should be reachable only by their applications."),
    3306: ("low", "MySQL", "Database listeners should be reachable only by their applications."),
    5432: ("low", "PostgreSQL", "Database listeners should be reachable only by their applications."),
    10250: ("low", "Kubernetes kubelet", "The kubelet API should be reachable only inside the cluster."),
}


class BuiltinError(AsecError):
    """A built-in check was asked for something it cannot do."""


@dataclass
class Context:
    decision: object                    # the guard's Decision
    target: object                      # the parsed Target that was asked for
    out: Path
    options: dict
    stop_reason: object                 # callable: None to go on, else "stopped" or "time"
    dns_servers: list | None = None     # for tests: name servers to ask instead of this machine's
    dns_port: int = 53
    connect_timeout: float = 3.0
    tls_context: object = None          # for tests: an ssl context that trusts a test CA
    now: object = time.time             # for tests: the clock a certificate's remaining time is measured by


@dataclass
class Outcome:
    status: str = "completed"
    detail: str = ""
    findings: list = field(default_factory=list)
    warnings: list = field(default_factory=list)      # something this run could not check
    notes: list = field(default_factory=list)         # limits of the check itself, true of every run


def _count(number, noun, plural=None):
    """'1 address', '2 addresses': a count with the right form of its noun."""
    return f"{number:,} {noun if number == 1 else plural or noun + 's'}"


def _write(context, name, data):
    path = context.out / name
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _printable(raw, limit=120):
    text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in raw[:limit])
    return text.strip()


class _Pace:
    """Lets work start no more often than `rate` times a second."""

    def __init__(self, rate):
        self.interval = 1.0 / rate
        self.next_at = time.monotonic()

    def wait(self, stop_reason):
        """Sleep until the next slot. Returns a stop reason if one came up while waiting."""
        while True:
            reason = stop_reason()
            if reason:
                return reason
            remaining = self.next_at - time.monotonic()
            if remaining <= 0:
                self.next_at = max(self.next_at + self.interval, time.monotonic())
                return None
            time.sleep(min(remaining, 0.2))


# -- tcp-ports ---------------------------------------------------------------

def parse_ports(text):
    """`22,80,8000-8100` as a tuple of ports, in the order given, without repeats."""
    ports, seen = [], set()
    for raw in str(text).split(","):
        part = raw.strip()
        first, dash, last = part.partition("-")
        try:
            low = int(first)
            high = int(last) if dash else low
        except ValueError:
            raise BuiltinError(f"{part!r} is not a port or a range of ports") from None
        if not 1 <= low <= high <= 65535:
            raise BuiltinError(f"{part!r} is not a port or a range of ports between 1 and 65535")
        if high - low >= 10000:
            raise BuiltinError(f"{part!r} is too wide; a range may hold at most 10,000 ports")
        for port in range(low, high + 1):
            if port not in seen:
                seen.add(port)
                ports.append(port)
    if not ports:
        raise BuiltinError("no ports were given")
    return tuple(ports)


def _addresses(decision):
    """Every address the guard allowed, minus the ones it said to skip."""
    skip = [ipaddress.ip_network(item, strict=False) for item in decision.exclude]
    for target in decision.targets:
        hosts = target.network.hosts() if target.network is not None else [target.ip]
        for address in hosts:
            if not any(address.version == network.version and address in network for network in skip):
                yield address


def _probe(address, port, timeout):
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    connection = socket.socket(family, socket.SOCK_STREAM)
    connection.settimeout(timeout)
    try:
        connection.connect((str(address), port))
    except ConnectionRefusedError:
        return "closed", ""
    except TimeoutError:
        return "no-answer", ""
    except OSError:
        return "unreachable", ""
    else:
        banner = b""
        connection.settimeout(1.0)
        with contextlib.suppress(OSError):
            banner = connection.recv(160)
        return "open", _printable(banner)
    finally:
        connection.close()


def tcp_ports(context):
    decision = context.decision
    if context.options.get("ports"):
        ports = parse_ports(context.options["ports"])
    elif context.target.port is not None:
        ports = (context.target.port,)
    else:
        ports = PORTS
    budget = decision.max_requests
    # No more addresses are listed than the budget could ever reach: a /8 holds sixteen million.
    addresses = list(itertools.islice(_addresses(decision), budget + 1))
    more_addresses = len(addresses) > budget
    addresses = addresses[:budget]
    total = len(ports) * len(addresses)
    pairs = ((address, port) for port in ports for address in addresses)       # the commonest ports first
    pace = _Pace(decision.rate)
    results, lock = {}, threading.Lock()
    counts = {"open": 0, "closed": 0, "no-answer": 0, "unreachable": 0}
    slots = threading.BoundedSemaphore(decision.concurrency)

    def work(address, port):
        try:
            state, banner = _probe(address, port, context.connect_timeout)
        finally:
            slots.release()
        with lock:
            counts[state] += 1
            if state == "open":
                results.setdefault(str(address), []).append({"port": port, "banner": banner})

    tried, reason = 0, None
    with concurrent.futures.ThreadPoolExecutor(max_workers=decision.concurrency) as pool:
        for address, port in pairs:
            if tried >= budget:
                reason = "budget"
                break
            reason = pace.wait(context.stop_reason)
            if reason:
                break
            slots.acquire()
            pool.submit(work, address, port)
            tried += 1

    if reason is None and more_addresses:
        reason = "budget"                          # every listed address was tried, and there were more
    for found in results.values():
        found.sort(key=lambda item: item["port"])
    of_total = f"more than {total:,}" if more_addresses else f"{total:,}"
    _write(context, "ports.json", {
        "addresses": len(addresses), "more_addresses_than_listed": more_addresses, "ports": list(ports),
        "connection_attempts": tried, "attempts_not_made": total - tried, "states": counts,
        "open": dict(sorted(results.items())),
    })
    outcome = Outcome()
    # A host with one address is named by its name, so that the finding survives a change of address.
    host = getattr(context.target, "host", None) if len(addresses) == 1 else None
    for address, found in sorted(results.items()):
        listed = ", ".join(str(item["port"]) for item in found)
        where = host or address
        outcome.findings.append({
            "rule": "open-ports", "severity": "info", "location": where,
            "title": f"Open TCP ports on {where}: {listed}",
            "description": "These ports accepted a connection from where the scan ran. Check each one is meant "
                           "to be reachable from there.",
            "detail": {"addresses": [address],
                       "ports": [f"{item['port']}" + (f"  {item['banner']}" if item["banner"] else "")
                                 for item in found]},
        })
        for item in found:
            if item["port"] in EXPOSED:
                severity, name, why = EXPOSED[item["port"]]
                outcome.findings.append({
                    "rule": f"exposed-service:{item['port']}", "severity": severity,
                    "location": f"{where}:{item['port']}",
                    "title": f"{name} port reachable on {where}",
                    "description": f"Port {item['port']} is open. {why} The port number suggests the service; "
                                   "confirm what is listening and whether it should be reachable from where "
                                   "the scan ran.",
                    "detail": {"port": item["port"], "addresses": [address],
                               "banner": item["banner"] or None},
                })
    if counts["unreachable"]:
        outcome.warnings.append(f"{_count(counts['unreachable'], 'connection attempt')} failed with a network error")
    if not addresses:
        outcome.status, outcome.detail = "failed", "every address in the target is excluded"
    elif reason == "budget":
        outcome.status = "incomplete"
        outcome.detail = (f"the request budget of {budget:,} ran out after {tried:,} of {of_total} "
                          "connection attempts; raise the budget or scan a smaller range")
    elif reason:
        outcome.status = "stopped" if reason == "stopped" else "incomplete"
        outcome.detail = f"{tried:,} of {of_total} connection attempts were made before the run ended"
    else:
        outcome.detail = (f"{_count(tried, 'connection attempt')} to {_count(len(addresses), 'address', 'addresses')}; "
                          f"{_count(counts['open'], 'port')} open")
    return outcome


# -- dns-email ---------------------------------------------------------------

def _ask(context, name, rtype, *, dnssec=False):
    return dns.query(name, rtype, servers=context.dns_servers, port=context.dns_port, dnssec=dnssec)


def _spf_findings(name, records, has_mail):
    found = []
    if not records:
        found.append({
            "rule": "spf-missing", "severity": "medium" if has_mail else "low", "location": name,
            "title": f"No SPF record for {name}",
            "description": "Nothing tells receiving servers which machines may send mail as this domain. "
                           + ("Publish an SPF record that lists the domain's senders."
                              if has_mail else
                              "A domain that sends no mail should publish \"v=spf1 -all\"."),
        })
        return found
    if len(records) > 1:
        found.append({
            "rule": "spf-multiple", "severity": "medium", "location": name,
            "title": f"{name} has {len(records)} SPF records",
            "description": "A domain must have exactly one SPF record. Receivers treat more than one as a "
                           "permanent error, so SPF does not protect the domain. Merge them into one.",
            "detail": {"records": records},
        })
        return found
    terms = records[0].split()[1:]
    lowered = [term.lower() for term in terms]
    everything = next((term for term in lowered if term.lstrip("+-~?") == "all"), None)
    if everything in ("all", "+all"):
        found.append({
            "rule": "spf-allows-all", "severity": "high", "location": name,
            "title": f"The SPF record of {name} lets any server send as the domain",
            "description": "The record ends in +all, which passes every sender. Replace it with -all (or ~all "
                           "while testing) after listing the real senders.",
            "detail": {"record": records[0]},
        })
    elif everything == "?all":
        found.append({
            "rule": "spf-neutral", "severity": "medium", "location": name,
            "title": f"The SPF record of {name} takes no position on other senders",
            "description": "The record ends in ?all, so mail from servers it does not list is neither passed "
                           "nor failed. Use -all, or ~all with an enforcing DMARC policy.",
            "detail": {"record": records[0]},
        })
    elif everything is None and not any(term.startswith("redirect=") for term in lowered):
        found.append({
            "rule": "spf-no-default", "severity": "low", "location": name,
            "title": f"The SPF record of {name} has no 'all' term",
            "description": "Without an all term or a redirect, mail from servers the record does not list "
                           "gets a neutral result. End the record with -all or ~all.",
            "detail": {"record": records[0]},
        })
    return found


def _dmarc_tags(record):
    tags = {}
    for part in record.split(";"):
        key, equals, value = part.partition("=")
        if equals:
            tags[key.strip().lower()] = value.strip()
    return tags


def _dmarc_findings(name, records):
    labels = name.count(".") + 1
    if not records:
        parent_note = ("" if labels <= 2 else
                       " If this is a subdomain, the record of its organisational domain applies instead; "
                       "check that domain.")
        return [{
            "rule": "dmarc-missing", "severity": "medium" if labels <= 2 else "low", "location": f"_dmarc.{name}",
            "title": f"No DMARC record at _dmarc.{name}",
            "description": "Without DMARC, receivers have no instruction for mail that fails SPF and DKIM, "
                           "and the domain gets no reports about who sends as it." + parent_note,
        }]
    if len(records) > 1:
        return [{
            "rule": "dmarc-multiple", "severity": "medium", "location": f"_dmarc.{name}",
            "title": f"_dmarc.{name} has {len(records)} DMARC records",
            "description": "A domain must have exactly one DMARC record; with more than one, receivers "
                           "apply none of them.",
            "detail": {"records": records},
        }]
    policy = _dmarc_tags(records[0]).get("p", "").lower()
    if policy == "none":
        return [{
            "rule": "dmarc-monitor-only", "severity": "low", "location": f"_dmarc.{name}",
            "title": f"The DMARC policy of {name} is p=none",
            "description": "p=none asks for reports only: mail that fails the checks is still delivered. "
                           "Move to quarantine and then reject once the reports show the real senders pass.",
            "detail": {"record": records[0]},
        }]
    if policy not in ("quarantine", "reject"):
        return [{
            "rule": "dmarc-invalid", "severity": "medium", "location": f"_dmarc.{name}",
            "title": f"The DMARC record of {name} has no valid policy",
            "description": "The record has no p=none, p=quarantine or p=reject tag, so receivers cannot use it.",
            "detail": {"record": records[0]},
        }]
    return []


def dns_email(context):
    name = context.target.host
    outcome = Outcome()
    data = {"name": name, "queries": 0}

    def values(owner, rtype):
        data["queries"] += 1
        message = _ask(context, owner, rtype)
        return message.rcode, message.values(rtype)

    try:
        rcode, _ = values(name, "SOA")
        if rcode == "NXDOMAIN":
            outcome.status, outcome.detail = "failed", f"{name} does not exist in DNS"
            _write(context, "dns.json", data)
            return outcome
        _, mail = values(name, "MX")
        _, text = values(name, "TXT")
        _, dmarc = values(f"_dmarc.{name}", "TXT")
        caa, asked = [], name
        while asked.count(".") >= 1:                    # CAA applies from the closest parent that has one
            _, caa = values(asked, "CAA")
            if caa:
                break
            asked = asked.split(".", 1)[1]
        data["queries"] += 1
        validated = _ask(context, name, "SOA", dnssec=True).authenticated
    except dns.DnsError as error:
        outcome.status, outcome.detail = "failed", str(error)
        _write(context, "dns.json", data)
        return outcome

    null_mx = [host for _, host in mail] in (["."], [""])
    has_mail = bool(mail) and not null_mx
    spf = [record for record in text if record.lower() == "v=spf1" or record.lower().startswith("v=spf1 ")]
    dmarc = [record for record in dmarc if record.lower().replace(" ", "").startswith("v=dmarc1")]
    data.update({
        "mx": [f"{preference} {host}" for preference, host in sorted(mail)], "accepts_mail": has_mail,
        "spf": spf, "dmarc": dmarc,
        "caa": [f"{item['tag']} {item['value']}" for item in caa], "caa_found_at": asked if caa else None,
        "dnssec_validated_by_resolver": validated,
    })
    _write(context, "dns.json", data)

    outcome.findings += _spf_findings(name, spf, has_mail)
    outcome.findings += _dmarc_findings(name, dmarc)
    if not caa:
        outcome.findings.append({
            "rule": "caa-missing", "severity": "info", "location": name,
            "title": f"No CAA record for {name} or its parent domains",
            "description": "Any certificate authority may issue certificates for this name. A CAA record "
                           "limits issuing to the authorities the owner uses.",
        })
    if not validated:
        outcome.notes.append("DNSSEC: this machine's resolver did not mark the answer as validated; the zone "
                             "may be unsigned, or the resolver may not validate")
    outcome.notes.append("DKIM was not checked: its records can only be found with the selector names "
                         "the domain uses")
    outcome.detail = f"{_count(data['queries'], 'DNS lookup')} through this machine's resolver"
    return outcome


# -- http-headers ------------------------------------------------------------

# A certificate is reported when less than a fifth of its lifetime is left, or less than
# thirty days where a fifth is more than that. A share, not a number of days, because
# lifetimes run from under a week to over a year. Seven days or less is the higher severity.
EXPIRY_SHARE = 5
EXPIRY_DAYS = 30
EXPIRY_URGENT_DAYS = 7
DAY = 86400


def _certificate_dates(certificate):
    """(valid from, valid until) in seconds since 1970, or None where the certificate was not read."""
    try:
        return (ssl.cert_time_to_seconds(certificate["notBefore"]),
                ssl.cert_time_to_seconds(certificate["notAfter"]))
    except (KeyError, TypeError, ValueError):
        return None


def _when(seconds):
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(seconds))


def _expiry_findings(where, dates, now):
    """A finding when the verified certificate at `where` is close to its end."""
    if not dates:
        return []
    start, end = dates
    lifetime, left = end - start, max(end - now, 0)
    if lifetime <= 0 or left >= min(lifetime / EXPIRY_SHARE, EXPIRY_DAYS * DAY):
        return []
    days = int(left // DAY)
    remaining = _count(days, "day") if days else _count(int(left // 3600), "hour")
    return [{
        "rule": "certificate-expires-soon",
        "severity": "medium" if left <= EXPIRY_URGENT_DAYS * DAY else "low",
        "location": where,
        "title": f"The certificate expires soon: {where}",
        "description": f"The certificate is valid until {_when(end)} UTC, {remaining} after this run, out of a "
                       f"lifetime of {_count(round(lifetime / DAY), 'day')}. Once it has expired, visitors get "
                       "a warning and programs that call this address fail. Check that its renewal is working.",
        "detail": {"valid_from": _when(start), "valid_until": _when(end), "days_left": days},
    }]


def _fetch(context, scheme, host, address, port, path, verify):
    """One GET, sent to `address`.

    Returns (status, headers as a list of pairs, the dates of the certificate).
    The dates are None for plain HTTP and for a certificate that was not verified.
    """
    raw = socket.create_connection((str(address), port), timeout=context.connect_timeout)
    try:
        raw.settimeout(15)
        dates = None
        if scheme == "https":
            tls = context.tls_context or ssl.create_default_context()
            if not verify:
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                tls.check_hostname = False
                tls.verify_mode = ssl.CERT_NONE
            raw = tls.wrap_socket(raw, server_hostname=host)
            if verify:
                dates = _certificate_dates(raw.getpeercert())
        default = 443 if scheme == "https" else 80
        named = host if ":" not in host else f"[{host}]"
        connection = http.client.HTTPConnection(host, port, timeout=15)
        connection.sock = raw
        connection.request("GET", path or "/", headers={
            "Host": named if port == default else f"{named}:{port}",
            "User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"})
        response = connection.getresponse()
        return response.status, response.getheaders(), dates
    finally:
        with contextlib.suppress(OSError):
            raw.close()


def _header_findings(scheme, where, status, headers):
    found = []
    values = {}
    for key, value in headers:
        values.setdefault(key.lower(), []).append(value)

    def first(name):
        return values.get(name, [""])[0]

    def add(rule, severity, title, description, **detail):
        found.append({"rule": rule, "severity": severity, "location": where, "title": f"{title}: {where}",
                      "description": description, "detail": detail})

    html = "text/html" in first("content-type").lower()
    policy = first("content-security-policy").lower()
    if scheme == "http":
        target = first("location")
        if not (300 <= status < 400 and target.lower().startswith("https://")):
            add("http-not-redirected", "low", "Served over plain HTTP without a redirect to HTTPS",
                "The response came over an unencrypted connection and did not send the visitor to HTTPS.",
                status=status)
    else:
        hsts = first("strict-transport-security").lower()
        if not hsts:
            add("hsts-missing", "low", "No Strict-Transport-Security header",
                "Browsers are not told to use HTTPS only, so a first visit over HTTP can be intercepted.")
        elif "max-age=0" in hsts.replace(" ", ""):
            add("hsts-disabled", "low", "Strict-Transport-Security is switched off",
                "The header sets max-age=0, which tells browsers to forget the HTTPS-only rule.", header=hsts)
    if first("x-content-type-options").lower().strip() != "nosniff":
        add("nosniff-missing", "low", "No X-Content-Type-Options: nosniff header",
            "Browsers may guess a response's type, which can turn an uploaded file into a script.")
    if html and 200 <= status < 300:
        if not policy:
            add("csp-missing", "low", "No Content-Security-Policy header",
                "The page sets no policy for where scripts may come from, so nothing limits the effect of a "
                "cross-site scripting flaw.")
        if "frame-ancestors" not in policy and not first("x-frame-options"):
            add("framing-allowed", "low", "The page can be shown inside a frame on any site",
                "Neither a frame-ancestors policy nor X-Frame-Options is set, which allows clickjacking.")
        if not first("referrer-policy"):
            add("referrer-policy-missing", "info", "No Referrer-Policy header",
                "The browser default applies to what the page tells other sites about where a visitor came from.")
    for cookie in values.get("set-cookie", []):
        name = cookie.split("=", 1)[0].strip()[:60]
        flags = [part.strip().lower().split("=")[0] for part in cookie.split(";")[1:]]
        missing = [flag for flag, key in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite"))
                   if key not in flags and not (flag == "Secure" and scheme == "http")]
        if missing:
            add(f"cookie-flags:{name}", "low" if set(missing) & {"Secure", "HttpOnly"} else "info",
                f"Cookie {name} is set without {', '.join(missing)}",
                "If this cookie identifies a session, the missing flags make it easier to steal or misuse. "
                "The cookie's value was not recorded.", cookie=name, missing=missing)
    for header in ("server", "x-powered-by", "x-aspnet-version"):
        if any(char.isdigit() for char in first(header)):
            add(f"version-disclosed:{header}", "info", f"The {header} header gives a software version",
                "Version numbers help an attacker pick known weaknesses. Consider removing them.",
                header=first(header)[:120])
    return found


def http_headers(context):
    target, decision = context.target, context.decision
    if target.kind == "url":
        scheme, port, path = target.scheme, target.port, target.path
        if target.query:
            path = f"{path}?{target.query}"
    else:
        scheme = "http" if target.port == 80 else "https"
        port, path = target.port or 443, "/"
    host = target.address_text
    outcome = Outcome()
    pace = _Pace(1.0)
    responses, reason = [], None
    for address in decision.addresses:
        where = f"{scheme}://{target.hostport or host}{path}" if target.kind != "url" else target.text
        if len(decision.addresses) > 1:
            where += f" (at {address})"
        reason = pace.wait(context.stop_reason)
        if reason:
            break
        problem = None
        try:
            try:
                status, headers, dates = _fetch(context, scheme, host, address, port, path, verify=True)
            except ssl.SSLCertVerificationError as error:
                problem = error.verify_message or str(error)
                reason = pace.wait(context.stop_reason)
                if reason:
                    break
                status, headers, dates = _fetch(context, scheme, host, address, port, path, verify=False)
        except (OSError, http.client.HTTPException) as error:
            outcome.warnings.append(f"{where}: no response ({error})")
            continue
        if problem:
            outcome.findings.append({
                "rule": "certificate-not-trusted", "severity": "medium", "location": where,
                "title": f"The certificate is not trusted: {where}",
                "description": f"This machine could not verify the certificate ({problem}). Visitors get a "
                               "warning, and an interception would look the same to them.",
            })
        outcome.findings += _expiry_findings(where, dates, context.now())
        outcome.findings += _header_findings(scheme, where, status, headers)
        responses.append({"address": str(address), "url": where, "status": status,
                          "certificate_problem": problem,
                          "certificate_valid_until": _when(dates[1]) + " UTC" if dates else None,
                          "headers": [[key, "(not recorded)" if key.lower() == "set-cookie" else value[:500]]
                                      for key, value in headers]})
        location = dict((key.lower(), value) for key, value in headers).get("location")
        if location and 300 <= status < 400:
            outcome.warnings.append(f"{where} redirects to {location[:200]}; the redirect was not followed, "
                                    "so run this check on that address too if it is in scope")
    _write(context, "headers.json", {"responses": responses})
    if reason:
        outcome.status = "stopped" if reason == "stopped" else "incomplete"
        outcome.detail = "the run ended before every address was asked"
    elif not responses:
        outcome.status, outcome.detail = "failed", "no address answered"
    else:
        outcome.detail = f"{_count(len(responses), 'response')} checked"
        if len(responses) < len(decision.addresses):
            outcome.status = "incomplete"
            outcome.detail += (f"; {_count(len(decision.addresses) - len(responses), 'address', 'addresses')} "
                               "did not answer")
    return outcome


BUILTINS = {"tcp-ports": tcp_ports, "dns-email": dns_email, "http-headers": http_headers}
