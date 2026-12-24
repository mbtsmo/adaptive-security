"""Engagement records: who authorized what, for which targets, until when.

An engagement is one JSON file, `engagement.json`, in its own directory of a
private workspace. It records the permission that exists on paper; it does not
create permission, and nothing here is legal advice. The file is read
strictly: an unknown key or a value in the wrong shape is a problem to fix,
never something to ignore, because this file decides what may be tested.
"""

import datetime as dt
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import jsonio, timeutil
from .errors import AsecError, InvalidEngagement, InvalidTarget
from .targets import Target, parse_hostname, parse_ip, parse_network, parse_url

SCHEMA = 1
FILE_NAME = "engagement.json"

KINDS = ("internal", "client")
STATUSES = ("draft", "active", "suspended", "closed")
ENVIRONMENTS = ("production", "staging", "lab", "local")
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")

# Risk classes, mildest first. A scope entry names the highest class allowed on it.
RISKS = ("passive", "safe", "active", "attack")
RISK_MEANING = {
    "passive": "looks things up without probing the target: DNS records and local files",
    "safe": "read-only requests at a low rate, as a careful visitor could make",
    "active": "unsolicited probes such as port scans; noisy, and can upset fragile devices",
    "attack": "tries to exploit or change state; never allowed on production",
}

# What no engagement can switch on, whatever its file says.
ALWAYS_PROHIBITED = (
    "denial-of-service or load testing",
    "destructive actions or changes to real data",
    "evading a WAF or IDS, rotating source addresses or spoofing identity",
    "phishing or other social-engineering campaigns",
    "attack-class testing of a production system",
    "testing any system the authorization does not name",
)

MAX_VALIDITY_DAYS = 366
DEFAULT_LIMITS = {"requests_per_second": 1.0, "max_requests_per_run": 100, "concurrency": 1}
MAX_RATE_SHARED = 100.0       # production and staging
MAX_RATE_ISOLATED = 1000.0    # lab and local
MAX_REQUESTS = 1_000_000
MAX_CONCURRENCY = 10
MIN_PREFIX = {4: 8, 6: 32}
LARGE_PUBLIC_PREFIX = {4: 22, 6: 48}

_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}\Z")
_ENTRY_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}\Z")
_SHA256 = re.compile(r"^[0-9a-f]{64}\Z")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}\Z")
_CLOCK = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d\Z")

# The parts of the file that say what is permitted. A change to any of them
# after activation means the engagement must be reviewed and activated again.
PERMISSION_KEYS = ("kind", "timezone", "authorization", "windows", "scope", "exclusions",
                   "third_parties", "limits", "external_services")


def risk_rank(risk):
    return RISKS.index(risk)


@dataclass(frozen=True)
class Limits:
    requests_per_second: float
    max_requests_per_run: int
    concurrency: int


@dataclass(frozen=True)
class Window:
    days: tuple
    start: int  # minutes after midnight
    end: int    # minutes after midnight; at most 1440; not above start means next day

    def contains(self, local):
        """True when the local time `local` (in the engagement zone) is inside."""
        minute = local.hour * 60 + local.minute
        today = DAYS[local.weekday()]
        yesterday = DAYS[(local.weekday() - 1) % 7]
        if self.start < self.end:
            return today in self.days and self.start <= minute < self.end
        return (today in self.days and minute >= self.start) or \
               (yesterday in self.days and minute < self.end)

    def minutes_left(self, local):
        """Whole minutes from `local` until this window closes. Call when inside."""
        minute = local.hour * 60 + local.minute
        if self.start < self.end or minute < self.end:
            return self.end - minute
        return 1440 - minute + self.end


@dataclass(frozen=True)
class ScopeEntry:
    id: str
    type: str                 # cidr, host, url or path
    value: str                # canonical form
    environment: str | None
    max_risk: str | None
    network: object = None    # for cidr
    host: str | None = None   # for host, and for url entries that use a name
    include_subdomains: bool = False
    url: Target | None = None
    path: str | None = None
    addresses: tuple = ()     # networks the name is expected to resolve into
    limits: Limits | None = None
    note: str = ""


@dataclass(frozen=True)
class Exclusion:
    type: str                 # cidr, host or url
    value: str
    reason: str
    network: object = None
    host: str | None = None
    url: Target | None = None


@dataclass(frozen=True)
class Authorization:
    reference: str
    authorized_by: str
    signed_on: dt.date
    valid_from: dt.date
    valid_until: dt.date
    document_sha256: str | None
    document_path: str | None


@dataclass(frozen=True)
class Engagement:
    raw: dict
    id: str
    name: str
    kind: str
    status: str
    timezone: str
    authorization: Authorization
    windows: tuple
    scope: tuple
    exclusions: tuple
    limits: Limits
    external_services: tuple
    directory: Path | None = None
    warnings: tuple = field(default=())

    def tz(self):
        return timeutil.zone(self.timezone)

    def permission_digest(self):
        return permission_digest(self.raw)

    def limits_for(self, entry):
        return entry.limits or self.limits

    def entry(self, entry_id):
        for entry in self.scope:
            if entry.id == entry_id:
                return entry
        return None


def permission_digest(raw):
    """A hash of everything in the file that says what is permitted."""
    subset = {key: raw.get(key) for key in PERMISSION_KEYS}
    return jsonio.sha256_hex(jsonio.canonical(subset))


class _Checker:
    """Collects problems, each with the place in the file where it occurs."""

    def __init__(self):
        self.problems = []
        self.warnings = []

    def problem(self, where, message):
        self.problems.append(f"{where}: {message}")

    def warn(self, where, message):
        self.warnings.append(f"{where}: {message}")

    def keys(self, where, value, required, optional=()):
        """Check that `value` is an object with exactly the allowed keys."""
        if not isinstance(value, dict):
            self.problem(where, "must be an object")
            return False
        ok = True
        for key in required:
            if key not in value:
                self.problem(where, f"is missing {key!r}")
                ok = False
        for key in value:
            if key not in required and key not in optional:
                self.problem(where, f"has an unknown key {key!r}")
                ok = False
        return ok

    def text(self, where, value, *, limit=500):
        if not isinstance(value, str) or not value.strip():
            self.problem(where, "must be filled in")
            return None
        if len(value) > limit:
            self.problem(where, f"is longer than {limit} characters")
            return None
        if any(ord(char) < 0x20 and char not in "\n\t" for char in value):
            self.problem(where, "contains a control character")
            return None
        return value.strip()

    def choice(self, where, value, choices):
        if value not in choices:
            self.problem(where, f"must be one of {', '.join(choices)}")
            return None
        return value

    def date(self, where, value):
        if not isinstance(value, str) or not _DATE.match(value):
            self.problem(where, "must be a date written as YYYY-MM-DD")
            return None
        try:
            return dt.date.fromisoformat(value)
        except ValueError:
            self.problem(where, f"{value} is not a real date")
            return None


def _limits(check, where, value, fallback):
    if value is None:
        return fallback
    if not check.keys(where, value, (), ("requests_per_second", "max_requests_per_run", "concurrency")):
        return fallback
    rate = value.get("requests_per_second", fallback.requests_per_second)
    budget = value.get("max_requests_per_run", fallback.max_requests_per_run)
    concurrency = value.get("concurrency", fallback.concurrency)
    good = True
    if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not 0 < rate <= MAX_RATE_ISOLATED:
        check.problem(f"{where}.requests_per_second",
                      f"must be a number above 0 and at most {MAX_RATE_ISOLATED:g}")
        good = False
    if isinstance(budget, bool) or not isinstance(budget, int) or not 1 <= budget <= MAX_REQUESTS:
        check.problem(f"{where}.max_requests_per_run", f"must be a whole number from 1 to {MAX_REQUESTS}")
        good = False
    if isinstance(concurrency, bool) or not isinstance(concurrency, int) \
            or not 1 <= concurrency <= MAX_CONCURRENCY:
        check.problem(f"{where}.concurrency", f"must be a whole number from 1 to {MAX_CONCURRENCY}")
        good = False
    return Limits(float(rate), budget, concurrency) if good else fallback


def _network(check, where, value, *, environment=None, scope=True):
    if not isinstance(value, str):
        check.problem(where, "must be a network such as 203.0.113.0/28, or one address")
        return None
    try:
        network = parse_network(value)
    except InvalidTarget as error:
        check.problem(where, str(error))
        return None
    if not scope:
        return network
    first = network.network_address
    if network.prefixlen < MIN_PREFIX[network.version]:
        check.problem(where, f"{network} is too broad to be a scope; the widest network "
                             f"accepted is a /{MIN_PREFIX[network.version]}")
        return None
    if first.is_multicast or first.is_unspecified or first.is_link_local \
            or (network.version == 4 and first.is_reserved):
        check.problem(where, f"{network} is a special-purpose range that cannot be a test target")
        return None
    if first.is_loopback and environment != "local":
        check.problem(where, f"{network} is this machine itself; give it the environment 'local'")
        return None
    if first.is_global and network.prefixlen < LARGE_PUBLIC_PREFIX[network.version]:
        check.warn(where, f"{network} holds {network.num_addresses:,} public addresses; "
                          "confirm the authorization covers every one of them")
    return network


def _addresses(check, where, value):
    if value is None:
        return ()
    if not isinstance(value, list) or not value:
        check.problem(where, "must be a list of addresses or networks")
        return ()
    networks = []
    for index, item in enumerate(value):
        network = _network(check, f"{where}[{index}]", item, scope=False)
        if network is not None:
            networks.append(network)
    return tuple(networks)


def _scope_entry(check, where, raw, default_limits, seen_ids):
    common = ("id", "type", "value")
    if not isinstance(raw, dict) or "type" not in raw:
        check.problem(where, "must be an object with id, type and value")
        return None
    kind = raw.get("type")
    if kind not in ("cidr", "host", "url", "path"):
        check.problem(f"{where}.type", "must be one of cidr, host, url, path")
        return None
    if kind == "path":
        allowed_required, allowed_optional = common, ("note",)
    else:
        allowed_required = (*common, "environment", "max_risk")
        allowed_optional = ("note", "limits")
        if kind in ("host", "url"):
            allowed_optional += ("addresses",)
        if kind == "host":
            allowed_optional += ("include_subdomains",)
    if not check.keys(where, raw, allowed_required, allowed_optional):
        return None

    entry_id = raw["id"]
    if not isinstance(entry_id, str) or not _ENTRY_ID.match(entry_id):
        check.problem(f"{where}.id", "must be 1 to 32 lower-case letters, digits or hyphens")
        return None
    if entry_id in seen_ids:
        check.problem(f"{where}.id", f"{entry_id!r} is used twice")
        return None
    seen_ids.add(entry_id)
    note = raw.get("note", "")
    if not isinstance(note, str) or len(note) > 500:
        check.problem(f"{where}.note", "must be text of at most 500 characters")
        note = ""

    value = raw["value"]
    if kind == "path":
        if not isinstance(value, str) or not Path(value).is_absolute():
            check.problem(f"{where}.value", "must be the full path of a directory on this machine")
            return None
        return ScopeEntry(entry_id, kind, value, None, None, path=value, note=note)

    environment = check.choice(f"{where}.environment", raw["environment"], ENVIRONMENTS)
    max_risk = check.choice(f"{where}.max_risk", raw["max_risk"], RISKS)
    if environment is None or max_risk is None:
        return None
    if environment == "production" and max_risk == "attack":
        check.problem(f"{where}.max_risk",
                      "attack-class testing is never allowed on production; use 'active' at most, "
                      "or test a staging or lab copy")
        return None
    # An entry's own limits replace the engagement's, field by field.
    limits = _limits(check, f"{where}.limits", raw["limits"], default_limits) if "limits" in raw else None
    effective = limits or default_limits
    ceiling = MAX_RATE_SHARED if environment in ("production", "staging") else MAX_RATE_ISOLATED
    if effective.requests_per_second > ceiling:
        check.problem(f"{where}", f"{effective.requests_per_second:g} requests a second is above the "
                                  f"ceiling of {ceiling:g} for a {environment} target")
        return None
    addresses = _addresses(check, f"{where}.addresses", raw.get("addresses"))

    if kind == "cidr":
        network = _network(check, f"{where}.value", value, environment=environment)
        if network is None:
            return None
        return ScopeEntry(entry_id, kind, str(network), environment, max_risk, network=network,
                          limits=limits, note=note)
    if not isinstance(value, str):
        check.problem(f"{where}.value", "must be text")
        return None
    if kind == "host":
        try:
            if parse_ip(value) is not None:
                raise InvalidTarget("is an address; list addresses as type 'cidr'")
            host = parse_hostname(value)
        except InvalidTarget as error:
            check.problem(f"{where}.value", str(error))
            return None
        subdomains = raw.get("include_subdomains", False)
        if not isinstance(subdomains, bool):
            check.problem(f"{where}.include_subdomains", "must be true or false")
            return None
        if subdomains and "." not in host:
            check.problem(f"{where}.include_subdomains",
                          f"cannot cover every name under the top-level name {host!r}")
            return None
        return ScopeEntry(entry_id, kind, host, environment, max_risk, host=host,
                          include_subdomains=subdomains, addresses=addresses, limits=limits, note=note)
    try:
        url = parse_url(value)
    except InvalidTarget as error:
        check.problem(f"{where}.value", str(error))
        return None
    if url.query:
        check.problem(f"{where}.value", "must not carry a ?query; a scope is a host and a path")
        return None
    return ScopeEntry(entry_id, kind, url.text, environment, max_risk, host=url.host, url=url,
                      addresses=addresses, limits=limits, note=note)


def _exclusion(check, where, raw):
    if not check.keys(where, raw, ("type", "value", "reason")):
        return None
    kind = check.choice(f"{where}.type", raw["type"], ("cidr", "host", "url"))
    reason = check.text(f"{where}.reason", raw["reason"])
    value = raw["value"]
    if kind is None or reason is None:
        return None
    if not isinstance(value, str):
        check.problem(f"{where}.value", "must be text")
        return None
    try:
        if kind == "cidr":
            network = parse_network(value)
            return Exclusion(kind, str(network), reason, network=network)
        if kind == "host":
            host = parse_hostname(value)
            return Exclusion(kind, host, reason, host=host)
        url = parse_url(value)
        if url.query:
            raise InvalidTarget("an excluded URL must not carry a ?query")
        return Exclusion(kind, url.text, reason, host=url.host, url=url)
    except InvalidTarget as error:
        check.problem(f"{where}.value", str(error))
        return None


def _window(check, where, raw):
    if not check.keys(where, raw, ("days", "start", "end")):
        return None
    days = raw["days"]
    if not isinstance(days, list) or not days or any(day not in DAYS for day in days) \
            or len(set(days)) != len(days):
        check.problem(f"{where}.days", f"must list days from {', '.join(DAYS)}, each once")
        return None
    start, end = raw["start"], raw["end"]
    if not isinstance(start, str) or not _CLOCK.match(start):
        check.problem(f"{where}.start", "must be a time written as HH:MM")
        return None
    if not isinstance(end, str) or not (_CLOCK.match(end) or end == "24:00"):
        check.problem(f"{where}.end", "must be a time written as HH:MM, or 24:00")
        return None
    start_minute = int(start[:2]) * 60 + int(start[3:])
    end_minute = int(end[:2]) * 60 + int(end[3:])
    if start_minute == end_minute:
        check.problem(where, "starts and ends at the same time; for a whole day use 00:00 to 24:00")
        return None
    return Window(tuple(days), start_minute, end_minute)


def _authorization(check, where, raw, kind):
    required = ("reference", "authorized_by", "signed_on", "valid_from", "valid_until")
    if not check.keys(where, raw, required, ("document_sha256", "document_path")):
        return None
    reference = check.text(f"{where}.reference", raw["reference"])
    authorized_by = check.text(f"{where}.authorized_by", raw["authorized_by"])
    signed_on = check.date(f"{where}.signed_on", raw["signed_on"])
    valid_from = check.date(f"{where}.valid_from", raw["valid_from"])
    valid_until = check.date(f"{where}.valid_until", raw["valid_until"])
    digest = raw.get("document_sha256")
    document_path = raw.get("document_path")
    good = None not in (reference, authorized_by, signed_on, valid_from, valid_until)
    if digest is None:
        if kind == "client":
            check.problem(f"{where}.document_sha256",
                          "a client engagement needs the SHA-256 of the signed authorization document")
            good = False
    elif not isinstance(digest, str) or not _SHA256.match(digest):
        check.problem(f"{where}.document_sha256", "must be 64 lower-case hexadecimal characters")
        good = False
    if document_path is not None:
        parts = Path(document_path).parts if isinstance(document_path, str) else ("..",)
        if not isinstance(document_path, str) or not document_path or Path(document_path).is_absolute() \
                or ".." in parts or "\\" in document_path:
            check.problem(f"{where}.document_path",
                          "must be a path inside the engagement directory, such as authorization/letter.pdf")
            good = False
        elif digest is None:
            check.problem(f"{where}.document_sha256", "is needed when document_path is given")
            good = False
    if valid_from and valid_until:
        if valid_until < valid_from:
            check.problem(f"{where}.valid_until", "is before valid_from")
            good = False
        elif (valid_until - valid_from).days + 1 > MAX_VALIDITY_DAYS:
            check.problem(f"{where}.valid_until",
                          f"an authorization may run for at most {MAX_VALIDITY_DAYS} days; renew it instead")
            good = False
    if signed_on and valid_until and signed_on > valid_until:
        check.problem(f"{where}.signed_on", "is after valid_until")
        good = False
    if not good:
        return None
    return Authorization(reference, authorized_by, signed_on, valid_from, valid_until, digest, document_path)


def _contacts(check, where, value, kind):
    if value is None:
        value = []
    if not isinstance(value, list):
        check.problem(where, "must be a list")
        return
    for index, contact in enumerate(value):
        place = f"{where}[{index}]"
        if not check.keys(place, contact, ("role", "name"), ("phone", "email", "note")):
            continue
        check.text(f"{place}.role", contact["role"], limit=100)
        check.text(f"{place}.name", contact["name"], limit=200)
        for key in ("phone", "email", "note"):
            if key in contact:
                check.text(f"{place}.{key}", contact[key], limit=300)
        if "phone" not in contact and "email" not in contact:
            check.problem(place, "needs a phone number or an email address")
    if kind == "client" and not value:
        check.problem(where, "a client engagement needs at least one contact to call if something goes wrong")


def _third_parties(check, where, value, kind):
    if value is None:
        value = []
    if not isinstance(value, list):
        check.problem(where, "must be a list")
        return
    if not value and kind == "client":
        check.warn(where, "none listed; confirm that no in-scope system is hosted by a provider "
                          "(cloud, CDN, hosting, SaaS) whose own testing policy applies")
    for index, party in enumerate(value):
        place = f"{where}[{index}]"
        if check.keys(place, party, ("name", "role", "permission")):
            for key in ("name", "role", "permission"):
                check.text(f"{place}.{key}", party[key])


def _external_services(check, where, value):
    if value is None:
        return ()
    if not isinstance(value, list):
        check.problem(where, "must be a list of host names")
        return ()
    hosts = []
    for index, item in enumerate(value):
        if not isinstance(item, str):
            check.problem(f"{where}[{index}]", "must be a host name")
            continue
        try:
            hosts.append(parse_hostname(item))
        except InvalidTarget as error:
            check.problem(f"{where}[{index}]", str(error))
    return tuple(hosts)


def validate(raw, *, directory=None):
    """Check `raw` (the parsed file). Returns (Engagement or None, problems, warnings)."""
    check = _Checker()
    required = ("schema", "id", "name", "kind", "status", "timezone", "authorization", "scope")
    optional = ("created", "windows", "contacts", "exclusions", "third_parties", "limits",
                "external_services", "notes")
    if not check.keys("engagement", raw, required, optional):
        return None, check.problems, check.warnings
    if raw["schema"] != SCHEMA:
        check.problem("schema", f"must be {SCHEMA}; this file may need a newer version of the toolkit")
        return None, check.problems, check.warnings

    engagement_id = raw["id"]
    if not isinstance(engagement_id, str) or not _ID.match(engagement_id):
        check.problem("id", "must be 2 to 63 lower-case letters, digits or hyphens")
        engagement_id = None
    elif directory is not None and Path(directory).name != engagement_id:
        check.problem("id", f"must match its directory name, {Path(directory).name!r}")
    name = check.text("name", raw["name"], limit=200)
    kind = check.choice("kind", raw["kind"], KINDS)
    status = check.choice("status", raw["status"], STATUSES)
    timezone = raw["timezone"]
    if not isinstance(timezone, str):
        check.problem("timezone", "must be an IANA time zone name such as Europe/London")
        timezone = None
    else:
        try:
            timeutil.zone(timezone)
        except AsecError as error:
            check.problem("timezone", str(error))
            timezone = None
    for key in ("created", "notes"):
        if key in raw and not isinstance(raw[key], str):
            check.problem(key, "must be text")

    authorization = _authorization(check, "authorization", raw["authorization"], kind)
    limits = _limits(check, "limits", raw.get("limits"), Limits(**DEFAULT_LIMITS))

    windows = []
    if not isinstance(raw.get("windows", []), list):
        check.problem("windows", "must be a list")
    else:
        for index, item in enumerate(raw.get("windows", [])):
            window = _window(check, f"windows[{index}]", item)
            if window is not None:
                windows.append(window)

    scope, seen_ids = [], set()
    if not isinstance(raw["scope"], list) or not raw["scope"]:
        check.problem("scope", "must list at least one target")
    else:
        for index, item in enumerate(raw["scope"]):
            entry = _scope_entry(check, f"scope[{index}]", item, limits, seen_ids)
            if entry is not None:
                scope.append(entry)

    exclusions = []
    if not isinstance(raw.get("exclusions", []), list):
        check.problem("exclusions", "must be a list")
    else:
        for index, item in enumerate(raw.get("exclusions", [])):
            exclusion = _exclusion(check, f"exclusions[{index}]", item)
            if exclusion is not None:
                exclusions.append(exclusion)

    _contacts(check, "contacts", raw.get("contacts"), kind)
    _third_parties(check, "third_parties", raw.get("third_parties"), kind)
    external = _external_services(check, "external_services", raw.get("external_services"))

    if check.problems:
        return None, check.problems, check.warnings
    engagement = Engagement(
        raw=raw, id=engagement_id, name=name, kind=kind, status=status, timezone=timezone,
        authorization=authorization, windows=tuple(windows), scope=tuple(scope),
        exclusions=tuple(exclusions), limits=limits, external_services=external,
        directory=Path(directory) if directory is not None else None,
        warnings=tuple(check.warnings))
    return engagement, [], check.warnings


def read(directory):
    """Read the engagement in `directory`. Returns (raw, Engagement or None, problems, warnings)."""
    directory = Path(directory)
    raw = jsonio.read_json(directory / FILE_NAME)
    engagement, problems, warnings = validate(raw, directory=directory)
    return raw, engagement, problems, warnings


def load(directory):
    """The valid engagement in `directory`, or InvalidEngagement listing what to fix."""
    _, engagement, problems, _ = read(directory)
    if engagement is None:
        raise InvalidEngagement(problems)
    return engagement


def document_problem(engagement):
    """Why the authorization document on disk cannot be relied on, or None."""
    auth = engagement.authorization
    if auth.document_path is None:
        return None
    if engagement.directory is None:
        return "the engagement has no directory to look for its authorization document in"
    path = (engagement.directory / auth.document_path).resolve()
    if not _within(path, engagement.directory.resolve()):
        return f"{auth.document_path} leads outside the engagement directory"
    if not path.is_file():
        return f"the authorization document {auth.document_path} is missing"
    if jsonio.sha256_file(path) != auth.document_sha256:
        return (f"the authorization document {auth.document_path} does not match the SHA-256 "
                "recorded in the engagement")
    return None


def _within(path, directory):
    try:
        path.relative_to(directory)
    except ValueError:
        return False
    return True


def template(engagement_id, kind, name):
    """A draft engagement that fails validation until a person fills it in."""
    draft = {
        "schema": SCHEMA,
        "id": engagement_id,
        "name": name,
        "kind": kind,
        "status": "draft",
        "created": timeutil.iso(timeutil.now_utc()),
        "timezone": "",
        "authorization": {
            "reference": "",
            "authorized_by": "",
            "signed_on": "",
            "valid_from": "",
            "valid_until": "",
        },
        "windows": [],
        "contacts": [],
        "scope": [],
        "exclusions": [],
        "limits": dict(DEFAULT_LIMITS),
        "external_services": [],
        "notes": "",
    }
    if kind == "client":
        draft["authorization"]["document_sha256"] = ""
        draft["authorization"]["document_path"] = ""
        draft["third_parties"] = []
    return draft
