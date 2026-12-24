"""The scope guard: may this profile run against this target, now?

The answer is no unless every check passes. The checks, in order:

 1. No STOP file is present.
 2. The engagement file is valid, active, and unchanged since it was activated.
 3. Today is inside the authorization dates and the agreed testing hours.
 4. The authorization document on disk still matches its recorded hash.
 5. The tool is an adopted one.
 6. The target string is unambiguous and of a kind the profile takes.
 7. The target is inside the scope and outside every exclusion. For anything
    addressed to addresses rather than names, each address must be inside an
    in-scope network, and the tool is handed the addresses that were checked.
 8. The profile's risk class is allowed on that target, and an attack-class
    profile never runs on production.
 9. Every outside service the profile talks to is approved by the engagement.
10. The run fits the approved request budget.

Every decision, allowed or refused, is written to the engagement's audit log.
"""

import concurrent.futures
import datetime as dt
import ipaddress
import os
import socket
from dataclasses import dataclass, field
from pathlib import Path

from . import audit, engagement as engagement_module, timeutil
from .engagement import risk_rank
from .errors import AsecError, AuditError, InvalidTarget
from .targets import (Target, host_is_under, parse_path, parse_target, path_is_within,
                      url_path_covers)

STOP_FILE = "STOP"
MAX_ADDRESSES_PER_RUN = 65_536
MIN_SECONDS = 10


class ResolutionFailed(AsecError):
    """A name could not be looked up, so nothing can be said about where it points."""


class SystemResolver:
    """Looks names up the way this machine does, with a time limit."""

    timeout = 10

    def resolve(self, host):
        """The addresses of `host`. An empty list means the name does not exist."""
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(socket.getaddrinfo, host, None, type=socket.SOCK_STREAM)
            try:
                found = future.result(timeout=self.timeout)
            except concurrent.futures.TimeoutError:
                raise ResolutionFailed(f"looking up {host} took longer than {self.timeout} seconds") from None
            except socket.gaierror as error:
                missing = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
                if error.errno in missing:
                    return []
                raise ResolutionFailed(f"looking up {host} failed: {error.strerror or error}") from None
            except OSError as error:
                raise ResolutionFailed(f"looking up {host} failed: {error}") from None
        addresses = []
        for item in found:
            text = item[4][0].split("%")[0]
            address = ipaddress.ip_address(text)
            if address.version == 6 and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            if address not in addresses:
                addresses.append(address)
        return sorted(addresses, key=lambda address: (address.version, int(address)))


@dataclass
class Decision:
    allowed: bool
    engagement: str
    profile: str
    requested: str                      # the target exactly as it was asked for
    target: str | None = None           # its canonical form
    reasons: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    entry: str | None = None
    environment: str | None = None
    risk: str | None = None
    addresses: list = field(default_factory=list)      # every address that was checked
    targets: list = field(default_factory=list)        # Target objects to hand the tool
    exclude: list = field(default_factory=list)        # addresses and networks the tool must skip
    rate: float | None = None
    concurrency: int | None = None
    max_requests: int | None = None
    time_limit: int | None = None                      # seconds the run may last
    checked_at: str | None = None
    dry_run: bool = False

    def record(self):
        """The decision as it is written to the audit log."""
        return {
            "allowed": self.allowed,
            "profile": self.profile,
            "requested": self.requested,
            "target": self.target,
            "reasons": self.reasons,
            "notes": self.notes,
            "entry": self.entry,
            "environment": self.environment,
            "risk": self.risk,
            "addresses": self.addresses,
            "tool_targets": [target.text for target in self.targets],
            "exclude": self.exclude,
            "rate": self.rate,
            "concurrency": self.concurrency,
            "max_requests": self.max_requests,
            "time_limit": self.time_limit,
            "dry_run": self.dry_run,
        }


class _Refuse(Exception):
    """Raised inside the checks when nothing further can be decided."""


def stop_files(directory, workspace_root=None):
    """The STOP files that are present for this engagement."""
    places = [Path(directory) / STOP_FILE]
    if workspace_root is not None:
        places.append(Path(workspace_root) / STOP_FILE)
    return [place for place in places if place.exists()]


def activation(log, engagement):
    """Why the engagement does not count as activated, or None when it does."""
    if engagement.status != "active":
        return f"the engagement is {engagement.status}, not active"
    last = log.last("engagement.activated", "engagement.suspended", "engagement.closed")
    if last is None or last["event"] != "engagement.activated":
        return ("the file says active but no activation is on record; "
                f"run: asec engagement activate {engagement.id}")
    if last["data"].get("permission_sha256") != engagement.permission_digest():
        return (f"the engagement file changed after it was activated on {last['ts']}; "
                "review the change, then activate the engagement again")
    return None


def _time_left(engagement, now, reasons):
    """Seconds until the authorization or the testing window ends, checking both."""
    zone = engagement.tz()
    local = now.astimezone(zone)
    auth = engagement.authorization
    today = local.date()
    start = max(auth.valid_from, auth.signed_on)
    if today < start:
        reasons.append(f"the authorization starts on {start.isoformat()} ({engagement.timezone})")
    if today > auth.valid_until:
        reasons.append(f"the authorization ended on {auth.valid_until.isoformat()} ({engagement.timezone})")
    end = dt.datetime.combine(auth.valid_until + dt.timedelta(days=1), dt.time(0), tzinfo=zone)
    left = (end - local).total_seconds()
    if engagement.windows:
        open_now = [window for window in engagement.windows if window.contains(local)]
        if not open_now:
            reasons.append(
                f"it is {local:%a %H:%M} in {engagement.timezone}, outside the agreed testing hours")
        else:
            minutes = max(window.minutes_left(local) for window in open_now)
            left = min(left, minutes * 60 - local.second)
    return left


def _most_specific_network(entries, address):
    best = None
    for entry in entries:
        if entry.type == "cidr" and address.version == entry.network.version \
                and address in entry.network \
                and (best is None or entry.network.prefixlen > best.network.prefixlen):
            best = entry
    return best


def _most_restrictive(entries):
    """The entry whose rules bind hardest: lowest risk class, production first."""
    return min(entries, key=lambda entry: (risk_rank(entry.max_risk), entry.environment != "production"))


def _resolve(resolver, name, reasons, *, what):
    try:
        return resolver.resolve(name)
    except ResolutionFailed as error:
        reasons.append(f"{error}; without it {what}")
        raise _Refuse from None


def _excluded_host_addresses(engagement, resolver, reasons):
    """The addresses behind each excluded host name, so a scan of addresses can avoid them."""
    found = {}
    for exclusion in engagement.exclusions:
        if exclusion.type == "host":
            addresses = _resolve(resolver, exclusion.host, reasons,
                                 what=f"the scan cannot be sure to avoid the excluded host {exclusion.host}")
            for address in addresses:
                found.setdefault(address, exclusion)
    return found


def _name_exclusion(engagement, name):
    for exclusion in engagement.exclusions:
        if exclusion.type == "host" and (name == exclusion.host or host_is_under(name, exclusion.host)):
            return exclusion
    return None


def _network_layer(engagement, target, profile, resolver, decision):
    reasons = decision.reasons
    networks = [entry for entry in engagement.scope if entry.type == "cidr"]
    excluded_networks = [x for x in engagement.exclusions if x.type == "cidr"]
    excluded_hosts = _excluded_host_addresses(engagement, resolver, reasons)

    if target.kind == "cidr":
        network = target.network
        if network.num_addresses > MAX_ADDRESSES_PER_RUN:
            reasons.append(f"{network} holds {network.num_addresses:,} addresses; one run may cover "
                           f"at most {MAX_ADDRESSES_PER_RUN:,}")
        covering = [entry for entry in networks if entry.network.version == network.version
                    and network.subnet_of(entry.network)]
        if not covering:
            reasons.append(f"{network} is not wholly inside any in-scope network")
            raise _Refuse
        governing = max(covering, key=lambda entry: entry.network.prefixlen)
        inside = [entry for entry in networks if entry is not governing
                  and entry.network.version == network.version and entry.network.subnet_of(network)]
        for exclusion in excluded_networks:
            if exclusion.network.version != network.version:
                continue
            if network.subnet_of(exclusion.network):
                reasons.append(f"{network} is excluded: {exclusion.reason}")
            elif exclusion.network.overlaps(network):
                decision.exclude.append(str(exclusion.network))
        for address in excluded_hosts:
            covered = any(address.version == x.network.version and address in x.network
                          for x in excluded_networks)
            if address.version == network.version and address in network and not covered:
                decision.exclude.append(str(address))
        if decision.exclude and not profile.excludes:
            reasons.append(f"{network} contains excluded addresses ({', '.join(decision.exclude)}) and "
                           f"the profile {profile.id} cannot skip them; scan the allowed parts one by one")
        decision.addresses = [str(network)]
        decision.targets = [target]
        return _most_restrictive([governing, *inside])

    if target.kind == "host":
        exclusion = _name_exclusion(engagement, target.host)
        if exclusion is not None:
            reasons.append(f"{target.host} is excluded: {exclusion.reason}")
        addresses = _resolve(resolver, target.host, reasons, what="its addresses cannot be checked")
        if not addresses:
            reasons.append(f"{target.host} does not resolve to any address")
            raise _Refuse
        decision.notes.append(
            f"{target.host} resolved to {', '.join(map(str, addresses))}; "
            "the tool is given these addresses, not the name")
    else:
        addresses = [target.ip]

    entries = []
    for address in addresses:
        for exclusion in excluded_networks:
            if address.version == exclusion.network.version and address in exclusion.network:
                reasons.append(f"{address} is excluded: {exclusion.reason}")
        if address in excluded_hosts:
            exclusion = excluded_hosts[address]
            reasons.append(f"{address} is the address of the excluded host {exclusion.host}: "
                           f"{exclusion.reason}")
        entry = _most_specific_network(networks, address)
        if entry is None:
            reasons.append(f"{address} is not inside any in-scope network; a scan addressed to "
                           "addresses needs a 'cidr' entry that covers each one")
        else:
            entries.append(entry)
    decision.addresses = [str(address) for address in addresses]
    decision.targets = [
        Target("ip", str(address) if target.port is None else
               (f"[{address}]:{target.port}" if address.version == 6 else f"{address}:{target.port}"),
               ip=address, port=target.port)
        for address in addresses]
    if len(entries) != len(addresses):
        raise _Refuse
    return _most_restrictive(entries)


def _application_layer(engagement, target, profile, resolver, decision):
    reasons = decision.reasons
    networks = [entry for entry in engagement.scope if entry.type == "cidr"]
    excluded_networks = [x for x in engagement.exclusions if x.type == "cidr"]

    if profile.any_path:
        # The tool requests paths of its own choosing, so one excluded path rules out the host.
        for exclusion in engagement.exclusions:
            other = exclusion.url if exclusion.type == "url" else None
            if other is not None and ((other.host is not None and other.host == target.host)
                                      or (other.ip is not None and other.ip == target.ip)):
                reasons.append(
                    f"{exclusion.value} is excluded ({exclusion.reason}); the profile {profile.id} chooses "
                    "its own paths on a host and cannot be kept away from it")

    def url_excluded(exclusion):
        other = exclusion.url
        same_host = (other.host is not None and other.host == target.host) or \
                    (other.ip is not None and other.ip == target.ip)
        if not same_host:
            return False
        if target.kind == "url":
            return (other.scheme == target.scheme and other.port == target.port
                    and url_path_covers(other.path, target.path))
        return other.path == "/" and (target.port is None or target.port == other.port)

    for exclusion in engagement.exclusions:
        if exclusion.type == "url" and url_excluded(exclusion):
            reasons.append(f"{target.text} is excluded: {exclusion.reason}")

    candidates = []
    for entry in engagement.scope:
        if entry.type != "url" or target.kind != "url":
            continue
        other = entry.url
        same_host = (other.host is not None and other.host == target.host) or \
                    (other.ip is not None and other.ip == target.ip)
        if same_host and other.scheme == target.scheme and other.port == target.port \
                and url_path_covers(other.path, target.path):
            candidates.append(((3, len(other.path)), entry))

    if target.host is not None:
        name = target.host
        exclusion = _name_exclusion(engagement, name)
        if exclusion is not None:
            reasons.append(f"{name} is excluded: {exclusion.reason}")
        for entry in engagement.scope:
            if entry.type != "host":
                continue
            if name == entry.host:
                candidates.append(((2, len(entry.host)), entry))
            elif entry.include_subdomains and host_is_under(name, entry.host):
                candidates.append(((1, len(entry.host)), entry))
        if not candidates:
            partial = [entry.value for entry in engagement.scope
                       if entry.type == "url" and entry.url.host == name]
            hint = f"; for this host only {', '.join(partial)} is in scope" if partial else ""
            reasons.append(f"{target.text} is not in scope{hint}")
            raise _Refuse
        entry = max(candidates, key=lambda pair: pair[0])[1]
        addresses = _resolve(resolver, name, reasons, what="where the name points cannot be checked")
        if not addresses:
            reasons.append(f"{name} does not resolve to any address")
            raise _Refuse
        for address in addresses:
            for exclusion in excluded_networks:
                if address.version == exclusion.network.version and address in exclusion.network:
                    reasons.append(f"{name} resolves to {address}, which is excluded: {exclusion.reason}")
            if entry.addresses:
                if not any(address.version == network.version and address in network
                           for network in entry.addresses):
                    reasons.append(
                        f"{name} now resolves to {address}, which is not among the addresses recorded "
                        f"for {entry.id}; confirm the change with the owner before testing")
            elif not address.is_global and _most_specific_network(networks, address) is None:
                reasons.append(
                    f"{name} resolves to the non-public address {address}, which no in-scope network "
                    "covers; add the network to the scope or list the address under 'addresses'")
        decision.addresses = [str(address) for address in addresses]
        decision.notes.append(
            f"{name} resolved to {', '.join(map(str, addresses))} when it was checked; a tool that "
            "looks the name up again could reach a different address if its DNS changes")
    else:
        address = target.ip
        for exclusion in excluded_networks:
            if address.version == exclusion.network.version and address in exclusion.network:
                reasons.append(f"{address} is excluded: {exclusion.reason}")
        covering = _most_specific_network(networks, address)
        if covering is not None:
            candidates.append(((0, covering.network.prefixlen), covering))
        if not candidates:
            reasons.append(f"{target.text} is not in scope")
            raise _Refuse
        entry = max(candidates, key=lambda pair: pair[0])[1]
        decision.addresses = [str(address)]
    decision.targets = [target]
    return entry


def _dns_layer(engagement, target, decision):
    name = target.host
    exclusion = _name_exclusion(engagement, name)
    if exclusion is not None:
        decision.reasons.append(f"{name} is excluded: {exclusion.reason}")
    candidates = []
    for entry in engagement.scope:
        if entry.type != "host":
            continue
        if name == entry.host:
            candidates.append(((2, len(entry.host)), entry))
        elif entry.include_subdomains and host_is_under(name, entry.host):
            candidates.append(((1, len(entry.host)), entry))
    if not candidates:
        decision.reasons.append(f"{name} is not in scope; DNS checks need a 'host' entry for the name")
        raise _Refuse
    decision.targets = [target]
    return max(candidates, key=lambda pair: pair[0])[1]


def _code_layer(engagement, target, decision):
    if not os.path.isdir(target.path):
        decision.reasons.append(f"{target.path} is not a directory on this machine")
        raise _Refuse
    best = None
    for entry in engagement.scope:
        if entry.type != "path":
            continue
        root = os.path.realpath(entry.path)
        if path_is_within(target.path, root) and (best is None or len(root) > len(best[0])):
            best = (root, entry)
    if best is None:
        decision.reasons.append(f"{target.path} is not inside any in-scope directory")
        raise _Refuse
    decision.targets = [target]
    return best[1]


def _budget(profile, limits, decision, time_limit, rate):
    """Fit the run into the approved request budget; returns the time limit that leaves."""
    reasons = decision.reasons
    requests = profile.requests
    mode = requests.get("mode")
    budget = limits.max_requests_per_run
    runs = max(1, len(decision.addresses)) if profile.per_address else 1
    if mode in ("rate", "estimate"):
        decision.max_requests = budget
    if mode == "rate":
        wanted = float(requests["default_rate"]) if rate is None else float(rate)
        decision.rate = min(wanted, limits.requests_per_second)
        if wanted > limits.requests_per_second:
            decision.notes.append(f"the rate is held to the approved {limits.requests_per_second:g} a second")
        per_host = requests.get("per_host")
        if per_host is not None:
            # The tool sends a known number of probes to each address, so the count is checked up front.
            hosts = sum(1 if target.network is None else target.network.num_addresses
                        for target in decision.targets)
            if per_host * hosts > budget:
                spread = "to one address" if hosts == 1 else (
                    f"to each of {hosts:,} addresses ({per_host * hosts:,} in all)")
                reasons.append(
                    f"the profile {profile.id} sends up to about {per_host:,} probes {spread}; "
                    f"the approved budget is {budget:,} a run (limits.max_requests_per_run)")
        elif not requests.get("counts"):
            # Nothing bounds how many requests the tool makes except how long it runs at this rate.
            time_limit = min(time_limit, budget / decision.rate)
    elif rate is not None:
        reasons.append(f"the profile {profile.id} does not take a rate")
    estimate = requests.get("estimate")
    if estimate is not None and estimate * runs > budget:
        per = f" for each of {runs} addresses" if runs > 1 else ""
        reasons.append(
            f"the profile {profile.id} makes about {estimate:,} requests{per}; the approved budget "
            f"is {budget:,} a run (limits.max_requests_per_run)")
    peak = requests.get("peak_rate")
    if peak is not None and peak > limits.requests_per_second:
        reasons.append(
            f"the profile {profile.id} makes up to about {peak:g} requests a second and cannot be slowed; "
            f"the approved rate is {limits.requests_per_second:g} a second (limits.requests_per_second)")
    return time_limit


def authorize(directory, profile, requested, *, tool_status="adopted", now=None, resolver=None,
              workspace_root=None, dry_run=False, record=True, rate=None):
    """Decide whether `profile` may run against `requested` under the engagement in `directory`.

    Always returns a Decision. When `record` is true the decision is appended to
    the audit log, and a decision that cannot be recorded is a refusal. `rate`
    asks for a request rate other than the profile's; the engagement's limit
    still caps it.
    """
    directory = Path(directory)
    now = now or timeutil.now_utc()
    resolver = resolver or SystemResolver()
    decision = Decision(False, directory.name, profile.id, str(requested)[:200], risk=profile.risk,
                        checked_at=timeutil.iso(now), dry_run=dry_run)
    reasons = decision.reasons
    log = audit.AuditLog(directory / audit.FILE_NAME)
    can_record = record

    try:
        for place in stop_files(directory, workspace_root):
            reasons.append(f"a STOP file is present ({place}); remove it only when it is safe to go on")
        try:
            _, engagement, problems, _ = engagement_module.read(directory)
        except AsecError as error:
            reasons.append(str(error))
            raise _Refuse from None
        if engagement is None:
            reasons.append("the engagement file has problems: " + "; ".join(problems[:5])
                           + ("; and more" if len(problems) > 5 else ""))
            raise _Refuse
        decision.engagement = engagement.id

        try:
            problem = activation(log, engagement)
        except AuditError as error:
            reasons.append(str(error))
            can_record = False
            raise _Refuse from None
        if problem:
            reasons.append(problem)
        left = _time_left(engagement, now, reasons)
        problem = engagement_module.document_problem(engagement)
        if problem:
            reasons.append(problem)

        if tool_status != "adopted":
            reasons.append(f"the tool {profile.tool} is {tool_status}; only adopted tools run")

        try:
            target = parse_path(requested) if profile.layer == "code" else parse_target(requested)
        except InvalidTarget as error:
            reasons.append(str(error))
            raise _Refuse from None
        decision.target = target.text
        if target.kind not in profile.target_kinds:
            reasons.append(f"the profile {profile.id} takes {' or '.join(profile.target_kinds)} "
                           f"targets; {target.text} is a {target.kind}")
            raise _Refuse

        if profile.layer == "network":
            entry = _network_layer(engagement, target, profile, resolver, decision)
        elif profile.layer == "application":
            entry = _application_layer(engagement, target, profile, resolver, decision)
        elif profile.layer == "dns":
            entry = _dns_layer(engagement, target, decision)
        elif profile.layer == "code":
            entry = _code_layer(engagement, target, decision)
        else:
            reasons.append(f"the profile {profile.id} has the unknown layer {profile.layer!r}")
            raise _Refuse
        decision.entry = entry.id
        decision.environment = entry.environment

        if entry.type == "path":
            if profile.risk != "passive":
                reasons.append(f"the profile {profile.id} is {profile.risk}-class; a directory takes "
                               "only passive, local analysis")
        else:
            if risk_rank(profile.risk) > risk_rank(entry.max_risk):
                reasons.append(f"the profile {profile.id} is {profile.risk}-class; the scope entry "
                               f"{entry.id} allows {entry.max_risk} at most")
            if profile.risk == "attack" and entry.environment == "production":
                reasons.append("attack-class profiles never run on production")

        for service in profile.external_services:
            if service not in engagement.external_services:
                reasons.append(f"the profile {profile.id} sends data to {service}, which this "
                               "engagement has not approved under external_services")

        limits = engagement.limits_for(entry) if entry.type != "path" else engagement.limits
        decision.concurrency = limits.concurrency
        if rate is not None and (isinstance(rate, bool) or not isinstance(rate, (int, float))
                                 or not rate > 0 or rate != rate or rate == float("inf")):
            reasons.append("the rate asked for must be a number above zero")
            raise _Refuse
        time_limit = _budget(profile, limits, decision, min(left, profile.timeout_seconds), rate)
        decision.time_limit = max(0, int(time_limit))
        if not reasons and decision.time_limit < MIN_SECONDS:
            reasons.append(f"only {decision.time_limit} seconds remain before the authorization, the "
                           "testing hours or the request budget run out")
    except _Refuse:
        pass

    decision.allowed = not reasons
    if not decision.allowed:
        decision.targets = []
    if can_record:
        try:
            log.append("guard.allowed" if decision.allowed else "guard.refused", decision.record(), now=now)
        except AuditError as error:
            decision.allowed = False
            decision.targets = []
            reasons.append(f"the decision could not be recorded: {error}")
    return decision
