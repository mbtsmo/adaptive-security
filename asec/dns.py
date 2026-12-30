"""A small DNS client and a stub DNS server, using only the standard library.

The client reads the records the DNS and e-mail posture checks need. The stub
server answers for a fixed table of names and for nothing else. It has two
jobs: it is the fixture the detector checks query, and during a run it is the
only resolver a scanner is given, so the scanner can reach the names the scope
guard checked, at the addresses the guard checked, and no others.
"""

import contextlib
import ipaddress
import secrets
import socket
import struct
import threading
from dataclasses import dataclass, field

from .errors import AsecError

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
         "OPT": 41, "DS": 43, "DNSKEY": 48, "CAA": 257}
NAMES = {number: name for name, number in TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
CLASS_IN = 1
EDNS_SIZE = 1232
MAX_JUMPS = 32


class DnsError(AsecError):
    """A DNS question could not be asked or its answer could not be read."""


@dataclass
class Record:
    name: str
    type: str
    ttl: int
    data: object


@dataclass
class Message:
    ident: int
    rcode: str
    truncated: bool
    authenticated: bool                       # the resolver says it validated DNSSEC (AD flag)
    question: tuple | None = None             # (name, type)
    answers: list = field(default_factory=list)
    authority: list = field(default_factory=list)

    def values(self, rtype):
        return [record.data for record in self.answers if record.type == rtype]


# -- wire format -------------------------------------------------------------

def encode_name(name):
    name = name.rstrip(".")
    if not name:
        return b"\x00"
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("ascii")
        if not 1 <= len(raw) <= 63:
            raise DnsError(f"{name!r} is not a valid DNS name")
        out += bytes([len(raw)]) + raw
    if len(out) > 254:
        raise DnsError(f"{name!r} is too long for a DNS name")
    return bytes(out) + b"\x00"


def decode_name(data, offset):
    """Read a possibly compressed name. Returns (name, offset after it)."""
    labels, jumps, end = [], 0, None
    while True:
        if offset >= len(data):
            raise DnsError("the DNS answer is cut short inside a name")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DnsError("the DNS answer is cut short inside a name")
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            jumps += 1
            if jumps > MAX_JUMPS:
                raise DnsError("the DNS answer has a name that points at itself")
            continue
        if length & 0xC0:
            raise DnsError("the DNS answer uses a label form this client does not read")
        offset += 1
        if length == 0:
            break
        if offset + length > len(data):
            raise DnsError("the DNS answer is cut short inside a name")
        labels.append(data[offset:offset + length].decode("ascii", "backslashreplace").lower())
        offset += length
    return ".".join(labels), (end if end is not None else offset)


def build_query(name, rtype, *, ident, edns=True, dnssec=False):
    flags = 0x0100 | (0x0020 if dnssec else 0)          # recursion desired; AD asks for validation
    header = struct.pack("!HHHHHH", ident, flags, 1, 0, 0, 1 if edns else 0)
    question = encode_name(name) + struct.pack("!HH", TYPES[rtype], CLASS_IN)
    extra = b""
    if edns:
        extra = b"\x00" + struct.pack("!HHIH", TYPES["OPT"], EDNS_SIZE, 0x8000 if dnssec else 0, 0)
    return header + question + extra


def _text_strings(raw):
    parts, offset = [], 0
    while offset < len(raw):
        length = raw[offset]
        parts.append(raw[offset + 1:offset + 1 + length])
        offset += 1 + length
    return b"".join(parts).decode("utf-8", "backslashreplace")


def _decode_data(rtype, data, start, length):
    raw = data[start:start + length]
    if len(raw) != length:
        raise DnsError("the DNS answer is cut short inside a record")
    if rtype == "A" and length == 4:
        return str(ipaddress.IPv4Address(raw))
    if rtype == "AAAA" and length == 16:
        return str(ipaddress.IPv6Address(raw))
    if rtype in ("NS", "CNAME", "PTR"):
        return decode_name(data, start)[0]
    if rtype == "MX" and length >= 3:
        return (struct.unpack("!H", raw[:2])[0], decode_name(data, start + 2)[0])
    if rtype == "TXT":
        return _text_strings(raw)
    if rtype == "CAA" and length >= 2:
        tag_length = raw[1]
        return {"critical": bool(raw[0] & 0x80), "tag": raw[2:2 + tag_length].decode("ascii", "replace"),
                "value": raw[2 + tag_length:].decode("utf-8", "backslashreplace")}
    if rtype == "SOA":
        primary, offset = decode_name(data, start)
        mailbox, offset = decode_name(data, offset)
        return {"primary": primary, "mailbox": mailbox}
    if rtype == "DNSKEY" and length >= 4:
        flags, _protocol, algorithm = struct.unpack("!HBB", raw[:4])
        return {"flags": flags, "algorithm": algorithm, "key_bytes": length - 4}
    if rtype == "DS" and length >= 4:
        tag, algorithm, digest_type = struct.unpack("!HBB", raw[:4])
        return {"key_tag": tag, "algorithm": algorithm, "digest_type": digest_type, "digest": raw[4:].hex()}
    return raw.hex()


def parse_message(data):
    if len(data) < 12:
        raise DnsError("the DNS answer is shorter than a DNS header")
    ident, flags, questions, answers, authority, _ = struct.unpack("!HHHHHH", data[:12])
    message = Message(ident, RCODES.get(flags & 0xF, f"RCODE{flags & 0xF}"), bool(flags & 0x0200),
                      bool(flags & 0x0020))
    offset = 12
    for _ in range(questions):
        name, offset = decode_name(data, offset)
        if offset + 4 > len(data):
            raise DnsError("the DNS answer is cut short inside its question")
        qtype = struct.unpack("!H", data[offset:offset + 2])[0]
        offset += 4
        message.question = (name, NAMES.get(qtype, f"TYPE{qtype}"))
    for section, count in ((message.answers, answers), (message.authority, authority)):
        for _ in range(count):
            name, offset = decode_name(data, offset)
            if offset + 10 > len(data):
                raise DnsError("the DNS answer is cut short inside a record")
            rtype, _, ttl, length = struct.unpack("!HHIH", data[offset:offset + 10])
            offset += 10
            type_name = NAMES.get(rtype, f"TYPE{rtype}")
            section.append(Record(name, type_name, ttl, _decode_data(type_name, data, offset, length)))
            offset += length
    return message


# -- client ------------------------------------------------------------------

def system_resolvers(path="/etc/resolv.conf"):
    """The name servers this machine is set up to use."""
    found = []
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    with contextlib.suppress(ValueError):
                        found.append(str(ipaddress.ip_address(parts[1].split("%")[0])))
    except OSError:
        pass
    return found


def _family(server):
    return socket.AF_INET6 if ":" in server else socket.AF_INET


def _ask_udp(packet, ident, question, server, port, timeout):
    with socket.socket(_family(server), socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, port))
        while True:                                   # ignore anything that is not our answer
            data, sender = sock.recvfrom(4096)
            if sender[0] != server or sender[1] != port:
                continue
            with contextlib.suppress(DnsError):
                message = parse_message(data)
                if message.ident == ident and message.question == question:
                    return message


def _ask_tcp(packet, ident, question, server, port, timeout):
    with socket.create_connection((server, port), timeout=timeout) as sock:
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        data = b""
        while len(data) < 2 or len(data) < 2 + struct.unpack("!H", data[:2])[0]:
            chunk = sock.recv(65536)
            if not chunk:
                raise DnsError(f"the name server {server} closed the connection early")
            data += chunk
    message = parse_message(data[2:])
    if message.ident != ident or message.question != question:
        raise DnsError(f"the name server {server} answered a different question")
    return message


def query(name, rtype, *, servers=None, port=53, timeout=5.0, dnssec=False):
    """Ask for `rtype` records of `name`. Returns a Message; raises DnsError when no server answers."""
    if rtype not in TYPES or rtype == "OPT":
        raise DnsError(f"this client does not ask for {rtype} records")
    servers = list(servers) if servers else system_resolvers()
    if not servers:
        raise DnsError("no name server is configured on this machine")
    question = (name.rstrip(".").lower(), rtype)
    problems = []
    for server in servers:
        ident = secrets.randbelow(65536)
        packet = build_query(name, rtype, ident=ident, dnssec=dnssec)
        try:
            message = _ask_udp(packet, ident, question, server, port, timeout)
            if message.truncated:
                message = _ask_tcp(packet, ident, question, server, port, timeout)
        except (OSError, DnsError) as error:
            problems.append(f"{server}: {error}")
            continue
        if message.rcode in ("SERVFAIL", "REFUSED", "NOTIMP", "FORMERR"):
            problems.append(f"{server}: answered {message.rcode}")
            continue
        return message
    raise DnsError(f"no name server answered for {name} {rtype} ({'; '.join(problems)})")


# -- stub server -------------------------------------------------------------

def _encode_data(rtype, value):
    if rtype == "A":
        return ipaddress.IPv4Address(value).packed
    if rtype == "AAAA":
        return ipaddress.IPv6Address(value).packed
    if rtype in ("NS", "CNAME", "PTR"):
        return encode_name(value)
    if rtype == "MX":
        return struct.pack("!H", value[0]) + encode_name(value[1])
    if rtype == "TXT":
        raw = value.encode("utf-8")
        chunks = [raw[index:index + 255] for index in range(0, len(raw), 255)] or [b""]
        return b"".join(bytes([len(chunk)]) + chunk for chunk in chunks)
    if rtype == "CAA":
        tag = value["tag"].encode("ascii")
        return bytes([0x80 if value.get("critical") else 0, len(tag)]) + tag + value["value"].encode("utf-8")
    raise DnsError(f"the stub server cannot serve {rtype} records")


class StubServer:
    """Answers from a fixed table on 127.0.0.1, over UDP and TCP, and records what was asked.

    `records` maps (name, type) to a list of values. A name in the table with no
    records of the type asked for gets an empty answer; any other name does not exist.
    """

    def __init__(self, records, host="127.0.0.1"):
        self.records = {(name.rstrip(".").lower(), rtype): list(values)
                        for (name, rtype), values in records.items()}
        self.known = {name for name, _ in self.records}
        self.host = host
        self.port = None
        self.queries = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads = []
        self._udp = self._tcp = None

    def answer(self, data, limit):
        if len(data) < 12:
            return None
        ident, flags, questions = struct.unpack("!HHH", data[:6])
        if flags & 0x8000 or questions != 1:
            return None
        try:
            name, offset = decode_name(data, 12)
            qtype = struct.unpack("!H", data[offset:offset + 2])[0]
        except (DnsError, struct.error):
            return None
        question = data[12:offset + 4]
        rtype = NAMES.get(qtype, f"TYPE{qtype}")
        with self._lock:
            self.queries.append((name, rtype))
        values = self.records.get((name, rtype), [])
        rcode = 0 if name in self.known else 3
        body = b""
        for value in values:
            rdata = _encode_data(rtype, value)
            body += b"\xc0\x0c" + struct.pack("!HHIH", qtype, CLASS_IN, 60, len(rdata)) + rdata
        response_flags = 0x8400 | (flags & 0x0100) | 0x0080 | rcode       # answer, authoritative
        header = struct.pack("!HHHHHH", ident, response_flags, 1, len(values), 0, 0)
        if 12 + len(question) + len(body) > limit:
            return struct.pack("!HHHHHH", ident, response_flags | 0x0200, 1, 0, 0, 0) + question
        return header + question + body

    @staticmethod
    def _udp_limit(data):
        """512 bytes, or what the question's EDNS record says the asker accepts."""
        if len(data) >= 12 and struct.unpack("!H", data[10:12])[0]:
            tail = data[-11:]
            if tail[0] == 0 and struct.unpack("!H", tail[1:3])[0] == TYPES["OPT"]:
                return max(512, struct.unpack("!H", tail[3:5])[0])
        return 512

    def _serve_udp(self):
        while not self._stop.is_set():
            try:
                data, sender = self._udp.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                return
            reply = self.answer(data, self._udp_limit(data))
            if reply:
                with contextlib.suppress(OSError):
                    self._udp.sendto(reply, sender)

    def _serve_tcp(self):
        while not self._stop.is_set():
            try:
                connection, _ = self._tcp.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with connection:
                connection.settimeout(2)
                try:
                    data = b""
                    while len(data) < 2 or len(data) < 2 + struct.unpack("!H", data[:2])[0]:
                        chunk = connection.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    reply = self.answer(data[2:], 65535) if len(data) > 2 else None
                    if reply:
                        connection.sendall(struct.pack("!H", len(reply)) + reply)
                except OSError:
                    continue

    def start(self):
        family = _family(self.host)
        for _ in range(20):                           # find a port free for both UDP and TCP
            udp = socket.socket(family, socket.SOCK_DGRAM)
            tcp = socket.socket(family, socket.SOCK_STREAM)
            try:
                udp.bind((self.host, 0))
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                tcp.bind((self.host, udp.getsockname()[1]))
                tcp.listen(16)
            except OSError:
                udp.close()
                tcp.close()
                continue
            self._udp, self._tcp, self.port = udp, tcp, udp.getsockname()[1]
            break
        else:
            raise DnsError("could not find a free port for the stub name server")
        for sock, target in ((self._udp, self._serve_udp), (self._tcp, self._serve_tcp)):
            sock.settimeout(0.2)
            thread = threading.Thread(target=target, daemon=True)
            thread.start()
            self._threads.append(thread)
        return self

    def stop(self):
        self._stop.set()
        for sock in (self._udp, self._tcp):
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()
        for thread in self._threads:
            thread.join(timeout=2)

    def asked(self):
        with self._lock:
            return list(self.queries)

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()
