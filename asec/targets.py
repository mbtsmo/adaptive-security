"""Turn a target string into one unambiguous form, or refuse it.

Every tool reads addresses a little differently. `0177.0.0.1`, `2130706433`
and `127.1` are all 127.0.0.1 to some of them and a host name to others. The
scope check and the tool must agree about what a string means, so anything
that two readers could take two ways is refused here, before it reaches either.
"""

import ipaddress
import os
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from .errors import InvalidTarget

MAX_LENGTH = 2048
DEFAULT_PORTS = {"http": 80, "https": 443}

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_PORT = re.compile(r"^[1-9][0-9]{0,4}\Z")
_HEX_NUMBER = re.compile(r"^0x[0-9a-f]*\Z")
_ENCODED_SEPARATOR = re.compile(r"%(?:2f|5c|00)", re.I)


@dataclass(frozen=True)
class Target:
    """A parsed target.

    kind     ip, cidr, host, url or path
    text     the canonical form, which is what a tool is given
    host     the host name, for host targets and for URLs that use a name
    ip       the address, for ip targets and for URLs that use a literal
    network  the network, for cidr targets
    port     the port, when the target names one (always set for URLs)
    scheme   http or https, for URLs
    path     the URL path, or the resolved directory for path targets
    """

    kind: str
    text: str
    host: str | None = None
    ip: object = None
    network: object = None
    port: int | None = None
    scheme: str | None = None
    path: str | None = None
    query: str | None = None

    @property
    def hostport(self):
        """`host:port` for tools that take a service address, or None."""
        if self.kind not in ("ip", "host", "url"):
            return None
        name = self.host if self.host is not None else _bracket(self.ip)
        return name if self.port is None else f"{name}:{self.port}"

    @property
    def address_text(self):
        """The host name or the address, without port or brackets."""
        if self.host is not None:
            return self.host
        return None if self.ip is None else str(self.ip)


def _bracket(ip):
    return f"[{ip}]" if ip.version == 6 else str(ip)


def _check_text(value, what="target"):
    if not isinstance(value, str) or not value:
        raise InvalidTarget(f"the {what} is empty")
    if len(value) > MAX_LENGTH:
        raise InvalidTarget(f"the {what} is longer than {MAX_LENGTH} characters")
    if value.startswith("-"):
        raise InvalidTarget(f"the {what} starts with '-', which a tool would read as an option")
    if not value.isascii():
        raise InvalidTarget(
            f"the {what} has characters outside ASCII; write international names in their xn-- form")
    if any(ord(char) < 0x21 or ord(char) == 0x7F for char in value):
        raise InvalidTarget(f"the {what} contains a space or a control character")


def parse_ip(text):
    """The address written in `text`, or None when it is not an address.

    Refuses the forms that name another address indirectly.
    """
    if "%" in text:
        if ":" in text:
            raise InvalidTarget(f"{text}: IPv6 zone identifiers are not supported")
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        raise InvalidTarget(
            f"{text} is an IPv4 address written as IPv6; write {ip.ipv4_mapped} instead")
    return ip


def parse_network(text):
    """The network written in `text`. A bare address is a network of one."""
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError as error:
        try:
            loose = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise InvalidTarget(f"{text} is not a valid network: {error}") from None
        raise InvalidTarget(
            f"{text} has host bits set; the network is {loose}") from None
    if network.version == 6 and network.network_address.ipv4_mapped is not None:
        raise InvalidTarget(f"{text} is an IPv4 range written as IPv6; write it as IPv4")
    return network


def parse_hostname(text):
    """A lower-case host name, or InvalidTarget."""
    name = text.lower()
    if name.endswith("."):
        name = name[:-1]
    if not name or len(name) > 253:
        raise InvalidTarget(f"{text!r} is not a valid host name")
    labels = name.split(".")
    for label in labels:
        if not _LABEL.match(label):
            raise InvalidTarget(
                f"{text!r} is not a valid host name: the part {label!r} may hold only "
                "letters, digits and hyphens, and must not start or end with a hyphen")
    last = labels[-1]
    if last.isdigit() or _HEX_NUMBER.match(last):
        raise InvalidTarget(
            f"{text!r} ends in a number, so some tools would read it as an IP address; "
            "write the address in its usual dotted form")
    return name


def _parse_port(text, whole):
    if not _PORT.match(text) or int(text) > 65535:
        raise InvalidTarget(f"{whole}: {text!r} is not a valid port")
    return int(text)


def _split_host_port(text):
    """Split `name`, `name:port`, `[v6]` or `[v6]:port` into (host text, port)."""
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise InvalidTarget(f"{text}: '[' without ']'")
        inner, rest = text[1:end], text[end + 1:]
        if ":" not in inner:
            raise InvalidTarget(f"{text}: only IPv6 addresses go in brackets")
        if not rest:
            return inner, None
        if not rest.startswith(":"):
            raise InvalidTarget(f"{text}: unexpected text after ']'")
        return inner, _parse_port(rest[1:], text)
    if "]" in text:
        raise InvalidTarget(f"{text}: ']' without '['")
    if text.count(":") == 1:
        host, port = text.split(":")
        return host, _parse_port(port, text)
    return text, None


def _host_or_ip(text, whole):
    if not text:
        raise InvalidTarget(f"{whole}: the host is missing")
    ip = parse_ip(text)
    if ip is not None:
        return None, ip
    if ":" in text:
        raise InvalidTarget(f"{whole}: {text!r} is not a valid IPv6 address")
    return parse_hostname(text), None


def _check_url_path(path, whole):
    if _ENCODED_SEPARATOR.search(path):
        raise InvalidTarget(f"{whole}: the path has an encoded slash, backslash or NUL")
    for segment in path.split("/"):
        plain = unquote(segment).split(";")[0]
        if plain in (".", ".."):
            raise InvalidTarget(
                f"{whole}: the path has a '.' or '..' part; write the path it leads to")


def parse_url(value):
    _check_text(value, "URL")
    if "\\" in value:
        raise InvalidTarget(f"{value}: a URL must not contain a backslash")
    if "#" in value:
        raise InvalidTarget(f"{value}: remove the #fragment; it is never sent to a server")
    try:
        parts = urlsplit(value)
    except ValueError as error:
        raise InvalidTarget(f"{value}: {error}") from None
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise InvalidTarget(f"{value}: only http:// and https:// URLs are supported")
    if not value[len(scheme):].startswith("://"):
        raise InvalidTarget(f"{value}: write the URL as {scheme}://host/path")
    netloc = parts.netloc
    if "@" in netloc:
        raise InvalidTarget(f"{value}: a URL with a user name or password is not accepted")
    host_text, port = _split_host_port(netloc)
    host, ip = _host_or_ip(host_text, value)
    if port is None:
        port = DEFAULT_PORTS[scheme]
    path = parts.path or "/"
    _check_url_path(path, value)
    query = parts.query or None
    name = host if host is not None else _bracket(ip)
    authority = name if port == DEFAULT_PORTS[scheme] else f"{name}:{port}"
    text = f"{scheme}://{authority}{path}" + (f"?{query}" if query else "")
    return Target("url", text, host=host, ip=ip, port=port, scheme=scheme, path=path, query=query)


def parse_target(value):
    """Parse an address, a network, a host name (with an optional port) or a URL."""
    _check_text(value)
    if "://" in value:
        return parse_url(value)
    if any(char in value for char in "\\@#?"):
        raise InvalidTarget(f"{value!r} is not an address, a network, a host name or a URL")
    if "/" in value:
        if parse_ip(value.split("/", 1)[0]) is None:
            raise InvalidTarget(
                f"{value!r} is not a network; to name a URL, start it with http:// or https://")
        network = parse_network(value)
        return Target("cidr", str(network), network=network)
    host_text, port = _split_host_port(value)
    host, ip = _host_or_ip(host_text, value)
    if ip is not None:
        text = str(ip) if port is None else f"{_bracket(ip)}:{port}"
        return Target("ip", text, ip=ip, port=port)
    text = host if port is None else f"{host}:{port}"
    return Target("host", text, host=host, port=port)


def parse_path(value):
    """A directory or file on this machine, with every symbolic link resolved."""
    if not isinstance(value, str) or not value:
        raise InvalidTarget("the path is empty")
    if len(value) > MAX_LENGTH:
        raise InvalidTarget(f"the path is longer than {MAX_LENGTH} characters")
    if value.startswith("-"):
        raise InvalidTarget("the path starts with '-', which a tool would read as an option")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise InvalidTarget("the path contains a control character")
    real = os.path.realpath(os.path.expanduser(value))
    return Target("path", real, path=real)


def path_is_within(inner, outer):
    """True when `inner` is `outer` or lies under it. Both are resolved paths."""
    try:
        return os.path.commonpath([inner, outer]) == outer
    except ValueError:
        return False


def host_is_under(name, parent):
    """True when `name` is a subdomain of `parent` (and not `parent` itself)."""
    return name.endswith("." + parent)


def url_path_covers(prefix, path):
    """True when `path` is `prefix` or lies under it, counted in whole parts."""
    if prefix.endswith("/"):
        return path.startswith(prefix) or path == prefix[:-1]
    return path == prefix or path.startswith(prefix + "/")
