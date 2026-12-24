"""A target string means one thing to every reader, or it is refused."""

import os
import tempfile
import unittest

from tests import helpers  # noqa: F401  (puts the repository root on sys.path)

from asec.errors import InvalidTarget
from asec.targets import (host_is_under, parse_path, parse_target, path_is_within,
                          url_path_covers)


class AcceptedForms(unittest.TestCase):
    def check(self, text, kind, canonical, **fields):
        target = parse_target(text)
        self.assertEqual((target.kind, target.text), (kind, canonical), text)
        for name, value in fields.items():
            self.assertEqual(getattr(target, name), value, f"{text}: {name}")
        return target

    def test_addresses_and_networks(self):
        self.check("203.0.113.7", "ip", "203.0.113.7", port=None)
        self.check("203.0.113.7:8443", "ip", "203.0.113.7:8443", port=8443)
        self.check("2001:DB8::1", "ip", "2001:db8::1")
        self.check("[2001:db8::1]:443", "ip", "[2001:db8::1]:443", port=443)
        self.check("203.0.113.0/28", "cidr", "203.0.113.0/28")
        self.check("2001:db8::/120", "cidr", "2001:db8::/120")

    def test_host_names_are_lower_cased_and_lose_the_trailing_dot(self):
        self.check("WWW.Example.COM.", "host", "www.example.com", host="www.example.com")
        self.check("mail.example.com:993", "host", "mail.example.com:993", port=993)
        self.check("xn--bcher-kva.example", "host", "xn--bcher-kva.example")
        self.check("localhost", "host", "localhost")

    def test_urls_get_an_explicit_path_and_keep_only_unusual_ports(self):
        target = self.check("https://Example.com", "url", "https://example.com/", port=443, path="/")
        self.assertEqual(target.hostport, "example.com:443")
        self.check("https://example.com:443/a", "url", "https://example.com/a", port=443)
        self.check("http://example.com:8080/a?b=1", "url", "http://example.com:8080/a?b=1",
                   port=8080, query="b=1")
        literal = self.check("http://[2001:db8::1]:8080/x", "url", "http://[2001:db8::1]:8080/x")
        self.assertIsNone(literal.host)
        self.assertEqual(str(literal.ip), "2001:db8::1")


class RefusedForms(unittest.TestCase):
    def refuse(self, text, *fragments):
        with self.assertRaises(InvalidTarget, msg=text) as caught:
            parse_target(text)
        for fragment in fragments:
            self.assertIn(fragment, str(caught.exception), text)

    def test_nothing_that_a_tool_would_read_as_an_option(self):
        for text in ("-oG/tmp/out", "--script=exploit", "-", "-example.com"):
            self.refuse(text, "option")

    def test_addresses_written_in_ways_tools_disagree_about(self):
        # Each of these is 127.0.0.1 to at least one common tool.
        for text in ("0177.0.0.1", "2130706433", "127.1", "0x7f.0.0.1", "0x7f000001", "017700000001",
                     "127.0.0.0x1", "1.2.3", "256.1.1.1"):
            self.refuse(text, "ends in a number")
        for text in ("http://2130706433/", "http://0x7f.1/", "https://0177.0.0.1/"):
            self.refuse(text, "ends in a number")

    def test_ipv6_forms_that_name_an_ipv4_host_or_a_local_link(self):
        self.refuse("::ffff:127.0.0.1", "write 127.0.0.1")
        self.refuse("::ffff:7f00:1", "write 127.0.0.1")
        self.refuse("http://[::ffff:10.0.0.1]/", "write 10.0.0.1")
        self.refuse("fe80::1%eth0", "zone")
        self.refuse("::ffff:0.0.0.0/96", "IPv4")

    def test_networks_with_host_bits_set(self):
        self.refuse("203.0.113.5/24", "203.0.113.0/24")
        self.refuse("::1/129")

    def test_urls_that_hide_where_they_go(self):
        self.refuse("http://example.com@evil.example/", "user name")
        self.refuse("http://user:pw@example.com/", "user name")
        self.refuse("http://example.com\\@evil.example/", "backslash")
        self.refuse("https://example.com/#@evil.example", "fragment")
        self.refuse("ftp://example.com/", "http://")
        self.refuse("file:///etc/passwd", "http://")
        self.refuse("https:/example.com")
        self.refuse("http:///path", "host is missing")
        self.refuse("http://example.com:80:80/")
        self.refuse("http://example.com:0/", "port")
        self.refuse("http://example.com:65536/", "port")
        self.refuse("http://[example.com]/", "IPv6")

    def test_paths_that_climb_out_of_their_prefix(self):
        for text in ("https://example.com/app/../admin", "https://example.com/app/%2e%2e/admin",
                     "https://example.com/app/%2E%2E/admin", "https://example.com/app/..;/admin",
                     "https://example.com/app/./x", "https://example.com/.."):
            self.refuse(text, "'.' or '..'")
        for text in ("https://example.com/app%2fadmin", "https://example.com/app%5Cadmin",
                     "https://example.com/a%00b"):
            self.refuse(text, "encoded")

    def test_white_space_control_characters_and_non_ascii(self):
        for text in ("exa mple.com", "example.com\n", "example.com\r\nX: y", "example.com\t",
                     "\x00example.com", "example.com\x7f"):
            self.refuse(text, "space or a control")
        self.refuse("bücher.example", "xn--")
        self.refuse("\u0435xample.com", "xn--")      # the first letter is Cyrillic, not Latin

    def test_host_names_outside_the_dns_rules(self):
        for text in ("a_b.example.com", "example-.com", "a..b", ".example.com", "exa$mple.com",
                     "a" * 64 + ".example.com", ".".join(["a" * 60] * 5)):
            self.refuse(text)
        self.refuse("example.com:0443", "port")
        self.refuse("example.com:99999", "port")
        self.refuse("example.com/path", "http://")
        self.refuse("example.com@evil.example")
        self.refuse("")
        self.refuse("a" * 3000, "longer")

    def test_something_other_than_text(self):
        for value in (None, 5, b"example.com", ["example.com"]):
            with self.assertRaises(InvalidTarget):
                parse_target(value)


class Paths(unittest.TestCase):
    def test_a_path_is_resolved_through_symbolic_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            real = os.path.realpath(temporary)
            os.mkdir(os.path.join(real, "repo"))
            os.symlink(os.path.join(real, "repo"), os.path.join(real, "link"))
            target = parse_path(os.path.join(real, "link"))
            self.assertEqual(target.path, os.path.join(real, "repo"))
            self.assertEqual(target.kind, "path")

    def test_paths_that_would_be_read_as_options_or_hide_characters(self):
        for value in ("-rf", "", "/tmp/a\nb", "/tmp/a\x00b", None):
            with self.assertRaises(InvalidTarget):
                parse_path(value)

    def test_within_counts_whole_directory_names(self):
        self.assertTrue(path_is_within("/srv/repo", "/srv/repo"))
        self.assertTrue(path_is_within("/srv/repo/src", "/srv/repo"))
        self.assertFalse(path_is_within("/srv/repo-private", "/srv/repo"))
        self.assertFalse(path_is_within("/srv", "/srv/repo"))


class Matching(unittest.TestCase):
    def test_a_subdomain_is_not_a_name_that_merely_ends_the_same(self):
        self.assertTrue(host_is_under("api.example.com", "example.com"))
        self.assertFalse(host_is_under("example.com", "example.com"))
        self.assertFalse(host_is_under("evilexample.com", "example.com"))
        self.assertFalse(host_is_under("example.com.evil.example", "example.com"))

    def test_a_url_prefix_covers_whole_path_parts_only(self):
        self.assertTrue(url_path_covers("/app/", "/app/"))
        self.assertTrue(url_path_covers("/app/", "/app/x/y"))
        self.assertTrue(url_path_covers("/app/", "/app"))
        self.assertTrue(url_path_covers("/app", "/app/x"))
        self.assertFalse(url_path_covers("/app", "/application"))
        self.assertFalse(url_path_covers("/app/", "/application/"))
        self.assertTrue(url_path_covers("/", "/anything"))


if __name__ == "__main__":
    unittest.main()
