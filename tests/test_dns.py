"""The DNS client and the stub name server, tried against each other on loopback."""

import socket
import struct
import threading
import unittest

from tests import helpers  # noqa: F401

from asec import dns

LONG_SPF = "v=spf1 " + " ".join(f"ip4:198.51.100.{n}" for n in range(1, 120)) + " -all"
RECORDS = {
    ("example.test", "A"): ["203.0.113.10", "203.0.113.11"],
    ("example.test", "AAAA"): ["2001:db8::10"],
    ("example.test", "MX"): [(10, "mail.example.test"), (20, "backup.example.test")],
    ("example.test", "TXT"): ["v=spf1 include:_spf.example.test -all", "unrelated=1"],
    ("_dmarc.example.test", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@example.test"],
    ("example.test", "CAA"): [{"tag": "issue", "value": "ca.example.test", "critical": True}],
    ("example.test", "NS"): ["ns1.example.test"],
    ("long.example.test", "TXT"): [LONG_SPF],
}


class ClientAndStub(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = dns.StubServer(RECORDS).start()
        cls.addClassCleanup(cls.server.stop)

    def ask(self, name, rtype, **options):
        return dns.query(name, rtype, servers=["127.0.0.1"], port=self.server.port, timeout=3, **options)

    def test_address_records(self):
        self.assertEqual(self.ask("example.test", "A").values("A"), ["203.0.113.10", "203.0.113.11"])
        self.assertEqual(self.ask("EXAMPLE.test.", "AAAA").values("AAAA"), ["2001:db8::10"])

    def test_mail_text_and_issuer_records(self):
        self.assertEqual(self.ask("example.test", "MX").values("MX"),
                         [(10, "mail.example.test"), (20, "backup.example.test")])
        self.assertIn("v=spf1 include:_spf.example.test -all", self.ask("example.test", "TXT").values("TXT"))
        self.assertEqual(self.ask("_dmarc.example.test", "TXT").values("TXT"),
                         ["v=DMARC1; p=reject; rua=mailto:dmarc@example.test"])
        self.assertEqual(self.ask("example.test", "CAA").values("CAA"),
                         [{"critical": True, "tag": "issue", "value": "ca.example.test"}])
        self.assertEqual(self.ask("example.test", "NS").values("NS"), ["ns1.example.test"])

    def test_a_missing_name_is_told_apart_from_a_name_without_that_record(self):
        missing = self.ask("nowhere.test", "A")
        self.assertEqual((missing.rcode, missing.answers), ("NXDOMAIN", []))
        empty = self.ask("_dmarc.example.test", "A")
        self.assertEqual((empty.rcode, empty.answers), ("NOERROR", []))

    def test_an_answer_too_big_for_udp_is_fetched_again_over_tcp(self):
        self.assertGreater(len(LONG_SPF), 1300)
        self.assertEqual(self.ask("long.example.test", "TXT").values("TXT"), [LONG_SPF])

    def test_the_stub_records_what_it_was_asked(self):
        self.ask("example.test", "NS")
        self.assertIn(("example.test", "NS"), self.server.asked())

    def test_questions_this_client_does_not_ask(self):
        for rtype in ("OPT", "ANY", "AXFR"):
            with self.assertRaises(dns.DnsError):
                self.ask("example.test", rtype)
        with self.assertRaises(dns.DnsError):
            self.ask("a" * 64 + ".test", "A")


class HostileAnswers(unittest.TestCase):
    """A name server on the far side of a check is not trusted to be well-behaved."""

    def serve(self, reply_for):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(3)
        self.addCleanup(sock.close)

        def run():
            try:
                data, sender = sock.recvfrom(4096)
            except OSError:
                return
            for reply in reply_for(data):
                sock.sendto(reply, sender)

        threading.Thread(target=run, daemon=True).start()
        return sock.getsockname()[1]

    def test_an_answer_with_the_wrong_id_or_question_is_ignored(self):
        def replies(data):
            ident = struct.unpack("!H", data[:2])[0]
            question = data[12:-11]
            wrong_id = struct.pack("!HHHHHH", (ident + 1) % 65536, 0x8180, 1, 0, 0, 0) + question
            other = dns.encode_name("other.test") + struct.pack("!HH", 1, 1)
            wrong_question = struct.pack("!HHHHHH", ident, 0x8180, 1, 0, 0, 0) + other
            right = struct.pack("!HHHHHH", ident, 0x8183, 1, 0, 0, 0) + question
            return [wrong_id, wrong_question, b"\x00", right]

        port = self.serve(replies)
        message = dns.query("example.test", "A", servers=["127.0.0.1"], port=port, timeout=3)
        self.assertEqual(message.rcode, "NXDOMAIN")

    def test_a_name_that_points_at_itself_does_not_loop(self):
        looping = struct.pack("!HHHHHH", 7, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
        with self.assertRaisesRegex(dns.DnsError, "points at itself"):
            dns.parse_message(looping)

    def test_cut_off_answers_are_errors_not_crashes(self):
        whole = struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0) + dns.encode_name("example.test") + \
            struct.pack("!HH", 1, 1) + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 10])
        self.assertEqual(dns.parse_message(whole).values("A"), ["203.0.113.10"])
        for cut in range(len(whole)):
            try:
                dns.parse_message(whole[:cut])
            except dns.DnsError:
                continue
            self.fail(f"an answer cut at byte {cut} was read as complete")

    def test_no_answer_at_all_is_reported_with_the_server_named(self):
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(("127.0.0.1", 0))
        self.addCleanup(silent.close)
        with self.assertRaisesRegex(dns.DnsError, "127.0.0.1"):
            dns.query("example.test", "A", servers=["127.0.0.1"], port=silent.getsockname()[1], timeout=0.3)

    def test_a_refusing_server_is_skipped_for_the_next_one(self):
        with dns.StubServer({("example.test", "A"): ["203.0.113.10"]}) as good:
            def refuse(data):
                ident = struct.unpack("!H", data[:2])[0]
                return [struct.pack("!HHHHHH", ident, 0x8185, 1, 0, 0, 0) + data[12:-11]]
            bad_port = self.serve(refuse)
            if bad_port == good.port:
                self.skipTest("both servers landed on one port")
            with self.assertRaisesRegex(dns.DnsError, "REFUSED"):
                dns.query("example.test", "A", servers=["127.0.0.1"], port=bad_port, timeout=2)


class ResolverFile(unittest.TestCase):
    def test_reading_resolv_conf(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as handle:
            handle.write("# comment\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nsearch example.test\n"
                         "nameserver not-an-address\n")
            handle.flush()
            self.assertEqual(dns.system_resolvers(handle.name), ["192.0.2.53", "fe80::1"])
        self.assertEqual(dns.system_resolvers("/nonexistent/resolv.conf"), [])


if __name__ == "__main__":
    unittest.main()
