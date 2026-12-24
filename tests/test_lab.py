"""The lab's stand-in for an outside service: what it records and what it never lets through."""

import gzip
import http.client
import json
import shutil
import ssl
import tempfile
import unittest

from asec import lab


def ask(service, authority, host, method="POST", path="/v1/thing", body=None, headers=None):
    """Ask `host` for something through the stand-in, the way a tool with a proxy setting would."""
    context = ssl.create_default_context(cafile=authority)
    connection = http.client.HTTPSConnection(lab.LOOPBACK, service.port, context=context, timeout=20)
    connection.set_tunnel(host, 443)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        return json.loads(connection.getresponse().read())
    finally:
        connection.close()


@unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
class AStandInForAnOutsideService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._directory.cleanup)
        cls.made = lab.certificates(cls._directory.name, "service.test")

    def service(self, answer=lambda method, path, body: {"said": body}):
        service = lab.OutsideService(self.made["signed"], answer)
        service.__enter__()
        self.addCleanup(service.__exit__, None, None, None)
        return service

    def test_it_answers_in_place_of_the_service_and_records_what_was_sent(self):
        service = self.service()
        said = ask(service, self.made["authority"], "service.test",
                   body=json.dumps({"name": "example"}), headers={"Content-Type": "application/json"})
        self.assertEqual(said, {"said": {"name": "example"}})
        self.assertEqual(service.hosts, ["service.test:443"])
        self.assertEqual(service.requests, [("POST", "/v1/thing", {"name": "example"})])

    def test_a_compressed_body_is_recorded_as_what_it_says(self):
        service = self.service()
        ask(service, self.made["authority"], "service.test", body=gzip.compress(b'{"queries": [1, 2]}'),
            headers={"Content-Encoding": "gzip"})
        self.assertEqual(service.requests, [("POST", "/v1/thing", {"queries": [1, 2]})])

    def test_a_body_sent_in_pieces_is_put_together(self):
        service = self.service()
        # A body of unknown length: the client sends it in chunks.
        ask(service, self.made["authority"], "service.test", body=iter([b'{"a": ', b'"b"}']))
        self.assertEqual(service.requests, [("POST", "/v1/thing", {"a": "b"})])

    def test_a_body_that_is_not_json_is_kept_as_it_came(self):
        service = self.service(lambda method, path, body: {})
        ask(service, self.made["authority"], "service.test", body=b"plain words")
        self.assertEqual(service.requests, [("POST", "/v1/thing", b"plain words")])

    def test_a_request_without_a_body_is_recorded(self):
        service = self.service(lambda method, path, body: {"ok": True})
        self.assertEqual(ask(service, self.made["authority"], "service.test", "GET", "/v1/vulns/X-1"), {"ok": True})
        self.assertEqual(service.requests, [("GET", "/v1/vulns/X-1", None)])

    def test_a_host_it_does_not_stand_in_for_is_recorded_and_receives_nothing(self):
        # The tool asked to be connected somewhere else. It is not connected anywhere: the handshake
        # fails on the name, and the host stays on record.
        service = self.service()
        with self.assertRaises(ssl.SSLError):
            ask(service, self.made["authority"], "elsewhere.test", body="{}")
        self.assertEqual(service.hosts, ["elsewhere.test:443"])
        self.assertEqual(service.requests, [])

    def test_a_request_that_is_not_encrypted_is_recorded_by_its_address_and_not_answered(self):
        service = self.service()
        connection = http.client.HTTPConnection(lab.LOOPBACK, service.port, timeout=20)
        self.addCleanup(connection.close)
        connection.request("GET", "http://plain.test/latest")
        with self.assertRaises((http.client.HTTPException, OSError)):
            connection.getresponse()
        self.assertEqual(service.hosts, ["http://plain.test/latest"])
        self.assertEqual(service.requests, [])

    def test_what_was_recorded_can_be_cleared(self):
        service = self.service()
        ask(service, self.made["authority"], "service.test", body="{}")
        service.clear()
        self.assertEqual((service.hosts, service.requests), ([], []))


if __name__ == "__main__":
    unittest.main()
