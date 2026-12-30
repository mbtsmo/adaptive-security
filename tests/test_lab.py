"""The lab's stand-in for an outside service: what it records and what it never lets through."""

import gzip
import http.client
import json
import shutil
import ssl
import tempfile
import unittest

from asec import detectors, lab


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
        self.assertEqual([head["content-type"] for head in service.heads], ["application/json"])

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
        self.assertEqual((service.hosts, service.requests, service.heads), ([], [], []))


class WhatADependencyQueryMayHold(unittest.TestCase):
    """The detector check for OSV-Scanner rests on this test of each query it records."""

    COMMIT = "0123456789abcdef0123456789abcdef01234567"

    def test_a_package_by_name_version_and_ecosystem_is_plain(self):
        self.assertTrue(detectors._osv_query_is_plain(
            {"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "2.4.1"}))

    def test_a_commit_id_alone_is_plain(self):
        self.assertTrue(detectors._osv_query_is_plain({"commit": self.COMMIT}))

    def test_anything_more_is_not(self):
        package = {"name": "jinja2", "ecosystem": "PyPI"}
        for name, query in (
                ("a file path beside the package", {"package": package, "version": "2.4.1", "path": "/srv/app"}),
                ("an address inside the package", {"package": {**package, "purl": "pkg:pypi/jinja2?vcs_url=x"},
                                                   "version": "2.4.1"}),
                ("a package and a commit", {"package": package, "version": "2.4.1", "commit": self.COMMIT}),
                ("a commit and something else", {"commit": self.COMMIT, "repository": "https://code.example.test/x"}),
                ("a branch name where a commit id belongs", {"commit": "main"}),
                ("an address where a commit id belongs", {"commit": "https://code.example.test/private.git"}),
                ("a commit id with something after it", {"commit": self.COMMIT + " /srv/app"}),
                ("no version", {"package": package}),
                ("a version that is not text", {"package": package, "version": {"path": "/srv/app"}}),
                ("a name that is not text", {"package": {"name": ["jinja2", "/srv/app"], "ecosystem": "PyPI"},
                                             "version": "2.4.1"}),
                ("a list of file hashes", {"name": "copied", "file_hashes": [{"file_path": "/private_name.c"}]}),
                ("nothing", {}),
                ("not an object", "jinja2==2.4.1")):
            with self.subTest(name):
                self.assertFalse(detectors._osv_query_is_plain(query))

    def test_the_stand_in_names_its_advisory_for_the_fixture_package_only(self):
        answer = detectors._osv_answer("POST", "/v1/querybatch", {"queries": [
            {"package": {"name": "asec-detector-fixture-package", "ecosystem": "PyPI"}, "version": "1.0.0"},
            {"package": {"name": "another", "ecosystem": "PyPI"}, "version": "1.0.0"},
            {"commit": self.COMMIT}]})
        self.assertEqual([[item["id"] for item in result.get("vulns", [])] for result in answer["results"]],
                         [["ASEC-FIXTURE-0001"], [], []])
        self.assertEqual(detectors._osv_answer("GET", "/v1/vulns/ASEC-FIXTURE-0001", None)["id"], "ASEC-FIXTURE-0001")


if __name__ == "__main__":
    unittest.main()
