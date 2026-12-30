"""The checks written in this repository: ports, DNS and e-mail records, HTTP headers."""

import ssl
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import ROOT  # noqa: F401  (puts the repository on the import path)

from asec import builtins, detectors, dns, registry
from asec.lab import LOOPBACK, HttpFixture, Lab, TcpFixture, certificates, closed_port
from asec.targets import parse_target

TOOLS = registry.load()


class Ports(unittest.TestCase):
    def test_port_lists_and_ranges(self):
        self.assertEqual(builtins.parse_ports("22, 80,8000-8002,80"), (22, 80, 8000, 8001, 8002))
        for bad in ("", "0", "65536", "http", "10-5", "1-20000", "22,,80"):
            with self.subTest(text=bad), self.assertRaises(builtins.BuiltinError):
                builtins.parse_ports(bad)

    def test_the_default_list_is_short_and_has_no_repeats(self):
        self.assertEqual(len(set(builtins.PORTS)), len(builtins.PORTS))
        self.assertLessEqual(len(builtins.PORTS), 100)
        self.assertTrue(set(builtins.EXPOSED) <= set(builtins.PORTS))

    def test_excluded_addresses_are_never_tried(self):
        decision = types.SimpleNamespace(targets=[parse_target("198.51.100.0/29")],
                                         exclude=["198.51.100.2", "198.51.100.4/31"])
        self.assertEqual([str(address) for address in builtins._addresses(decision)],
                         ["198.51.100.1", "198.51.100.3", "198.51.100.6"])

    def context(self, target, out, *, budget=100, stop=None, ports="1", concurrency=4):
        decision = types.SimpleNamespace(targets=[parse_target(target)], exclude=[], max_requests=budget,
                                         rate=5000, concurrency=concurrency)
        return builtins.Context(decision=decision, target=types.SimpleNamespace(port=None), out=Path(out),
                                options={"ports": ports}, stop_reason=stop or (lambda: None))

    def test_a_huge_range_stops_at_the_budget_without_listing_it(self):
        with tempfile.TemporaryDirectory() as out, \
                mock.patch.object(builtins, "_probe", return_value=("closed", "")) as probe:
            outcome = builtins.tcp_ports(self.context("10.0.0.0/8", out, budget=7))
        self.assertEqual(outcome.status, "incomplete")
        self.assertEqual(probe.call_count, 7)
        self.assertIn("budget of 7 ran out after 7 of more than 7", outcome.detail)

    def test_a_stop_file_ends_the_check_and_says_how_far_it_got(self):
        with tempfile.TemporaryDirectory() as out, \
                mock.patch.object(builtins, "_probe", return_value=("closed", "")) as probe:
            outcome = builtins.tcp_ports(self.context(
                "198.51.100.0/28", out, concurrency=1,
                stop=lambda: "stopped" if probe.call_count >= 3 else None))
        self.assertEqual(outcome.status, "stopped")
        self.assertRegex(outcome.detail, r"^[34] of 14 connection attempts were made")   # one may be in flight

    def test_an_open_database_port_is_reported_and_a_closed_one_is_not(self):
        with Lab(tools=TOOLS) as lab, TcpFixture(b"5.7.0-fixture\r\n") as listener:
            closed = closed_port()
            with mock.patch.dict(builtins.EXPOSED, {listener.port: ("high", "MySQL", "Databases should not "
                                                                    "be reachable from other networks.")}):
                result = lab.run("net-ports", LOOPBACK, options={"ports": f"{listener.port},{closed}"})
            self.assertEqual(result.status, "completed", result.detail)
            rules = {item["rule"]: item for item in lab.findings(result)}
            self.assertEqual(set(rules), {"open-ports", f"exposed-service:{listener.port}"})
            self.assertEqual(rules[f"exposed-service:{listener.port}"]["severity"], "high")
            self.assertIn("5.7.0-fixture", rules["open-ports"]["detail"]["ports"][0])
            self.assertEqual(result.record["decision"]["max_requests"], 100_000)

    def test_the_budget_of_the_engagement_limits_the_check(self):
        with Lab(tools=TOOLS, budget=3) as lab:
            result = lab.run("net-ports", LOOPBACK, options={"ports": "1-9"})
            self.assertEqual(result.status, "incomplete")
            self.assertIn("budget of 3 ran out after 3 of 9", result.detail)

    def test_an_option_the_profile_does_not_have_is_refused(self):
        from asec.runner import RunError
        with Lab(tools=TOOLS) as lab, self.assertRaises(RunError):
            lab.run("net-ports", LOOPBACK, options={"script": "vuln"})


class Spf(unittest.TestCase):
    def rules(self, records, has_mail=True):
        return [(item["rule"], item["severity"]) for item in builtins._spf_findings("example.com", records, has_mail)]

    def test_records(self):
        for records, has_mail, expected in (
                ([], True, [("spf-missing", "medium")]),
                ([], False, [("spf-missing", "low")]),
                (["v=spf1 mx -all", "v=spf1 a -all"], True, [("spf-multiple", "medium")]),
                (["v=spf1 +all"], True, [("spf-allows-all", "high")]),
                (["v=spf1 mx ALL"], True, [("spf-allows-all", "high")]),
                (["v=spf1 mx ?all"], True, [("spf-neutral", "medium")]),
                (["v=spf1 mx"], True, [("spf-no-default", "low")]),
                (["v=spf1 redirect=_spf.example.net"], True, []),
                (["v=spf1 include:_spf.example.net ~all"], True, []),
                (["v=spf1 -all"], False, [])):
            with self.subTest(records=records):
                self.assertEqual(self.rules(records, has_mail), expected)


class Dmarc(unittest.TestCase):
    def rules(self, records, name="example.com"):
        return [(item["rule"], item["severity"]) for item in builtins._dmarc_findings(name, records)]

    def test_records(self):
        for records, expected in (
                ([], [("dmarc-missing", "medium")]),
                (["v=DMARC1; p=none"], [("dmarc-monitor-only", "low")]),
                (["v=DMARC1; p=reject", "v=DMARC1; p=none"], [("dmarc-multiple", "medium")]),
                (["v=DMARC1; rua=mailto:x@example.com"], [("dmarc-invalid", "medium")]),
                (["v=DMARC1;p=Quarantine;pct=100"], []),
                (["v=DMARC1; p=reject; sp=none"], [])):
            with self.subTest(records=records):
                self.assertEqual(self.rules(records), expected)

    def test_a_subdomain_without_a_record_is_a_lesser_finding(self):
        self.assertEqual(self.rules([], "mail.example.com"), [("dmarc-missing", "low")])


class DnsCheck(unittest.TestCase):
    def run_on(self, name, records):
        with Lab(tools=TOOLS, hosts=[name]) as lab, dns.StubServer(records) as stub:
            result = lab.run("dns-email", name, lab={"builtin": {"dns_servers": [LOOPBACK], "dns_port": stub.port}})
            return result, {item["rule"]: item for item in lab.findings(result)}, stub.asked()

    def test_a_name_that_does_not_exist_is_a_failed_check_not_a_clean_one(self):
        result, found, _ = self.run_on("gone.test", {("other.test", "TXT"): ["x"]})
        self.assertEqual(result.status, "failed")
        self.assertIn("does not exist", result.detail)
        self.assertEqual(found, {})

    def test_a_domain_that_sends_no_mail_is_judged_as_one(self):
        result, found, _ = self.run_on("parked.test", {("parked.test", "MX"): [(0, ".")],
                                                       ("parked.test", "TXT"): ["unrelated=1"]})
        self.assertEqual(result.status, "completed")
        self.assertEqual(found["spf-missing"]["severity"], "low")

    def test_a_caa_record_on_the_parent_counts(self):
        records = {("www.shop.test", "TXT"): ["v=spf1 -all"], ("_dmarc.www.shop.test", "TXT"): ["v=DMARC1; p=reject"],
                   ("shop.test", "CAA"): [{"tag": "issue", "value": "authority.test"}]}
        result, found, asked = self.run_on("www.shop.test", records)
        self.assertEqual(found, {})
        self.assertIn(("shop.test", "CAA"), asked)
        self.assertTrue(any("DKIM was not checked" in note for note in result.notes))
        self.assertEqual(result.warnings, [])

    def test_txt_records_that_only_resemble_spf_are_ignored(self):
        _, found, _ = self.run_on("odd.test", {("odd.test", "TXT"): ["v=spf10 +all", "spf1 -all"]})
        self.assertIn("spf-missing", found)


class Headers(unittest.TestCase):
    GOOD = (("Content-Type", "text/html; charset=utf-8"), ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
            ("Set-Cookie", "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"))

    def rules(self, headers, scheme="https", status=200):
        return sorted(item["rule"] for item in builtins._header_findings(scheme, "https://x.test/", status, headers))

    def without(self, name):
        return [(key, value) for key, value in self.GOOD if key != name]

    def test_a_well_configured_page_has_no_findings(self):
        self.assertEqual(self.rules(self.GOOD), [])

    def test_each_missing_header_is_one_finding(self):
        for name, rule in (("Strict-Transport-Security", "hsts-missing"), ("X-Content-Type-Options", "nosniff-missing"),
                           ("Referrer-Policy", "referrer-policy-missing")):
            with self.subTest(header=name):
                self.assertEqual(self.rules(self.without(name)), [rule])
        self.assertEqual(self.rules(self.without("Content-Security-Policy")), ["csp-missing", "framing-allowed"])

    def test_x_frame_options_also_prevents_framing(self):
        headers = [*self.without("Content-Security-Policy"), ("Content-Security-Policy", "default-src 'self'"),
                   ("X-Frame-Options", "DENY")]
        self.assertEqual(self.rules(headers), [])

    def test_hsts_with_a_zero_age_is_switched_off(self):
        headers = [*self.without("Strict-Transport-Security"), ("Strict-Transport-Security", "max-age = 0")]
        self.assertEqual(self.rules(headers), ["hsts-disabled"])

    def test_page_rules_do_not_apply_to_data_or_to_errors(self):
        api = [("Content-Type", "application/json"), ("Strict-Transport-Security", "max-age=1"),
               ("X-Content-Type-Options", "nosniff")]
        self.assertEqual(self.rules(api), [])
        self.assertEqual(self.rules(self.without("Content-Security-Policy"), status=404), [])

    def test_plain_http_must_redirect_to_https(self):
        self.assertEqual(self.rules([("Location", "https://x.test/"), ("X-Content-Type-Options", "nosniff")],
                                    scheme="http", status=301), [])
        self.assertEqual(self.rules([("Location", "http://x.test/login"), ("X-Content-Type-Options", "nosniff")],
                                    scheme="http", status=302), ["http-not-redirected"])

    def test_cookie_flags(self):
        def cookie(text, scheme="https"):
            found = builtins._header_findings(scheme, "u", 204, [("X-Content-Type-Options", "nosniff"),
                                                                 ("Strict-Transport-Security", "max-age=9"),
                                                                 ("Set-Cookie", text)])
            return [(item["rule"], item["severity"], item["detail"]["missing"]) for item in found
                    if item["rule"].startswith("cookie-flags")]
        self.assertEqual(cookie("sid=1; Secure; HttpOnly; SameSite=Strict"), [])
        self.assertEqual(cookie("sid=1; httponly; secure"), [("cookie-flags:sid", "info", ["SameSite"])])
        self.assertEqual(cookie("sid=1"), [("cookie-flags:sid", "low", ["Secure", "HttpOnly", "SameSite"])])
        self.assertEqual(cookie("sid=1; HttpOnly; SameSite=Lax", scheme="http"), [])

    def test_a_cookie_value_never_reaches_a_finding(self):
        found = builtins._header_findings("https", "u", 204, [("Set-Cookie", "sid=VERY-SECRET-VALUE; Path=/")])
        self.assertNotIn("VERY-SECRET-VALUE", repr(found))

    def test_software_versions_in_headers_are_noted(self):
        headers = [*self.GOOD, ("Server", "nginx/1.18.0"), ("X-Powered-By", "PHP")]
        self.assertEqual(self.rules(headers), ["version-disclosed:server"])


class HeaderCheck(unittest.TestCase):
    def test_a_redirect_is_reported_but_not_followed_and_cookies_are_not_kept(self):
        with Lab(tools=TOOLS, hosts=["site.test"]) as lab, HttpFixture() as elsewhere, HttpFixture() as site:
            site.routes["/"] = (302, {"Location": f"http://{LOOPBACK}:{elsewhere.port}/next",
                                      "Set-Cookie": "sid=VERY-SECRET-VALUE; Path=/"}, b"")
            result = lab.run("http-headers", f"http://site.test:{site.port}/")
            self.assertEqual(result.status, "completed", result.detail)
            self.assertEqual((site.count(), elsewhere.count()), (1, 0))
            self.assertTrue(any("was not followed" in warning for warning in result.warnings))
            evidence = (lab.evidence(result) / "headers.json").read_text(encoding="utf-8")
            self.assertNotIn("VERY-SECRET-VALUE", evidence)
            self.assertNotIn("VERY-SECRET-VALUE", (lab.directory / "findings.json").read_text(encoding="utf-8"))

    def test_a_site_that_does_not_answer_is_a_failed_check(self):
        with Lab(tools=TOOLS, hosts=["down.test"]) as lab:
            result = lab.run("http-headers", f"http://down.test:{closed_port()}/")
            self.assertEqual(result.status, "failed")
            self.assertEqual(lab.findings(result), [])


class CertificateExpiry(unittest.TestCase):
    DAY = 86400

    def found(self, lifetime_days, days_left):
        end = 2_000_000_000
        return builtins._expiry_findings("https://site.test/", (end - lifetime_days * self.DAY, end),
                                         end - days_left * self.DAY)

    def severities(self, lifetime_days, days_left):
        return [item["severity"] for item in self.found(lifetime_days, days_left)]

    def test_a_certificate_is_reported_when_less_than_a_fifth_of_its_lifetime_is_left(self):
        self.assertEqual(self.severities(90, 30), [])
        self.assertEqual(self.severities(90, 18), [])             # exactly a fifth is not yet less than a fifth
        self.assertEqual(self.severities(90, 17.9), ["low"])
        self.assertEqual(self.severities(47, 10), [])
        self.assertEqual(self.severities(47, 9), ["low"])

    def test_seven_days_or_less_is_the_higher_severity(self):
        self.assertEqual(self.severities(90, 7.1), ["low"])
        self.assertEqual(self.severities(90, 7), ["medium"])
        self.assertEqual(self.severities(90, 0.5), ["medium"])

    def test_a_long_lived_certificate_is_reported_from_thirty_days(self):
        self.assertEqual(self.severities(398, 60), [])            # a fifth would be almost eighty days
        self.assertEqual(self.severities(398, 30), [])
        self.assertEqual(self.severities(398, 29), ["low"])

    def test_a_short_lived_certificate_is_not_reported_all_the_time(self):
        self.assertEqual(self.severities(6, 3), [])               # renewed every few days, never near its end
        self.assertEqual(self.severities(6, 1.3), [])
        self.assertEqual(self.severities(6, 1), ["medium"])

    def test_the_finding_gives_the_date_and_what_is_left(self):
        finding, = self.found(90, 9.5)
        self.assertEqual(finding["rule"], "certificate-expires-soon")
        self.assertIn("valid until 2033-05-18 03:33 UTC, 9 days after this run", finding["description"])
        self.assertIn("lifetime of 90 days", finding["description"])
        self.assertEqual(finding["detail"]["days_left"], 9)
        finding, = self.found(6, 0.2)
        self.assertIn("4 hours after this run", finding["description"])

    def test_a_certificate_whose_dates_could_not_be_read_is_not_guessed_at(self):
        self.assertEqual(builtins._expiry_findings("https://site.test/", None, time.time()), [])
        self.assertIsNone(builtins._certificate_dates({}))
        self.assertIsNone(builtins._certificate_dates({"notBefore": "soon", "notAfter": "later"}))
        self.assertEqual(builtins._certificate_dates({"notBefore": "Jan  1 00:00:00 2026 GMT",
                                                      "notAfter": "Jan  2 00:00:00 2026 GMT"}),
                         (1767225600, 1767312000))

    def test_a_real_handshake_with_a_certificate_close_to_its_end(self):
        with Lab(tools=TOOLS, hosts=["site.test"]) as lab:
            made = certificates(lab.work, "site.test")
            trust = {"tls_context": ssl.create_default_context(cafile=made["authority"])}
            with HttpFixture(certificate=made["aging"]) as aging, HttpFixture(certificate=made["signed"]) as new:
                result = lab.run("http-headers", f"https://site.test:{aging.port}/", lab={"builtin": trust})
                self.assertEqual(result.status, "completed", result.detail)
                expiring = [item for item in lab.findings(result) if item["rule"] == "certificate-expires-soon"]
                self.assertEqual([item["severity"] for item in expiring], ["medium"])
                self.assertIn("lifetime of 11 days", expiring[0]["description"])
                evidence = (lab.evidence(result) / "headers.json").read_text(encoding="utf-8")
                self.assertRegex(evidence, r'"certificate_valid_until": "\d{4}-\d\d-\d\d \d\d:\d\d UTC"')

                result = lab.run("http-headers", f"https://site.test:{new.port}/", lab={"builtin": trust})
                self.assertEqual(result.status, "completed", result.detail)
                self.assertNotIn("certificate-expires-soon", [item["rule"] for item in lab.findings(result)])

                # The same new certificate, seen a day and three quarters later.
                later = dict(trust, now=lambda: time.time() + 1.75 * self.DAY)
                result = lab.run("http-headers", f"https://site.test:{new.port}/", lab={"builtin": later})
                self.assertIn("certificate-expires-soon", [item["rule"] for item in lab.findings(result)])

    def test_a_certificate_that_is_not_trusted_has_no_dates_to_report(self):
        with Lab(tools=TOOLS, hosts=["site.test"]) as lab:
            made = certificates(lab.work, "site.test")
            with HttpFixture(certificate=made["aging"]) as aging:
                result = lab.run("http-headers", f"https://site.test:{aging.port}/")     # the authority is not trusted
                rules = [item["rule"] for item in lab.findings(result)]
                self.assertIn("certificate-not-trusted", rules)
                self.assertNotIn("certificate-expires-soon", rules)
                self.assertIn('"certificate_valid_until": null',
                              (lab.evidence(result) / "headers.json").read_text(encoding="utf-8"))


class DetectorCheck(unittest.TestCase):
    def test_the_built_in_checks_pass_their_own_detector_check(self):
        with tempfile.TemporaryDirectory() as prefix:
            checks = detectors.check(TOOLS, prefix, ["asec"])
        self.assertGreaterEqual(len(checks), 15)
        self.assertEqual([(check.name, check.detail) for check in checks if check.status != detectors.PASS], [])

    def test_a_tool_that_is_not_installed_is_blocked_not_passed(self):
        with tempfile.TemporaryDirectory() as prefix:
            checks = detectors.check(TOOLS, prefix, ["gitleaks"])
        self.assertEqual([check.status for check in checks], [detectors.BLOCKED])
        self.assertIn("is not installed", checks[0].detail)


if __name__ == "__main__":
    unittest.main()
