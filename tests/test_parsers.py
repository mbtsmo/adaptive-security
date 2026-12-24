"""Reading each tool's report: what becomes a finding, a warning, or an error."""

import json
import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import ROOT  # noqa: F401  (puts the repository on the import path)

from asec import parsers
from asec.parsers import NothingToCheck, ParseError


class Reports(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        root = Path(self._temporary.name).resolve()
        self.out = root / "evidence" / "eng" / "run"
        self.out.mkdir(parents=True)
        self.code = root / "code"
        self.code.mkdir()

    def context(self, *, host=None, path=None, invocations=None):
        target = types.SimpleNamespace(host=host, path=str(path) if path else None)
        return types.SimpleNamespace(out=self.out, target=target, profile=None,
                                     invocations=invocations if invocations is not None else [self.invocation()])

    def invocation(self, number=1, address="198.51.100.20", port=443, stdout="", stderr="", exit_code=0):
        path = self.out / f"stdout-{number}.txt"
        path.write_text(stdout, encoding="utf-8")
        (self.out / f"stderr-{number}.txt").write_text(stderr, encoding="utf-8")
        return {"n": number, "address": address, "port": port, "stdout": path, "exit_code": exit_code}

    def write(self, name, data):
        (self.out / name).write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


class Nuclei(Reports):
    def test_no_report_file_means_nothing_matched(self):
        self.assertEqual(parsers.parse("nuclei", self.context()), ([], []))

    def test_matches_become_findings(self):
        match = {"template-id": "git-config", "matcher-name": "core", "matched-at": "https://www.example.com/.git/config",
                 "ip": "203.0.113.10", "type": "http",
                 "info": {"name": "Git configuration exposed", "severity": "medium", "tags": ["exposure"],
                          "reference": ["https://example.com/doc"], "classification": {"cve-id": None}}}
        other = dict(match, **{"template-id": "odd", "matcher-name": "", "info": {"severity": "weird"}})
        self.write("nuclei.jsonl", "\n".join([json.dumps(match), "", "not json", json.dumps(["list"]),
                                              json.dumps(other)]))
        findings, warnings = parsers.parse("nuclei", self.context())
        self.assertEqual([(item["rule"], item["severity"], item["location"]) for item in findings],
                         [("git-config:core", "medium", "https://www.example.com/.git/config"),
                          ("odd", "info", "https://www.example.com/.git/config")])
        self.assertEqual(findings[0]["detail"]["addresses"], ["203.0.113.10"])
        self.assertEqual(warnings, ["line 3 of nuclei.jsonl could not be read"])


class Testssl(Reports):
    def report(self, address="203.0.113.10", **extra):
        items = [
            {"id": "engine_problem", "ip": "/", "port": "443", "severity": "WARN", "finding": "No engine"},
            {"id": "cert_chain_of_trust", "ip": f"www.example.com/{address}", "port": "443", "severity": "CRITICAL",
             "finding": "failed (self signed)"},
            {"id": "TLS1_2", "ip": f"www.example.com/{address}", "port": "443", "severity": "OK", "finding": "offered"},
            {"id": "cert_notAfter", "ip": f"www.example.com/{address}", "port": "443", "severity": "INFO",
             "finding": "2027-12-01"},
            {"id": "LUCKY13", "ip": f"www.example.com/{address}", "port": "443", "severity": "LOW",
             "cve": "CVE-2013-0169", "finding": "potentially vulnerable"},
        ]
        return items + [dict({"ip": f"www.example.com/{address}", "port": "443"}, **item) for item in extra.values()]

    def test_only_rated_items_are_findings_and_the_host_names_them(self):
        self.write("testssl-1.json", self.report())
        findings, warnings = parsers.parse("testssl", self.context(host="www.example.com"))
        self.assertEqual([(item["rule"], item["severity"], item["location"]) for item in findings],
                         [("cert_chain_of_trust", "critical", "www.example.com:443"),
                          ("LUCKY13", "low", "www.example.com:443")])
        self.assertEqual(findings[1]["detail"]["cve"], "CVE-2013-0169")
        self.assertEqual(warnings, [])

    def test_the_same_weakness_on_two_addresses_is_one_finding(self):
        self.write("testssl-1.json", self.report("203.0.113.10"))
        self.write("testssl-2.json", self.report("203.0.113.11"))
        invocations = [self.invocation(1, "203.0.113.10"), self.invocation(2, "203.0.113.11")]
        findings, _ = parsers.parse("testssl", self.context(host="www.example.com", invocations=invocations))
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["detail"]["addresses"], ["203.0.113.10", "203.0.113.11"])

    def test_an_address_target_is_named_by_its_address(self):
        self.write("testssl-1.json", self.report())
        findings, _ = parsers.parse("testssl", self.context())
        self.assertEqual(findings[0]["location"], "203.0.113.10:443")

    def test_what_the_tool_could_not_check_is_a_warning(self):
        self.write("testssl-1.json", self.report(a={"id": "scanProblem", "severity": "FATAL", "finding": "no route"},
                                                 b={"id": "BREACH", "severity": "WARN", "finding": "not tested"}))
        _, warnings = parsers.parse("testssl", self.context(host="www.example.com"))
        self.assertEqual(len(warnings), 2)
        self.assertIn("scanProblem: no route", warnings[0])

    def test_a_missing_or_malformed_report_is_an_error(self):
        with self.assertRaises(ParseError):
            parsers.parse("testssl", self.context())
        for text in ("", "{not json", '{"an": "object"}'):
            self.write("testssl-1.json", text)
            with self.subTest(text=text), self.assertRaises(ParseError):
                parsers.parse("testssl", self.context())


class SshAudit(Reports):
    REPORT = types.MappingProxyType({"banner": {"raw": "SSH-2.0-OpenSSH_7.4"},
              "kex": [{"algorithm": "diffie-hellman-group1-sha1", "notes": {"fail": ["small modulus"],
                                                                            "warn": ["no post-quantum"]}},
                      {"algorithm": "curve25519-sha256", "notes": {"info": ["default"]}}],
              "key": [{"algorithm": "ssh-rsa", "notes": {"fail": ["SHA-1"]}}],
              "enc": [{"algorithm": "aes256-ctr"}], "mac": [],
              "cves": [{"name": "CVE-2018-15473", "cvssv2": 5.3, "description": "enumerate usernames"}]})

    def test_failed_and_weak_algorithms_are_grouped(self):
        invocation = self.invocation(port=22, stdout=json.dumps(dict(self.REPORT)), exit_code=3)
        findings, warnings = parsers.parse("ssh-audit", self.context(invocations=[invocation]))
        by_rule = {item["rule"]: item for item in findings}
        self.assertEqual(set(by_rule), {"ssh-broken-algorithms", "ssh-weak-algorithms", "ssh-cve:CVE-2018-15473"})
        self.assertEqual(len(by_rule["ssh-broken-algorithms"]["detail"]["algorithms"]), 2)
        self.assertEqual(by_rule["ssh-broken-algorithms"]["location"], "198.51.100.20:22")
        self.assertEqual(warnings, [])

    def test_no_report_is_a_warning_and_bad_json_an_error(self):
        _, warnings = parsers.parse("ssh-audit", self.context(invocations=[self.invocation(exit_code=1)]))
        self.assertIn("wrote no report (exit code 1)", warnings[0])
        with self.assertRaises(ParseError):
            parsers.parse("ssh-audit", self.context(invocations=[self.invocation(stdout="Traceback ...")]))


class Gitleaks(Reports):
    def test_the_secret_itself_is_never_read(self):
        self.write("gitleaks.json", [{"RuleID": "github-pat", "Description": "GitHub token",
                                      "File": f"{self.code}/app/settings.py", "StartLine": 3,
                                      "Secret": "ghp_THIS-MUST-NOT-APPEAR", "Match": "TOKEN=ghp_THIS-MUST-NOT-APPEAR",
                                      "Commit": "", "Entropy": 4.5}])
        findings, _ = parsers.parse("gitleaks", self.context(path=self.code))
        self.assertNotIn("THIS-MUST-NOT-APPEAR", json.dumps(findings))
        self.assertEqual((findings[0]["rule"], findings[0]["location"], findings[0]["severity"]),
                         ("secret:github-pat", "app/settings.py:3", "high"))

    def test_a_secret_in_history_names_its_commit(self):
        self.write("gitleaks.json", [{"RuleID": "aws-access-token", "File": "deploy.sh", "StartLine": 9,
                                      "Commit": "0123456789abcdef0123456789abcdef01234567"}])
        findings, _ = parsers.parse("gitleaks", self.context(path=self.code))
        self.assertEqual(findings[0]["location"], "deploy.sh:9 (commit 0123456789ab)")
        self.assertIn("from history", findings[0]["description"])

    def test_a_report_that_is_not_a_list_is_an_error(self):
        self.write("gitleaks.json", {"error": "x"})
        with self.assertRaises(ParseError):
            parsers.parse("gitleaks", self.context(path=self.code))


class OsvScanner(Reports):
    def report(self):
        return {"results": [{"source": {"path": f"{self.code}/api/requirements.txt", "type": "lockfile"}, "packages": [{
            "package": {"name": "jinja2", "version": "2.4.1", "ecosystem": "PyPI"},
            "vulnerabilities": [{"id": "GHSA-aaaa", "summary": "Sandbox escape", "aliases": ["CVE-2019-10906"]},
                                {"id": "PYSEC-1", "aliases": []}],
            "groups": [{"ids": ["GHSA-aaaa"], "max_severity": "8.6"}, {"ids": ["PYSEC-1"], "max_severity": ""},
                       {"ids": []}]}]}]}

    def scanned(self, count=1):
        return self.invocation(stderr=f"Scanning dir x\nScanned {self.code}/api/requirements.txt file and found "
                                      f"{count} package{'s' if count != 1 else ''}\n")

    def test_each_vulnerability_group_is_a_finding(self):
        self.write("osv.json", self.report())
        findings, warnings = parsers.parse("osv-scanner", self.context(path=self.code, invocations=[self.scanned()]))
        self.assertEqual([(item["rule"], item["severity"], item["location"]) for item in findings],
                         [("vulnerable-dependency:GHSA-aaaa", "high", "api/requirements.txt (jinja2 2.4.1)"),
                          ("vulnerable-dependency:PYSEC-1", "medium", "api/requirements.txt (jinja2 2.4.1)")])
        self.assertEqual(findings[0]["detail"]["aliases"], ["CVE-2019-10906"])
        self.assertIn("no score", findings[1]["description"])
        self.assertEqual(warnings, [])

    def test_a_clean_report_counts_only_when_packages_were_read(self):
        self.write("osv.json", {"results": []})
        self.assertEqual(parsers.parse("osv-scanner", self.context(path=self.code, invocations=[self.scanned(12)])),
                         ([], []))
        for log in ("Scanning dir x\nNo package sources found\n", "", "Scanned 0 things\n"):
            with self.subTest(log=log), self.assertRaises(NothingToCheck):
                parsers.parse("osv-scanner", self.context(path=self.code, invocations=[self.invocation(stderr=log)]))

    def test_scores_map_to_severities(self):
        self.assertEqual([parsers._cvss_severity(score) for score in ("9.8", 9, "7.0", 6.9, "4", "0.1", "0", "", None,
                                                                      "high")],
                         ["critical", "critical", "high", "medium", "medium", "low", None, None, None, None])


class WorkflowTools(Reports):
    def test_actionlint_paths_are_made_relative_to_the_scanned_directory(self):
        (self.code / ".github" / "workflows").mkdir(parents=True)
        relative = os.path.relpath(self.code / ".github" / "workflows" / "ci.yml", self.out)
        self.assertTrue(relative.startswith(".."))
        report = [{"message": '"github.event.pull_request.title" is potentially untrusted', "filepath": relative,
                   "line": 7, "column": 24, "kind": "expression"},
                  {"message": "property is not defined", "filepath": relative, "line": 9, "column": 1,
                   "kind": "syntax-check"}]
        findings, _ = parsers.parse("actionlint", self.context(
            path=self.code, invocations=[self.invocation(stdout=json.dumps(report), exit_code=1)]))
        self.assertEqual([(item["location"], item["severity"]) for item in findings],
                         [(".github/workflows/ci.yml:7:24", "high"), (".github/workflows/ci.yml:9:1", "low")])

    def test_zizmor_findings_keep_their_audit_name_and_place(self):
        report = [{"ident": "template-injection", "desc": "code injection via template expansion",
                   "url": "https://docs.zizmor.sh/audits/#template-injection",
                   "determinations": {"severity": "High", "confidence": "High"},
                   "locations": [{"symbolic": {"key": {"Local": {
                                                   "given_path": f"{self.code}/.github/workflows/ci.yml"}},
                                               "annotation": "may expand into attacker-controllable code"},
                                  "concrete": {"location": {"start_point": {"row": 6, "column": 8}}}}]},
                  {"ident": "odd", "determinations": {"severity": "Mystery"}, "locations": [{}]}]
        findings, _ = parsers.parse("zizmor", self.context(
            path=self.code, invocations=[self.invocation(stdout=json.dumps(report))]))
        self.assertEqual([(item["rule"], item["severity"], item["location"]) for item in findings],
                         [("zizmor:template-injection", "high", ".github/workflows/ci.yml:7"),
                          ("zizmor:odd", "low", "workflow")])

    def test_output_that_is_not_a_report_is_an_error(self):
        for name in ("actionlint", "zizmor"):
            for text in ("usage: tool [options]", '{"an": "object"}'):
                with self.subTest(tool=name, text=text), self.assertRaises(ParseError):
                    parsers.parse(name, self.context(path=self.code, invocations=[self.invocation(stdout=text)]))


class Shared(Reports):
    def test_paths_outside_the_scanned_directory_are_left_alone(self):
        context = self.context(path=self.code)
        self.assertEqual(parsers._inside(context, "/etc/passwd"), "/etc/passwd")
        self.assertEqual(parsers._inside(context, str(self.code)), ".")
        self.assertEqual(parsers._inside(context, f"{self.code}/a/../b.txt"), "b.txt")
        self.assertEqual(parsers._inside(context, f"{self.code}-other/b.txt"), f"{self.code}-other/b.txt")
        self.assertEqual(parsers._inside(context, ""), "")

    def test_a_scanned_directory_reached_through_a_link_still_matches(self):
        link = self.code.parent / "link"
        os.symlink(self.code, link)
        self.assertEqual(parsers._inside(self.context(path=link), f"{self.code}/x.py"), "x.py")

    def test_a_flood_of_findings_is_cut_with_a_warning(self):
        self.write("gitleaks.json", [{"RuleID": f"rule-{n}", "File": "a", "StartLine": n} for n in range(6)])
        with mock.patch.object(parsers, "MAX_FINDINGS", 4):
            findings, warnings = parsers.parse("gitleaks", self.context(path=self.code))
        self.assertEqual(len(findings), 4)
        self.assertIn("only the first 4 are kept", warnings[0])

    def test_an_oversized_report_is_refused(self):
        self.write("gitleaks.json", "[" + " " * 100 + "]")
        with mock.patch.object(parsers, "MAX_REPORT_BYTES", 50), self.assertRaises(ParseError):
            parsers.parse("gitleaks", self.context(path=self.code))


if __name__ == "__main__":
    unittest.main()
