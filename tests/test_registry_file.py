"""The shipped registry, and the intake gate that guards it."""

import copy
import re
import unittest

from tests.helpers import ROOT, profile_raw, registry_raw, tool_raw

from asec import builtins, detectors, gate, jsonio, parsers, registry
from asec.errors import RegistryError

RAW = jsonio.read_json(ROOT / "tools" / "registry.json")


def changed(mutate):
    raw = copy.deepcopy(RAW)
    mutate(raw)
    return registry.problems_in(raw) or gate.problems(raw)


def profile_of(raw, profile_id):
    return next(item for item in raw["profiles"] if item["id"] == profile_id)


def tool_of(raw, tool_id):
    return next(item for item in raw["tools"] if item["id"] == tool_id)


class ShippedRegistry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tools = registry.load()

    def test_it_loads_and_passes_the_gate(self):
        self.assertGreaterEqual(len(self.tools.tools), 13)
        self.assertGreaterEqual(len(self.tools.profiles), 15)

    def test_every_parser_builtin_and_detector_exists(self):
        for profile in self.tools.profiles.values():
            if profile.parser:
                self.assertIn(profile.parser, parsers.PARSERS, profile.id)
            if profile.builtin:
                self.assertIn(profile.builtin, builtins.BUILTINS, profile.id)
        for tool in self.tools.tools.values():
            if tool.detector:
                self.assertIn(tool.detector, detectors.DETECTORS, tool.id)

    def test_every_adopted_session_tool_has_a_profile_or_feeds_one(self):
        used = {profile.tool for profile in self.tools.profiles.values()}
        fed = {needed for tool in self.tools.tools.values() for needed in tool.requires}
        for tool in self.tools.tools.values():
            if tool.status == "adopted" and tool.runs_in == "session":
                self.assertIn(tool.id, used | fed)

    def test_coverage_domains_are_the_catalogue_names(self):
        catalogue = (ROOT / "references" / "COVERAGE.md").read_text(encoding="utf-8")
        section = catalogue.split("## Domain catalogue", 1)[1].split("\n## ", 1)[0]
        names = set(re.findall(r"^\| ([A-Z][^|]+?) \|", section, re.MULTILINE)) - {"Domain"}
        self.assertEqual(len(names), 29)
        for profile in self.tools.profiles.values():
            self.assertTrue(profile.coverage_domains, profile.id)
            for domain in profile.coverage_domains:
                self.assertIn(domain, names, profile.id)

    def test_nothing_that_attacks_may_run_by_default(self):
        for profile in self.tools.profiles.values():
            self.assertIn(profile.risk, ("passive", "safe", "active"), profile.id)

    def test_candidates_have_no_profiles_and_no_pin_claims(self):
        for tool in self.tools.tools.values():
            if tool.status == "candidate":
                self.assertFalse([p for p in self.tools.profiles.values() if p.tool == tool.id])

    def test_nmap_output_is_never_parsed(self):
        for profile in self.tools.profiles.values():
            if profile.tool == "nmap":
                self.assertIsNone(profile.parser)
        self.assertNotIn("nmap", parsers.PARSERS)

    def test_profiles_that_send_data_elsewhere_say_so(self):
        dependencies = self.tools.profile("dependencies")
        self.assertEqual(dependencies.external_services, ("api.osv.dev",))
        for profile in self.tools.profiles.values():
            if profile.id != "dependencies":
                self.assertEqual(profile.external_services, (), profile.id)


class Gate(unittest.TestCase):
    def assertRefused(self, mutate, expected):
        problems = changed(mutate)
        self.assertTrue(any(expected in problem for problem in problems), problems)

    def test_the_unchanged_registry_has_no_problems(self):
        self.assertEqual(changed(lambda raw: None), [])

    def test_options_that_hide_or_forge_a_scan_are_refused(self):
        for profile_id, argument in (
                ("net-services", "-f"), ("net-services", "-D"), ("net-services", "-D10.0.0.1,ME"),
                ("net-services", "--spoof-mac"), ("net-services", "--proxies"), ("net-services", "-sI"),
                ("net-services", "--min-rate"), ("net-services", "-T5"), ("net-services", "--source-port"),
                ("net-services", "--data-length"), ("net-services", "-S"), ("net-services", "-iR"),
                ("net-services", "--script-args"), ("net-services", "-A"),
                ("ssh-audit", "--dheat"), ("ssh-audit", "--dheat=10"), ("ssh-audit", "--conn-rate-test"),
                ("ssh-audit", "--socks5"), ("ssh-audit", "-T"),
                ("web-exposure", "-headless"), ("web-exposure", "-dast"), ("web-exposure", "-code"),
                ("web-exposure", "-proxy"), ("web-exposure", "-iserver"), ("web-exposure", "-l"),
                ("web-exposure", "-update-templates"), ("web-exposure", "-cloud-upload"),
                ("tls-full", "--phone-out"), ("tls-full", "--proxy=198.51.100.1:8080"), ("tls-full", "--file"),
                ("dependencies", "--call-analysis=go"), ("dependencies", "fix"),
                ("secrets", "--follow-symlinks"), ("secrets-history", "--follow-symlinks"),
                ("secrets", "--config={path}/.gitleaks.toml"), ("secrets", "-c"),
                ("secrets", "--baseline-path={path}/known.json"), ("secrets", "-b"),
                ("secrets", "--gitleaks-ignore-path={path}"), ("secrets-history", "-i"),
                ("workflows-audit", "--fix"), ("workflows-audit", "--fix=all"),
                ("workflows-audit", "--gh-token"), ("workflows-audit", "--gh-hostname=github.example.com")):
            with self.subTest(profile=profile_id, argument=argument):
                self.assertRefused(lambda raw, p=profile_id, a=argument: profile_of(raw, p)["argv"].append(a),
                                   "is not allowed")

    def test_each_safety_option_is_required(self):
        for profile_id, argument in (
                ("net-services", "-n"), ("net-services", "--excludefile"), ("net-services", "--max-rate"),
                ("net-services", "-iL"), ("ssh-audit", "--skip-rate-test"),
                ("web-exposure", "-ni"), ("web-exposure", "-duc"), ("web-exposure", "-dut"),
                ("web-exposure", "-fhr"), ("web-exposure", "-or"), ("web-exposure", "-rl"),
                ("web-known-exploited", "-r"), ("tls-certificate", "--ip"), ("secrets", "--redact"),
                ("secrets-history", "--redact"), ("dependencies", "--no-resolve"),
                ("dependencies", "--no-call-analysis=all"),
                # Nothing in a scanned project may tell the scanner to stay quiet.
                ("secrets", "--ignore-gitleaks-allow"), ("secrets-history", "--ignore-gitleaks-allow"),
                ("workflows-audit", "--no-config"), ("workflows-audit", "--no-ignores"),
                ("dependencies", "--config"), ("dependencies", "--no-ignore"),
                ("dependencies", "--x-no-default-plugins"),
                ("workflows-lint", "-config-file"),
                # actionlint would otherwise run whatever shellcheck and pyflakes it finds on this machine.
                ("workflows-lint", "-shellcheck="), ("workflows-lint", "-pyflakes=")):
            with self.subTest(profile=profile_id, argument=argument):
                def drop(raw, p=profile_id, a=argument):
                    argv = profile_of(raw, p)["argv"]
                    argv.remove(a)
                self.assertRefused(drop, "is required")

    def test_the_dependency_scanner_runs_only_the_readers_that_send_package_names(self):
        # Its other readers send file names, hashes and commit ids to the service it asks.
        expected = "no other choice of plugins"

        def argv_of(raw):
            return profile_of(raw, "dependencies")["argv"]

        def another_reader(raw):
            argv = argv_of(raw)
            argv[argv.index("sbom")] = "directory"

        def one_reader_fewer(raw):
            argv = argv_of(raw)
            del argv[argv.index("sbom") - 1:argv.index("sbom") + 1]
        for name, mutate in (
                ("another reader in place of one", another_reader),
                ("one reader fewer", one_reader_fewer),
                ("a third reader", lambda raw: argv_of(raw).extend(["--x-plugins", "directory"])),
                ("a third reader, written with =", lambda raw: argv_of(raw).append("--x-plugins=directory")),
                ("the old spelling", lambda raw: argv_of(raw).extend(["--experimental-plugins", "directory"])),
                ("a reader switched off", lambda raw: argv_of(raw).extend(["--x-disable-plugins", "sbom"])),
                ("the old spelling of that", lambda raw: argv_of(raw).append("--experimental-disable-plugins=sbom"))):
            with self.subTest(name):
                self.assertRefused(mutate, expected)
        for argument in ("--licenses", "--licenses=MIT", "--experimental-licenses"):
            with self.subTest(argument):
                self.assertRefused(lambda raw, a=argument: argv_of(raw).append(a), "is not allowed for osv-scanner")

    def test_a_scanner_may_not_be_given_settings_from_the_project_it_scans(self):
        def from_the_project(raw):
            argv = profile_of(raw, "dependencies")["argv"]
            argv[argv.index("{blank}")] = "{path}/osv-scanner.toml"
        self.assertRefused(from_the_project, "'--config {blank}' is required")

        def lint_from_the_project(raw):
            argv = profile_of(raw, "workflows-lint")["argv"]
            argv[argv.index("{blank}")] = "{path}/.github/actionlint.yaml"
        self.assertRefused(lint_from_the_project, "'-config-file {blank}' is required")
        for profile_id in ("secrets", "secrets-history"):
            with self.subTest(profile=profile_id):
                self.assertRefused(lambda raw, p=profile_id: profile_of(raw, p).pop("env"),
                                   "env must set GITLEAKS_CONFIG_TOML")
                self.assertRefused(
                    lambda raw, p=profile_id: profile_of(raw, p)["env"].update(GITLEAKS_CONFIG_TOML="[allowlist]"),
                    "env must set GITLEAKS_CONFIG_TOML")

    def test_a_rate_that_is_not_the_approved_one_is_refused(self):
        def fixed(raw):
            argv = profile_of(raw, "net-services")["argv"]
            argv[argv.index("{rate}")] = "5000"
        self.assertRefused(fixed, "'--max-rate {rate}' is required")

    def test_a_target_typed_into_the_profile_is_refused(self):
        for profile_id, argument in (
                ("tls-certificate", "example.com:443"), ("net-services", "198.51.100.7"),
                ("net-services", "198.51.100.0/24"), ("net-services", "2001:db8::1"),
                ("net-services", "[2001:db8::1]:443"), ("net-services", "198.51.100.7:22"),
                ("web-exposure", "https://example.com/"), ("web-exposure", "--target=example.com"),
                ("ssh-audit", "host.example.com"), ("dns-email", "example.com")):
            with self.subTest(profile=profile_id, argument=argument):
                def add(raw, p=profile_id, a=argument):
                    profile = profile_of(raw, p)
                    if "argv" in profile:
                        profile["argv"].append(a)
                    else:                                  # a built-in check has no command line to add to
                        profile.pop("builtin")
                        profile["argv"] = ["{bin:nuclei}", "{host}", a]
                self.assertRefused(add, "names a target of its own")

    def test_a_command_must_receive_the_guarded_target(self):
        def fixed(raw):
            profile = profile_of(raw, "ssh-audit")
            profile["argv"] = [a for a in profile["argv"] if "{address}" not in a and "{port}" not in a
                               and "{hostport}" not in a and "{target}" not in a]
        self.assertRefused(fixed, "never receives the target")

    def test_a_path_typed_into_a_code_profile_is_refused(self):
        for argument in ("/etc", "~/.ssh", "../other", "--config=x", "sub/../../up"):
            with self.subTest(argument=argument):
                problems = changed(lambda raw, a=argument: profile_of(raw, "secrets")["argv"].append(a))
                self.assertEqual(any("names a path of its own" in p for p in problems), argument != "--config=x")

    def test_nuclei_must_exclude_the_dangerous_tags_and_stay_offline(self):
        def tags(raw):
            argv = profile_of(raw, "web-exposure")["argv"]
            argv[argv.index("-etags") + 1] = "oast,headless"
        self.assertRefused(tags, "-etags must leave out dos, fuzz, intrusive, bruteforce")
        self.assertRefused(lambda raw: profile_of(raw, "web-exposure")["env"].pop(
            "DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD"), "env must set")
        self.assertRefused(lambda raw: profile_of(raw, "web-exposure").pop("any_path"), "any_path")

    def test_nmap_scripts_are_limited_to_safe_ones(self):
        def scripts(expression):
            def mutate(raw):
                argv = profile_of(raw, "net-services-scripts")["argv"]
                argv[argv.index("--script") + 1] = expression
            return mutate
        for expression in ("vuln", "default", "default and safe", "safe and not external and brute",
                           "default or exploit", "dos"):
            with self.subTest(expression=expression):
                self.assertRefused(scripts(expression), "script selection")

    def test_nmap_may_not_be_given_a_parser(self):
        self.assertRefused(lambda raw: profile_of(raw, "net-services").update(parser="nuclei"), "not parsed")

    def test_an_adopted_tool_needs_licence_evidence_and_a_review_date(self):
        self.assertRefused(lambda raw: tool_of(raw, "gitleaks")["licence"].update(spdx=None), "licence")
        self.assertRefused(lambda raw: tool_of(raw, "gitleaks")["licence"].update(evidence=""), "licence")
        self.assertRefused(lambda raw: tool_of(raw, "gitleaks")["licence"].pop("checked"), "licence.checked")
        self.assertRefused(lambda raw: tool_of(raw, "gitleaks").pop("reviewed"), "reviewed")

    def test_an_adopted_tool_needs_a_pin_that_cannot_move(self):
        self.assertRefused(lambda raw: tool_of(raw, "nuclei")["install"].update(version="latest"), "version")
        self.assertRefused(lambda raw: tool_of(raw, "nuclei")["install"].update(h1="none"), "h1")
        self.assertRefused(lambda raw: tool_of(raw, "testssl")["install"].update(commit="main"), "commit")
        self.assertRefused(lambda raw: tool_of(raw, "zap-baseline")["install"]["image"].update(digest="latest"),
                           "digest")

    def test_a_pin_with_anything_after_it_is_refused(self):
        # "$" in a pattern also matches before a final line break; these must not.
        commit = registry.load().tools["testssl"].install["commit"]
        self.assertRefused(lambda raw: tool_of(raw, "testssl")["install"].update(commit=commit + "\n"), "commit")
        version = registry.load().tools["nuclei"].install["version"]
        self.assertRefused(lambda raw: tool_of(raw, "nuclei")["install"].update(version=version + "\n"), "version")

    def test_a_session_tool_needs_a_detector_check(self):
        self.assertRefused(lambda raw: tool_of(raw, "gitleaks").pop("detector"), "detector check")

    def test_a_candidate_may_not_have_a_profile(self):
        self.assertRefused(lambda raw: tool_of(raw, "gitleaks").update(status="candidate"),
                           "only an adopted tool may have profiles")

    def test_a_tool_that_reports_elsewhere_must_declare_it(self):
        self.assertRefused(lambda raw: profile_of(raw, "dependencies").pop("external_services"), "api.osv.dev")
        self.assertRefused(lambda raw: profile_of(raw, "workflows-audit")["argv"].remove("--offline"), "--offline")

    def test_a_history_scan_may_only_be_given_the_clean_copy(self):
        # Git obeys the settings of the repository it is run in; see tests/test_clean_copy.py.
        def direct(raw):
            argv = profile_of(raw, "secrets-history")["argv"]
            argv[argv.index("{repository}")] = "{path}"
            argv.remove("--log-opts={history_options}")
        self.assertRefused(direct, "the clean copy, and never {path}")
        self.assertRefused(lambda raw: profile_of(raw, "secrets-history")["argv"].append("{path}"),
                           "the clean copy, and never {path}")
        self.assertEqual(profile_of(RAW, "secrets")["argv"][1], "dir")          # files are read without Git
        self.assertIn({"command": "git", "package": "git"}, tool_of(RAW, "gitleaks")["system"])

    def test_which_commits_a_history_scan_reads_is_not_for_the_profile_to_say(self):
        # The runner lists every commit, and what merges changed; a profile could ask for less.
        chosen = "--log-opts={history_options}"
        refused = "a history profile passes --log-opts={history_options} and no other --log-opts"
        self.assertIn(chosen, profile_of(RAW, "secrets-history")["argv"])
        self.assertRefused(lambda raw: profile_of(raw, "secrets-history")["argv"].remove(chosen), refused)

        def narrowed(raw):
            argv = profile_of(raw, "secrets-history")["argv"]
            argv[argv.index(chosen)] = "--log-opts=-1"
        self.assertRefused(narrowed, refused)

        def twice(raw):
            argv = profile_of(raw, "secrets-history")["argv"]
            argv[argv.index(chosen):argv.index(chosen)] = ["--log-opts", "--since=yesterday"]
        self.assertRefused(twice, refused)
        self.assertRefused(lambda raw: profile_of(raw, "secrets")["argv"].insert(2, "--log-opts=-1"), refused)

    def test_each_pass_over_a_history_writes_a_report_of_its_own(self):
        def one_name(raw):
            argv = profile_of(raw, "secrets-history")["argv"]
            argv[argv.index("{out}/gitleaks-{n}.json")] = "{out}/gitleaks.json"
        self.assertRefused(one_name, "a file it writes under {out} needs {n} in its name")
        self.assertRefused(lambda raw: profile_of(raw, "secrets")["argv"].append("--log-opts={history_options}"),
                           "{history_options} describes the clean copy, so it needs {repository} as well")

    def test_the_workflow_audit_may_not_be_handed_a_directory(self):
        self.assertRefused(lambda raw: profile_of(raw, "workflows-audit")["argv"].append("{path}"),
                           "hand it the files with {files:PATTERN}")

    def test_a_profile_that_connects_cannot_be_called_passive(self):
        self.assertRefused(lambda raw: profile_of(raw, "tls-certificate").update(risk="passive"),
                           "cannot be passive")

    def test_environment_may_not_redirect_the_tool(self):
        for name in ("LD_PRELOAD", "PATH", "HTTPS_PROXY", "PYTHONPATH"):
            with self.subTest(name=name):
                self.assertRefused(lambda raw, n=name: profile_of(raw, "web-exposure")["env"].update({n: "x"}),
                                   "env may not set")


class Requirements(unittest.TestCase):
    def test_unpinned_or_unhashed_requirements_are_refused(self):
        tool = tool_of(RAW, "ssh-audit")
        path = ROOT / tool["install"]["requirements"]
        original = path.read_text(encoding="utf-8")
        self.assertIn("--hash=sha256:", original)
        self.assertEqual(gate._requirements_problems("tool ssh-audit", tool["install"]), [])
        other = dict(tool["install"], version="0.0.1")
        self.assertTrue(gate._requirements_problems("tool ssh-audit", other))


class SmallRegistries(unittest.TestCase):
    def test_the_test_registry_is_acceptable(self):
        tools = registry.parse(registry_raw())
        self.assertEqual(list(tools.profiles), ["fake-scan"])

    def test_problems_are_listed_not_just_the_first(self):
        raw = registry_raw(tools=[tool_raw(licence={"spdx": None}, reviewed="")])
        with self.assertRaises(RegistryError) as caught:
            registry.parse(raw)
        self.assertIn("licence", str(caught.exception))
        self.assertIn("reviewed", str(caught.exception))

    def test_unknown_keys_and_placeholders_are_refused(self):
        for profile in (profile_raw(surprise=True), profile_raw(argv=["{bin:fake}", "{nonsense}"]),
                        profile_raw(argv=["{bin:fake}", "{path"]), profile_raw(argv=["/bin/sh", "{path}"]),
                        profile_raw(argv=["{bin:fake}", "report"]),
                        profile_raw(own_settings=["../outside"]), profile_raw(own_settings=["/etc/passwd"])):
            with self.subTest(profile=profile), self.assertRaises(RegistryError):
                registry.parse(registry_raw(profiles=[profile]))

    def test_the_clean_copy_is_for_code_profiles_and_is_a_whole_argument(self):
        registry.parse(registry_raw(profiles=[profile_raw(argv=["{bin:fake}", "{repository}"])]))
        network = {"risk": "active", "layer": "network", "target_kinds": ["ip"],
                   "requests": {"mode": "rate", "default_rate": 5, "per_host": 10}}
        for profile in (profile_raw(argv=["{bin:fake}", "--source={repository}"]),
                        profile_raw(argv=["{bin:fake}", "{repository}", "{targets_file}", "{rate}"], **network)):
            with self.subTest(profile=profile), self.assertRaisesRegex(RegistryError, "repository"):
                registry.parse(registry_raw(profiles=[profile]))

    def test_a_name_at_any_depth_is_the_only_use_of_a_double_star(self):
        registry.parse(registry_raw(profiles=[profile_raw(argv=["{bin:fake}", "{files:**/action.yml}"])]))
        for pattern in ("**", "**/*.yml", "a/**/b.yml", "**/a/b.yml", "***/a.yml"):
            with self.subTest(pattern=pattern), self.assertRaisesRegex(RegistryError, "files:PATTERN"):
                registry.parse(registry_raw(profiles=[profile_raw(argv=["{bin:fake}", f"{{files:{pattern}}}"])]))

    def test_the_workflow_audit_is_handed_files_and_never_the_directory(self):
        # Given a directory, zizmor 1.33.1 followed a workflow file that was a link out of it, and passed
        # over every file that .gitignore names; see the detector check.
        argv = profile_of(RAW, "workflows-audit")["argv"]
        self.assertNotIn("{path}", argv)
        self.assertEqual([item for item in argv if item.startswith("{files:")],
                         ["{files:.github/workflows/*.yml}", "{files:.github/workflows/*.yaml}",
                          "{files:.github/dependabot.yml}", "{files:.github/dependabot.yaml}",
                          "{files:**/action.yml}", "{files:**/action.yaml}",
                          "{files:.pre-commit-config.yaml}", "{files:.pre-commit-hooks.yaml}"])

    def test_exit_codes_that_mean_nothing_to_check_are_checked(self):
        tools = registry.parse(registry_raw(profiles=[profile_raw(nothing_exit_codes=[3])]))
        self.assertEqual(tools.profile("fake-scan").nothing_exit_codes, (3,))
        for codes in ([0], [300], ["3"], [True], 3):
            with self.subTest(codes=codes), self.assertRaisesRegex(RegistryError, "nothing_exit_codes"):
                registry.parse(registry_raw(profiles=[profile_raw(nothing_exit_codes=codes)]))
        overlap = profile_raw(ok_exit_codes=[0, 3], nothing_exit_codes=[3])
        with self.assertRaisesRegex(RegistryError, "nothing_exit_codes"):
            registry.parse(registry_raw(profiles=[overlap]))

    def test_templates_render_with_literal_braces(self):
        self.assertEqual(registry.render("{{{{json .}}}}", {}), "{{json .}}")
        self.assertEqual(registry.render("{a}-{{x}}-{b:c}", {"a": 1, "b:c": 2}), "1-{x}-2")
        self.assertEqual(registry.placeholders("{a}{{b}}{files:*.yml}"), ["a", "files:*.yml"])
        with self.assertRaises(RegistryError):
            registry.render("{missing}", {})

    def test_install_order_puts_required_tools_first(self):
        order = [tool.id for tool in registry.load().install_order(["nuclei"])]
        self.assertLess(order.index("nuclei-templates"), order.index("nuclei"))


if __name__ == "__main__":
    unittest.main()
