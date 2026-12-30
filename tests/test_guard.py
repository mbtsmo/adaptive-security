"""The scope guard refuses unless every check passes, and records each decision."""

import os
import unittest

from tests import helpers
from tests.helpers import AFTER, BEFORE, IN_WINDOW, OUT_OF_HOURS, PORT_SCAN, FakeResolver, profile

from asec import audit, guard, lifecycle

WEB = profile("web-safe")
WEB_ATTACK = profile("web-attack", risk="attack")
SCAN = profile("port-scan", **PORT_SCAN)
SCAN_NO_SKIP = profile("port-scan-no-skip", **{**PORT_SCAN, "excludes": False})
DNS = profile("dns-posture", risk="passive", layer="dns", target_kinds=("host",),
              requests={"mode": "none"})
CODE = profile("secrets", risk="passive", layer="code", target_kinds=("path",),
               requests={"mode": "none"})


class GuardCase(unittest.TestCase):
    def setUp(self):
        self.workspace = helpers.Workspace()
        self.addCleanup(self.workspace.__exit__)
        self.resolver = FakeResolver()

    def decide(self, chosen, target, *, now=IN_WINDOW, **options):
        options.setdefault("resolver", self.resolver)
        return guard.authorize(self.workspace.directory, chosen, target, now=now, **options)

    def allowed(self, chosen, target, **options):
        decision = self.decide(chosen, target, **options)
        self.assertTrue(decision.allowed, decision.reasons)
        return decision

    def refused(self, chosen, target, *fragments, **options):
        decision = self.decide(chosen, target, **options)
        self.assertFalse(decision.allowed, f"{target} was allowed")
        self.assertEqual(decision.targets, [], "a refusal must hand the tool nothing")
        text = " | ".join(decision.reasons)
        for fragment in fragments:
            self.assertIn(fragment, text)
        return decision


class ApplicationLayer(GuardCase):
    def test_an_in_scope_host_is_allowed_with_the_bounds_of_its_entry(self):
        decision = self.allowed(WEB, "https://www.example.com/")
        self.assertEqual(decision.entry, "web-prod")
        self.assertEqual(decision.environment, "production")
        self.assertEqual(decision.addresses, ["203.0.113.10"])
        self.assertEqual([target.text for target in decision.targets], ["https://www.example.com/"])
        self.assertEqual(decision.rate, 1.0)              # the profile's default is below the limit
        self.assertEqual(decision.max_requests, 2000)
        self.assertEqual(decision.time_limit, 600)        # the profile's own timeout binds first

    def test_a_host_that_is_not_listed_is_refused(self):
        self.refused(WEB, "https://other.example.com/", "is not in scope")
        self.refused(WEB, "https://example.com/", "is not in scope")
        self.refused(WEB, "https://www.example.com.evil.example/", "is not in scope")
        self.refused(WEB, "https://evilwww.example.com/", "is not in scope")

    def test_subdomains_count_only_where_the_entry_says_so(self):
        self.assertEqual(self.allowed(WEB, "https://api.staging.example.com/").entry, "staging")
        self.refused(WEB, "https://api.www.example.com/", "is not in scope")
        # A name that merely ends in the same letters is somebody else's host.
        self.resolver.table["evilstaging.example.com"] = ["198.51.100.99"]
        self.refused(WEB, "https://evilstaging.example.com/", "is not in scope")
        self.refused(DNS, "evilstaging.example.com", "is not in scope")

    def test_a_url_entry_covers_its_path_and_nothing_beside_it(self):
        self.assertEqual(self.allowed(WEB, "https://portal.example.com/app/reports").entry, "portal")
        self.refused(WEB, "https://portal.example.com/", "for this host only https://portal.example.com/app/")
        self.refused(WEB, "https://portal.example.com/application/", "is not in scope")
        self.refused(WEB, "http://portal.example.com/app/", "is not in scope")
        self.refused(WEB, "https://portal.example.com:8443/app/", "is not in scope")
        self.refused(WEB, "portal.example.com:443", "is not in scope")

    def test_an_exclusion_beats_the_scope(self):
        self.refused(WEB, "https://portal.example.com/app/admin/users", "is excluded: not in this review")
        self.refused(WEB, "https://mail.example.com/", "is excluded: hosted mail service")
        self.workspace.change(lambda raw: raw["scope"].append(
            {"id": "everything", "type": "host", "value": "example.com", "include_subdomains": True,
             "environment": "production", "max_risk": "safe"}))
        self.reactivate()
        self.refused(WEB, "https://mail.example.com/", "is excluded")
        self.refused(WEB, "https://a.mail.example.com/", "is excluded")

    def reactivate(self):
        lifecycle.activate(self.workspace.directory, confirm="example-2027", attested_by="Test Person",
                           now=helpers.ACTIVATED)

    def test_a_name_that_resolves_into_an_excluded_network_is_refused(self):
        self.resolver.table["www.example.com"] = ["203.0.113.5"]
        self.refused(WEB, "https://www.example.com/", "resolves to 203.0.113.5, which is excluded")

    def test_a_public_name_pointing_at_a_private_or_local_address_is_refused(self):
        for address in ("127.0.0.1", "10.0.0.8", "169.254.169.254", "192.168.1.1", "100.64.0.1", "::1"):
            self.resolver.table["www.example.com"] = [address]
            self.refused(WEB, "https://www.example.com/", "non-public address")

    def test_a_private_address_is_fine_when_a_network_in_scope_covers_it(self):
        self.workspace.change(lambda raw: raw["scope"].extend([
            {"id": "office", "type": "cidr", "value": "10.20.0.0/16",
             "environment": "production", "max_risk": "active"},
            {"id": "intranet", "type": "host", "value": "intranet.example.com",
             "environment": "production", "max_risk": "safe"}]))
        self.reactivate()
        self.assertEqual(self.allowed(WEB, "https://intranet.example.com/").entry, "intranet")

    def test_recorded_addresses_catch_a_dns_change(self):
        self.workspace.change(lambda raw: raw["scope"][2].update(addresses=["203.0.113.10"]))
        self.reactivate()
        self.allowed(WEB, "https://www.example.com/")
        self.resolver.table["www.example.com"] = ["203.0.113.10", "192.0.2.77"]
        self.refused(WEB, "https://www.example.com/", "now resolves to 192.0.2.77")

    def test_a_name_that_cannot_be_looked_up_is_refused_not_assumed(self):
        self.refused(WEB, "https://www.example.com/", "temporary failure",
                     resolver=FakeResolver(fail=["www.example.com"]))
        self.refused(WEB, "https://www.example.com/", "does not resolve",
                     resolver=FakeResolver({"www.example.com": []}))

    def test_an_address_literal_needs_a_network_or_a_url_entry(self):
        self.assertEqual(self.allowed(WEB, "https://203.0.113.9/").entry, "net-prod")
        self.refused(WEB, "https://203.0.113.5/", "is excluded")
        self.refused(WEB, "https://192.0.2.1/", "is not in scope")
        self.refused(WEB, "https://203.0.113.16/", "is not in scope")

    def test_risk_class_is_bounded_by_the_entry_and_attack_never_reaches_production(self):
        self.assertEqual(self.allowed(WEB_ATTACK, "https://staging.example.com/").environment, "staging")
        self.refused(WEB_ATTACK, "https://www.example.com/", "allows safe at most")
        self.refused(profile("active-web", risk="active"), "https://www.example.com/", "allows safe at most")
        self.assertEqual(self.allowed(WEB_ATTACK, "https://198.51.100.9/").environment, "lab")

    def test_attack_on_production_is_refused_even_if_the_file_is_forced(self):
        # Validation already refuses this; the guard must not depend on it.
        from asec import engagement
        original = engagement.validate

        def lenient(raw, **options):
            raw = dict(raw, scope=[dict(entry) for entry in raw["scope"]])
            result, problems, warnings = original(raw, **options)
            import dataclasses
            forced = tuple(dataclasses.replace(entry, max_risk="attack")
                           if entry.id == "web-prod" else entry for entry in result.scope)
            return dataclasses.replace(result, scope=forced), problems, warnings

        engagement.validate = lenient
        self.addCleanup(setattr, engagement, "validate", original)
        self.refused(WEB_ATTACK, "https://www.example.com/", "attack-class profiles never run on production")


class HostLevelScanners(GuardCase):
    """A scanner that picks its own paths cannot keep to a path, or away from one."""

    SWEEP = profile("web-sweep", risk="active", target_kinds=("host", "ip"), any_path=True,
                    requests={"mode": "rate", "default_rate": 1})

    def test_one_excluded_path_rules_out_the_whole_host(self):
        self.workspace.change(lambda raw: raw["scope"].append(
            {"id": "portal-host", "type": "host", "value": "portal.example.com",
             "environment": "production", "max_risk": "active"}))
        ApplicationLayer.reactivate(self)
        self.refused(self.SWEEP, "portal.example.com", "https://portal.example.com/app/admin/ is excluded",
                     "chooses its own paths")
        careful = profile("one-url", target_kinds=("url", "host"))
        self.allowed(careful, "portal.example.com")           # a tool that fetches only what it is given

    def test_it_cannot_be_pointed_at_a_scope_that_is_only_part_of_a_site(self):
        self.refused(self.SWEEP, "https://portal.example.com/app/", "takes host or ip targets")
        self.refused(self.SWEEP, "portal.example.com", "is not in scope",
                     "only https://portal.example.com/app/ is in scope")

    def test_a_host_with_no_excluded_paths_is_allowed(self):
        self.workspace.change(lambda raw: raw["scope"][2].update(max_risk="active"))
        ApplicationLayer.reactivate(self)
        self.allowed(self.SWEEP, "www.example.com")


class NetworkLayer(GuardCase):
    def test_an_address_inside_an_in_scope_network_is_allowed(self):
        decision = self.allowed(SCAN, "203.0.113.7")
        self.assertEqual((decision.entry, decision.environment), ("net-prod", "production"))
        self.assertEqual([target.text for target in decision.targets], ["203.0.113.7"])

    def test_addresses_outside_or_excluded_are_refused(self):
        self.refused(SCAN, "203.0.113.16", "is not inside any in-scope network")
        self.refused(SCAN, "192.0.2.1", "is not inside any in-scope network")
        self.refused(SCAN, "203.0.113.5", "is excluded: payment gateway")
        self.refused(SCAN, "2001:db8::1", "is not inside any in-scope network")

    def test_a_host_entry_alone_does_not_permit_scanning_its_address(self):
        # www.example.com is in scope by name; its address belongs to whoever hosts it.
        self.resolver.table["www.example.com"] = ["192.0.2.80"]
        self.refused(SCAN, "www.example.com", "192.0.2.80 is not inside any in-scope network")

    def test_a_name_is_resolved_and_the_tool_gets_the_checked_addresses(self):
        decision = self.allowed(SCAN, "www.example.com:8443")
        self.assertEqual([target.text for target in decision.targets], ["203.0.113.10:8443"])
        self.assertEqual(decision.targets[0].kind, "ip")
        self.assertIn("not the name", decision.notes[0])

    def test_every_address_of_a_name_must_be_in_scope(self):
        self.resolver.table["www.example.com"] = ["203.0.113.10", "192.0.2.80"]
        self.refused(SCAN, "www.example.com", "192.0.2.80 is not inside")

    def test_the_address_of_an_excluded_host_is_refused(self):
        self.resolver.table["mail.example.com"] = ["203.0.113.12"]
        self.refused(SCAN, "203.0.113.12", "the address of the excluded host mail.example.com")
        self.refused(SCAN, "mail.example.com", "mail.example.com is excluded")

    def test_an_excluded_host_that_cannot_be_looked_up_blocks_address_scans(self):
        self.refused(SCAN, "203.0.113.7", "cannot be sure to avoid the excluded host mail.example.com",
                     resolver=FakeResolver(fail=["mail.example.com"]))

    def test_a_range_must_sit_wholly_inside_one_in_scope_network(self):
        decision = self.allowed(SCAN, "203.0.113.8/30")
        self.assertEqual(decision.exclude, [])
        self.refused(SCAN, "203.0.113.0/24", "is not wholly inside any in-scope network")
        self.refused(SCAN, "203.0.112.0/23", "is not wholly inside")

    def test_exclusions_inside_a_range_are_passed_on_or_the_scan_is_refused(self):
        decision = self.allowed(SCAN, "203.0.113.0/28")
        self.assertEqual(decision.exclude, ["203.0.113.5/32"])
        self.resolver.table["mail.example.com"] = ["203.0.113.12"]
        decision = self.allowed(SCAN, "203.0.113.0/28")
        self.assertEqual(decision.exclude, ["203.0.113.5/32", "203.0.113.12"])
        self.refused(SCAN_NO_SKIP, "203.0.113.0/28", "cannot skip them")
        self.refused(SCAN, "203.0.113.5/32", "is excluded")

    def test_the_most_specific_network_governs_an_address(self):
        self.workspace.change(lambda raw: raw["scope"].append(
            {"id": "fragile", "type": "cidr", "value": "203.0.113.8/30",
             "environment": "production", "max_risk": "safe"}))
        ApplicationLayer.reactivate(self)
        self.refused(SCAN, "203.0.113.9", "the scope entry fragile allows safe at most")
        self.allowed(SCAN, "203.0.113.7")
        # A range that contains the stricter network is held to the stricter rule.
        self.refused(SCAN, "203.0.113.0/28", "fragile allows safe at most")

    def test_very_large_ranges_are_refused(self):
        self.workspace.change(lambda raw: raw["scope"].append(
            {"id": "big", "type": "cidr", "value": "10.0.0.0/8",
             "environment": "lab", "max_risk": "active"}))
        ApplicationLayer.reactivate(self)
        self.refused(SCAN, "10.0.0.0/15", "at most 65,536")
        self.allowed(SCAN, "10.0.0.0/16")

    def test_a_url_is_not_a_network_target(self):
        self.refused(SCAN, "https://www.example.com/", "takes ip or cidr or host targets")


class OtherLayers(GuardCase):
    def test_dns_checks_need_the_name_in_scope(self):
        self.assertEqual(self.allowed(DNS, "www.example.com").entry, "web-prod")
        self.refused(DNS, "example.com", "DNS checks need a 'host' entry")
        self.refused(DNS, "mail.example.com", "is excluded")
        self.assertEqual(self.resolver.asked, [], "a DNS posture check does not resolve anything itself")

    def test_code_checks_need_a_directory_inside_an_in_scope_path(self):
        decision = self.allowed(CODE, str(self.workspace.repo / "src"))
        self.assertEqual(decision.entry, "repo")
        self.assertIsNone(decision.environment)
        self.refused(CODE, str(self.workspace.root), "is not inside any in-scope directory")
        self.refused(CODE, str(self.workspace.repo / "missing"), "is not a directory")

    def test_a_symbolic_link_cannot_lead_a_code_scan_out_of_scope(self):
        outside = self.workspace.root / "outside"
        outside.mkdir()
        os.symlink(outside, self.workspace.repo / "link")
        self.refused(CODE, str(self.workspace.repo / "link"), "is not inside any in-scope directory")
        sibling = self.workspace.root / "repo-private"
        sibling.mkdir()
        self.refused(CODE, str(sibling), "is not inside any in-scope directory")

    def test_a_directory_takes_only_passive_profiles(self):
        risky = profile("code-attack", risk="active", layer="code", target_kinds=("path",),
                        requests={"mode": "none"})
        self.refused(risky, str(self.workspace.repo), "only passive, local analysis")


class TimeAndState(GuardCase):
    def test_outside_the_agreed_hours_or_dates_nothing_runs(self):
        self.refused(WEB, "https://www.example.com/", "outside the agreed testing hours", now=OUT_OF_HOURS)
        self.refused(WEB, "https://www.example.com/", "the authorization starts on 2027-01-04", now=BEFORE)
        self.refused(WEB, "https://www.example.com/", "the authorization ended on 2027-01-15", now=AFTER)

    def test_the_run_must_end_when_the_window_or_the_authorization_does(self):
        late = helpers.dt.datetime(2027, 1, 7, 4, 50, tzinfo=helpers.UTC)      # ten minutes to 05:00
        self.assertEqual(self.allowed(WEB, "https://www.example.com/", now=late).time_limit, 600)
        later = helpers.dt.datetime(2027, 1, 7, 4, 58, 30, tzinfo=helpers.UTC)
        self.assertEqual(self.allowed(WEB, "https://www.example.com/", now=later).time_limit, 90)
        closing = helpers.dt.datetime(2027, 1, 7, 4, 59, 55, tzinfo=helpers.UTC)
        self.refused(WEB, "https://www.example.com/", "only 5 seconds remain", now=closing)

    def test_the_last_day_of_the_authorization_ends_at_local_midnight(self):
        self.workspace.change(lambda raw: raw.update(windows=[]))
        ApplicationLayer.reactivate(self)
        last_minute = helpers.dt.datetime(2027, 1, 15, 23, 58, tzinfo=helpers.UTC)
        self.assertEqual(self.allowed(WEB, "https://www.example.com/", now=last_minute).time_limit, 120)
        midnight = helpers.dt.datetime(2027, 1, 16, 0, 0, tzinfo=helpers.UTC)
        self.refused(WEB, "https://www.example.com/", "ended on 2027-01-15", now=midnight)

    def test_the_request_budget_bounds_the_run(self):
        slow = profile("slow", requests={"mode": "rate", "default_rate": 10}, timeout_seconds=7200)
        decision = self.allowed(slow, "https://www.example.com/")
        self.assertEqual(decision.rate, 2.0)               # the engagement's limit, not the tool's wish
        self.assertEqual(decision.time_limit, 1000)        # 2,000 requests at 2 a second
        lab = self.allowed(profile("lab-scan", **PORT_SCAN, requests={"mode": "rate", "default_rate": 500},
                                   timeout_seconds=7200), "198.51.100.7")
        self.assertEqual(lab.rate, 50.0)
        self.assertEqual(lab.time_limit, 2000)
        heavy = profile("heavy", requests={"mode": "estimate", "estimate": 5000})
        self.refused(heavy, "https://www.example.com/", "about 5,000 requests", "budget is 2,000")
        light = profile("light", requests={"mode": "estimate", "estimate": 60, "peak_rate": 2})
        self.assertIsNone(self.allowed(light, "https://www.example.com/").rate)

    def test_a_rate_can_be_asked_for_but_never_above_the_approved_one(self):
        scan = profile("scan", requests={"mode": "rate", "default_rate": 1}, timeout_seconds=7200)
        self.assertEqual(self.allowed(scan, "https://www.example.com/").rate, 1.0)
        self.assertEqual(self.allowed(scan, "https://www.example.com/", rate=1.5).rate, 1.5)
        raised = self.allowed(scan, "https://www.example.com/", rate=40)
        self.assertEqual(raised.rate, 2.0)
        self.assertIn("held to the approved 2 a second", " ".join(raised.notes))
        for bad in (0, -1, float("nan"), float("inf"), True, "5"):
            self.refused(scan, "https://www.example.com/", "must be a number above zero", rate=bad)
        fixed = profile("fixed", requests={"mode": "estimate", "estimate": 10, "peak_rate": 1})
        self.refused(fixed, "https://www.example.com/", "does not take a rate", rate=1)

    def test_a_scan_that_needs_more_requests_than_approved_is_refused_not_cut_short(self):
        sweep = profile("sweep", requests={"mode": "rate", "default_rate": 1, "estimate": 3200},
                        timeout_seconds=7200)
        self.refused(sweep, "https://www.example.com/", "about 3,200 requests", "budget is 2,000")
        self.workspace.change(lambda raw: raw["limits"].update(max_requests_per_run=4000))
        ApplicationLayer.reactivate(self)
        self.assertEqual(self.allowed(sweep, "https://www.example.com/").time_limit, 4000)

    def test_a_tool_that_runs_once_for_each_address_needs_the_budget_for_all_of_them(self):
        self.resolver.table["www.example.com"] = ["203.0.113.10", "203.0.113.12", "203.0.113.13"]
        each = profile("tls", requests={"mode": "estimate", "estimate": 900, "peak_rate": 2},
                       per_address=True)
        self.refused(each, "www.example.com", "about 900 requests for each of 3 addresses")
        once = profile("tls-once", requests={"mode": "estimate", "estimate": 900, "peak_rate": 2})
        self.allowed(once, "www.example.com")

    def test_a_scanner_with_a_known_cost_for_each_address_is_checked_before_it_starts(self):
        # Nothing is cut short by time: either the whole range fits the budget, or the scan is refused.
        sweep = profile("sweep", **PORT_SCAN, timeout_seconds=7200,
                        requests={"mode": "rate", "default_rate": 10, "per_host": 200})
        whole = self.allowed(sweep, "198.51.100.0/24")              # 256 x 200 = 51,200 of 100,000
        self.assertEqual((whole.rate, whole.max_requests, whole.time_limit), (10.0, 100000, 7200))
        self.assertEqual(self.allowed(sweep, "198.51.100.7").time_limit, 7200)
        heavy = profile("heavy-sweep", **PORT_SCAN, timeout_seconds=7200,
                        requests={"mode": "rate", "default_rate": 10, "per_host": 500})
        self.refused(heavy, "198.51.100.0/24", "about 500 probes to each of 256 addresses", "128,000 in all",
                     "budget is 100,000 a run")
        self.allowed(heavy, "198.51.100.0/25")                      # 128 x 500 = 64,000
        costly = profile("costly-sweep", **PORT_SCAN, timeout_seconds=7200,
                         requests={"mode": "rate", "default_rate": 10, "per_host": 200000})
        self.refused(costly, "198.51.100.7", "about 200,000 probes to one address; the approved budget")
        production = self.allowed(sweep, "203.0.113.8/29")          # 8 x 200 = 1,600 of 2,000
        self.assertEqual(production.rate, 2.0)

    def test_a_check_that_counts_its_own_requests_gets_the_budget_and_its_full_time(self):
        counting = profile("ports", **PORT_SCAN, timeout_seconds=7200,
                           requests={"mode": "rate", "default_rate": 10, "counts": True})
        decision = self.allowed(counting, "198.51.100.0/24", rate=50)
        self.assertEqual((decision.rate, decision.max_requests, decision.time_limit), (50.0, 100000, 7200))
        # Without its own count, the same profile is held to the time the budget lasts at that rate.
        timed = profile("timed", **PORT_SCAN, timeout_seconds=7200, requests={"mode": "rate", "default_rate": 10})
        self.assertEqual(self.allowed(timed, "198.51.100.0/24", rate=50).time_limit, 2000)
        self.assertEqual(self.allowed(profile("quiet", layer="dns", target_kinds=("host",), risk="passive",
                                              requests={"mode": "none"}), "www.example.com").max_requests, None)

    def test_a_tool_that_cannot_be_slowed_is_refused_where_it_would_be_too_fast(self):
        fast = profile("handshakes", requests={"mode": "estimate", "estimate": 60, "peak_rate": 5})
        self.refused(fast, "https://www.example.com/", "up to about 5 requests a second",
                     "approved rate is 2 a second")

    def test_a_draft_or_suspended_or_closed_engagement_runs_nothing(self):
        lifecycle.suspend(self.workspace.directory, "client asked for a pause")
        self.refused(WEB, "https://www.example.com/", "is suspended, not active")
        ApplicationLayer.reactivate(self)
        self.allowed(WEB, "https://www.example.com/")
        lifecycle.close(self.workspace.directory, "finished")
        self.refused(WEB, "https://www.example.com/", "is closed, not active")

    def test_setting_the_status_by_hand_does_not_activate_anything(self):
        with helpers.Workspace(activate=False) as draft:
            draft.change(lambda raw: raw.update(status="active"))
            decision = guard.authorize(draft.directory, WEB, "https://www.example.com/", now=IN_WINDOW,
                                       resolver=self.resolver)
            self.assertFalse(decision.allowed)
            self.assertIn("no activation is on record", decision.reasons[0])

    def test_any_change_to_the_permission_after_activation_needs_review(self):
        self.workspace.change(lambda raw: raw["scope"].append(
            {"id": "extra", "type": "host", "value": "extra.example.com",
             "environment": "production", "max_risk": "safe"}))
        self.resolver.table["extra.example.com"] = ["203.0.113.13"]
        self.refused(WEB, "https://extra.example.com/", "changed after it was activated")
        self.refused(WEB, "https://www.example.com/", "changed after it was activated")
        ApplicationLayer.reactivate(self)
        self.allowed(WEB, "https://extra.example.com/")

    def test_removing_an_exclusion_after_activation_needs_review_too(self):
        self.workspace.change(lambda raw: raw["exclusions"].clear())
        self.refused(SCAN, "203.0.113.5", "changed after it was activated")

    def test_a_swapped_authorization_document_stops_every_run(self):
        (self.workspace.directory / "authorization" / "letter.txt").write_bytes(b"another letter")
        self.refused(WEB, "https://www.example.com/", "does not match the SHA-256")
        os.unlink(self.workspace.directory / "authorization" / "letter.txt")
        self.refused(WEB, "https://www.example.com/", "is missing")

    def test_a_stop_file_refuses_everything_until_it_is_removed(self):
        lifecycle.stop(self.workspace.directory, "client reported an outage")
        self.refused(WEB, "https://www.example.com/", "a STOP file is present")
        self.refused(CODE, str(self.workspace.repo), "a STOP file is present")
        lifecycle.resume(self.workspace.directory, "client confirmed the outage was unrelated")
        self.allowed(WEB, "https://www.example.com/")
        (self.workspace.root / "STOP").write_text("everything\n")
        self.refused(WEB, "https://www.example.com/", "a STOP file is present",
                     workspace_root=self.workspace.root)

    def test_an_invalid_engagement_file_refuses_with_its_problems(self):
        self.workspace.change(lambda raw: raw["scope"][0].update(value="0.0.0.0/0"))
        self.refused(WEB, "https://www.example.com/", "the engagement file has problems", "too broad")
        (self.workspace.directory / "engagement.json").write_text("{not json")
        self.refused(WEB, "https://www.example.com/", "is not valid JSON")
        os.unlink(self.workspace.directory / "engagement.json")
        self.refused(WEB, "https://www.example.com/", "does not exist")

    def test_only_adopted_tools_run(self):
        self.refused(WEB, "https://www.example.com/", "is candidate; only adopted tools run",
                     tool_status="candidate")

    def test_outside_services_need_the_engagements_approval(self):
        chatty = profile("deps", risk="passive", layer="code", target_kinds=("path",),
                         requests={"mode": "none"}, external_services=("api.osv.dev",))
        self.refused(chatty, str(self.workspace.repo), "sends data to api.osv.dev")
        self.workspace.change(lambda raw: raw.update(external_services=["api.osv.dev"]))
        ApplicationLayer.reactivate(self)
        self.allowed(chatty, str(self.workspace.repo))

    def test_hostile_target_strings_are_refused_before_anything_is_looked_up(self):
        for text in ("-oN/tmp/x", "www.example.com;id", "www.example.com$(id)", "www.example.com`id`",
                     "www.example.com|id", "www.example.com\nmail.example.com", "2130706433",
                     "https://www.example.com@evil.example/", "https://www.example.com/a/../../b"):
            self.refused(WEB, text)
        self.assertEqual(self.resolver.asked, [])


class Recording(GuardCase):
    def entries(self):
        return audit.AuditLog(self.workspace.directory / "audit.jsonl").entries()

    def test_every_decision_is_written_to_the_audit_log(self):
        before = len(self.entries())
        self.allowed(WEB, "https://www.example.com/")
        self.refused(WEB, "https://other.example.com/")
        entries = self.entries()[before:]
        self.assertEqual([entry["event"] for entry in entries], ["guard.allowed", "guard.refused"])
        self.assertEqual(entries[0]["data"]["tool_targets"], ["https://www.example.com/"])
        self.assertEqual(entries[0]["data"]["addresses"], ["203.0.113.10"])
        self.assertEqual(entries[1]["data"]["tool_targets"], [])
        self.assertIn("is not in scope", entries[1]["data"]["reasons"][0])
        self.assertEqual(entries[0]["ts"], "2027-01-06T22:30:00Z")

    def test_a_dry_run_is_recorded_as_one(self):
        self.allowed(WEB, "https://www.example.com/", dry_run=True)
        self.assertTrue(self.entries()[-1]["data"]["dry_run"])

    def test_a_decision_that_cannot_be_recorded_is_a_refusal(self):
        path = self.workspace.directory / "audit.jsonl"
        lines = path.read_text().splitlines()
        path.write_text("\n".join(lines) + "\n" + '{"damaged": true}\n')
        decision = self.decide(WEB, "https://www.example.com/")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.targets, [])
        self.assertIn("audit.jsonl", " ".join(decision.reasons))

    def test_a_failed_write_after_a_passing_decision_is_a_refusal_too(self):
        from asec.errors import AuditError

        def broken(*_args, **_kwargs):
            raise AuditError("the disk is full")

        original = audit.AuditLog.append
        audit.AuditLog.append = broken
        self.addCleanup(setattr, audit.AuditLog, "append", original)
        decision = self.decide(WEB, "https://www.example.com/")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.targets, [])
        self.assertIn("could not be recorded", decision.reasons[-1])

    def test_an_oversized_request_does_not_bloat_the_log(self):
        self.refused(WEB, "a" * 5000)
        self.assertLessEqual(len(self.entries()[-1]["data"]["requested"]), 200)


class SystemResolverBehaviour(unittest.TestCase):
    def test_loopback_names_resolve_and_missing_names_come_back_empty(self):
        resolver = guard.SystemResolver()
        self.assertIn("127.0.0.1", [str(address) for address in resolver.resolve("localhost")])
        self.assertEqual(resolver.resolve("does-not-exist.invalid"), [])


if __name__ == "__main__":
    unittest.main()
