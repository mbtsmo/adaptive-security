"""The catalogue page says what an engagement must allow for each profile. The scope guard must agree.

Every row of that table is tried against the real guard with the real registry:
an engagement that allows exactly what the row says is accepted, and one that
allows a little less in any one respect is refused. A row that drifted from the
guard would send people to fill in engagements that do not work, or that allow
more than they were told.
"""

import unittest

from tests import helpers
from tests.helpers import IN_WINDOW, FakeResolver

from asec import catalogue, guard, registry, report
from asec.engagement import RISKS

TOOLS = registry.load()
NAME, NAME_ADDRESS = "www.example.com", "203.0.113.10"          # as the fake resolver answers
ADDRESS, NETWORK = "203.0.113.8", "203.0.113.0/28"


class WhatAProfileNeeds(unittest.TestCase):
    def decide(self, profile, target, scope, *, rate, budget, services=(), repo=None):
        raw = helpers.engagement_raw()
        raw["scope"] = scope
        raw["exclusions"] = []
        raw["limits"] = {"requests_per_second": rate, "max_requests_per_run": budget, "concurrency": 1}
        raw["external_services"] = list(services)
        workspace = helpers.Workspace(raw) if repo is None else repo
        if repo is None:
            self.addCleanup(workspace.__exit__)
        return guard.authorize(workspace.directory, profile, target, now=IN_WINDOW, resolver=FakeResolver(),
                               dry_run=True, record=False)

    def entry(self, kind, risk):
        value = {"cidr": NETWORK, "host": NAME, "url": f"https://{NAME}/"}[kind]
        entry = {"id": "only", "type": kind, "value": value, "environment": "staging", "max_risk": risk}
        if kind != "cidr":
            # Documentation addresses are not public ones, and a name that points at a non-public
            # address is refused unless the entry records where it is expected to point.
            entry["addresses"] = [NAME_ADDRESS]
        return entry

    def enough(self, need, addresses=1):
        """The smallest limits the row says will do."""
        rate = 0.5 if need.rate is None else need.rate              # 0.5 is below every profile's own rate
        budget = 1 if need.budget is None else need.budget * (addresses if need.each_address else 1)
        return {"rate": rate, "budget": budget, "services": need.services}

    def test_every_row_is_what_the_guard_enforces(self):
        for profile in TOOLS.profiles.values():
            need = catalogue.needs(profile)
            with self.subTest(profile=profile.id):
                if need.for_a_directory:
                    self.directory_row(profile, need)
                    continue
                target = f"https://{NAME}/" if profile.target_kinds == ("url",) else NAME
                for kind in need.for_a_name:
                    if kind == "url" and "url" not in profile.target_kinds:
                        continue
                    aimed = f"https://{NAME}/" if kind == "url" else target
                    self.row(profile, need, aimed, self.entry(kind, need.risk))
                if "ip" in profile.target_kinds:
                    for kind in need.for_an_address:
                        self.row(profile, need, ADDRESS, self.entry(kind, need.risk))

    def row(self, profile, need, target, entry):
        limits = self.enough(need)
        allowed = self.decide(profile, target, [entry], **limits)
        self.assertTrue(allowed.allowed, f"{profile.id} against {target}: {allowed.reasons}")

        rank = RISKS.index(need.risk)
        if rank:
            lower = self.decide(profile, target, [{**entry, "max_risk": RISKS[rank - 1]}], **limits)
            self.assertFalse(lower.allowed, f"{profile.id} ran on an entry that allows less than {need.risk}")
            self.assertIn(f"{profile.id} is {need.risk}-class", " ".join(lower.reasons))
        if need.rate is not None:
            slower = self.decide(profile, target, [entry], **{**limits, "rate": need.rate * 0.99})
            self.assertFalse(slower.allowed, f"{profile.id} ran above the approved rate")
            self.assertIn("cannot be slowed", " ".join(slower.reasons))
        if need.budget is not None:
            smaller = self.decide(profile, target, [entry], **{**limits, "budget": limits["budget"] - 1})
            self.assertFalse(smaller.allowed, f"{profile.id} ran over the approved budget")
            self.assertIn("the approved budget", " ".join(smaller.reasons))
        if need.services:
            unapproved = self.decide(profile, target, [entry], **{**limits, "services": ()})
            self.assertFalse(unapproved.allowed)

    def directory_row(self, profile, need):
        workspace = helpers.Workspace()
        self.addCleanup(workspace.__exit__)
        raw = workspace.read()
        raw["scope"] = [{"id": "only", "type": "path", "value": str(workspace.repo)}]
        raw["exclusions"] = []
        raw["limits"] = {"requests_per_second": 0.5, "max_requests_per_run": 1, "concurrency": 1}
        raw["external_services"] = list(need.services)
        raw["status"] = "draft"

        def decide(changed):
            other = helpers.Workspace({**raw, **changed})
            self.addCleanup(other.__exit__)
            (other.root / "code").mkdir()
            scope = [{"id": "only", "type": "path", "value": str(other.root / "code")}]
            other.write({**other.read(), "scope": scope})
            helpers.lifecycle.activate(other.directory, confirm=raw["id"], attested_by="Test Person",
                                       now=helpers.ACTIVATED)
            return guard.authorize(other.directory, profile, str(other.root / "code"), now=IN_WINDOW,
                                   resolver=FakeResolver(), dry_run=True, record=False)

        allowed = decide({})
        self.assertTrue(allowed.allowed, f"{profile.id}: {allowed.reasons}")
        self.assertIsNone(need.risk)
        self.assertEqual(profile.risk, "passive")                   # a directory takes no other class
        if need.services:
            unapproved = decide({"external_services": []})
            self.assertFalse(unapproved.allowed)
            self.assertIn(need.services[0], " ".join(unapproved.reasons))

    def test_a_name_is_not_covered_by_a_network_on_the_application_layer(self):
        profile = TOOLS.profiles["tls-certificate"]
        need = catalogue.needs(profile)
        network_only = {"id": "only", "type": "cidr", "value": NETWORK, "environment": "staging",
                        "max_risk": need.risk}
        refused = self.decide(profile, NAME, [network_only], **self.enough(need))
        self.assertFalse(refused.allowed)
        self.assertIn("is not in scope", " ".join(refused.reasons))

    def test_a_network_scan_of_a_name_needs_the_network_and_not_the_name(self):
        profile = TOOLS.profiles["net-services"]
        need = catalogue.needs(profile)
        self.assertEqual((need.for_a_name, need.for_an_address), (("cidr",), ("cidr",)))
        name_only = self.entry("host", need.risk)
        refused = self.decide(profile, NAME, [name_only], **self.enough(need))
        self.assertFalse(refused.allowed)
        self.assertIn(f"{NAME_ADDRESS} is not inside any in-scope network", " ".join(refused.reasons))
        allowed = self.decide(profile, NAME, [self.entry("cidr", need.risk)], **self.enough(need))
        self.assertTrue(allowed.allowed, allowed.reasons)

    def test_the_budget_is_needed_for_every_address(self):
        profile = TOOLS.profiles["net-services"]
        need = catalogue.needs(profile)
        self.assertTrue(need.each_address)
        entry = self.entry("cidr", need.risk)
        four = "203.0.113.8/30"
        enough = self.decide(profile, four, [entry], **self.enough(need, addresses=4))
        self.assertTrue(enough.allowed, enough.reasons)
        short = self.decide(profile, four, [entry], **self.enough(need, addresses=3))
        self.assertFalse(short.allowed)

    def test_a_new_engagement_allows_only_what_the_page_says_it_does(self):
        # "A new engagement starts at 1 request a second and 100 requests a run."
        from asec.engagement import DEFAULT_LIMITS
        self.assertEqual((DEFAULT_LIMITS["requests_per_second"], DEFAULT_LIMITS["max_requests_per_run"]),
                         (1.0, 100))
        page = catalogue.markdown(TOOLS)
        self.assertIn("A new engagement starts at 1 request a second and 100 requests a run", page)
        within = sorted(profile.id for profile in TOOLS.profiles.values()
                        if (catalogue.needs(profile).rate or 0) <= 1 and (catalogue.needs(profile).budget or 0) <= 100)
        self.assertEqual(within, ["dependencies", "dns-email", "http-headers", "net-ports", "secrets",
                                  "secrets-history", "workflows-audit", "workflows-lint"])


class WhatTheProfilesCover(unittest.TestCase):
    def test_the_page_counts_the_domains_the_registry_informs(self):
        domains = report.domain_names()
        rows = catalogue.coverage(TOOLS, domains)
        self.assertEqual([domain for domain, _ in rows], domains)
        informed = [domain for domain, profiles in rows if profiles]
        page = catalogue.markdown(TOOLS)
        self.assertIn(f"has {len(domains)} domains", page)
        self.assertIn(f"inform part of {len(informed)} of them", page)
        self.assertIn(f"The other {len(domains) - len(informed)} have no profile", page)
        for domain, profiles in rows:
            cell = ", ".join(f"`{profile}`" for profile in profiles) or "no profile"
            self.assertIn(f"| {domain} | {cell} |", page)

    def test_no_profile_is_said_to_complete_a_domain(self):
        self.assertIn("No profile completes a domain", catalogue.markdown(TOOLS))


if __name__ == "__main__":
    unittest.main()
