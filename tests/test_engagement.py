"""The engagement file is read strictly: what it cannot vouch for, it refuses."""

import copy
import unittest

from tests import helpers

from asec import engagement, jsonio, lifecycle
from asec.errors import AsecError, InvalidEngagement


def check(raw):
    return engagement.validate(raw)


class Validation(unittest.TestCase):
    def setUp(self):
        self.raw = helpers.engagement_raw()

    def problems(self, mutate):
        raw = copy.deepcopy(self.raw)
        mutate(raw)
        result, problems, _ = check(raw)
        self.assertIsNone(result, "expected the engagement to be refused")
        return " | ".join(problems)

    def test_the_synthetic_engagement_is_valid(self):
        result, problems, warnings = check(self.raw)
        self.assertEqual(problems, [])
        self.assertEqual(result.id, "example-2027")
        self.assertEqual([entry.id for entry in result.scope],
                         ["net-prod", "net-lab", "web-prod", "staging", "portal", "repo"])
        self.assertEqual(result.limits.requests_per_second, 2.0)
        self.assertEqual(result.limits_for(result.entry("net-lab")).requests_per_second, 50.0)
        self.assertEqual(warnings, [])

    def test_attack_class_can_never_be_granted_on_production(self):
        def mutate(raw):
            raw["scope"][0]["max_risk"] = "attack"
        self.assertIn("never allowed on production", self.problems(mutate))

    def test_an_unknown_key_is_a_problem_not_something_to_ignore(self):
        # A misspelt "exclusions" would otherwise silently exclude nothing.
        def mutate(raw):
            raw["exclusion"] = raw.pop("exclusions")
        self.assertIn("unknown key 'exclusion'", self.problems(mutate))

        def nested(raw):
            raw["scope"][0]["max-risk"] = "safe"
        self.assertIn("unknown key 'max-risk'", self.problems(nested))

        def auth(raw):
            raw["authorization"]["valid_untill"] = "2030-01-01"
        self.assertIn("unknown key 'valid_untill'", self.problems(auth))

    def test_a_client_engagement_needs_the_document_hash_and_a_contact(self):
        def no_hash(raw):
            del raw["authorization"]["document_sha256"]
            del raw["authorization"]["document_path"]
        self.assertIn("SHA-256 of the signed authorization", self.problems(no_hash))

        def no_contact(raw):
            raw["contacts"] = []
        self.assertIn("at least one contact", self.problems(no_contact))

    def test_an_internal_engagement_needs_an_approver_but_not_a_document(self):
        raw = copy.deepcopy(self.raw)
        raw["kind"] = "internal"
        del raw["authorization"]["document_sha256"]
        del raw["authorization"]["document_path"]
        raw["contacts"] = []
        del raw["third_parties"]
        result, problems, _ = check(raw)
        self.assertEqual(problems, [])
        self.assertEqual(result.kind, "internal")
        raw["authorization"]["authorized_by"] = " "
        self.assertIn("authorization.authorized_by: must be filled in", " ".join(check(raw)[1]))

    def test_dates_must_be_real_ordered_and_at_most_a_year_apart(self):
        def not_a_date(raw):
            raw["authorization"]["valid_from"] = "2027-02-30"
        self.assertIn("not a real date", self.problems(not_a_date))

        def reversed_dates(raw):
            raw["authorization"]["valid_until"] = "2027-01-01"
        self.assertIn("before valid_from", self.problems(reversed_dates))

        def open_ended(raw):
            raw["authorization"]["valid_until"] = "2028-01-05"
        self.assertIn("at most 366 days", self.problems(open_ended))

        def signed_late(raw):
            raw["authorization"]["signed_on"] = "2027-02-01"
        self.assertIn("after valid_until", self.problems(signed_late))

    def test_scopes_too_broad_or_special_are_refused(self):
        for value, fragment in (("0.0.0.0/0", "too broad"), ("128.0.0.0/1", "too broad"),
                                ("::/0", "too broad"), ("2000::/3", "too broad"),
                                ("169.254.0.0/16", "special-purpose"), ("224.0.0.0/8", "special-purpose"),
                                ("240.0.0.0/8", "special-purpose"),
                                ("127.0.0.0/8", "environment 'local'"),
                                ("203.0.113.5/28", "host bits"), ("203.0.113.999", "not a valid network")):
            def mutate(raw, value=value):
                raw["scope"][0]["value"] = value
            self.assertIn(fragment, self.problems(mutate), value)

    def test_loopback_is_a_scope_only_as_a_local_target(self):
        raw = copy.deepcopy(self.raw)
        raw["scope"][1].update(value="127.0.0.0/8", environment="local")
        self.assertEqual(check(raw)[1], [])

    def test_a_large_public_network_draws_a_warning(self):
        raw = copy.deepcopy(self.raw)
        raw["scope"][0]["value"] = "198.18.0.0/15"
        self.assertEqual(check(raw)[2], [])          # benchmarking range: not public
        raw["scope"][0]["value"] = "8.8.0.0/16"
        warnings = check(raw)[2]
        self.assertEqual(len(warnings), 1)
        self.assertIn("65,536 public addresses", warnings[0])

    def test_host_entries_take_names_not_addresses_or_whole_top_level_domains(self):
        def address(raw):
            raw["scope"][2]["value"] = "203.0.113.9"
        self.assertIn("list addresses as type 'cidr'", self.problems(address))

        def tld(raw):
            raw["scope"][3]["value"] = "com"
        self.assertIn("cannot cover every name under", self.problems(tld))

        def ambiguous(raw):
            raw["scope"][2]["value"] = "0x7f.1"
        self.assertIn("ends in a number", self.problems(ambiguous))

    def test_ids_are_unique_and_plain(self):
        def duplicate(raw):
            raw["scope"][1]["id"] = "net-prod"
        self.assertIn("used twice", self.problems(duplicate))

        def odd(raw):
            raw["scope"][1]["id"] = "Net Lab"
        self.assertIn("scope[1].id", self.problems(odd))

    def test_rate_ceilings_depend_on_the_environment(self):
        def production(raw):
            raw["scope"][0]["limits"] = {"requests_per_second": 101}
        self.assertIn("above the ceiling of 100 for a production target", self.problems(production))

        def everywhere(raw):
            raw["limits"]["requests_per_second"] = 500
        self.assertIn("above the ceiling of 100", self.problems(everywhere))

        raw = copy.deepcopy(self.raw)
        raw["scope"][1]["limits"] = {"requests_per_second": 1000}
        self.assertEqual(check(raw)[1], [])
        raw["scope"][1]["limits"] = {"requests_per_second": 1001}
        self.assertIn("at most 1000", " ".join(check(raw)[1]))

    def test_limits_reject_wrong_types(self):
        for limits in ({"requests_per_second": True}, {"requests_per_second": 0},
                       {"max_requests_per_run": 1.5}, {"concurrency": 0}, {"concurrency": 11},
                       {"max_requests_per_run": 10_000_000}, {"burst": 5}):
            def mutate(raw, limits=limits):
                raw["limits"] = limits
            self.assertTrue(self.problems(mutate), limits)

    def test_testing_windows(self):
        result = check(self.raw)[0]
        window = result.windows[0]
        zone = result.tz()
        self.assertTrue(window.contains(helpers.IN_WINDOW.astimezone(zone)))
        self.assertFalse(window.contains(helpers.OUT_OF_HOURS.astimezone(zone)))
        # Friday's window runs into Saturday morning; Sunday night is not in it.
        saturday_early = helpers.dt.datetime(2027, 1, 9, 3, 0, tzinfo=zone)
        sunday_late = helpers.dt.datetime(2027, 1, 10, 23, 0, tzinfo=zone)
        monday_early = helpers.dt.datetime(2027, 1, 11, 3, 0, tzinfo=zone)
        self.assertTrue(window.contains(saturday_early))
        self.assertFalse(window.contains(sunday_late))
        self.assertFalse(window.contains(monday_early))
        self.assertEqual(window.minutes_left(helpers.dt.datetime(2027, 1, 6, 23, 0, tzinfo=zone)), 360)
        self.assertEqual(window.minutes_left(helpers.dt.datetime(2027, 1, 7, 4, 30, tzinfo=zone)), 30)

        for bad in ({"days": ["mon"], "start": "09:00", "end": "09:00"},
                    {"days": ["funday"], "start": "09:00", "end": "17:00"},
                    {"days": ["mon", "mon"], "start": "09:00", "end": "17:00"},
                    {"days": ["mon"], "start": "9am", "end": "17:00"},
                    {"days": ["mon"], "start": "09:00", "end": "25:00"},
                    {"days": [], "start": "09:00", "end": "17:00"}):
            def mutate(raw, bad=bad):
                raw["windows"] = [bad]
            self.assertTrue(self.problems(mutate), bad)

        raw = copy.deepcopy(self.raw)
        raw["windows"] = [{"days": ["sat"], "start": "00:00", "end": "24:00"}]
        whole_day = check(raw)[0].windows[0]
        self.assertTrue(whole_day.contains(helpers.dt.datetime(2027, 1, 9, 23, 59, tzinfo=zone)))
        self.assertFalse(whole_day.contains(helpers.dt.datetime(2027, 1, 10, 0, 0, tzinfo=zone)))

    def test_the_time_zone_must_be_a_real_one(self):
        def mutate(raw):
            raw["timezone"] = "Mars/Olympus"
        self.assertIn("is not known", self.problems(mutate))

    def test_the_document_path_stays_inside_the_engagement(self):
        for path in ("../other/letter.pdf", "/etc/passwd", "authorization/../../x", "", "a\\b"):
            def mutate(raw, path=path):
                raw["authorization"]["document_path"] = path
            self.assertIn("document_path", self.problems(mutate), path)

    def test_exclusions_need_a_reason(self):
        def mutate(raw):
            raw["exclusions"][0]["reason"] = ""
        self.assertIn("exclusions[0].reason", self.problems(mutate))

    def test_a_client_engagement_without_third_parties_is_warned_about(self):
        raw = copy.deepcopy(self.raw)
        raw["third_parties"] = []
        warnings = check(raw)[2]
        self.assertTrue(any("hosted by a provider" in warning for warning in warnings))

    def test_the_draft_template_cannot_be_used_until_it_is_filled_in(self):
        for kind in ("client", "internal"):
            draft = engagement.template("new-one", kind, "A name")
            result, problems, _ = check(draft)
            self.assertIsNone(result)
            self.assertTrue(any("authorization.reference" in problem for problem in problems))
            self.assertTrue(any("scope" in problem for problem in problems))

    def test_the_wrong_schema_is_refused_outright(self):
        def mutate(raw):
            raw["schema"] = 2
        self.assertIn("schema", self.problems(mutate))

    def test_duplicate_json_keys_are_refused_when_the_file_is_read(self):
        with helpers.Workspace(activate=False) as workspace:
            text = (workspace.directory / "engagement.json").read_text()
            doubled = text.replace('"exclusions": [', '"exclusions": [], "exclusions": [', 1)
            (workspace.directory / "engagement.json").write_text(doubled)
            with self.assertRaises(AsecError) as caught:
                engagement.read(workspace.directory)
            self.assertIn("appears twice", str(caught.exception))


class PermissionDigest(unittest.TestCase):
    def test_it_changes_with_anything_that_grants_permission(self):
        raw = helpers.engagement_raw()
        before = engagement.permission_digest(raw)
        for mutate in (lambda r: r["scope"][0].update(max_risk="safe"),
                       lambda r: r["scope"].append({"id": "x", "type": "host", "value": "new.example.com",
                                                    "environment": "production", "max_risk": "safe"}),
                       lambda r: r["exclusions"].pop(),
                       lambda r: r["authorization"].update(valid_until="2027-02-01"),
                       lambda r: r["limits"].update(requests_per_second=50),
                       lambda r: r.update(windows=[]),
                       lambda r: r.update(timezone="UTC"),
                       lambda r: r.update(external_services=["api.osv.dev"])):
            changed = copy.deepcopy(raw)
            mutate(changed)
            self.assertNotEqual(engagement.permission_digest(changed), before)

    def test_it_ignores_status_notes_and_contacts(self):
        raw = helpers.engagement_raw()
        before = engagement.permission_digest(raw)
        changed = copy.deepcopy(raw)
        changed.update(status="active", notes="called the client", name="Renamed")
        changed["contacts"].append({"role": "tester", "name": "T", "email": "t@example.com"})
        self.assertEqual(engagement.permission_digest(changed), before)


class Lifecycle(unittest.TestCase):
    def test_activation_needs_the_id_repeated_and_a_named_person(self):
        with helpers.Workspace(activate=False) as workspace:
            with self.assertRaises(AsecError) as caught:
                lifecycle.activate(workspace.directory, confirm="yes", attested_by="A Person",
                                   now=helpers.ACTIVATED)
            self.assertIn("--confirm example-2027", str(caught.exception))
            with self.assertRaises(AsecError):
                lifecycle.activate(workspace.directory, confirm="example-2027", attested_by=" ",
                                   now=helpers.ACTIVATED)
            self.assertEqual(workspace.read()["status"], "draft")
            entry = lifecycle.activate(workspace.directory, confirm="example-2027",
                                       attested_by="A Person", now=helpers.ACTIVATED)
            self.assertEqual(workspace.read()["status"], "active")
            self.assertEqual(entry["data"]["attested_by"], "A Person")
            self.assertEqual(entry["data"]["permission_sha256"],
                             engagement.permission_digest(workspace.read()))

    def test_activation_checks_the_authorization_document(self):
        with helpers.Workspace(activate=False, document=None) as workspace:
            with self.assertRaises(AsecError) as caught:
                lifecycle.activate(workspace.directory, confirm="example-2027", attested_by="A Person",
                                   now=helpers.ACTIVATED)
            self.assertIn("is missing", str(caught.exception))
        with helpers.Workspace(activate=False, document=b"a different letter") as workspace:
            with self.assertRaises(AsecError) as caught:
                lifecycle.activate(workspace.directory, confirm="example-2027", attested_by="A Person",
                                   now=helpers.ACTIVATED)
            self.assertIn("does not match the SHA-256", str(caught.exception))

    def test_an_expired_or_post_dated_authorization_cannot_be_activated(self):
        with helpers.Workspace(activate=False) as workspace:
            with self.assertRaises(AsecError) as caught:
                lifecycle.activate(workspace.directory, confirm="example-2027", attested_by="A Person",
                                   now=helpers.AFTER)
            self.assertIn("ended on 2027-01-15", str(caught.exception))
            early = helpers.dt.datetime(2026, 12, 1, tzinfo=helpers.UTC)
            with self.assertRaises(AsecError) as caught:
                lifecycle.activate(workspace.directory, confirm="example-2027", attested_by="A Person",
                                   now=early)
            self.assertIn("in the future", str(caught.exception))

    def test_an_invalid_draft_cannot_be_activated(self):
        with helpers.Workspace(activate=False) as workspace:
            workspace.change(lambda raw: raw["scope"][0].update(max_risk="attack"))
            with self.assertRaises(InvalidEngagement):
                lifecycle.activate(workspace.directory, confirm="example-2027", attested_by="A Person",
                                   now=helpers.ACTIVATED)

    def test_a_closed_engagement_stays_closed(self):
        with helpers.Workspace() as workspace:
            lifecycle.close(workspace.directory, "work finished")
            self.assertEqual(workspace.read()["status"], "closed")
            with self.assertRaises(AsecError):
                lifecycle.activate(workspace.directory, confirm="example-2027", attested_by="A Person",
                                   now=helpers.ACTIVATED)
            with self.assertRaises(AsecError):
                lifecycle.suspend(workspace.directory, "again")

    def test_activating_twice_without_a_change_is_refused(self):
        with helpers.Workspace() as workspace:
            with self.assertRaises(AsecError) as caught:
                lifecycle.activate(workspace.directory, confirm="example-2027", attested_by="A Person",
                                   now=helpers.ACTIVATED)
            self.assertIn("already active", str(caught.exception))

    def test_the_document_check_reads_the_file_each_time(self):
        with helpers.Workspace() as workspace:
            loaded = engagement.load(workspace.directory)
            self.assertIsNone(engagement.document_problem(loaded))
            (workspace.directory / "authorization" / "letter.txt").write_bytes(b"swapped")
            self.assertIn("does not match", engagement.document_problem(loaded))
            self.assertEqual(loaded.authorization.document_sha256, jsonio.sha256_hex(helpers.DOCUMENT))


if __name__ == "__main__":
    unittest.main()
