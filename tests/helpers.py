"""Shared fixtures: a synthetic engagement, a fake resolver and fixed clocks.

Every name and address here is reserved for documentation (example.com,
RFC 5737 and RFC 3849 ranges), so nothing in the tests points at a real system.
"""

import datetime as dt
import ipaddress
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from asec import jsonio, lifecycle
from asec.guard import ResolutionFailed
from asec.registry import Profile

UTC = dt.timezone.utc
# Inside the authorization dates and the Monday-to-Friday evening window below.
IN_WINDOW = dt.datetime(2027, 1, 6, 22, 30, tzinfo=UTC)       # Wednesday 22:30 London
OUT_OF_HOURS = dt.datetime(2027, 1, 6, 12, 0, tzinfo=UTC)     # Wednesday noon
BEFORE = dt.datetime(2027, 1, 3, 22, 30, tzinfo=UTC)
AFTER = dt.datetime(2027, 1, 16, 22, 30, tzinfo=UTC)
ACTIVATED = dt.datetime(2027, 1, 4, 9, 0, tzinfo=UTC)

DOCUMENT = b"Synthetic authorization letter for tests.\n"


class FakeResolver:
    """Answers from a table. A missing name does not exist; `fail` names time out."""

    def __init__(self, table=None, fail=()):
        self.table = {
            "www.example.com": ["203.0.113.10"],
            "staging.example.com": ["198.51.100.20"],
            "api.staging.example.com": ["198.51.100.21"],
            "portal.example.com": ["203.0.113.11"],
            "mail.example.com": ["203.0.113.5"],
            "intranet.example.com": ["10.20.0.5"],
            "lab-host.example.com": ["198.51.100.30"],
        }
        self.table.update(table or {})
        self.fail = set(fail)
        self.asked = []

    def resolve(self, host):
        self.asked.append(host)
        if host in self.fail:
            raise ResolutionFailed(f"looking up {host} failed: temporary failure")
        return [ipaddress.ip_address(text) for text in self.table.get(host, [])]


def engagement_raw(repo="/srv/example/repo"):
    return {
        "schema": 1,
        "id": "example-2027",
        "name": "Example Ltd external review",
        "kind": "client",
        "status": "draft",
        "timezone": "Europe/London",
        "authorization": {
            "reference": "SOW-0001 section 3",
            "authorized_by": "A. Person, IT Director, Example Ltd",
            "signed_on": "2026-12-20",
            "valid_from": "2027-01-04",
            "valid_until": "2027-01-15",
            "document_sha256": jsonio.sha256_hex(DOCUMENT),
            "document_path": "authorization/letter.txt",
        },
        "windows": [{"days": ["mon", "tue", "wed", "thu", "fri"], "start": "22:00", "end": "05:00"}],
        "contacts": [{"role": "client emergency", "name": "A. Person", "phone": "+44 20 7946 0000"}],
        "scope": [
            {"id": "net-prod", "type": "cidr", "value": "203.0.113.0/28",
             "environment": "production", "max_risk": "active"},
            {"id": "net-lab", "type": "cidr", "value": "198.51.100.0/24",
             "environment": "lab", "max_risk": "attack",
             "limits": {"requests_per_second": 50, "max_requests_per_run": 100000}},
            {"id": "web-prod", "type": "host", "value": "www.example.com",
             "environment": "production", "max_risk": "safe"},
            {"id": "staging", "type": "host", "value": "staging.example.com",
             "include_subdomains": True, "environment": "staging", "max_risk": "attack"},
            {"id": "portal", "type": "url", "value": "https://portal.example.com/app/",
             "environment": "production", "max_risk": "safe"},
            {"id": "repo", "type": "path", "value": repo},
        ],
        "exclusions": [
            {"type": "cidr", "value": "203.0.113.5", "reason": "payment gateway run by a third party"},
            {"type": "host", "value": "mail.example.com", "reason": "hosted mail service"},
            {"type": "url", "value": "https://portal.example.com/app/admin/", "reason": "not in this review"},
        ],
        "third_parties": [{"name": "Example Hosting", "role": "hosts the portal",
                           "permission": "policy read on 2026-12-19; no notice needed for safe checks"}],
        "limits": {"requests_per_second": 2, "max_requests_per_run": 2000, "concurrency": 1},
        "external_services": [],
    }


def profile(profile_id="web-safe", **changes):
    """A profile for tests; real ones come from tools/registry.json."""
    values = {
        "id": profile_id, "tool": "example-tool", "title": "t", "description": "d",
        "risk": "safe", "layer": "application", "target_kinds": ("url", "host", "ip"),
        "requests": {"mode": "rate", "default_rate": 1}, "timeout_seconds": 600,
        "argv": ("{bin:example}", "{target}"),
    }
    values.update(changes)
    return Profile(**values)


PORT_SCAN = dict(risk="active", layer="network", target_kinds=("ip", "cidr", "host"), excludes=True)


class Workspace:
    """A temporary workspace holding one engagement. Use as a context manager."""

    def __init__(self, raw=None, *, activate=True, document=DOCUMENT):
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        (self.repo / "src").mkdir()
        raw = raw if raw is not None else engagement_raw(str(self.repo))
        self.directory = self.root / "engagements" / raw.get("id", "example-2027")
        (self.directory / "authorization").mkdir(parents=True)
        if document is not None:
            (self.directory / "authorization" / "letter.txt").write_bytes(document)
        self.write(raw)
        if activate:
            lifecycle.activate(self.directory, confirm=raw["id"], attested_by="Test Person", now=ACTIVATED)

    def write(self, raw):
        (self.directory / "engagement.json").write_text(json.dumps(raw, indent=2), encoding="utf-8")

    def read(self):
        return json.loads((self.directory / "engagement.json").read_text(encoding="utf-8"))

    def change(self, mutate):
        raw = self.read()
        mutate(raw)
        self.write(raw)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._temporary.cleanup()
