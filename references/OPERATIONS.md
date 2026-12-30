# Operating defaults and threat sources

Configure these choices per project; preserve an existing accepted cadence.
Intervals are risk-based defaults, not OWASP mandates.

| Interval | Work |
| --- | --- |
| Daily | Current threats and malware advisories; dependency/source/secret scans; agent configuration check; component inventory when a lockfile changed; accepted-risk expiry; changed attack surface; bounded live checks; available security telemetry; outstanding findings; backup freshness and integrity |
| 7 days | Full release/security gate including the /security-review pass (SECURITY-REVIEW.md), dependency provenance changes, weekly safe dynamic profile (DYNAMIC-TESTING.md), retest fixes and complete a coverage improvement |
| 30 days | Applicable current stable OWASP ASVS/WSTG assessment, authenticated exploratory tests and the deep dynamic profile in isolation; refresh catalogue, methods and tool pins; check upstream /security-review currency |
| 90 days | Threat model, IAM/MFA, WAF/rate limits, secrets, cloud permissions, recovery rehearsal, retention and incident response |
| 365 days | Independent human assessment status and scope review; do not purchase or book automatically |
| Significant change or relevant urgent threat | Bring affected deeper checks forward at the next available execution, with a /security-review pass for each security-sensitive change; use an existing authorized event trigger where available |

Set an explicit owner-approved IANA timezone and local run time. Preserve the
project's existing schedule; configure these values when establishing a new one.
Keep immutable audit IDs in UTC and reporting/deadlines in configured local time.
A single daily scheduler may dispatch layers using their last SUCCESSFUL finish.
Partial work does not reset the success clock. Document execution availability,
missed runs and lack of true continuous monitoring. Preserve notification intent.

## The asec profiles by interval

Where the toolkit is used (TOOLKIT.md), these are the profiles that carry out
the rows above. Each runs only inside an active engagement, at the risk class
and within the limits its scope entry allows. For a client, the dates, hours
and cadence are the ones the authorization names: nothing here adds to them.

| Interval | Code (CODE-SCANNING.md) | Websites (DYNAMIC-TESTING.md) | Networks (NETWORK-TESTING.md) |
| --- | --- | --- | --- |
| Daily, and after each change | `secrets`, `dependencies`, `workflows-lint`, `workflows-audit` | `http-headers`, `dns-email`; `tls-certificate` where the limits cover it | None by default |
| 7 days | `secrets-history` | `web-exposure`, `web-known-exploited` and `tls-full`, only where `active` is allowed and the budget covers them; the ZAP baseline workflow | `net-ports` across each range in scope |
| 30 days | All five across every directory in scope | The ZAP full-scan workflow or PentAGI, on a local build or isolated staging only | `net-services` or `net-services-scripts` on the addresses with open ports, then `ssh-audit` and the TLS profiles on what was found; the inventory compared with what the owner expects |
| After a change to a firewall, a host or a DNS zone | Not applicable | The profiles for what changed | `net-ports`, then the service profiles for what changed |

Run `scripts/asec tools check` after installing or moving a tool, on each
machine or session that scans, and at the 30-day review. A clean result from
a tool whose check has not passed there is not a pass (RUNNER-ASSURANCE.md).
`scripts/asec tools outdated` at the same review says which pins have newer
releases; moving one follows TOOL-INTAKE.md. Merge or decline the weekly
pin-update pull request and answer its review issue at the 7-day review
("Updating pins" in DYNAMIC-TESTING.md).

## Bounds, sources, backups and response targets

Default production bounds when none exist: one concurrent read-only request,
at most one request/second and 100 requests/run, allowlisted owned hosts only,
no cross-host redirect following, stop on throttling or degradation. A new
`asec` engagement starts with the same limits, and the scope guard enforces
them: `http-headers` and `dns-email` fit; `tls-certificate` and `ssh-audit`
need a rate of five requests a second, and `tls-certificate` about 60
requests for each address; the `active` profiles need a budget the owner
sets for the scope entry (ENGAGEMENTS.md). These bounds
do not authorize destructive probes. Stage authenticated, authorization, upload,
injection, SSRF, malformed-body, race and business-logic tests in verified isolation.
Include privacy consent, cache leaks, webhook signatures/replays, AI trust boundaries
and resource limits where applicable. Mock email, CRM, payments and paid AI calls.
Avoid denial-of-service, brute force, third-party testing and real-data extraction.

Threat sources (verify current APIs, limits and freshness; prefer free access):
- Vendor/maintainer security advisories for the observed deployed/build stack.
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://github.com/advisories — malware is a separate category, include type:malware.
- https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/fix-reported-vulnerabilities/browse-advisory-database
- https://osv.dev/ and https://google.github.io/osv.dev/data/
- https://github.com/ossf/malicious-packages
- https://owasp.org/www-project-application-security-verification-standard/
- https://owasp.org/www-project-web-security-testing-guide/stable/
- https://owasp.org/www-project-api-security/ and https://genai.owasp.org/

No single list is exhaustive. Deduplicate overlapping CVE/GHSA/OSV identifiers;
retain original sources and distinguish withdrawn/uncertain reports. Do not send
private code, secrets or private package names to public APIs without authorization.
`asec` refuses its dependency lookup until the engagement lists the service it
asks (CODE-SCANNING.md says what is sent).
Use local/private matching where needed. Do not turn partial pagination or an
unavailable feed into zero findings. Record build-only versus runtime exposure.

Keep protected backups in a configured local directory, excluded from source
control. Verify hashes plus appropriate restore checks, including database
integrity in isolation. Inventory-only object backups cover data only if storage
is verified empty. Record missing static assets, secrets and recovery keys. Use
secure encryption suitable for the host; host-bound encryption alone is not
portable disaster recovery. Do not purge backups without an agreed retention rule.

Suggested response targets: reachable exploited/critical immediately, high within
7 days, medium within 30 and low within 90. Tune to the project and impact; these
are operating targets, not compliance guarantees. Escalate newly overdue work.
