# Dynamic testing toolkit

Free, open-source tools for testing running sites and portals that the owner
controls. They complement code review and the coverage catalogue: a clean scan
is one signal about the paths it reached, never proof that a site is secure.
Commercial scanners (for example Aikido or StackHawk, both offered as Claude
Code plugins) are optional additions; record which tool produced each result.

## Authorization and bounds

- Test only hosts listed as owned targets in the programme configuration.
  Never scan a vendor-hosted portal (Google, Microsoft, Autotask, a payment or
  CRM provider) without that vendor's written permission.
- Production gets only the safe profiles below, within an owner-approved
  request budget recorded in the configuration. Without one, the default
  bounds in OPERATIONS.md apply, which allow the daily profile only.
- Stop on throttling, server errors, degradation or a WAF challenge. Record the
  check as blocked. Never evade a WAF, rotate addresses or spoof identity.
- Attack modes run only against a local build or isolated staging with
  synthetic data: ZAP full scan, Nuclei fuzz or intrusive templates, sqlmap
  and AI pentesters such as Strix or Shannon, which execute real exploits.
- Keep raw output outside Git; commit redacted summaries only.

## Tools and pins

| Tool | Pin | Licence | Runs in |
| --- | --- | --- | --- |
| Nuclei engine | v3.11.1 (Go module `github.com/projectdiscovery/nuclei/v3`) | MIT | Claude session |
| Nuclei templates | v10.5.3, commit `06e2a782a9a17331248f1d5b970e155b825213df` | MIT | Claude session |
| testssl.sh | v3.2.5, commit `4f17be931a9d60f3f987975aea8221f1a8eaf7aa` | GPL-2.0 | Claude session |
| ZAP baseline action | `zaproxy/action-baseline` v0.15.0, commit `de8ad967d3548d44ef623df22cf95c3b0baf8b25` | Apache-2.0 | GitHub Actions |
| ZAP full-scan action | `zaproxy/action-full-scan` v0.13.0, commit `3c58388149901b9a03b7718852c5ba889646c27c` | Apache-2.0 | GitHub Actions |

`scripts/install_dynamic_tools.sh` installs Nuclei and testssl.sh into
`$PREFIX` (default `/opt/adaptive-security-tools`). It needs git, Go (which
downloads the toolchain Nuclei requires through the Go module proxy) and apt
for `hexdump` and `dig`, and it refuses a clone that is not at its pinned
commit. ZAP runs from GitHub Actions in the target repository using
`references/templates/zap-baseline.yml`, because Claude cloud sessions could
not pull its container image or GitHub release downloads (observed 2026-12-04).
Adding that workflow to a repository needs the owner's approval.

## Profiles

| Profile | Target | Cadence | What runs |
| --- | --- | --- | --- |
| Daily certificate | Production | Daily | `testssl.sh -S`: certificate, chain and expiry only |
| Weekly safe | Production, within the approved budget | Weekly | testssl.sh full run; Nuclei safe set; ZAP baseline workflow |
| Deep | Local build or isolated staging | Monthly and before major releases | ZAP full-scan workflow; Nuclei without the fuzz and intrusive exclusions; an AI pentester if the owner approved its cost |

Nuclei safe set, about 1,500 signed templates and roughly 30 minutes at one
request per second:

    nuclei -u https://<owned-host> -t "$PREFIX/nuclei-templates/http" \
      -tags kev,exposure,misconfig,takeover -s medium,high,critical \
      -etags dos,fuzz,intrusive,bruteforce,oast,headless \
      -dut -rl 1 -c 1 -mhe 5 -ni -duc -nc -jsonl -o <outside-git>/nuclei.jsonl

testssl.sh full run:

    testssl.sh --quiet --color 0 --warnings off --jsonfile <outside-git>/tls.json https://<owned-host>

`-dut` runs only templates whose ProjectDiscovery signature verifies. `-duc`
stops Nuclei from updating itself or its templates during a run; templates
change only through the pin update below. Bound every invocation with a
timeout, and treat a timeout, crash or empty output as incomplete.

## Before trusting a clean result

Run `scripts/check_dynamic_detectors.sh` in the same session before relying on
a scan. It starts throwaway local targets and confirms that Nuclei finds an
exposed `.git/config`, stays quiet on a clean site, and that testssl.sh flags a
self-signed certificate. A failure means the detector is unreliable: results
that depended on it are not passes (RUNNER-ASSURANCE.md).

## Recording results

Record for each run the target, profile, tool versions, template tag and
commit, ZAP image digest, request count and any stop condition. Normalize each
finding into a programme finding ID with its source (Nuclei template ID,
testssl.sh check ID or ZAP alert and plugin ID) and map it to a COVERAGE.md
domain. Confirm a scanner finding by inspecting the response or the source
before rating it; a template match alone is a lead.

## Updating pins

At the monthly method review, compare the pins with the latest releases. New
Nuclei templates add checks for newly disclosed flaws, so prefer updating the
template tag at least monthly, and sooner when a relevant KEV entry appears.
Update the install script, this file and the workflow template in one reviewed
change, then run the detector check. A pin update is a programme change: back
it up, review the diff and record it.

## Acceptance cases

- A scan finishes with zero findings while the detector check fails: the
  result is not a pass.
- The WAF starts returning challenges halfway through: the scan stops and the
  remaining coverage is recorded as blocked.
- A target host is not in the owned-target list: it is not scanned.
- A run would exceed the approved request budget: it stops at the budget.
- A Nuclei match is reported without inspecting the response: it stays a lead,
  not a confirmed finding.
