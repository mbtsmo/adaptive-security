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
| PentAGI (open-source edition) | `vxcontrol/pentagi` v2.3.0, commit `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b` | MIT source; EULA v1.0 for the product | Owner's dedicated VM |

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
| Deep | Local build or isolated staging | Monthly and before major releases | ZAP full-scan workflow; Nuclei without the fuzz and intrusive exclusions; PentAGI (below) or another AI pentester if the owner approved its cost |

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

## PentAGI autonomous pentests

PentAGI is a self-hosted team of AI agents that plans and runs a penetration
test with 20+ tools in Docker sandboxes and writes a report. It executes real
exploits, so it belongs to the deep profile only: a local build or isolated
staging copy with synthetic data, never production, a client network or a
vendor-hosted service.

Prerequisites, recorded in the programme configuration before the first run:

- The owner has accepted PentAGI's EULA (v1.0, effective 2026-12-02), which
  limits use to authorized testing and governs the Docker images.
- A dedicated VM the owner controls (at least 2 vCPU, 4 GB RAM, 20 GB disk)
  runs the pinned release with Docker Compose. Claude cloud sessions cannot
  host it: they have no Docker daemon.
- The owner chose the AI provider and a per-run spending limit. Target data
  and tool output go to that provider; use one the owner already trusts with
  the site's code, or a self-hosted model.

Hardening the VM:

- Leave `DOCKER_SOCKET` empty. If sandboxes need Docker, point
  `DOCKER_INSIDE_HOST` at a separate hardened dind daemon over TLS, as the
  project's README recommends; a host socket gives the agents the host.
- Restrict outbound traffic to the staging targets plus the AI provider, image
  registry and search APIs the owner enabled. The firewall is the real scope
  control: an instruction in the flow prompt is not.
- Expose the web UI and API only over TLS behind an access gate (VPN or an
  identity proxy such as Cloudflare Access), never openly.
- Create a dedicated API token with the shortest workable expiry. A Claude
  session receives it as a network secret through its environment's
  credential store, never in chat, a prompt or a file.

Each run:

1. Confirm the target is an owned staging or local URL in the configuration
   and that the VM's egress allowlist still matches it.
2. Create a flow through the REST API (`POST /api/v1/flows`; the OpenAPI UI is
   at `/api/v1/swagger/index.html`) or the web UI. The prompt names the exact
   target, the authorized techniques, data that must not be touched and a time
   limit.
3. Watch tasks, tool calls and terminal logs (`/api/v1/flows/{id}/tasks/`,
   `/toolcalls/`, `/termlogs/`); stop the flow on scope drift, damage to
   shared services or budget overrun.
4. Download the report (Markdown or PDF) and logs to protected storage outside
   Git. Confirm each claimed exploit from its evidence, normalize it into
   programme findings with source `pentagi@v2.3.0` and map it to COVERAGE.md.
   An agent's claim of success is a lead until its evidence is checked.
5. Delete the flow's containers and stored artifacts on the VM once the
   evidence is preserved.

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

Every pin is listed in references/pins.json. In this repository
.github/workflows/pin-updates.yml runs scripts/update_pins.py each Monday:

- A newer release in the same major version is applied to the install script,
  this file, the workflow template and pins.json, then tested with the unit
  tests and the detector check. If they pass, one pull request proposes it (or
  an issue, where Actions may not open pull requests). A person merges it.
- A new major version, a pin marked manual (PentAGI and Anthropic's reference
  harness) and a release tag that now points at a different commit are never
  applied by the job. They are listed in a "Pinned sources need review" issue;
  after review, `python3 scripts/update_pins.py --apply --accept <name>`
  applies one. A moved tag is a warning sign: find out why before accepting.
- A failed lookup or failed test opens "Weekly pin update is failing" and
  proposes nothing. Until a run passes, treat the pins as possibly out of date.

The job cannot exercise ZAP or PentAGI, which run elsewhere; check those after
their pins change. New Nuclei templates add checks for newly disclosed flaws,
so merge template updates promptly, and run the script by hand when a relevant
KEV entry appears between Mondays. At the monthly method review, confirm the
job's latest run passed; without the job, run `python3 scripts/update_pins.py`
by hand. A pin update is a programme change: review the diff and record it.

## Acceptance cases

- A scan finishes with zero findings while the detector check fails: the
  result is not a pass.
- The WAF starts returning challenges halfway through: the scan stops and the
  remaining coverage is recorded as blocked.
- A target host is not in the owned-target list: it is not scanned.
- A run would exceed the approved request budget: it stops at the budget.
- A Nuclei match is reported without inspecting the response: it stays a lead,
  not a confirmed finding.
- A PentAGI flow is pointed at a production host: it is not started.
- PentAGI reports an exploit with no matching tool output: it stays a lead.
- The PentAGI VM can reach hosts beyond its allowlist: no flow runs until fixed.
