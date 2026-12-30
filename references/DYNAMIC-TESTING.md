# Dynamic testing toolkit

Free, open-source tools for testing running sites and portals that the owner
controls, or that a client has authorized in writing. They complement code
review and the coverage catalogue: a clean scan is one signal about the paths
it reached, never proof that a site is secure. Commercial scanners (for
example Aikido or StackHawk, both offered as Claude Code plugins) are optional
additions; record which tool produced each result.

Network ranges are covered in NETWORK-TESTING.md and source code in
CODE-SCANNING.md. The commands are explained in TOOLKIT.md.

## Authorization and bounds

- Every run goes through an engagement and the scope guard (ENGAGEMENTS.md).
  The guard refuses a target that is not in the engagement's scope, a profile
  above the risk class the scope entry allows, a run outside the authorized
  dates or testing hours, and a run that does not fit the request budget. It
  records each decision in the engagement's audit log.
- Never scan a vendor-hosted portal (Google, Microsoft, Autotask, a payment or
  CRM provider) without that vendor's written permission. Owning an account on
  a service is not permission to test the service.
- Production gets `passive` and `safe` profiles by default. An `active`
  profile (the Nuclei sets, the full TLS audit, port scans) runs on production
  only where the owner has allowed that class for the scope entry and set a
  request budget that covers it. The `attack` class is refused on production
  whatever the engagement says.
- Stop on throttling, server errors, degradation or a WAF challenge:
  `scripts/asec stop <engagement>` ends the running tool and blocks new runs
  until someone resumes with a reason. Record the check as blocked. Never
  evade a WAF, rotate addresses or spoof identity.
- Attack modes run only against a local build or isolated staging with
  synthetic data: ZAP full scan, Nuclei fuzz or intrusive templates, sqlmap
  and AI pentesters such as PentAGI, Strix or Shannon, which execute real
  exploits. `asec` has no attack-class profile; these run by the steps below.
- Raw output stays outside Git. `asec` writes it to the private workspace's
  `evidence/` directory; commit redacted summaries only.

## Tools

TOOLS.md lists every adopted tool with its pinned version, licence, where it
runs and what it connects to. It is generated from `tools/registry.json`, the
one place a pin is stated.

    scripts/asec tools install        # install the pinned tools on this machine
    scripts/asec tools check          # prove each one still detects a known problem

Installing needs git, Go and Python 3.11 or newer; with `--system-packages`
and root it also installs the system packages some tools need. Each tool is
checked against its pin when it is installed and again before every run.

ZAP runs from GitHub Actions in the repository that owns the site, using
`references/templates/zap-baseline.yml` and `zap-full-scan.yml`, because the
Claude cloud sessions this was tried in could not run its container: one
could not pull the image (2026-12-04) and one had the Docker client but no
running Docker service (2026-12-24). Adding either workflow to a repository
needs the owner's approval.

## Profiles by cadence

| Cadence | Target | What runs |
| --- | --- | --- |
| Daily | Production | `tls-certificate`, `http-headers`, `dns-email` |
| Weekly | Production, where the engagement allows `active` and the budget covers it | `web-exposure`, `web-known-exploited`, `tls-full`; the ZAP baseline workflow |
| Deep, monthly and before major releases | Local build or isolated staging | The ZAP full-scan workflow; PentAGI (below) or another AI pentester if the owner approved its cost |

    scripts/asec scope check <engagement> web-exposure www.example.com   # what would happen
    scripts/asec run <engagement> web-exposure www.example.com

A new engagement's limits are one request a second and 100 requests a run.
`http-headers` and `dns-email` fit inside them, and `http-headers` already
reports a certificate that cannot be verified or is close to its end, so a
daily run gives warning of an expiry. `tls-certificate` does not fit:
testssl.sh makes about 60 requests to each address the name resolves to, at
up to 5 a second, and cannot be slowed. The guard refuses it until the owner
has approved limits that cover it for that scope entry, for example for a
name that resolves to two addresses:

    "limits": {"requests_per_second": 5, "max_requests_per_run": 200}

`scope check` names the limit a run would break before anything is sent.

The two Nuclei profiles are not light. Measured on 2026-12-24 against a local
fixture, `web-exposure` ran 1,121 templates and about 3,200 requests, and
`web-known-exploited` ran 381 templates and about 1,800 requests, many of them
POST. Both leave out templates tagged `dos`, `fuzz`, `intrusive` or
`bruteforce`, run only templates whose ProjectDiscovery signature verifies,
and cannot update themselves or their templates during a run. They are
classed `active` for the volume and the crafted requests; a new engagement's
default budget of 100 requests a run does not allow them until the owner
raises it. `scripts/asec profiles show <profile>` prints the exact command.

A run that hits its time limit, is stopped, crashes or produces a report that
cannot be read is recorded as incomplete or failed, never as clean.

## ZAP workflows

`zap-baseline.yml` spiders briefly and runs passive rules only. It reads its
target from the repository variable `ZAP_TARGET_URL`.

`zap-full-scan.yml` attacks its target. It has no schedule, reads its target
from a separate variable, `ZAP_STAGING_URL`, refuses to start unless the
person starting it types `staging`, and refuses a staging URL on the same
host as `ZAP_TARGET_URL`. Those checks reduce mistakes; they do not prove the
target is a staging copy. The owner confirms that before setting the variable.

Both keep their reports as a workflow artifact, file no issue and do not fail
on alerts, so the security run decides what each alert means. Download the
artifact to protected storage outside Git.

## PentAGI autonomous pentests

PentAGI is a self-hosted team of AI agents that plans and runs a penetration
test with 20+ tools in Docker sandboxes and writes a report. It executes real
exploits, so it belongs to the deep cadence only: a local build or isolated
staging copy with synthetic data, never production, a client network or a
vendor-hosted service.

Prerequisites, recorded in the programme configuration before the first run:

- The owner has accepted PentAGI's EULA (v1.0, effective 2026-12-02), which
  limits use to authorized testing and governs the Docker images.
- A dedicated VM the owner controls (at least 2 vCPU, 4 GB RAM, 20 GB disk)
  runs the release pinned in TOOLS.md with Docker Compose. It never runs in an
  assistant's session.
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

Run `scripts/asec tools check` on the machine and in the session that will do
the scanning. It starts throwaway fixtures on this machine and confirms that
each tool reports a known problem (an exposed `.git/config`, a self-signed
certificate, an SSH server with broken algorithms, a committed token, a
package with published advisories, an injectable workflow), stays quiet on a
clean one, and that the clean result came from really reaching the fixture.
For Nmap, whose report `asec` keeps but does not read, it confirms the scan
reached the fixture's open ports. A failed check means the detector is
unreliable, and a blocked one means it was never shown to work here: results
that depended on it are not passes (RUNNER-ASSURANCE.md).

## Recording results

`asec` writes a run record for each run: the engagement, profile, target, the
guard's decision, tool and pin, each command with its exit code, the evidence
files with their hashes, warnings about anything it could not check, and the
findings. `scripts/asec runs show` prints one. For ZAP and PentAGI, record by
hand the target, the workflow or flow, the action and image pins from
TOOLS.md and any stop condition.

Each finding carries its source (Nuclei template ID, testssl.sh check ID, ZAP
alert and plugin ID) and maps to a COVERAGE.md domain. Confirm a scanner
finding by inspecting the response or the source before rating it; a template
match alone is a lead. `scripts/asec findings set` records the decision.

## Updating pins

Each pin is written down once. A tool's pin is in `tools/registry.json`, and
TOOLS.md is generated from it. `references/pins.json` lists what the weekly
update looks after: those tools by name, and the pins that are not tools (the
GitHub Actions the workflows use, and the commit of Anthropic's reference
harness that SECURITY-REVIEW.md links to).

Every Monday the `Weekly pin updates` workflow asks each upstream for a newer
release (`scripts/update_pins.py`):

- **A newer release of the same major version** is applied on a clean runner,
  which then runs the unit tests, installs every adopted tool at the updated
  pins and runs the detector checks. If all of that passes, the update is
  proposed as one pull request from the branch `pin-updates/weekly`. Nothing
  is merged automatically. GitHub holds this repository's own checks on a pull
  request that a workflow opened until someone with write access selects
  **Approve workflows to run**.
- **A new major version, a release tag that now points at another commit, and
  any pin marked `"update": "manual"`** are not applied. They are listed in
  the issue `Pinned sources need review`, each with the command that accepts
  it after review.
- **A failure** (an upstream that cannot be reached, a failing test or
  detector check) opens the issue `Weekly pin update is failing`, which closes
  itself when a later run passes.

Closing the pull request without merging declines those releases: keep the
branch, and they are not proposed again until something newer appears.

The job that asks the upstreams and the job that runs the new releases have a
read-only token. The job that can push the branch and open the pull request
asks no upstream and runs no tool: it applies the written plan of new
versions, commits and digests with `update_pins.py --apply --plan`, which
refuses a value of the wrong shape, a release that is not newer and anything
that needs a person's review.

Before merging the pull request, do what the workflow cannot: read what
changed in each release and check that its licence file is the same. For the
Nuclei templates, read what was added, because new templates change what a
profile sends. The detector check fails when `web-exposure` or
`web-known-exploited` sends more requests to the clean fixture than the
profile states in the registry; measure again and correct the estimate and
the description rather than raising a number to make it pass. The update
leaves the `reviewed` and `licence.checked` dates alone: they record a
person's review, so set them in the same pull request once it is done.

By hand:

    python3 scripts/update_pins.py                          # report; changes nothing
    python3 scripts/update_pins.py --apply                  # apply what is safe to take
    python3 scripts/update_pins.py --apply --accept NAME    # after reviewing a listed pin
    scripts/asec tools install && scripts/asec tools check  # then prove the tools

New Nuclei templates add checks for newly disclosed flaws, so merge the
template update at least monthly, and sooner when a relevant known-exploited
entry appears. A pin update is a programme change: back it up, review the diff
and record it.

What this does not notice:

- **A new major version of a Go tool.** Go publishes it under another module
  path, and neither weekly job looks there. Check the tool's releases page at
  the monthly method review.
- **A pinned release that was deleted upstream.** The update only looks for
  something newer.
- **The tools installed with pip**, whose packages are pinned in
  `tools/requirements/`, and the linter that CI uses. The
  `Tool release watch` workflow reports newer releases of those tools in an
  issue and changes nothing; move them by the steps in TOOL-INTAKE.md.
  Nothing watches the linter's pin in `.github/requirements-lint.txt`.

## Acceptance cases

- A scan finishes with zero findings while the detector check fails: the
  result is not a pass.
- The WAF starts returning challenges halfway through: the scan is stopped
  and the remaining coverage is recorded as blocked.
- A target host is not in the engagement's scope: the guard refuses it and
  nothing is sent.
- A run would exceed the approved request budget: it is refused, or stops at
  the budget and is recorded as incomplete.
- A Nuclei match is reported without inspecting the response: it stays a lead,
  not a confirmed finding.
- A finding is no longer reported after a host's address changed: it is still
  the same finding, and only a completed run of the same profile and target
  can show it gone.
- The full-scan workflow is started against the production host: it refuses.
- A PentAGI flow is pointed at a production host: it is not started.
- PentAGI reports an exploit with no matching tool output: it stays a lead.
- The PentAGI VM can reach hosts beyond its allowlist: no flow runs until fixed.
