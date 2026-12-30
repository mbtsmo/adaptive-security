# Adaptive Security

A portable AI skill and a small toolkit for backup-first security work on
systems you own or are authorized in writing to test: your own software,
websites and networks, and a client's under a record of their permission.

It has two parts.

- **The skill** ([SKILL.md](SKILL.md) and [references/](references/)) guides an
  assistant through code, dependencies and malicious-package advisories,
  secrets, identity and authorization, APIs, uploads, infrastructure, privacy,
  integrations, AI trust boundaries, recovery and other applicable risks. Its
  coverage catalogue spans 29 domains. It requires verified backups before
  remediation, verification after changes, and redacted Git records for every
  run.
- **`asec`** ([scripts/asec](scripts/asec)) runs pinned open-source security
  tools against targets inside an authorized scope, refuses everything else,
  and keeps the evidence, the findings and an audit log. It has a command line
  and a local dashboard.

## What this package provides

Markdown instructions and templates for an assistant with appropriate tools,
and the `asec` toolkit. It is not a hosted service, a scheduler or an
autonomous daemon, and it is not a penetration test. Installing it does not
schedule jobs, grant access, execute tests or fix a site. The assistant, or
the person, configures and verifies those in the target project.

Default planning intervals: daily checks; weekly release and coverage review;
monthly deeper testing; quarterly infrastructure and recovery review; annual
independent-assessment review. Owners configure timezone, scope and execution.

Change review runs Anthropic's `/security-review`: the Claude Code built-in where
it is available, otherwise a verbatim, MIT-licensed copy vendored in
[references/upstream/](references/upstream/). Precedence rules, attribution and
deliberate scope adaptations are documented in
[SECURITY-REVIEW.md](references/SECURITY-REVIEW.md). No Anthropic account or paid
API is required for the vendored path. This project is not affiliated with or
endorsed by Anthropic, OpenAI or the referenced standards organizations.

## The asec toolkit

`asec` needs Python 3.11 or newer and nothing else to start. It has been
tested on Linux only. Every run goes through a scope guard: a target that is
not in an active engagement's scope, a profile above the risk class that
scope allows, and a run outside the authorized dates, hours or request budget
are refused, and the refusal is written to the audit log.

| For | Profiles | Tools |
| --- | --- | --- |
| Networks | `net-ports`, `net-services`, `net-services-scripts`, `ssh-audit`, `dns-email` | built-in checks, Nmap, ssh-audit |
| Websites | `http-headers`, `tls-certificate`, `tls-full`, `web-exposure`, `web-known-exploited` | built-in checks, testssl.sh, Nuclei |
| Code | `secrets`, `secrets-history`, `dependencies`, `workflows-lint`, `workflows-audit` | Gitleaks, OSV-Scanner, actionlint, zizmor |

A first look, against the machine it runs on:

    scripts/asec init ~/security-workspace
    export ASEC_WORKSPACE="$HOME/security-workspace"
    scripts/asec engagement new --kind internal --name "Office lab" lab

[TOOLKIT.md](references/TOOLKIT.md) continues from there. The guides:

| Guide | For |
| --- | --- |
| [TOOLKIT.md](references/TOOLKIT.md) | What `asec` does and refuses, the private workspace, every command, findings, reports and the dashboard. |
| [ENGAGEMENTS.md](references/ENGAGEMENTS.md) | The record of permission that every run needs, with a complete client example. |
| [NETWORK-TESTING.md](references/NETWORK-TESTING.md) | Testing a network: the order of work and its limits. |
| [CODE-SCANNING.md](references/CODE-SCANNING.md) | Secrets, dependencies and pipeline definitions in a directory of code. |
| [DYNAMIC-TESTING.md](references/DYNAMIC-TESTING.md) | Running websites: Nuclei, testssl.sh, OWASP ZAP and PentAGI. |
| [TOOLS.md](references/TOOLS.md) | Every tool and profile, with its pin, licence and what it does not cover. Generated from [tools/registry.json](tools/registry.json). |
| [TOOL-INTAKE.md](references/TOOL-INTAKE.md) | How a new tool is adopted, and how a pin is moved. |

What to expect of it:

- Its profiles inform part of 9 of the 29 domains. The rest is review work.
  A report lists what was not checked beside what was.
- It finds and identifies; it does not exploit. No profile is in the `attack`
  class. Attack-mode testing is the ZAP full scan and PentAGI, on a staging
  copy only, by the steps in DYNAMIC-TESTING.md. A person-led penetration
  test remains a separate piece of work.
- Trust a tool's clean result only after `scripts/asec tools check` has
  shown, against local fixtures, that the installed tool still detects what
  it should. A blocked or failed check means a clean scan is not a pass.
- It controls the command a tool is started with. It is not a sandbox.

### Client work

A client's systems are tested only under an engagement that names who gave
permission, in which document, for which targets, on which dates and at what
risk, and that a named person has activated. Engagement records, evidence and
reports live in a private workspace outside this repository; `asec` refuses
to create one inside it. Nothing about a client belongs in this repository,
in an issue or in a commit.

### The dashboard

    scripts/asec gui

serves a dashboard for the workspace on `127.0.0.1` and prints an address
that carries a key made for the session. It shows engagements, scope, runs,
findings and coverage, and starts runs through the same scope guard as the
command line. Engagements are created and activated from the command line.

### Adding tools

A tool is adopted by the steps in TOOL-INTAKE.md: a licence that allows the
use, an exact pin, a fixed command with its dangerous options refused, and a
detector check that proves it works beside a control. Six candidates are
listed in TOOLS.md and are not yet adopted.
[tool-watch.yml](.github/workflows/tool-watch.yml) asks each pinned tool's
upstream once a week whether a newer release exists and opens an issue when
one does. It changes no file: moving a pin is a reviewed change.

## Install in Claude Code

This repository is also a Claude Code plugin marketplace. Install it once and
updates arrive as new commits land on `main`:

    /plugin install adaptive-security --marketplace mbtsmo/adaptive-security

On Claude Code before 2.1.275, run `/plugin marketplace add mbtsmo/adaptive-security`
and then `/plugin install adaptive-security@adaptive-security`. Third-party
marketplaces do not auto-update by default: open `/plugin`, choose
**Marketplaces → adaptive-security**, and enable auto-update. The skill is then
available as `/adaptive-security:adaptive-security` in every project.

Cloud sessions on claude.ai/code do not load your local plugins. Add these
lines to the cloud environment's **Setup script** so new sessions install the
current version. Each line is safe to rerun, and the updates matter when the
environment is reused:

    claude plugin marketplace add mbtsmo/adaptive-security
    claude plugin marketplace update adaptive-security
    claude plugin install adaptive-security@adaptive-security --scope user
    claude plugin update adaptive-security@adaptive-security --scope user

## Use it in other assistants

1. Download this repository using GitHub's **Code → Download ZIP**, or clone it.
2. Place the folder containing `SKILL.md` and `references/` in your assistant's
   supported skill location. See [portability guidance](references/PORTABILITY.md).
3. For assistants without skills, provide `SKILL.md` and the reference documents
   as project knowledge, subject to their context and file capabilities.
4. Start with an authorized repository and give the assistant this instruction:

> Use adaptive-security for this project. Read existing policies and schedules,
> establish scope, and run available checks. Back up before remediation, verify
> changes, and record redacted results in Git. Keep blocked checks visible and
> preserve my existing production release boundaries.

`asec` runs wherever Python 3.11 and a shell are available, with or without
an assistant. An assistant that cannot run commands can still follow the
skill and read reports that a person produced with `asec`.

Before unattended use, evaluate the acceptance scenarios in PORTABILITY.md,
RUNNER-ASSURANCE.md and SECURITY-REVIEW.md in an isolated disposable project.
Behaviour varies by model and host; this package has not been validated across
all assistants. Missing tools or access must be reported, never treated as passes.

## Testing running sites

[DYNAMIC-TESTING.md](references/DYNAMIC-TESTING.md) covers sites you own or
are authorized to test: Nuclei and testssl.sh run through `asec`, and OWASP
ZAP runs from GitHub Actions in the site's own repository
([template](references/templates/zap-baseline.yml)). Live sites get only
safe, rate-limited profiles; attack modes run against a local build or
staging. The older names `scripts/install_dynamic_tools.sh` and
`scripts/check_dynamic_detectors.sh` still work; they call
`asec tools install` and `asec tools check`.

## Helper scripts

[HELPERS.md](references/HELPERS.md) describes four small Python scripts with
no dependencies: `check_agent_config.py` checks the files AI agents obey
(hidden text, credentials, permission bypasses, hooks, unpinned MCP servers),
`sbom.py` writes and searches a CycloneDX inventory of a site's packages,
`check_accepted_risks.py` enforces that every accepted risk has a reason, an
approver and an expiry within 90 days, and `verify_fix.py` records whether a
fix's test really ran and passed.

## Keeping the pinned tools current

[pin-updates.yml](.github/workflows/pin-updates.yml) asks the upstream of
every pin in [pins.json](references/pins.json) for a newer release each
Monday. A newer release of the same major version is applied on a clean
runner, which installs the tools at the updated pins and runs their detector
checks; if they pass, the update is proposed as one pull request. Anything
that needs a person's review (a new major version, a release tag that moved, a
pin marked manual) is listed in an issue. Nothing is merged automatically, and
the job that can open the pull request runs none of the new releases.
[tool-watch.yml](.github/workflows/tool-watch.yml) reports newer releases of
the tools that update cannot move, in an issue, and changes nothing. See
*Updating pins* in DYNAMIC-TESTING.md, which also says what neither notices.

## Keeping up with Anthropic's /security-review

Anthropic can change `/security-review` in its public repository or in the copy
bundled with Claude Code, and the two already differ.
[upstream-security-review.yml](.github/workflows/upstream-security-review.yml)
runs [scripts/upstream_sync.py](scripts/upstream_sync.py) daily and proposes
any change as the `upstream-sync/security-review` pull request, for review under
*Upstream tracking* in SECURITY-REVIEW.md. Failures open an issue. Claude Code
is proprietary, so only a hash of its bundled prompt is stored here.

To let the workflow open pull requests, enable **Settings → Actions → General →
Workflow permissions → Allow GitHub Actions to create and approve pull requests**
(off by default for repositories in a personal account; turn it off again to
undo). Without it, the workflow opens an issue that links the proposed branch.
GitHub disables scheduled workflows in public repositories after 60 days without
repository activity; re-enable it from the Actions tab. To check by hand, run
`python3 scripts/upstream_sync.py check`.

## Sharing and data handling

The distributed package contains guidance, the `asec` toolkit, the registry
of tool pins, tests and workflows. It contains no site source, environment
files, credentials, customer data, backups, engagement records or findings,
and none of the tools themselves: `asec tools install` fetches each one from
its upstream at its pin. Store project configuration, engagement workspaces,
raw evidence and backups separately. Review your own changes before
redistribution; keep sensitive information out of public issues and commits.

Active tests belong in isolated authorized environments. Backup-first remediation
does not override production release approval. No workflow can guarantee finding
every vulnerability or undisclosed zero-day, or replace an independent assessment.

[SECURITY.md](SECURITY.md) says how to report a weakness in this package,
[CONTRIBUTING.md](CONTRIBUTING.md) how to propose a change, and
[CHANGELOG.md](CHANGELOG.md) what changed.

## License

Original package content is provided under the [MIT License](LICENSE).
Anthropic's `security-review.md` is included verbatim under its own
[MIT License](references/upstream/claude-code-security-review/LICENSE)
(Copyright (c) 2025 Anthropic). Other linked third-party projects retain their
own licenses; their software and full skill prompts are not bundled here. The
tools that `asec` installs keep their own licences, listed in TOOLS.md; Nmap's
has conditions of its own, noted there.
