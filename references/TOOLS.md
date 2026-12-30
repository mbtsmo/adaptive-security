# Tools and profiles

This page is generated from `tools/registry.json` by `scripts/asec tools doc --write`.
Do not edit it by hand: change the registry as [TOOL-INTAKE.md](TOOL-INTAKE.md) describes and
regenerate it. A test fails when the two disagree.

## Adopted tools

Only these can be used. Each has a licence that was read, a version that cannot move, a
statement of what it connects to, and, where `asec` runs it, a detector check that proves
on a known-bad and a known-good target that it still works.

| Tool | Pin | Licence | Runs | Last reviewed |
| --- | --- | --- | --- | --- |
| asec built-in checks (`asec`) | part of this toolkit | MIT | on the machine where `asec` runs | 2026-12-24 |
| Nuclei (`nuclei`) | v3.11.1 (Go module `github.com/projectdiscovery/nuclei/v3`) | MIT | on the machine where `asec` runs | 2026-12-24 |
| Nuclei templates (`nuclei-templates`) | v10.5.4, commit `e7a2f7f0267cc447568b0463bf398a85685e6793` | MIT | on the machine where `asec` runs | 2026-12-30 |
| testssl.sh (`testssl`) | v3.2.5, commit `4f17be931a9d60f3f987975aea8221f1a8eaf7aa` | GPL-2.0-only | on the machine where `asec` runs | 2026-12-24 |
| Nmap (`nmap`) | 7.80 or newer (system package) | LicenseRef-Nmap | on the machine where `asec` runs | 2026-12-24 |
| ssh-audit (`ssh-audit`) | 3.9.0 (every package hash-pinned in `tools/requirements/ssh-audit.txt`) | MIT | on the machine where `asec` runs | 2026-12-24 |
| Gitleaks (`gitleaks`) | v8.30.1 (Go module `github.com/zricethezav/gitleaks/v8`) | MIT | on the machine where `asec` runs | 2026-12-24 |
| OSV-Scanner (`osv-scanner`) | v2.8.1 (Go module `github.com/google/osv-scanner/v2`) | Apache-2.0 | on the machine where `asec` runs | 2026-12-24 |
| actionlint (`actionlint`) | v1.7.12 (Go module `github.com/rhysd/actionlint`) | MIT | on the machine where `asec` runs | 2026-12-24 |
| zizmor (`zizmor`) | 1.33.1 (every package hash-pinned in `tools/requirements/zizmor.txt`) | MIT | on the machine where `asec` runs | 2026-12-24 |
| ZAP baseline scan (`zap-baseline`) | v0.15.0, commit `de8ad967d3548d44ef623df22cf95c3b0baf8b25`; image `ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` | Apache-2.0 | in GitHub Actions, in the repository that owns the site | 2026-12-24 |
| ZAP full scan (`zap-full-scan`) | v0.13.0, commit `3c58388149901b9a03b7718852c5ba889646c27c`; image `ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` | Apache-2.0 | in GitHub Actions, in the repository that owns the site | 2026-12-24 |
| PentAGI (open-source edition) (`pentagi`) | v2.3.0, commit `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b` | MIT | on a dedicated machine the owner runs | 2026-12-24 |

## What each tool is for and what it connects to

The network statements are what was observed or read on the review date. `asec` does not
confine a tool's network access: it controls the command line and the environment, and the
detector checks and traces show what the tool did with them.

### asec built-in checks (`asec`)

Checks written in this repository: TCP port discovery, DNS and e-mail records, HTTP response headers and whether a certificate is trusted and how long it has left.

- Network: Connects only to the addresses the scope guard hands it, or, for DNS checks, to this machine's name servers.
- Source: <https://github.com/mbtsmo/adaptive-security>

### Nuclei (`nuclei`)

Template-driven checks for exposed files, misconfiguration and known exploited vulnerabilities in web applications.

- Network: Connects to the target. Traced on 2026-12-24 against a local fixture with the flags used here: no connection to anything else. Update checks, template downloads and out-of-band callbacks are switched off. A first run without those settings downloads unpinned templates, so run it only through asec.
- Source: <https://github.com/projectdiscovery/nuclei>

### Nuclei templates (`nuclei-templates`)

The checks Nuclei runs. Pinned to one commit so a scan means the same thing each time.

- Network: Data only; it is read by Nuclei.
- Source: <https://github.com/projectdiscovery/nuclei-templates>

### testssl.sh (`testssl`)

TLS protocol, cipher, certificate and known-weakness checks for any TLS service.

- Network: Connects to the target address it is given with --ip. Traced on 2026-12-24: no connection to anything else. It looks up DNS records for the host name through this machine's resolver. Certificate revocation lookups (--phone-out) are off.
- Licence: Run as a separate program; none of its code is copied here.
- Source: <https://github.com/testssl/testssl.sh>

### Nmap (`nmap`)

Service and version detection on open ports, with its default scripts that are marked safe.

- Network: Connects to the addresses in the targets file it is given. Name lookups are off (-n) and scripts that contact third parties are left out. Traced on 2026-12-24: no connection to anything else.
- Licence: GPL version 2 with Nmap's own clarifications and exceptions. That text counts a program as a derivative work if it is designed specifically to run Nmap and parse the results. asec therefore runs Nmap as it runs any registered command, keeps Nmap's own report as evidence and does not read or parse it. Do not add an Nmap output parser, or bundle Nmap, without a decision from the repository owner; the Nmap project sells a licence for that use. This is a reading of the text, not legal advice.
- Source: <https://nmap.org/>

### ssh-audit (`ssh-audit`)

Reads an SSH server's banner and offered algorithms and flags weak or broken ones.

- Network: Connects to the one address and port it is given. Traced on 2026-12-24: no connection to anything else. Its connection-rate and DHEat tests are denial-of-service tests and are never used here.
- Source: <https://github.com/jtesta/ssh-audit>

### Gitleaks (`gitleaks`)

Finds credentials and keys in files and in Git history.

- Network: None. Traced on 2026-12-24: no network connection at all. Always run with --redact, so reports hold the place of a secret and never its value. To read history it runs the system's git, which is given a clean copy of the repository and never the repository itself.
- Source: <https://github.com/gitleaks/gitleaks>

### OSV-Scanner (`osv-scanner`)

Checks the packages in lockfiles against the OSV vulnerability database.

- Network: Sends the name, version and ecosystem of each package it finds to api.osv.dev, a service run by Google; for a dependency that a lockfile pins to a commit of a Git repository it can send that commit's id instead. It then asks for the advisories the service named, and sends nothing else: no code, no file name or path, and no address of a repository or registry. Private packages are sent by name like any other, and the name of a Go module is the address it is fetched from. Recorded on 2026-12-24 with a stand-in for that service, and again by every detector check. Only its readers for lockfiles and bills of materials are switched on: left to its defaults it also sends the paths and hashes of C and C++ files in directories such as libs/ and vendor/. An engagement must approve the service under external_services before it runs.
- Source: <https://github.com/google/osv-scanner>

### actionlint (`actionlint`)

Checks GitHub Actions workflow files for mistakes, including untrusted input used in scripts.

- Network: None. Traced on 2026-12-24: no network connection at all.
- Source: <https://github.com/rhysd/actionlint>

### zizmor (`zizmor`)

Audits GitHub Actions workflows for security weaknesses such as script injection and over-broad permissions.

- Network: None as run here (--offline). Traced on 2026-12-24: no network connection at all.
- Source: <https://github.com/zizmorcore/zizmor>

### ZAP baseline scan (`zap-baseline`)

Passive web scan from a GitHub Actions workflow in the repository that owns the site.

- Network: Runs on a GitHub-hosted runner and connects to the target from there.
- Source: <https://github.com/zaproxy/action-baseline>

### ZAP full scan (`zap-full-scan`)

Active web scan for staging only, from a GitHub Actions workflow in the repository that owns the site.

- Network: Runs on a GitHub-hosted runner and attacks the target from there. Staging only.
- Source: <https://github.com/zaproxy/action-full-scan>

### PentAGI (open-source edition) (`pentagi`)

Autonomous penetration-testing agent for a disposable staging copy, on a dedicated machine the owner runs.

- Network: Runs exploit tools and sends target data to the model provider configured on that machine.
- Licence: The source is MIT; the packaged product has its own EULA v1.0. See DYNAMIC-TESTING.md.
- Source: <https://github.com/vxcontrol/pentagi>

## Risk classes

An engagement sets the highest class allowed for each scope entry. The scope guard refuses a
profile above it.

| Class | Meaning |
| --- | --- |
| `passive` | looks things up without probing the target: DNS records and local files |
| `safe` | read-only requests at a low rate, as a careful visitor could make |
| `active` | unsolicited probes such as port scans; noisy, and can upset fragile devices |
| `attack` | tries to exploit or change state; never allowed on production |

## Profiles

A profile is one fixed way of running one tool. Its command is in the registry; a person
chooses the profile and the target, and the scope guard supplies everything else.

| Profile | Risk | Tool | Takes | What it does |
| --- | --- | --- | --- | --- |
| `web-exposure` | active | Nuclei | host, ip | Exposed files and misconfiguration |
| `web-known-exploited` | active | Nuclei | host, ip | Known exploited vulnerabilities |
| `tls-certificate` | safe | testssl.sh | host, ip | TLS certificate |
| `tls-full` | active | testssl.sh | host, ip | TLS full audit |
| `http-headers` | safe | asec built-in checks | url, host | HTTP response headers and certificate |
| `ssh-audit` | safe | ssh-audit | host, ip | SSH server algorithms |
| `net-ports` | active | asec built-in checks | ip, cidr, host | Open TCP ports |
| `net-services` | active | Nmap | ip, cidr, host | Service detection |
| `net-services-scripts` | active | Nmap | ip, cidr, host | Service detection with safe scripts |
| `dns-email` | passive | asec built-in checks | host | DNS and e-mail records |
| `secrets` | passive | Gitleaks | path | Secrets in files |
| `secrets-history` | passive | Gitleaks | path | Secrets in Git history |
| `dependencies` | passive | OSV-Scanner | path | Vulnerable dependencies |
| `workflows-lint` | passive | actionlint | path | GitHub Actions workflow mistakes |
| `workflows-audit` | passive | zizmor | path | GitHub Actions workflow security |

### What an engagement must allow

The scope guard refuses a profile unless the engagement has a scope entry of the right type
for the target, that entry allows the profile's risk class, and the limits that apply are at
least these. A new engagement starts at 1 request a second and 100 requests a run, which
allows only the profiles that need no more.

| Profile | Scope entry | Highest risk class at least | `requests_per_second` at least | `max_requests_per_run` at least | Also |
| --- | --- | --- | --- | --- | --- |
| `web-exposure` | `host` for a name; `cidr` for an address | active | any | 3,500 | - |
| `web-known-exploited` | `host` for a name; `cidr` for an address | active | any | 2,000 | - |
| `tls-certificate` | `host` for a name; `cidr` for an address | safe | 5 | 60 for each address | - |
| `tls-full` | `host` for a name; `cidr` for an address | active | 5 | 500 for each address | - |
| `http-headers` | `url` or `host` for a name; `cidr` for an address | safe | 1 | 2 for each address | - |
| `ssh-audit` | `host` for a name; `cidr` for an address | safe | 5 | 10 for each address | - |
| `net-ports` | `cidr` covering every address, also when the target is given as a name | active | any | any; the run stops when the budget is used and is recorded as incomplete | - |
| `net-services` | `cidr` covering every address, also when the target is given as a name | active | any | 200 for each address | - |
| `net-services-scripts` | `cidr` covering every address, also when the target is given as a name | active | any | 200 for each address | - |
| `dns-email` | `host` | passive | none | none | - |
| `secrets` | `path` | passive (a directory takes no other class) | none | none | - |
| `secrets-history` | `path` | passive (a directory takes no other class) | none | none | - |
| `dependencies` | `path` | passive (a directory takes no other class) | none | none | `api.osv.dev` listed under `external_services` |
| `workflows-lint` | `path` | passive (a directory takes no other class) | none | none | - |
| `workflows-audit` | `path` | passive (a directory takes no other class) | none | none | - |

### `web-exposure`: Exposed files and misconfiguration

Asks a web host for well-known paths that should not be public (backups, configuration, version-control folders, admin panels) and checks for common misconfiguration and takeover conditions. Measured on 2026-12-30 against a local fixture, with the templates at v10.5.4: 1,148 templates and about 3,300 requests to the one host, nearly all GET; seven were POST or DELETE.

- Requests: 2 a second unless another rate is asked for; about 3,500 requests to a host.
- Option `scheme`: http or https. Default: https, or http when the target's port is 80.
- Redirects are followed on the same host and port only (-fhr). Names are looked up through a resolver that answers only for the host the guard checked.
- Coverage domains: Inventory and architecture, HTTP and browser boundaries, Domain and edge.

### `web-known-exploited`: Known exploited vulnerabilities

Checks a web host for vulnerabilities on the CISA known-exploited list by sending the request that detects each one. These are crafted requests, many of them POST: detection, not exploitation for access, and templates tagged intrusive, dos, fuzz or bruteforce are left out. Measured on 2026-12-30 against a local fixture, with the templates at v10.5.4: 394 templates and about 1,900 requests.

- Requests: 2 a second unless another rate is asked for; about 2,000 requests to a host.
- Option `scheme`: http or https. Default: https, or http when the target's port is 80.
- Coverage domains: Dependencies and registries, Hosts, containers and orchestration, Inventory and architecture.

### `tls-certificate`: TLS certificate

Reads the certificate a TLS service presents and checks its chain, host name, dates and key. Measured on 2026-12-24 against a local fixture: 32 connections in about ten seconds.

- Requests: about 60 to each address, at up to 5 a second; its speed cannot be set.
- Port 443 unless the target names another.
- Coverage domains: Domain and edge, Cryptography and secrets.

### `tls-full`: TLS full audit

Every testssl.sh check: protocols, ciphers, certificate, HTTP security headers and known TLS weaknesses. Measured on 2026-12-24 against a local fixture: 167 connections in about a minute. A server that offers more protocols and ciphers takes more.

- Requests: about 500 to each address, at up to 5 a second; its speed cannot be set.
- Port 443 unless the target names another.
- Coverage domains: Domain and edge, Cryptography and secrets, HTTP and browser boundaries.

### `http-headers`: HTTP response headers and certificate

Fetches one URL once from each address the host has and checks the security headers and cookie flags in the answer. Over HTTPS it also reports a certificate this machine cannot verify, and one that is close to its end: less than a fifth of its lifetime left, or less than thirty days where a fifth is more than that. It does not grade protocols or ciphers; tls-certificate and tls-full do. It requests only the URL it is given and follows no redirect, so it suits a scope that covers part of a site. A second request is made only when the certificate cannot be verified.

- Requests: about 2 to each address, at up to 1 a second; its speed cannot be set.
- Coverage domains: Cryptography and secrets, HTTP and browser boundaries.

### `ssh-audit`: SSH server algorithms

Connects to an SSH server, reads its banner and the algorithms it offers, and flags weak or broken ones. It does not try to log in. The connection-rate test is skipped.

- Requests: about 10 to each address, at up to 5 a second; its speed cannot be set.
- Port 22 unless the target names another.
- Coverage domains: Hosts, containers and orchestration, Cryptography and secrets.

### `net-ports`: Open TCP ports

Tries a TCP connection to 65 common service ports on each address, at the approved rate, and records which are open and the first bytes a service sends. It sends nothing itself. It stops when the request budget is used up and says how much it did not reach.

- Requests: 10 a second unless another rate is asked for; counts each connection against the budget and stops when it is used up.
- Option `ports`: Comma-separated ports and ranges to try instead of the built-in list, such as 22,80,443,8000-8100.
- Coverage domains: Inventory and architecture, Hosts, containers and orchestration, Databases and storage.

### `net-services`: Service detection

Nmap connect scan of the 100 most common ports with light version detection. The port scan is held to the approved rate and makes at most two attempts for each port; version probes then go to the ports found open and are not counted. Nmap's own report is kept as evidence for a person to read: asec does not parse it.

- Requests: 10 a second unless another rate is asked for; up to 200 probes for each address.
- Coverage domains: Inventory and architecture, Hosts, containers and orchestration.

### `net-services-scripts`: Service detection with safe scripts

As net-services, and also runs the Nmap scripts that are both in its default set and marked safe, leaving out any that contact third parties. Nmap's own report is kept as evidence for a person to read.

- Requests: 10 a second unless another rate is asked for; up to 200 probes for each address.
- Coverage domains: Inventory and architecture, Hosts, containers and orchestration.

### `dns-email`: DNS and e-mail records

Looks up a domain's public records through this machine's name servers and checks SPF, DMARC, mail servers and certificate-issuer limits (CAA). It notes whether this machine's resolver validated the answers with DNSSEC, and does not check DKIM. Nothing is sent to the domain's own systems.

- Requests: none to the target.
- Coverage domains: Domain and edge, Email and human processes.

### `secrets`: Secrets in files

Searches the files of a directory for credentials and keys. Reports where each one is, never its value.

- Requests: none to the target.
- Warns when the scanned directory holds its own settings for the tool (`.gitleaksignore`), because they can hide findings.
- Files larger than 25 MB are not searched; each one is named in a warning. Links are not followed. The .git directory is not searched, so a credential in .git/config is not found. Gitleaks' own rules pass over some kinds of file, and they are used as they are: images, fonts, PDF and Office documents, some binary formats, the lockfiles of npm, Yarn, pnpm, Deno, Pipenv, Poetry, Go and Gradle, node_modules, Python virtual environments, Go's vendor directories for well-known hosts, a few well-known JavaScript libraries and any file named gitleaks.toml. A secret in one of those is not found. A gitleaks:allow comment beside a secret does not hide it, and the project's own .gitleaks.toml is not applied: neither its exceptions nor any rule it adds. A .gitleaksignore file at the top of the directory is applied, because Gitleaks has no way to disregard it; the run warns when one is there.
- Coverage domains: Cryptography and secrets, Source control and CI/CD.

### `secrets-history`: Secrets in Git history

Searches every commit of a Git repository for credentials and keys, including ones that were later removed. Reports where each one is, never its value.

- Requests: none to the target.
- The history is read from a clean copy made with git clone --no-local, never from the directory itself: Git obeys the settings a repository carries, and some of them make it run programs. The directory must be the top of the repository and hold all of its own history; a linked worktree, a submodule, a partial clone or a repository that borrows objects from another is not read. The project's own Gitleaks settings (.gitleaks.toml, .gitleaksignore) are not applied, a gitleaks:allow comment beside a secret does not hide it, and each commit is searched as it is, whatever a replacement ref says. Besides every branch and tag, the search covers every stash and the commits that only a reflog still names because they were amended or reset away. With Git 2.36 or later on this machine it also covers what a merge commit itself changed, in a second pass for a merge of more than two branches; with an older Git a warning says that it does not. Commits that neither a ref nor a reflog names any more are not searched. Gitleaks' own rules pass over some kinds of file, and they are used as they are: images, fonts, PDF and Office documents, some binary formats, the lockfiles of npm, Yarn, pnpm, Deno, Pipenv, Poetry, Go and Gradle, node_modules, Python virtual environments, Go's vendor directories for well-known hosts, a few well-known JavaScript libraries and any file named gitleaks.toml. A secret in one of those is not found.
- Coverage domains: Cryptography and secrets, Source control and CI/CD.

### `dependencies`: Vulnerable dependencies

Reads the lockfiles in a directory and asks the OSV database which packages have known vulnerabilities. Package names, versions and ecosystems leave this machine for api.osv.dev, and the commit id of a dependency pinned to one; nothing else does.

- Requests: none to the target.
- Sends data to api.osv.dev. The engagement must list that service as approved.
- Call analysis is switched off: left on, OSV-Scanner runs the Go toolchain on the project it scans and leaves out vulnerabilities in code it believes is never called. A .gitignore in the project is not consulted, so a lockfile that it names is scanned like any other. That includes a lockfile or a bill of materials which an installed package carries with it, in a virtual environment or a vendor directory: it is reported under its own path. OSV-Scanner itself passes over JavaScript lockfiles inside node_modules. Links are not followed. A lockfile it cannot read is left out: when the run completes it is named in a warning, and when nothing else was found the run fails instead. The project's own osv-scanner.toml files are not applied, so they cannot hide a package or a vulnerability. Only the readers for lockfiles and bills of materials run. OSV-Scanner's other readers are off because of what they send: left on, one describes the C and C++ files in directories such as libs/ and vendor/ to api.osv.dev, by path and hash, to guess which library they are a copy of. A vulnerable library that was copied into the project as source is therefore not found.
- Coverage domains: Dependencies and registries.

### `workflows-lint`: GitHub Actions workflow mistakes

Checks the workflow files under .github/workflows for errors, including untrusted event text used directly in a script.

- Requests: none to the target.
- The project's own actionlint settings (.github/actionlint.yaml) are not applied, so they cannot hide a finding. A runner label that the project declares there is therefore reported as unknown: mark such a finding as a false positive. The checks that actionlint hands to other programs (shellcheck, pyflakes) are switched off.
- Coverage domains: Source control and CI/CD.

### `workflows-audit`: GitHub Actions workflow security

Audits a repository's GitHub Actions workflows and action definitions, and its Dependabot and pre-commit settings, for script injection, dangerous triggers, over-broad token permissions and unpinned actions. Works offline.

- Requests: none to the target.
- zizmor is handed the files by name, so one that .gitignore ignores is audited like any other, and a link is never followed. A file it cannot read as what its name says it is, is named in a warning and not audited. The project's own zizmor settings (zizmor.yml) and its zizmor: ignore comments are not applied, so neither can hide a finding; a stricter rule that the project sets for itself is not applied either.
- Coverage domains: Source control and CI/CD.

## What the profiles cover, and what they do not

The coverage catalogue ([COVERAGE.md](COVERAGE.md)) has 29 domains. The profiles above
inform part of 9 of them. No profile completes a domain: a clean run says only that the
things that profile looks for were not found.

The other 20 have no profile. The ZAP workflows and PentAGI, which `asec` does not run,
reach into some of them on a staging copy ([DYNAMIC-TESTING.md](DYNAMIC-TESTING.md)). The rest
need the review that a person, or an assistant following the skill, does by hand.

| Domain | Profiles that inform part of it |
| --- | --- |
| Inventory and architecture | `web-exposure`, `web-known-exploited`, `net-ports`, `net-services`, `net-services-scripts` |
| Domain and edge | `web-exposure`, `tls-certificate`, `tls-full`, `dns-email` |
| Identity lifecycle | no profile |
| Federation and sessions | no profile |
| Authorization and tenancy | no profile |
| Input and interpreters | no profile |
| HTTP and browser boundaries | `web-exposure`, `tls-full`, `http-headers` |
| Protocol and intermediary behaviour | no profile |
| APIs | no profile |
| Files and parsers | no profile |
| Outbound connectivity | no profile |
| Business logic | no profile |
| Concurrency and integrity | no profile |
| Cryptography and secrets | `tls-certificate`, `tls-full`, `http-headers`, `ssh-audit`, `secrets`, `secrets-history` |
| Data and privacy | no profile |
| Databases and storage | `net-ports` |
| Dependencies and registries | `web-known-exploited`, `dependencies` |
| Source control and CI/CD | `secrets`, `secrets-history`, `workflows-lint`, `workflows-audit` |
| Cloud and infrastructure | no profile |
| Hosts, containers and orchestration | `web-known-exploited`, `ssh-audit`, `net-ports`, `net-services`, `net-services-scripts` |
| Serverless, edge and queues | no profile |
| AI, agents and retrieval | no profile |
| Integrations and vendors | no profile |
| Email and human processes | `dns-email` |
| Availability and cost abuse | no profile |
| Detection and response | no profile |
| Recovery and continuity | no profile |
| Governance and physical dependencies | no profile |
| Other surfaces discovered | no profile |

## Candidates

Noticed, not adopted. A candidate has no profile, so `asec` cannot run it. Each needs the
steps in [TOOL-INTAKE.md](TOOL-INTAKE.md) before it can be used.

| Tool | What it would add | What is known about its network use |
| --- | --- | --- |
| [naabu](https://github.com/projectdiscovery/naabu) (`naabu`) | Fast port scanner. Listed as an alternative for port discovery on large ranges. | Not yet reviewed. |
| [Semgrep](https://github.com/semgrep/semgrep) (`semgrep`) | Static analysis of source code with community rules, to complement the /security-review pass. | Not yet reviewed. It can fetch rules and report metrics unless told not to. |
| [Trivy](https://github.com/aquasecurity/trivy) (`trivy`) | Scans container images, file systems and infrastructure-as-code for vulnerabilities and misconfiguration. | Not yet reviewed. It downloads vulnerability databases. |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) (`trufflehog`) | Finds credentials and can check whether they still work. Listed for comparison with Gitleaks. | Not yet reviewed. Verification contacts the services the credentials belong to. |
| [Checkov](https://github.com/bridgecrewio/checkov) (`checkov`) | Checks Terraform, CloudFormation, Kubernetes and other infrastructure-as-code for insecure settings. | Not yet reviewed. |
| [Lynis](https://github.com/CISOfy/lynis) (`lynis`) | Audits the hardening of a Unix host from the inside. | Not yet reviewed. |
