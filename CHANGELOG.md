# Changelog

What changed for someone who uses the skill or the toolkit. The newest entry
is first. `asec --version` gives the toolkit's version.

## Unreleased

### Added

- **`asec`, version 0.1.0** (TOOLKIT.md): a toolkit that runs pinned security
  tools against targets inside an authorized scope and refuses everything
  else. It needs Python 3.11 or newer and has been tested on Linux only.
  - Engagements (ENGAGEMENTS.md): a record of who allowed what, where, when
    and how hard, for your own systems or a client's. A scope guard checks
    every run against it, and an audit log chained by hash records every
    decision. An emergency stop needs nothing but a file.
  - Fifteen profiles. Networks (NETWORK-TESTING.md): `net-ports`,
    `net-services`, `net-services-scripts`, `ssh-audit`, `dns-email`.
    Websites (DYNAMIC-TESTING.md): `http-headers`, `tls-certificate`,
    `tls-full`, `web-exposure`, `web-known-exploited`. Code
    (CODE-SCANNING.md): `secrets`, `secrets-history`, `dependencies`,
    `workflows-lint`, `workflows-audit`.
  - `http-headers` fits a new engagement's limits and, over HTTPS, reports a
    certificate that cannot be verified or is close to its end, so a daily
    run gives warning of an expiry.
  - A scan of code records the commit that was checked out, read from the
    repository's files without running Git.
  - CI lints the Python with a release of `ruff` pinned by version and by
    hash.
  - Findings that keep their history across runs, with a recorded decision
    for each, and reports in Markdown or as one HTML page that list what was
    not checked beside what was.
  - A local dashboard, `asec gui`, on `127.0.0.1` with a key for each
    session.
- **A registry of tools** (`tools/registry.json`, shown in TOOLS.md): each
  adopted tool with its exact pin, licence, fixed command and what it sends
  where. `asec tools install` checks each tool against its pin, and
  `asec tools check` proves on local fixtures that each one still detects
  what it should.
- **A path for adopting new tools** (TOOL-INTAKE.md), six candidates noted
  for review, and a weekly workflow that opens an issue when a pinned tool
  has a newer release. It changes no file.
- **A weekly update of the pins** (`pin-updates.yml`, "Updating pins" in
  DYNAMIC-TESTING.md): a newer release of the same major version is applied
  on a clean runner, the tools are installed at the updated pins and their
  detector checks run, and the result is proposed as one pull request. A new
  major version, a release tag that moved and a pin marked manual are listed
  in an issue. The job that can open the pull request asks no upstream and
  runs none of the new releases.
- `asec tools outdated` takes tool names, and `--except` to leave tools out.
- The detector check fails when `web-exposure` or `web-known-exploited` sends
  more requests than its profile states, so a template update that changes
  what a profile sends is noticed before it is merged.
- **Four helper scripts** (HELPERS.md), with no dependencies and for Python
  3.9 or newer: `check_agent_config.py`, `sbom.py`,
  `check_accepted_risks.py` and `verify_fix.py`.
- **A workflow that proves the tools on a clean machine** (`tool-checks.yml`):
  it installs every adopted tool at its pin as an ordinary user and runs the
  detector checks, for each pull request that touches the toolkit and once a
  week.
- SECURITY.md, CONTRIBUTING.md, a pull-request template and this file.
- Tests for all of the above, including tests that hold the guides to the
  program: every command a guide shows is one `asec` accepts, and the first
  run in TOOLKIT.md is typed out as written and compared with what `asec`
  prints.

### Changed

- SKILL.md covers networks, code and client engagements, and states what an
  assistant may not do with the toolkit on its own judgment: activate an
  engagement, widen a scope, remove a stop, or get round a refusal.
- Nuclei and testssl.sh now run through `asec`, inside an engagement.
  `scripts/install_dynamic_tools.sh` and `scripts/check_dynamic_detectors.sh`
  still work and call `asec tools install` and `asec tools check`.
- OPERATIONS.md gives the profiles for each interval and says which of them
  fit a new engagement's limits. RECORDS.md, PORTABILITY.md and
  RUNNER-ASSURANCE.md cover the toolkit.
- The validation workflow runs once for each change, with a read-only token,
  on Python 3.11, 3.12, 3.13 and 3.14, and checks the shell scripts. It runs
  the helper scripts' tests on Python 3.9 as well.
- Each pin is written down once. A tool's pin is in `tools/registry.json`;
  `references/pins.json` names the tools the weekly update looks after and
  holds only the pins that are not tools. `scripts/update_pins.py` writes a
  tool's new pin into the registry, fetches the hash of a Go module from the
  Go checksum database and regenerates TOOLS.md.
- The Nuclei templates are pinned at v10.5.4. Measured against a local
  fixture, `web-exposure` now runs 1,148 templates and sends about 3,300
  requests, and `web-known-exploited` 394 templates and about 1,900.
- The scanner self-test workflow is gone: `tool-checks.yml` installs every
  adopted tool and runs the same checks and more.

### Fixed

- The daily upstream sync no longer proposes the same declined or unreviewed
  update again every day. It compares the tracked hashes, not a lock file
  that carries the date.
- The sync job that reads upstream content no longer holds a token that can
  write; a second job checks the proposal before pushing it.
- `upstream_sync.py --apply` changes all of its files or none.
- An upstream diff can no longer break out of its code block in a pull
  request's description.
