# Contributing

This repository is public. The tools in it run against real systems, some of
them a client's. A change is judged first by whether it keeps a test inside
what its owner allowed, and second by whether it says truthfully what was and
was not checked.

## Before anything else

- **No real targets or findings.** Nothing that names a client, a real host,
  a real address, a credential or a finding goes into a file, a test, an
  issue, a pull request or a commit message. Examples use the names and
  addresses reserved for documentation: `example.com`, names ending in
  `.test`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and
  `2001:db8::/32`.
- **Tests touch this machine only**, and so do the detector checks, with the
  one exception their command prints: the dependency scanner's check sends
  the names of the public packages in its fixtures to api.osv.dev. A fixture
  listens on `127.0.0.1`. A change that makes a test or a check reach any
  other host is not accepted.
- **Claude Code's built-in `/security-review` prompt is proprietary.** Only
  its hash is stored here. Never paste its text.
- **A weakness in this repository** is reported privately: see SECURITY.md.

## Setting up

Python 3.11 or newer is all the toolkit needs. There is nothing to install.

    python3 -m unittest discover -s tests -t .
    python3 scripts/upstream_sync.py verify
    shellcheck scripts/*.sh
    ruff check .

These are what the workflow `validate.yml` runs on every pull request: the
first three on Python 3.11, 3.12, 3.13 and 3.14, and `ruff` once, with the
settings in `ruff.toml`. CI installs the release of `ruff` named in
`.github/requirements-lint.txt` and checks each file against the hashes
listed there, so a newer release cannot change what passes. To move to a
newer one, change the version there, replace the hashes with the `sha256` of
each file that PyPI lists for that release, and run `ruff check .` with it.

The detector checks need the real tools, which are installed outside the
repository:

    scripts/asec tools install
    scripts/asec tools check

Run them after any change to `tools/registry.json`, `asec/gate.py`,
`asec/runner.py`, `asec/parsers.py`, `asec/detectors.py` or `asec/lab.py`,
and say in the pull request how many passed, failed and were blocked. The
workflow `tool-checks.yml` does the same on a clean machine for a pull
request that touches `asec/`, `tools/` or `scripts/asec`, and once a week.

## What a change needs

| Change | Also needed |
| --- | --- |
| Code in `asec/` | A test that fails without the change. For a rule that refuses something, a test of the refusal and of the nearest allowed case. |
| A new tool, profile or pin | The steps in TOOL-INTAKE.md, in order. A detector check with a control that fails when the tool stops detecting. |
| `tools/registry.json` | Keep its hand-made layout: edit the text, do not rewrite the file from a program. Then `scripts/asec tools doc --write`, because TOOLS.md is generated from it and a test compares the two. |
| A guide | `tests/test_docs.py` checks that every guide it names exists, that links resolve, and that every `scripts/asec` command shown is one the program accepts. Figures in a guide are measured, not remembered: say where a number came from. |
| A workflow | Actions pinned to a full commit; `permissions` as narrow as the job allows; no step that runs code from a pull request with a token that can write. |
| The vendored `/security-review` copy | Only through the procedure under "Upstream tracking" in SECURITY-REVIEW.md. |

## Rules a change must not weaken

These are the reason the toolkit can be pointed at a client's network. A
change that loosens one needs the repository owner's explicit decision, and
is not made in passing as part of something else.

- Nothing runs without an active engagement, and the scope guard's checks
  (ENGAGEMENTS.md, "What the scope guard checks") all pass before a tool
  starts.
- The list under "What no engagement can allow" stays off whatever a file
  says: denial of service, destructive actions, evasion, social engineering,
  attack-class testing of production.
- A profile's command is fixed in the registry. A person chooses the profile
  and the target; nothing a person or a target supplies becomes an option.
- The intake gate's refused options stay refused, and a project being
  scanned cannot quiet a scan (CODE-SCANNING.md).
- Activating an engagement, changing a scope and removing a stop stay off the
  dashboard.
- Text from a target, a tool or a repository is data: cut to length, stripped
  of control characters and escaped before it is shown, and never followed.
- Nmap's output is kept and not parsed, for the licence reason in TOOLS.md.
- A run that was cut short, refused, blocked or unreadable is never recorded
  as clean.

## Pull requests

Say what changed and why, what you ran to check it with the real counts, and
what you could not check. If the change corrects something an earlier commit
got wrong, say so plainly: which commit, what it claimed, and what is true.
CHANGELOG.md gets a line for anything a user of the toolkit would notice.
