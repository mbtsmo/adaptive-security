# Helper scripts

Four small scripts turn rules in this programme into recorded results. They
need Python 3.9 or newer and nothing else, read files only unless noted, and
send nothing anywhere. On a host without a shell, apply the same rules by hand
and record the same fields. A result that could not be produced is a gap, never
a pass.

| Script | Use it | Exit codes |
| --- | --- | --- |
| `scripts/check_agent_config.py` | Daily, and when agent files change | 0 clean, 1 findings, 2 usage error |
| `scripts/sbom.py` | When a lockfile changes; when a package is reported bad | see below |
| `scripts/check_accepted_risks.py` | Every run, before counting open findings | 0 valid, 1 expired entries, 2 invalid |
| `scripts/verify_fix.py` | Before and after every fix | 0 expected result, 1 otherwise |

## Agent configuration check

    python3 scripts/check_agent_config.py <repository> [--fail-on high] [--json]

AI coding agents obey files in the repository, so those files are attack
surface. The check reads instruction files (CLAUDE.md, AGENTS.md, SKILL.md,
`.claude/`, Cursor and Copilot rules) and agent configuration (`.mcp.json`,
`.claude/settings*.json`, plugin manifests and hooks) and reports:

- invisible or direction-changing characters in instructions;
- credential-looking values, and literal tokens in MCP `env` or `headers`
  (values are never printed);
- settings that remove the permission prompt (`bypassPermissions`, an allow
  rule for any shell command, auto-approval of every project MCP server);
- every hook command, rated high when it reaches the network;
- MCP servers started with `npx`, `uvx` or similar without an exact version,
  and servers reached over plain http;
- any agent file it could not read or parse.

Record the files checked and each finding in the AI, agents and retrieval
domain of COVERAGE.md. Findings are leads: confirm each by reading the file. A
hook or a broad permission can be intended; record who approved it. Zero agent
files is a valid result and is recorded as such.

## Component inventory (SBOM)

    python3 scripts/sbom.py generate <repository> -o security/sbom/<name>.cdx.json
    python3 scripts/sbom.py find <package>[@version] <inventory file or folder>...

`generate` writes a CycloneDX 1.6 inventory of every package in an npm
`package-lock.json`, with versions, hashes, runtime or development scope and
any non-registry source. The output depends only on the lockfile, so commit it
and regenerate when the lockfile changes; Git history then shows what was
installed when.

`find` answers "do we use this package anywhere" across every stored inventory
in seconds. Exit 0 means absent from all of them, 1 means present, 2 means an
inventory could not be read. On a hit for a malicious package, follow the
incident runbook: treat every machine and pipeline that installed it as
compromised.

Limits to record as gaps: only npm lockfiles are read; other lockfiles,
vendored code, container images and system packages are not covered; an
inventory describes the lockfile, which can differ from the deployed artifact.

## Accepted risks that expire

    python3 scripts/check_accepted_risks.py [--ref origin/main] [--json]

A finding the owner decides to live with goes in `security/accepted-risks.json`
in the target repository (start from `references/templates/accepted-risks.json`):

    {"schema": 1, "risks": [
      {"finding": "L3", "summary": "No rate limit on /health",
       "reason": "Internal only until the March release", "approver": "Owner name",
       "created": "2026-12-01", "expires": "2027-02-15"}]}

- Every field is required. Only the owner, or someone the owner named, approves.
- An acceptance lasts at most 90 days from `created`. After `expires` the
  finding is open again and is reported as newly overdue until renewed.
- One invalid entry invalidates the file: nothing is accepted.
- A change under review cannot accept its own findings. When reviewing a branch
  or pull request, read the file from the base branch with `--ref`.
- Accepted findings stay in the register and the report, listed apart from open
  ones with their reason and expiry. Acceptance never changes severity.

## Recorded fix checks

    python3 scripts/verify_fix.py --finding <ID> --expect '<run proof>' --phase before -- <test command>
    python3 scripts/verify_fix.py --finding <ID> --expect '<run proof>' -o <record.json> -- <test command>

"Fixed" is a recorded result, not a statement. The script runs the test
command and writes a record with the status, command, exit code, commit,
whether uncommitted changes were present, duration and a redacted log tail.

| Status | Meaning |
| --- | --- |
| pass | Exited 0 and the output matched `--expect` |
| fail | Exited non-zero; or exited 0 without matching `--expect` (reason `check-did-not-run`) |
| not-run | The command could not be started |
| error | It did not finish in time |

`--expect` is text only a real run prints, such as the test runner's own
"1 passed" line, so a test that was skipped or never collected cannot pass. A
fix is verified when the same command has a `before` record that failed on the
unfixed code and an `after` record that passed on the fixed code. Anything else
is "not verified", with the status as the reason. A verified fix on a branch is
"fixed, pending merge"; it becomes fixed when the change is merged, and closed
only under the completion contract in RECORDS.md. The command runs with your
permissions: use it inside the isolation the programme already requires.

## Provenance

The agent configuration check, expiring acceptances and recorded fix results
were prompted by the public documentation of 0security (Apache-2.0), reviewed
on 2026-12-24. The scripts and text here are independently written; none of
its code or text is included.

## Acceptance cases

- An agent file is not valid JSON: the check fails; it is not skipped.
- A hook downloads and runs a script: rated high until the owner approves it.
- A package is reported malicious and one inventory is unreadable: the answer
  is "unknown" for that site, not "not affected".
- An acceptance passes its expiry date: the finding is open and overdue again.
- A pull request adds an acceptance for its own finding: it does not count
  until merged to the base branch by the owner.
- A test run exits 0 but ran no tests: the fix is not verified.
- A fix passes its test on a branch that is never merged: the finding stays
  open as "fixed, pending merge".
