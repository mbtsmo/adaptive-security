# Configuration and evidence templates

Copy/adapt these into the target project when establishing the programme. Do not
embed credentials or site-specific infrastructure IDs into the reusable skill.

## Programme configuration

- Owned targets and excluded third parties:
- Approved live source/artifact identity; staging isolation evidence:
- Authorized local changes, staging actions and production release boundaries:
- Timezone and scheduler/run time; host execution prerequisites:
- Daily/weekly/monthly/quarterly/annual cadence and last successful completion:
- Non-disruptive production request bounds and stop conditions:
- Available tools; unavailable capabilities and exact dependent blockers:
- Local protected backup root, encryption/recovery method and retention:
- Database/object coverage; restore procedure and excluded resources:
- Required release gates and rollback authorization:
- Evidence/Git paths, repository ownership and notification preferences:
- Last source refresh and next prioritized coverage improvement:
- Upstream /security-review sync health and last reviewed versions:
- Where `asec` is used: the private workspace's location and who can read it;
  the engagement IDs with their validity dates; the tools directory:
- Each machine or session that scans: date and result of its last
  `asec tools check` (passed, failed, blocked for each tool):
- Outside services approved to receive data, and what each receives:
- Accepted-risks file path and who may approve an acceptance:
- Component inventory path and the lockfiles it does not cover:

## Run record

- UTC run ID, local reporting time, trigger, start/final commit IDs in runner state.
- Status: in progress / complete within stated scope / partial / failed / blocked.
- Tested commit/artifact hash and initial dirty/staged work; preserve unrelated work.
- /security-review pass: variant (Claude Code version or vendored commit), base,
  diff range, report reference and retained lower-confidence leads.
- Each check: cadence layer, exact scope, tool/source version, retrieved timestamp,
  actual result, sanitized evidence reference, and coverage limitation.
- `asec` runs: the engagement ID and run ID of each, its status and its
  warnings. The run record already holds the guard's decision, the tool and
  pin, each command with its exit code and the hash of each evidence file, so
  refer to it by ID and do not copy it. For a scan of code it names the
  commit that was checked out when the run began; add whether files had been
  changed since that commit, which it cannot tell, and the commit itself
  where the record has none (a subdirectory, a linked worktree, an export
  without history). A refused,
  blocked, stopped, incomplete or failed run is recorded as that, never as a
  pass. `asec` keeps no record of a blocked run (a tool that is missing or
  changed, or another run in progress), so write that one down here.
- Workflows and tools `asec` does not run (ZAP, PentAGI): the target, the
  workflow or flow, the action and image pins from TOOLS.md, where the report
  is kept and any stop condition met.
- Threats: identifiers, package/version or component, exposure by environment,
  confidence/severity, first seen, deadline, verification and remaining work.
- Agent configuration check: files checked, findings and who approved each
  intended hook or broad permission (HELPERS.md).
- Component inventory: path, lockfile hash, and whether it was regenerated.
- Accepted risks: active entries with expiry, and any that expired this run.
- Backup BEFORE changes: location, scope, hashes, restore evidence and exclusions.
- Changes: explicit paths/resources, why, regression before/after and gate results.
- Fix checks: for each fix, the before and after records (status, command, exit
  code, commit); a fix without both is recorded as not verified, with the reason.
- Local/staged/deployed identities; rollback if any and post-action verification.
- Catalogue improvement actually completed, unchanged tests, gaps and next priority.
- Source/feed failures, skipped checks, independent work completed and blockers.
- Next due layers based on successful completion, not an attempted partial run.
- Notification decision and reason; healthy quiet runs still receive Git commits.

Append a concise changelog entry for every execution. Use explicit owned paths
when committing. If no Git repository exists, prepare records locally and ask for
only the missing repository decision; do not invent remote access or claim commits.

## Engagement records

`asec` keeps these itself, in the private workspace (TOOLKIT.md lists the
files). They name systems and what was found on them, so none of it goes into
a public repository, an issue or a commit message.

| Record | Kept in | Note |
| --- | --- | --- |
| The engagement: who authorized what, where, when and how hard | `engagements/<id>/engagement.json` | Changing the scope ends the activation; a named person activates it again. |
| The signed authorization | `engagements/<id>/authorization/` | Left out of Git by the workspace's `.gitignore`. The engagement records the file's hash, and a run is refused if the file no longer matches. |
| The audit log | `engagements/<id>/audit.jsonl` | Send the hash that `audit verify` prints to the client with each report, and keep a copy where the workspace's users cannot change it. |
| Runs | `engagements/<id>/runs/` | One file for each run that started. A refusal has no run file: the guard's decision and its reasons are in the audit log. |
| Findings and every decision about them | `engagements/<id>/findings.json` | Each change carries who made it, when and why. |
| Raw tool output | `evidence/<id>/<run>/` | Can hold credentials and personal data. Back it up to protected storage, not to a code host; delete it when the authorization says to. |
| Reports | `reports/<id>/` | As private as the workspace. |

When an engagement ends, record the date, the reason, the head hash of the
audit log, what was done with the evidence and that any access granted for
the test was removed (ENGAGEMENTS.md, "Ending an engagement").

## Threat-to-test register

| Threat/source/date | Component and affected versions | Applicability/exposure | Test ID/environment | Evidence/result | Gap/next action/priority | Status/deadline |
| --- | --- | --- | --- | --- | --- | --- |

## Completion contract

Maintain separate truth for discovered, reproduced, fixed locally, verified,
fixed pending merge, staged, deployed and closed. Verified means a recorded
check failed before the fix and passed after it (HELPERS.md); a fix on an
unmerged branch is pending, not fixed. A finding is closed only after
verification in the relevant authorized target; a deployment blocker leaves the
live finding open. An accepted risk is not closed: it is open with an expiry.
`asec` holds the same line for what its tools report: a report is a `lead`
until a person confirms it, `fixed` is the owner's word, and `verified` is
refused until a completed run of the same profile against the same target no
longer reports the finding. A dismissal (`false-positive`, `accepted`) needs a
written reason; an acceptance also needs its entry, approver and expiry in the
accepted-risks file (HELPERS.md).
Keep raw sensitive evidence and backups outside Git with protected access.
