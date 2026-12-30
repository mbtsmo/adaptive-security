# Scanning code

How to search a directory of code for secrets, for dependencies with
published vulnerabilities and for unsafe GitHub Actions workflows, using the
five code profiles `asec` has. It applies to your own software and to a
client's, once an engagement covers the directory (ENGAGEMENTS.md).

## What this is, and what it is not

| Profile | Tool | Looks for |
| --- | --- | --- |
| `secrets` | Gitleaks | Credentials and keys in the files as they are now. |
| `secrets-history` | Gitleaks | Credentials and keys in every commit, including ones that were removed later. |
| `dependencies` | OSV-Scanner | Packages in lockfiles whose version has a published vulnerability. |
| `workflows-lint` | actionlint | Mistakes in GitHub Actions workflows, including untrusted event text used in a script. |
| `workflows-audit` | zizmor | Security weaknesses in workflows: script injection, dangerous triggers, broad token permissions, unpinned actions. |

All five are in the `passive` class. They read files on this machine and send
nothing to any system of the owner's. One of them, `dependencies`, asks a
public database about package names; what it sends is set out below.

None of them reads the code for flaws of its own making: injection, broken
access control, unsafe handling of files or of trust. That is the review in
SECURITY-REVIEW.md and the work of a person. Do not describe the output of
these profiles as a code review or as static analysis of the application.
Describe it as what it is: a search for secrets, a check of dependencies
against published advisories and a check of the pipeline's definitions, with
the list of what was not checked that the report prints.

## Before scanning

**Get the code onto this machine by a route the owner agreed.** `asec` does
not fetch code. A person clones or copies it, with their own access, into a
directory that the engagement then names. For the history scan make a full
clone: `git clone URL`, without `--depth` and without `--filter`. An export
or an archive of the files has no history to search.

**Treat the directory as untrusted input.** Code can come from anyone, and a
repository can carry settings that make Git or a build tool run programs.
`asec` builds nothing, installs nothing and runs nothing from the directory.
It does not follow a link that leads out of it, and it never points Git at
the repository's own settings (see `secrets-history` below). Each tool starts
with a bare environment and a throwaway home directory, so none of your
tokens, keys or settings reach it; the dependency scan alone is also given
this machine's proxy settings, which it needs to reach its service. None of
this says that it is safe to build the project, or to open it in an editor
that runs a project's tasks: that is a separate decision, best taken on a
machine that holds no credentials.

**Agree what happens when a secret is found, before looking.** A working
credential in a repository is an incident for its owner, not a line in a
report three weeks later. Put the person to tell, and how to reach them, in
the engagement's `contacts`, and agree how fast they are told. The steps are
under "When a secret is found".

**Decide about the dependency lookup.** `dependencies` asks `api.osv.dev`,
a public service run by Google, about each package it finds. Tell the owner
exactly what that sends:

- the name, version and ecosystem (npm, PyPI, Maven and so on) of every
  package in a lockfile or bill of materials. The owner's private packages
  are sent by name like any other;
- for a dependency that a lockfile pins to a commit of a Git repository, the
  id of that commit in place of the name (seen with npm, Yarn and pnpm
  lockfiles);
- then a request for each advisory the service named, by its id.

It sends no code, no file name or path, and no address of a repository or a
package registry, with one exception that follows from the above: the name
of a Go module is the address it is fetched from, so a private Go module's
name gives that address away. The detector check records every request with
a stand-in for the service, and fails if any holds more than this.

It is a disclosure of what the owner builds with to a third party, so the
engagement has to approve it by listing the service, or the profile is
refused:

    "external_services": ["api.osv.dev"]

## Scope

Code is scoped by directory:

    {"id": "app-code", "type": "path", "value": "/srv/review/example-app"}

The value is the full path of a directory on this machine. A `path` entry
takes only `passive` profiles, and has no environment or risk class. A
target may be that directory or one inside it; links are resolved first, so
a link that leads elsewhere is judged by where it leads.

`secrets-history` needs the top directory of the repository, the one that
holds `.git`. Given a directory inside a repository, it reports that there
is no history there (`not-applicable`).

## The order of work

    scripts/asec run ID secrets          /srv/review/example-app
    scripts/asec run ID secrets-history  /srv/review/example-app
    scripts/asec run ID dependencies     /srv/review/example-app
    scripts/asec run ID workflows-lint   /srv/review/example-app
    scripts/asec run ID workflows-audit  /srv/review/example-app
    scripts/asec findings list ID

1. **Secrets first**, files and then history, because a live credential
   cannot wait for the rest. A secret that was committed and later deleted is
   found only by the history scan:

       COMPLETED  run 20261224T064605Z-secrets-history-cf0d
         evidence     .../evidence/app/20261224T064605Z-secrets-history-cf0d (6 files)
         new findings (2):
           F-0abda4a145ea  high  lead  Secret in deploy.sh: Discovered a potential authorization token ...
           F-208a5589dffa  high  lead  Secret in deploy.sh: Uncovered a GitHub Personal Access Token ...

       scripts/asec findings show ID F-208a5589dffa      # deploy.sh:1 (commit f4b22eae9dc6)

   One token can match two patterns, as here; decide both findings. The
   report and the evidence hold where each secret is, never its value.

2. **Dependencies.** Each finding names the lockfile, the package and its
   version, and links to the advisory. It says that the version is listed
   as vulnerable, not that the project can be attacked through it: whether
   the vulnerable part is used, and reachable, is for a person to decide.

3. **Workflows**, with both profiles. They overlap on script injection and
   differ on the rest.

4. **Decide and record.** Each lead is confirmed, marked a false positive or
   accepted by the owner with a reason (`scripts/asec findings set`). The
   decision is kept across runs, so a lead is argued about once.

Repeat after changes, and on the cadence in OPERATIONS.md. A finding is
verified as fixed only by a completed run of the same profile against the
same directory that no longer reports it.

A run that had nothing to look at ends as `not-applicable`: no lockfile, no
workflow files, no repository. That is a gap in the report, not a clean
result. A run that completed with a warning has left something out, and the
warning says what.

## What each profile reads

### `secrets`

- The files in the directory as they are on disk. Files that `.gitignore`
  names and files whose names begin with a dot, such as `.env`, are read
  like any other.
- Not the kinds of file that Gitleaks' own rules pass over, which are used
  as they are: images, fonts, PDF and Office documents, some binary formats,
  the lockfiles of npm, Yarn, pnpm, Deno, Pipenv, Poetry, Go and Gradle,
  `node_modules`, Python virtual environments, Go's `vendor` directories for
  well-known hosts, a few well-known JavaScript libraries, and any file
  named `gitleaks.toml`. A secret in one of those is not found, by this
  profile or by the history scan. The case that matters most is a registry
  password written into an address in a lockfile: look through the
  lockfiles yourself for an address of the form `https://NAME:PASSWORD@`.
- Not the `.git` directory. A credential in `.git/config`, where a remote's
  address can hold a token, is found by neither secret profile. Read that
  file yourself.
- Not files larger than 25 MB (each is named in a warning), not the inside
  of archives such as zip files, and nothing through a link.
- It matches patterns: the known shapes of tokens and keys, and assignments
  that look like credentials. A password that looks like an ordinary word is
  not found. A match is not tested against the service it belongs to, so
  the scan cannot say whether a credential still works. Treat each one as
  working until the owner says it is not.
- The time limit is 30 minutes.

### `secrets-history`

Git obeys the settings a repository carries in its `.git` directory, and
some of them make it run programs. So the scan never runs Git, or a tool
that runs Git, on the directory it is given. It first makes a clean copy the
way Git's own documentation prescribes for a repository that is not trusted
(the SECURITY section of <https://git-scm.com/docs/git>): commits and refs
are copied, settings and hooks are left behind. Gitleaks then reads the copy,
which is deleted when the run ends. The copy needs free disk space for the
whole history.

The search covers:

- every commit that a branch, a tag or any other ref leads to;
- every stash, and the commits that only a reflog still names because they
  were amended, reset away or checked out in a linked worktree. Git does not
  keep those for ever: by default it drops such a reflog entry after 30
  days, and the commit can go at a later clean-up;
- what a merge commit itself changed, such as a secret typed while settling
  a conflict. This needs Git 2.36 or later on this machine; with an older
  Git a warning says that those changes were not searched;
- each commit as it is, whatever a replacement ref says.

It does not cover:

- commits that this clone does not hold. A branch that was force-pushed
  away may still be held by the code host, by a fork or by another clone,
  where this scan cannot see it. Commits that Git has already pruned are
  gone here too;
- more than the newest 5,000 commits that only a reflog names; a warning
  says when there were more;
- the history from before the cut-off of a shallow clone; a warning says so.

It refuses, with the reason, a directory whose history is not all its own:
a linked worktree, a submodule, a partial clone, a repository that borrows
objects from another, one with a grafts file, and one that another user
owns. Scan a full clone that you own instead.

A secret that entered in a merge can be reported under the file's name with
`b/` in front; the finding says how to read it. A change that was staged
when a stash was made with `-u` can be reported twice, once for each of the
two commits Git keeps it in.

The time limit is 60 minutes. That is room for a very large history: the two
passes over a public repository of about 6,700 commits took 3 seconds on the
machine this was built on.

### `dependencies`

- Lockfiles and bills of materials (SBOM files) anywhere in the directory.
  OSV-Scanner's own list of the file names it reads is at
  <https://google.github.io/osv-scanner/supported-languages-and-lockfiles/>.
- A `.gitignore` is not consulted, so a lockfile it names is scanned like
  any other. That includes one that an installed package carries with it, in
  a virtual environment or a `vendor` directory: it is reported under its own
  path, and is usually a lead about that package and not about the project.
  OSV-Scanner itself passes over JavaScript lockfiles inside `node_modules`.
- For a manifest that is not a lockfile, such as `pom.xml`, only the packages
  the file itself lists are checked. Working out the indirect ones would mean
  asking package registries, and that is switched off. A lockfile lists both,
  so a project without one is checked in part at most.
- A lockfile it cannot read is named in a warning, or fails the run when
  nothing else was found.
- A library that was copied into the project as source is not found.
  OSV-Scanner can guess at those by sending the paths and hashes of C and
  C++ files to its service. That is switched off, because it sends more than
  an engagement approves.
- A package that OSV has no record of is reported as having no
  vulnerability, because nothing is known about it. That is the case for the
  owner's private packages and for a dependency taken from a branch of a Git
  repository.
- Not container images. The packages of an operating system are read only
  from an Alpine or Debian package database that lies in the directory at
  its usual path.
- The severity is the highest score OSV gives the advisory. Where it gives
  none, the finding is listed as medium until a person rates it.
- The time limit is 15 minutes.

### `workflows-lint` and `workflows-audit`

- `workflows-lint` reads `.github/workflows/*.yml` and `*.yaml`.
  `workflows-audit` reads those, `.github/dependabot.yml`, every
  `action.yml` in the directory (each also as `.yaml`), and
  `.pre-commit-config.yaml` and `.pre-commit-hooks.yaml`. Files are handed
  over by name, so `.gitignore` plays no part, and a link is not followed.
- Both work offline. zizmor's audits that need to ask GitHub, for example
  whether an action has a known vulnerability, do not run.
- actionlint can hand the scripts inside a workflow to shellcheck and
  pyflakes. That is off: no other program is run on a project's files.
- actionlint's findings are rated high where untrusted input reaches a
  script and low otherwise. zizmor's carry its own rating.
- Only GitHub Actions. Pipelines for GitLab CI, Jenkins, Azure Pipelines and
  others are not read.
- The time limit is 5 minutes each. Of more than 2,000 matching files, the
  first 2,000 are checked and a warning says so.

## A project cannot quiet a scan

Each of these tools lets a project tell it what to leave out. A project that
is being assessed does not get to decide what the assessment reports, so
every such switch is turned off, and the detector checks prove it with the
real tools:

| What a project can put in its files | What happens here |
| --- | --- |
| A `gitleaks:allow` comment beside a secret | Disregarded: the secret is reported. |
| `.gitleaks.toml` with exceptions or rules of its own | Not applied. |
| `zizmor: ignore[...]` comments, and `zizmor.yml` | Not applied. A stricter rule the project sets for itself is not applied either. |
| `osv-scanner.toml` that ignores a package or an advisory | Not applied. |
| `.github/actionlint.yaml` | Not applied. A runner label the project declares there is reported as unknown, at low severity. |
| A lockfile named in `.gitignore` | Scanned. |
| `.gitleaksignore` at the top of the directory | **Applied** in a scan of files, because Gitleaks cannot be told to disregard it. The run carries a warning. Read the file, and treat what it lists as not checked. The history scan does not apply it. |

The price is that findings a team had already dismissed in its own files
come back as leads. Decide each one once, here:

    scripts/asec findings set ID FINDING false-positive --note "Example key from the vendor's documentation."

## When a secret is found

1. **Tell the owner's contact now**, by the channel agreed. Name the file,
   the commit and the kind of credential. Never copy the value into a
   message, a ticket or a report; the owner can read it at the place named.
2. **The credential is revoked or replaced first.** Deleting it from the
   file, or from history, does not make it safe again: it may have been
   copied by anyone who could read the repository. GitHub's guidance says
   the same and describes the rest:
   <https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository>
3. **The owner checks whether it was used**, in the logs of the service it
   opens, from the date of the commit.
4. **Rewriting history is the owner's decision.** It disturbs every clone,
   and on a code host the old commits can stay reachable by their ids, in
   forks and through pull requests.
5. **Record what was done.** Mark the finding `confirmed`. Once the owner
   says the credential is revoked, a secret that was only in the files and
   has been removed can go to `fixed`, and to `verified` after the next
   completed scan. A secret in history is found again by every scan, and a
   finding marked fixed would be reopened each time. Record it as accepted
   instead, with what was done:

       scripts/asec findings set ID F-208a5589dffa accepted --note "Revoked by A. Person on 2027-01-06. The dead value stays in history."

   `asec` will not mark it `verified` while a scan still finds it.

## What these profiles do not cover

Say so in every report; `asec report` lists the domains with no check.

- **Flaws in the code itself.** See SECURITY-REVIEW.md.
- **Whether a found credential works**, and whether it was used.
- **Secrets in the files the scanner passes over**: lockfiles, documents,
  installed packages and `.git/config`, as listed above.
- **Secrets that are not in this directory**: in the CI system's variables,
  a secret store, build logs, container images, package registries, tickets
  and chat.
- **Infrastructure as code and container images.** Tools for these are
  candidates in TOOLS.md, not yet adopted.
- **Dependencies with no lockfile**, libraries copied in as source, and
  vulnerabilities nobody has published.
- **Whether a vulnerable dependency can be reached.**
- **Licences.**
- **Pipelines other than GitHub Actions**, and the settings of the code
  host itself: branch protection, who can push, which secrets a workflow is
  given. Those are review work under "Source control and CI/CD" in
  COVERAGE.md.

## Evidence and handling

The tools' reports are kept in the workspace's `evidence/` directory, outside
Git. Secrets are redacted in them. They still hold file names, commit ids,
commit messages and the names and email addresses of the people who made the
commits, and a dependency report lists everything the project is built from.
Keep them as private as the code.

Each run record names the commit that was checked out when the run began,
so a result can be tied to a state of the code. `scripts/asec runs show`
prints it, the dashboard shows it with the run, and a report shows its first
twelve characters beside the target. It is read from the repository's own
files, without running Git,
and only where the scanned directory is the top of a repository that keeps
its history there. The profiles that read files scan them as they are on
disk: changes that were not committed are scanned too, and the record does
not say whether there were any. Scan a clean checkout where that matters.

## Acceptance cases

- A token carries a `gitleaks:allow` comment: it is reported as a lead.
- A project's own settings tell a scanner to ignore a rule, a package or a
  file: the scanner reports it anyway.
- A directory has a `.gitleaksignore`: the file scan completes with a
  warning, and is not called clean.
- A secret was committed and deleted in the next commit: the file scan finds
  nothing and the history scan reports it.
- The directory is a linked worktree, a submodule or a partial clone: the
  history scan fails with the reason and reads nothing.
- The clone is shallow: the history scan completes with a warning, and the
  history before the cut-off is recorded as not searched.
- This machine's Git is older than 2.36: the history scan completes with a
  warning that the changes made by merge commits were not searched.
- The engagement does not list `api.osv.dev`: the dependency scan is refused
  and nothing is sent.
- A project has no lockfile: the dependency scan is `not-applicable`. The
  report shows the run with that result and does not count the domain as
  checked.
- A lockfile pins a dependency to a commit of a private repository: the
  commit's id is sent, the repository's address is not.
- A revoked secret is still in history: the finding is accepted with a note
  of who revoked it and when; it is never marked verified.
- A finding names a vulnerable package: it is a lead about that version, not
  a confirmed way in.
