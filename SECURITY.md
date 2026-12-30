# Security policy

This repository holds a skill for assistants and the `asec` toolkit, which
runs security tools against systems people are authorized to test. A weakness
here can turn into a scan of a system nobody agreed to, or into a client's
findings leaking, so reports are welcome.

## What to report here

- A way to make `asec` run a tool against a target outside an engagement's
  scope, above its risk class, outside its dates or hours, or past its
  limits; or to run anything while a STOP file is present.
- A way to make `asec` start a command other than a profile's fixed one, or
  to pass a tool an option the intake gate refuses.
- A way to use the dashboard (`asec gui`) without its session key, from
  another site, or from another machine.
- A way for the content of a scanned repository, a target's responses or a
  tool's output to run a program, read files outside the directory in scope,
  or change an engagement, a finding or the audit log.
- Engagement data, evidence or a secret written somewhere it should not be,
  or shown unredacted.
- A way to change the audit log that `audit verify` does not notice, other
  than cutting entries off the end, which ENGAGEMENTS.md already describes.
- A weakness in the workflows or in `scripts/upstream_sync.py`.
- Wording in the skill or a guide that would lead an assistant to test
  without authorization, to widen a scope, or to act on instructions found
  in data.

## What not to report here

- A vulnerability in one of the tools `asec` installs. Report it to that
  tool's own project. Do say here if a pin in `tools/registry.json` should
  move because of it.
- Anything found on a real system with these tools. Findings about someone's
  systems go to that system's owner and never into this repository, in an
  issue, a pull request or a commit.

## How to report

Report privately. If the repository's **Security** tab offers **Report a
vulnerability**, use it. If it does not, open an issue that says only that
you have a security report, with no details, and a maintainer will arrange a
private channel.

Leave out of any report: real host names and addresses, client names,
credentials and tool output from a real engagement. Reproduce the problem
with the reserved example names and addresses the guides use (`example.com`,
`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

Useful in a report: the commit you tested, the command or file that shows
the problem, what you expected the guard or the gate to do and what
happened.

## Which version

Only the current `main` branch is maintained. There are no supported older
releases.

No response time is promised. This policy does not authorize testing any
system other than your own copy of this repository.
