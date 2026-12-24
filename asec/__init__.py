"""asec: the adaptive-security toolkit runner.

One command-line tool that runs the pinned security tools of this repository
against targets you are authorized to test, and refuses everything else. It
needs only the Python standard library (Python 3.11 or newer).

The pieces, in the order a run meets them:

- engagement: who authorized what, for which targets, until when.
- guard:      decides whether one profile may run against one target, now.
- audit:      an append-only, hash-chained record of every decision.
- registry:   the reviewed tools and the profiles they may run.
- runner:     runs a profile inside the bounds the guard set.
- findings:   what the tools reported, as leads until someone confirms them.
"""

__version__ = "0.1.0"

MIN_PYTHON = (3, 11)
