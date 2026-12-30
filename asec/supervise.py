"""Started in place of a tool, so that the tool stops if asec itself is killed.

asec stops the tools it starts when it is interrupted, when time runs out and
when a STOP file appears. None of that can happen if asec is killed outright,
for example by the out-of-memory killer. On Linux this program closes most of
that gap: it asks the kernel to send it SIGTERM when its parent dies, and then
becomes the tool. The request survives the change, so the tool is what gets the
signal.

Limits, stated because a person may rely on this: it works on Linux only; the
kernel drops the request for a program that runs with extra privileges
(set-user-ID or file capabilities); and processes the tool has started itself
are not signalled.

usage: supervise.py PARENT_PID COMMAND [ARGUMENT ...]
"""

import contextlib
import ctypes
import os
import signal
import sys

PR_SET_PDEATHSIG = 1
CANNOT_START = 127            # what a shell returns for a command it cannot run


def main(argv):
    try:
        parent, command = int(argv[1]), argv[2:]
        if not command:
            raise IndexError
    except (IndexError, ValueError):
        sys.stderr.write("usage: supervise.py PARENT_PID COMMAND [ARGUMENT ...]\n")
        return 2
    with contextlib.suppress(OSError, AttributeError):        # not Linux: the tool runs without this protection
        ctypes.CDLL(None, use_errno=True).prctl(PR_SET_PDEATHSIG, int(signal.SIGTERM), 0, 0, 0)
    if os.getppid() != parent:
        sys.stderr.write("asec ended while the tool was starting, so the tool was not started\n")
        return CANNOT_START
    try:
        os.execvp(command[0], command)
    except OSError as error:
        sys.stderr.write(f"could not start {command[0]}: {error.strerror or error}\n")
        return CANNOT_START


if __name__ == "__main__":
    sys.exit(main(sys.argv))
