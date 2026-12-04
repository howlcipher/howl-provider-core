"""Process-group reaper for command providers (Linux): no orphans after a hard kill.

Command children run in their own session so the provider can kill the whole group on
timeout or cancellation. That cleanup runs in the parent, so if the parent is killed outright
(SIGKILL, OOM killer, power-user ``kill -9``) the group survives: a CLI model client keeps
running, and possibly spending, with nobody reading its output.

This script sits between the provider and the real command. It asks the kernel to signal
it when its parent dies (``PR_SET_PDEATHSIG``), runs the command in the same process group
with inherited stdin, stdout and stderr (so the provider protocol is unchanged), propagates
the exit status, and on parent death or termination kills the entire group, grandchildren
included. Standard library only; run as ``python -I reaper.py -- argv...``.
"""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys

PR_SET_PDEATHSIG = 1


def _kill_group(*_args: object) -> None:
    try:
        os.killpg(0, signal.SIGKILL)  # includes this process
    finally:
        os._exit(137)


def main(argv: list[str]) -> int:
    if argv[:1] == ["--"]:
        argv = argv[1:]
    if not argv:
        return 2
    parent = os.getppid()
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0)
    except (OSError, AttributeError):
        pass  # best effort; the parent's own cleanup still applies
    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, _kill_group)
    if os.getppid() != parent:  # the parent died before the death signal was armed
        _kill_group()
    try:
        child = subprocess.Popen(argv)
    except OSError:
        return 127
    while True:
        try:
            code = child.wait()
            break
        except InterruptedError:  # pragma: no cover - retried by Python since 3.5
            continue
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
