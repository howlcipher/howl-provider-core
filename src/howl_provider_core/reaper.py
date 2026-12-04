"""Process-group reaper for command providers (Linux): no orphans after a hard kill.

Command children run in their own session so the provider can kill the whole group on
timeout or cancellation. That cleanup runs in the parent, so if the parent is killed outright
(SIGKILL, OOM killer, ``kill -9``) the group survives: a CLI model client keeps running, and
possibly spending, with nobody reading its output.

This script sits between the provider and the real command. It asks the kernel to send it
SIGUSR1 when its parent dies (``PR_SET_PDEATHSIG``) and only then kills the entire group,
grandchildren included. It runs the command in the same process group with inherited stdin,
stdout and stderr, and exits with the command's status (``128 + N`` when the command died of
signal N). Ordinary SIGTERM, SIGHUP and SIGINT are not acted on here: the provider signals the
whole group, so the command receives them directly and keeps its own grace period. Standard
library only; run as ``python -I reaper.py -- argv...``.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys

PR_SET_PDEATHSIG = 1
DEATH_SIGNAL = signal.SIGUSR1


def _kill_group(*_args: object) -> None:
    try:
        os.killpg(0, signal.SIGKILL)  # includes this process
    finally:
        os._exit(137)


_PARENT = 0


def _on_death_signal(*_args: object) -> None:
    # Act only if the parent really died; a stray SIGUSR1 from a same-uid process is ignored.
    if os.getppid() != _PARENT:
        _kill_group()


def _ignore(*_args: object) -> None:
    # A Python handler (not SIG_IGN) so the exec'd command gets default dispositions back.
    return None


def main(argv: list[str]) -> int:
    if argv[:1] == ["--"]:
        argv = argv[1:]
    if not argv:
        return 2
    global _PARENT
    parent = _PARENT = os.getppid()
    signal.signal(DEATH_SIGNAL, _on_death_signal)
    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, _ignore)
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(PR_SET_PDEATHSIG, int(DEATH_SIGNAL), 0, 0, 0)
    except (ImportError, OSError, AttributeError):
        pass  # best effort; the parent's own cleanup still applies
    if os.getppid() != parent:  # the parent died before the death signal was armed
        _kill_group()
    try:
        child = subprocess.Popen(argv)
    except OSError:
        print("howl-provider-core reaper: command launch failed", file=sys.stderr)
        return 127
    code = child.wait()
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
