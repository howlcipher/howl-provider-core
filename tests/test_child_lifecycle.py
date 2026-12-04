"""No orphaned command processes after the provider host is killed outright.

HowlDream dogfooding: SIGKILL of the harness left the in-flight `claude -p` call running
under the container's subreaper, with nobody reading its output.
"""

import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from howl_provider_core import CommandConfig, ProviderError
from howl_provider_core.runtime import MAX_COMMAND_TIMEOUT_SECONDS, USE_REAPER

SRC = str(Path(__file__).resolve().parents[1] / "src")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:  # a zombie is gone for our purposes
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().split(") ", 1)[1][0] != "Z"
    except OSError:
        return False


@pytest.mark.skipif(not USE_REAPER, reason="the reaper is Linux-only")
def test_hard_killed_host_leaves_no_child_or_grandchild(tmp_path):
    pids = tmp_path / "pids"
    worker = tmp_path / "worker.py"
    worker.write_text(
        textwrap.dedent(
            f"""
            import os, subprocess, sys, time
            grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
            open({str(pids)!r}, "w").write(f"{{os.getpid()}} {{grandchild.pid}}")
            time.sleep(120)
            """
        )
    )
    host = tmp_path / "host.py"
    host.write_text(
        textwrap.dedent(
            f"""
            import sys
            sys.path.insert(0, {SRC!r})
            from howl_provider_core import CommandConfig, CommandProvider
            config = CommandConfig((sys.executable, {str(worker)!r}), True, timeout_seconds=300)
            CommandProvider(config).generate("prompt")
            """
        )
    )
    proc = subprocess.Popen([sys.executable, str(host)])
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not (pids.exists() and pids.read_text().strip()):
            time.sleep(0.05)
        child, grandchild = (int(p) for p in pids.read_text().split())
        assert _alive(child) and _alive(grandchild)
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=10)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and (_alive(child) or _alive(grandchild)):
            time.sleep(0.05)
        assert not _alive(child), "command child outlived the killed host"
        assert not _alive(grandchild), "grandchild outlived the killed host"
    finally:
        if proc.poll() is None:
            proc.kill()


def test_exit_status_passes_through_the_reaper(tmp_path):
    from howl_provider_core import CommandProvider

    config = CommandConfig((sys.executable, "-c", "import sys; print('nope'); sys.exit(3)"), True)
    with pytest.raises(ProviderError) as error:
        CommandProvider(config).generate("x")
    assert error.value.failure.get("exit_code") == 3


def test_limit_errors_state_their_ranges():
    CommandConfig(("true",), True, timeout_seconds=MAX_COMMAND_TIMEOUT_SECONDS)
    with pytest.raises(
        ProviderError, match=r"timeout_seconds must be > 0 and <= 3600 \(got 3601\)"
    ):
        CommandConfig(("true",), True, timeout_seconds=3601)
    with pytest.raises(ProviderError, match=r"max_output_bytes must be > 0 and <= 2097152"):
        CommandConfig(("true",), True, max_output_bytes=0)
