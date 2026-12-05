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

from howl_provider_core import CommandConfig, CommandProvider, ProviderError, runtime
from howl_provider_core.runtime import MAX_COMMAND_TIMEOUT_SECONDS, USE_REAPER

SRC = str(Path(__file__).resolve().parents[1] / "src")
linux_only = pytest.mark.skipif(not USE_REAPER, reason="the reaper is Linux-only")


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


@pytest.fixture
def pid_file(tmp_path):
    """Path the test processes write their pids to; any survivors are killed afterwards."""
    path = tmp_path / "pids"
    yield path
    if not path.exists():
        return
    for raw in path.read_text().split():
        try:
            pid = int(raw)
        except ValueError:  # half-written by the worker
            continue
        try:  # only kill processes that belong to this test (tmp_path in their cmdline)
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        if str(tmp_path).encode() in cmdline or b"time.sleep(30)" in cmdline:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


@linux_only
def test_hard_killed_host_leaves_no_child_or_grandchild(tmp_path, pid_file):
    worker = tmp_path / "worker.py"
    worker.write_text(
        textwrap.dedent(
            f"""
            import os, subprocess, sys, time
            grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            open({str(pid_file)!r}, "w").write(f"{{os.getpid()}} {{grandchild.pid}}")
            time.sleep(30)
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
        while time.monotonic() < deadline and not (
            pid_file.exists() and len(pid_file.read_text().split()) == 2
        ):
            time.sleep(0.05)
        child, grandchild = (int(p) for p in pid_file.read_text().split())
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
            proc.wait()


def test_timeout_keeps_the_commands_sigterm_grace_period(tmp_path):
    marker = tmp_path / "cleaned"
    script = textwrap.dedent(
        f"""
        import signal, sys, time
        def cleanup(*_):
            time.sleep(0.3)
            open({str(marker)!r}, "w").write("ok")
            sys.exit(0)
        signal.signal(signal.SIGTERM, cleanup)
        time.sleep(30)
        """
    )
    config = CommandConfig((sys.executable, "-c", script), True, timeout_seconds=1)
    with pytest.raises(ProviderError, match="timed out"):
        CommandProvider(config).generate("x")
    assert marker.read_text() == "ok", "the command was killed without its grace period"


def test_signal_deaths_report_128_plus_n(tmp_path):
    script = "import os, signal; print('x', flush=True); os.kill(os.getpid(), signal.SIGTERM)"
    with pytest.raises(ProviderError) as error:
        CommandProvider(CommandConfig((sys.executable, "-c", script), True)).generate("x")
    expected = 128 + signal.SIGTERM if runtime.reaper_available() else -signal.SIGTERM
    assert error.value.failure.get("exit_code") == expected


def test_exit_status_passes_through_the_reaper():
    config = CommandConfig((sys.executable, "-c", "import sys; print('nope'); sys.exit(3)"), True)
    with pytest.raises(ProviderError) as error:
        CommandProvider(config).generate("x")
    assert error.value.failure.get("exit_code") == 3


@pytest.mark.parametrize(
    "patch",
    [
        ("executable", ""),
        ("frozen", True),
        ("reaper", "missing"),
    ],
)
def test_without_a_usable_interpreter_commands_launch_directly(monkeypatch, tmp_path, patch):
    key, value = patch
    if key == "executable":
        monkeypatch.setattr(runtime.sys, "executable", value)
    elif key == "frozen":
        monkeypatch.setattr(runtime.sys, "frozen", value, raising=False)
    else:
        monkeypatch.setattr(runtime, "REAPER", tmp_path / "missing.py")
    assert runtime.reaper_available() is False
    launched = []
    real = runtime.subprocess.Popen

    def spy(argv, *args, **kwargs):
        launched.append(tuple(argv))
        return real(argv, *args, **kwargs)

    monkeypatch.setattr(runtime.subprocess, "Popen", spy)
    command = Path("/bin/echo") if Path("/bin/echo").exists() else Path("/usr/bin/echo")
    assert "hi" in CommandProvider(CommandConfig((str(command), "hi"), True)).generate("x")[0]
    assert launched and "reaper.py" not in " ".join(launched[0])


def test_limit_errors_state_their_ranges():
    CommandConfig(("true",), True, timeout_seconds=MAX_COMMAND_TIMEOUT_SECONDS)
    with pytest.raises(
        ProviderError, match=r"timeout_seconds must be > 0 and <= 3600 \(got 3601\)"
    ):
        CommandConfig(("true",), True, timeout_seconds=3601)
    with pytest.raises(ProviderError, match=r"max_output_bytes must be > 0 and <= 2097152"):
        CommandConfig(("true",), True, max_output_bytes=0)


@linux_only
def test_a_stray_death_signal_is_ignored_while_the_host_lives(tmp_path):
    script = textwrap.dedent(
        """
        import os, signal, time
        os.kill(os.getppid(), signal.SIGUSR1)  # the parent here is the reaper
        time.sleep(0.2)
        print("survived")
        """
    )
    text, _ = CommandProvider(CommandConfig((sys.executable, "-c", script), True)).generate("x")
    assert "survived" in text
