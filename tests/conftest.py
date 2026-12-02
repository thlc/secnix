import os
import shutil
import signal
import subprocess
import tempfile
import time

import pytest

from secnix import keys

from secnix.ssh import Result


class FakeRunner:
    """Maps command substrings to Results; records every command run."""

    def __init__(self, responses: dict[str, Result]):
        self.responses = responses
        self.calls: list[str] = []

    async def run(self, cmd, timeout=0, on_line=None):
        self.calls.append(cmd)
        for needle, res in self.responses.items():
            if needle in cmd:
                if on_line:
                    for line in res.out.splitlines():
                        on_line(line)
                return res
        return Result(127, "", f"unexpected command: {cmd}")


PASS = "correct horse battery"


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    """Never touch the user's real keys or ssh-agent."""
    monkeypatch.setenv("SECNIX_HOME", str(tmp_path / "secnix-home"))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    monkeypatch.setattr(keys, "KDF_ROUNDS", 20)
    monkeypatch.setitem(keys.KEY_SPECS, "rsa", ("ssh-rsa", {"key_size": 2048}))


async def until(pilot, cond, timeout: float = 10.0) -> None:
    import asyncio
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not cond():
        if loop.time() > end:
            raise AssertionError("condition not met")
        await pilot.pause(0.05)


@pytest.fixture
def agent(monkeypatch):
    """A private ssh-agent; SSH_AUTH_SOCK points to it for the test."""
    d = tempfile.mkdtemp(prefix="sx")
    sock = os.path.join(d, "a")
    proc = subprocess.Popen(["ssh-agent", "-D", "-a", sock],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if os.path.exists(sock):
            break
        time.sleep(0.02)
    monkeypatch.setenv("SSH_AUTH_SOCK", sock)
    yield sock
    proc.send_signal(signal.SIGTERM)
    proc.wait(5)
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def no_agent(monkeypatch):
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)


@pytest.fixture
def fake():
    return FakeRunner
