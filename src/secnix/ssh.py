import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

import asyncssh

from secnix.models import Host

CONNECT_TIMEOUT = 10
COMMAND_TIMEOUT = 600
# Upgrades are never timed out: dropping the channel kills the remote package manager midway
# and can leave its database inconsistent.
UPGRADE_TIMEOUT = None


@dataclass
class Result:
    rc: int
    out: str
    err: str = ""

    @property
    def text(self) -> str:
        return self.out + self.err


LineCallback = Callable[[str], None]


class Runner(Protocol):
    async def run(self, cmd: str, timeout: float | None = COMMAND_TIMEOUT,
                  on_line: LineCallback | None = None) -> Result: ...


class HostKeyMismatch(Exception):
    pass


class _TofuClient(asyncssh.SSHClient):
    def __init__(self, expected: str | None):
        self.expected = expected
        self.seen: tuple[str, str] | None = None

    def validate_host_public_key(self, host, addr, port, key) -> bool:
        fp = key.get_fingerprint("sha256")
        self.seen = (key.get_algorithm(), fp)
        return self.expected is None or fp == self.expected


class SSHRunner:
    """One SSH connection to a host. Host key is pinned on first use (TOFU)."""

    def __init__(self, host: Host, key: asyncssh.SSHKeyPair, expected_fingerprint: str | None):
        self.host = host
        self.key = key
        self.expected = expected_fingerprint
        self.conn: asyncssh.SSHClientConnection | None = None
        self.seen_key: tuple[str, str] | None = None

    async def __aenter__(self) -> "SSHRunner":
        client = _TofuClient(self.expected)
        try:
            self.conn = await asyncssh.connect(
                self.host.address,
                port=self.host.port,
                username=self.host.username,
                client_keys=[self.key],
                client_factory=lambda: client,
                known_hosts=([], [], []),
                server_host_key_algs="default",
                config=[],
                agent_path=None,
                password=None,
                kbdint_auth=False,
                connect_timeout=CONNECT_TIMEOUT,
                login_timeout=CONNECT_TIMEOUT,
            )
        except asyncssh.HostKeyNotVerifiable as e:
            seen = client.seen[1] if client.seen else "?"
            raise HostKeyMismatch(
                f"host key changed: expected {self.expected}, got {seen}"
                f" (run 'secnix host rekey {self.host.name}' if legitimate)"
            ) from e
        self.seen_key = client.seen
        return self

    async def __aexit__(self, *exc) -> None:
        if self.conn:
            self.conn.close()
            try:
                await asyncio.wait_for(self.conn.wait_closed(), 5)
            except (asyncio.TimeoutError, OSError):
                pass

    async def run(self, cmd: str, timeout: float | None = COMMAND_TIMEOUT,
                  on_line: LineCallback | None = None) -> Result:
        assert self.conn is not None
        if on_line is None:
            r = await self.conn.run(cmd, check=False, timeout=timeout)
            return Result(_rc(r.exit_status), _s(r.stdout), _s(r.stderr))
        lines: list[str] = []

        async def stream() -> int:
            async with self.conn.create_process(cmd, stderr=asyncssh.STDOUT) as proc:
                async for line in proc.stdout:
                    line = line.rstrip("\r\n")
                    lines.append(line)
                    on_line(line)
                await proc.wait()
                return _rc(proc.exit_status)

        rc = await asyncio.wait_for(stream(), timeout)
        return Result(rc, "\n".join(lines) + "\n")


def _rc(status: int | None) -> int:
    return 0 if status is None else status


def _s(v) -> str:
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode(errors="replace")
    return v.replace("\r\n", "\n")
