from abc import ABC, abstractmethod

import asyncssh

from secnix.escalation import PrivCmd, wrap
from secnix.models import CheckResult, Host
from secnix.ssh import UPGRADE_TIMEOUT, LineCallback, Result, Runner

# (marker in command output, hint for the operator)
KNOWN_FAILURES = (
    ("+CONTENTS does not exist",
     "package database inconsistent (interrupted pkg_add?): run 'doas pkg_check' on the host"),
    ("couldn't read packing-list",
     "package database inconsistent (interrupted pkg_add?): run 'doas pkg_check' on the host"),
    ("Could not get lock /var/lib/dpkg",
     "dpkg locked: another apt/dpkg run in progress"),
    ("dpkg was interrupted",
     "dpkg interrupted: run 'dpkg --configure -a' as root on the host"),
)

PRIV_DENIED_MARKERS = (
    "a password is required",
    "a terminal is required",
    "Authentication required",
    "Operation not permitted",
    "is not in the sudoers file",
    "not allowed to execute",
)


class CommandFailed(Exception):
    def __init__(self, cmd: str, result: Result):
        text = result.text.strip()
        hint = next((h for m, h in KNOWN_FAILURES if m in text), "")
        if not hint and any(m in text for m in PRIV_DENIED_MARKERS):
            hint = "privilege denied: see 'secnix setup HOST'"
        tail = text.splitlines()[-3:] if text else []
        self.hint = hint
        super().__init__(f"`{cmd}` rc={result.rc}: {' | '.join(tail)}"
                         + (f" [{hint}]" if hint else ""))
        self.result = result


class Driver(ABC):
    os_name: str
    default_escalation = "sudo"
    escalations: tuple[str, ...] = ("sudo", "doas", "none")
    PRIV: dict[str, PrivCmd] = {}

    def __init__(self, host: Host):
        self.host = host
        # Set by upgrade() when the host goes down by itself afterwards (e.g. RouterOS install).
        self.rebooting = False

    def priv(self, key: str) -> str:
        return wrap(self.PRIV[key], self.host.escalation, self.os_name)

    async def must(self, r: Runner, cmd: str, ok_rcs: tuple[int, ...] = (0,), **kw) -> Result:
        res = await r.run(cmd, **kw)
        if res.rc not in ok_rcs:
            raise CommandFailed(cmd, res)
        return res

    @abstractmethod
    async def check(self, r: Runner) -> CheckResult: ...

    @abstractmethod
    def upgrade_steps(self) -> list[str]: ...

    async def upgrade(self, r: Runner, log: LineCallback) -> int:
        for cmd in self.upgrade_steps():
            log(f"$ {cmd}")
            res = await r.run(cmd, timeout=UPGRADE_TIMEOUT, on_line=log)
            if res.rc != 0:
                log(f"! rc={res.rc}, stopping")
                return res.rc
        return 0

    def reboot_cmd(self) -> str:
        return self.priv("reboot")

    async def reboot(self, r: Runner, log: LineCallback) -> int:
        cmd = self.reboot_cmd()
        log(f"$ {cmd}")
        try:
            res = await r.run(cmd, timeout=30, on_line=log)
        except (asyncssh.ConnectionLost, asyncssh.DisconnectError, TimeoutError, OSError):
            log("connection closed by reboot")
            return 0
        return res.rc
