import re

from secnix.drivers.base import CommandFailed, Driver
from secnix.escalation import PrivCmd
from secnix.models import CheckResult, Update
from secnix.ssh import UPGRADE_TIMEOUT, Runner

SYSPATCH = "/usr/sbin/syspatch"
PKG_ADD = "/usr/sbin/pkg_add"

PKG_UPDATE_RE = re.compile(r"^(?P<old>\S+?)->(?P<new>[^\s:]+)")
STEM_RE = re.compile(r"^(?P<stem>.+?)-(?P<ver>\d[^-]*)(?P<flavor>(?:-[a-z_][^-]*)*)$")


def split_pkgname(pkg: str) -> tuple[str, str]:
    m = STEM_RE.match(pkg)
    if not m:
        return pkg, ""
    return m["stem"] + m["flavor"], m["ver"]


def parse_pkg_add_n(text: str) -> list[Update]:
    out = []
    for line in text.splitlines():
        m = PKG_UPDATE_RE.match(line.strip())
        if not m:
            continue
        name, cur = split_pkgname(m["old"])
        new = m["new"]
        if "-" in new and not new[0].isdigit():
            _, new = split_pkgname(new)
        out.append(Update(name, cur, new, "package"))
    return out


def parse_syspatch_c(text: str, release: str) -> list[Update]:
    return [Update(f"syspatch:{p}", release, p, "security")
            for p in (line.strip() for line in text.splitlines()) if p]


def reboot_needed(boottime: str, patch_mtimes: str) -> bool:
    try:
        boot = int(boottime.strip())
    except ValueError:
        return False
    return any(int(m) > boot for m in patch_mtimes.split() if m.isdigit())


class OpenBSDDriver(Driver):
    os_name = "openbsd"
    default_escalation = "doas"
    escalations = ("doas", "none")
    PRIV = {
        "syspatch_check": PrivCmd((SYSPATCH, "-c")),
        "syspatch": PrivCmd((SYSPATCH,)),
        "pkg_check": PrivCmd((PKG_ADD, "-u", "-n")),
        "pkg_upgrade": PrivCmd((PKG_ADD, "-u", "-I")),
        "reboot": PrivCmd(("/sbin/reboot",)),
    }

    async def check(self, r: Runner) -> CheckResult:
        release = (await r.run("uname -r")).out.strip()
        kver = (await r.run("sysctl -n kern.version")).out.splitlines()
        kline = kver[0] if kver else ""
        version = f"OpenBSD {release}"
        updates: list[Update] = []
        errors: list[str] = []
        # Base and packages are independent: a broken package database must not hide syspatches.
        if "-current" in kline or "-beta" in kline or "-stable" in kline:
            version += " (snapshot: no syspatch)"
        else:
            try:
                res = await self.must(r, self.priv("syspatch_check"))
                updates += parse_syspatch_c(res.out, release)
            except CommandFailed as e:
                errors.append(f"syspatch: {e.hint or e}")
        try:
            pkg = await self.must(r, self.priv("pkg_check"))
            updates += parse_pkg_add_n(pkg.text)
        except CommandFailed as e:
            errors.append(f"packages: {e.hint or e}")
        boot = await r.run("sysctl -n kern.boottime")
        mtimes = await r.run("stat -f %m /var/syspatch/* 2>/dev/null")
        return CheckResult(ok=len(errors) < 2, os_version=version,
                           reboot_required=reboot_needed(boot.out, mtimes.out),
                           updates=updates, error="; ".join(errors))

    def upgrade_steps(self) -> list[str]:
        return [self.priv("syspatch"), self.priv("pkg_upgrade")]

    async def upgrade(self, r, log) -> int:
        for cmd in self.upgrade_steps():
            log(f"$ {cmd}")
            res = await r.run(cmd, timeout=UPGRADE_TIMEOUT, on_line=log)
            # syspatch may exit 2 when nothing is left to install (unverified).
            ok = (0, 2) if cmd == self.priv("syspatch") else (0,)
            if res.rc not in ok:
                log(f"! rc={res.rc}, stopping")
                return res.rc
        return 0
