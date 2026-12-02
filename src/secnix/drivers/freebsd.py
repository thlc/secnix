import re

from secnix.drivers.base import Driver
from secnix.escalation import PrivCmd
from secnix.models import CheckResult, Update
from secnix.ssh import UPGRADE_TIMEOUT, Runner

FU = "/usr/sbin/freebsd-update"
PKG = "/usr/sbin/pkg"

PKG_UP_RE = re.compile(r"^\s+(?P<name>\S+): (?P<cur>\S+) -> (?P<new>\S+)")
PKG_NEW_RE = re.compile(r"^\s+(?P<name>\S+): (?P<new>\S+)\s*(?:\[.*\])?$")
FU_TARGET_RE = re.compile(r"updating to (\S+?):?$", re.M)


def parse_pkg_upgrade_n(text: str) -> list[Update]:
    out = []
    section = ""
    for line in text.splitlines():
        if line and not line[0].isspace():
            section = line
            continue
        if "UPGRADED" in section or "DOWNGRADED" in section:
            m = PKG_UP_RE.match(line)
            if m:
                out.append(Update(m["name"], m["cur"], m["new"], "package"))
        elif "INSTALLED" in section and "REINSTALLED" not in section:
            m = PKG_NEW_RE.match(line)
            if m:
                out.append(Update(m["name"], "", m["new"], "package"))
    return out


def parse_pkg_audit_q(text: str) -> dict[str, str]:
    vulnerable = {}
    for token in text.split():
        name, _, ver = token.rpartition("-")
        if name and ver:
            vulnerable[name] = ver
    return vulnerable


def kernel_reboot_needed(installed_kernel: str, running: str) -> bool:
    a, b = installed_kernel.strip(), running.strip()
    return bool(a and b and a != b)


class FreeBSDDriver(Driver):
    os_name = "freebsd"
    default_escalation = "doas"
    escalations = ("doas", "none")
    PRIV = {
        "fu_fetch": PrivCmd((FU, "--not-running-from-cron", "fetch")),
        "fu_ready": PrivCmd((FU, "updatesready")),
        "fu_install": PrivCmd((FU, "--not-running-from-cron", "install")),
        "pkg_update": PrivCmd((PKG, "update", "-q")),
        "pkg_check": PrivCmd((PKG, "upgrade", "-n")),
        "pkg_audit": PrivCmd((PKG, "audit", "-F", "-q")),
        "pkg_upgrade": PrivCmd((PKG, "upgrade", "-y")),
        "reboot": PrivCmd(("/sbin/reboot",)),
    }

    async def is_pkgbase(self, r: Runner) -> bool:
        return (await r.run(f"{PKG} info -e FreeBSD-runtime")).rc == 0

    async def check(self, r: Runner) -> CheckResult:
        userland = (await r.run("freebsd-version -u")).out.strip()
        kernel = (await r.run("freebsd-version -k")).out.strip()
        running = (await r.run("uname -r")).out.strip()
        pkgbase = await self.is_pkgbase(r)
        updates: list[Update] = []
        if not pkgbase:
            fetch = await self.must(r, self.priv("fu_fetch"))
            ready = await self.must(r, self.priv("fu_ready"), ok_rcs=(0, 2))
            if ready.rc == 0:
                m = FU_TARGET_RE.search(fetch.out)
                updates.append(Update("base:freebsd-update", userland,
                                      m.group(1) if m else "pending", "security"))
        await self.must(r, self.priv("pkg_update"))
        # pkg upgrade -n exits 1 when upgrades are pending.
        res = await self.must(r, self.priv("pkg_check"), ok_rcs=(0, 1))
        pkgs = parse_pkg_upgrade_n(res.out)
        audit = await self.must(r, self.priv("pkg_audit"), ok_rcs=(0, 1))
        vulnerable = parse_pkg_audit_q(audit.out)
        for u in pkgs:
            if u.name in vulnerable:
                u.kind = "security"
            elif pkgbase and u.name.startswith("FreeBSD-"):
                u.kind = "base"
        updates += pkgs
        pending = {u.name for u in pkgs}
        updates += [Update(n, v, "(no fix)", "vulnerable")
                    for n, v in vulnerable.items() if n not in pending]
        return CheckResult(
            ok=True,
            os_version=f"FreeBSD {userland}" + (" (pkgbase)" if pkgbase else ""),
            reboot_required=kernel_reboot_needed(kernel, running),
            updates=updates,
        )

    def upgrade_steps(self) -> list[str]:
        return [self.priv("fu_install"), self.priv("pkg_upgrade")]

    async def upgrade(self, r, log) -> int:
        steps = [self.priv("pkg_upgrade")]
        if not await self.is_pkgbase(r):
            ready = await r.run(self.priv("fu_ready"))
            if ready.rc == 0:
                steps.insert(0, self.priv("fu_install"))
        for cmd in steps:
            log(f"$ {cmd}")
            res = await r.run(cmd, timeout=UPGRADE_TIMEOUT, on_line=log)
            if res.rc != 0:
                log(f"! rc={res.rc}, stopping")
                return res.rc
        return 0
