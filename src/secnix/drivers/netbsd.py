import re

from secnix.drivers.base import Driver
from secnix.escalation import PrivCmd
from secnix.models import CheckResult, Update
from secnix.ssh import Runner

PKGIN = "/usr/pkg/bin/pkgin"
PKG_ADMIN = "/usr/sbin/pkg_admin"

SECTION_RE = re.compile(r"^\d+ packages? to (?:be )?(?P<what>[a-z]+):?")
PKG_TOKEN_RE = re.compile(r"^(?P<name>.+)-(?P<ver>\d[^\s-]*)$")
AUDIT_RE = re.compile(r"^Package (?P<pkg>\S+) has")


def split_pkg(token: str) -> tuple[str, str] | None:
    m = PKG_TOKEN_RE.match(token)
    return (m["name"], m["ver"]) if m else None


def parse_pkg_info(text: str) -> dict[str, str]:
    installed = {}
    for line in text.splitlines():
        parts = line.split(None, 1)
        if parts and (p := split_pkg(parts[0])):
            installed[p[0]] = p[1]
    return installed


def parse_pkgin_n(text: str, installed: dict[str, str]) -> list[Update]:
    out = []
    section = None
    for line in text.splitlines():
        if m := SECTION_RE.match(line):
            section = m["what"]
            continue
        if not line.strip():
            if section:
                section = None
            continue
        if section not in ("upgrade", "upgraded", "install", "installed"):
            continue
        for token in line.split():
            if p := split_pkg(token):
                out.append(Update(p[0], installed.get(p[0], ""), p[1], "package"))
    return out


def parse_audit(text: str) -> set[str]:
    names = set()
    for line in text.splitlines():
        if (m := AUDIT_RE.match(line)) and (p := split_pkg(m["pkg"])):
            names.add(p[0])
    return names


class NetBSDDriver(Driver):
    os_name = "netbsd"
    default_escalation = "sudo"
    PRIV = {
        "pkgin_update": PrivCmd((PKGIN, "-y", "update")),
        "pkgin_check": PrivCmd((PKGIN, "-n", "upgrade")),
        "fetch_vulns": PrivCmd((PKG_ADMIN, "fetch-pkg-vulnerabilities")),
        "pkgin_upgrade": PrivCmd((PKGIN, "-y", "upgrade")),
        "reboot": PrivCmd(("/sbin/reboot",)),
    }

    async def check(self, r: Runner) -> CheckResult:
        release = (await r.run("uname -r")).out.strip()
        installed = parse_pkg_info((await r.run("/usr/sbin/pkg_info")).out)
        await self.must(r, self.priv("pkgin_update"))
        res = await self.must(r, self.priv("pkgin_check"), ok_rcs=(0, 1))
        updates = parse_pkgin_n(res.out, installed)
        await self.must(r, self.priv("fetch_vulns"))
        audit = await r.run(f"{PKG_ADMIN} audit")
        vulnerable = parse_audit(audit.out)
        pending = {u.name for u in updates}
        for u in updates:
            if u.name in vulnerable:
                u.kind = "security"
        updates += [Update(n, installed.get(n, ""), "(no fix)", "vulnerable")
                    for n in sorted(vulnerable - pending)]
        return CheckResult(ok=True, os_version=f"NetBSD {release}", updates=updates)

    def upgrade_steps(self) -> list[str]:
        return [self.priv("pkgin_update"), self.priv("pkgin_upgrade")]
