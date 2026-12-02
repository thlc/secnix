import re

from secnix.drivers.base import Driver
from secnix.escalation import PrivCmd
from secnix.models import CheckResult, Update
from secnix.ssh import Runner

APT = "/usr/bin/apt-get"
DPKG_OPTS = ("-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold")

INST_RE = re.compile(
    r"^Inst (?P<name>\S+) (?:\[(?P<cur>[^\]]+)\] )?\((?P<new>\S+) (?P<origin>[^\[)]*?)\s*(?:\[[^\]]*\])?\)"
)

UNREADABLE_RE = re.compile(r"^W: Unable to read (\S+) - open", re.M)


def parse_simulate(text: str) -> list[Update]:
    out = []
    for line in text.splitlines():
        m = INST_RE.match(line)
        if not m:
            continue
        kind = "security" if "security" in m["origin"].lower() else "package"
        out.append(Update(m["name"], m["cur"] or "", m["new"], kind))
    return out


def parse_apt_warnings(text: str) -> list[str]:
    return UNREADABLE_RE.findall(text)


def parse_os_release(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"')
    return ""


class DebianDriver(Driver):
    os_name = "debian"
    default_escalation = "sudo"
    PRIV = {
        "refresh": PrivCmd((APT, "update", "-qq")),
        "upgrade": PrivCmd(
            (APT, "-y", "-q", *DPKG_OPTS, "upgrade", "--with-new-pkgs"),
            env=(("DEBIAN_FRONTEND", "noninteractive"),),
        ),
        "reboot": PrivCmd(("/usr/sbin/reboot",)),
    }

    async def check(self, r: Runner) -> CheckResult:
        version = parse_os_release((await r.run("cat /etc/os-release")).out)
        await self.must(r, self.priv("refresh"))
        sim = await self.must(r, f"{APT} -s -o Debug::NoLocking=1 upgrade --with-new-pkgs")
        reboot = (await r.run("test -e /var/run/reboot-required")).rc == 0
        error = ""
        if unreadable := parse_apt_warnings(sim.err):
            error = (f"apt cannot read {' '.join(unreadable)} as {self.host.username}: "
                     "pinning/sources ignored, chmod 644 them")
        return CheckResult(ok=True, os_version=version, reboot_required=reboot,
                           updates=parse_simulate(sim.out), error=error)

    def upgrade_steps(self) -> list[str]:
        return [self.priv("refresh"), self.priv("upgrade")]
