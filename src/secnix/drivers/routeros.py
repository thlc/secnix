import re

from secnix.drivers.base import Driver
from secnix.models import CheckResult, Update
from secnix.ssh import UPGRADE_TIMEOUT, Result, Runner

KV_RE = re.compile(r"^\s*(?P<k>[a-z][a-z0-9-]*):\s*(?P<v>.*?)\s*$")
ERROR_MARKERS = ("bad command name", "syntax error", "failure:", "not enough permissions",
                 "expected end of command")
# Comment shown by /system routerboard print once the new firmware is written; it applies on reboot.
FW_FLASHED = "firmware upgraded successfully"

def parse_kv(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if m := KV_RE.match(line):
            out[m["k"]] = m["v"].strip('"')
    return out


def ros_failed(res: Result) -> bool:
    low = res.text.lower()
    return res.rc != 0 or any(m in low for m in ERROR_MARKERS)


class RouterOSError(Exception):
    pass


class RouterOSDriver(Driver):
    os_name = "routeros"
    default_escalation = "none"
    escalations = ("none",)
    PRIV = {}

    async def ros(self, r: Runner, cmd: str, **kw) -> Result:
        res = await r.run(cmd, **kw)
        if ros_failed(res):
            raise RouterOSError(f"`{cmd}`: {res.text.strip()[:200]}")
        return res

    async def check(self, r: Runner) -> CheckResult:
        await self.ros(r, "/system package update check-for-updates once", timeout=120)
        upd = parse_kv((await self.ros(r, "/system package update print")).out)
        rb_text = (await self.ros(r, "/system routerboard print")).out
        rb = parse_kv(rb_text)
        flashed = FW_FLASHED in rb_text.lower()
        installed = upd.get("installed-version", "")
        latest = upd.get("latest-version", "")
        channel = upd.get("channel", "")
        updates = []
        if latest and installed and latest != installed:
            updates.append(Update(f"routeros ({channel})", installed, latest, "base"))
        cur_fw, up_fw = rb.get("current-firmware", ""), rb.get("upgrade-firmware", "")
        fw_pending = rb.get("routerboard") == "yes" and cur_fw and up_fw and cur_fw != up_fw
        if fw_pending and not flashed:
            updates.append(Update("routerboard-firmware", cur_fw, up_fw, "firmware"))
        model = rb.get("model", "")
        version = f"RouterOS {installed}" + (f" {model}" if model else "")
        return CheckResult(ok=True, os_version=version, reboot_required=bool(fw_pending),
                           updates=updates)

    def upgrade_steps(self) -> list[str]:
        return ["/system routerboard upgrade", "/system package update install"]

    async def upgrade(self, r, log) -> int:
        rb_text = (await self.ros(r, "/system routerboard print")).out
        rb = parse_kv(rb_text)
        if (rb.get("routerboard") == "yes" and FW_FLASHED not in rb_text.lower()
                and rb.get("current-firmware") != rb.get("upgrade-firmware")):
            log("$ /system routerboard upgrade")
            res = await r.run("/system routerboard upgrade", timeout=UPGRADE_TIMEOUT, on_line=log)
            if ros_failed(res):
                return res.rc or 1
        upd = parse_kv((await self.ros(r, "/system package update print")).out)
        if upd.get("installed-version") == upd.get("latest-version"):
            log("RouterOS up to date; firmware applies on next reboot")
            return 0
        log("$ /system package update install  (device reboots when done)")
        self.rebooting = True
        try:
            res = await r.run("/system package update install", timeout=UPGRADE_TIMEOUT,
                              on_line=log)
        except Exception as e:
            log(f"connection closed: {e}")
            return 0
        return 1 if ros_failed(res) else 0

    def reboot_cmd(self) -> str:
        return "/system reboot"
