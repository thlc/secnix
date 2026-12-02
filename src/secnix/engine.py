import asyncio
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

import asyncssh

from secnix import keys
from secnix.db import DB, now
from secnix.drivers import UNAME_MAP, driver_for
from secnix.models import CheckResult, Host
from secnix.ssh import LineCallback, Runner, SSHRunner

DEFAULT_JOBS = 8
REBOOT_GRACE = 30
REBOOT_POLL = 15
REBOOT_DEADLINE = 600


class DetectError(Exception):
    pass


@asynccontextmanager
async def session(db: DB, host: Host) -> AsyncIterator[SSHRunner]:
    """SSH session signing through the agent; fails if the SecNix key is not loaded."""
    agent = await keys.open_agent()
    try:
        key = await keys.agent_key(agent, host.key_type)
        pinned = db.get_host_key(host.id)
        runner = SSHRunner(host, key, pinned[1] if pinned else None)
        async with runner:
            if not pinned and runner.seen_key:
                db.set_host_key(host.id, *runner.seen_key)
            yield runner
    finally:
        agent.close()
        await agent.wait_closed()


async def detect_os(r: Runner) -> str:
    uname = await r.run("uname -s", timeout=30)
    name = uname.out.strip()
    if uname.rc == 0 and name in UNAME_MAP:
        return UNAME_MAP[name]
    if uname.rc == 0 and name == "Linux":
        if (await r.run("test -e /etc/debian_version", timeout=30)).rc == 0:
            return "debian"
        raise DetectError("Linux host is not Debian-based")
    ros = await r.run(":put [/system resource get version]", timeout=30)
    if ros.out.strip()[:1].isdigit():
        return "routeros"
    raise DetectError(f"unknown OS (uname: {uname.text.strip()[:80]!r})")


async def ensure_os(db: DB, host: Host, r: Runner) -> None:
    if host.os == "auto":
        host.os = await detect_os(r)
        db.set_detected_os(host.id, host.os)


async def preflight(hosts: list[Host]) -> None:
    """Raise KeysError unless every key type these hosts use is loaded in the agent."""
    needed = {h.key_type for h in hosts}
    if not needed:
        return
    loaded = set(await keys.agent_status())
    if missing := sorted(needed - loaded):
        raise keys.KeysNotLoaded(f"key(s) {', '.join(missing)} not in ssh-agent: "
                                 "run 'secnix keys load' or open the TUI")


async def check_host(db: DB, host: Host) -> CheckResult:
    started = now()
    try:
        async with session(db, host) as r:
            await ensure_os(db, host, r)
            result = await driver_for(host).check(r)
    except keys.KeysError as e:
        # Local key problem, not a host problem: do not record it as the host's status.
        return CheckResult(ok=False, error=str(e))
    except Exception as e:
        result = CheckResult(ok=False, error=f"{type(e).__name__}: {e}")
    db.record_check(host.id, started, result)
    return result


async def check_hosts(db: DB, hosts: list[Host], jobs: int = DEFAULT_JOBS,
                      on_done: Callable[[Host, CheckResult], None] | None = None
                      ) -> dict[str, CheckResult]:
    sem = asyncio.Semaphore(jobs)
    results: dict[str, CheckResult] = {}

    async def one(h: Host) -> None:
        async with sem:
            results[h.name] = await check_host(db, h)
        if on_done:
            on_done(h, results[h.name])

    await asyncio.gather(*(one(h) for h in hosts))
    return results


def invalidate(db: DB, host: Host, why: str) -> None:
    db.record_check(host.id, now(), CheckResult(ok=False, error=f"awaiting re-check after {why}"))


async def reachable(db: DB, host: Host) -> bool:
    try:
        async with session(db, host):
            return True
    except (OSError, asyncssh.Error, TimeoutError):
        return False
    except Exception:
        # Not a connectivity problem (host key, agent): let check_host record it.
        return True


async def wait_and_check(db: DB, host: Host, log: LineCallback) -> CheckResult:
    log(f"== waiting for host (up to {REBOOT_DEADLINE // 60} min)")
    deadline = time.monotonic() + REBOOT_DEADLINE
    await asyncio.sleep(REBOOT_GRACE)
    while not await reachable(db, host):
        if time.monotonic() >= deadline:
            log("== host still unreachable, recording status")
            return await check_host(db, host)
        await asyncio.sleep(REBOOT_POLL)
    log("== host back, re-checking")
    return await check_host(db, host)


async def _action(db: DB, host: Host, kind: str, log: LineCallback) -> tuple[int, bool]:
    """Run an upgrade or reboot; return (rc, host is rebooting)."""
    lines: list[str] = []
    rebooting = False

    def tee(line: str) -> None:
        lines.append(line)
        log(line)

    action_id = db.start_action(host.id, kind)
    rc = 1
    try:
        async with session(db, host) as r:
            await ensure_os(db, host, r)
            drv = driver_for(host)
            rc = await (drv.upgrade(r, tee) if kind == "upgrade" else drv.reboot(r, tee))
            rebooting = rc == 0 and (kind == "reboot" or drv.rebooting)
    except Exception as e:
        tee(f"! {type(e).__name__}: {e}")
    finally:
        tee(f"== {kind} finished rc={rc}")
        db.finish_action(action_id, rc, "\n".join(lines))
    return rc, rebooting


async def _run(db: DB, host: Host, kind: str, log: LineCallback, recheck: bool) -> int:
    invalidate(db, host, kind)
    rc, rebooting = await _action(db, host, kind, log)
    if recheck:
        if rebooting:
            await wait_and_check(db, host, log)
        else:
            log("== re-checking")
            await check_host(db, host)
    return rc


async def upgrade_host(db: DB, host: Host, log: LineCallback, recheck: bool = True) -> int:
    return await _run(db, host, "upgrade", log, recheck)


async def reboot_host(db: DB, host: Host, log: LineCallback, recheck: bool = True) -> int:
    return await _run(db, host, "reboot", log, recheck)
