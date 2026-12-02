import os
import stat

import pytest

from secnix import keys
from secnix.db import DB
from secnix.drivers import driver_for
from secnix.engine import detect_os
from secnix.models import CheckResult, Host, Update
from secnix.report import CRITICAL, OK, UNKNOWN, UPDATES, host_code, overall_code
from secnix.ssh import Result

from tests.conftest import PASS
from tests.test_parsers import APT_SIM, APT_UNREADABLE


def test_db_roundtrip_and_codes():
    db = DB(":memory:")
    a = db.add_host(Host("a", "10.0.0.1"))
    b = db.add_host(Host("b", "10.0.0.2"))
    c = db.add_host(Host("c", "10.0.0.3"))
    db.add_host(Host("d", "10.0.0.4"))
    db.record_check(a.id, "t", CheckResult(ok=True, updates=[Update("x", "1", "2")]))
    db.record_check(b.id, "t", CheckResult(ok=True, updates=[Update("y", "1", "2", "security")]))
    db.record_check(c.id, "t", CheckResult(ok=True))
    codes = {s.name: host_code(s) for s in db.statuses()}
    assert codes == {"a": UPDATES, "b": CRITICAL, "c": OK, "d": UNKNOWN}
    assert overall_code(db.statuses(["a", "c"])) == UPDATES
    db.set_host_key(a.id, "ssh-ed25519", "SHA256:abc")
    assert db.get_host_key(a.id) == ("ssh-ed25519", "SHA256:abc")
    db.delete_host(a.id)
    assert db.get_host("a") is None


def test_keys_init(tmp_path):
    written = keys.init_keys(PASS, keys_dir=tmp_path)
    assert [p.name for p in written] == ["id_ed25519", "id_rsa"]
    for p in written:
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
        assert keys.is_encrypted(p.name[3:], tmp_path)
    assert keys.unencrypted_types(tmp_path) == []
    assert keys.init_keys(PASS, keys_dir=tmp_path) == []
    with pytest.raises(keys.KeysError):
        keys.init_keys("wrong passphrase", keys_dir=tmp_path)
    with pytest.raises(keys.KeysError):
        keys.init_keys("short", keys_dir=tmp_path, force=True)
    assert keys.public_key("rsa", tmp_path).startswith("ssh-rsa ")


def test_keys_passwd(tmp_path):
    import asyncssh
    keys.init_keys(PASS, keys_dir=tmp_path)
    keys.change_passphrase(PASS, "another passphrase", tmp_path)
    with pytest.raises(keys.KeysError):
        keys.decrypt(PASS, tmp_path)
    assert set(keys.decrypt("another passphrase", tmp_path)) == {"ed25519", "rsa"}
    clear = tmp_path / "clear"
    clear.mkdir()
    keys.private_key_path("ed25519", clear).write_bytes(
        asyncssh.generate_private_key("ssh-ed25519").export_private_key())
    assert keys.unencrypted_types(clear) == ["ed25519"]
    keys.change_passphrase(None, PASS, clear)
    assert keys.unencrypted_types(clear) == []


async def test_agent_load_unload(tmp_path, agent):
    keys.init_keys(PASS, keys_dir=tmp_path)
    assert await keys.agent_status(tmp_path) == []
    with pytest.raises(keys.KeysError):
        await keys.load_into_agent("wrong passphrase", keys_dir=tmp_path)
    assert await keys.agent_status(tmp_path) == []
    assert sorted(await keys.load_into_agent(PASS, keys_dir=tmp_path)) == ["ed25519", "rsa"]
    assert await keys.agent_status(tmp_path) == ["ed25519", "rsa"]
    a = await keys.open_agent()
    k = await keys.agent_key(a, "rsa", tmp_path)
    assert k.public_data == asyncssh_pub(tmp_path, "rsa")
    a.close()
    assert sorted(await keys.unload_from_agent(tmp_path)) == ["ed25519", "rsa"]
    a = await keys.open_agent()
    with pytest.raises(keys.KeysNotLoaded):
        await keys.agent_key(a, "ed25519", tmp_path)
    a.close()


def asyncssh_pub(d, t):
    import asyncssh
    return asyncssh.read_public_key(keys.private_key_path(t, d).with_suffix(".pub")).public_data


async def test_agent_lifetime(tmp_path, agent):
    import asyncio
    keys.init_keys(PASS, keys_dir=tmp_path)
    await keys.load_into_agent(PASS, lifetime=1, keys_dir=tmp_path)
    assert await keys.agent_status(tmp_path) == ["ed25519", "rsa"]
    await asyncio.sleep(2.2)
    assert await keys.agent_status(tmp_path) == []


async def test_no_agent(no_agent):
    with pytest.raises(keys.KeysError, match="SSH_AUTH_SOCK"):
        await keys.open_agent()


async def test_debian_check(fake):
    r = fake({
        "cat /etc/os-release": Result(0, 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n'),
        "update -qq": Result(0, ""),
        "-s -o Debug::NoLocking=1": Result(0, APT_SIM),
        "reboot-required": Result(0, ""),
    })
    res = await driver_for(Host("h", "h", os="debian")).check(r)
    assert res.ok and res.reboot_required and res.security_count == 2
    assert "/usr/bin/sudo -n /usr/bin/apt-get update -qq" in r.calls


async def test_debian_check_unreadable_apt_config(fake):
    r = fake({
        "cat /etc/os-release": Result(0, ""),
        "update -qq": Result(0, ""),
        "-s -o Debug::NoLocking=1": Result(0, APT_SIM, APT_UNREADABLE),
        "reboot-required": Result(1, ""),
    })
    res = await driver_for(Host("h", "h", os="debian")).check(r)
    assert res.ok and len(res.updates) == 4
    assert "/etc/apt/preferences.d/pining" in res.error and "chmod 644" in res.error


async def test_freebsd_unfixed_vulns_are_not_updates(fake):
    r = fake({
        "freebsd-version -u": Result(0, "15.1-RELEASE-p7\n"),
        "freebsd-version -k": Result(0, "15.1-RELEASE-p7\n"),
        "uname -r": Result(0, "15.1-RELEASE-p7\n"),
        "info -e FreeBSD-runtime": Result(0, ""),
        "update -q": Result(0, ""),
        "upgrade -n": Result(1, "Installed packages to be UPGRADED:\n\tcurl: 8.15.0 -> 8.16.0\n"),
        "audit -F -q": Result(1, "curl-8.15.0\nzstd-1.5.7_2\n"),
    })
    res = await driver_for(Host("f", "f", os="freebsd")).check(r)
    assert [(u.name, u.kind) for u in res.updates] == [("curl", "security"), ("zstd", "vulnerable")]
    assert [u.name for u in res.pending] == ["curl"] and res.vulnerable_count == 1
    db = DB(":memory:")
    h = db.add_host(Host("f", "f", os="freebsd"))
    res.updates = res.updates[1:]
    db.record_check(h.id, "t", res)
    s = db.statuses()[0]
    assert (s.updates, s.security, s.vulnerable) == (0, 0, 1)
    assert host_code(s) == UPDATES


def test_migration_v5_reclassifies_no_fix(tmp_path):
    import sqlite3
    from secnix import db as dbmod
    path = tmp_path / "s.db"
    conn = sqlite3.connect(path)
    for i, script in enumerate(dbmod.MIGRATIONS[:4], start=1):
        conn.executescript(script)
        conn.execute(f"PRAGMA user_version = {i}")
    conn.execute("INSERT INTO hosts (name, address, username, created_at) VALUES ('p','p','s','t')")
    conn.execute("INSERT INTO checks (host_id, started_at, finished_at, ok) VALUES (1,'t','t',1)")
    conn.executemany("INSERT INTO updates VALUES (1, ?, '1', ?, 'security')",
                     [("zstd", "(no fix)"), ("curl", "2")])
    conn.commit()
    conn.close()
    s = DB(path).statuses()[0]
    assert (s.updates, s.security, s.vulnerable) == (1, 1, 1)


async def test_debian_check_sudo_denied(fake):
    r = fake({
        "cat /etc/os-release": Result(0, ""),
        "update -qq": Result(1, "", "sudo: a password is required\n"),
    })
    with pytest.raises(Exception, match="privilege denied"):
        await driver_for(Host("h", "h", os="debian")).check(r)


async def test_detect(fake):
    assert await detect_os(fake({"uname -s": Result(0, "OpenBSD\n")})) == "openbsd"
    assert await detect_os(fake({"uname -s": Result(0, "Linux\n"),
                                 "debian_version": Result(0, "")})) == "debian"
    assert await detect_os(fake({"uname -s": Result(0, "bad command name uname\n"),
                                 "/system resource": Result(0, "7.20.2 (stable)\n")})) == "routeros"


async def test_routeros_check(fake):
    r = fake({
        "check-for-updates": Result(0, "status: New version is available\n"),
        "/system package update print": Result(0, "channel: stable\ninstalled-version: 7.19.4\n"
                                                  "latest-version: 7.20.2\n"),
        "/system routerboard print": Result(0, "routerboard: yes\nmodel: RB5009\n"
                                               "current-firmware: 7.19.4\nupgrade-firmware: 7.19.4\n"),
    })
    res = await driver_for(Host("r", "r", os="routeros", username="secnix")).check(r)
    assert [(u.name, u.kind) for u in res.updates] == [("routeros (stable)", "base")]
    assert not res.reboot_required


ROS_FLASHED = """\
                ;;; Firmware upgraded successfully, please reboot for changes
                    to take effect!
       routerboard: yes
             model: RB941-2nD
  current-firmware: 6.46.6
  upgrade-firmware: 6.49.23
"""
ROS_UP_TO_DATE = "channel: stable\ninstalled-version: 6.49.23\nlatest-version: 6.49.23\n"


async def test_routeros_flashed_firmware_is_reboot_not_update(fake):
    r = fake({
        "check-for-updates": Result(0, ""),
        "/system package update print": Result(0, ROS_UP_TO_DATE),
        "/system routerboard print": Result(0, ROS_FLASHED),
    })
    drv = driver_for(Host("r", "r", os="routeros"))
    res = await drv.check(r)
    assert res.updates == [] and res.reboot_required
    assert await drv.upgrade(r, lambda _l: None) == 0
    assert "/system routerboard upgrade" not in r.calls and not drv.rebooting


async def test_routeros_install_flags_reboot(fake):
    r = fake({
        "/system routerboard print": Result(0, "routerboard: yes\ncurrent-firmware: 6.49.23\n"
                                               "upgrade-firmware: 6.49.23\n"),
        "/system package update print": Result(0, "installed-version: 6.46.6\n"
                                                  "latest-version: 6.49.23\n"),
        "/system package update install": Result(0, "status: Downloaded, rebooting...\n"),
    })
    drv = driver_for(Host("r", "r", os="routeros"))
    assert await drv.upgrade(r, lambda _l: None) == 0 and drv.rebooting


@pytest.fixture
def engine_stubs(monkeypatch):
    from secnix import engine
    calls: list[str] = []
    state = {"rebooting": False, "reachable_after": 0}

    async def action(db, host, kind, log):
        calls.append(f"action:{kind}:{db.statuses()[0].error}")
        return 0, state["rebooting"]

    async def reachable(db, host):
        calls.append("probe")
        state["reachable_after"] -= 1
        return state["reachable_after"] < 0

    async def check(db, host):
        calls.append("check")
        return CheckResult(ok=True)

    async def no_sleep(_s):
        pass

    monkeypatch.setattr(engine, "_action", action)
    monkeypatch.setattr(engine, "reachable", reachable)
    monkeypatch.setattr(engine, "check_host", check)
    monkeypatch.setattr(engine.asyncio, "sleep", no_sleep)
    db = DB(":memory:")
    h = db.add_host(Host("h", "h", os="debian"))
    db.record_check(h.id, "t", CheckResult(ok=True, updates=[Update("x", "1", "2")]))
    return engine, db, h, calls, state


async def test_upgrade_discards_then_checks(engine_stubs):
    engine, db, h, calls, _ = engine_stubs
    assert await engine.upgrade_host(db, h, lambda _l: None) == 0
    assert calls == ["action:upgrade:awaiting re-check after upgrade", "check"]
    assert host_code(db.statuses()[0]) == UNKNOWN


async def test_rebooting_upgrade_waits_for_host(engine_stubs):
    engine, db, h, calls, state = engine_stubs
    state.update(rebooting=True, reachable_after=2)
    await engine.upgrade_host(db, h, lambda _l: None)
    assert calls[1:] == ["probe", "probe", "probe", "check"]


async def test_reboot_waits_then_gives_up_at_deadline(engine_stubs, monkeypatch):
    engine, db, h, calls, state = engine_stubs
    state.update(rebooting=True, reachable_after=10**6)
    ticks = iter(range(0, 10**6, 100))
    monkeypatch.setattr(engine.time, "monotonic", lambda: next(ticks))
    await engine.reboot_host(db, h, lambda _l: None)
    assert calls[0] == "action:reboot:awaiting re-check after reboot"
    assert calls[-1] == "check" and 1 < calls.count("probe") < 20


OBSD_BROKEN_PKGDB = """\
Warning: couldn't read packing-list from installed package .libs-python-3.13.14
File /var/db/pkg/.libs-python-3.13.14/+CONTENTS does not exist
pkg_add: Can't call method "has" on an undefined value
"""


async def test_openbsd_broken_pkgdb_keeps_syspatch(fake):
    r = fake({
        "uname -r": Result(0, "7.8\n"),
        "kern.version": Result(0, "OpenBSD 7.8 (GENERIC.MP) #1: ...\n"),
        "syspatch -c": Result(0, "003_libssl\n"),
        "pkg_add -u -n": Result(1, "", OBSD_BROKEN_PKGDB),
        "kern.boottime": Result(0, "100\n"),
        "stat -f": Result(0, ""),
    })
    res = await driver_for(Host("o", "o", os="openbsd")).check(r)
    assert res.ok
    assert [u.name for u in res.updates] == ["syspatch:003_libssl"]
    assert "pkg_check" in res.error and res.error.startswith("packages:")
    db = DB(":memory:")
    h = db.add_host(Host("o", "o", os="openbsd"))
    db.record_check(h.id, "t", res)
    assert host_code(db.statuses()[0]) == UNKNOWN


async def test_openbsd_snapshot_is_not_an_error(fake):
    r = fake({
        "uname -r": Result(0, "7.8\n"),
        "kern.version": Result(0, "OpenBSD 7.8-current (GENERIC.MP) #12\n"),
        "pkg_add -u -n": Result(0, "curl-8.15.0->8.16.0: ok\n"),
        "kern.boottime": Result(0, "100\n"),
        "stat -f": Result(0, ""),
    })
    res = await driver_for(Host("o", "o", os="openbsd")).check(r)
    assert res.ok and not res.error and "snapshot" in res.os_version
    assert not any("/usr/sbin/syspatch" in c for c in r.calls)


async def test_upgrade_has_no_timeout(fake):
    seen = []

    class R:
        async def run(self, cmd, timeout=600, on_line=None):
            seen.append(timeout)
            return Result(0, "")
    for os_name in ("debian", "openbsd", "netbsd"):
        await driver_for(Host("x", "x", os=os_name)).upgrade(R(), lambda _l: None)
    assert seen and all(t is None for t in seen)
