import asyncssh
import pytest

from secnix import keys
from secnix.db import DB
from secnix.engine import check_host, preflight, upgrade_host
from secnix.models import Host

from tests.conftest import PASS
from tests.test_parsers import APT_SIM

RESPONSES = {
    "uname -s": (0, "Linux\n"),
    "test -e /etc/debian_version": (0, ""),
    "cat /etc/os-release": (0, 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n'),
    "/usr/bin/sudo -n /usr/bin/apt-get update -qq": (0, ""),
    "/usr/bin/apt-get -s -o Debug::NoLocking=1 upgrade --with-new-pkgs": (0, APT_SIM),
    "test -e /var/run/reboot-required": (1, ""),
}


async def handle(process: asyncssh.SSHServerProcess) -> None:
    cmd = process.command or ""
    if cmd.startswith("/usr/bin/sudo -n DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get -y"):
        process.stdout.write("Setting up openssl ...\nSetting up libssl3t64 ...\n")
        process.exit(0)
        return
    rc, out = RESPONSES.get(cmd, (127, f"unknown {cmd}\n"))
    process.stdout.write(out)
    process.exit(rc)


@pytest.fixture
async def server(tmp_path, monkeypatch, agent):
    monkeypatch.setenv("SECNIX_HOME", str(tmp_path))
    keys.init_keys(PASS)
    authorized = asyncssh.import_authorized_keys(
        "\n".join(keys.public_key(t) for t in keys.KEY_SPECS) + "\n")
    hostkey = asyncssh.generate_private_key("ssh-ed25519")
    srv = await asyncssh.listen("127.0.0.1", 0, server_host_keys=[hostkey],
                                authorized_client_keys=authorized, process_factory=handle)
    yield srv.sockets[0].getsockname()[1], hostkey
    srv.close()
    await srv.wait_closed()


async def test_requires_agent_keys(server, tmp_path):
    port, _ = server
    db = DB(tmp_path / "t.db")
    h = db.add_host(Host("local", "127.0.0.1", port=port))
    with pytest.raises(keys.KeysNotLoaded):
        await preflight([h])
    res = await check_host(db, h)
    assert not res.ok and "not in ssh-agent" in res.error
    assert db.statuses()[0].ok is None, "key problems must not be recorded as host status"


@pytest.mark.parametrize("key_type", ["ed25519", "rsa"])
async def test_check_and_upgrade_over_ssh(server, tmp_path, key_type):
    port, hostkey = server
    await keys.load_into_agent(PASS)
    db = DB(tmp_path / "t.db")
    h = db.add_host(Host("local", "127.0.0.1", port=port, key_type=key_type))
    await preflight([h])
    res = await check_host(db, h)
    assert res.ok, res.error
    assert db.get_host("local").os == "debian"
    assert res.security_count == 2 and not res.reboot_required
    assert db.get_host_key(h.id)[1] == hostkey.get_fingerprint("sha256")

    lines: list[str] = []
    rc = await upgrade_host(db, db.get_host("local"), lines.append)
    assert rc == 0, lines
    assert any("Setting up openssl" in line for line in lines)
    assert db.last_action(h.id)["rc"] == 0


async def test_host_key_mismatch(server, tmp_path):
    port, _ = server
    await keys.load_into_agent(PASS)
    db = DB(tmp_path / "t.db")
    h = db.add_host(Host("local", "127.0.0.1", port=port, os="debian"))
    db.set_host_key(h.id, "ssh-ed25519", "SHA256:not-the-real-one")
    res = await check_host(db, h)
    assert not res.ok and "host key changed" in res.error


async def test_unreachable(tmp_path, monkeypatch, agent):
    monkeypatch.setenv("SECNIX_HOME", str(tmp_path))
    keys.init_keys(PASS)
    await keys.load_into_agent(PASS)
    db = DB(tmp_path / "t.db")
    h = db.add_host(Host("dead", "127.0.0.1", port=1, os="debian"))
    res = await check_host(db, h)
    assert not res.ok and res.error
