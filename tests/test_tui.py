from textual.widgets import DataTable

from secnix.db import DB
from secnix.models import CheckResult, Host, Update
from secnix.tui.app import SecNixApp
from secnix.tui.screens import Details, HostForm, OSPicker, TextView, Unlock

from tests.conftest import PASS, until


async def test_tui_basic(agent):
    from secnix import keys
    keys.init_keys(PASS)
    db = DB(":memory:")
    h = db.add_host(Host("deb1", "192.0.2.10", os="debian"))
    db.add_host(Host("obsd", "192.0.2.11", os="openbsd"))
    db.record_check(h.id, "t", CheckResult(ok=True, os_version="Debian 13",
                                           updates=[Update("openssl", "1", "2", "security")]))
    app = SecNixApp(db)
    async with app.run_test(size=(140, 40)) as pilot:
        await until(pilot, lambda: isinstance(app.screen, Unlock))
        await pilot.press(*"wrong-pass", "enter")
        await until(pilot, lambda: "cannot decrypt" in str(
            app.screen.query_one("#error").render()))
        assert await keys.agent_status() == []
        app.screen.query_one("#passphrase").value = PASS
        await pilot.press("enter")
        await until(pilot, lambda: not isinstance(app.screen, Unlock))
        assert await keys.agent_status() == ["ed25519", "rsa"]
        await until(pilot, lambda: app.sub_title == "keys loaded in ssh-agent")
        await pilot.press("l")
        await until(pilot, lambda: app.sub_title == "keys NOT loaded in ssh-agent")
        assert await keys.agent_status() == []
        await pilot.press("r")
        await until(pilot, lambda: isinstance(app.screen, Unlock))
        await pilot.press("escape")
        table = app.query_one("#hosts", DataTable)
        assert table.row_count == 2
        await pilot.press("p")
        assert isinstance(app.screen, TextView)
        await pilot.press("escape")
        await pilot.press("a")
        assert isinstance(app.screen, HostForm)
        await pilot.press("escape")
        await pilot.press("enter")
        assert isinstance(app.screen, Details)
        await pilot.press("escape")
        await pilot.press("u")
        assert app.screen.__class__.__name__ == "Confirm"
        await pilot.press("escape")


async def test_tui_add_host():
    db = DB(":memory:")
    app = SecNixApp(db)
    async with app.run_test(size=(140, 50)) as pilot:
        await pilot.press("a")
        app.screen.query_one("#name").value = "fw1"
        app.screen.query_one("#address").value = "192.0.2.1"
        app.screen.query_one("#os").value = "routeros"
        app.screen.query_one("#key_type").value = "rsa"
        await pilot.click("#save")
        await pilot.pause()
        h = db.get_host("fw1")
        assert h and h.os == "routeros" and h.key_type == "rsa" and h.username == "secnix"
        assert app.query_one("#hosts", DataTable).row_count == 1


async def test_tui_set_os_and_copy_setup(monkeypatch, agent):
    from secnix import clipboard, keys
    keys.init_keys(PASS)
    copied = []
    monkeypatch.setattr(clipboard, "copy", lambda t: copied.append(t) or "wl-copy")
    db = DB(":memory:")
    db.add_host(Host("h1", "192.0.2.5"))
    app = SecNixApp(db)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: isinstance(app.screen, Unlock))
        await pilot.press("escape")
        await pilot.press("p")
        assert not isinstance(app.screen, TextView)
        await pilot.press("o")
        assert isinstance(app.screen, OSPicker)
        await pilot.press("down", "down", "enter")
        assert db.get_host("h1").os == "openbsd"
        await pilot.press("p")
        assert isinstance(app.screen, TextView)
        await pilot.press("c")
        await pilot.pause()
        assert copied and "/etc/doas.conf" in copied[0] and "ssh-ed25519 " in copied[0]
