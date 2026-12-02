import asyncio

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.widgets import DataTable, Footer, Header, RichLog

from secnix import engine, keys
from secnix.db import DB
from secnix.drivers import driver_for
from secnix.models import Host
from secnix.report import CRITICAL, UNKNOWN, UPDATES, host_code
from secnix.setup import setup_script
from secnix.tui.screens import Confirm, Details, HostForm, OSPicker, TextView, Unlock

COLUMNS = ("name", "os", "version", "updates", "security", "vulns", "reboot", "last check", "status")
CODE_STYLE = {UPDATES: "yellow", CRITICAL: "bold red", UNKNOWN: "magenta"}
# Fixed 256-colour light yellow: terminal themes often render ANSI "yellow" as orange.
VULNS_ONLY_STYLE = "khaki1"


class SecNixApp(App):
    TITLE = "SecNix"
    SUB_TITLE = "security headquarters"
    CSS_PATH = "app.tcss"
    BINDINGS = [
        Binding("r", "refresh_one", "Check"),
        Binding("R", "refresh_all", "Check all"),
        Binding("u", "upgrade", "Upgrade"),
        Binding("b", "reboot", "Reboot"),
        Binding("a", "add", "Add"),
        Binding("e", "edit", "Edit"),
        Binding("d", "delete", "Delete"),
        Binding("o", "set_os", "OS"),
        Binding("p", "setup", "Setup cmds"),
        Binding("k", "pubkey", "Pubkey"),
        Binding("l", "lock", "Load/unload keys"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, db: DB):
        super().__init__()
        self.db = db
        self.busy: dict[str, str] = {}

    def compose(self) -> ComposeResult:
        yield Header()
        yield DataTable(id="hosts", cursor_type="row", zebra_stripes=True)
        yield RichLog(id="log", wrap=True, markup=False, max_lines=5000)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#hosts", DataTable).add_columns(*COLUMNS)
        self.reload()
        if not keys.existing_types():
            self.notify("no keys: run 'secnix keys init'", severity="error", timeout=30)
            return
        if clear := keys.unencrypted_types():
            self.notify(f"id_{', id_'.join(clear)} NOT passphrase-protected: run 'secnix keys passwd'",
                        severity="error", timeout=30)
        self.with_keys(lambda: None)
        # Keys expire from the agent after their lifetime: keep the title honest.
        self.set_interval(30, lambda: self.run_worker(self._refresh_agent(), group="agent-poll"))

    async def _refresh_agent(self) -> bool:
        """Update title; True when every SecNix key is in the agent."""
        try:
            loaded = set(await keys.agent_status())
        except keys.KeysError as e:
            self.sub_title = f"ssh-agent unavailable: {e}"
            return False
        ok = bool(loaded) and set(keys.existing_types()) <= loaded
        self.sub_title = "keys loaded in ssh-agent" if ok else "keys NOT loaded in ssh-agent"
        return ok

    def with_keys(self, then) -> None:
        """Run `then()` once SecNix keys are in the agent, prompting for the passphrase if needed."""
        async def go() -> None:
            if await self._refresh_agent():
                then()
                return
            if self.sub_title.startswith("ssh-agent unavailable"):
                self.notify(self.sub_title, severity="error", timeout=15)
                return

            def done(ok: bool | None) -> None:
                if ok:
                    self.log_line(f"keys loaded into ssh-agent for {keys.AGENT_LIFETIME // 60} min")
                    self.run_worker(self._refresh_agent(), group="agent-poll")
                    then()
            if not isinstance(self.screen, Unlock):
                self.push_screen(Unlock(), done)
        self.run_worker(go(), group="agent")

    def action_lock(self) -> None:
        async def toggle() -> None:
            if await self._refresh_agent():
                removed = await keys.unload_from_agent()
                self.log_line(f"removed from ssh-agent: {', '.join(removed)}")
                await self._refresh_agent()
            else:
                self.with_keys(lambda: None)
        self.run_worker(toggle(), group="agent")

    @property
    def table(self) -> DataTable:
        return self.query_one("#hosts", DataTable)

    def log_line(self, line: str) -> None:
        self.query_one("#log", RichLog).write(line)

    def reload(self) -> None:
        table = self.table
        keep = table.cursor_row
        table.clear()
        for s in self.db.statuses():
            code = host_code(s)
            style = CODE_STYLE.get(code, "green") if s.ok is not None else "dim"
            if code == UPDATES and not s.updates:
                style = VULNS_ONLY_STYLE
            if not s.enabled:
                style = "dim"
            if s.name in self.busy:
                status = f"{self.busy[s.name]}…"
            elif s.ok is None:
                status = "never checked"
            elif s.error:
                status = s.error
            else:
                status = "ok"
            cells = (s.name, s.os, s.os_version, str(s.updates), str(s.security), str(s.vulnerable),
                     "yes" if s.reboot_required else "", (s.checked_at or "-")[:16].replace("T", " "),
                     status)
            table.add_row(*(Text(c, style=style) for c in cells), key=s.name)
        if table.row_count:
            table.move_cursor(row=min(keep, table.row_count - 1))

    def selected(self) -> Host | None:
        if not self.table.row_count:
            return None
        name = self.table.coordinate_to_cell_key(self.table.cursor_coordinate).row_key.value
        return self.db.get_host(name)

    def _start(self, host: Host, what: str) -> bool:
        if host.name in self.busy:
            self.notify(f"{host.name} busy: {self.busy[host.name]}", severity="warning")
            return False
        self.busy[host.name] = what
        self.reload()
        return True

    def _end(self, host: Host) -> None:
        self.busy.pop(host.name, None)
        self.reload()

    async def _check(self, host: Host) -> None:
        try:
            r = await engine.check_host(self.db, host)
            mark = "✅" if r.ok else "❌"
            self.log_line(f"{mark} {host.name}: {len(r.pending)} updates, {r.security_count} security,"
                          f" {r.vulnerable_count} unfixed vulns"
                          + (f" — {r.error}" if r.error else ""))
        finally:
            self._end(host)

    def action_refresh_one(self) -> None:
        if h := self.selected():
            self.with_keys(lambda: self._start(h, "checking") and self.run_worker(
                self._check(h), group="check"))

    def action_refresh_all(self) -> None:
        self.with_keys(self._refresh_all)

    def _refresh_all(self) -> None:
        hosts = [h for h in self.db.list_hosts(enabled_only=True) if h.name not in self.busy]
        for h in hosts:
            self.busy[h.name] = "checking"
        self.reload()

        async def all_() -> None:
            sem = asyncio.Semaphore(engine.DEFAULT_JOBS)

            async def one(h: Host) -> None:
                async with sem:
                    await self._check(h)
            await asyncio.gather(*(one(h) for h in hosts))
        self.run_worker(all_(), group="check")

    def action_upgrade(self) -> None:
        h = self.selected()
        if not h:
            return
        status = next((s for s in self.db.statuses([h.name])), None)
        if h.os == "auto" or not status or not status.ok:
            self.notify("run a successful check first (r)", severity="warning")
            return
        updates = self.db.latest_updates(h.id)
        if not updates:
            self.notify(f"{h.name}: no pending updates")
            return
        steps = driver_for(h).upgrade_steps()
        body = "\n".join(
            [f"{u.kind:<9} {u.name} {u.current} -> {u.available}" for u in updates]
            + ["", "Commands:"] + [f"  {c}" for c in steps]
            + (["", "RouterOS reboots automatically after install."] if h.os == "routeros" else [])
        )
        self.push_screen(Confirm(f"Upgrade {h.name}?", body),
                         lambda ok: ok and self.with_keys(lambda: self._run_action(h, "upgrade")))

    def action_reboot(self) -> None:
        if h := self.selected():
            self.push_screen(
                Confirm(f"Reboot {h.name}?", f"{h.username}@{h.address} will reboot now.",
                        require=h.name),
                lambda ok: ok and self.with_keys(lambda: self._run_action(h, "reboot")),
            )

    async def action_quit(self) -> None:
        running = sorted(n for n, what in self.busy.items() if what.startswith("upgrade"))
        if not running:
            self.exit()
            return
        self.push_screen(
            Confirm("Upgrade in progress",
                    f"Upgrade running on: {', '.join(running)}.\n"
                    "Quitting drops the SSH session and kills the package manager midway,\n"
                    "which can corrupt the host's package database. Quit anyway?"),
            lambda ok: ok and self.exit(),
        )

    def _run_action(self, h: Host, kind: str) -> None:
        if not self._start(h, f"{kind} running"):
            return

        async def go() -> None:
            prefix = f"[{h.name}] "
            try:
                fn = engine.upgrade_host if kind == "upgrade" else engine.reboot_host
                rc = await fn(self.db, h, lambda line: self.log_line(prefix + line))
                self.notify(f"{h.name}: {kind} rc={rc}", severity="information" if rc == 0 else "error")
            finally:
                self._end(h)
        self.run_worker(go(), group="action")

    def _taken(self) -> set[str]:
        return {h.name for h in self.db.list_hosts()}

    def action_add(self) -> None:
        def saved(h: Host | None) -> None:
            if h:
                self.db.add_host(h)
                self.reload()
        self.push_screen(HostForm(taken=self._taken()), saved)

    def action_edit(self) -> None:
        if not (h := self.selected()):
            return

        def saved(new: Host | None) -> None:
            if new:
                if (new.address, new.port) != (h.address, h.port):
                    self.db.forget_host_key(new.id)
                self.db.update_host(new)
                self.reload()
        self.push_screen(HostForm(h, taken=self._taken()), saved)

    def action_delete(self) -> None:
        if h := self.selected():
            def done(ok: bool) -> None:
                if ok:
                    self.db.delete_host(h.id)
                    self.reload()
            self.push_screen(Confirm(f"Delete {h.name}?", "Host and its history will be removed."),
                             done)

    def action_set_os(self) -> None:
        if not (h := self.selected()):
            return

        def picked(os_name: str | None) -> None:
            if os_name and os_name != h.os:
                h.os = os_name
                self.db.update_host(h)
                self.log_line(f"{h.name}: OS set to {os_name}")
                self.reload()
        self.push_screen(OSPicker(h), picked)

    def action_setup(self) -> None:
        if not (h := self.selected()):
            return
        if h.os == "auto":
            self.notify("set the OS first (o) or run a check (r)", severity="warning")
            return
        try:
            text = setup_script(h.os, h.escalation, h.username, h.key_type)
        except (ValueError, keys.KeysError) as e:
            self.notify(str(e), severity="error")
            return
        self.push_screen(TextView(f"Grant SecNix access on {h.name} ({h.os})", text))

    def action_pubkey(self) -> None:
        h = self.selected()
        key_type = h.key_type if h else "ed25519"
        try:
            text = keys.public_key(key_type)
        except keys.KeysError as e:
            text = str(e)
        self.push_screen(TextView(f"SecNix public key ({key_type})", text))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        h = self.db.get_host(event.row_key.value)
        if not h:
            return
        s = next(iter(self.db.statuses([h.name])), None)
        summary = ""
        if s and s.ok is not None:
            summary = f"{s.os_version}  checked {s.checked_at}" + (f"  error: {s.error}" if s.error else "")
        last = self.db.last_action(h.id)
        log = f"{last['kind']} {last['started_at']} rc={last['rc']}\n{last['log']}" if last else ""
        self.push_screen(Details(h, summary, self.db.latest_updates(h.id), log))
