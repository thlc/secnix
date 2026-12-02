from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import (Button, Checkbox, DataTable, Footer, Input, Label, OptionList,
                             Select, Static, TextArea)
from textual.widgets.option_list import Option

from secnix import clipboard, keys

from secnix.drivers import escalation_error
from secnix.models import ESCALATIONS, KEY_TYPES, OS_CHOICES, Host, Update


class HostForm(ModalScreen[Host | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, host: Host | None = None, taken: set[str] | None = None):
        super().__init__()
        self.host = host
        self.taken = (taken or set()) - ({host.name} if host else set())

    def compose(self) -> ComposeResult:
        h = self.host or Host(name="", address="")
        with Vertical(id="dialog"):
            yield Label("Edit host" if self.host else "Add host", classes="title")
            yield Label("Name")
            yield Input(h.name, id="name")
            yield Label("Address (DNS or IP)")
            yield Input(h.address, id="address")
            with Horizontal(classes="row"):
                with Vertical():
                    yield Label("Port")
                    yield Input(str(h.port), id="port", type="integer")
                with Vertical():
                    yield Label("Username")
                    yield Input(h.username, id="username")
            with Horizontal(classes="row"):
                with Vertical():
                    yield Label("OS")
                    yield Select([(o, o) for o in OS_CHOICES], value=h.os, id="os",
                                 allow_blank=False)
                with Vertical():
                    yield Label("Escalation")
                    yield Select([(e, e) for e in ESCALATIONS], value=h.escalation,
                                 id="escalation", allow_blank=False)
                with Vertical():
                    yield Label("Key")
                    yield Select([(k, k) for k in KEY_TYPES], value=h.key_type,
                                 id="key_type", allow_blank=False)
            yield Label("Notes")
            yield Input(h.notes, id="notes")
            yield Checkbox("Enabled", h.enabled, id="enabled")
            yield Static("", id="error")
            with Horizontal(classes="buttons"):
                yield Button("Save", variant="primary", id="save")
                yield Button("Cancel", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        v = lambda i: self.query_one(f"#{i}").value  # noqa: E731
        name, address = v("name").strip(), v("address").strip()
        error = ""
        if not name or not address:
            error = "name and address required"
        elif name in self.taken:
            error = f"host {name} exists"
        elif not str(v("port")).isdigit():
            error = "port must be a number"
        elif esc_error := escalation_error(v("os"), v("escalation")):
            error = esc_error
        if error:
            self.query_one("#error", Static).update(f"[red]{error}[/]")
            return
        h = self.host or Host(name=name, address=address)
        h.name, h.address, h.port = name, address, int(v("port"))
        h.username = v("username").strip() or "secnix"
        h.os, h.escalation, h.key_type = v("os"), v("escalation"), v("key_type")
        h.notes, h.enabled = v("notes"), v("enabled")
        self.dismiss(h)

    def action_cancel(self) -> None:
        self.dismiss(None)


class Confirm(ModalScreen[bool]):
    """Yes/no dialog; with `require` set, the user must type that text to confirm."""

    BINDINGS = [Binding("escape", "no", "Cancel")]

    def __init__(self, title: str, body: str, require: str | None = None):
        super().__init__()
        self.title_text, self.body, self.require = title, body, require

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label(self.title_text, classes="title")
            with VerticalScroll(id="confirm-body"):
                yield Static(self.body, markup=False)
            if self.require:
                yield Label(f"Type '{self.require}' to confirm")
                yield Input(id="require")
            with Horizontal(classes="buttons"):
                yield Button("Confirm", variant="error", id="yes")
                yield Button("Cancel", id="no")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "yes":
            if self.require and self.query_one("#require", Input).value != self.require:
                self.app.bell()
                return
            self.dismiss(True)
        else:
            self.dismiss(False)

    def action_no(self) -> None:
        self.dismiss(False)


class TextView(ModalScreen[None]):
    BINDINGS = [Binding("escape", "close", "Close"), Binding("c", "copy", "Copy")]

    def __init__(self, title: str, text: str):
        super().__init__()
        self.title_text, self.text = title, text

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog", classes="wide"):
            yield Label(self.title_text, classes="title")
            yield TextArea(self.text, read_only=True, id="text")
            with Horizontal(classes="buttons"):
                yield Label("c: copy all   esc: close", classes="hint")
                yield Button("Copy", variant="primary", id="copy")
                yield Button("Close", id="close")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "copy":
            self.action_copy()
        else:
            self.dismiss(None)

    def action_copy(self) -> None:
        try:
            tool = clipboard.copy(self.text)
        except clipboard.ClipboardError as e:
            # Terminal OSC 52 fallback: works over SSH if the terminal allows it.
            self.app.copy_to_clipboard(self.text)
            self.notify(f"{e}; sent via terminal (OSC 52)", severity="warning")
            return
        self.notify(f"copied to clipboard ({tool})")

    def action_close(self) -> None:
        self.dismiss(None)


class OSPicker(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, host: Host):
        super().__init__()
        self.host = host

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label(f"OS type for {self.host.name} (current: {self.host.os})", classes="title")
            options = OptionList(*(Option(o, id=o) for o in OS_CHOICES), id="oslist")
            yield options

    def on_mount(self) -> None:
        ol = self.query_one("#oslist", OptionList)
        ol.highlighted = OS_CHOICES.index(self.host.os) if self.host.os in OS_CHOICES else 0
        ol.focus()

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(event.option.id)

    def action_cancel(self) -> None:
        self.dismiss(None)


class Details(Screen[None]):
    BINDINGS = [Binding("escape,q", "app.pop_screen", "Back")]

    def __init__(self, host: Host, summary: str, updates: list[Update], last_log: str):
        super().__init__()
        self.host, self.summary, self.updates, self.last_log = host, summary, updates, last_log

    def compose(self) -> ComposeResult:
        yield Label(f"{self.host.name}  {self.summary}", classes="title")
        table = DataTable(id="updates", cursor_type="row", zebra_stripes=True)
        table.add_columns("kind", "package", "current", "available")
        for u in self.updates:
            style = {"security": "bold red", "firmware": "yellow", "base": "cyan",
                     "vulnerable": "magenta"}.get(u.kind, "")
            table.add_row(f"[{style}]{u.kind}[/]" if style else u.kind, u.name, u.current, u.available)
        yield table
        yield Label("Last action log", classes="title")
        yield TextArea(self.last_log or "(none)", read_only=True, id="lastlog")
        yield Footer()


class Unlock(ModalScreen[bool]):
    """Ask the key passphrase and load the keys into ssh-agent. True once loaded, False if skipped."""

    BINDINGS = [Binding("escape", "skip", "Skip")]

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label("Load SecNix keys into ssh-agent", classes="title")
            yield Static(f"Keys stay in the agent for {keys.AGENT_LIFETIME // 60} min. "
                         "Without them, check, upgrade and reboot are unavailable.")
            yield Input(password=True, placeholder="passphrase", id="passphrase")
            yield Static("", id="error")
            with Horizontal(classes="buttons"):
                yield Button("Load", variant="primary", id="unlock")
                yield Button("Skip", id="skip")

    def on_mount(self) -> None:
        self.query_one("#passphrase", Input).focus()

    async def _try(self) -> None:
        field = self.query_one("#passphrase", Input)
        error = self.query_one("#error", Static)
        field.disabled = True
        error.update("decrypting…")
        try:
            await keys.load_into_agent(field.value)
        except keys.KeysError as e:
            field.value = ""
            field.disabled = False
            field.focus()
            error.update(f"[red]{e}[/]")
            return
        self.dismiss(True)

    async def on_input_submitted(self, _event: Input.Submitted) -> None:
        await self._try()

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "unlock":
            await self._try()
        else:
            self.dismiss(False)

    def action_skip(self) -> None:
        self.dismiss(False)
