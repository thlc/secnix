from dataclasses import dataclass, field

OS_CHOICES = ("auto", "debian", "openbsd", "freebsd", "netbsd", "routeros")
ESCALATIONS = ("auto", "sudo", "doas", "none")
KEY_TYPES = ("ed25519", "rsa")
# "vulnerable": known vulnerability with no fixed version available; not an update.
UPDATE_KINDS = ("security", "package", "base", "firmware", "vulnerable")


@dataclass
class Host:
    name: str
    address: str
    port: int = 22
    username: str = "secnix"
    os: str = "auto"
    escalation: str = "auto"
    key_type: str = "ed25519"
    enabled: bool = True
    notes: str = ""
    id: int | None = None


@dataclass
class Update:
    name: str
    current: str
    available: str
    kind: str = "package"


@dataclass
class CheckResult:
    ok: bool
    os_version: str = ""
    reboot_required: bool = False
    updates: list[Update] = field(default_factory=list)
    error: str = ""

    @property
    def pending(self) -> list[Update]:
        return [u for u in self.updates if u.kind != "vulnerable"]

    @property
    def vulnerable_count(self) -> int:
        return sum(1 for u in self.updates if u.kind == "vulnerable")

    @property
    def security_count(self) -> int:
        return sum(1 for u in self.updates if u.kind == "security")
