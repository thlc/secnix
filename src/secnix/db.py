import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from secnix.models import CheckResult, Host, Update

SCHEMA_V1 = """
CREATE TABLE hosts (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    address TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22,
    username TEXT NOT NULL,
    os TEXT NOT NULL DEFAULT 'auto',
    escalation TEXT NOT NULL DEFAULT 'auto',
    key_type TEXT NOT NULL DEFAULT 'ed25519',
    enabled INTEGER NOT NULL DEFAULT 1,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE host_keys (
    host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    alg TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    first_seen TEXT NOT NULL
);
CREATE TABLE checks (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    ok INTEGER NOT NULL,
    os_version TEXT NOT NULL DEFAULT '',
    reboot_required INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX checks_host ON checks(host_id, id);
CREATE TABLE updates (
    check_id INTEGER NOT NULL REFERENCES checks(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    current TEXT NOT NULL,
    available TEXT NOT NULL,
    kind TEXT NOT NULL
);
CREATE INDEX updates_check ON updates(check_id);
CREATE TABLE actions (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    rc INTEGER,
    log TEXT NOT NULL DEFAULT ''
);
CREATE VIEW latest_status AS
SELECT h.id AS host_id, h.name, h.address, h.os, h.enabled,
       c.id AS check_id, c.finished_at, c.ok, c.os_version, c.reboot_required, c.error,
       (SELECT COUNT(*) FROM updates u WHERE u.check_id = c.id) AS updates,
       (SELECT COUNT(*) FROM updates u WHERE u.check_id = c.id AND u.kind = 'security') AS security
FROM hosts h
LEFT JOIN checks c ON c.id = (SELECT MAX(id) FROM checks WHERE host_id = h.id);
"""

SCHEMA_V2 = """
ALTER TABLE hosts ADD COLUMN check_username TEXT NOT NULL DEFAULT 'secnix-ro';
"""

SCHEMA_V3 = """
ALTER TABLE hosts DROP COLUMN check_username;
UPDATE hosts SET key_type = 'ed25519' WHERE key_type NOT IN ('ed25519', 'rsa');
"""

SCHEMA_V4 = """
UPDATE hosts SET escalation = 'auto' WHERE os IN ('openbsd', 'freebsd') AND escalation = 'sudo';
"""

SCHEMA_V5 = """
UPDATE updates SET kind = 'vulnerable' WHERE available = '(no fix)';
DROP VIEW latest_status;
CREATE VIEW latest_status AS
SELECT h.id AS host_id, h.name, h.address, h.os, h.enabled,
       c.id AS check_id, c.finished_at, c.ok, c.os_version, c.reboot_required, c.error,
       (SELECT COUNT(*) FROM updates u WHERE u.check_id = c.id AND u.kind != 'vulnerable') AS updates,
       (SELECT COUNT(*) FROM updates u WHERE u.check_id = c.id AND u.kind = 'security') AS security,
       (SELECT COUNT(*) FROM updates u WHERE u.check_id = c.id AND u.kind = 'vulnerable') AS vulnerable
FROM hosts h
LEFT JOIN checks c ON c.id = (SELECT MAX(id) FROM checks WHERE host_id = h.id);
"""

MIGRATIONS = [SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5]


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Status:
    host_id: int
    name: str
    address: str
    os: str
    enabled: bool
    checked_at: str | None
    ok: bool | None
    os_version: str
    reboot_required: bool
    error: str
    updates: int
    security: int
    vulnerable: int = 0


class DB:
    def __init__(self, path: Path | str):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._migrate()

    def _migrate(self) -> None:
        version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        for i, script in enumerate(MIGRATIONS[version:], start=version + 1):
            with self.conn:
                self.conn.executescript(script)
                self.conn.execute(f"PRAGMA user_version = {i}")

    def close(self) -> None:
        self.conn.close()

    @staticmethod
    def _host(row: sqlite3.Row) -> Host:
        return Host(
            id=row["id"], name=row["name"], address=row["address"], port=row["port"],
            username=row["username"], os=row["os"], escalation=row["escalation"],
            key_type=row["key_type"], enabled=bool(row["enabled"]), notes=row["notes"],
        )

    def add_host(self, h: Host) -> Host:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO hosts (name, address, port, username, os, escalation, key_type,"
                " enabled, notes, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (h.name, h.address, h.port, h.username, h.os, h.escalation, h.key_type,
                 int(h.enabled), h.notes, now()),
            )
        h.id = cur.lastrowid
        return h

    def update_host(self, h: Host) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE hosts SET name=?, address=?, port=?, username=?, os=?, escalation=?,"
                " key_type=?, enabled=?, notes=? WHERE id=?",
                (h.name, h.address, h.port, h.username, h.os, h.escalation, h.key_type,
                 int(h.enabled), h.notes, h.id),
            )

    def delete_host(self, host_id: int) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM hosts WHERE id=?", (host_id,))

    def list_hosts(self, enabled_only: bool = False) -> list[Host]:
        sql = "SELECT * FROM hosts" + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY name"
        return [self._host(r) for r in self.conn.execute(sql)]

    def get_host(self, name: str) -> Host | None:
        row = self.conn.execute("SELECT * FROM hosts WHERE name=?", (name,)).fetchone()
        return self._host(row) if row else None

    def get_host_by_id(self, host_id: int) -> Host | None:
        row = self.conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
        return self._host(row) if row else None

    def set_detected_os(self, host_id: int, os_name: str) -> None:
        with self.conn:
            self.conn.execute("UPDATE hosts SET os=? WHERE id=?", (os_name, host_id))

    def get_host_key(self, host_id: int) -> tuple[str, str] | None:
        row = self.conn.execute(
            "SELECT alg, fingerprint FROM host_keys WHERE host_id=?", (host_id,)
        ).fetchone()
        return (row["alg"], row["fingerprint"]) if row else None

    def set_host_key(self, host_id: int, alg: str, fingerprint: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO host_keys (host_id, alg, fingerprint, first_seen)"
                " VALUES (?,?,?,?)",
                (host_id, alg, fingerprint, now()),
            )

    def forget_host_key(self, host_id: int) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM host_keys WHERE host_id=?", (host_id,))

    def record_check(self, host_id: int, started_at: str, result: CheckResult) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO checks (host_id, started_at, finished_at, ok, os_version,"
                " reboot_required, error) VALUES (?,?,?,?,?,?,?)",
                (host_id, started_at, now(), int(result.ok), result.os_version,
                 int(result.reboot_required), result.error),
            )
            check_id = cur.lastrowid
            self.conn.executemany(
                "INSERT INTO updates (check_id, name, current, available, kind) VALUES (?,?,?,?,?)",
                [(check_id, u.name, u.current, u.available, u.kind) for u in result.updates],
            )
        return check_id

    def statuses(self, names: list[str] | None = None) -> list[Status]:
        rows = self.conn.execute("SELECT * FROM latest_status ORDER BY name").fetchall()
        out = [
            Status(
                host_id=r["host_id"], name=r["name"], address=r["address"], os=r["os"],
                enabled=bool(r["enabled"]), checked_at=r["finished_at"],
                ok=None if r["ok"] is None else bool(r["ok"]),
                os_version=r["os_version"] or "", reboot_required=bool(r["reboot_required"]),
                error=r["error"] or "", updates=r["updates"] or 0, security=r["security"] or 0,
                vulnerable=r["vulnerable"] or 0,
            )
            for r in rows
        ]
        return [s for s in out if names is None or s.name in names]

    def latest_updates(self, host_id: int) -> list[Update]:
        rows = self.conn.execute(
            "SELECT u.* FROM updates u WHERE u.check_id ="
            " (SELECT MAX(id) FROM checks WHERE host_id=?) ORDER BY kind, name",
            (host_id,),
        )
        return [Update(r["name"], r["current"], r["available"], r["kind"]) for r in rows]

    def start_action(self, host_id: int, kind: str) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO actions (host_id, kind, started_at) VALUES (?,?,?)",
                (host_id, kind, now()),
            )
        return cur.lastrowid

    def finish_action(self, action_id: int, rc: int, log: str) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE actions SET finished_at=?, rc=?, log=? WHERE id=?",
                (now(), rc, log, action_id),
            )

    def last_action(self, host_id: int) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM actions WHERE host_id=? ORDER BY id DESC LIMIT 1", (host_id,)
        ).fetchone()
