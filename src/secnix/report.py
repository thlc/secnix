import json
from dataclasses import asdict

from secnix.db import DB, Status

OK, UPDATES, CRITICAL, UNKNOWN = 0, 1, 2, 3
LABELS = {OK: "OK", UPDATES: "UPDATES", CRITICAL: "SECURITY", UNKNOWN: "ERROR"}


def host_code(s: Status) -> int:
    # A partial check (ok with error) still means the update list may be incomplete.
    if s.ok is None or not s.ok or s.error:
        return UNKNOWN
    if s.security or s.reboot_required:
        return CRITICAL
    if s.updates or s.vulnerable:
        return UPDATES
    return OK


def overall_code(statuses: list[Status]) -> int:
    return max((host_code(s) for s in statuses if s.enabled), default=OK)


def render_text(db: DB, statuses: list[Status], verbose: bool = False) -> str:
    cols = ("HOST", "OS", "VERSION", "UPD", "SEC", "VULN", "REBOOT", "CHECKED", "STATE")
    rows = []
    for s in statuses:
        state = "never checked" if s.ok is None else LABELS[host_code(s)]
        if s.error:
            state += f": {s.error}"
        rows.append((s.name, s.os, s.os_version, str(s.updates), str(s.security), str(s.vulnerable),
                     "yes" if s.reboot_required else "", s.checked_at or "-", state))
    widths = [max(len(c), *(len(r[i]) for r in rows)) if rows else len(c)
              for i, c in enumerate(cols)]
    fmt = lambda r: "  ".join(v.ljust(w) for v, w in zip(r, widths)).rstrip()  # noqa: E731
    lines = [fmt(cols)] + [fmt(r) for r in rows]
    if verbose:
        for s in statuses:
            ups = db.latest_updates(s.host_id)
            if ups:
                lines.append(f"\n[{s.name}]")
                lines += [f"  {u.kind:<9} {u.name} {u.current} -> {u.available}" for u in ups]
    return "\n".join(lines)


def render_json(db: DB, statuses: list[Status]) -> str:
    out = []
    for s in statuses:
        d = asdict(s)
        d["code"] = host_code(s)
        d["update_list"] = [asdict(u) for u in db.latest_updates(s.host_id)]
        out.append(d)
    return json.dumps({"code": overall_code(statuses), "hosts": out}, indent=2)
