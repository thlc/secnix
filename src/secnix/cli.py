import argparse
import asyncio
import getpass
import sys

from secnix import engine, keys, paths
from secnix.db import DB
from secnix.drivers import DRIVERS, escalation_error
from secnix.models import ESCALATIONS, KEY_TYPES, OS_CHOICES, Host
from secnix.report import overall_code, render_json, render_text


def _db() -> DB:
    return DB(paths.db_path())


def _die(msg: str, code: int = 2) -> int:
    print(f"secnix: {msg}", file=sys.stderr)
    return code


def _getpass(prompt: str) -> str:
    if not sys.stdin.isatty():
        raise keys.KeysError("passphrase prompt needs a terminal")
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        raise keys.KeysError("aborted") from None


def _ask_new_passphrase() -> str:
    first = _getpass("New key passphrase: ")
    keys.check_passphrase(first)
    if _getpass("Repeat passphrase: ") != first:
        raise keys.KeysError("passphrases differ")
    return first


def cmd_keys(a) -> int:
    try:
        if a.action == "init":
            if keys.existing_types() and not a.force:
                passphrase = _getpass("Key passphrase: ")
            else:
                passphrase = _ask_new_passphrase()
            for p in keys.init_keys(passphrase, force=a.force):
                print(p)
            if clear := keys.unencrypted_types():
                print(f"warning: id_{', id_'.join(clear)} stored in clear; run 'secnix keys passwd'",
                      file=sys.stderr)
        elif a.action == "passwd":
            old = None if len(keys.unencrypted_types()) == len(keys.existing_types()) \
                else _getpass("Current passphrase: ")
            for p in keys.change_passphrase(old, _ask_new_passphrase()):
                print(f"re-encrypted {p}")
        elif a.action == "load":
            minutes = a.lifetime
            types = asyncio.run(keys.load_into_agent(_getpass("Key passphrase: "), minutes * 60))
            print(f"loaded {', '.join(types)} into ssh-agent for {minutes} min")
        elif a.action == "unload":
            removed = asyncio.run(keys.unload_from_agent())
            print(f"removed {', '.join(removed)}" if removed else "no SecNix key in ssh-agent")
        elif a.action == "status":
            loaded = asyncio.run(keys.agent_status())
            for t in keys.existing_types():
                state = "loaded" if t in loaded else "not loaded"
                enc = "" if keys.is_encrypted(t) else " (UNENCRYPTED on disk)"
                print(f"{t}: {state}{enc}")
            return 0 if loaded else 1
        else:
            for t in [a.type] if a.type else KEY_TYPES:
                print(keys.public_key(t))
    except keys.KeysError as e:
        return _die(str(e))
    return 0


def _host_from_args(a, base: Host | None = None) -> Host:
    h = base or Host(name=a.name, address=a.address or a.name)
    for field in ("address", "port", "username", "os", "escalation", "key_type", "notes"):
        if (v := getattr(a, field, None)) is not None:
            setattr(h, field, v)
    if getattr(a, "disable", False):
        h.enabled = False
    if getattr(a, "enable", False):
        h.enabled = True
    return h


def cmd_host(a) -> int:
    db = _db()
    if a.action == "list":
        for h in db.list_hosts():
            pin = db.get_host_key(h.id)
            print(f"{h.name}\t{h.username}@{h.address}:{h.port}\tos={h.os}\tesc={h.escalation}"
                  f"\tkey={h.key_type}\t{'enabled' if h.enabled else 'disabled'}"
                  f"\thostkey={pin[1] if pin else '-'}")
        return 0
    if a.action == "add":
        if db.get_host(a.name):
            return _die(f"host {a.name} exists")
        h = _host_from_args(a)
        if err := escalation_error(h.os, h.escalation):
            return _die(err)
        db.add_host(h)
        return 0
    h = db.get_host(a.name)
    if not h:
        return _die(f"no host {a.name}")
    if a.action == "rm":
        db.delete_host(h.id)
    elif a.action == "edit":
        h = _host_from_args(a, h)
        if err := escalation_error(h.os, h.escalation):
            return _die(err)
        db.update_host(h)
    elif a.action == "rekey":
        db.forget_host_key(h.id)
        print(f"host key for {h.name} forgotten; next connection pins the new one")
    return 0


def _emit(text: str, copy: bool) -> int:
    from secnix import clipboard
    if not copy:
        print(text, end="")
        return 0
    try:
        print(f"copied ({clipboard.copy(text)})", file=sys.stderr)
    except clipboard.ClipboardError as e:
        return _die(str(e))
    return 0


def cmd_perms(a) -> int:
    from secnix.setup import setup_script
    try:
        text = setup_script(a.os, a.escalation or "auto", a.user, a.key_type)
    except (ValueError, keys.KeysError) as e:
        return _die(str(e))
    return _emit(text, a.copy)


def cmd_setup(a) -> int:
    from secnix.setup import setup_script
    h = _db().get_host(a.name)
    if not h:
        return _die(f"no host {a.name}")
    if h.os == "auto":
        return _die(f"{h.name}: OS unknown; set it (host edit --os) or run check")
    try:
        text = setup_script(h.os, h.escalation, h.username, h.key_type)
    except (ValueError, keys.KeysError) as e:
        return _die(str(e))
    return _emit(text, a.copy)


def _select(db: DB, names: list[str] | None) -> list[Host]:
    hosts = db.list_hosts(enabled_only=not names)
    if names:
        missing = set(names) - {h.name for h in hosts}
        if missing:
            raise SystemExit(_die(f"unknown host(s): {', '.join(sorted(missing))}"))
        hosts = [h for h in hosts if h.name in names]
    return hosts


def _run_checks(db: DB, hosts: list[Host], jobs: int, quiet: bool) -> None:
    try:
        asyncio.run(engine.preflight(hosts))
    except keys.KeysError as e:
        raise SystemExit(_die(str(e), 3)) from None

    def done(h, r):
        if not quiet:
            mark = "✅" if r.ok else "❌"
            print(f"{mark} {h.name}: {len(r.pending)} updates, {r.security_count} security,"
                  f" {r.vulnerable_count} unfixed vulns"
                  + (f" ({r.error})" if r.error else ""), file=sys.stderr)
    asyncio.run(engine.check_hosts(db, hosts, jobs, done))


def cmd_check(a) -> int:
    db = _db()
    _run_checks(db, _select(db, a.host), a.jobs, quiet=False)
    return 0


def cmd_report(a) -> int:
    db = _db()
    hosts = _select(db, a.host)
    if a.refresh:
        _run_checks(db, hosts, a.jobs, quiet=True)
    statuses = db.statuses([h.name for h in hosts])
    if a.format == "json":
        print(render_json(db, statuses))
    else:
        print(render_text(db, statuses, verbose=a.verbose))
    return overall_code(statuses)


def cmd_tui(_a) -> int:
    from secnix.tui.app import SecNixApp
    SecNixApp(_db()).run()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secnix", description="Security HQ over SSH")
    p.set_defaults(func=cmd_tui)
    sub = p.add_subparsers(dest="cmd")

    k = sub.add_parser("keys", help="manage SecNix SSH keys")
    ksub = k.add_subparsers(dest="action", required=True)
    ki = ksub.add_parser("init", help="generate missing ed25519/rsa keys (encrypted)")
    ki.add_argument("--force", action="store_true", help="regenerate all keys")
    ksub.add_parser("passwd", help="set or change the key passphrase")
    kl = ksub.add_parser("load", help="decrypt keys into ssh-agent")
    kl.add_argument("--lifetime", type=int, default=keys.AGENT_LIFETIME // 60, metavar="MIN",
                    help="agent lifetime in minutes (default 60)")
    ksub.add_parser("unload", help="remove SecNix keys from ssh-agent")
    ksub.add_parser("status", help="show whether keys are in ssh-agent (rc 1 if none)")
    ks = ksub.add_parser("show", help="print public key(s)")
    ks.add_argument("type", nargs="?", choices=KEY_TYPES)
    k.set_defaults(func=cmd_keys)

    h = sub.add_parser("host", help="manage inventory")
    hsub = h.add_subparsers(dest="action", required=True)
    hsub.add_parser("list")
    for name in ("add", "edit"):
        x = hsub.add_parser(name)
        x.add_argument("name")
        x.add_argument("--address")
        x.add_argument("--port", type=int)
        x.add_argument("--username", "-u", help="remote account (default secnix)")
        x.add_argument("--os", choices=OS_CHOICES)
        x.add_argument("--escalation", choices=ESCALATIONS)
        x.add_argument("--key-type", dest="key_type", choices=KEY_TYPES)
        x.add_argument("--notes")
        if name == "edit":
            g = x.add_mutually_exclusive_group()
            g.add_argument("--enable", action="store_true")
            g.add_argument("--disable", action="store_true")
    for name in ("rm", "rekey"):
        hsub.add_parser(name).add_argument("name")
    h.set_defaults(func=cmd_host)

    pe = sub.add_parser("perms", help="setup commands for an OS (generic, no host needed)")
    pe.add_argument("os", choices=sorted(DRIVERS))
    pe.add_argument("--escalation", choices=ESCALATIONS)
    pe.add_argument("--user", default="secnix")
    pe.add_argument("--key-type", dest="key_type", default="ed25519", choices=KEY_TYPES)
    pe.add_argument("--copy", action="store_true")
    pe.set_defaults(func=cmd_perms)

    se = sub.add_parser("setup", help="commands to run on a host to grant SecNix access")
    se.add_argument("name")
    se.add_argument("--copy", action="store_true", help="copy to clipboard instead of printing")
    se.set_defaults(func=cmd_setup)

    for name, fn in (("check", cmd_check), ("report", cmd_report)):
        x = sub.add_parser(name)
        x.add_argument("--host", action="append", help="limit to host (repeatable)")
        x.add_argument("--jobs", "-j", type=int, default=engine.DEFAULT_JOBS)
        if name == "report":
            x.add_argument("--refresh", action="store_true", help="check hosts first")
            x.add_argument("--format", choices=("text", "json"), default="text")
            x.add_argument("--verbose", "-v", action="store_true", help="list packages")
        x.set_defaults(func=fn)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.func(a)
