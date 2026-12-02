import re
import shlex
from dataclasses import dataclass


@dataclass(frozen=True)
class PrivCmd:
    argv: tuple[str, ...]
    env: tuple[tuple[str, str], ...] = ()


ESC_BIN = {
    "debian": {"sudo": "/usr/bin/sudo", "doas": "/usr/bin/doas"},
    "openbsd": {"doas": "/usr/bin/doas"},
    "freebsd": {"doas": "/usr/local/bin/doas"},
    "netbsd": {"sudo": "/usr/pkg/bin/sudo", "doas": "/usr/pkg/bin/doas"},
}

CONF_PATH = {
    "debian": {"sudo": "/etc/sudoers.d/secnix", "doas": "/etc/doas.conf"},
    "openbsd": {"doas": "/etc/doas.conf"},
    "freebsd": {"doas": "/usr/local/etc/doas.conf"},
    "netbsd": {"sudo": "/usr/pkg/etc/sudoers.d/secnix", "doas": "/usr/pkg/etc/doas.conf"},
}


def wrap(cmd: PrivCmd, mode: str, os_name: str) -> str:
    argv = " ".join(shlex.quote(a) for a in cmd.argv)
    env = " ".join(f"{k}={shlex.quote(v)}" for k, v in cmd.env)
    if mode == "sudo":
        return " ".join(p for p in (ESC_BIN[os_name]["sudo"], "-n", env, argv) if p)
    if mode == "doas":
        # doas cannot take VAR=value on its command line; the rule's setenv provides it.
        return f"{ESC_BIN[os_name]['doas']} -n {argv}"
    if mode == "none":
        return f"env {env} {argv}" if env else argv
    raise ValueError(f"unknown escalation {mode!r}")


def _sudoers_escape(arg: str) -> str:
    return re.sub(r"([\\,:=])", r"\\\1", arg)


def sudoers_line(user: str, cmd: PrivCmd) -> str:
    tags = "NOPASSWD:SETENV:" if cmd.env else "NOPASSWD:"
    args = " ".join(_sudoers_escape(a) for a in cmd.argv[1:]) or '""'
    return f"{user} ALL=(root) {tags} {cmd.argv[0]} {args}"


def doas_line(user: str, cmd: PrivCmd) -> str:
    opts = "nopass"
    if cmd.env:
        opts += " setenv { " + " ".join(f"{k}={v}" for k, v in cmd.env) + " }"
    args = " ".join(cmd.argv[1:])
    return f"permit {opts} {user} as root cmd {cmd.argv[0]} args {args}".rstrip()


def rule_lines(mode: str, user: str, cmds: list[PrivCmd]) -> list[str]:
    unique = list(dict.fromkeys(cmds))
    line = sudoers_line if mode == "sudo" else doas_line
    return [line(user, c) for c in unique]

