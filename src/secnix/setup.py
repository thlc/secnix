"""Shell commands an admin runs on a target host to grant SecNix access."""

import shlex

from secnix import keys
from secnix.drivers import DRIVERS
from secnix.escalation import CONF_PATH, rule_lines

USERADD = {
    "debian": "id {u} >/dev/null 2>&1 || useradd --create-home --shell /bin/sh {u}",
    "openbsd": "id {u} >/dev/null 2>&1 || useradd -m -s /bin/ksh {u}",
    "freebsd": "id {u} >/dev/null 2>&1 || pw useradd {u} -m -s /bin/sh -w no",
    "netbsd": "id {u} >/dev/null 2>&1 || useradd -m -s /bin/sh {u}",
}

ESC_PACKAGE = {
    ("debian", "sudo"): "apt-get install -y sudo",
    ("debian", "doas"): "apt-get install -y doas",
    ("freebsd", "doas"): "pkg install -y doas",
    ("netbsd", "sudo"): "pkgin -y install sudo",
    ("netbsd", "doas"): "pkgin -y install doas",
}

SUDOERS_INCLUDE_NOTE = {
    "netbsd": "# pkgsrc sudo: ensure /usr/pkg/etc/sudoers contains '@includedir /usr/pkg/etc/sudoers.d'",
}

# OpenSSH 'restrict': no pty, no forwarding, no agent/X11; exec commands still allowed.
KEY_OPTIONS = "restrict"

# Granted policies only: unlisted ones are off. Negations would break on v6, which lacks
# v7-only policies such as rest-api.
ROS_POLICY = "ssh,read,write,reboot,policy,ftp,test"


def _authorized_keys(user: str, pubkey: str) -> list[str]:
    line = shlex.quote(f"{KEY_OPTIONS} {pubkey}")
    ak = f"~{user}/.ssh/authorized_keys"
    return [
        f"install -d -m 700 -o {user} ~{user}/.ssh",
        f"grep -qxF {line} {ak} 2>/dev/null || printf '%s\\n' {line} >> {ak}",
        f"chown {user} {ak} && chmod 600 {ak}",
    ]


def _unix(os_name: str, mode: str, user: str, key_type: str) -> str:
    drv = DRIVERS[os_name]
    out = [f"# SecNix access setup for {os_name} (run as root on the target host)", "set -e"]
    if mode == "none":
        out.append(f"# escalation=none: SecNix logs in as '{user}', which must be root.")
        out += _authorized_keys(user, keys.public_key(key_type))
        return "\n".join(out) + "\n"
    if pkg := ESC_PACKAGE.get((os_name, mode)):
        out.append(f"command -v {mode} >/dev/null 2>&1 || {pkg}")
    out.append(USERADD[os_name].format(u=user))
    out += _authorized_keys(user, keys.public_key(key_type))
    path = CONF_PATH[os_name][mode]
    lines = rule_lines(mode, user, list(drv.PRIV.values()))
    if mode == "sudo":
        if note := SUDOERS_INCLUDE_NOTE.get(os_name):
            out.append(note)
        out.append(f"mkdir -p {path.rsplit('/', 1)[0]}")
        out.append(f"cat > {path} <<'SECNIX_EOF'")
        out += lines
        out.append("SECNIX_EOF")
        out.append(f"chmod 440 {path}")
        out.append(f"visudo -cf {path}")
    else:
        out.append(f"touch {path} && chmod 600 {path}")
        out.append(f"sed -i.bak '/^# BEGIN secnix$/,/^# END secnix$/d' {path}")
        out.append(f"cat >> {path} <<'SECNIX_EOF'")
        out += ["# BEGIN secnix", *lines, "# END secnix"]
        out.append("SECNIX_EOF")
        out.append(f"doas -C {path} && echo 'doas.conf OK'")
    return "\n".join(out) + "\n"


def _routeros(user: str, key_type: str) -> str:
    pub = keys.private_key_path(key_type).with_suffix(".pub")
    remote = f"secnix_{key_type}.pub"
    return "\n".join([
        "# 1. From this workstation, upload the public key (admin account):",
        f"scp {pub} admin@<router>:{remote}",
        "# 2. On the router (admin session):",
        f"/user group add name=secnix policy={ROS_POLICY}",
        f"/user add name={user} group=secnix password=<random-long-unused-password>",
        f"/user ssh-keys import public-key-file={remote} user={user}",
        "/user group print where name=secnix",
        "# RouterOS v6 accepts RSA keys only (set key type to rsa); v7 accepts ed25519 and RSA.",
        "# Minimal group policy for check vs install: unverified.",
    ]) + "\n"


def setup_script(os_name: str, mode: str, user: str, key_type: str) -> str:
    if os_name == "routeros":
        return _routeros(user, key_type)
    if os_name not in USERADD:
        raise ValueError(f"unsupported os {os_name!r}")
    drv = DRIVERS[os_name]
    mode = drv.default_escalation if mode == "auto" else mode
    if mode not in drv.escalations:
        raise ValueError(f"escalation {mode!r} not supported on {os_name}")
    return _unix(os_name, mode, user, key_type)
