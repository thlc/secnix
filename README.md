# SecNix

Security HQ over SSH: monitor servers, report pending upgrades, apply them.
Targets: Debian (apt), OpenBSD (syspatch + pkg_add), FreeBSD (freebsd-update / pkgbase + pkg),
NetBSD (pkgin), MikroTik RouterOS.

## Install

```sh
pipx install .            # or: python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
secnix keys init          # ed25519 + rsa, passphrase-encrypted, in ~/.local/share/secnix/keys
secnix keys load          # into ssh-agent for 1 h (the TUI does this itself)
```

State lives in `~/.local/share/secnix/` (`$SECNIX_HOME` overrides): `secnix.db` (sqlite) and `keys/`.

## Usage

```sh
secnix                                  # TUI
secnix host add web1 --address 10.0.0.5 # os/escalation default to auto
secnix host add rb6 --address 10.0.0.1 --key-type rsa   # RouterOS v6: RSA only
secnix perms debian                     # setup script for an OS (no host needed)
secnix setup web1 [--copy]              # full root commands to grant access on web1
secnix check                            # refresh all enabled hosts, store results
secnix report [-v] [--format json] [--refresh] [--host NAME]
```

`report` exit codes (Nagios-style): `0` up to date, `1` updates pending or unfixed
vulnerabilities (VULN: audit hits with no fixed version, not counted as updates),
`2` security updates or reboot pending, `3` error / unreachable / never checked / partial check
(e.g. Debian apt config files unreadable by the `secnix` user: keep them `0644`).
Cron: `secnix check` / `report --refresh` need the keys in the agent (see Keys).

TUI keys: `r` check, `R` check all, `u` upgrade, `b` reboot (type host name), `a`/`e`/`d`
add/edit/delete, `o` set OS type, `l` load/unload keys in ssh-agent, `enter` details, `p` setup commands for the host, `k` public key,
`q` quit. In text views `c` (or the Copy button) copies everything to the clipboard.

Clipboard: `wl-copy` under Wayland, else `xclip` / `xsel` under X11; with none available
(e.g. TUI used over SSH) it falls back to the terminal's OSC 52 escape.

Host keys are pinned on first connection (TOFU). Mismatch aborts before any command runs;
`secnix host rekey NAME` resets after a legitimate change.

## Keys

Two keys, `keys/id_ed25519` and `keys/id_rsa` (4096), encrypted with one passphrase
(bcrypt KDF, 128 rounds). SecNix never connects with key material it holds itself: keys are
decrypted only to be added to the session ssh-agent (`SSH_AUTH_SOCK`) with a 1-hour lifetime,
and every connection signs through the agent.

- `secnix keys init` generates missing keys (prompts for the passphrase); `--force` regenerates.
- `secnix keys passwd` changes the passphrase; it also encrypts keys still stored in clear.
- `secnix keys load [--lifetime MIN]` / `unload` / `status` (rc 1 when nothing is loaded).
- TUI: loads the keys into the agent on startup if they are not there yet. Esc skips; check,
  upgrade and reboot ask again. `l` loads or unloads. Title shows the agent state (polled every 30 s).
- CLI `check` / `report --refresh`: use the keys if they are in the agent, else exit 3 without
  touching any host or the stored status. Cron therefore only works while the keys are loaded;
  plain `report` (stored status) always works.
- RouterOS v6 accepts RSA only: set the host key type to `rsa`.

## Required permissions

Remote account `secnix`, key-only login, key installed with the OpenSSH `restrict` option
(no pty, no forwarding). Every privileged call is non-interactive (`sudo -n` / `doas -n`) with
absolute paths and exact arguments. `secnix setup HOST [--copy]` (TUI: `p`) prints the full root
script for a host: create the account, install the key, write and validate the sudoers or doas
rules. `secnix perms <os> [--escalation sudo|doas]` prints the same for an OS without a host.

| OS | Escalation (default) | Privileged commands |
|---|---|---|
| Debian | sudo (doas supported) | `apt-get update -qq`, `apt-get -y … upgrade --with-new-pkgs` (`DEBIAN_FRONTEND` via `SETENV`), `reboot` |
| OpenBSD | doas only | `syspatch -c`, `syspatch`, `pkg_add -u -n`, `pkg_add -u -I`, `reboot` |
| FreeBSD | doas only | `freebsd-update fetch\|updatesready\|install`, `pkg update -q`, `pkg upgrade -n\|-y`, `pkg audit -F -q`, `reboot` |
| NetBSD | sudo (doas supported) | `pkgin -y update`, `pkgin -n upgrade`, `pkgin -y upgrade`, `pkg_admin fetch-pkg-vulnerabilities`, `reboot` |
| RouterOS | user group policy | group `secnix`: `ssh,read,write,reboot,policy,ftp,test` (unlisted policies are off; v6 and v7) |

Example Debian `/etc/sudoers.d/secnix`:

```
secnix ALL=(root) NOPASSWD: /usr/bin/apt-get update -qq
secnix ALL=(root) NOPASSWD:SETENV: /usr/bin/apt-get -y -q -o Dpkg\:\:Options\:\:\=--force-confdef -o Dpkg\:\:Options\:\:\=--force-confold upgrade --with-new-pkgs
secnix ALL=(root) NOPASSWD: /usr/sbin/reboot ""
```

## Upgrade scope

Security patches and packages only. No release upgrades (`dist-upgrade`, `sysupgrade`,
`freebsd-update -r`, RouterOS channel change). Reboot never automatic, except RouterOS
`/system package update install`, which reboots by design.

## Not yet validated on real hosts

Parsers are tested against representative output; confirm on a live host of each kind:

- RouterOS: minimal group policy; `/system routerboard upgrade` and `/system reboot` without
  confirmation prompt over SSH exec; ECDSA key support.
- OpenBSD: `pkg_add -u -n` output format; `syspatch` exit code when nothing to install;
  reboot detection (`/var/syspatch/*` mtime vs `kern.boottime`).
- FreeBSD 15 pkgbase detection (`pkg info -e FreeBSD-runtime`).
- NetBSD `pkgin -n upgrade` output format.

## Tests

```sh
.venv/bin/python -m pytest -q
```

Includes an end-to-end run against an in-process asyncssh server (check, upgrade, host-key pinning).
