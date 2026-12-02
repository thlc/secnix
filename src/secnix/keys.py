"""SecNix keys: ed25519 and rsa, encrypted with one passphrase, used through ssh-agent.

Private keys are decrypted only to be added to the session agent with a lifetime;
SSH connections sign through the agent, never with key material held by SecNix.
"""

import asyncio
import os
import socket
from pathlib import Path

import asyncssh

from secnix import paths

KEY_SPECS = {
    "ed25519": ("ssh-ed25519", {}),
    "rsa": ("ssh-rsa", {"key_size": 4096}),
}
MIN_PASSPHRASE = 8
# bcrypt KDF rounds (OpenSSH 'ssh-keygen -a'); 128 costs ~0.8 s per key to decrypt.
KDF_ROUNDS = 128
AGENT_LIFETIME = 3600


class KeysError(Exception):
    pass


class KeysNotLoaded(KeysError):
    pass


def private_key_path(key_type: str, keys_dir: Path | None = None) -> Path:
    return (keys_dir or paths.keys_dir()) / f"id_{key_type}"


def _write_key(key: asyncssh.SSHKey, priv: Path, passphrase: str) -> None:
    data = key.export_private_key(passphrase=passphrase, rounds=KDF_ROUNDS)
    tmp = priv.with_name(priv.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, priv)
    pub = priv.with_suffix(".pub")
    pub.write_bytes(key.export_public_key())
    os.chmod(pub, 0o644)


def check_passphrase(passphrase: str) -> None:
    if len(passphrase) < MIN_PASSPHRASE:
        raise KeysError(f"passphrase must be at least {MIN_PASSPHRASE} characters")


def existing_types(keys_dir: Path | None = None) -> list[str]:
    return [t for t in KEY_SPECS if private_key_path(t, keys_dir).exists()]


def decrypt(passphrase: str | None, keys_dir: Path | None = None,
            types: list[str] | None = None) -> dict[str, asyncssh.SSHKey]:
    out = {}
    for t in types or existing_types(keys_dir):
        try:
            out[t] = asyncssh.read_private_key(private_key_path(t, keys_dir), passphrase)
        except (asyncssh.KeyEncryptionError, asyncssh.KeyImportError) as e:
            raise KeysError(f"cannot decrypt id_{t}: {e}") from None
    if not out:
        raise KeysError("no keys; run 'secnix keys init'")
    return out


def init_keys(passphrase: str, force: bool = False, keys_dir: Path | None = None) -> list[Path]:
    """Generate missing keys (all with force), encrypted with passphrase."""
    check_passphrase(passphrase)
    kdir = keys_dir or paths.keys_dir()
    kdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(kdir, 0o700)
    if not force and (existing := existing_types(kdir)):
        # One passphrase for all keys: refuse to mix.
        decrypt(passphrase, kdir, existing)
    comment = f"secnix@{socket.gethostname()}"
    written = []
    for key_type, (alg, kwargs) in KEY_SPECS.items():
        priv = private_key_path(key_type, kdir)
        if priv.exists() and not force:
            continue
        _write_key(asyncssh.generate_private_key(alg, comment=comment, **kwargs), priv, passphrase)
        written.append(priv)
    return written


def is_encrypted(key_type: str, keys_dir: Path | None = None) -> bool:
    try:
        asyncssh.read_private_key(private_key_path(key_type, keys_dir))
    except asyncssh.KeyImportError as e:
        if "Passphrase must be specified" in str(e):
            return True
        raise
    return False


def unencrypted_types(keys_dir: Path | None = None) -> list[str]:
    return [t for t in existing_types(keys_dir) if not is_encrypted(t, keys_dir)]


def change_passphrase(old: str | None, new: str, keys_dir: Path | None = None) -> list[Path]:
    """Re-encrypt keys; old=None for keys still stored in clear."""
    check_passphrase(new)
    decrypted = decrypt(old, keys_dir)
    for t, key in decrypted.items():
        _write_key(key, private_key_path(t, keys_dir), new)
    return [private_key_path(t, keys_dir) for t in decrypted]


def public_key(key_type: str, keys_dir: Path | None = None) -> str:
    path = private_key_path(key_type, keys_dir).with_suffix(".pub")
    if not path.exists():
        raise KeysError(f"missing key {path}; run 'secnix keys init'")
    return path.read_text().strip()


def _public_blob(key_type: str, keys_dir: Path | None = None) -> bytes:
    path = private_key_path(key_type, keys_dir).with_suffix(".pub")
    if not path.exists():
        raise KeysError(f"missing key {path}; run 'secnix keys init'")
    return asyncssh.read_public_key(path).public_data


async def open_agent() -> asyncssh.SSHAgentClient:
    if not os.environ.get("SSH_AUTH_SOCK"):
        raise KeysError("no ssh-agent: SSH_AUTH_SOCK is not set")
    try:
        agent = await asyncssh.connect_agent()
    except OSError as e:
        raise KeysError(f"cannot reach ssh-agent: {e}") from None
    if agent is None:
        raise KeysError("cannot reach ssh-agent")
    return agent


async def loaded_types(agent: asyncssh.SSHAgentClient, keys_dir: Path | None = None) -> list[str]:
    present = {k.public_data for k in await agent.get_keys()}
    return [t for t in existing_types(keys_dir) if _public_blob(t, keys_dir) in present]


async def agent_key(agent: asyncssh.SSHAgentClient, key_type: str,
                    keys_dir: Path | None = None) -> asyncssh.SSHKeyPair:
    blob = _public_blob(key_type, keys_dir)
    for k in await agent.get_keys():
        if k.public_data == blob:
            return k
    raise KeysNotLoaded(f"SecNix {key_type} key not in ssh-agent "
                        "(expired or never loaded): run 'secnix keys load' or open the TUI")


async def load_into_agent(passphrase: str, lifetime: int = AGENT_LIFETIME,
                          keys_dir: Path | None = None) -> list[str]:
    """Decrypt all keys and add them to the agent; all-or-nothing on a wrong passphrase."""
    # bcrypt KDF takes seconds: keep the event loop (TUI) responsive.
    decrypted = await asyncio.to_thread(decrypt, passphrase, keys_dir)
    agent = await open_agent()
    try:
        await agent.add_keys(list(decrypted.values()), lifetime=lifetime)
    finally:
        agent.close()
        await agent.wait_closed()
    return list(decrypted)


async def unload_from_agent(keys_dir: Path | None = None) -> list[str]:
    agent = await open_agent()
    try:
        blobs = {_public_blob(t, keys_dir): t for t in existing_types(keys_dir)}
        ours = [k for k in await agent.get_keys() if k.public_data in blobs]
        if ours:
            await agent.remove_keys(ours)
        return [blobs[k.public_data] for k in ours]
    finally:
        agent.close()
        await agent.wait_closed()


async def agent_status(keys_dir: Path | None = None) -> list[str]:
    agent = await open_agent()
    try:
        return await loaded_types(agent, keys_dir)
    finally:
        agent.close()
        await agent.wait_closed()
