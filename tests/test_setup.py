import subprocess

import pytest

from secnix import clipboard, keys
from secnix.setup import setup_script

from tests.conftest import PASS


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("SECNIX_HOME", str(tmp_path))
    keys.init_keys(PASS)


@pytest.mark.parametrize("os_name,mode,needle", [
    ("debian", "auto", "visudo -cf /etc/sudoers.d/secnix"),
    ("debian", "doas", "setenv { DEBIAN_FRONTEND=noninteractive }"),
    ("openbsd", "auto", "doas -C /etc/doas.conf"),
    ("freebsd", "auto", "/usr/local/etc/doas.conf"),
    ("freebsd", "doas", "pw useradd secnix"),
    ("netbsd", "doas", "/usr/pkg/etc/doas.conf"),
    ("routeros", "none", "/user ssh-keys import public-key-file=secnix_ed25519.pub user=secnix"),
])
def test_setup_script(os_name, mode, needle):
    text = setup_script(os_name, mode, "secnix", "ed25519")
    assert needle in text
    assert "secnix-ro" not in text
    if os_name != "routeros":
        assert "restrict " + keys.public_key("ed25519") in text
        subprocess.run(["sh", "-n"], input=text.encode(), check=True)


def test_routeros_policy_v6_compatible():
    text = setup_script("routeros", "none", "secnix", "rsa")
    line = next(l for l in text.splitlines() if l.startswith("/user group add"))
    assert line == "/user group add name=secnix policy=ssh,read,write,reboot,policy,ftp,test"
    assert "secnix_rsa.pub" in text


def test_setup_rejects_bad_escalation():
    with pytest.raises(ValueError):
        setup_script("debian", "bogus", "secnix", "rsa")


def test_clipboard_prefers_wayland(monkeypatch):
    calls = []
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(clipboard.shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(clipboard.subprocess, "run",
                        lambda argv, **kw: calls.append(argv) or subprocess.CompletedProcess(argv, 0))
    assert clipboard.copy("x") == "wl-copy"


def test_clipboard_x11_fallback(monkeypatch):
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(clipboard.shutil, "which", lambda n: None if n == "xclip" else "/usr/bin/" + n)
    monkeypatch.setattr(clipboard.subprocess, "run",
                        lambda argv, **kw: subprocess.CompletedProcess(argv, 0))
    assert clipboard.copy("x") == "xsel"


def test_clipboard_none(monkeypatch):
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.delenv("DISPLAY", raising=False)
    with pytest.raises(clipboard.ClipboardError):
        clipboard.copy("x")
