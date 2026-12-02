from secnix.drivers import DRIVERS, driver_for
from secnix.drivers.debian import DebianDriver
from secnix.escalation import PrivCmd, doas_line, sudoers_line, wrap
from secnix.models import Host


def test_wrap_sudo_env():
    cmd = DebianDriver.PRIV["upgrade"]
    s = wrap(cmd, "sudo", "debian")
    assert s.startswith("/usr/bin/sudo -n DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get -y")


def test_wrap_doas_drops_env():
    assert wrap(DebianDriver.PRIV["upgrade"], "doas", "debian").startswith(
        "/usr/bin/doas -n /usr/bin/apt-get -y")


def test_sudoers_escaping_and_noargs():
    line = sudoers_line("secnix", DebianDriver.PRIV["upgrade"])
    assert "NOPASSWD:SETENV:" in line
    assert r"Dpkg\:\:Options\:\:\=--force-confdef" in line
    assert sudoers_line("secnix", PrivCmd(("/sbin/reboot",))).endswith('/sbin/reboot ""')


def test_doas_line():
    assert doas_line("secnix", PrivCmd(("/usr/sbin/syspatch", "-c"))) == \
        "permit nopass secnix as root cmd /usr/sbin/syspatch args -c"
    assert doas_line("secnix", PrivCmd(("/sbin/reboot",))) == \
        "permit nopass secnix as root cmd /sbin/reboot args"
    assert "setenv { DEBIAN_FRONTEND=noninteractive }" in doas_line("u", DebianDriver.PRIV["upgrade"])


def test_bsd_doas_only():
    import pytest
    from secnix.drivers import escalation_error
    for os_name in ("openbsd", "freebsd"):
        assert driver_for(Host("x", "x", os=os_name)).host.escalation == "doas"
        assert escalation_error(os_name, "sudo")
        with pytest.raises(ValueError):
            driver_for(Host("x", "x", os=os_name, escalation="sudo"))
    assert escalation_error("netbsd", "sudo") is None


def test_auto_escalation():
    assert driver_for(Host("x", "x", os="openbsd")).host.escalation == "doas"
    assert driver_for(Host("x", "x", os="debian")).host.escalation == "sudo"
    assert driver_for(Host("x", "x", os="routeros")).host.escalation == "none"
