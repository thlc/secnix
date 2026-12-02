from secnix.drivers.debian import parse_apt_warnings, parse_os_release, parse_simulate
from secnix.drivers.freebsd import kernel_reboot_needed, parse_pkg_audit_q, parse_pkg_upgrade_n
from secnix.drivers.netbsd import parse_audit, parse_pkg_info, parse_pkgin_n
from secnix.drivers.openbsd import parse_pkg_add_n, parse_syspatch_c, reboot_needed, split_pkgname
from secnix.drivers.routeros import parse_kv, ros_failed
from secnix.ssh import Result

APT_SIM = """\
NOTE: This is only a simulation!
Reading package lists...
Inst libssl3t64 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
Inst openssl [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64]) []
Inst tzdata [2025b-4] (2025b-4+deb13u1 Debian:13.2/stable [all])
Inst linux-image-6.12.57+deb13-amd64 (6.12.57-1 Debian:13.2/stable [amd64])
Conf tzdata (2025b-4+deb13u1 Debian:13.2/stable [all])
"""


def test_apt_simulate():
    ups = parse_simulate(APT_SIM)
    assert [(u.name, u.current, u.available, u.kind) for u in ups] == [
        ("libssl3t64", "3.5.1-1", "3.5.1-1+deb13u1", "security"),
        ("openssl", "3.5.1-1", "3.5.1-1+deb13u1", "security"),
        ("tzdata", "2025b-4", "2025b-4+deb13u1", "package"),
        ("linux-image-6.12.57+deb13-amd64", "", "6.12.57-1", "package"),
    ]


APT_UNREADABLE = """\
W: Unable to read /etc/apt/sources.list.d/php.list - open (13: Permission denied)
W: Unable to read /etc/apt/preferences.d/pining - open (13: Permission denied)
"""


def test_apt_warnings():
    assert parse_apt_warnings(APT_UNREADABLE) == [
        "/etc/apt/sources.list.d/php.list", "/etc/apt/preferences.d/pining"]
    assert parse_apt_warnings("") == []


def test_os_release():
    assert parse_os_release('ID=debian\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n') == \
        "Debian GNU/Linux 13 (trixie)"


def test_openbsd_pkg_add_n():
    text = "quirks-7.103 signed on 2025-10-01\ncurl-8.15.0->8.16.0: ok\npy3-requests-2.32.3->2.32.4: ok\n"
    ups = parse_pkg_add_n(text)
    assert [(u.name, u.current, u.available) for u in ups] == [
        ("curl", "8.15.0", "8.16.0"), ("py3-requests", "2.32.3", "2.32.4")]


def test_openbsd_split_flavor():
    assert split_pkgname("vim-9.1.1-no_x11") == ("vim-no_x11", "9.1.1")


def test_syspatch_and_reboot():
    ups = parse_syspatch_c("001_xserver\n002_bgpd\n", "7.8")
    assert [u.name for u in ups] == ["syspatch:001_xserver", "syspatch:002_bgpd"]
    assert all(u.kind == "security" for u in ups)
    assert reboot_needed("1000", "900 1100")
    assert not reboot_needed("1000", "900")
    assert not reboot_needed("", "")


PKG_N = """\
Updating FreeBSD repository catalogue...
Checking for upgrades (3 candidates): .......... done
Processing candidates (3 candidates): . done
The following 3 package(s) will be affected (of 0 checked):

New packages to be INSTALLED:
\tlibidn2: 2.3.7

Installed packages to be UPGRADED:
\tcurl: 8.15.0 -> 8.16.0
\tsudo: 1.9.16p2 -> 1.9.17p1

Installed packages to be REINSTALLED:
\tpython311-3.11.13 (options changed)

Number of packages to be installed: 1
"""


def test_freebsd_pkg_upgrade_n():
    ups = parse_pkg_upgrade_n(PKG_N)
    assert [(u.name, u.current, u.available) for u in ups] == [
        ("libidn2", "", "2.3.7"), ("curl", "8.15.0", "8.16.0"), ("sudo", "1.9.16p2", "1.9.17p1")]


def test_freebsd_audit_and_kernel():
    assert parse_pkg_audit_q("curl-8.15.0\nsudo-1.9.16p2\n") == {"curl": "8.15.0", "sudo": "1.9.16p2"}
    assert kernel_reboot_needed("14.3-RELEASE-p4", "14.3-RELEASE-p3")
    assert not kernel_reboot_needed("14.3-RELEASE-p4", "14.3-RELEASE-p4")


def test_netbsd():
    installed = parse_pkg_info("curl-8.15.0          Client for URLs\nopenssl-3.0.15 SSL toolkit\n")
    assert installed == {"curl": "8.15.0", "openssl": "3.0.15"}
    text = ("calculating dependencies...done.\n\n1 package to refresh:\n  pkgin-25.1.0\n\n"
            "2 packages to upgrade:\n  curl-8.16.0 openssl-3.0.17\n\n"
            "0 to remove, 1 to refresh, 2 to upgrade, 0 to install\n")
    ups = parse_pkgin_n(text, installed)
    assert [(u.name, u.current, u.available) for u in ups] == [
        ("curl", "8.15.0", "8.16.0"), ("openssl", "3.0.15", "3.0.17")]
    audit = "Package curl-8.15.0 has a denial-of-service vulnerability, see https://x\n"
    assert parse_audit(audit) == {"curl"}


def test_routeros():
    kv = parse_kv("            channel: stable\r\n  installed-version: 7.19.4\n"
                  "     latest-version: 7.20.2\n             status: New version is available\n")
    assert kv["installed-version"] == "7.19.4" and kv["latest-version"] == "7.20.2"
    assert ros_failed(Result(0, "bad command name uname (line 1 column 1)"))
    assert not ros_failed(Result(0, "status: System is already up to date"))
