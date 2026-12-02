from dataclasses import replace

from secnix.drivers.base import CommandFailed, Driver
from secnix.drivers.debian import DebianDriver
from secnix.drivers.freebsd import FreeBSDDriver
from secnix.drivers.netbsd import NetBSDDriver
from secnix.drivers.openbsd import OpenBSDDriver
from secnix.drivers.routeros import RouterOSDriver, RouterOSError
from secnix.models import Host

DRIVERS: dict[str, type[Driver]] = {
    d.os_name: d
    for d in (DebianDriver, OpenBSDDriver, FreeBSDDriver, NetBSDDriver, RouterOSDriver)
}

UNAME_MAP = {"OpenBSD": "openbsd", "FreeBSD": "freebsd", "NetBSD": "netbsd"}


def escalation_error(os_name: str, escalation: str) -> str | None:
    cls = DRIVERS.get(os_name)
    if cls is None or escalation == "auto" or escalation in cls.escalations:
        return None
    return f"{os_name} supports escalation {'/'.join(cls.escalations)}, not {escalation}"


def driver_for(host: Host) -> Driver:
    try:
        cls = DRIVERS[host.os]
    except KeyError:
        raise ValueError(f"unsupported os {host.os!r}") from None
    escalation = cls.default_escalation if host.escalation == "auto" else host.escalation
    if escalation not in cls.escalations:
        raise ValueError(f"escalation {escalation!r} not supported on {host.os}")
    return cls(replace(host, escalation=escalation))


__all__ = ["DRIVERS", "escalation_error", "UNAME_MAP", "CommandFailed", "Driver", "RouterOSError", "driver_for"]
