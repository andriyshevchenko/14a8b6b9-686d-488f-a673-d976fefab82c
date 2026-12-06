"""Per-request VPS diagnostics over OpenSSH with the owner's own keys."""

import ipaddress
import os
import re
from pathlib import Path

COMMANDS = frozenset({
    "hostname", "whoami", "id", "uptime", "df -h", "df -Th /var", "free -h",
    "cat /var/run/reboot-required", "uname -a", "uname -r",
})


def target(value):
    if not value:
        raise ValueError("VPS requests require target (user@host or host)")
    user, separator, host = value.strip().rpartition("@")
    if not separator:
        user = os.environ.get("VPS_USER", "root")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
        raise ValueError("Invalid SSH user")
    if ":" in host:
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if "%" in host:
            raise ValueError("IPv6 zone IDs are unsupported")
        host = str(ipaddress.IPv6Address(host))
    elif not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", host) or ".." in host:
        raise ValueError("Invalid SSH host")
    return f"{user}@{host}"


def approved_store():
    """user@host lines the owner chose to remember in the Termux menu."""
    return Path.home() / ".config" / "termux-diagnostics" / "approved_vps"


class SetupRequired(ValueError):
    """The owner has not approved this destination."""


def ssh_argv(destination, command, *, session_target=None, unrestricted=False):
    destination = target(destination)
    if not (command in COMMANDS or (unrestricted and command)):
        raise ValueError("Unknown VPS diagnostic")
    if destination != session_target:
        # The caller passes the destination here only after the owner approved it.
        raise SetupRequired("This VPS is not approved. Confirm it once in the Termux menu "
                            "(key 7), or start the server with --vps user@host.")
    return ["ssh", "-T", "-a", "-x", "-S", "none", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
            "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no",
            "-o", "PreferredAuthentications=publickey", "-o", "ConnectTimeout=5",
            destination, command]
