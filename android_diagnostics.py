"""Commands supported on the local Termux device."""

COMMANDS = {
    "hostname": ("hostname",),
    "whoami": ("whoami",),
    "id": ("id",),
    "uptime": ("uptime",),
    "uname -a": ("uname", "-a"),
    "df -h": ("df", "-h"),
    "free -h": ("free", "-h"),
    "termux-battery-status": ("termux-battery-status",),
}

EXTENDED_COMMANDS = {
    "termux-wifi-connectioninfo": ("termux-wifi-connectioninfo",),
    "cat /proc/meminfo": ("cat", "/proc/meminfo"),
}
