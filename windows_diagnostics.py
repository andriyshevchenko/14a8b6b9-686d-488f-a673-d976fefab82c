"""Fixed local Windows diagnostics. API text never becomes PowerShell source."""

import os
from pathlib import Path


def powershell(cmdlet):
    script = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); " + cmdlet
    return ("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)


COMMANDS = {
    "hostname": ("hostname.exe",),
    "whoami": ("whoami.exe",),
    "Get-Process": powershell("Get-Process"),
    "Get-Volume": powershell("Get-Volume"),
}

def executable(name):
    system = Path(os.environ["SystemRoot"]) / "System32"
    if name == "powershell.exe":
        return str(system / "WindowsPowerShell" / "v1.0" / name)
    if name == "ssh":
        return str(system / "OpenSSH" / "ssh.exe")
    return str(system / name)
