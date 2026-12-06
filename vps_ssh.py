"""Per-request VPS diagnostics over OpenSSH."""

import ipaddress
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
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


def identity():
    return Path.home() / ".config" / "termux-diagnostics" / "id_ed25519"


def keygen():
    if os.name == "nt":
        return str(Path(os.environ["SystemRoot"]) / "System32" / "OpenSSH" / "ssh-keygen.exe")
    search_path = os.pathsep.join((str(Path(sys.base_prefix) / "bin"), os.defpath))
    binary = shutil.which("ssh-keygen", path=search_path)
    if not binary:
        raise FileNotFoundError("OpenSSH ssh-keygen is not installed")
    return binary


def ensure_identity(key):
    if key.exists():
        return
    key.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Closing the lock file releases the OS lock, including after a process crash.
    with key.with_suffix(".lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
        if key.exists():
            return
        with tempfile.TemporaryDirectory(dir=key.parent) as tmp:
            candidate = Path(tmp) / "key"
            subprocess.run([keygen(), "-q", "-t", "ed25519", "-N", "", "-C", "termux-diagnostics",
                            "-f", str(candidate)], check=True, stdin=subprocess.DEVNULL)
            candidate.replace(key)


def authorized_key():
    """Create the installation's dedicated key on demand, then emit its restricted public line."""
    key = identity()
    ensure_identity(key)
    public = subprocess.check_output([keygen(), "-y", "-P", "", "-f", str(key)], text=True,
                                     stdin=subprocess.DEVNULL).split()
    if len(public) < 2 or public[0] != "ssh-ed25519":
        raise ValueError("Invalid diagnostic identity")
    # sshd enforces the same catalog even if the SSH client is invoked separately.
    cases = " ".join(f"{shlex.quote(cmd)}) exec {cmd} ;;" for cmd in sorted(COMMANDS))
    script = 'case "$SSH_ORIGINAL_COMMAND" in ' + cases + " *) exit 126 ;; esac"
    option = script.replace('"', r'\"')
    return f'restrict,command="{option}" {public[0]} {public[1]} termux-diagnostics'


def ssh_argv(destination, command):
    destination = target(destination)
    if command not in COMMANDS:
        raise ValueError("Unknown VPS diagnostic")
    key = identity()
    if not key.is_file():
        raise ValueError("Install the diagnostics public key on the VPS (python vps_ssh.py)")
    host = destination.partition("@")[2]
    known = Path.home() / ".ssh" / "known_hosts"
    if not known.is_file():
        raise ValueError("The SSH host key is not trusted by this installation")
    found = subprocess.run([keygen(), "-F", host, "-f", str(known)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
    if found.returncode:
        raise ValueError("The SSH host key is not trusted by this installation")
    return ["ssh", "-F", "none", "-T", "-S", "none", "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=~/.ssh/known_hosts", "-o", "GlobalKnownHostsFile=none",
            "-o", "UpdateHostKeys=no", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "PreferredAuthentications=publickey", "-o", "IdentityFile=none",
            "-i", str(key), destination, command]


if __name__ == "__main__":
    try:
        print(authorized_key())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"Could not prepare public key: {exc}")
