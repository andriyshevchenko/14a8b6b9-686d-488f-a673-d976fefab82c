"""Owner-selected SSH destination for a Termux installation."""

import base64
import binascii
import hashlib
import hmac
import os
import re
import tempfile
from collections import deque
from pathlib import Path
from threading import Lock


HOST_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
USER_PATTERN = re.compile(r"[a-z_][a-z0-9_-]{0,31}")


def valid_host(host):
    return bool(HOST_PATTERN.fullmatch(host)) and ".." not in host


def hashed_host_matches(pattern, hints):
    fields = pattern.split("|")
    if len(fields) != 4 or fields[:2] != ["", "1"]:
        return []
    try:
        salt, expected = (base64.b64decode(value, validate=True) for value in fields[2:])
    except (ValueError, binascii.Error):
        return []
    return [host for host in hints
            if hmac.compare_digest(hmac.digest(salt, host.encode("ascii"), hashlib.sha1), expected)]


class VpsSelection:
    def __init__(self, user, home=None):
        self.user = user
        home = Path.home() if home is None else home
        self.known_hosts = home / ".ssh" / "known_hosts"
        self.path = home / ".config" / "termux-diagnostics" / "vps"
        self._lock = Lock()
        self._hints = deque(maxlen=8)
        self.selected = ""
        try:
            account, _, host = self.path.read_text(encoding="utf-8").strip().partition("@")
            if account == user and valid_host(host):
                self.selected = host
        except (OSError, UnicodeError):
            pass

    def note_host(self, host):
        # A request can suggest a name for matching hashed known_hosts entries.
        # Only the local menu can save an SSH destination.
        if valid_host(host):
            with self._lock:
                if host not in self._hints:
                    self._hints.append(host)

    def candidates(self):
        with self._lock:
            hints = tuple(self._hints)
        hosts = set()
        try:
            with self.known_hosts.open(encoding="utf-8", errors="replace") as known:
                for line in known:
                    fields = line.split()
                    if len(fields) < 3 or fields[0].startswith(("#", "@")):
                        continue
                    for name in fields[0].split(","):
                        if valid_host(name):
                            hosts.add(name)
                        elif name.startswith("|1|"):
                            hosts.update(hashed_host_matches(name, hints))
        except OSError:
            pass
        return sorted(hosts)

    def choose(self, host):
        if host not in self.candidates():
            raise ValueError("Хосту вже немає у known_hosts")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", dir=self.path.parent, delete=False,
                                         encoding="ascii") as tmp:
            try:
                tmp.write(f"{self.user}@{host}\n")
                tmp.flush()
                os.fsync(tmp.fileno())
            except BaseException:
                os.unlink(tmp.name)
                raise
        try:
            os.replace(tmp.name, self.path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
        self.selected = host

    def forget(self):
        self.path.unlink(missing_ok=True)
        self.selected = ""
