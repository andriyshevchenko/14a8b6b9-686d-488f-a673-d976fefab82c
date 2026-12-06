"""A copy-paste prompt that tells an AI client how to reach this server."""

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048


def normalize_base_url(raw):
    """Return the public base URL without a trailing slash, or raise ValueError."""
    value = (raw or "").strip()
    if not value:
        raise ValueError("Вкажи базову URL")
    if len(value) > MAX_URL_LENGTH or not value.isprintable() or any(ch.isspace() for ch in value):
        raise ValueError("URL містить недопустимі символи")
    if "://" not in value:
        value = "https://" + value
    parts = urlsplit(value)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("Потрібна адреса http:// або https://")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URL не має містити логін чи пароль")
    if parts.query or parts.fragment or value.endswith(("?", "#")):
        raise ValueError("URL не має містити ? чи #")
    try:
        host = parts.hostname
        parts.port  # Raises for a malformed or out-of-range port.
    except ValueError as exc:
        raise ValueError("Неправильний порт у URL") from exc
    if not host:
        raise ValueError("У URL немає хоста")
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path.rstrip('/')}"


def build_prompt(base_url, token):
    base = normalize_base_url(base_url)
    header = shlex.quote(f"X-Token: {token}")

    def url(path):
        return shlex.quote(base + path)

    ask_body = shlex.quote(json.dumps({"mode": "phone", "cmd": "uptime"}))
    vps_body = shlex.quote(json.dumps({"mode": "vps", "target": "user@host", "cmd": "uptime"}))
    job_body = shlex.quote(json.dumps({"mode": "phone", "cmd": "uptime", "timeout": 300}))
    json_header = shlex.quote("Content-Type: application/json")
    return f"""You have access to my personal diagnostics server through a small HTTP API.
It runs on my Android phone (Termux) and can also reach my VPS servers over SSH.
Everything you need is in this message.

Base URL: {base}
Token: {token}

Authentication: send the header "X-Token: <token>" with every request except GET /health.
The token is a secret: use it only for requests to the base URL above and never repeat it
in your answers, logs or anywhere else.

Step 1 - always start here. Fetch the live instructions:

  curl -sS -H {header} {url("/skill")}

GET /skill returns Markdown with the endpoints, the modes and the exact commands that are
allowed right now. The list changes when I turn YOLO mode on or off on the phone, so read
it before your first command and read it again whenever a request is rejected. Do not
guess commands that /skill does not list, unless /skill says that YOLO is active.

Step 2 - run one command and get its output (JSON with stdout, stderr, returncode):

  curl -sS -X POST -H {header} -H {json_header} \\
    -d {ask_body} {url("/ask")}

For a VPS, use mode "vps" and add "target" (user@host or host):

  curl -sS -X POST -H {header} -H {json_header} \\
    -d {vps_body} {url("/ask")}

Step 3 - for long commands, or when I may need to confirm a new VPS on the phone (I have
30 seconds to answer), start a background job and poll it:

  curl -sS -X POST -H {header} -H {json_header} \\
    -d {job_body} {url("/jobs")}
  curl -sS -H {header} {url("/jobs/<job_id>")}

GET /jobs lists jobs, DELETE /jobs/<job_id> cancels one.

Reading responses:
- 403 "Forbidden": the command is not allowed right now, or the token is wrong.
- 403 approval_denied: I declined the VPS on the phone. Do not retry it.
- 408 approval_expired: I did not answer in time. Ask me before trying again.
- 409 approval_busy or "Busy": another request is in progress. Wait and retry.
- 409 vps_setup_required: this VPS is not approved yet. Ask me to confirm it on the phone.
- GET {base}/health needs no token and shows "yolo_active" and "vps_configured".

Begin by fetching /skill, then tell me briefly what you can do.
"""


def copy_to_clipboard(text):
    """Copy via Termux:API when it is installed. Returns True on success."""
    search = os.pathsep.join(filter(None, (str(Path(sys.base_prefix) / "bin"),
                                           os.environ.get("PATH"), os.defpath)))
    tool = shutil.which("termux-clipboard-set", path=search)
    if not tool:
        return False
    try:
        # Without the Termux:API app the tool can hang, so the wait is short.
        done = subprocess.run([tool], input=text.encode("utf-8"), timeout=3,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


class Bootstrap:
    """Builds the prompt for the menu. The base URL is asked every time and never stored,
    because the public address of the phone can change between uses."""

    def __init__(self, token, clipboard=copy_to_clipboard):
        self.token = token
        self.clipboard = clipboard

    def text(self, base_url):
        return build_prompt(base_url, self.token)

    def copy(self, base_url):
        return bool(self.clipboard(self.text(base_url)))
