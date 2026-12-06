import base64
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _load_dotenv(env_path=None):
    if env_path is None:
        env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.isfile(env_path):
        return
    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and key not in os.environ:
                    os.environ[key] = value
    except OSError:
        pass


_load_dotenv()

SECRET_TOKEN = secrets.token_urlsafe(32)
ADMIN_TOKEN = secrets.token_urlsafe(32)
HOST = "127.0.0.1"
PORT = int(os.environ.get("PORT", "8080"))
SKILL_PATH = "/skill"
ASK_PATH = "/ask"
JOBS_PATH = "/jobs"
YOLO_PATH = "/admin/yolo"

YOLO_DURATION_SECONDS = 30 * 60
SOCKET_IO_TIMEOUT_SECONDS = 10.0
MAX_BODY_BYTES = 65536
MAX_OUTPUT_CHARS = 256_000
COMMAND_TIMEOUT_SECONDS = 15
MAX_JOB_TIMEOUT_SECONDS = 3600
MAX_CONCURRENT_COMMANDS = 4
MAX_STORED_JOBS = 50

COMMAND_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_COMMANDS)
_HOST_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
_USER_PATTERN = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
_JOB_ID_PATTERN = re.compile(r"[a-f0-9]{12}\Z")
_REGEX_RULE_PATTERN = re.compile(r"^/(.+)/([ims]*)$")
_SHELL_CHAIN_OPERATORS = re.compile(r"(?:&&|\|\||;|\||`|\$\(|>|<|\r|\n)")


@dataclass(frozen=True)
class CommandRequest:
    mode: str
    cmd: str
    stdin: str | None = None
    target: str | None = None
    timeout: float = COMMAND_TIMEOUT_SECONDS


class YoloState:
    _lock = threading.Lock()
    _expires_at = 0.0

    @classmethod
    def enable(cls, duration_seconds=YOLO_DURATION_SECONDS):
        with cls._lock:
            cls._expires_at = time.monotonic() + duration_seconds
            return cls._expires_at

    @classmethod
    def disable(cls):
        with cls._lock:
            cls._expires_at = 0.0

    @classmethod
    def is_active(cls):
        with cls._lock:
            if cls._expires_at <= 0:
                return False
            if time.monotonic() >= cls._expires_at:
                cls._expires_at = 0.0
                return False
            return True

    @classmethod
    def remaining_seconds(cls):
        with cls._lock:
            rem = cls._expires_at - time.monotonic()
            return max(0, int(rem))


class AccessPolicy:
    ALLOWED_MODES = {"vps", "phone", "local", "laptop"}

    ALLOWED_VPS_HOSTS = {
        h.strip()
        for h in os.environ.get("ALLOWED_VPS_HOSTS", "").split(",")
        if h.strip()
    }

    COMMAND_RULES = {
        "hostname": True,
        "id": True,
        "uptime": True,
        "whoami": True,
        "uname -a": True,
        "df *": True,
        "free *": True,
        "cat /var/run/reboot-required": True,
        "termux-battery-status": True,
        "termux-wifi-connectioninfo": True,
        "Get-Process *": True,
        "Get-Volume *": True,
        r"/^git\s+(status|log|diff)(\s+[\w./-]+)*$/": True,
        r"/^(rm|del|format|shutdown|reboot|mkfs|dd|Remove-Item|Stop-Computer)(\.exe)?$/i": False,
        r"/(-EncodedCommand|-enc\b)/i": False,
    }

    @staticmethod
    def _wildcard_to_regex(pattern_str):
        parts = []
        for ch in pattern_str:
            if ch == "*":
                parts.append(".*")
            elif ch == "?":
                parts.append(".")
            else:
                parts.append(re.escape(ch))
        return re.compile("^" + "".join(parts) + r"\Z")

    @classmethod
    def _compile_rule(cls, pattern_str):
        regex_match = _REGEX_RULE_PATTERN.match(pattern_str)
        if regex_match:
            body, raw_flags = regex_match.groups()
            flags = 0
            if "i" in raw_flags:
                flags |= re.IGNORECASE
            if "m" in raw_flags:
                flags |= re.MULTILINE
            if "s" in raw_flags:
                flags |= re.DOTALL
            return ("regex", re.compile(body, flags))

        if "*" in pattern_str or "?" in pattern_str:
            return ("wildcard", cls._wildcard_to_regex(pattern_str))

        return ("literal", pattern_str)

    @staticmethod
    def _extract_executable_name(cmd):
        stripped = cmd.strip()
        if not stripped:
            return ""
        if stripped[0] in ('"', "'"):
            quote = stripped[0]
            end = stripped.find(quote, 1)
            first_token = stripped[1:end] if end != -1 else stripped[1:]
        else:
            first_token = stripped.split(None, 1)[0]
        normalized = first_token.replace("\\", "/")
        return normalized.rsplit("/", 1)[-1]

    @classmethod
    def _matches_rule(cls, rule_key, cmd, is_allow_rule):
        kind, compiled = cls._compile_rule(rule_key)
        if kind == "regex":
            if not is_allow_rule and compiled.pattern.startswith("^") and compiled.pattern.endswith("$"):
                exe = cls._extract_executable_name(cmd)
                return bool(compiled.search(exe))
            return bool(compiled.search(cmd))
        if kind == "wildcard":
            if _SHELL_CHAIN_OPERATORS.search(cmd):
                return False
            return bool(compiled.match(cmd))
        return cmd == compiled

    @classmethod
    def is_command_allowed(cls, cmd, has_stdin=False):
        if YoloState.is_active():
            return True

        if has_stdin:
            return False

        normalized_cmd = cmd.strip()
        if not normalized_cmd or "\n" in normalized_cmd or "\r" in normalized_cmd:
            return False

        matched_allow = False
        for rule_key, is_allowed in cls.COMMAND_RULES.items():
            if cls._matches_rule(rule_key, normalized_cmd, is_allow_rule=is_allowed):
                if not is_allowed:
                    return False
                matched_allow = True
        return matched_allow

    @classmethod
    def is_target_allowed(cls, host):
        if YoloState.is_active():
            return True
        default_host = os.environ.get("VPS_HOST", "").strip()
        if default_host and host == default_host:
            return True
        return host in cls.ALLOWED_VPS_HOSTS

    @classmethod
    def has_access(cls, token, requested_command=None, has_stdin=False):
        if not hmac.compare_digest(token, SECRET_TOKEN):
            return False
        if requested_command is None:
            return True
        return (
            isinstance(requested_command, tuple)
            and len(requested_command) == 2
            and isinstance(requested_command[0], str)
            and isinstance(requested_command[1], str)
            and requested_command[0] in cls.ALLOWED_MODES
            and cls.is_command_allowed(requested_command[1], has_stdin=has_stdin)
        )

    @classmethod
    def has_admin_access(cls, admin_token):
        return bool(admin_token) and hmac.compare_digest(admin_token, ADMIN_TOKEN)

    @staticmethod
    def print_accees_doc():
        return """## Access

Every endpoint except `GET /health` requires the `X-Token` header.
The token is generated when the server starts and must be kept private.
Requests with an invalid token or an unapproved mode/command are rejected.
"""


def resolve_ssh_target(target_override=None, enforce_policy=True):
    if target_override is not None:
        raw = target_override.strip()
        if "@" in raw:
            user, host = raw.split("@", 1)
        else:
            user = os.environ.get("VPS_USER", "root").strip()
            host = raw
    else:
        host = os.environ.get("VPS_HOST", "").strip()
        user = os.environ.get("VPS_USER", "root").strip()

    if not _HOST_PATTERN.fullmatch(host) or ".." in host:
        raise ValueError("Invalid VPS host/IP (set VPS_HOST or pass valid target)")
    if not _USER_PATTERN.fullmatch(user):
        raise ValueError("Invalid VPS username")
    if enforce_policy and not AccessPolicy.is_target_allowed(host):
        raise PermissionError(
            f"Target host '{host}' is not in ALLOWED_VPS_HOSTS (enable YOLO or configure VPS_HOST)"
        )
    return f"{user}@{host}"


def is_vps_configured():
    try:
        resolve_ssh_target(enforce_policy=False)
        return True
    except ValueError:
        return False


def parse_command_payload(raw_body, allow_timeout=False):
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Request body must be valid UTF-8 JSON") from exc

    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    allowed_keys = {"mode", "cmd", "stdin", "target"}
    if allow_timeout:
        allowed_keys.add("timeout")

    if "mode" not in payload or "cmd" not in payload or not set(payload).issubset(allowed_keys):
        raise ValueError("Expected fields: mode, cmd (optional: target, stdin)")

    mode = payload["mode"]
    cmd = payload["cmd"]
    stdin_data = payload.get("stdin")
    target = payload.get("target")

    if not isinstance(mode, str) or not isinstance(cmd, str):
        raise ValueError("Mode and cmd must be strings")
    if stdin_data is not None and not isinstance(stdin_data, str):
        raise ValueError("stdin must be a string")
    if target is not None and not isinstance(target, str):
        raise ValueError("target must be a string (e.g. 'root@1.2.3.4' or '1.2.3.4')")

    timeout = COMMAND_TIMEOUT_SECONDS
    if allow_timeout:
        timeout = payload.get("timeout", 300)
        if (
            not isinstance(timeout, (int, float))
            or isinstance(timeout, bool)
            or not (1 <= timeout <= MAX_JOB_TIMEOUT_SECONDS)
        ):
            raise ValueError(f"timeout must be between 1 and {MAX_JOB_TIMEOUT_SECONDS} seconds")

    return CommandRequest(
        mode=mode,
        cmd=cmd,
        stdin=stdin_data,
        target=target,
        timeout=float(timeout),
    )


def build_ssh_argv(cmd, ssh_executable, target):
    argv = [
        ssh_executable,
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "StrictHostKeyChecking=yes",
    ]
    # Короткий хеш %C вкладається в ліміт UNIX_PATH_MAX навіть у довгому шляху Termux
    if os.name != "nt":
        mux_dir = tempfile.gettempdir()
        control_path = os.path.join(mux_dir, "mux-%C")
        argv.extend([
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=60",
            "-o",
            f"ControlPath={control_path}",
        ])
    argv.extend([target, cmd])
    return argv


def build_local_argv(cmd, shell_executable):
    if os.name == "nt":
        wrapped = (
            "$ErrorActionPreference = 'Continue'\n"
            "$global:LASTEXITCODE = 0\n"
            f"{cmd}\n"
            "if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n"
            "elseif (-not $?) { exit 1 }\n"
            "else { exit 0 }\n"
        )
        encoded = base64.b64encode(wrapped.encode("utf-16le")).decode("ascii")
        return [
            shell_executable,
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            encoded,
        ]
    return [shell_executable, "-c", cmd]


def _decode_and_truncate(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    else:
        text = value
    if len(text) > MAX_OUTPUT_CHARS:
        return text[:MAX_OUTPUT_CHARS] + f"\n...[truncated {len(text) - MAX_OUTPUT_CHARS} chars]"
    return text


def _safe_kill(proc):
    try:
        if proc.poll() is None:
            proc.kill()
    except (ProcessLookupError, OSError):
        pass


def _kill_process_tree(proc):
    if proc.poll() is not None:
        return None

    if os.name == "nt":
        try:
            result = subprocess.run(
                ["taskkill.exe", "/PID", str(proc.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            if result.returncode != 0 and proc.poll() is None:
                _safe_kill(proc)
                return f"taskkill exited with code {result.returncode}; killed the direct process"
        except (OSError, subprocess.TimeoutExpired) as exc:
            _safe_kill(proc)
            return f"Could not terminate the full process tree: {exc}"
        return None

    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as exc:
        _safe_kill(proc)
        return f"Could not terminate the full process tree: {exc}"
    return None


def _collect_after_timeout(proc, initial_error):
    try:
        return proc.communicate(timeout=2), None
    except subprocess.TimeoutExpired as second_error:
        _safe_kill(proc)
        try:
            return proc.communicate(timeout=2), None
        except subprocess.TimeoutExpired as final_error:
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            return (
                (
                    final_error.output or second_error.output or initial_error.output,
                    final_error.stderr or second_error.stderr or initial_error.stderr,
                ),
                "Process pipes did not close after termination",
            )


def run_action(mode, cmd, target=None, timeout_seconds=COMMAND_TIMEOUT_SECONDS, stdin_data=None, proc_holder=None):
    has_stdin = stdin_data is not None
    if not AccessPolicy.has_access(SECRET_TOKEN, (mode, cmd), has_stdin=has_stdin):
        return {"ok": False, "error": "Command is not allowed", "spawn_failed": True}

    if proc_holder is not None and proc_holder.get("cancelled"):
        return {"ok": False, "error": "Cancelled before start", "spawn_failed": True}

    if mode == "vps":
        ssh_executable = shutil.which("ssh.exe") or shutil.which("ssh")
        if not ssh_executable:
            return {"ok": False, "error": "OpenSSH client was not found", "spawn_failed": True}
        argv = build_ssh_argv(cmd, ssh_executable, target)
    else:
        if os.name == "nt":
            shell_executable = shutil.which("powershell.exe") or shutil.which("powershell")
            missing_msg = "Windows PowerShell was not found"
        else:
            shell_executable = shutil.which("bash") or shutil.which("sh")
            missing_msg = "POSIX shell (bash/sh) was not found"
        if not shell_executable:
            return {"ok": False, "error": missing_msg, "spawn_failed": True}
        argv = build_local_argv(cmd, shell_executable)

    child_env = os.environ.copy()
    child_env.setdefault("LC_ALL", "C.UTF-8")
    child_env.setdefault("PYTHONIOENCODING", "utf-8")

    started = time.monotonic()
    popen_options = {
        "stdin": subprocess.PIPE if has_stdin else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "env": child_env,
    }
    if os.name == "nt":
        popen_options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_options["start_new_session"] = True

    try:
        proc = subprocess.Popen(argv, **popen_options)
        if proc_holder is not None:
            proc_holder["proc"] = proc
            if proc_holder.get("cancelled"):
                _kill_process_tree(proc)
    except OSError as exc:
        return {"ok": False, "error": f"Could not start command: {exc}", "spawn_failed": True}

    try:
        stdout, stderr = proc.communicate(input=stdin_data, timeout=timeout_seconds)
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": _decode_and_truncate(stdout),
            "stderr": _decode_and_truncate(stderr),
            "timed_out": False,
            "duration_ms": round((time.monotonic() - started) * 1000),
        }
    except subprocess.TimeoutExpired as exc:
        termination_error = _kill_process_tree(proc)
        (stdout, stderr), collection_error = _collect_after_timeout(proc, exc)
        return {
            "ok": False,
            "returncode": proc.returncode,
            "stdout": _decode_and_truncate(stdout),
            "stderr": _decode_and_truncate(stderr),
            "timed_out": True,
            "duration_ms": round((time.monotonic() - started) * 1000),
            "error": f"Command timed out after {timeout_seconds} seconds",
            **({"termination_error": termination_error} if termination_error else {}),
            **({"termination_error": collection_error} if collection_error else {}),
        }


class JobManager:
    _lock = threading.Lock()
    _jobs = {}

    @classmethod
    def clear(cls):
        with cls._lock:
            cls._jobs.clear()

    @classmethod
    def _prune_completed_locked(cls):
        if len(cls._jobs) < MAX_STORED_JOBS:
            return
        for old_id, old_job in list(cls._jobs.items()):
            if len(cls._jobs) < MAX_STORED_JOBS:
                break
            if old_job["status"] != "running":
                del cls._jobs[old_id]

    @classmethod
    def list_jobs(cls):
        with cls._lock:
            now = time.time()
            return [
                {
                    "id": job["id"],
                    "mode": job["mode"],
                    "cmd": job["cmd"],
                    "target": job["target"],
                    "status": job["status"],
                    "elapsed_seconds": round(now - job["started_at"], 1),
                }
                for job in cls._jobs.values()
            ]

    @classmethod
    def start_job(cls, mode, cmd, target, timeout_seconds, stdin_data=None):
        if not COMMAND_SLOTS.acquire(blocking=False):
            return None

        job_id = uuid.uuid4().hex[:12]
        holder = {"proc": None, "cancelled": False}
        job_record = {
            "id": job_id,
            "mode": mode,
            "cmd": cmd,
            "target": target,
            "status": "running",
            "started_at": time.time(),
            "result": None,
            "_holder": holder,
        }
        with cls._lock:
            cls._prune_completed_locked()
            cls._jobs[job_id] = job_record

        def _worker():
            try:
                res = run_action(
                    mode,
                    cmd,
                    target=target,
                    timeout_seconds=timeout_seconds,
                    stdin_data=stdin_data,
                    proc_holder=holder,
                )
            finally:
                COMMAND_SLOTS.release()

            with cls._lock:
                job_record["status"] = "cancelled" if holder.get("cancelled") else "done"
                job_record["result"] = res
            print(
                f"[AUDIT][JOB_DONE] id={job_id} status={job_record['status']} rc={res.get('returncode')} timed_out={res.get('timed_out')} ms={res.get('duration_ms')}",
                flush=True,
            )

        threading.Thread(target=_worker, daemon=True).start()
        return job_id

    @classmethod
    def get_job(cls, job_id):
        if not _JOB_ID_PATTERN.fullmatch(job_id):
            return None
        with cls._lock:
            job = cls._jobs.get(job_id)
            if not job:
                return None
            return {
                "id": job["id"],
                "mode": job["mode"],
                "cmd": job["cmd"],
                "target": job["target"],
                "status": job["status"],
                "elapsed_seconds": round(time.time() - job["started_at"], 1),
                "result": job["result"],
            }

    @classmethod
    def cancel_job(cls, job_id):
        if not _JOB_ID_PATTERN.fullmatch(job_id):
            return None
        with cls._lock:
            job = cls._jobs.get(job_id)
            if not job:
                return None
            job["_holder"]["cancelled"] = True
            proc = job["_holder"].get("proc")
        if proc and proc.poll() is None:
            _kill_process_tree(proc)
        return cls.get_job(job_id)


class ApiHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        if self.connection:
            self.connection.settimeout(SOCKET_IO_TIMEOUT_SECONDS)

    def log_message(self, format, *args):
        print(f"[{self.log_date_time_string()}] {format % args}", flush=True)

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def build_skill_doc(self):
        yolo_active = YoloState.is_active()
        vps_ready = is_vps_configured()
        rules_lines = "\n".join(
            f'- `"{pattern}"`: `{"allow" if allowed else "deny"}`'
            for pattern, allowed in AccessPolicy.COMMAND_RULES.items()
        )
        yolo_note = (
            f"\n> **YOLO MODE ACTIVE** ({YoloState.remaining_seconds()}s remaining): any command, target, and stdin are allowed.\n"
            if yolo_active
            else ""
        )
        vps_note = (
            "Default VPS target is **configured** (`VPS_HOST` is set)."
            if vps_ready
            else "Default `VPS_HOST` is not set (pass `\"target\": \"user@host\"` when allowed, or set `VPS_HOST`)."
        )
        return f"""#
{AccessPolicy.print_accees_doc()}
{yolo_note}
## Status
- {vps_note}

## Endpoints

### GET /health
Returns liveness, `vps_configured`, and `yolo_active` status without authentication.

### GET {SKILL_PATH}
Returns this skill document.

### POST {ASK_PATH}
Runs one synchronous command (timeout {COMMAND_TIMEOUT_SECONDS}s).
Payload: `{{"mode": "vps|phone|local|laptop", "cmd": "...", "target": "optional user@host", "stdin": "optional text (YOLO only)"}}`.
Returns HTTP 200 whenever the command process ran (inspect `ok` and `returncode`).

### GET {JOBS_PATH} / POST {JOBS_PATH} / GET {JOBS_PATH}/<id> / DELETE {JOBS_PATH}/<id>
Runs and inspects long-running background commands (up to {MAX_JOB_TIMEOUT_SECONDS}s).
Payload: `{{"mode": "vps|phone|local|laptop", "cmd": "...", "timeout": 300, "target": "...", "stdin": "..."}}`.

Command rules (Copilot-style literal / `*` wildcard / `/regex/flags`; `deny` overrides `allow`):
{rules_lines}
"""

    def do_GET(self):
        if self.path == "/health":
            self.send_json(
                200,
                {
                    "ok": True,
                    "status": "alive",
                    "vps_configured": is_vps_configured(),
                    "yolo_active": YoloState.is_active(),
                },
            )
            return
        if self.path == YOLO_PATH:
            if not AccessPolicy.has_admin_access(self.headers.get("X-Admin-Token", "")):
                self.send_json(403, {"ok": False, "error": "Forbidden"})
                return
            self.send_json(
                200,
                {
                    "ok": True,
                    "yolo": YoloState.is_active(),
                    "remaining_seconds": YoloState.remaining_seconds(),
                },
            )
            return
        if self.path == JOBS_PATH:
            if not AccessPolicy.has_access(self.headers.get("X-Token", "")):
                self.send_json(403, {"ok": False, "error": "Forbidden"})
                return
            self.send_json(200, {"ok": True, "jobs": JobManager.list_jobs()})
            return
        if self.path.startswith(f"{JOBS_PATH}/"):
            if not AccessPolicy.has_access(self.headers.get("X-Token", "")):
                self.send_json(403, {"ok": False, "error": "Forbidden"})
                return
            job_id = self.path[len(f"{JOBS_PATH}/"):]
            job = JobManager.get_job(job_id)
            if not job:
                self.send_json(404, {"ok": False, "error": "Job not found"})
                return
            self.send_json(200, {"ok": True, **job})
            return
        if self.path != SKILL_PATH:
            self.send_json(404, {"ok": False, "error": "Not found"})
            return
        if not AccessPolicy.has_access(self.headers.get("X-Token", "")):
            self.send_json(403, {"ok": False, "error": "Forbidden"})
            return
        body = self.build_skill_doc().encode("utf-8")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def do_POST(self):
        if self.path == YOLO_PATH:
            if not AccessPolicy.has_admin_access(self.headers.get("X-Admin-Token", "")):
                self.send_json(403, {"ok": False, "error": "Forbidden"})
                return
            YoloState.enable(YOLO_DURATION_SECONDS)
            print(f"[AUDIT][YOLO] ENABLED for {YOLO_DURATION_SECONDS}s", flush=True)
            self.send_json(
                200,
                {
                    "ok": True,
                    "yolo": True,
                    "remaining_seconds": YoloState.remaining_seconds(),
                },
            )
            return

        if self.path not in {ASK_PATH, JOBS_PATH}:
            self.send_json(404, {"ok": False, "error": "Not found"})
            return
        if not AccessPolicy.has_access(self.headers.get("X-Token", "")):
            self.send_json(403, {"ok": False, "error": "Forbidden"})
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.send_json(400, {"ok": False, "error": "Invalid Content-Length"})
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self.send_json(413, {"ok": False, "error": "Request body is too large"})
            return

        try:
            raw_body = self.rfile.read(length)
        except (socket.timeout, TimeoutError):
            self.send_json(408, {"ok": False, "error": "Request body read timed out"})
            return

        is_job = self.path == JOBS_PATH
        try:
            req = parse_command_payload(raw_body, allow_timeout=is_job)
        except ValueError as exc:
            self.send_json(400, {"ok": False, "error": str(exc)})
            return

        if not AccessPolicy.has_access(
            self.headers.get("X-Token", ""),
            (req.mode, req.cmd),
            has_stdin=(req.stdin is not None),
        ):
            print(f"[AUDIT][DENIED] mode={req.mode} cmd={req.cmd!r}", flush=True)
            self.send_json(403, {"ok": False, "error": "Forbidden"})
            return

        resolved_target = None
        if req.mode == "vps":
            try:
                resolved_target = resolve_ssh_target(req.target, enforce_policy=True)
            except PermissionError as exc:
                print(f"[AUDIT][TARGET_DENIED] target={req.target!r}", flush=True)
                self.send_json(403, {"ok": False, "error": str(exc)})
                return
            except ValueError as exc:
                self.send_json(400, {"ok": False, "error": str(exc)})
                return

        if is_job:
            job_id = JobManager.start_job(
                req.mode, req.cmd, resolved_target, req.timeout, stdin_data=req.stdin
            )
            if job_id is None:
                self.send_json(409, {"ok": False, "error": "Busy"})
                return
            print(
                f"[AUDIT][JOB_START] id={job_id} yolo={YoloState.is_active()} mode={req.mode} target={resolved_target} cmd={req.cmd!r}",
                flush=True,
            )
            self.send_json(202, {"ok": True, "job_id": job_id, "status": "running"})
            return

        if not COMMAND_SLOTS.acquire(blocking=False):
            self.send_json(409, {"ok": False, "error": "Busy"})
            return
        try:
            result = run_action(req.mode, req.cmd, resolved_target, stdin_data=req.stdin)
        finally:
            COMMAND_SLOTS.release()

        print(
            f"[AUDIT][ASK] yolo={YoloState.is_active()} mode={req.mode} target={resolved_target} "
            f"rc={result.get('returncode')} timed_out={result.get('timed_out', False)} "
            f"ms={result.get('duration_ms', 0)} cmd={req.cmd!r}",
            flush=True,
        )
        status = 502 if result.get("spawn_failed") else 200
        result.pop("spawn_failed", None)
        self.send_json(
            status,
            {
                "mode": req.mode,
                "cmd": req.cmd,
                **({"target": resolved_target} if resolved_target else {}),
                **result,
            },
        )

    def do_DELETE(self):
        if self.path == YOLO_PATH:
            if not AccessPolicy.has_admin_access(self.headers.get("X-Admin-Token", "")):
                self.send_json(403, {"ok": False, "error": "Forbidden"})
                return
            YoloState.disable()
            print("[AUDIT][YOLO] DISABLED", flush=True)
            self.send_json(200, {"ok": True, "yolo": False})
            return
        if self.path.startswith(f"{JOBS_PATH}/"):
            if not AccessPolicy.has_access(self.headers.get("X-Token", "")):
                self.send_json(403, {"ok": False, "error": "Forbidden"})
                return
            job_id = self.path[len(f"{JOBS_PATH}/"):]
            job = JobManager.cancel_job(job_id)
            if not job:
                self.send_json(404, {"ok": False, "error": "Job not found"})
                return
            self.send_json(200, {"ok": True, **job})
            return
        self.send_json(404, {"ok": False, "error": "Not found"})


if __name__ == "__main__":
    print(f"Relay API listening on http://{HOST}:{PORT}", flush=True)
    print(f"API Client X-Token:    {SECRET_TOKEN}", flush=True)
    print(f"Owner X-Admin-Token:   {ADMIN_TOKEN}", flush=True)
    print(f"Modes: {', '.join(sorted(AccessPolicy.ALLOWED_MODES))}", flush=True)
    if is_vps_configured():
        print(f"Default VPS target:    {resolve_ssh_target(enforce_policy=False)}", flush=True)
    else:
        print("VPS target:            not set (pass 'target' in YOLO mode or set VPS_HOST)", flush=True)
    ThreadingHTTPServer((HOST, PORT), ApiHandler).serve_forever()
