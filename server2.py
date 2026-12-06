import hmac
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import android_diagnostics
import windows_diagnostics
from android_console import LocalWindow
from process_output import collect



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

_configured_token = os.environ.pop("RELAY_API_TOKEN", "")
SECRET_TOKEN = _configured_token or secrets.token_urlsafe(32)
HOST = "127.0.0.1"
PORT = int(os.environ.get("PORT", "8080"))
SKILL_PATH, ASK_PATH, JOBS_PATH = "/skill", "/ask", "/jobs"
SOCKET_IO_TIMEOUT_SECONDS = 10
COMMAND_TIMEOUT_SECONDS = 15
MAX_JOB_TIMEOUT_SECONDS = 3600
MAX_BODY_BYTES = 65536
MAX_OUTPUT_BYTES = 256_000
MAX_CONCURRENT_COMMANDS = 4
MAX_STORED_JOBS = 50
COMMAND_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_COMMANDS)
_HOST_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_USER_PATTERN = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
_JOB_ID_PATTERN = re.compile(r"[a-f0-9]{12}")
ALLOWED_VPS_HOSTS = {h.strip() for h in os.environ.get("ALLOWED_VPS_HOSTS", "").split(",") if h.strip()}
IS_ANDROID = sys.platform == "android" or hasattr(sys, "getandroidapilevel") or (
    os.name == "posix" and bool(os.environ.get("TERMUX_VERSION") or
                                "/com.termux/" in os.environ.get("PREFIX", ""))
)
WINDOW = LocalWindow()
_LOG = deque(maxlen=80)
_LOG_LOCK = threading.Lock()
VPS_COMMANDS = frozenset({
    "hostname", "whoami", "id", "uptime", "df -h", "df -Th /var", "free -h",
    "cat /var/run/reboot-required", "uname -a",
})


def token_matches(candidate, expected):
    return (
        isinstance(candidate, str)
        and bool(candidate)
        and candidate.isascii()
        and hmac.compare_digest(candidate, expected)
    )


def audit(message):
    with _LOG_LOCK:
        _LOG.append(time.strftime("%H:%M:%S ") + message)


def recent_events():
    with _LOG_LOCK:
        return list(_LOG)


def remaining():
    return WINDOW.remaining() if IS_ANDROID else 0


def local_modes():
    if IS_ANDROID:
        return {"phone", "local", "laptop"}
    return {"local", "laptop"} if os.name == "nt" else set()


def local_catalog():
    if IS_ANDROID:
        if remaining():
            return android_diagnostics.COMMANDS | android_diagnostics.EXTENDED_COMMANDS
        return android_diagnostics.COMMANDS
    return windows_diagnostics.COMMANDS if os.name == "nt" else {}


def allowed(mode, cmd, stdin=None):
    if stdin is not None:
        return False
    if mode == "vps":
        return cmd.strip(" ") in VPS_COMMANDS
    return mode in local_modes() and cmd.strip(" ") in local_catalog()


@dataclass(frozen=True)
class CommandRequest:
    mode: str
    cmd: str
    stdin: str | None = None
    target: str | None = None
    timeout: float = COMMAND_TIMEOUT_SECONDS


def resolve_ssh_target(target_override=None):
    default_user = os.environ.get("VPS_USER", "root").strip()
    default_host = os.environ.get("VPS_HOST", "").strip()
    user, host = default_user, default_host
    if target_override is not None:
        raw = target_override.strip()
        if "@" in raw:
            user, host = raw.split("@", 1)
        else:
            host = raw

    if not _HOST_PATTERN.fullmatch(host) or ".." in host:
        raise ValueError("Invalid VPS host/IP (set VPS_HOST or pass valid target)")
    if not _USER_PATTERN.fullmatch(user):
        raise ValueError("Invalid VPS username")
    if user != default_user:
        raise PermissionError("SSH user must match VPS_USER")
    if host != default_host and host not in ALLOWED_VPS_HOSTS:
        raise PermissionError(
            f"Target host '{host}' is not in ALLOWED_VPS_HOSTS"
        )
    return f"{user}@{host}"


def is_vps_configured():
    try:
        resolve_ssh_target()
        return True
    except ValueError:
        return False


def parse_command_payload(raw_body, allow_timeout=False):
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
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


def _safe_kill(proc):
    try:
        if proc.poll() is None:
            proc.kill()
    except (ProcessLookupError, OSError):
        pass


def _kill_process_tree(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as exc:
        _safe_kill(proc)
        return f"Could not terminate the full process tree: {exc}"
    return None


@contextmanager
def spawn_diagnostic(argv):
    if os.name == "nt":
        from windows_job import spawn

        with spawn(argv) as child:
            yield child
        return

    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True)
    try:
        yield proc, _kill_process_tree
    finally:
        if proc.poll() is None:
            _kill_process_tree(proc)
            proc.wait(timeout=3)
        proc.stdout.close()
        proc.stderr.close()


class RunnerState:
    def __init__(self):
        self.stopping = threading.Event()
        self.condition = threading.Condition()
        self.active = 0

    @contextmanager
    def track(self):
        with self.condition:
            self.active += 1
        try:
            yield
        finally:
            with self.condition:
                self.active -= 1
                self.condition.notify_all()

    def shutdown(self):
        self.stopping.set()
        with self.condition:
            self.condition.wait_for(lambda: self.active == 0)


RUNNERS = RunnerState()


def run_action(mode, cmd, target=None, timeout_seconds=COMMAND_TIMEOUT_SECONDS, stdin_data=None, proc_holder=None, lease=None):
    with RUNNERS.track():
        if RUNNERS.stopping.is_set():
            return {"ok": False, "error": "Server stopping"}
        return _run_action(mode, cmd, target, timeout_seconds, stdin_data, proc_holder, lease)


def _run_action(mode, cmd, target, timeout_seconds, stdin_data, proc_holder, lease):
    command = cmd.strip(" ")
    extended = IS_ANDROID and mode != "vps" and command in android_diagnostics.EXTENDED_COMMANDS
    if (extended and (lease is None or lease != WINDOW.lease())) or not allowed(mode, command, stdin_data):
        return {"ok": False, "error": "Command is not allowed", "spawn_failed": True}
    if proc_holder is not None and proc_holder["cancelled"]:
        return {"ok": False, "error": "Cancelled before start"}
    if mode == "vps":
        try:
            destination = resolve_ssh_target(target)
        except (ValueError, PermissionError) as exc:
            return {"ok": False, "error": str(exc), "spawn_failed": True}
        argv = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                "-o", "StrictHostKeyChecking=yes", destination, command]
    else:
        argv = local_catalog().get(command)
        if argv is None:
            return {"ok": False, "error": "Permission expired", "spawn_failed": True}

    started = time.monotonic()
    if os.name == "nt":
        executable = windows_diagnostics.executable(argv[0])
    elif IS_ANDROID:
        executable = str(Path(sys.base_prefix) / "bin" / argv[0])
    else:
        executable = shutil.which(argv[0], path=os.defpath)
    if not executable:
        return {"ok": False, "error": "Diagnostic executable unavailable", "spawn_failed": True}
    def interruption():
        if RUNNERS.stopping.is_set():
            return "Server stopping"
        if proc_holder is not None and proc_holder["cancelled"]:
            return "Cancelled"
        if extended and WINDOW.lease() != lease:
            return "Permission expired"
        return None

    try:
        with spawn_diagnostic([executable, *argv[1:]]) as (proc, terminate):
            try:
                stdout, stderr, timed_out, error = collect(
                    proc, timeout_seconds, MAX_OUTPUT_BYTES, terminate, interruption
                )
            except OSError:
                return {"ok": False, "error": "Failed to read diagnostic output"}
            if error:
                return {"ok": False, "error": error}
    except (OSError, subprocess.TimeoutExpired):
        return {"ok": False, "error": "Could not start or clean up diagnostic", "spawn_failed": True}
    return {
        "ok": proc.returncode == 0 and not timed_out,
        "returncode": proc.returncode,
        "stdout": stdout, "stderr": stderr, "timed_out": timed_out,
        "duration_ms": round((time.monotonic() - started) * 1000),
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

    @staticmethod
    def _visible(job):
        return job["lease"] is None or job["lease"] == WINDOW.lease()

    @classmethod
    def list_jobs(cls):
        with cls._lock:
            now = time.monotonic()
            return [
                {
                    "id": job["id"],
                    "mode": job["mode"],
                    "cmd": job["cmd"],
                    "target": job["target"],
                    "status": job["status"],
                    "elapsed_seconds": round((job["finished_at"] or now) - job["started_at"], 1),
                }
                for job in cls._jobs.values() if cls._visible(job)
            ]

    @classmethod
    def start_job(cls, mode, cmd, target, timeout_seconds, stdin_data=None, lease=None):
        if not COMMAND_SLOTS.acquire(blocking=False):
            return None

        job_id = uuid.uuid4().hex[:12]
        holder = {"cancelled": False}
        job_record = {
            "id": job_id,
            "mode": mode,
            "cmd": cmd,
            "target": target,
            "status": "running",
            "started_at": time.monotonic(),
            "finished_at": None,
            "lease": lease,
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
                    lease=lease,
                )
            except Exception:
                res = {"ok": False, "error": "Internal job error"}
            with cls._lock:
                job_record["status"] = "cancelled" if holder.get("cancelled") else "done"
                if holder["cancelled"]:
                    res = {**res, "ok": False, "error": "Cancelled"}
                job_record["result"] = res
                job_record["finished_at"] = time.monotonic()
            COMMAND_SLOTS.release()
            audit(f"Job {job_id}: {job_record['status']}")

        try:
            threading.Thread(target=_worker, daemon=True).start()
        except RuntimeError:
            with cls._lock:
                del cls._jobs[job_id]
            COMMAND_SLOTS.release()
            return None
        return job_id

    @classmethod
    def get_job(cls, job_id):
        if not _JOB_ID_PATTERN.fullmatch(job_id):
            return None
        with cls._lock:
            job = cls._jobs.get(job_id)
            if not job or not cls._visible(job):
                return None
            return cls._snapshot(job)

    @staticmethod
    def _snapshot(job):
        return {
            "id": job["id"],
            "mode": job["mode"],
            "cmd": job["cmd"],
            "target": job["target"],
            "status": job["status"],
            "elapsed_seconds": round((job["finished_at"] or time.monotonic()) - job["started_at"], 1),
            "result": job["result"],
        }

    @classmethod
    def cancel_job(cls, job_id):
        if not _JOB_ID_PATTERN.fullmatch(job_id):
            return None
        with cls._lock:
            job = cls._jobs.get(job_id)
            if not job or not cls._visible(job):
                return None
            if job["status"] == "running":
                job["_holder"]["cancelled"] = True
            return cls._snapshot(job)


class DiagnosticServer(ThreadingHTTPServer):
    def __init__(self, address, handler):
        self.connections = threading.BoundedSemaphore(32)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()


class ApiHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        if self.connection:
            self.connection.settimeout(SOCKET_IO_TIMEOUT_SECONDS)

    def handle(self):
        def expire_read():
            try:
                self.connection.shutdown(socket.SHUT_RD)
            except OSError:
                pass

        # HTTP/1.0 closes the connection after one request.
        self.read_deadline = threading.Timer(2 * SOCKET_IO_TIMEOUT_SECONDS, expire_read)
        self.read_deadline.daemon = True
        self.read_deadline.start()
        try:
            super().handle()
        finally:
            self.read_deadline.cancel()

    def log_message(self, format, *args):
        pass  # Raw request lines may contain credentials.

    def send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def build_skill_doc(self):
        local = ", ".join(sorted(local_catalog()))
        remote = ", ".join(sorted(VPS_COMMANDS))
        return (
            "# Diagnostics API\n\n## Endpoints\n"
            "GET /health is public. Other endpoints require X-Token.\n"
            "POST /ask runs a diagnostic. POST /jobs accepts an optional timeout.\n"
            "GET /jobs lists jobs. GET or DELETE /jobs/<id> inspects or cancels one.\n"
            "Payload fields: mode, cmd, and optional target (VPS only).\n"
            f"Local modes: {', '.join(sorted(local_modes()))}. Local commands: {local}.\n"
            f"VPS mode: vps. VPS commands: {remote}.\n"
        )

    def do_GET(self):
        if self.path == "/health":
            self.send_json(
                200,
                {
                    "ok": True,
                    "status": "alive",
                    "vps_configured": is_vps_configured(),
                    "yolo_active": bool(remaining()),
                },
            )
            return
        if self.path == JOBS_PATH:
            if not token_matches(self.headers.get("X-Token", ""), SECRET_TOKEN):
                self.send_json(403, {"ok": False, "error": "Forbidden"})
                return
            self.send_json(200, {"ok": True, "jobs": JobManager.list_jobs()})
            return
        if self.path.startswith(f"{JOBS_PATH}/"):
            if not token_matches(self.headers.get("X-Token", ""), SECRET_TOKEN):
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
        if not token_matches(self.headers.get("X-Token", ""), SECRET_TOKEN):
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
        if self.path not in {ASK_PATH, JOBS_PATH}:
            self.send_json(404, {"ok": False, "error": "Not found"})
            return
        if not token_matches(self.headers.get("X-Token", ""), SECRET_TOKEN):
            self.send_json(403, {"ok": False, "error": "Forbidden"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if ("Transfer-Encoding" in self.headers or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,18}", lengths[0])):
            self.send_json(400, {"ok": False, "error": "Invalid Content-Length"})
            return
        length = int(lengths[0])
        if length > MAX_BODY_BYTES:
            self.send_json(413, {"ok": False, "error": "Request body is too large"})
            return

        try:
            raw_body = self.rfile.read(length)
        except (socket.timeout, TimeoutError):
            self.send_json(408, {"ok": False, "error": "Request body read timed out"})
            return

        self.read_deadline.cancel()
        if len(raw_body) != length:
            self.send_json(400, {"ok": False, "error": "Incomplete request body"})
            return

        is_job = self.path == JOBS_PATH
        try:
            req = parse_command_payload(raw_body, allow_timeout=is_job)
        except ValueError as exc:
            self.send_json(400, {"ok": False, "error": str(exc)})
            return

        extended = req.mode != "vps" and req.cmd.strip(" ") in android_diagnostics.EXTENDED_COMMANDS
        lease = WINDOW.lease() if extended else None
        if (extended and lease is None) or not allowed(req.mode, req.cmd, req.stdin) or (req.target is not None and req.mode != "vps"):
            audit("Command rejected")
            self.send_json(403, {"ok": False, "error": "Forbidden"})
            return

        resolved_target = None
        if req.mode == "vps":
            try:
                resolved_target = resolve_ssh_target(req.target)
            except PermissionError as exc:
                audit("SSH target rejected")
                self.send_json(403, {"ok": False, "error": str(exc)})
                return
            except ValueError as exc:
                self.send_json(400, {"ok": False, "error": str(exc)})
                return

        if is_job:
            job_id = JobManager.start_job(
                req.mode, req.cmd, resolved_target, req.timeout, stdin_data=req.stdin, lease=lease
            )
            if job_id is None:
                self.send_json(409, {"ok": False, "error": "Busy"})
                return
            audit(f"Job {job_id} started ({req.mode})")
            self.send_json(202, {"ok": True, "job_id": job_id, "status": "running"})
            return

        if not COMMAND_SLOTS.acquire(blocking=False):
            self.send_json(409, {"ok": False, "error": "Busy"})
            return
        try:
            result = run_action(req.mode, req.cmd, resolved_target, stdin_data=req.stdin, lease=lease)
        except Exception:
            self.send_json(500, {"ok": False, "error": "Internal diagnostic error"})
            return
        finally:
            COMMAND_SLOTS.release()

        audit(f"{req.mode}: {req.cmd.strip()} (rc={result.get('returncode')})")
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
        if self.path.startswith(f"{JOBS_PATH}/"):
            if not token_matches(self.headers.get("X-Token", ""), SECRET_TOKEN):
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


def main():
    from android_console import show_menu

    if not SECRET_TOKEN.isascii() or not SECRET_TOKEN.isprintable() or SECRET_TOKEN.strip() != SECRET_TOKEN:
        raise SystemExit("RELAY_API_TOKEN must contain printable ASCII without outer whitespace")
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if not interactive and not _configured_token:
        raise SystemExit("Set RELAY_API_TOKEN in .env or start in an interactive terminal.")
    with DiagnosticServer((HOST, PORT), ApiHandler) as server:
        address = f"{HOST}:{server.server_port}"
        if IS_ANDROID and interactive:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                show_menu(WINDOW, SECRET_TOKEN, address, audit, recent_events)
            except KeyboardInterrupt:
                pass
            finally:
                WINDOW.disable()
                server.shutdown()
                worker.join()
                RUNNERS.shutdown()
            return
        print(f"Diagnostics server listening on {address}", flush=True)
        if interactive and not _configured_token:
            print(f"X-Token: {SECRET_TOKEN}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            RUNNERS.shutdown()


if __name__ == "__main__":
    main()
