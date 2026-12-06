import argparse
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
import bootstrap
import windows_diagnostics
from android_console import LocalWindow, SshApprovals
from process_output import collect
import vps_ssh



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
_JOB_ID_PATTERN = re.compile(r"[a-f0-9]{12}")
IS_ANDROID = sys.platform == "android" or hasattr(sys, "getandroidapilevel") or (
    os.name == "posix" and bool(os.environ.get("TERMUX_VERSION") or
                                "/com.termux/" in os.environ.get("PREFIX", ""))
)
SESSION_VPS = None
SSH_APPROVALS = None
WINDOW = LocalWindow()
_LOG = deque(maxlen=80)
_LOG_LOCK = threading.Lock()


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


def yolo_active(lease):
    return IS_ANDROID and lease is not None and lease == WINDOW.lease()


def needs_yolo(mode, cmd, stdin=None):
    """Anything outside the plain catalog runs only inside the owner's YOLO window."""
    command = cmd.strip(" ")
    extended = mode != "vps" and command in android_diagnostics.EXTENDED_COMMANDS
    return extended or not allowed(mode, command, stdin)


def yolo_allows(mode, cmd, lease):
    # YOLO: any shell command locally, any command on any VPS, stdin allowed.
    return yolo_active(lease) and bool(cmd.strip(" ")) and (mode == "vps" or mode in local_modes())


def allowed(mode, cmd, stdin=None):
    if stdin is not None:
        return False
    if mode == "vps":
        return cmd.strip(" ") in vps_ssh.COMMANDS
    return mode in local_modes() and cmd.strip(" ") in local_catalog()


@dataclass(frozen=True)
class CommandRequest:
    mode: str
    cmd: str
    stdin: str | None = None
    target: str | None = None
    timeout: float = COMMAND_TIMEOUT_SECONDS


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


def _feed_stdin(pipe, data):
    try:
        pipe.write(data.encode("utf-8"))
    except (BrokenPipeError, OSError, ValueError):
        pass
    finally:
        try:
            pipe.close()
        except (BrokenPipeError, OSError):
            pass


@contextmanager
def spawn_diagnostic(argv, stdin_data=None):
    if os.name == "nt":
        if stdin_data is not None:
            raise OSError("stdin is unsupported on Windows")
        from windows_job import spawn

        with spawn(argv) as child:
            yield child
        return

    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL if stdin_data is None else subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        if stdin_data is not None:
            # A separate writer keeps stdin from blocking the output drain.
            threading.Thread(target=_feed_stdin, args=(proc.stdin, stdin_data), daemon=True).start()
        yield proc, _kill_process_tree
    finally:
        if proc.poll() is None:
            _kill_process_tree(proc)
            proc.wait(timeout=3)
        proc.stdout.close()
        proc.stderr.close()
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass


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
    def bind(value):
        # A job is hidden with its YOLO window only if the window really governs it.
        if proc_holder is not None:
            proc_holder["window_bound"] = value
        return value

    command = cmd.strip(" ")
    unrestricted = needs_yolo(mode, command, stdin_data)
    window_bound = bind(unrestricted)
    if unrestricted and not yolo_allows(mode, command, lease):
        return {"ok": False, "error": "Command is not allowed", "spawn_failed": True}
    if proc_holder is not None and proc_holder["cancelled"]:
        return {"ok": False, "error": "Cancelled before start"}
    if mode == "vps":
        try:
            destination = vps_ssh.target(target)
            credential_target = SESSION_VPS
            if destination == SESSION_VPS:
                pass
            elif SSH_APPROVALS is not None and SSH_APPROVALS.is_saved(destination):
                # A remembered destination keeps using the owner's own OpenSSH keys.
                credential_target = destination
            elif yolo_active(lease):
                # YOLO: no confirmation, the owner's own keys, until the window ends.
                credential_target = destination
                window_bound = bind(True)
            elif SSH_APPROVALS is not None and SSH_APPROVALS.interactive:
                def cancelled():
                    return RUNNERS.stopping.is_set() or (proc_holder is not None and proc_holder["cancelled"])

                answer = SSH_APPROVALS.request(destination, command, cancelled)
                if answer != "approved" or cancelled():
                    reason = "cancelled" if cancelled() else answer
                    return {"ok": False, "code": "approval_" + reason,
                            "error": f"Local SSH approval: {reason}"}
                credential_target = destination
            argv = vps_ssh.ssh_argv(destination, command, session_target=credential_target,
                                    unrestricted=unrestricted)
        except vps_ssh.SetupRequired as exc:
            return {"ok": False, "error": str(exc), "code": "vps_setup_required"}
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "error": str(exc), "spawn_failed": True}
    else:
        argv = local_catalog().get(command)
        if argv is None and unrestricted:
            argv = ("sh", "-c", command)  # YOLO: an arbitrary shell command on the phone.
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
        if window_bound and WINDOW.lease() != lease:
            return "Permission expired"
        return None

    error = interruption()
    if error:
        return {"ok": False, "error": error}
    try:
        with spawn_diagnostic([executable, *argv[1:]], stdin_data) as (proc, terminate):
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
        if job["lease"] is None or job["_holder"].get("window_bound") is False:
            return True
        return job["lease"] == WINDOW.lease()

    @classmethod
    def list_jobs(cls):
        with cls._lock:
            now = time.monotonic()
            return [
                cls._summary(job, now)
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
            return {**cls._summary(job, time.monotonic()), "result": job["result"]}

    @staticmethod
    def _summary(job, now):
        return {
            "id": job["id"],
            "mode": job["mode"],
            "cmd": job["cmd"],
            "target": job["target"],
            "status": job["status"],
            "elapsed_seconds": round((job["finished_at"] or now) - job["started_at"], 1),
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
            return {**cls._summary(job, time.monotonic()), "result": job["result"]}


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
        self._send_body(status, "application/json", json.dumps(payload).encode("utf-8"))

    def _send_body(self, status, content_type, body):
        try:
            self.send_response(status)
            self.send_header("Content-Type", f"{content_type}; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def _require_token(self):
        if token_matches(self.headers.get("X-Token", ""), SECRET_TOKEN):
            return True
        self.send_json(403, {"ok": False, "error": "Forbidden"})
        return False

    def _send_job(self, job):
        if job is None:
            self.send_json(404, {"ok": False, "error": "Job not found"})
        else:
            self.send_json(200, {"ok": True, **job})

    def build_skill_doc(self):
        local = ", ".join(sorted(local_catalog()))
        remote = ", ".join(sorted(vps_ssh.COMMANDS))
        return (
            "# Diagnostics API\n\n## Endpoints\n"
            "GET /health is public. Other endpoints require X-Token.\n"
            "POST /ask runs a diagnostic. POST /jobs accepts an optional timeout.\n"
            "GET /jobs lists jobs. GET or DELETE /jobs/<id> inspects or cancels one.\n"
            "Payload fields: mode and cmd. For vps, supply target (user@host or host) unless the owner started with --vps.\n"
            f"Local modes: {', '.join(sorted(local_modes()))}. Local commands: {local}.\n"
            "On interactive Termux, a new user@host needs local confirmation; the owner "
            "can remember it, after which the listed VPS diagnostics for that exact account and host "
            "run without asking with the owner's own SSH keys, also after restarts, with --vps "
            "and in background runs. Without such approval a vps request fails with code "
            "vps_setup_required (HTTP 409). "
            "Allow 30s for a decision, or POST /jobs and poll the returned job ID.\n"
            f"VPS mode: vps. VPS commands: {remote}.\n"
            + ("YOLO is active: the lists above do not apply. Local modes run any shell command "
               "(sh -c) on the phone, vps runs any command on any target with the owner's SSH keys "
               "and no confirmation, stdin is accepted. Whatever runs outside the catalog stops when YOLO ends.\n"
               if remaining() else "")
        )

    def do_GET(self):
        if self.path == "/health":
            self.send_json(
                200,
                {
                    "ok": True,
                    "status": "alive",
                    "vps_configured": (SSH_APPROVALS is not None and (SSH_APPROVALS.interactive or bool(SSH_APPROVALS.saved())))
                                      or SESSION_VPS is not None,
                    "yolo_active": bool(remaining()),
                },
            )
            return
        is_job_detail = self.path.startswith(f"{JOBS_PATH}/")
        if self.path not in {JOBS_PATH, SKILL_PATH} and not is_job_detail:
            self.send_json(404, {"ok": False, "error": "Not found"})
            return
        if not self._require_token():
            return
        if self.path == JOBS_PATH:
            self.send_json(200, {"ok": True, "jobs": JobManager.list_jobs()})
        elif is_job_detail:
            self._send_job(JobManager.get_job(self.path[len(JOBS_PATH) + 1:]))
        else:
            self._send_body(200, "text/markdown", self.build_skill_doc().encode("utf-8"))

    def _read_command_request(self, allow_timeout):
        lengths = self.headers.get_all("Content-Length", [])
        if ("Transfer-Encoding" in self.headers or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,18}", lengths[0])):
            self.send_json(400, {"ok": False, "error": "Invalid Content-Length"})
            return None
        length = int(lengths[0])
        if length > MAX_BODY_BYTES:
            self.send_json(413, {"ok": False, "error": "Request body is too large"})
            return None

        try:
            raw_body = self.rfile.read(length)
        except (socket.timeout, TimeoutError):
            self.send_json(408, {"ok": False, "error": "Request body read timed out"})
            return None

        self.read_deadline.cancel()
        if len(raw_body) != length:
            self.send_json(400, {"ok": False, "error": "Incomplete request body"})
            return None

        try:
            return parse_command_payload(raw_body, allow_timeout=allow_timeout)
        except ValueError as exc:
            self.send_json(400, {"ok": False, "error": str(exc)})
            return None

    def do_POST(self):
        if self.path not in {ASK_PATH, JOBS_PATH}:
            self.send_json(404, {"ok": False, "error": "Not found"})
            return
        if not self._require_token():
            return
        is_job = self.path == JOBS_PATH
        req = self._read_command_request(allow_timeout=is_job)
        if req is None:
            return

        yolo_lease = WINDOW.lease() if IS_ANDROID else None
        unrestricted = needs_yolo(req.mode, req.cmd, req.stdin)
        # VPS requests carry the lease too, so YOLO can skip the destination prompt.
        lease = yolo_lease if unrestricted or req.mode == "vps" else None
        if (unrestricted and not yolo_allows(req.mode, req.cmd, yolo_lease)) \
                or (req.target is not None and req.mode != "vps"):
            audit("Command rejected")
            self.send_json(403, {"ok": False, "error": "Forbidden"})
            return

        resolved_target = None
        if req.mode == "vps":
            try:
                resolved_target = vps_ssh.target(SESSION_VPS if req.target is None else req.target)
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
        status = 200
        if result.get("code") == "vps_setup_required":
            status = 409
        elif result.get("code") in {"approval_busy", "approval_cancelled"}:
            status = 409
        elif result.get("code") == "approval_expired":
            status = 408
        elif result.get("code") == "approval_denied":
            status = 403
        elif result.pop("spawn_failed", False):
            status = 502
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
        if not self.path.startswith(f"{JOBS_PATH}/"):
            self.send_json(404, {"ok": False, "error": "Not found"})
            return
        if self._require_token():
            self._send_job(JobManager.cancel_job(self.path[len(JOBS_PATH) + 1:]))


def main():
    global SESSION_VPS, SSH_APPROVALS
    from android_console import show_menu

    parser = argparse.ArgumentParser(description="Local diagnostics server")
    parser.add_argument("--vps", type=vps_ssh.target, metavar="USER@HOST",
                        help="Use existing SSH credentials for this destination during this run")
    SESSION_VPS = parser.parse_args().vps
    if not SECRET_TOKEN.isascii() or not SECRET_TOKEN.isprintable() or SECRET_TOKEN.strip() != SECRET_TOKEN:
        raise SystemExit("RELAY_API_TOKEN must contain printable ASCII without outer whitespace")
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if not interactive and not _configured_token:
        raise SystemExit("Set RELAY_API_TOKEN in .env or start in an interactive terminal.")
    with DiagnosticServer((HOST, PORT), ApiHandler) as server:
        address = f"{HOST}:{server.server_port}"
        if IS_ANDROID and interactive:
            SSH_APPROVALS = SshApprovals(vps_ssh.approved_store(), normalize=vps_ssh.target)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                prompt = bootstrap.Bootstrap(SECRET_TOKEN)
                show_menu(WINDOW, prompt, address, audit, recent_events, SSH_APPROVALS)
            except KeyboardInterrupt:
                pass
            finally:
                SSH_APPROVALS.close()
                WINDOW.disable()
                server.shutdown()
                worker.join()
                RUNNERS.shutdown()
            return
        # Without the Termux menu nobody can confirm, but remembered VPS still work.
        SSH_APPROVALS = SshApprovals(vps_ssh.approved_store(), interactive=False,
                                     normalize=vps_ssh.target)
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
