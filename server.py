import hmac
import json
import os
import secrets
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Одноразовий 256-бітний токен генерується автоматично при кожному старті
SECRET_TOKEN = secrets.token_urlsafe(32)

# Шляхи ендпоінтів (корінь "/" завжди повертає 404)
SKILL_PATH = "/skill"
ASK_PATH = "/ask"
BRIDGE_PATH = "/bridge-9a8b7c6d5e4f"

SSH_HOST = "127.0.0.1"
SSH_PORT = 22

# Безпека: білий список дозволених префіксів команд PowerShell.
# Щоб дозволити БУДЬ-ЯКІ команди без обмежень, змініть на True (на власний ризик).
ALLOW_ALL_COMMANDS = False
ALLOWED_PREFIXES = (
    "whoami",
    "hostname",
    "systeminfo",
    "Get-Process",
    "Get-Service",
    "Get-ComputerInfo",
    "Get-ChildItem",
    "Get-Volume",
    "dir",
    "ipconfig",
    "nvidia-smi",
    "docker ps",
    "git status",
    "echo",
)

sessions = {}
sessions_lock = threading.Lock()
failed_attempts = 0
total_failed_attempts = 0
blocked_until = 0.0
ban_multiplier = 1


class Session:
    def __init__(self):
        self.sock = socket.create_connection((SSH_HOST, SSH_PORT), timeout=10)
        self.sock.settimeout(20.0)
        self.last_active = time.time()

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def get_session(sid):
    with sessions_lock:
        now = time.time()
        for k in list(sessions.keys()):
            if now - sessions[k].last_active > 300:
                sessions[k].close()
                del sessions[k]

        if sid not in sessions:
            if len(sessions) >= 1:
                raise RuntimeError("Too many sessions")
            sessions[sid] = Session()
        s = sessions[sid]
        s.last_active = now
        return s


def build_skill_doc() -> str:
    allowed_str = "БУДЬ-ЯКІ (ALLOW_ALL_COMMANDS=True)" if ALLOW_ALL_COMMANDS else ", ".join(ALLOWED_PREFIXES)
    return f"""# Windows Terminal REST API Skill

Цей сервер надає віддалений доступ до Windows Terminal (PowerShell) через захищений HTTPS-шлюз.

## Доступні ендпоінти (усі вимагають заголовок X-Token)

1. GET {SKILL_PATH}
   Повертає цю документацію та актуальний список дозволених команд.

2. POST {ASK_PATH}
   Виконує команду в Windows PowerShell і повертає JSON з полями ok, returncode, stdout, stderr.
   - Заголовки: X-Token: <TOKEN>, Content-Type: application/json
   - Тіло запиту: {{"cmd": "твоя команда powershell"}}
   - Приклад виклику:
     curl -s -X POST "<BASE_URL>{ASK_PATH}" -H "X-Token: <TOKEN>" -H "Content-Type: application/json" -d '{{"cmd": "Get-Process | Select-Object -First 10 Name, CPU"}}'

## Дозволені команди
{allowed_str}

## Правила роботи
- Використовуйте лише неінтерактивні команди, які одразу повертають текст.
- Таймаут виконання однієї команди: 15 секунд.
"""


def run_windows_command(cmd: str) -> dict:
    cmd_clean = cmd.strip()
    if not cmd_clean:
        return {"ok": False, "error": "Empty command"}

    if not ALLOW_ALL_COMMANDS:
        if not any(cmd_clean.lower().startswith(p.lower()) for p in ALLOWED_PREFIXES):
            return {
                "ok": False,
                "error": f"Command blocked by allowlist. Allowed prefixes: {', '.join(ALLOWED_PREFIXES)}",
            }

    try:
        ps_cmd = f"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {cmd_clean}"
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "Command timed out after 15 seconds"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


class ApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def send_json(self, status: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def check_security(self) -> bool:
        global failed_attempts, total_failed_attempts, blocked_until, ban_multiplier
        now = time.time()

        if now < blocked_until:
            self.send_response(429)
            self.end_headers()
            return False

        token = self.headers.get("X-Token", "")
        if not hmac.compare_digest(token, SECRET_TOKEN):
            failed_attempts += 1
            total_failed_attempts += 1

            if total_failed_attempts >= 10:
                print("\n[SECURITY ALERT] Виявлено спробу підбору токена (10 помилок). Сервер зупинено!")
                self.send_response(403)
                self.end_headers()
                os._exit(1)

            if failed_attempts >= 3:
                ban_seconds = 300 * ban_multiplier
                blocked_until = now + ban_seconds
                ban_multiplier *= 2
                failed_attempts = 0
                print(f"[SECURITY] Заблоковано на {ban_seconds} сек через невірний токен.")

            self.send_response(403)
            self.end_headers()
            return False

        failed_attempts = 0
        ban_multiplier = 1
        return True

    def do_GET(self):
        if self.path == SKILL_PATH:
            if not self.check_security():
                return
            body = build_skill_doc().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path != BRIDGE_PATH:
            self.send_response(404)
            self.end_headers()
            return

        if not self.check_security():
            return

        sid = self.headers.get("X-Session", "default")
        try:
            s = get_session(sid)
            data = s.sock.recv(4096)
            if not data:
                raise ConnectionResetError()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except socket.timeout:
            self.send_response(204)
            self.end_headers()
        except Exception:
            with sessions_lock:
                if sid in sessions:
                    sessions[sid].close()
                    del sessions[sid]
            self.send_response(410)
            self.end_headers()

    def do_POST(self):
        if self.path == ASK_PATH:
            if not self.check_security():
                return
            length = int(self.headers.get("Content-Length", 0))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                data = json.loads(raw_body) if raw_body else {}
                cmd = data.get("cmd", "")
            except json.JSONDecodeError:
                self.send_json(400, {"ok": False, "error": "Invalid JSON. Expected {'cmd': '...'}"})
                return

            print(f"[CMD] Виконую: {cmd}")
            result = run_windows_command(cmd)
            self.send_json(200 if result.get("ok") else 400, result)
            return

        if self.path != BRIDGE_PATH:
            self.send_response(404)
            self.end_headers()
            return

        if not self.check_security():
            return

        sid = self.headers.get("X-Session", "default")
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length)
        try:
            s = get_session(sid)
            if data:
                s.sock.sendall(data)
            self.send_response(200)
            self.end_headers()
        except RuntimeError:
            self.send_response(503)
            self.end_headers()
        except Exception:
            self.send_response(502)
            self.end_headers()


if __name__ == "__main__":
    print("=" * 65)
    print("Сервер Windows Terminal API запущено на 127.0.0.1:8080")
    print(f"Одноразовий X-Token цієї сесії: {SECRET_TOKEN}")
    print(f"Ендпоінти: GET {SKILL_PATH} | POST {ASK_PATH}")
    print("=" * 65)
    ThreadingHTTPServer(("127.0.0.1", 8080), ApiHandler).serve_forever()
  
