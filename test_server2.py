import shutil
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import android_console
import bootstrap
import process_output
import server2 as server
import server2_android
import vps_ssh
import windows_diagnostics


def pending_from(approvals, case):
    until = time.monotonic() + 2
    while time.monotonic() < until:
        item = approvals.current()
        if item:
            return item
        time.sleep(0.01)
    case.fail("SSH confirmation did not appear")


class InputTests(unittest.TestCase):
    def test_existing_launchers_share_main(self):
        self.assertIs(server2_android.main, server.main)

    def test_dotenv_preserves_existing_values(self):
        with tempfile.TemporaryDirectory() as directory:
            env = Path(directory) / ".env"
            env.write_text('ONE="a"\nTWO=b\n# comment\ninvalid\n', encoding="utf-8")
            with patch.dict(os.environ, {"TWO": "existing"}, clear=True):
                server._load_dotenv(env)
                self.assertEqual(dict(os.environ), {"ONE": "a", "TWO": "existing"})

    def test_schema_encoding_and_timeouts(self):
        for raw in (b"\xff", b"[]", b"{}", b'{"mode":1,"cmd":"id"}',
                    b'{"mode":"local","cmd":"id","extra":0}',
                    b'{"mode":"local","cmd":"id","stdin":1}',
                    b'{"mode":"phone","cmd":"id","target":1}',
                    b'{"mode":"vps","cmd":"id","timeout":6}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                server.parse_command_payload(raw)
        for value in (0, True, 3601, "10", float("nan")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                server.parse_command_payload(json.dumps(dict(mode="vps", cmd="id", timeout=value)).encode(), True)
        req = server.parse_command_payload(b'{"mode":"vps","cmd":"uptime","timeout":1.5}', True)
        self.assertEqual(req.timeout, 1.5)

    def test_windows_catalog_and_trusted_binary(self):
        with patch.object(server, "IS_ANDROID", False), patch.object(os, "name", "nt"):
            self.assertTrue(server.allowed("laptop", "Get-Volume"))
            self.assertFalse(server.allowed("phone", "hostname"))
            self.assertFalse(server.allowed("local", "cat /proc/meminfo"))
        with patch.dict(os.environ, {"SystemRoot": "root"}):
            self.assertEqual(Path(windows_diagnostics.executable("ssh")).parts[-2:], ("OpenSSH", "ssh.exe"))

    def test_tokens(self):
        for token in ("", None, "é", "wrong"):
            self.assertFalse(server.token_matches(token, "correct"))
        self.assertTrue(server.token_matches("correct", "correct"))


class VpsRequestTests(unittest.TestCase):
    def test_target_is_supplied_by_caller(self):
        with patch.dict(os.environ, {"VPS_USER": "operator", "VPS_HOST": "old.test"}):
            self.assertEqual(vps_ssh.target("one.test"), "operator@one.test")
            self.assertEqual(vps_ssh.target("alice@two.test"), "alice@two.test")
            self.assertEqual(vps_ssh.target("bob@[2001:db8::1]"), "bob@2001:db8::1")
            for bad in (None, "", "-V", "a..b", "x@@box", "ssh://box", "box:123", "a b"):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    vps_ssh.target(bad)

    def test_only_owner_keys_for_an_approved_destination(self):
        dest = "owner@box.test"
        argv = vps_ssh.ssh_argv(dest, "uname -r", session_target=dest)
        self.assertEqual(argv[-2:], [dest, "uname -r"])
        self.assertIn("StrictHostKeyChecking=yes", argv)
        for option in ("-i", "-F", "IdentityAgent=none", "IdentitiesOnly=yes"):
            self.assertNotIn(option, argv)
        for other, session in (("root@box.test", dest), ("owner@other.test", dest), (dest, None)):
            with self.subTest(other=other), self.assertRaisesRegex(vps_ssh.SetupRequired, "not approved"):
                vps_ssh.ssh_argv(other, "uname -r", session_target=session)
        with self.assertRaisesRegex(ValueError, "Unknown VPS diagnostic"):
            vps_ssh.ssh_argv(dest, "anything-else", session_target=dest)
        for name in ("identity", "keygen", "ensure_identity", "authorized_key"):
            self.assertFalse(hasattr(vps_ssh, name), name)


class BootstrapTests(unittest.TestCase):
    def test_base_url_is_normalised_or_rejected(self):
        good = {
            "phone.example.com": "https://phone.example.com",
            " HTTPS://Phone.Example.com/Relay/ ": "https://phone.example.com/Relay",
            "http://10.0.0.5:8080/": "http://10.0.0.5:8080",
            "https://[2001:DB8::1]:8443": "https://[2001:db8::1]:8443",
        }
        for raw, expected in good.items():
            with self.subTest(raw=raw):
                self.assertEqual(bootstrap.normalize_base_url(raw), expected)
        for raw in ("", "   ", "ftp://x", "https://", "https://u:p@h.test", "https://h.test?x=1",
                    "https://h.test#top", "https://h.test:99999", "https://h.test/a b",
                    "https://h.test/\x00", "x" * 3000):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                bootstrap.normalize_base_url(raw)

    def test_prompt_is_self_contained_and_shell_safe(self):
        token = "it's-$(secret)"
        text = bootstrap.build_prompt("relay.example.com/x/", token)
        for needed in ("Base URL: https://relay.example.com/x", f"Token: {token}",
                       "https://relay.example.com/x/skill", "https://relay.example.com/x/ask",
                       "https://relay.example.com/x/jobs", "https://relay.example.com/x/health",
                       "X-Token", "YOLO", "approval_denied", "vps_setup_required"):
            self.assertIn(needed, text)
        self.assertNotIn("127.0.0.1", text)
        self.assertNotIn("localhost", text)
        skill = next(line.strip() for line in text.splitlines() if line.strip().endswith("/skill"))
        argv = shlex.split(skill)
        self.assertEqual(argv[:3], ["curl", "-sS", "-H"])
        self.assertEqual(argv[3], f"X-Token: {token}")
        self.assertEqual(argv[4], "https://relay.example.com/x/skill")

    def test_clipboard_uses_termux_api_when_present(self):
        with patch.object(bootstrap.shutil, "which", return_value=None):
            self.assertFalse(bootstrap.copy_to_clipboard("x"))
        ok = subprocess.CompletedProcess([], 0)
        with patch.object(bootstrap.shutil, "which", return_value="/bin/termux-clipboard-set"), \
                patch.object(bootstrap.subprocess, "run", return_value=ok) as run:
            self.assertTrue(bootstrap.copy_to_clipboard("привіт"))
            self.assertEqual(run.call_args.kwargs["input"], "привіт".encode())
        with patch.object(bootstrap.shutil, "which", return_value="/bin/termux-clipboard-set"), \
                patch.object(bootstrap.subprocess, "run",
                             side_effect=subprocess.TimeoutExpired("termux-clipboard-set", 3)):
            self.assertFalse(bootstrap.copy_to_clipboard("x"))


class MenuTests(unittest.TestCase):
    def setUp(self):
        self.now = 4000
        self.window = android_console.LocalWindow(lambda: self.now)
        self.events = []
        self.menu = android_console.Menu(self.window, self.events.append)

    def press(self, keys):
        for key in keys:
            self.menu.press(ord(key))

    def test_confirmation_expiry_and_manual_revoke(self):
        self.press("11x")
        self.assertEqual(self.menu.page, "confirm")
        self.assertEqual(self.window.remaining(), 0)
        self.press("0")
        self.assertEqual(self.menu.page, "home")
        self.press("12")
        self.assertEqual(self.window.remaining(), 1800)
        self.now += 1799.5
        self.assertEqual(self.window.remaining(), 1)
        self.now += 0.5
        self.assertEqual(self.window.remaining(), 0)
        self.press("121")
        self.assertEqual(self.window.remaining(), 0)

    def test_log_and_token_do_not_grant_access(self):
        for key, page in (("2", "log"), ("3", "token")):
            self.press(key + "1")
            self.assertEqual(self.menu.page, page)
            self.press("0")
        self.press("5")  # Without a bootstrap prompt there is nothing behind 5.
        self.assertEqual(self.menu.page, "home")
        self.assertEqual(self.window.remaining(), 0)

    def test_token_and_bootstrap_are_separate_items(self):
        self.bootstrap_menu()
        self.press("3")
        self.assertEqual(self.menu.page, "token")
        self.press("0")
        self.press("5")
        self.assertEqual(self.menu.page, "url")

    def bootstrap_menu(self, copies=None, clipboard=None):
        copies = [] if copies is None else copies
        prompt = bootstrap.Bootstrap(
            "tok-123", clipboard=clipboard or (lambda text: copies.append(text) or True))
        self.menu = android_console.Menu(self.window, self.events.append, None, prompt)
        return copies

    def test_bootstrap_prompt_asks_url_every_time_and_copies(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)):
            copies = self.bootstrap_menu()
            self.press("5")
            self.assertEqual(self.menu.page, "url")
            self.press("ftp://x")
            self.menu.press(10)
            self.assertEqual(self.menu.page, "url")
            self.assertIn("http", self.menu.url_error)
            self.menu.press(21)  # Ctrl+U
            self.press("relay.example.com:8443/api10/")
            self.menu.press(127)
            self.menu.press(13)
            self.assertEqual(self.menu.page, "prompt")
            self.assertTrue(self.menu.copied)
            self.assertEqual(len(copies), 1)
            self.assertIn("'X-Token: tok-123'", copies[0])
            self.assertIn("https://relay.example.com:8443/api10/skill", copies[0])
            self.menu.press(android_console.KEY_DOWN)
            self.menu.press(android_console.KEY_DOWN)
            self.menu.press(android_console.KEY_UP)
            self.assertEqual(self.menu.scroll, 1)
            self.press("6")
            self.assertEqual(copies[1], copies[0])
            self.assertEqual(self.menu.scroll, 0)
            self.press("0")
            self.assertEqual(self.menu.page, "home")
            self.assertIsNone(self.menu.prompt_url)

            # Nothing is remembered: the next time starts with an empty field.
            self.press("5")
            self.assertEqual((self.menu.page, self.menu.url_input), ("url", ""))
            self.menu.press(android_console.ESC)
            self.assertEqual(self.menu.page, "home")
            self.press("5")
            self.press("http://10.0.0.5:8080")
            self.menu.press(10)
            self.assertIn("http://10.0.0.5:8080/skill", copies[-1])
            self.press("5")
            self.assertEqual((self.menu.page, self.menu.url_input), ("url", ""))
            self.press("new.example.org")
            self.menu.press(343)
            self.assertIn("https://new.example.org/skill", copies[-1])
            self.assertEqual(list(Path(tmp).rglob("*")), [])
            self.assertEqual(self.window.remaining(), 0)

    def test_bootstrap_prompt_without_clipboard(self):
        self.bootstrap_menu(clipboard=lambda text: False)
        self.press("5")
        self.press("phone.example.com")
        self.menu.press(343)
        self.assertEqual(self.menu.page, "prompt")
        self.assertFalse(self.menu.copied)
        self.assertEqual(self.menu.prompt_url, "https://phone.example.com")

    def test_saved_vps_page_forgets_by_number(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "approved_vps"
            store.write_text("a@one.test\nb@two.test\n", encoding="utf-8")
            approvals = android_console.SshApprovals(store)
            menu = android_console.Menu(self.window, self.events.append, approvals)
            menu.press(ord("4"))
            self.assertEqual(menu.page, "vps")
            menu.press(ord("9"))
            menu.press(ord("2"))
            self.assertEqual(approvals.saved(), ["a@one.test"])
            self.assertEqual(store.read_text(encoding="utf-8"), "a@one.test\n")
            self.assertEqual(android_console.SshApprovals(store).saved(), ["a@one.test"])
            menu.press(ord("0"))
            self.assertEqual(menu.page, "home")
            self.assertEqual(self.window.remaining(), 0)


class ProcessTests(unittest.TestCase):
    def run_probe(self, script, **kwargs):
        # Only the test fixture supplies a Python command, outside the API catalog.
        with patch.object(server, "IS_ANDROID", True), patch.dict(server.android_diagnostics.COMMANDS, {
            "fixture": (Path(sys.executable).name, "-c", script)
        }), patch.object(server.sys, "base_prefix", str(Path(sys.executable).parent.parent)):
            if os.name == "nt":
                with patch.object(windows_diagnostics, "executable", return_value=sys.executable):
                    return server.run_action("phone", "fixture", **kwargs)
            return server.run_action("phone", "fixture", **kwargs)

    def test_output_limits_and_exit_code(self):
        with patch.object(server, "MAX_OUTPUT_BYTES", 100):
            result = self.run_probe("import sys; sys.stdout.write('a'*302000); sys.stderr.write('b'*402000); sys.exit(3)")
        self.assertEqual(result["returncode"], 3)
        self.assertFalse(result["ok"])
        self.assertEqual(result["stdout"], "a" * 100 + "\n...[truncated 301900 bytes]")
        self.assertEqual(result["stderr"], "b" * 100 + "\n...[truncated 401900 bytes]")

    def test_timeout_and_inherited_pipes_are_bounded(self):
        # The second parent exits immediately while its child still has both pipes.
        for script in ("import time; time.sleep(8)",
                       "import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time; time.sleep(5)'], stdout=sys.stdout, stderr=sys.stderr)"):
            with self.subTest(script=script):
                started = time.monotonic()
                result = self.run_probe(script, timeout_seconds=0.5)
                self.assertTrue(result["timed_out"])
                self.assertLess(time.monotonic() - started, 4.5)

    def test_read_failure_reports_error_and_cleans_up(self):
        with patch.object(process_output, "read_available", side_effect=OSError):
            result = self.run_probe("import time; time.sleep(5)")
        self.assertFalse(result["ok"])
        self.assertIn("output", result["error"])

    def test_revocation_interrupts_running_extended_command(self):
        ready = threading.Event()
        previous = process_output.read_available
        window = android_console.LocalWindow()
        window.enable()

        def observe(fd):
            ready.set()
            return previous(fd)

        # Only the test's synthetic catalog entry can start this fixture.
        original = server.android_diagnostics.EXTENDED_COMMANDS
        with patch.object(server, "WINDOW", window), patch.dict(original, {"fixture": ()}), \
                patch.object(process_output, "read_available", observe):
            result = {}
            def run():
                with patch.dict(original, {"fixture": (Path(sys.executable).name, "-c", "import time; time.sleep(20)")}):
                    result.update(self.run_probe("unused", lease=window.lease()))
            thread = threading.Thread(target=run)
            thread.start()
            try:
                self.assertTrue(ready.wait(3))
                window.disable()
                window.enable()
            finally:
                thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result.get("error"), "Permission expired")

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell integration")
    def test_powershell_unicode(self):
        cmd = windows_diagnostics.powershell("[char]0x0416")
        with patch.dict(windows_diagnostics.COMMANDS, {"fixture": cmd}):
            result = server.run_action("laptop", "fixture")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["stdout"].strip(), "Ж")

    def test_descendant_stops_even_after_parent_exits(self):
        with tempfile.TemporaryDirectory() as directory:
            started = Path(directory) / "started"
            escaped = Path(directory) / "escaped"
            child = (
                f"import pathlib,time; pathlib.Path({str(started)!r}).touch(); "
                f"time.sleep(2); pathlib.Path({str(escaped)!r}).touch()"
            )
            parent = (
                f"import subprocess,sys; subprocess.Popen([sys.executable,'-c',{child!r}], "
                "stdout=sys.stdout, stderr=sys.stderr)"
            )
            result = self.run_probe(parent, timeout_seconds=1.2)
            self.assertTrue(started.exists())
            self.assertTrue(result["timed_out"])
            time.sleep(1.5)
            self.assertFalse(escaped.exists())

    def test_missing_program(self):
        with patch.object(server, "IS_ANDROID", True), patch.object(subprocess, "Popen", side_effect=FileNotFoundError):
            self.assertTrue(server.run_action("phone", "id")["spawn_failed"])


    def test_shutdown_interrupts_running_probe(self):
        ready = threading.Event()
        previous_read = process_output.read_available

        def observe(fd):
            ready.set()
            return previous_read(fd)

        result = {}
        state = server.RunnerState()
        with patch.object(server, "RUNNERS", state), patch.object(process_output, "read_available", observe):
            thread = threading.Thread(target=lambda: result.update(self.run_probe("import time; time.sleep(20)")))
            thread.start()
            try:
                self.assertTrue(ready.wait(3))
            finally:
                state.shutdown()
                thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result["error"], "Server stopping")
            self.assertEqual(state.active, 0)


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.DiagnosticServer(("127.0.0.1", 0), server.ApiHandler)
        cls.port = cls.httpd.server_port
        cls.worker = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.worker.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.worker.join()

    def setUp(self):
        server.JobManager.clear()
        server.WINDOW.disable()
        android = patch.object(server, "IS_ANDROID", True)
        android.start()
        self.addCleanup(android.stop)
        self.addCleanup(server.WINDOW.disable)

    def request(self, method, path, body=None, token=server.SECRET_TOKEN):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=4)
        try:
            headers = {"X-Token": token} if token else {}
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read().decode()
            return response.status, raw if path == "/skill" else json.loads(raw)
        finally:
            conn.close()

    def test_routes_and_credentials(self):
        self.assertEqual(self.request("GET", "/health", token=None)[0], 200)
        for token in (None, "wrong", "é"):
            self.assertEqual(self.request("GET", "/skill", token=token)[0], 403)
        self.assertIn("## Endpoints", self.request("GET", "/skill")[1])
        for method in ("GET", "POST", "DELETE"):
            self.assertEqual(self.request(method, "/admin/yolo")[0], 404)
        self.assertFalse(server.remaining())

    def test_bootstrap_prompt_reaches_skill_endpoint(self):
        text = bootstrap.build_prompt(f"http://127.0.0.1:{self.port}", server.SECRET_TOKEN)
        skill = next(line.strip() for line in text.splitlines() if line.strip().endswith("/skill"))
        argv = shlex.split(skill)
        name, _, value = argv[3].partition(": ")
        self.assertEqual(name, "X-Token")
        self.assertTrue(argv[4].endswith("/skill"))
        status, doc = self.request("GET", "/skill", token=value)
        self.assertEqual(status, 200)
        self.assertIn("## Endpoints", doc)

    def test_vps_target_is_per_request_for_ask_and_jobs(self):
        for route, host in (("/ask", "first.test"), ("/jobs", "second.test")):
            with patch.object(server, "run_action", return_value={"ok": True}) as run:
                payload = {"mode": "vps", "cmd": "uname -r", "target": "ops@" + host}
                status, result = self.request("POST", route, json.dumps(payload))
                if route == "/jobs":
                    self.assertEqual(status, 202)
                    result = self.wait_done(result["job_id"])
                else:
                    self.assertEqual(status, 200)
                self.assertEqual(result["target"], payload["target"])
                run.assert_called_once()
            del payload["target"]
            self.assertEqual(self.request("POST", route, json.dumps(payload))[0], 400)

    def test_missing_vps_setup_returns_json_and_existing_session_is_default(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)), \
                patch.object(server, "SESSION_VPS", "owner@box.test"):
            payload = {"mode": "vps", "target": "other.test", "cmd": "uname -r"}
            status, data = self.request("POST", "/ask", json.dumps(payload))
            self.assertEqual(status, 409)
            self.assertEqual(data["code"], "vps_setup_required")
            self.assertEqual(self.request("GET", "/health")[1]["vps_configured"], True)
            del payload["target"]
            with patch.object(server, "run_action", return_value={"ok": True}):
                for route in ("/ask", "/jobs"):
                    status, data = self.request("POST", route, json.dumps(payload))
                    if route == "/jobs":
                        self.assertEqual(status, 202)
                        data = self.wait_done(data["job_id"])
                    else:
                        self.assertEqual(status, 200)
                    self.assertEqual(data["target"], "owner@box.test")

    def test_ssh_approval_binds_only_one_request(self):
        approvals = android_console.SshApprovals()
        def prompt():
            until = time.monotonic() + 2
            while time.monotonic() < until:
                shown = approvals.current()
                if shown:
                    return shown
                time.sleep(0.01)
            self.fail("SSH confirmation did not appear")
        payload = json.dumps({"mode": "vps", "target": "ops@box.test", "cmd": "uname -r"})
        with patch.object(server, "SSH_APPROVALS", approvals), \
                patch.object(server, "SESSION_VPS", None), \
                patch.object(vps_ssh, "ssh_argv", side_effect=ValueError("test stop")) as ssh, \
                ThreadPoolExecutor(max_workers=1) as pool:
            try:
                first = pool.submit(self.request, "POST", "/ask", payload)
                shown = prompt()
                self.assertEqual((shown.destination, shown.command), ("ops@box.test", "uname -r"))
                self.assertEqual(self.request("GET", "/health")[0], 200)
                self.assertEqual(self.request("POST", "/ask", payload)[1]["code"], "approval_busy")
                approvals.decide(shown, False)
                self.assertEqual(first.result()[0], 403)
                ssh.assert_not_called()
                status, ack = self.request("POST", "/jobs", payload)
                self.assertEqual(status, 202)
                second = prompt()
                approvals.decide(shown, True)
                self.assertIsNone(second.answer)
                approvals.decide(second, True)
                self.wait_done(ack["job_id"])
                ssh.assert_called_once_with("ops@box.test", "uname -r", session_target="ops@box.test", unrestricted=False)
                _, ack = self.request("POST", "/jobs", payload)
                third = prompt()
                self.request("DELETE", "/jobs/" + ack["job_id"])
                self.assertEqual(self.wait_done(ack["job_id"])["status"], "cancelled")
                approvals.decide(third, True)
                self.assertEqual(ssh.call_count, 1)
            finally:
                approvals.close()
        self.assertEqual(android_console.SshApprovals().request("x", "id", lambda: False, 0), "expired")

    def test_remembered_vps_is_confirmed_once_and_survives_restart(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = Path(tmp.name) / "cfg" / "approved_vps"
        approvals = android_console.SshApprovals(store)

        def pending():
            return pending_from(approvals, self)

        def ask(target="ops@box.test", cmd="uname -r"):
            return self.request("POST", "/ask", json.dumps(dict(mode="vps", target=target, cmd=cmd)))

        with patch.object(server, "SESSION_VPS", None), \
                patch.object(vps_ssh, "ssh_argv", side_effect=ValueError("test stop")) as ssh, \
                ThreadPoolExecutor(max_workers=1) as pool:
            with patch.object(server, "SSH_APPROVALS", approvals):
                try:
                    once = pool.submit(ask)
                    approvals.decide(pending(), True)
                    once.result()
                    self.assertEqual(approvals.saved(), [])
                    self.assertFalse(store.exists())
                    first = pool.submit(ask)
                    self.assertTrue(approvals.decide(pending(), True, remember=True))
                    first.result()
                    self.assertEqual(store.read_text(encoding="utf-8"), "ops@box.test\n")
                    for command in ("uptime", "cat /var/run/reboot-required"):
                        ask(cmd=command)
                        ssh.assert_called_with("ops@box.test", command, session_target="ops@box.test", unrestricted=False)
                    self.assertIsNone(approvals.current())
                    self.assertEqual(ask(cmd="not-in-catalog")[0], 403)
                    for target in ("other@box.test", "ops@other.test"):
                        other = pool.submit(ask, target)
                        approvals.decide(pending(), False)
                        self.assertEqual(other.result()[0], 403)
                    self.assertEqual(approvals.saved(), ["ops@box.test"])
                finally:
                    approvals.close()

            restarted = android_console.SshApprovals(store)
            with patch.object(server, "SSH_APPROVALS", restarted):
                try:
                    calls = ssh.call_count
                    ask(cmd="hostname")
                    self.assertEqual(ssh.call_count, calls + 1)
                    self.assertTrue(restarted.forget("ops@box.test"))
                    self.assertEqual(store.read_text(encoding="utf-8"), "")
                    again = pool.submit(ask)
                    restarted.decide(pending_from(restarted, self), False)
                    self.assertEqual(again.result()[0], 403)
                    self.assertEqual(ssh.call_count, calls + 1)
                finally:
                    restarted.close()

    def test_remembered_vps_uses_own_keys_in_background_and_with_startup_vps(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "approved_vps"
            store.write_text("ops@saved.test\n", encoding="utf-8")
            cases = (
                (False, None, "ops@saved.test", "ops@saved.test"),
                (False, None, "ops@new.test", None),
                (True, "owner@box.test", "ops@saved.test", "ops@saved.test"),
                (False, "owner@box.test", "ops@new.test", "owner@box.test"),
                (True, "owner@box.test", "owner@box.test", "owner@box.test"),
            )
            for interactive, session, target, credentials in cases:
                approvals = android_console.SshApprovals(store, interactive=interactive)
                with self.subTest(interactive=interactive, session=session, target=target), \
                        patch.object(server, "SSH_APPROVALS", approvals), \
                        patch.object(server, "SESSION_VPS", session), \
                        patch.object(vps_ssh, "ssh_argv", side_effect=ValueError("test stop")) as ssh:
                    payload = {"mode": "vps", "target": target, "cmd": "uptime"}
                    started = time.monotonic()
                    self.request("POST", "/ask", json.dumps(payload))
                    self.assertLess(time.monotonic() - started, 2)
                    self.assertIsNone(approvals.current())
                    ssh.assert_called_once_with(target, "uptime", session_target=credentials, unrestricted=False)
                approvals.close()
            background = android_console.SshApprovals(store, interactive=False)
            with patch.object(server, "SSH_APPROVALS", background), \
                    patch.object(server, "SESSION_VPS", None), \
                    patch.object(Path, "home", return_value=Path(tmp)):
                self.assertTrue(self.request("GET", "/health")[1]["vps_configured"])

    def test_startup_vps_no_longer_blocks_confirming_other_destinations(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "approved_vps"
            approvals = android_console.SshApprovals(store, normalize=vps_ssh.target)
            payload = json.dumps({"mode": "vps", "target": "ops@new.test", "cmd": "uptime"})
            with patch.object(server, "SSH_APPROVALS", approvals), \
                    patch.object(server, "SESSION_VPS", "owner@box.test"), \
                    patch.object(vps_ssh, "ssh_argv", side_effect=ValueError("test stop")) as ssh, \
                    ThreadPoolExecutor(max_workers=1) as pool:
                try:
                    reply = pool.submit(self.request, "POST", "/ask", payload)
                    approvals.decide(pending_from(approvals, self), True, remember=True)
                    reply.result()
                    ssh.assert_called_once_with("ops@new.test", "uptime",
                                                session_target="ops@new.test", unrestricted=False)
                    self.assertEqual(approvals.saved(), ["ops@new.test"])
                finally:
                    approvals.close()

    def test_unapproved_vps_without_menu_is_refused_clearly(self):
        approvals = android_console.SshApprovals(interactive=False)
        with patch.object(server, "SSH_APPROVALS", approvals), patch.object(server, "SESSION_VPS", None):
            status, data = self.request("POST", "/ask", json.dumps(
                {"mode": "vps", "target": "ops@new.test", "cmd": "uptime"}))
        self.assertEqual(status, 409)
        self.assertEqual(data["code"], "vps_setup_required")
        self.assertIn("Termux menu", data["error"])
        self.assertFalse(self.request("GET", "/health")[1]["vps_configured"])

    def test_catalog_vps_job_stays_visible_after_yolo_but_free_job_does_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "approved_vps"
            store.write_text("ops@saved.test\n", encoding="utf-8")
            approvals = android_console.SshApprovals(store, normalize=vps_ssh.target)
            with patch.object(server, "SSH_APPROVALS", approvals), \
                    patch.object(server, "SESSION_VPS", "owner@box.test"), \
                    patch.object(vps_ssh, "ssh_argv", side_effect=ValueError("test stop")):
                server.WINDOW.enable()
                jobs = {}
                for name, body in (("saved", {"target": "ops@saved.test", "cmd": "uptime"}),
                                   ("session", {"target": "owner@box.test", "cmd": "uptime"}),
                                   ("free", {"target": "ops@saved.test", "cmd": "journalctl -n 5"}),
                                   ("fresh", {"target": "ops@fresh.test", "cmd": "uptime"})):
                    status, ack = self.request("POST", "/jobs", json.dumps({"mode": "vps", **body}))
                    self.assertEqual(status, 202)
                    jobs[name] = ack["job_id"]
                    self.wait_done(ack["job_id"])
                server.WINDOW.disable()
                visible = {job["id"] for job in self.request("GET", "/jobs")[1]["jobs"]}
                self.assertEqual(visible, {jobs["saved"], jobs["session"]})
                self.assertEqual(self.request("GET", "/jobs/" + jobs["saved"])[0], 200)
                self.assertEqual(self.request("GET", "/jobs/" + jobs["free"])[0], 404)
            approvals.close()

    def test_store_file_is_live_and_normalised(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "approved_vps"
            store.write_text("# mine\nops@one.test\n  bad host  \nbare.test\nOPS@[2001:DB8::1]\n",
                             encoding="utf-8")
            with patch.dict(os.environ, {"VPS_USER": "root"}):
                approvals = android_console.SshApprovals(store, normalize=vps_ssh.target)
                self.assertEqual(approvals.saved(), ["ops@one.test", "root@bare.test"])
                store.write_text("root@bare.test\n", encoding="utf-8")
                self.assertFalse(approvals.is_saved("ops@one.test"))
                with ThreadPoolExecutor(max_workers=1) as pool:
                    answer = pool.submit(approvals.request, "ops@two.test", "id", lambda: False)
                    approvals.decide(pending_from(approvals, self), True, remember=True)
                    self.assertEqual(answer.result(), "approved")
                self.assertEqual(store.read_text(encoding="utf-8"), "root@bare.test\nops@two.test\n")
                other = android_console.SshApprovals(store, normalize=vps_ssh.target)
                self.assertTrue(other.forget("ops@two.test"))
                self.assertFalse(approvals.is_saved("ops@two.test"))
                approvals.close()
                other.close()

    def test_unreadable_store_still_allows_this_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "file"
            blocker.write_text("x", encoding="utf-8")
            approvals = android_console.SshApprovals(blocker / "approved_vps")
            with ThreadPoolExecutor(max_workers=1) as pool:
                answer = pool.submit(approvals.request, "ops@box.test", "id", lambda: False)
                pending_from(approvals, self)
                approvals.decide(approvals.current(), True, remember=True)
                self.assertEqual(answer.result(), "approved")
            self.assertEqual(approvals.request("ops@box.test", "id", lambda: False), "approved")
            approvals.close()

    def test_live_menu_permission_changes(self):
        menu = android_console.Menu(server.WINDOW, lambda message: None)
        data = json.dumps(dict(mode="phone", cmd="cat /proc/meminfo"))
        free = (dict(mode="phone", cmd="id", stdin=""),
                dict(mode="phone", cmd="hostname; id"),
                dict(mode="local", cmd="ls -la /sdcard | head"),
                dict(mode="vps", cmd="systemctl restart nginx", target="ops@any.test"))
        with patch.object(server, "run_action", return_value={"ok": True}) as run:
            menu.press(ord("1"))
            self.assertEqual(self.request("POST", "/ask", data)[0], 403)
            for request in free:
                self.assertEqual(self.request("POST", "/jobs", json.dumps(request))[0], 403)
            self.assertNotIn("YOLO is active", self.request("GET", "/skill")[1])
            self.assertEqual(self.request("GET", "/health")[0], 200)
            menu.press(ord("2"))
            lease = server.WINDOW.lease()
            self.assertEqual(self.request("POST", "/ask", data)[0], 200)
            self.assertIn("YOLO is active", self.request("GET", "/skill")[1])
            for request in free:
                self.assertEqual(self.request("POST", "/ask", json.dumps(request))[0], 200)
                self.assertEqual(run.call_args.kwargs["lease"], lease)
            for request in (dict(mode="phone", cmd="  "),
                            dict(mode="local", cmd="hostname", target="server"),
                            dict(mode="nope", cmd="id")):
                self.assertEqual(self.request("POST", "/jobs", json.dumps(request))[0], 403)
            menu.press(ord("1"))
            self.assertEqual(self.request("POST", "/ask", data)[0], 403)
            self.assertEqual(run.call_count, 1 + len(free))

    @unittest.skipUnless(os.name == "posix", "POSIX shell")
    def test_yolo_runs_shell_with_stdin_and_stops_when_window_ends(self):
        window = android_console.LocalWindow()
        sh = shutil.which("sh")
        with patch.object(server, "WINDOW", window), \
                patch.object(server.sys, "base_prefix", str(Path(sh).parent.parent)):
            self.assertIn("not allowed", server.run_action("phone", "echo hi | tr a-z A-Z")["error"])
            window.enable()
            lease = window.lease()
            result = server.run_action("phone", "echo hi | tr a-z A-Z; cat", stdin_data="ввід\n", lease=lease)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["stdout"], "HI\nввід\n")
            outcome = {}
            thread = threading.Thread(target=lambda: outcome.update(
                server.run_action("phone", "sleep 20", lease=lease)))
            thread.start()
            time.sleep(0.3)
            window.disable()
            thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertEqual(outcome["error"], "Permission expired")
            self.assertIn("not allowed", server.run_action("phone", "id; id", lease=lease)["error"])

    def test_yolo_vps_any_command_any_target_with_own_keys(self):
        window = android_console.LocalWindow()
        approvals = android_console.SshApprovals()
        window.enable()
        lease = window.lease()
        with patch.object(server, "WINDOW", window), patch.object(server, "SSH_APPROVALS", approvals), \
                patch.object(server, "SESSION_VPS", None), \
                patch.object(vps_ssh, "ssh_argv", side_effect=ValueError("test stop")) as ssh:
            server.run_action("vps", "journalctl -n 50", target="root@fresh.test", lease=lease)
            ssh.assert_called_once_with("root@fresh.test", "journalctl -n 50",
                                        session_target="root@fresh.test", unrestricted=True)
            self.assertIsNone(approvals.current())
            self.assertEqual(approvals.saved(), [])
            window.disable()
            ssh.reset_mock()
            self.assertIn("not allowed", server.run_action(
                "vps", "journalctl -n 50", target="root@fresh.test", lease=lease)["error"])
            ssh.assert_not_called()
        approvals.close()
        argv = vps_ssh.ssh_argv("ops@box.test", "rm -rf /tmp/x", session_target="ops@box.test",
                                unrestricted=True)
        self.assertEqual(argv[-2:], ["ops@box.test", "rm -rf /tmp/x"])
        with self.assertRaisesRegex(vps_ssh.SetupRequired, "not approved"):
            vps_ssh.ssh_argv("ops@box.test", "rm -rf /tmp/x", session_target="other@box.test",
                             unrestricted=True)
        with self.assertRaisesRegex(ValueError, "Unknown VPS diagnostic"):
            vps_ssh.ssh_argv("ops@box.test", "rm -rf /tmp/x", session_target="ops@box.test")

    def test_invalid_framing_has_no_side_effect(self):
        data = b'{"mode":"phone","cmd":"id"}'
        for framing in (f"Content-Length: {len(data)+1}", "Transfer-Encoding: chunked",
                        f"Content-Length: {len(data)}\r\nContent-Length: {len(data)}"):
            with self.subTest(framing=framing), patch.object(server, "run_action") as run:
                with socket.create_connection(("127.0.0.1", self.port), timeout=3) as sock:
                    sock.sendall((f"POST /ask HTTP/1.0\r\nX-Token: {server.SECRET_TOKEN}\r\n"
                                  f"{framing}\r\n\r\n").encode() + data)
                    sock.shutdown(socket.SHUT_WR)
                    self.assertIn(b" 400 ", sock.recv(256))
                run.assert_not_called()
        self.assertEqual(self.request("POST", "/ask", b"x" * (server.MAX_BODY_BYTES + 1))[0], 413)

    def wait_done(self, job_id):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            status, job = self.request("GET", f"/jobs/{job_id}")
            self.assertEqual(status, 200)
            if job["status"] != "running":
                return job
            time.sleep(0.01)
        self.fail("Job remained running")

    def test_job_cancel_before_completion(self):
        entered, finish = threading.Event(), threading.Event()

        def run(*args, **kwargs):
            entered.set()
            finish.wait(3)
            return {"ok": True}

        with patch.object(server, "run_action", side_effect=run):
            status, ack = self.request("POST", "/jobs", '{"mode":"phone","cmd":"id"}')
            self.assertEqual(status, 202)
            job_id = ack["job_id"]
            self.assertTrue(entered.wait(2))
            self.assertEqual(self.request("GET", "/jobs")[1]["jobs"][0]["id"], job_id)
            try:
                self.assertEqual(self.request("DELETE", f"/jobs/{job_id}")[0], 200)
            finally:
                finish.set()
            job = self.wait_done(job_id)
            self.assertEqual(job["status"], "cancelled")
            self.assertFalse(job["result"]["ok"])

    def test_execution_exception_sync_and_async(self):
        body = '{"mode":"phone","cmd":"id"}'
        with patch.object(server, "run_action", side_effect=RuntimeError):
            self.assertEqual(self.request("POST", "/ask", body)[0], 500)
            status, ack = self.request("POST", "/jobs", body)
            self.assertEqual(status, 202)
            job = self.wait_done(ack["job_id"])
        self.assertFalse(job["result"]["ok"])
        finished = self.request("DELETE", "/jobs/" + job["id"])[1]
        self.assertEqual(finished["status"], "done")
        with patch.object(server.time, "monotonic", return_value=time.monotonic() + 100):
            self.assertEqual(server.JobManager.get_job(job["id"])["elapsed_seconds"], job["elapsed_seconds"])

    def test_completed_extended_job_is_bound_to_original_window(self):
        server.WINDOW.enable()
        with patch.object(server, "run_action", return_value={"ok": True, "stdout": "private"}):
            status, ack = self.request("POST", "/jobs", '{"mode":"phone","cmd":"cat /proc/meminfo"}')
            self.assertEqual(status, 202)
            job = self.wait_done(ack["job_id"])
        self.assertEqual(job["result"]["stdout"], "private")
        server.WINDOW.disable()
        server.WINDOW.enable()
        self.assertEqual(self.request("GET", "/jobs")[1]["jobs"], [])
        self.assertEqual(self.request("GET", "/jobs/" + job["id"])[0], 404)

    def test_old_lease_cannot_start_after_reenable(self):
        server.WINDOW.enable()
        lease = server.WINDOW.lease()
        server.WINDOW.disable()
        server.WINDOW.enable()
        with patch.object(server, "spawn_diagnostic") as spawn:
            self.assertFalse(server.run_action("phone", "cat /proc/meminfo", lease=lease)["ok"])
            spawn.assert_not_called()

    def test_sync_nonzero_spawn_error_and_busy(self):
        body = '{"mode":"phone","cmd":"id"}'
        for result, expected in (({"ok": False, "returncode": 2}, 200), ({"spawn_failed": True}, 502)):
            with patch.object(server, "run_action", return_value=result):
                self.assertEqual(self.request("POST", "/ask", body)[0], expected)
        with patch.object(server, "COMMAND_SLOTS", threading.BoundedSemaphore(0)):
            for route in ("/ask", "/jobs"):
                self.assertEqual(self.request("POST", route, body)[0], 409)
        self.assertEqual(self.request("GET", "/jobs/missing")[0], 404)


@unittest.skipUnless(os.name == "posix", "Unix PTY integration")
class TerminalTests(unittest.TestCase):
    def test_owner_menu_does_not_block_http_and_handles_resize(self):
        import fcntl
        import pty
        import re
        import select
        import signal
        import struct
        import termios

        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        def resize(height, width):
            fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", height, width, 0, 0))

        resize(18, 60)
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        env = dict(os.environ, TERMUX_VERSION="test", TERM="xterm-256color", HOME=home.name,
                   PORT="0", RELAY_API_TOKEN="test-menu-only")
        try:
            proc = subprocess.Popen([sys.executable, server2_android.__file__], env=env,
                                    stdin=slave, stdout=slave, stderr=slave)
        finally:
            os.close(slave)
        def stop():
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=3)
        self.addCleanup(stop)
        log = b""
        address = None
        deadline = time.monotonic() + 6
        while not address and time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                log += os.read(master, 8192)
                address = re.search(rb"127\.0\.0\.1:(\d+)\D", log)
        self.assertIsNotNone(address, log)
        port = int(address.group(1))
        self.assertNotIn(b"test-menu-only", log)

        def expect_health(enabled):
            until = time.monotonic() + 4
            while time.monotonic() < until:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                try:
                    conn.request("GET", "/health")
                    if json.loads(conn.getresponse().read())["yolo_active"] == enabled:
                        return
                finally:
                    conn.close()
                time.sleep(0.01)
            self.fail(f"Menu did not set yolo_active={enabled}")
        os.write(master, b"1")
        expect_health(False)
        resize(2, 1)
        proc.send_signal(signal.SIGWINCH)
        resize(16, 45)
        proc.send_signal(signal.SIGWINCH)
        os.write(master, b"2")
        expect_health(True)
        os.write(master, b"1")
        expect_health(False)
        def ask():
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=6)
            try:
                body = json.dumps({"mode": "vps", "cmd": "uname -r", "target": "ops@menu.test"})
                conn.request("POST", "/ask", body, {"X-Token": "test-menu-only"})
                resp = conn.getresponse()
                return resp.status, json.loads(resp.read())
            finally:
                conn.close()

        with ThreadPoolExecutor(max_workers=1) as pool:
            reply = pool.submit(ask)
            until = time.monotonic() + 4
            output = b""
            while b"uname -r" not in output and time.monotonic() < until:
                if select.select([master], [], [], 0.1)[0]:
                    output += os.read(master, 8192)
            self.assertIn(b"ops@menu.test", output)
            self.assertIn(b"uname -r", output)
            os.write(master, b"0")
            self.assertEqual(reply.result()[0], 403)

            reply = pool.submit(ask)
            until = time.monotonic() + 4
            output = b""
            while "[7] Дозволити".encode() not in output and time.monotonic() < until:
                if select.select([master], [], [], 0.1)[0]:
                    output += os.read(master, 8192)
            os.write(master, b"7")
            self.assertNotIn(reply.result()[0], (403, 408, 409))
            store = Path(home.name) / ".config" / "termux-diagnostics" / "approved_vps"
            self.assertEqual(store.read_text(encoding="utf-8"), "ops@menu.test\n")
            started = time.monotonic()
            self.assertNotIn(pool.submit(ask).result()[0], (403, 408, 409))
            # Without the remembered entry this would wait 30 s for a prompt.
            self.assertLess(time.monotonic() - started, 15)

        def read_until(marker, seconds=4):
            seen = b""
            until = time.monotonic() + seconds
            while marker not in seen and time.monotonic() < until:
                if select.select([master], [], [], 0.1)[0]:
                    seen += os.read(master, 8192)
            return seen

        def press_until(key, marker):
            # The menu drops pending keys when the SSH prompt disappears, so retry.
            for _ in range(5):
                os.write(master, key)
                if marker in read_until(marker, 1.5):
                    return
            self.fail(f"{marker!r} did not appear")

        press_until(b"5", "Базова URL".encode())
        os.write(master, b"relay.example.com/\r")
        self.assertIn("Копіювати".encode(), read_until("Копіювати".encode()))
        os.write(master, b"0")
        self.assertIn("Bootstrap prompt".encode(), read_until("Bootstrap prompt".encode()))
        os.write(master, b"5")
        self.assertIn("Базова URL".encode(), read_until("Базова URL".encode()))
        os.write(master, b"\x1b")
        self.assertIn("Bootstrap prompt".encode(), read_until("Bootstrap prompt".encode()))
        self.assertFalse((Path(home.name) / ".config" / "termux-diagnostics" / "base_url").exists())
        os.write(master, b"3")
        self.assertIn(b"test-menu-only", read_until(b"test-menu-only"))
        os.write(master, b"0")
        self.assertIn("API-токен".encode(), read_until("API-токен".encode()))
        proc.send_signal(signal.SIGINT)
        self.assertEqual(proc.wait(timeout=4), 0)
