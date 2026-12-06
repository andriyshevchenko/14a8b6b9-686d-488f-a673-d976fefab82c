import base64
import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import server2


class DotEnvTests(unittest.TestCase):
    def test_load_dotenv_sets_missing_vars_without_overwriting_existing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            env_file = os.path.join(tmpdir, ".env")
            with open(env_file, "w", encoding="utf-8") as fh:
                fh.write('# comment\nTEST_SERVER2_A="hello"\nTEST_SERVER2_B=world\nINVALID_LINE\n')

            with patch.dict(os.environ, {"TEST_SERVER2_B": "preset"}, clear=False):
                os.environ.pop("TEST_SERVER2_A", None)
                server2._load_dotenv(env_file)
                self.assertEqual(os.environ.get("TEST_SERVER2_A"), "hello")
                self.assertEqual(os.environ.get("TEST_SERVER2_B"), "preset")
                os.environ.pop("TEST_SERVER2_A", None)


class PayloadAndArgvTests(unittest.TestCase):
    def test_parses_mode_and_raw_command(self):
        req = server2.parse_command_payload(b'{"mode":"vps","cmd":"df -h"}')
        self.assertEqual(req.mode, "vps")
        self.assertEqual(req.cmd, "df -h")
        self.assertIsNone(req.target)
        self.assertIsNone(req.stdin)

    def test_parses_optional_target_stdin_and_timeout(self):
        req = server2.parse_command_payload(
            b'{"mode":"vps","target":"ubuntu@10.0.0.5","cmd":"bash -s","stdin":"echo hi","timeout":120}',
            allow_timeout=True,
        )
        self.assertEqual(req.target, "ubuntu@10.0.0.5")
        self.assertEqual(req.stdin, "echo hi")
        self.assertEqual(req.timeout, 120.0)

    def test_rejects_invalid_timeout_values(self):
        for bad_timeout in (0, -5, 99999, "10", True):
            body = json.dumps({"mode": "phone", "cmd": "hostname", "timeout": bad_timeout}).encode()
            with self.subTest(timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    server2.parse_command_payload(body, allow_timeout=True)

    def test_rejects_invalid_json_encoding_or_schema(self):
        for bad_raw in (
            b"\xff\xfe",
            b'{"mode": "vps"',
            b'["list_not_dict"]',
            b'{"mode":"phone","command":"hostname"}',
            b'{"mode":"phone","cmd":["hostname"]}',
            b'{"mode":"phone","cmd":"hostname","stdin":123}',
            b'{"mode":"phone","cmd":"hostname","target":123}',
            b'{"mode":"vps","cmd":"hostname","timeout":60}',
        ):
            with self.subTest(raw=bad_raw):
                with self.assertRaises(ValueError):
                    server2.parse_command_payload(bad_raw, allow_timeout=False)

    def test_ssh_argv_uses_short_control_path_on_posix(self):
        with patch("server2.os.name", "posix"):
            argv = server2.build_ssh_argv("df -h", "/usr/bin/ssh", "root@vps.example")
        self.assertEqual(argv[-1], "df -h")
        self.assertEqual(argv[-2], "root@vps.example")
        self.assertTrue(any(arg.endswith("mux-%C") for arg in argv))

    def test_local_argv_posix_vs_windows(self):
        with patch("server2.os.name", "posix"):
            argv_posix = server2.build_local_argv("termux-battery-status", "/bin/sh")
            self.assertEqual(argv_posix, ["/bin/sh", "-c", "termux-battery-status"])

        with patch("server2.os.name", "nt"):
            command = 'Get-Process | Where-Object { $_.Name -eq "python" }'
            argv_win = server2.build_local_argv(command, "powershell.exe")
            self.assertEqual(argv_win[-2], "-EncodedCommand")
            decoded = base64.b64decode(argv_win[-1]).decode("utf-16le")
            self.assertIn(command, decoded)


class CopilotRulesAndAccessTests(unittest.TestCase):
    def setUp(self):
        server2.YoloState.disable()

    def tearDown(self):
        server2.YoloState.disable()

    def test_phone_and_termux_commands_allowed(self):
        token = server2.SECRET_TOKEN
        self.assertTrue(server2.AccessPolicy.has_access(token, ("phone", "termux-battery-status")))
        self.assertTrue(server2.AccessPolicy.has_access(token, ("local", "uname -a")))
        self.assertTrue(server2.AccessPolicy.has_access(token, ("laptop", "  hostname  ")))
        self.assertTrue(
            server2.AccessPolicy.has_access(token, ("vps", "cat /var/run/reboot-required"))
        )
        self.assertFalse(server2.AccessPolicy.has_access(token, ("phone", "")))
        self.assertFalse(server2.AccessPolicy.has_access(token, ("phone", "rm -rf /")))

    def test_wildcard_literal_brackets_and_block_chaining(self):
        token = server2.SECRET_TOKEN
        self.assertTrue(server2.AccessPolicy.has_access(token, ("vps", "df -h")))
        with patch.object(server2.AccessPolicy, "COMMAND_RULES", {"echo [a-z]*": True}):
            self.assertTrue(server2.AccessPolicy.has_access(token, ("vps", "echo [a-z]123")))
            self.assertFalse(server2.AccessPolicy.has_access(token, ("vps", "echo b123")))

        for injected in (
            "df -h && whoami",
            "df -h; id",
            "df -h | grep sda",
            "df -h > /tmp/out",
            "df $(whoami)",
            "df -h\nwhoami",
            "df -h\r\nwhoami",
        ):
            with self.subTest(cmd=injected):
                self.assertFalse(server2.AccessPolicy.has_access(token, ("vps", injected)))

    def test_stdin_blocked_without_yolo(self):
        token = server2.SECRET_TOKEN
        self.assertFalse(
            server2.AccessPolicy.has_access(token, ("vps", "hostname"), has_stdin=True)
        )
        server2.YoloState.enable(1800)
        self.assertTrue(
            server2.AccessPolicy.has_access(token, ("vps", "bash -s"), has_stdin=True)
        )

    def test_target_resolution_and_yolo_override(self):
        with patch.dict(os.environ, {"VPS_HOST": "10.0.0.1", "VPS_USER": "admin"}):
            self.assertEqual(server2.resolve_ssh_target(), "admin@10.0.0.1")
            with self.assertRaises(PermissionError):
                server2.resolve_ssh_target("root@192.168.1.99")
            with self.assertRaises(ValueError):
                server2.resolve_ssh_target("bad..host")

            server2.YoloState.enable(1800)
            self.assertEqual(
                server2.resolve_ssh_target("ubuntu@192.168.1.99"),
                "ubuntu@192.168.1.99",
            )


class RunActionExecutionTests(unittest.TestCase):
    def setUp(self):
        server2.YoloState.disable()

    def tearDown(self):
        server2.YoloState.disable()

    def test_run_action_rejects_disallowed_command(self):
        res = server2.run_action("phone", "whoami /all")
        self.assertFalse(res["ok"])
        self.assertTrue(res.get("spawn_failed"))

    def test_run_action_missing_executable_sets_spawn_failed(self):
        with patch("server2.shutil.which", return_value=None):
            res = server2.run_action("vps", "hostname", target="root@10.0.0.1")
            self.assertFalse(res["ok"])
            self.assertTrue(res.get("spawn_failed"))

    def test_run_action_success_and_output_truncation(self):
        huge_stdout = "A" * (server2.MAX_OUTPUT_CHARS + 500)
        fake_proc = MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate.return_value = (huge_stdout, "")

        with patch("server2.shutil.which", return_value="/usr/bin/ssh"), patch(
            "server2.subprocess.Popen", return_value=fake_proc
        ):
            res = server2.run_action("vps", "hostname", target="root@10.0.0.1")

        self.assertTrue(res["ok"])
        self.assertEqual(res["returncode"], 0)
        self.assertIn("truncated 500 chars", res["stdout"])

    def test_run_action_real_subprocess_execution(self):
        server2.YoloState.enable(1800)
        with patch("server2.shutil.which", return_value=sys.executable), patch(
            "server2.build_local_argv",
            return_value=[sys.executable, "-c", "import sys; print('phone_relay_ok'); sys.exit(3)"],
        ):
            res = server2.run_action("phone", "ignored")

        self.assertFalse(res["ok"])
        self.assertEqual(res["returncode"], 3)
        self.assertEqual(res["stdout"].strip(), "phone_relay_ok")

    def test_run_action_timeout_kills_process_tree(self):
        fake_proc = MagicMock()
        fake_proc.pid = 4242
        fake_proc.returncode = -9
        fake_proc.poll.return_value = None
        timeout_exc = subprocess.TimeoutExpired(cmd="ssh", timeout=1, output="partial", stderr="err")
        fake_proc.communicate.side_effect = [timeout_exc, ("partial", "err")]

        with patch("server2.shutil.which", return_value="/usr/bin/ssh"), patch(
            "server2.subprocess.Popen", return_value=fake_proc
        ), patch("server2._kill_process_tree", return_value=None) as kill_mock:
            res = server2.run_action("vps", "hostname", target="root@10.0.0.1", timeout_seconds=1)

        kill_mock.assert_called_once_with(fake_proc)
        self.assertFalse(res["ok"])
        self.assertTrue(res["timed_out"])


class HttpIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server2.ApiHandler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        server2.YoloState.disable()
        server2.JobManager.clear()

    def tearDown(self):
        server2.YoloState.disable()
        server2.JobManager.clear()

    def _request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            return resp.status, raw
        finally:
            conn.close()

    def test_health_and_yolo_lifecycle(self):
        status, raw = self._request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])

        admin_h = {"X-Admin-Token": server2.ADMIN_TOKEN}
        status, raw = self._request("POST", "/admin/yolo", headers=admin_h)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["yolo"])

        status, raw = self._request("DELETE", "/admin/yolo", headers=admin_h)
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)["yolo"])

    def test_phone_mode_ask_and_background_job(self):
        client_headers = {
            "X-Token": server2.SECRET_TOKEN,
            "Content-Type": "application/json",
        }
        payload = json.dumps({"mode": "phone", "cmd": "uname -a"}).encode("utf-8")
        fake_res = {
            "ok": True,
            "returncode": 0,
            "stdout": "Linux localhost aarch64 Android\n",
            "stderr": "",
            "timed_out": False,
            "duration_ms": 15,
        }
        with patch("server2.run_action", return_value=fake_res):
            status, raw = self._request("POST", "/ask", body=payload, headers=client_headers)
            self.assertEqual(status, 200)
            self.assertIn("Android", json.loads(raw)["stdout"])

            status, raw = self._request("POST", "/jobs", body=payload, headers=client_headers)
            self.assertEqual(status, 202)
            job_id = json.loads(raw)["job_id"]

            for _ in range(25):
                status, raw = self._request("GET", f"/jobs/{job_id}", headers=client_headers)
                job_data = json.loads(raw)
                if job_data["status"] == "done":
                    break
                time.sleep(0.02)
            self.assertEqual(job_data["status"], "done")


if __name__ == "__main__":
    unittest.main()
  
