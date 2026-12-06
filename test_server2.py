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
            body = json.dumps({"mode": "laptop", "cmd": "hostname", "timeout": bad_timeout}).encode()
            with self.subTest(timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    server2.parse_command_payload(body, allow_timeout=True)

    def test_rejects_invalid_json_encoding_or_schema(self):
        for bad_raw in (
            b"\xff\xfe",
            b'{"mode": "vps"',
            b'["list_not_dict"]',
            b'{"mode":"laptop","command":"hostname"}',
            b'{"mode":"laptop","cmd":["hostname"]}',
            b'{"mode":"laptop","cmd":"hostname","stdin":123}',
            b'{"mode":"laptop","cmd":"hostname","target":123}',
            b'{"mode":"vps","cmd":"hostname","timeout":60}',
        ):
            with self.subTest(raw=bad_raw):
                with self.assertRaises(ValueError):
                    server2.parse_command_payload(bad_raw, allow_timeout=False)

    def test_ssh_command_is_passed_through_verbatim(self):
        argv = server2.build_ssh_argv(
            "df -h",
            r"C:\Windows\System32\OpenSSH\ssh.exe",
            "root@vps.example",
        )
        self.assertEqual(argv[-1], "df -h")
        self.assertEqual(argv[-2], "root@vps.example")
        self.assertIn("BatchMode=yes", argv)

    def test_laptop_command_uses_encoded_command_preserving_quotes(self):
        command = 'Get-Process | Where-Object { $_.Name -eq "python" }'
        argv = server2.build_laptop_argv(command, "powershell.exe")
        self.assertEqual(argv[0], "powershell.exe")
        self.assertEqual(argv[-2], "-EncodedCommand")
        decoded = base64.b64decode(argv[-1]).decode("utf-16le")
        self.assertIn(command, decoded)
        self.assertIn("$LASTEXITCODE", decoded)


class CopilotRulesAndAccessTests(unittest.TestCase):
    def setUp(self):
        server2.YoloState.disable()

    def tearDown(self):
        server2.YoloState.disable()

    def test_exact_commands_whitespace_and_safe_paths(self):
        token = server2.SECRET_TOKEN
        self.assertTrue(server2.AccessPolicy.has_access(token, ("laptop", "hostname")))
        self.assertTrue(server2.AccessPolicy.has_access(token, ("laptop", "  hostname  ")))
        self.assertTrue(server2.AccessPolicy.has_access(token, ("vps", "uptime")))
        self.assertTrue(
            server2.AccessPolicy.has_access(token, ("vps", "cat /var/run/reboot-required"))
        )
        self.assertFalse(server2.AccessPolicy.has_access(token, ("laptop", "")))
        self.assertFalse(server2.AccessPolicy.has_access(token, ("laptop", "hostname -f")))

    def test_wildcard_literal_brackets_and_block_chaining(self):
        token = server2.SECRET_TOKEN
        self.assertTrue(server2.AccessPolicy.has_access(token, ("vps", "df -h")))
        self.assertTrue(server2.AccessPolicy.has_access(token, ("vps", "df -Th /var")))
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

    def test_windows_exe_path_extraction_and_deny_precedence(self):
        token = server2.SECRET_TOKEN
        self.assertEqual(
            server2.AccessPolicy._extract_executable_name(r'"C:\Windows\System32\shutdown.exe" /s'),
            "shutdown.exe",
        )
        custom_rules = {
            "Get-Process *": True,
            r"/\bStop-Computer\b/i": False,
        }
        with patch.object(server2.AccessPolicy, "COMMAND_RULES", custom_rules):
            self.assertTrue(server2.AccessPolicy.has_access(token, ("laptop", "Get-Process python")))
            self.assertFalse(
                server2.AccessPolicy.has_access(token, ("laptop", "Get-Process Stop-Computer"))
            )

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
            with self.assertRaises(ValueError):
                server2.resolve_ssh_target("BAD USER@10.0.0.1")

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
        res = server2.run_action("laptop", "whoami /all")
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
        self.assertFalse(res["timed_out"])
        self.assertIn("truncated 500 chars", res["stdout"])

    def test_run_action_real_subprocess_execution(self):
        server2.YoloState.enable(1800)
        with patch("server2.shutil.which", return_value=sys.executable), patch(
            "server2.build_laptop_argv",
            return_value=[sys.executable, "-c", "import sys; print('real_ok'); sys.exit(3)"],
        ):
            res = server2.run_action("laptop", "ignored")

        self.assertFalse(res["ok"])
        self.assertEqual(res["returncode"], 3)
        self.assertEqual(res["stdout"].strip(), "real_ok")
        self.assertFalse(res["timed_out"])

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


class SkillDocTests(unittest.TestCase):
    def setUp(self):
        server2.YoloState.disable()

    def tearDown(self):
        server2.YoloState.disable()

    def test_skill_doc_reflects_rules_and_yolo_banner(self):
        handler = SimpleNamespace()
        doc_normal = server2.ApiHandler.build_skill_doc(handler)
        self.assertIn(server2.AccessPolicy.print_accees_doc(), doc_normal)
        self.assertIn('`"df *"`: `allow`', doc_normal)
        self.assertNotIn("YOLO MODE ACTIVE", doc_normal)

        server2.YoloState.enable(1800)
        doc_yolo = server2.ApiHandler.build_skill_doc(handler)
        self.assertIn("YOLO MODE ACTIVE", doc_yolo)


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

    def test_health_skill_and_error_codes(self):
        status, raw = self._request("GET", "/health")
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertTrue(data["ok"])
        self.assertIn("vps_configured", data)

        status, _ = self._request("GET", "/skill")
        self.assertEqual(status, 403)

        status, raw = self._request("GET", "/skill", headers={"X-Token": server2.SECRET_TOKEN})
        self.assertEqual(status, 200)
        self.assertIn("## Endpoints", raw)

        status, _ = self._request("GET", "/unknown", headers={"X-Token": server2.SECRET_TOKEN})
        self.assertEqual(status, 404)

        status, _ = self._request(
            "POST",
            "/ask",
            body=b"x" * (server2.MAX_BODY_BYTES + 10),
            headers={"X-Token": server2.SECRET_TOKEN},
        )
        self.assertEqual(status, 413)

    def test_yolo_admin_lifecycle_and_security(self):
        status, _ = self._request(
            "POST",
            "/admin/yolo",
            headers={"X-Token": server2.SECRET_TOKEN, "X-Admin-Token": server2.SECRET_TOKEN},
        )
        self.assertEqual(status, 403)

        admin_h = {"X-Admin-Token": server2.ADMIN_TOKEN}
        status, raw = self._request("POST", "/admin/yolo", headers=admin_h)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["yolo"])

        status, raw = self._request("GET", "/admin/yolo", headers=admin_h)
        self.assertEqual(status, 200)
        self.assertGreater(json.loads(raw)["remaining_seconds"], 1700)

        status, raw = self._request("DELETE", "/admin/yolo", headers=admin_h)
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)["yolo"])

    def test_nonzero_exit_code_returns_http_200_with_ok_false(self):
        client_headers = {
            "X-Token": server2.SECRET_TOKEN,
            "Content-Type": "application/json",
        }
        payload = json.dumps({"mode": "laptop", "cmd": "hostname"}).encode("utf-8")
        fake_failed_cmd = {
            "ok": False,
            "returncode": 2,
            "stdout": "",
            "stderr": "some warning",
            "timed_out": False,
            "duration_ms": 15,
        }
        with patch("server2.run_action", return_value=fake_failed_cmd):
            status, raw = self._request("POST", "/ask", body=payload, headers=client_headers)

        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertFalse(data["ok"])
        self.assertEqual(data["returncode"], 2)

    def test_busy_returns_409_when_all_slots_taken(self):
        client_headers = {
            "X-Token": server2.SECRET_TOKEN,
            "Content-Type": "application/json",
        }
        payload = json.dumps({"mode": "laptop", "cmd": "hostname"}).encode("utf-8")
        for _ in range(server2.MAX_CONCURRENT_COMMANDS):
            server2.COMMAND_SLOTS.acquire()
        try:
            status, raw = self._request("POST", "/ask", body=payload, headers=client_headers)
            self.assertEqual(status, 409)
            self.assertEqual(json.loads(raw)["error"], "Busy")
        finally:
            for _ in range(server2.MAX_CONCURRENT_COMMANDS):
                server2.COMMAND_SLOTS.release()

    def test_background_job_list_lifecycle_and_cancellation(self):
        client_headers = {
            "X-Token": server2.SECRET_TOKEN,
            "Content-Type": "application/json",
        }
        payload = json.dumps({"mode": "laptop", "cmd": "hostname", "timeout": 60}).encode("utf-8")

        def slow_action(*args, **kwargs):
            time.sleep(0.05)
            return {
                "ok": True,
                "returncode": 0,
                "stdout": "my-pc\r\n",
                "stderr": "",
                "timed_out": False,
                "duration_ms": 50,
            }

        with patch("server2.run_action", side_effect=slow_action):
            status, raw = self._request("POST", "/jobs", body=payload, headers=client_headers)
            self.assertEqual(status, 202)
            job_id = json.loads(raw)["job_id"]

            status, raw = self._request("GET", "/jobs", headers=client_headers)
            self.assertEqual(status, 200)
            jobs_list = json.loads(raw)["jobs"]
            self.assertEqual(len(jobs_list), 1)
            self.assertEqual(jobs_list[0]["id"], job_id)

            for _ in range(25):
                status, raw = self._request("GET", f"/jobs/{job_id}", headers=client_headers)
                self.assertEqual(status, 200)
                job_data = json.loads(raw)
                if job_data["status"] == "done":
                    break
                time.sleep(0.02)

            self.assertEqual(job_data["status"], "done")
            self.assertEqual(job_data["result"]["stdout"], "my-pc\r\n")

            status, _ = self._request("DELETE", f"/jobs/{job_id}", headers=client_headers)
            self.assertEqual(status, 200)
            status, _ = self._request("GET", "/jobs/nonexistent_id", headers=client_headers)
            self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()