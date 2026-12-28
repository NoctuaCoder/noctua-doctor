import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from noctua_doctor import core as nd

class DoctorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.path = self.base / "mcp.json"

    def tearDown(self):
        self.temp.cleanup()

    def scan(self, entries, **kwargs):
        self.path.write_text(json.dumps({"mcpServers": entries}), encoding="utf-8")
        return nd.scan(self.path, environ={}, base_dir=self.base, **kwargs)

    @staticmethod
    def codes(report):
        return {f["code"] for s in report["servers"] for f in s["findings"]}

    @unittest.skipUnless(hasattr(__import__("os"), "mkfifo"), "POSIX FIFO")
    def test_fifo_is_rejected_without_waiting_for_writer(self):
        import os

        fifo = self.path.with_name("fixture-fifo.json")
        os.mkfifo(fifo)
        run = subprocess.run([sys.executable, "-m", "noctua_doctor", str(fifo), "--json"],
                             capture_output=True, text=True, timeout=3)
        self.assertEqual(run.returncode, 2)
        self.assertEqual(json.loads(run.stdout)["error"], "Configuration must be a regular file.")

    def test_local_tcp_target_limit(self):
        config = {"servers": {str(i): {"url": "http://127.0.0.1:12345/mcp"}
                              for i in range(12)}}
        self.path.write_text(json.dumps(config))
        with patch.object(nd, "local_tcp_probe", return_value=True) as probe:
            report = nd.scan(self.path, probe_local=True)
        self.assertEqual(probe.call_count, 10)
        for server in report["servers"][10:]:
            self.assertIn("TCP_BUDGET_SKIPPED", [item["code"] for item in server["findings"]])

    def test_known_executable(self):
        r = self.scan({"x": {"command": sys.executable}})
        self.assertIn("COMMAND_FOUND", self.codes(r))
        self.assertEqual(r["summary"]["error"], 0)

    def test_missing_command(self):
        r = self.scan({"x": {"command": "noctua-missing-zz-for-test"}})
        self.assertIn("COMMAND_NOT_FOUND", self.codes(r))

    def test_never_launches_configured_executable(self):
        marker = self.base / "SHOULD_NOT_EXIST"
        script = self.base / "server"
        script.write_text("#!/bin/sh\ntouch " + str(marker) + "\n")
        script.chmod(0o700)
        self.scan({"x": {"command": str(script)}})
        self.assertFalse(marker.exists())

    def test_secret_redaction_all_fields(self):
        canary = "NOCTUA_SUPER_PRIVATE_CANARY_777"
        report = self.scan({canary: {"command": canary, "args": ["--token", canary],
                                    "cwd": canary, "env": {"API_KEY": canary, canary: canary}},
                            "remote": {"url": "https://name:"+canary+"@example.invalid/mcp?key="+canary,
                                       "headers": {"Authorization": "Bearer "+canary}}})
        for output in (json.dumps(report), nd.render(report)):
            self.assertNotIn(canary, output)
            self.assertNotIn("example.invalid", output)
        self.assertTrue({"LITERAL_ARG_SECRET", "LITERAL_ENV_SECRET", "LITERAL_HEADER_SECRET",
                         "URL_MAY_CONTAIN_SECRET"} <= self.codes(report))

    def test_environment_reference(self):
        r = self.scan({"x": {"command": sys.executable, "env": {"TOKEN": "${env:NOTSET}"}}})
        self.assertIn("ENV_REFERENCE_UNRESOLVED", self.codes(r))
        self.assertNotIn("LITERAL_ENV_SECRET", self.codes(r))
        self.assertNotIn("NOTSET", json.dumps(r))

    def test_host_reference(self):
        r = self.scan({"x": {"url": "https://example.invalid/${input:hostname}"}})
        self.assertIn("HOST_REFERENCE", self.codes(r))
        self.assertIn("URL_DYNAMIC", self.codes(r))

    def test_invalid_url(self):
        r = self.scan({"x": {"url": "ftp://example.invalid"}})
        self.assertIn("URL_INVALID", self.codes(r))

    def test_invalid_port(self):
        r = self.scan({"x": {"url": "http://127.0.0.1:99999"}})
        self.assertIn("URL_INVALID", self.codes(r))

    def test_plain_remote_http(self):
        r = self.scan({"x": {"url": "http://example.invalid/mcp"}})
        self.assertIn("HTTP_UNENCRYPTED", self.codes(r))

    def test_default_does_not_probe(self):
        with patch.object(nd, "local_tcp_probe", side_effect=AssertionError("network was touched")):
            r = self.scan({"x": {"url": "http://127.0.0.1:12345/mcp"}})
        self.assertIn("NETWORK_NOT_TESTED", self.codes(r))

    def test_remote_never_probed_even_with_flag(self):
        with patch.object(nd, "local_tcp_probe", side_effect=AssertionError("remote was touched")):
            r = self.scan({"x": {"url": "https://example.invalid/mcp"}}, probe_local=True)
        self.assertIn("REMOTE_PROBE_SKIPPED", self.codes(r))

    def test_local_probe_results(self):
        for value, code in ((True, "LOCAL_TCP_OPEN"), (False, "LOCAL_TCP_UNREACHABLE")):
            with patch.object(nd, "local_tcp_probe", return_value=value) as probe:
                r = self.scan({"x": {"url": "http://127.0.0.1:12345/mcp"}}, probe_local=True)
                probe.assert_called_once_with("127.0.0.1", 12345, 0.7)
                self.assertIn(code, self.codes(r))

    def test_disabled(self):
        r = self.scan({"x": {"enabled": False, "command": "missing"}})
        self.assertEqual(self.codes(r), {"DISABLED"})

    def test_ambiguous_transport(self):
        r = self.scan({"x": {"command": "python3", "url": "https://example.invalid"}})
        self.assertIn("AMBIGUOUS_TRANSPORT", self.codes(r))

    def test_bad_args(self):
        r = self.scan({"x": {"command": sys.executable, "args": "not array"}})
        self.assertIn("ARGS_TYPE", self.codes(r))

    def test_duplicate_json_rejected(self):
        self.path.write_text('{"mcpServers":{"x":{"command":"python"},"x":{"command":"other"}}}')
        with self.assertRaises(nd.ConfigError) as error:
            nd.scan(self.path)
        self.assertIn("Duplicate", str(error.exception))

    def test_invalid_config_never_leaks(self):
        self.path.write_text('{"mcpServers":\nBAD_PRIVATE_123}')
        with self.assertRaises(nd.ConfigError) as error:
            nd.scan(self.path)
        self.assertNotIn("BAD_PRIVATE", str(error.exception))

    def test_ambiguous_root_rejected(self):
        self.path.write_text('{"mcpServers":{},"servers":{}}')
        with self.assertRaises(nd.ConfigError):
            nd.scan(self.path)

    def test_vscode_config(self):
        self.path.write_text('{"servers":{"demo":{"type":"http","url":"https://example.invalid"}}}')
        result = nd.scan(self.path, environ={})
        self.assertIn("URL_VALID", self.codes(result))

    def test_codex_toml_and_token_reference(self):
        file = self.base / "config.toml"
        file.write_text('[mcp_servers.demo]\nurl="https://example.invalid/mcp"\nbearer_token_env_var="NOT_SET"\n')
        result = nd.scan(file, environ={})
        self.assertIn("TOKEN_ENV_MISSING", self.codes(result))
        self.assertNotIn("NOT_SET", json.dumps(result))

    def test_malformed_entry(self):
        r = self.scan({"x": "not an object"})
        self.assertIn("ENTRY_TYPE", self.codes(r))

    def test_cli_json_and_exit(self):
        self.path.write_text(json.dumps({"mcpServers":{"x":{"command":"noctua-not-existing123"}}}))
        cp = subprocess.run([sys.executable, "-m", "noctua_doctor", str(self.path), "--json"], capture_output=True, text=True)
        self.assertEqual(cp.returncode, 1)
        self.assertEqual(json.loads(cp.stdout)["summary"]["error"], 1)
        self.assertEqual(cp.stderr, "")

    def test_real_loopback_connection(self):
        try:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
        except OSError:
            if 'listener' in locals(): listener.close()
            self.skipTest("Loopback bind not permitted in this test environment")
        with listener:
            port = listener.getsockname()[1]
            result = self.scan({"local":{"url":f"http://127.0.0.1:{port}/mcp"}}, probe_local=True)
            self.assertIn("LOCAL_TCP_OPEN", self.codes(result))
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(0.5)
                self.assertEqual(conn.recv(64), b"") # TCP only; no HTTP/MCP bytes

if __name__ == "__main__":
    unittest.main()
