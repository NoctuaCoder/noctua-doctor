import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from http.server import ThreadingHTTPServer

from noctua_doctor import core as nd
from test_mcp_probe import Handler, response


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = Path(self.tmp.name) / "fixture.json"

    def scan(self, entries, **kw):
        self.config.write_text(json.dumps({"mcpServers": entries}))
        return nd.scan(self.config, environ={}, **kw)

    def codes(self, report):
        return [f["code"] for s in report["servers"] for f in s["findings"]]

    def server(self, mcp=True):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.requests = []
        server.initial = (200, "application/json", response(), ()) if mcp else (200, "text/plain", b"PRIVATE-SYNTHETIC-SERVER", ())
        server.notification_status = 202
        server.slow = False
        thread = threading.Thread(target=server.serve_forever, args=(.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server, f"http://127.0.0.1:{server.server_port}/mcp"

    def test_real_cli_distinguishes_port_and_protocol(self):
        mcp, first = self.server()
        http, second = self.server(False)
        self.scan({"private-server": {"url": first}, "ordinary": {"url": second}})
        self.assertEqual(mcp.requests, [])
        cp = subprocess.run([sys.executable, "-B", "-m", "noctua_doctor", str(self.config),
                            "--probe-local", "--probe-mcp-local", "--json"], capture_output=True, text=True, timeout=5)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        data = json.loads(cp.stdout)
        self.assertEqual(data["mode"], "local-tcp+mcp")
        self.assertEqual(self.codes(data).count("LOCAL_TCP_OPEN"), 2)
        self.assertIn("MCP_INITIALIZED", self.codes(data))
        self.assertIn("MCP_INCONCLUSIVE", self.codes(data))
        self.assertEqual([req[1]["method"] for req in mcp.requests], ["initialize", "notifications/initialized"])
        self.assertEqual([req[1]["method"] for req in http.requests], ["initialize"])
        for token in ("private-server", "sensitive-fixture-name", "PRIVATE-SYNTHETIC-SERVER", first, second):
            self.assertNotIn(token, cp.stdout)
        self.assertEqual(cp.stderr, "")

    def test_no_active_mcp_without_opt_in(self):
        with patch.object(nd, "probe_mcp", side_effect=AssertionError("unexpected active probe")):
            self.scan({"x": {"url": "http://127.0.0.1:12345/mcp"}})
            with patch.object(nd, "local_tcp_probe", return_value=True):
                self.scan({"x": {"url": "http://127.0.0.1:12345/mcp"}}, probe_local=True)

    def test_skips_sensitive_and_unsupported(self):
        url = "http://127.0.0.1:12345/mcp"
        entries = {
            "remote": {"url": "http://example.invalid/mcp"},
            "tls": {"url": "https://127.0.0.1/mcp"},
            "headers": {"url": url, "headers": {"Authorization": "Bearer CANARY"}},
            "env": {"url": url, "env_http_headers": {"X-Token": "MY_TOKEN"}},
            "token": {"url": url, "bearer_token_env_var": "API_TOKEN"},
            "query": {"url": url + "?key=CANARY"},
            "legacy": {"url": url, "type": "sse"},
            "disabled": {"url": url, "enabled": False},
            "invalid": {"url": url, "type": "stdio"},
            "unknown": {"url": url, "type": "custom"},
            "command": {"command": "never-run-it"},
        }
        with patch.object(nd, "probe_mcp", side_effect=AssertionError("unexpected active probe")):
            r = self.scan(entries, probe_mcp_local=True)
        codes = self.codes(r)
        self.assertTrue({"MCP_REMOTE_SKIPPED", "MCP_HTTPS_SKIPPED", "MCP_LEGACY_SSE_SKIPPED",
                         "MCP_AUTH_SKIPPED", "MCP_CONFIG_SKIPPED", "DISABLED"} <= set(codes))
        self.assertNotIn("CANARY", json.dumps(r))

    def test_budget(self):
        with patch.object(nd, "probe_mcp", return_value={"status": "confirmed", "code": "ok", "phase": "initialized"}) as probe:
            r = self.scan({str(i): {"url": "http://127.0.0.1:12345/mcp"} for i in range(12)}, probe_mcp_local=True)
        self.assertEqual(probe.call_count, 10)
        self.assertEqual(self.codes(r).count("MCP_BUDGET_SKIPPED"), 2)

    def test_strict_inconclusive_is_warning(self):
        _, url = self.server(False)
        self.scan({"fixture": {"url": url}})
        cp = subprocess.run([sys.executable, "-B", "-m", "noctua_doctor", str(self.config), "--probe-mcp-local", "--strict"], capture_output=True, text=True, timeout=5)
        self.assertEqual(cp.returncode, 1)
        self.assertIn("MCP_INCONCLUSIVE", cp.stdout)


if __name__ == "__main__":
    unittest.main()
