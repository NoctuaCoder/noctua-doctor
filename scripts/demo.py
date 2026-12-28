"""Reproducible demonstration using only synthetic files and loopback servers."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = "2025-11-25"

class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):  # No traffic or raw messages in the demo report.
        pass

    def reply(self, status, content=b"", media="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.methods.append(request.get("method"))
        if not self.server.mcp:
            self.reply(200, b"Ordinary HTTP service", "text/plain")
        elif request.get("method") == "initialize":
            data = {"jsonrpc": "2.0", "id": request["id"],
                    "result": {"protocolVersion": PROTOCOL, "capabilities": {},
                               "serverInfo": {"name": "synthetic-demo", "version": "1"}}}
            self.reply(200, json.dumps(data).encode("utf-8"))
        elif request.get("method") == "notifications/initialized":
            self.reply(202)
        else:
            self.reply(400)

@contextmanager
def server(mcp):
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as srv:
        srv.mcp, srv.methods = mcp, []
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            yield srv
        finally:
            srv.shutdown()
            thread.join(timeout=2)

def run_demo():
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="noctua-demo-")))
        good, plain = stack.enter_context(server(True)), stack.enter_context(server(False))
        config = tmp / "synthetic.json"
        config.write_text(json.dumps({"mcpServers": {
            "SYNTHETIC_REDACTION_CANARY": {"command": sys.executable,
                "env": {"API_KEY": "FICTITIOUS_DEMO_VALUE_ONLY"}},
            "example-mcp": {"url": f"http://127.0.0.1:{good.server_port}/mcp"},
            "example-http": {"url": f"http://127.0.0.1:{plain.server_port}/ordinary"},
            "example-missing": {"command": "noctua-doctor-demo-missing-0123456789"}
        }}), encoding="utf-8")
        base = [sys.executable, "-B", "-m", "noctua_doctor", str(config)]
        static = subprocess.run(base + ["--json"], cwd=ROOT, capture_output=True, text=True, timeout=10)
        if static.returncode != 1 or static.stderr or good.methods or plain.methods:
            raise RuntimeError("Static demonstration did not match expected behavior")
        active = subprocess.run(base + ["--probe-local", "--probe-mcp-local", "--json"],
                                cwd=ROOT, capture_output=True, text=True, timeout=10)
        if active.returncode != 1 or active.stderr:
            raise RuntimeError("Active demonstration did not match expected behavior")
        static_data, data = json.loads(static.stdout), json.loads(active.stdout)
        codes = [[f["code"] for f in item["findings"]] for item in data["servers"]]
        assert "LITERAL_ENV_SECRET" in codes[0]
        assert "MCP_INITIALIZED" in codes[1] and "LOCAL_TCP_OPEN" in codes[1]
        assert "MCP_INCONCLUSIVE" in codes[2] and "LOCAL_TCP_OPEN" in codes[2]
        assert "COMMAND_NOT_FOUND" in codes[3]
        assert good.methods == ["initialize", "notifications/initialized"]
        assert plain.methods == ["initialize"]
        for raw in ("SYNTHETIC_REDACTION_CANARY", "FICTITIOUS_DEMO_VALUE_ONLY",
                    "example-mcp", "example-http", str(good.server_port), str(plain.server_port)):
            # Port numerals may coincide with JSON report data only if included
            # as a URL; verify the full literal endpoint instead.
            if raw.isdecimal():
                assert f"127.0.0.1:{raw}" not in static.stdout + active.stdout
            else:
                assert raw not in static.stdout + active.stdout
        return {"version": data["version"], "static": static_data, "opt_in": data}

if __name__ == "__main__":
    result = run_demo()
    print("NOCTUA DOCTOR", result["version"], "| synthetic loopback only")
    print("Default scan: no MCP requests, no configured command executed.")
    for n, server in enumerate(result["opt_in"]["servers"], 1):
        label = ["Possible literal secret", "Valid MCP service", "Ordinary HTTP service", "Missing executable"][n-1]
        print(f"{n:02d} | {label}")
        for f in server["findings"]:
            if f["code"] in {"LITERAL_ENV_SECRET","LOCAL_TCP_OPEN","MCP_INITIALIZED","MCP_INCONCLUSIVE","COMMAND_NOT_FOUND"}:
                print(f"  {f['level'].upper():7} {f['code']}")
    print("PASS: private strings omitted; no external network or real configs.")
