import json
import subprocess
import sys
import tempfile
from pathlib import Path
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

from noctua_doctor.mcp_probe import MAX_SSE_LINE, MAX_SSE_EVENTS, probe_mcp
from test_mcp_probe import Handler, response


class SseTests(unittest.TestCase):
    def setUp(self):
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.http.requests = []
        self.http.notification_status = 202
        self.http.slow = False
        thread = threading.Thread(target=self.http.serve_forever, args=(.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        self.url = f"http://127.0.0.1:{self.http.server_port}/mcp"

    def probe(self, body, headers=(), code=200):
        self.http.initial = (code, "text/event-stream", body, headers)
        self.http.requests.clear()
        return probe_mcp(self.url)

    def test_priming_comments_cr_and_multiline(self):
        raw = response()
        # Split at the JSON comma: a newline is valid JSON whitespace.
        a, b = raw.split(b",", 1)
        body = (b"\xef\xbb\xbf: comment\r\nid: priming\r\ndata:\r\n\r\n"
                b"retry: 100\nid: 42\nevent: message\n"
                b"data: " + a + b",\rdata: " + b + b"\r\r")
        self.assertEqual(self.probe(body)["status"], "confirmed")
        self.assertEqual([r[1]["method"] for r in self.http.requests], ["initialize", "notifications/initialized"])

    def test_chunked_sse_fragmentation(self):
        body = b"event: message\r\ndata: " + response() + b"\r\n\r\n"
        # Split even CRLF and UTF-8 data across HTTP chunks.
        chunks = b"".join(b"1\r\n" + bytes([byte]) + b"\r\n" for byte in body)
        self.assertEqual(self.probe(chunks + b"0\r\n\r\n", (("Transfer-Encoding", "chunked"),))["code"], "ok")

    def test_notification_before_result(self):
        notify = b'data: {"jsonrpc":"2.0","method":"notifications/message","params":{}}\n\n'
        self.assertEqual(self.probe(notify + b"data: " + response() + b"\n\n")["status"], "confirmed")

    def test_unterminated_event_never_dispatched(self):
        self.assertEqual(self.probe(b"data: " + response() + b"\n")["code"], "truncated_sse_event")
        self.assertEqual(len(self.http.requests), 1)

    def test_control_block_must_terminate(self):
        for line in (b"id: private", b"event: message", b"retry: 100", b": comment"):
            with self.subTest(line=line):
                self.assertEqual(self.probe(line + b"\n")["code"], "truncated_sse_event")
        self.assertEqual(self.probe(b"id: private\n\n")["code"], "resumable_disconnect_detected")
        self.assertEqual(self.probe(b"id: private\n\nid:\n\n")["code"], "sse_no_response")

    def test_control_blocks_count_toward_limit(self):
        body = b"retry: 100\n\n" * MAX_SSE_EVENTS
        self.assertEqual(self.probe(body + b"data: " + response() + b"\n\n")["code"],
                         "sse_event_limit")

    def test_empty_legacy_endpoint_is_blocked(self):
        for block in (b"event: endpoint\n\n", b"event: endpoint\ndata:\n\n"):
            with self.subTest(block=block):
                self.assertEqual(self.probe(block + b"data: " + response() + b"\n\n")["code"],
                                 "sse_event_unsupported")
                self.assertEqual(len(self.http.requests), 1)

    def test_wrong_id(self):
        self.assertEqual(self.probe(b"data: " + response(request_id=2) + b"\n\n")["code"], "wrong_id")
        self.assertEqual(len(self.http.requests), 1)

    def test_legacy_endpoint_event_not_followed(self):
        r = self.probe(b"event: endpoint\ndata: http://192.0.2.1/\n\n")
        self.assertEqual(r["code"], "sse_event_unsupported")
        self.assertEqual(len(self.http.requests), 1)

    def test_server_request_never_answered(self):
        request = b'data: {"jsonrpc":"2.0","id":4,"method":"sampling/createMessage","params":{}}\n\n'
        self.assertEqual(self.probe(request)["code"], "server_request_unsupported")
        self.assertEqual(len(self.http.requests), 1)

    def test_invalid_data_and_line_limit(self):
        self.assertEqual(self.probe(b"data: {\n\n")["code"], "malformed_json_in_sse")
        self.assertEqual(self.probe(b"data: \xff\n\n")["code"], "invalid_sse")
        self.assertEqual(self.probe(b":" + b"x" * MAX_SSE_LINE + b"\n")["code"], "sse_line_too_large")

    def test_event_count_bound(self):
        self.assertEqual(self.probe(b"data:\n\n" * (MAX_SSE_EVENTS + 1))["code"], "sse_event_limit")

    def test_bad_chunk_framing_is_not_confirmed(self):
        body = b"data: " + response() + b"\n\n"
        bad = f"{len(body):x}\r\n".encode() + body + b"XX"
        self.assertEqual(self.probe(bad, (("Transfer-Encoding", "chunked"),))["code"], "invalid_http")

    def test_live_stream_returns_before_eof_and_cli(self):
        # A valid completed SSE chunk arrives while the HTTP stream remains open.
        release = threading.Event()

        class LiveHandler(Handler):
            def do_POST(inner):
                req = json.loads(inner.rfile.read(int(inner.headers["Content-Length"])))
                inner.server.requests.append(req["method"])
                if req["method"] == "notifications/initialized":
                    inner.respond(202)
                    return
                event = b"data: " + response() + b"\n\n"
                inner.send_response(200)
                inner.send_header("Content-Type", "text/event-stream")
                inner.send_header("Transfer-Encoding", "chunked")
                inner.end_headers()
                inner.wfile.write(f"{len(event):x}\r\n".encode() + event + b"\r\n")
                inner.wfile.flush()
                release.wait(3)

        server = ThreadingHTTPServer(("127.0.0.1", 0), LiveHandler)
        server.requests = []
        thread = threading.Thread(target=server.serve_forever, args=(.01,), daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "fixture.json"
                path.write_text(json.dumps({"mcpServers": {"synthetic": {"url": f"http://127.0.0.1:{server.server_port}/mcp"}}}))
                import noctua_doctor
                result = subprocess.run([sys.executable, "-B", "-m", "noctua_doctor", str(path),
                                         "--probe-mcp-local", "--json"], capture_output=True, text=True, timeout=4)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("MCP_INITIALIZED", result.stdout)
                self.assertEqual(server.requests, ["initialize", "notifications/initialized"])
        finally:
            release.set()
            server.shutdown()
            server.server_close()
            thread.join()


    def test_content_type_essence_and_one_space(self):
        self.http.initial = (200, "Text/Event-Stream; charset=utf-8", b"data:  " + response() + b"\n\n", ())
        self.assertEqual(probe_mcp(self.url)["status"], "confirmed")
        self.assertEqual(self.probe(b"data:" + response() + b"\n\n")["code"], "ok")

    def test_utf8_multibyte_split_across_http_chunks(self):
        data = json.loads(response())
        data["result"]["serverInfo"]["name"] = "Coruja 🦉"
        body = b"data: " + json.dumps(data, ensure_ascii=False).encode() + b"\n\n"
        chunks = b"".join(b"1\r\n" + bytes([byte]) + b"\r\n" for byte in body)
        self.assertEqual(self.probe(chunks + b"0\r\n\r\n", (("Transfer-Encoding", "chunked"),))["code"], "ok")

    def test_custom_events_ignored(self):
        body = b"event: custom\ndata: not-json\n\ndata: " + response() + b"\n\n"
        self.assertEqual(self.probe(body)["code"], "ok")

    def test_jsonrpc_batch_rejected(self):
        self.assertEqual(self.probe(b"data: [" + response() + b"]\n\n")["code"], "batch_not_allowed")

    def test_resumable_disconnect_without_second_request(self):
        r = self.probe(b"id: private-resume-canary\nretry: 100\ndata:\n\n")
        self.assertEqual(r["code"], "resumable_disconnect_detected")
        self.assertEqual(len(self.http.requests), 1)
        self.assertNotIn("private-resume-canary", json.dumps(r))

    def test_event_id_nul_ignored_and_empty_reset(self):
        cases = [(b"id: foo\x00bar\ndata:\n\n", "sse_no_response"),
                 (b"id: present\ndata:\n\nid:\ndata:\n\n", "sse_no_response"),
                 (b"id: present\ndata:\n\nid: foo\x00bar\nretry: -5\nretry: 100ms\ndata:\n\n", "resumable_disconnect_detected")]
        for body, expected in cases:
            with self.subTest(body=body):
                self.assertEqual(self.probe(body)["code"], expected)
                self.assertEqual(len(self.http.requests), 1)

    def test_invalid_session_id_not_replayed(self):
        body = b"data: " + response() + b"\n\n"
        for value in ("invalid session", "invalid\tsession", "invalid\x00session"):
            self.assertEqual(self.probe(body, (("mCp-SeSsIoN-iD", value),))["code"], "invalid_session_id")
            self.assertEqual(len(self.http.requests), 1)

    def test_status_diagnostics(self):
        expected = {202: "initialize_unexpected_202", 400: "http_bad_request",
                    401: "http_unauthorized", 403: "http_forbidden", 404: "http_not_found",
                    405: "http_method_not_allowed", 406: "http_not_acceptable",
                    415: "http_unsupported_media_type", 429: "http_rate_limited", 503: "http_server_error"}
        for status, reason in expected.items():
            self.assertEqual(self.probe(b"", code=status)["code"], reason)

    def test_rpc_error_redaction(self):
        detail = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "\x1b[31m SECRET-SERVER-ERROR"}}
        result = self.probe(b"data: " + json.dumps(detail).encode() + b"\n\n",
                            (("mcp-session-id", "secret-session-canary"),))
        self.assertEqual(result["code"], "rpc_error")
        self.assertNotIn("SECRET-SERVER-ERROR", json.dumps(result))
        self.assertNotIn("secret-session-canary", json.dumps(result))
        self.assertEqual(len(self.http.requests), 1)

    def test_global_body_cap(self):
        from noctua_doctor.mcp_probe import MAX_BODY
        line = b": " + b"x" * 1000 + b"\n"
        body = line * (MAX_BODY // len(line) + 5)
        self.assertEqual(self.probe(body)["code"], "body_too_large")

    def test_slowloris_and_silent_stream_hit_shared_deadline(self):
        release = threading.Event()

        class SlowHandler(Handler):
            def do_POST(inner):
                inner.rfile.read(int(inner.headers["Content-Length"]))
                inner.send_response(200)
                inner.send_header("Content-Type", "text/event-stream")
                inner.end_headers()
                try:
                    while not release.is_set():
                        if not inner.server.silent:
                            inner.wfile.write(b": ping\n\n")
                            inner.wfile.flush()
                        time.sleep(.02)
                except OSError:
                    pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
        thread = threading.Thread(target=server.serve_forever, args=(.01,), daemon=True)
        thread.start()
        try:
            for silent in (False, True):
                server.silent = silent
                t0 = time.monotonic()
                self.assertEqual(probe_mcp(f"http://127.0.0.1:{server.server_port}/mcp", timeout=.15)["code"], "timeout")
                self.assertLess(time.monotonic() - t0, 1.0)
        finally:
            release.set()
            server.shutdown()
            server.server_close()
            thread.join()

    def test_session_is_reused_without_leaking(self):
        result = self.probe(b"data: " + response() + b"\n\n", (("Mcp-Session-Id", "session-private-canary"),))
        self.assertNotIn("session-private-canary", json.dumps(result))
        self.assertEqual(self.http.requests[1][2]["MCP-Session-Id"], "session-private-canary")


if __name__ == "__main__":
    unittest.main()
