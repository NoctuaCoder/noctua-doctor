import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from noctua_doctor.mcp_probe import MAX_BODY, VERSION, probe_mcp


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append((self.path, message, dict(self.headers.items())))
        if message["method"] == "notifications/initialized":
            self.respond(self.server.notification_status,
                         *getattr(self.server, "notification_body", ()))
            return
        status, media, body, headers = self.server.initial
        if self.server.slow:
            time.sleep(0.25)
        self.respond(status, body, media, headers)

    def respond(self, status, body=b"", media="application/json", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", media)
        if not any(name.lower() in ("content-length", "transfer-encoding") for name, _ in headers):
            self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *args):
        pass


def response(request_id=1, version=VERSION):
    return json.dumps({
        "jsonrpc": "2.0", "id": request_id,
        "result": {"protocolVersion": version, "capabilities": {},
                   "serverInfo": {"name": "sensitive-fixture-name", "version": "1"}},
    }).encode()


class ProbeTests(unittest.TestCase):
    def setUp(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.requests = []
        server.initial = (200, "application/json", response(), ())
        server.notification_status = 202
        server.slow = False
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.server = server
        self.url = f"http://127.0.0.1:{server.server_port}/mcp"

    def test_handshake_and_session(self):
        self.server.initial = (200, "application/json", response(), (("Mcp-Session-Id", "private-id"),))
        result = probe_mcp(self.url.replace("127.0.0.1", "localhost"))
        self.assertEqual(result, {"status": "confirmed", "code": "ok", "phase": "initialized"})
        first, second = self.server.requests
        self.assertEqual(first[1]["params"]["protocolVersion"], VERSION)
        self.assertEqual(second[1], {"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(second[2]["MCP-Session-Id"], "private-id")
        self.assertEqual(second[2]["MCP-Protocol-Version"], VERSION)
        self.assertEqual([first[0], second[0]], ["/mcp", "/mcp"])

    def test_empty_chunked_notification(self):
        for body in (b"0\r\n\r\n", b'0; fixture="test"\r\nX-Test: yes\r\n\r\n'):
            self.server.notification_body = (body, "application/json",
                                             (("Transfer-Encoding", "chunked"),))
            self.assertEqual(probe_mcp(self.url)["code"], "ok")

    def test_bad_chunked_notifications(self):
        chunked = (("Transfer-Encoding", "chunked"),)
        for body, headers, code in (
            (b"1\r\nx\r\n0\r\n\r\n", chunked, "notification_rejected"),
            (b"z\r\n\r\n", chunked, "invalid_http"),
            (b"0\r\n", chunked, "incomplete_response"),
            (b"0\r\n\r\n", chunked + (("Content-Length", "0"),), "invalid_http"),
        ):
            with self.subTest(body=body, headers=headers):
                self.server.notification_body = (body, "application/json", headers)
                self.assertEqual(probe_mcp(self.url)["code"], code)

    def test_rpc_error_shape_and_redaction(self):
        for error, extra, code in (
            ({"code": -32600, "message": "private"}, {}, "rpc_error"),
            ({"code": True, "message": "private"}, {}, "invalid_response"),
            ({"code": 1.0, "message": "private"}, {}, "invalid_response"),
            ({"code": 1, "message": 9}, {}, "invalid_response"),
            ([], {}, "invalid_response"),
            ({"code": 1, "message": "private"}, {"result": {}}, "invalid_response"),
        ):
            with self.subTest(error=error, extra=extra):
                raw = json.dumps({"jsonrpc": "2.0", "id": 1, "error": error, **extra}).encode()
                self.server.initial = (200, "application/json", raw, ())
                self.assertEqual(probe_mcp(self.url),
                                 {"status": "inconclusive", "code": code, "phase": "initialize"})

    def test_localhost_never_switches_after_initialize(self):
        import errno
        from noctua_doctor.mcp_probe import connect

        addresses = []

        async def connect_once(ip, port):
            addresses.append(str(ip))
            if len(addresses) > 1:
                raise ConnectionRefusedError(errno.ECONNREFUSED, "fixture")
            return await connect(ip, port)

        with patch("noctua_doctor.mcp_probe.connect", side_effect=connect_once):
            result = probe_mcp(self.url.replace("127.0.0.1", "localhost"))
        self.assertEqual(result["code"], "connection_refused")
        self.assertEqual(result["phase"], "initialized")
        self.assertEqual(addresses, ["127.0.0.1", "127.0.0.1"])

    def test_localhost_falls_back_to_ipv6_and_pins_it(self):
        import errno
        import socket
        from noctua_doctor.mcp_probe import connect

        class IPv6Server(ThreadingHTTPServer):
            address_family = socket.AF_INET6

        with IPv6Server(("::1", 0), Handler) as ipv6:
            ipv6.requests = []
            ipv6.initial = self.server.initial
            ipv6.notification_status = 202
            ipv6.slow = False
            thread = threading.Thread(target=ipv6.serve_forever, args=(.01,), daemon=True)
            thread.start()
            addresses = []

            async def refuse_ipv4(ip, port):
                addresses.append(str(ip))
                if ip.version == 4:
                    raise ConnectionRefusedError(errno.ECONNREFUSED, "fixture")
                return await connect(ip, port)

            try:
                with patch("noctua_doctor.mcp_probe.connect", side_effect=refuse_ipv4):
                    result = probe_mcp(f"http://localhost:{ipv6.server_port}/mcp")
                self.assertEqual(result["code"], "ok")
                self.assertEqual(addresses, ["127.0.0.1", "::1", "::1"])
                self.assertEqual([r[2]["Host"] for r in ipv6.requests],
                                 [f"localhost:{ipv6.server_port}"] * 2)
            finally:
                ipv6.shutdown()
                thread.join()

    def test_implicit_host_port_is_omitted(self):
        from noctua_doctor.mcp_probe import endpoint

        for host in ("localhost", "127.0.0.1", "[::1]"):
            self.assertEqual(endpoint(f"http://{host}/mcp")[1:], (host, 80, "/mcp"))
            self.assertEqual(endpoint(f"http://{host}:80/mcp")[1:], (f"{host}:80", 80, "/mcp"))

    def test_regular_http(self):
        self.server.initial = (200, "text/html", b"<html>", ())
        self.assertEqual(probe_mcp(self.url)["code"], "unexpected_media_type")
        self.assertEqual(len(self.server.requests), 1)

    def test_wrong_version(self):
        self.server.initial = (200, "application/json", response(version="older"), ())
        self.assertEqual(probe_mcp(self.url)["code"], "incompatible_version")
        self.assertEqual(len(self.server.requests), 1)

    def test_bad_ids(self):
        for request_id in (2, True, 1.0, "1"):
            with self.subTest(request_id=request_id):
                self.server.initial = (200, "application/json", response(request_id), ())
                self.assertEqual(probe_mcp(self.url)["code"], "wrong_id")

    def test_invalid_response(self):
        for body in (b"{", b'{"jsonrpc":"2.0","id":1,"id":1}', b"[]", b"\xff"):
            self.server.initial = (200, "application/json", body, ())
            self.assertEqual(probe_mcp(self.url)["code"], "batch_not_allowed" if body == b"[]" else "invalid_response")

    def test_rejects_before_connecting(self):
        urls = ("http://192.0.2.1/", "http://127.0.0.2/", "http://127.1/",
                "http://[::ffff:127.0.0.1]/", "http://user@localhost/", "https://localhost/",
                "http://localhost/?", "http://localhost/#", "http://localhost/a;b",
                "http://localhost/a%0d", "http://localhost//remote", "http://localhost:0/")
        with patch("noctua_doctor.mcp_probe.asyncio.open_connection") as connect:
            for url in urls:
                self.assertEqual(probe_mcp(url)["code"], "invalid_url")
            connect.assert_not_called()

    def test_redirect_and_proxy_are_never_followed(self):
        self.server.initial = (302, "text/plain", b"", (("Location", "http://192.0.2.1/"),))
        from noctua_doctor.mcp_probe import asyncio
        with patch.dict("os.environ", {"http_proxy": "http://192.0.2.2:80"}):
            with patch("noctua_doctor.mcp_probe.asyncio.open_connection", wraps=asyncio.open_connection) as connect:
                self.assertEqual(probe_mcp(self.url)["code"], "redirect")
                self.assertEqual(connect.call_count, 1)
                self.assertEqual(connect.call_args.args[0], "127.0.0.1")

    def test_limits_and_sse(self):
        self.server.initial = (200, "application/json", b"", (("Content-Length", str(MAX_BODY + 1)),))
        self.assertEqual(probe_mcp(self.url)["code"], "body_too_large")
        self.server.initial = (200, "text/event-stream", b"", ())
        self.assertEqual(probe_mcp(self.url)["code"], "sse_no_response")

    def test_chunked(self):
        data = response()
        framed = f"{len(data):x}\r\n".encode() + data + b"\r\n0\r\n\r\n"
        self.server.initial = (200, "application/json", framed, (("Transfer-Encoding", "chunked"),))
        self.assertEqual(probe_mcp(self.url)["code"], "ok")

    def test_timeout(self):
        self.server.slow = True
        self.assertEqual(probe_mcp(self.url, 0.05)["code"], "timeout")
        for value in (0, float("nan"), float("inf"), 6, True, 10**1000):
            self.assertEqual(probe_mcp(self.url, value)["code"], "invalid_timeout")

    def test_notification_rejected(self):
        self.server.notification_status = 200
        self.assertEqual(probe_mcp(self.url), {
            "status": "inconclusive", "code": "notification_rejected", "phase": "initialized",
        })


if __name__ == "__main__":
    unittest.main()
