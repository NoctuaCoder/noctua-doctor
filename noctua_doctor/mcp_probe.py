"""Bounded, loopback-only MCP Streamable HTTP initialization probe."""

import asyncio
import errno
import ipaddress
import json
import math
import re
import socket

VERSION = "2025-11-25"
MAX_BODY = 64 * 1024
MAX_HEADERS = 16 * 1024
MAX_SSE_EVENTS = 64
MAX_SSE_LINE = 16 * 1024
ENDPOINT = re.compile(
    r"http://(127\.0\.0\.1|localhost|\[::1\])(?::([0-9]{1,5}))?"
    r"(/[A-Za-z0-9._~!$&'()*+,=:@/-]*)?",
    re.ASCII,
)


class ProbeError(Exception):
    pass


def endpoint(url):
    match = ENDPOINT.fullmatch(url) if isinstance(url, str) and len(url) <= 2048 else None
    if match is None:
        raise ProbeError("invalid_url")
    host, port, path = match.groups()
    explicit_port = port is not None
    port = int(port or 80)
    if not 1 <= port <= 65535 or (path or "").startswith("//"):
        raise ProbeError("invalid_url")
    ip = ipaddress.ip_address("::1" if host == "[::1]" else "127.0.0.1")
    return ip, f"{host}:{port}" if explicit_port else host, port, path or "/"


async def connect(ip, port):
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    return await asyncio.open_connection(
        str(ip), port, family=family, flags=socket.AI_NUMERICHOST, limit=MAX_HEADERS
    )


async def post(target, message, session=None, initialized=False):
    ip, authority, port, path = target
    try:
        reader, writer = await connect(ip, port)
    except OSError as exc:
        unavailable = {errno.ECONNREFUSED, errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT,
                       errno.EADDRNOTAVAIL, errno.ENETUNREACH, errno.EHOSTUNREACH}
        if initialized or authority.split(":", 1)[0] != "localhost" or exc.errno not in unavailable:
            raise
        ip = ipaddress.ip_address("::1")
        reader, writer = await connect(ip, port)
    target = ip, authority, port, path
    try:
        body = json.dumps(message).encode("ascii")
        headers = [
            f"POST {path} HTTP/1.1", f"Host: {authority}", "Connection: close",
            "Content-Type: application/json", "Accept: application/json, text/event-stream",
            f"Content-Length: {len(body)}",
        ]
        if initialized:
            headers.append(f"MCP-Protocol-Version: {VERSION}")
        if session is not None:
            headers.append(f"MCP-Session-Id: {session}")
        writer.write(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body)
        await writer.drain()

        raw = await reader.readuntil(b"\r\n\r\n")
        if len(raw) > MAX_HEADERS:
            raise ProbeError("headers_too_large")
        status, *lines = raw[:-4].split(b"\r\n")
        match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?", status)
        if not match:
            raise ProbeError("invalid_http")
        code = int(match[1])
        fields = {}
        for line in lines:
            name, sep, value = line.partition(b":")
            if not sep or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
                raise ProbeError("invalid_http")
            name = name.lower()
            if name in fields and name in {
                b"content-length", b"content-type", b"transfer-encoding",
                b"content-encoding", b"mcp-session-id",
            }:
                raise ProbeError("invalid_http")
            fields[name] = value.strip(b" \t")
        size = fields.get(b"content-length")
        transfer = fields.get(b"transfer-encoding", b"").lower()
        if (b"transfer-encoding" in fields and (not transfer or size is not None)) or (
            size is not None and not re.fullmatch(rb"[0-9]{1,10}", size)
        ):
            raise ProbeError("invalid_http")
        if 300 <= code < 400:
            raise ProbeError("redirect")
        status_codes = {400: "http_bad_request", 401: "http_unauthorized",
                        403: "http_forbidden", 404: "http_not_found",
                        405: "http_method_not_allowed", 406: "http_not_acceptable",
                        415: "http_unsupported_media_type", 429: "http_rate_limited"}
        if code in status_codes:
            raise ProbeError(status_codes[code])
        if 500 <= code < 600:
            raise ProbeError("http_server_error")
        if initialized:
            if code != 202 or transfer not in (b"", b"chunked") or (size is not None and int(size) != 0):
                raise ProbeError("notification_rejected")
            if transfer == b"chunked":
                await read_chunks(reader, limit=0)
            elif size is None and await reader.read(1):
                raise ProbeError("notification_rejected")
            return None
        if code == 202:
            raise ProbeError("initialize_unexpected_202")
        if code != 200:
            raise ProbeError("http_status")
        media = fields.get(b"content-type", b"").split(b";", 1)[0].strip().lower()
        if media not in (b"application/json", b"text/event-stream"):
            raise ProbeError("unexpected_media_type")
        if fields.get(b"content-encoding", b"identity").lower() != b"identity":
            raise ProbeError("unsupported_encoding")
        if media == b"text/event-stream":
            data = await read_sse(reader, transfer, size)
            return data, fields.get(b"mcp-session-id"), target
        data = bytearray()
        async for block in body_bytes(reader, transfer, size):
            data.extend(block)
        return parse_json(data), fields.get(b"mcp-session-id"), target
    finally:
        writer.close()


async def read_chunks(reader, limit=MAX_BODY):
    async for _ in body_bytes(reader, b"chunked", None, limit):
        pass


async def body_bytes(reader, transfer, length, limit=MAX_BODY):
    """Decode bounded HTTP body framing incrementally."""
    total = 0
    if transfer == b"chunked":
        for _ in range(1024):
            line = await reader.readuntil(b"\r\n")
            number, separator, extensions = line[:-2].partition(b";")
            if not limit and separator:
                token = rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
                quoted = rb'"(?:[\t !#-\[\]-~\x80-\xff]|\\[\t -~\x80-\xff])*"'
                extension = token + rb'(?:[ \t]*=[ \t]*(?:' + token + b'|' + quoted + rb'))?'
                if not re.fullmatch(extension + rb'(?:[ \t]*;[ \t]*' + extension + rb')*',
                                    extensions.strip(b" \t")):
                    raise ProbeError("invalid_http")
                number = number.rstrip(b" \t")
            if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", number):
                raise ProbeError("invalid_http")
            size = int(number, 16)
            if not size:
                if limit:
                    if await reader.readuntil(b"\r\n") != b"\r\n":
                        raise ProbeError("trailers_unsupported")
                else:
                    await read_notification_trailers(reader)
                return
            if size > limit - total:
                raise ProbeError("body_too_large" if limit else "notification_rejected")
            block = await reader.readexactly(size)
            if await reader.readexactly(2) != b"\r\n":
                raise ProbeError("invalid_http")
            total += size
            yield block
        raise ProbeError("too_many_chunks")
    if transfer:
        raise ProbeError("unsupported_encoding")
    remaining = int(length) if length is not None else None
    if remaining is not None and remaining > MAX_BODY:
        raise ProbeError("body_too_large")
    while remaining is None or remaining:
        limit = min(4096, MAX_BODY + 1 - total)
        if remaining is not None:
            limit = min(limit, remaining)
        block = await reader.read(limit)
        if not block:
            if remaining:
                raise ProbeError("incomplete_response")
            return
        total += len(block)
        if total > MAX_BODY:
            raise ProbeError("body_too_large")
        if remaining is not None:
            remaining -= len(block)
        yield block


async def read_notification_trailers(reader):
    total = 0
    while True:
        line = await reader.readuntil(b"\r\n")
        total += len(line)
        if total > MAX_HEADERS:
            raise ProbeError("headers_too_large")
        if line == b"\r\n":
            return
        match = re.fullmatch(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[\t -~\x80-\xff]*\r\n", line)
        if not match or match[1].lower() in {b"content-length", b"transfer-encoding"}:
            raise ProbeError("invalid_http")


async def read_sse(reader, transfer, length):
    """Accept a bounded MESSAGE event; never respond to callbacks or reconnect."""
    line = bytearray()
    data_lines = []
    event_name = ""
    skip_lf = False
    first_line = True
    events = 0
    has_event_id = False  # Record only presence, not the server-provided value.
    pending_id = None
    block_started = False
    async for block in body_bytes(reader, transfer, length):
        for byte in block:
            if skip_lf:
                skip_lf = False
                if byte == 10:
                    continue
            if byte not in (10, 13):
                line.append(byte)
                if len(line) > MAX_SSE_LINE:
                    raise ProbeError("sse_line_too_large")
                continue
            skip_lf = byte == 13
            try:
                text = bytes(line).decode("utf-8-sig" if first_line else "utf-8")
            except UnicodeError:
                raise ProbeError("invalid_sse") from None
            first_line = False
            line.clear()
            if text:
                block_started = True
                if text.startswith(":"):
                    continue
                field, sep, value = text.partition(":")
                if value.startswith(" "):
                    value = value[1:]
                if field == "data":
                    data_lines.append(value)
                elif field == "event":
                    event_name = value
                elif field == "id" and "\x00" not in value:
                    pending_id = bool(value)
                # retry/unknown fields have no effect; never reconnect or echo an ID.
                continue

            if not block_started:
                continue
            events += 1
            if events > MAX_SSE_EVENTS:
                raise ProbeError("sse_event_limit")
            block_started = False
            if pending_id is not None:
                has_event_id = pending_id
                pending_id = None
            payload = "\n".join(data_lines)
            name = event_name
            data_lines.clear()
            event_name = ""
            if name == "endpoint":
                raise ProbeError("sse_event_unsupported")
            if payload:
                if name not in ("", "message"):
                    continue
                try:
                    message = json.loads(payload, object_pairs_hook=unique_object,
                                         parse_constant=invalid_constant)
                except (ValueError, RecursionError):
                    raise ProbeError("malformed_json_in_sse") from None
                if isinstance(message, list):
                    raise ProbeError("batch_not_allowed")
                if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                    raise ProbeError("invalid_response")
                if "method" in message:
                    # Do not execute or answer server-initiated requests.
                    if "id" in message:
                        raise ProbeError("server_request_unsupported")
                    if (not isinstance(message.get("method"), str)
                            or "result" in message or "error" in message):
                        raise ProbeError("invalid_response")
                    continue
                return message
    # Do not dispatch an event unless a blank line terminated it.
    if line or block_started:
        raise ProbeError("truncated_sse_event")
    if has_event_id:
        raise ProbeError("resumable_disconnect_detected")
    raise ProbeError("sse_no_response")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def invalid_constant(_):
    raise ValueError


def parse_json(data):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=invalid_constant)
    except (ValueError, RecursionError):
        raise ProbeError("invalid_response") from None


async def handshake(target, timeout):
    phase = "initialize"
    try:
        async with asyncio.timeout(timeout):
            response, session, target = await post(target, {
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {
                    "protocolVersion": VERSION, "capabilities": {},
                    "clientInfo": {"name": "noctua-doctor", "version": "0.3.2"},
                },
            })
            if isinstance(response, list):
                raise ProbeError("batch_not_allowed")
            if not isinstance(response, dict) or response.get("jsonrpc") != "2.0" or "method" in response:
                raise ProbeError("invalid_response")
            if type(response.get("id")) is not int or response["id"] != 1:
                raise ProbeError("wrong_id")
            if "error" in response:
                error = response["error"]
                if ("result" in response or not isinstance(error, dict)
                        or type(error.get("code")) is not int
                        or not isinstance(error.get("message"), str)):
                    raise ProbeError("invalid_response")
                raise ProbeError("rpc_error")
            result = response.get("result")
            if not isinstance(result, dict):
                raise ProbeError("invalid_response")
            info = result.get("serverInfo")
            version = result.get("protocolVersion")
            if (not isinstance(result.get("capabilities"), dict)
                    or not isinstance(version, str) or not isinstance(info, dict)
                    or any(not isinstance(info.get(key), str) for key in ("name", "version"))):
                raise ProbeError("invalid_response")
            if version != VERSION:
                raise ProbeError("incompatible_version")
            if session is not None and not re.fullmatch(rb"[!-~]{1,256}", session):
                raise ProbeError("invalid_session_id")
            phase = "initialized"
            await post(target, {"jsonrpc": "2.0", "method": "notifications/initialized"},
                       session.decode("ascii") if session is not None else None, initialized=True)
    except ProbeError as exc:
        code = exc.args[0]
    except TimeoutError:
        code = "timeout"
    except ConnectionRefusedError:
        code = "connection_refused"
    except asyncio.LimitOverrunError:
        code = "framing_limit"
    except asyncio.IncompleteReadError:
        code = "incomplete_response"
    except OSError:
        code = "io_error"
    else:
        return {"status": "confirmed", "code": "ok", "phase": phase}
    return {"status": "inconclusive", "code": code, "phase": phase}


def probe_mcp(url: str, timeout: float = 1.0) -> dict:
    """Probe one endpoint synchronously with a shared deadline of at most 5 seconds."""
    if type(timeout) not in (int, float) or not 0 < timeout <= 5 or not math.isfinite(timeout):
        return {"status": "rejected", "code": "invalid_timeout", "phase": "input"}
    try:
        target = endpoint(url)
    except ProbeError:
        return {"status": "rejected", "code": "invalid_url", "phase": "input"}
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(handshake(target, timeout))
    return {"status": "inconclusive", "code": "running_event_loop", "phase": "input"}
