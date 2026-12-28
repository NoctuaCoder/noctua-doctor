#!/usr/bin/env python3
"""Noctua Doctor: privacy-first, read-only MCP configuration diagnostics."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import stat
import re
import shutil
import socket
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

from .mcp_probe import probe_mcp

VERSION = "0.4.0"
MAX_MCP_PROBES = 10
MAX_CONFIG_BYTES = 2 * 1024 * 1024
SECRET_KEY = re.compile(r"(?:token|secret|password|api[_-]?key|authorization|credential|access[_-]?key)", re.I)
ENV_REFERENCE = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}")
MANAGED_REFERENCE = re.compile(r"\$\{(?:input|command|config|workspaceFolder|userHome)(?::[^}]+)?\}")
SENSITIVE_ARG = re.compile(r"^--?(?:api[-_]?key|token|secret|password|authorization|credential)(?:=|$)", re.I)
TRANSPORT_TYPES = {"stdio", "http", "streamable-http", "streamable_http", "sse"}
PACKAGE_RUNNERS = {"npx", "npm", "uvx", "uv", "bunx", "pnpm", "yarn", "pipx", "docker", "podman"}


class ConfigError(Exception):
    """Error carrying only a fixed, safe message, never input data."""


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError("Duplicate JSON key; fix the configuration before scanning.")
        result[key] = value
    return result


def load_config(path: Path):
    try:
        def open_regular(filename, flags):
            fd = os.open(filename, flags | getattr(os, "O_NONBLOCK", 0))
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ConfigError("Configuration must be a regular file.")
                return fd
            except BaseException:
                os.close(fd)
                raise

        with open(path, "rb", opener=open_regular) as handle:
            raw = handle.read(MAX_CONFIG_BYTES + 1)
    except (OSError, ValueError):
        raise ConfigError("Cannot read the specified configuration file.") from None
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError("Configuration exceeds the 2 MiB inspection limit.")
    try:
        if path.suffix.lower() == ".toml":
            data = tomllib.loads(raw.decode("utf-8-sig"))
        else:
            data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=no_duplicate_keys)
    except (ValueError, UnicodeError, RecursionError):
        raise ConfigError("Invalid JSON/TOML syntax; validate it in your editor.") from None
    if not isinstance(data, dict):
        raise ConfigError("Configuration root must be an object or TOML table.")
    candidates = [k for k in ("mcpServers", "servers", "mcp_servers") if k in data]
    if len(candidates) != 1:
        raise ConfigError("Expected exactly one MCP server table: mcpServers, servers, or mcp_servers.")
    entries = data[candidates[0]]
    if not isinstance(entries, dict):
        raise ConfigError("MCP server table must be an object or TOML table.")
    return entries


def finding(level, code, message):
    return {"level": level, "code": code, "message": message}


def reference_state(value, environ):
    if not isinstance(value, str):
        return False, False, False
    managed = bool(MANAGED_REFERENCE.search(value))
    refs = ENV_REFERENCE.findall(MANAGED_REFERENCE.sub("", value))
    missing = any(not environ.get(ref) for ref in refs)
    return bool(refs), managed, missing


def inspect_references(values, result, environ):
    refs = managed = missing = False
    for value in values:
        has_refs, has_managed, has_missing = reference_state(value, environ)
        refs |= has_refs
        managed |= has_managed
        missing |= has_missing
    if missing:
        result.append(finding("warning", "ENV_REFERENCE_UNRESOLVED", "At least one environment reference is unset or empty in this process; check the MCP client's environment."))
    if managed:
        result.append(finding("info", "HOST_REFERENCE", "A client-managed reference is present; resolve it using the selected MCP host."))
    if refs and not missing:
        result.append(finding("info", "ENV_REFERENCE_PRESENT", "Referenced environment variables are present in this process; values are not inspected or printed."))


def is_literal(value):
    # A client-managed substitution is not treated as a literal secret.
    return isinstance(value, str) and bool(value.strip()) and not re.fullmatch(r"\$\{[^{}]+\}", value.strip())


def executable_found(command, base_dir):
    # Never expand shell input or execute the configured command.
    if "/" in command or "\\" in command:
        path = Path(command).expanduser()
        if not path.is_absolute():
            path = base_dir / path
        return path.is_file() and os.access(path, os.X_OK)
    return shutil.which(command) is not None


def local_tcp_probe(host, port, timeout):
    # Only literal loopback addresses are used; no external DNS/network requests.
    endpoints = ["127.0.0.1", "::1"] if host.lower() == "localhost" else [host]
    for address in endpoints:
        try:
            with socket.create_connection((address, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def inspect_server(entry, index, base_dir, environ, probe_local=False, timeout=0.7, mcp_budget=None, tcp_budget=None):
    result = []
    transport = "unknown"
    if not isinstance(entry, dict):
        return {"server": index, "transport": transport, "findings": [finding("error", "ENTRY_TYPE", "Server entry must be an object or TOML table.")]}
    if entry.get("enabled") is False or entry.get("disabled") is True:
        return {"server": index, "transport": "disabled", "findings": [finding("info", "DISABLED", "Server is marked disabled; launch and connection checks skipped.")]}

    command, url = entry.get("command"), entry.get("url")
    kind = entry.get("type", entry.get("transport"))
    if kind is not None and (not isinstance(kind, str) or kind not in TRANSPORT_TYPES):
        result.append(finding("warning", "UNKNOWN_TRANSPORT", "Transport type is not recognized by this preflight."))
    args = entry.get("args", [])
    env = entry.get("env", {})
    headers = entry.get("headers", entry.get("http_headers", {}))
    refs = [command, url, entry.get("cwd")]
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        result.append(finding("error", "ARGS_TYPE", "Launch arguments must be an array of strings."))
        args = []
    refs.extend(args)
    for table, code in [(env, "ENV_TYPE"), (headers, "HEADERS_TYPE")]:
        if not isinstance(table, dict) or not all(isinstance(v, str) for v in table.values()):
            result.append(finding("error", code, "Environment/header entries must be a mapping of string values."))
        else:
            refs.extend(table.values())
    if isinstance(env, dict) and any(SECRET_KEY.search(str(k)) and is_literal(v) for k, v in env.items()):
        result.append(finding("warning", "LITERAL_ENV_SECRET", "Possible credential stored directly in the configuration's environment table. Prefer a supported secret reference."))
    if isinstance(headers, dict) and any(is_literal(v) for k, v in headers.items() if SECRET_KEY.search(str(k)) or str(k).lower() in {"cookie", "set-cookie"}):
        result.append(finding("warning", "LITERAL_HEADER_SECRET", "Possible credential stored directly in HTTP headers. Prefer the client's secure secret mechanism."))
    for i, arg in enumerate(args):
        if SENSITIVE_ARG.match(arg):
            val = arg.split("=", 1)[1] if "=" in arg else (args[i+1] if i+1 < len(args) else "")
            if is_literal(val):
                result.append(finding("warning", "LITERAL_ARG_SECRET", "Possible credential passed as a literal command-line argument. It may be visible to other local processes."))
                break
    token_env = entry.get("bearer_token_env_var")
    if token_env is not None:
        if not isinstance(token_env, str) or not token_env.strip():
            result.append(finding("error", "TOKEN_ENV_TYPE", "Bearer-token environment reference must be a nonempty variable name."))
        elif not environ.get(token_env):
            result.append(finding("warning", "TOKEN_ENV_MISSING", "Bearer-token environment variable is unset or empty in this process."))
    env_headers = entry.get("env_http_headers", {})
    if not isinstance(env_headers, dict) or not all(isinstance(v, str) and v.strip() for v in env_headers.values()):
        result.append(finding("error", "ENV_HEADERS_TYPE", "Environment header references must map header names to variable names."))
    elif any(not environ.get(v) for v in env_headers.values()):
        result.append(finding("warning", "ENV_HEADER_MISSING", "A header environment variable is unset or empty in this process."))
    for key in ("env_vars",):
        if key in entry:
            names = entry[key]
            if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                result.append(finding("error", "ENV_VARS_TYPE", "Forwarded environment variable list must be an array of strings."))
            elif any(not environ.get(n) for n in names):
                result.append(finding("warning", "FORWARDED_ENV_MISSING", "A forwarded variable is unset or empty in this process."))
    inspect_references(refs, result, environ)

    if command is not None and url is not None:
        result.append(finding("error", "AMBIGUOUS_TRANSPORT", "Both command and URL are present; select one transport."))
    elif command is not None:
        transport = "stdio"
        if kind in ("http", "streamable-http", "streamable_http", "sse"):
            result.append(finding("error", "TRANSPORT_MISMATCH", "HTTP transport declared with a stdio command."))
        if not isinstance(command, str) or not command.strip():
            result.append(finding("error", "COMMAND_INVALID", "The launch command must be a nonempty string."))
        elif reference_state(command, environ)[0] or reference_state(command, environ)[1]:
            result.append(finding("info", "COMMAND_DYNAMIC", "Command contains substitutions; executable lookup skipped."))
        else:
            try:
                found = executable_found(command, base_dir)
            except (OSError, ValueError, RuntimeError):
                found = False
            if found:
                result.append(finding("pass", "COMMAND_FOUND", "Configured executable is available to this process."))
            else:
                result.append(finding("error", "COMMAND_NOT_FOUND", "Executable is not available on PATH or at the configured path on this machine."))
            if Path(command).name.lower().removesuffix(".exe") in PACKAGE_RUNNERS:
                result.append(finding("info", "PACKAGE_RUNNER", "Package/container runner detected; package or image availability was not verified. Nothing was installed or launched."))
        cwd = entry.get("cwd")
        if cwd is not None:
            if not isinstance(cwd, str) or not cwd.strip():
                result.append(finding("error", "CWD_INVALID", "Working directory must be a nonempty path."))
            elif not any(reference_state(cwd, environ)[:2]):
                try:
                    p = Path(cwd).expanduser()
                    p = p if p.is_absolute() else base_dir / p
                    if not p.is_dir():
                        result.append(finding("warning", "CWD_MISSING", "Configured working directory does not exist relative to the scan directory."))
                except (OSError, ValueError, RuntimeError):
                    result.append(finding("warning", "CWD_INVALID", "Working directory could not be inspected."))
        result.append(finding("info", "NO_EXECUTION", "Server command was not launched; MCP handshake, package dependencies and tool behavior remain unverified."))
    elif url is not None:
        transport = "http"
        if kind == "stdio":
            result.append(finding("error", "TRANSPORT_MISMATCH", "Stdio transport declared with an HTTP URL."))
        if not isinstance(url, str) or not url.strip():
            result.append(finding("error", "URL_INVALID", "HTTP endpoint must be a nonempty URL."))
        elif any(reference_state(url, environ)[:2]):
            result.append(finding("info", "URL_DYNAMIC", "URL contains substitutions; endpoint parsing and probing skipped."))
        else:
            try:
                parts = urlsplit(url)
                host = parts.hostname
                port = parts.port
                valid = parts.scheme in {"http", "https"} and bool(host) and port != 0 and not any(c.isspace() or ord(c)<32 for c in url)
            except (ValueError, UnicodeError):
                valid = False
            if not valid:
                result.append(finding("error", "URL_INVALID", "Endpoint must be a valid HTTP or HTTPS URL."))
            else:
                try:
                    loopback = host.lower() == "localhost" or ipaddress.ip_address(host).is_loopback
                except ValueError:
                    loopback = False
                result.append(finding("pass", "URL_VALID", "Endpoint has valid HTTP(S) syntax."))
                if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
                    result.append(finding("warning", "URL_MAY_CONTAIN_SECRET", "Endpoint contains user information, query parameters or a fragment; these may expose credentials. URL omitted from report."))
                if parts.scheme == "http" and not loopback:
                    result.append(finding("warning", "HTTP_UNENCRYPTED", "Non-loopback endpoint uses plain HTTP; prefer HTTPS when supported."))
                if probe_local and loopback and tcp_budget[0] <= 0:
                    result.append(finding("info", "TCP_BUDGET_SKIPPED", "Maximum ten TCP targets per scan reached."))
                elif probe_local and loopback:
                    tcp_budget[0] -= 1
                    # No requests, authentication, HTTP path, or MCP protocol traffic.
                    endpoint_port = port if port is not None else (443 if parts.scheme == "https" else 80)
                    if endpoint_port == 0:
                        result.append(finding("error", "PORT_INVALID", "Endpoint port cannot be zero."))
                    else:
                        reachable = local_tcp_probe(host, endpoint_port, timeout)
                        result.append(finding("pass" if reachable else "warning", "LOCAL_TCP_OPEN" if reachable else "LOCAL_TCP_UNREACHABLE", "Local TCP port accepted a connection; MCP protocol not verified." if reachable else "Local TCP port did not accept a connection; server may be stopped or listening elsewhere."))
                elif probe_local:
                    result.append(finding("info", "REMOTE_PROBE_SKIPPED", "Remote network probe intentionally skipped."))
                elif mcp_budget is None:
                    result.append(finding("info", "NETWORK_NOT_TESTED", "Endpoint was not contacted. TCP and MCP checks require explicit opt-in."))
                if mcp_budget is not None:
                    if not loopback:
                        result.append(finding("info", "MCP_REMOTE_SKIPPED", "Remote MCP endpoint was not contacted."))
                    elif parts.scheme != "http":
                        result.append(finding("info", "MCP_HTTPS_SKIPPED", "HTTPS MCP negotiation is not implemented; TLS was not downgraded."))
                    elif kind == "sse":
                        result.append(finding("info", "MCP_LEGACY_SSE_SKIPPED", "Legacy SSE transport was not contacted."))
                    elif (any(f["level"] == "error" for f in result)
                          or (kind is not None and kind not in ("http", "streamable-http", "streamable_http"))):
                        result.append(finding("info", "MCP_CONFIG_SKIPPED", "MCP probe skipped due to invalid or unsupported configuration."))
                    elif (parts.username is not None or parts.password is not None
                          or "?" in url or "#" in url
                          or any(k in entry and entry[k] not in ({}, None, "") for k in
                                 ("headers", "http_headers", "env_http_headers", "bearer_token_env_var", "auth", "oauth", "authentication", "token"))):
                        result.append(finding("info", "MCP_AUTH_SKIPPED", "Endpoint has headers, authentication settings or URL credentials; no MCP messages sent."))
                    elif mcp_budget[0] <= 0:
                        result.append(finding("info", "MCP_BUDGET_SKIPPED", "Maximum ten MCP probes per scan reached."))
                    else:
                        mcp_budget[0] -= 1
                        outcome = probe_mcp(url, timeout=1.0)
                        code = outcome["code"]
                        if outcome["status"] == "confirmed":
                            result.append(finding("pass", "MCP_INITIALIZED", "MCP 2025-11-25 initialization and initialized notification confirmed; tool behavior and security not tested."))
                        elif outcome["status"] == "rejected":
                            result.append(finding("info", "MCP_ENDPOINT_UNSUPPORTED", "Endpoint is outside the supported unauthenticated loopback HTTP subset; no MCP messages sent."))
                        else:
                            result.append(finding("warning", "MCP_INCONCLUSIVE", "MCP initialization not confirmed (" + code + "); this does not prove the server is broken."))
    else:
        result.append(finding("error", "MISSING_TRANSPORT", "Server has neither a launch command nor an HTTP endpoint."))
    return {"server": index, "transport": transport, "findings": result}


def scan(path, *, probe_local=False, probe_mcp_local=False, timeout=0.7, environ=None, base_dir=None):
    env = os.environ if environ is None else environ
    entries = load_config(Path(path))
    # Names, paths, commands, args, headers, URL components and environment values
    # never enter the report. Numeric indices follow the configuration's order.
    mcp_budget = [MAX_MCP_PROBES] if probe_mcp_local else None
    tcp_budget = [10] if probe_local else None
    servers = [inspect_server(entry, idx, Path.cwd() if base_dir is None else Path(base_dir), env, probe_local, timeout, mcp_budget, tcp_budget)
               for idx, entry in enumerate(entries.values(), 1)]
    totals = {level: 0 for level in ("error", "warning", "pass", "info")}
    for server in servers:
        for item in server["findings"]:
            totals[item["level"]] += 1
    mode = "local-tcp+mcp" if probe_local and probe_mcp_local else "local-mcp" if probe_mcp_local else "local-tcp" if probe_local else "static-only"
    return {"tool": "Noctua Doctor", "version": VERSION, "mode": mode, "servers": servers, "summary": totals}


def render(report):
    out = [f"NOCTUA / DOCTOR  {VERSION}", "Read-only MCP diagnostics   |   redacted by design", f"Mode: {report['mode']}", ""]
    if not report["servers"]:
        out.append("No configured MCP servers.")
    for server in report["servers"]:
        out.append(f"  SERVER {server['server']:02d} / {server['transport'].upper()}")
        for item in server["findings"]:
            out.append(f"    [{item['level'].upper():7}] {item['code']}: {item['message']}")
        out.append("")
    counts = report["summary"]
    out.append("SUMMARY | " + " / ".join(f"{number} {level}" for level, number in counts.items()))
    out.append("This report is a limited preflight; even successful MCP initialization is not proof of tool behavior or server security.")
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only MCP configuration preflight (JSON or Codex TOML).")
    parser.add_argument("config", type=Path, help="Explicit MCP config file; no automatic search.")
    parser.add_argument("--json", action="store_true", help="Emit a redacted JSON report.")
    parser.add_argument("--probe-local", action="store_true", help="Opt in to loopback TCP only; no HTTP/MCP requests.")
    parser.add_argument("--probe-mcp-local", action="store_true", help="Explicitly initialize unauthenticated loopback HTTP MCP (2025-11-25 JSON/SSE response); no tool calls. Use only trusted endpoints.")
    parser.add_argument("--strict", action="store_true", help="Return exit status 1 if warnings are present.")
    parser.add_argument("--version", action="version", version=VERSION)
    opts = parser.parse_args(argv)
    try:
        report = scan(opts.config, probe_local=opts.probe_local, probe_mcp_local=opts.probe_mcp_local)
    except ConfigError as err:
        # ConfigError messages are fixed strings. No tracebacks or input snippets.
        output = {"tool": "Noctua Doctor", "version": VERSION, "error": str(err)}
        print(json.dumps(output, indent=2) if opts.json else "NOCTUA / DOCTOR\n[ERROR] " + str(err))
        return 2
    print(json.dumps(report, indent=2) if opts.json else render(report))
    return 1 if report["summary"]["error"] or (opts.strict and report["summary"]["warning"]) else 0


if __name__ == "__main__":
    sys.exit(main())
