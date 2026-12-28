# NOCTUA / DOCTOR
### Local MCP configuration and protocol preflight
**v0.4.0 · MIT licensed · Python 3.11+ · zero runtime dependencies**

[![Tests](https://github.com/NoctuaCoder/noctua-doctor/actions/workflows/test.yml/badge.svg)](https://github.com/NoctuaCoder/noctua-doctor/actions/workflows/test.yml)

*Find configuration problems before launching an AI integration.*

MCP configurations often fail for mundane reasons: the launching executable
is missing, the selected transport is inconsistent, a variable is not available
in the current environment, or a local endpoint isn't listening. Noctua Doctor
checks those conditions locally and produces a compact report without including
raw configuration values.

## Quick start (no installation)

Use the included portable app with Python 3.11 or later:

```sh
python3 dist/noctua-doctor.pyz --version
python3 dist/noctua-doctor.pyz examples/demo.json
```

On Windows, use `py -3.11` (or a newer installed Python) instead of `python3`.

## Install from the GitHub Release

Download `noctua_doctor-0.4.0-py3-none-any.whl` (and optionally `SHA256SUMS`) from [GitHub Releases](https://github.com/NoctuaCoder/noctua-doctor/releases). Create a virtual environment and install the downloaded wheel without contacting a package index:

```sh
sha256sum -c SHA256SUMS --ignore-missing
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --no-index --no-deps noctua_doctor-0.4.0-py3-none-any.whl
noctua-doctor --version
noctua-doctor examples/demo.json
```

Windows PowerShell: create the environment with `py -3.11 -m venv .venv`, then run `.venv\Scripts\python.exe -m pip install --no-index --no-deps noctua_doctor-0.4.0-py3-none-any.whl` and `.venv\Scripts\noctua-doctor.exe --version`.
*(When installing from a local git clone, the built wheel lives under `dist/`.)*
The CLI reads the selected file. Installing does not create or change MCP configuration.

## Try from source (no installation)

```sh
python3 -m noctua_doctor examples/demo.json
python3 -m noctua_doctor examples/codex-demo.toml
python3 -m noctua_doctor examples/demo.json --json
```

The examples are deliberately broken and use **fictional** credential-like
strings. An exit status of 1 is expected for the first example.

Scan an explicit file on your own computer:
```sh
python3 -m noctua_doctor /path/to/mcp.json
python3 -m noctua_doctor /path/to/config.toml --json > doctor-report.json
```

Explicitly opt in to a TCP-only loopback check:
```sh
python3 -m noctua_doctor /path/to/mcp.json --probe-local
```

The default mode never connects to the network and never starts a configured
server. The optional probe attempts TCP connection to literal loopback IPs or
localhost only; it sends **no** HTTP, MCP, authentication or tool requests.
Remote endpoints remain uncontacted.

**Opt-in MCP negotiation for a trusted, unauthenticated local endpoint (JSON or SSE response).**

```sh
python3 -m noctua_doctor /path/to/mcp.json --probe-mcp-local
# Compare TCP reachability and MCP initialization separately:
python3 -m noctua_doctor /path/to/mcp.json --probe-local --probe-mcp-local --json
```

The new mode sends an MCP 2025-11-25 JSON-RPC initialization and, if successful,
the initialized notification to the same endpoint. It supports a narrow HTTP
subset: exact 127.0.0.1, [::1], or localhost (IPv4 first, IPv6 fallback only before an initialize request is sent); no HTTPS
downgrade, authentication, redirects, proxies, query strings or fragments.
Recognized authentication/header configurations are skipped. At most ten
negotiations per scan, with a one-second total timeout per endpoint. No tools,
resources or prompts are requested. Because initialization contacts a server and
may create server-side session state/logs, use only a trusted endpoint that you
own or have permission to test. Sessions are not explicitly deleted. Endpoint
paths are sent to the selected local service, but aren't printed.

`MCP_INITIALIZED` means the negotiated version, JSON-RPC response and initialized
notification were accepted. `MCP_INCONCLUSIVE` is a warning, not proof of a broken
server: legacy SSE, unsupported streaming behavior, different protocol versions, access
requirements, timeouts and unsupported HTTP behavior are possible. The normal
TCP-only mode continues to send no HTTP messages.

Since v0.3: bounded parsing of an SSE response to the Streamable HTTP POST
(including chunked framing, comments, event primers and multiline data).
The probe accepts a complete JSON-RPC response event, closes the stream and
sends the initialized notification. Limits: 64 KiB response bytes, 16 KiB
per SSE line, 64 significant SSE blocks, 1024 chunks, and the shared deadline. It does not
reconnect, resume streams, use GET, follow legacy endpoint events, or answer
server-initiated requests. Notifications can be ignored. Unsupported/malformed
responses are inconclusive. v0.3.2 distinguishes truncated events, resumable disconnects, unsupported batches, malformed SSE JSON and common HTTP errors. A usable event ID is tracked only as a boolean; no raw IDs are reported or replayed. This is not a general-purpose MCP client.

## Supported config families

| Input format | Table | Supported fields |
|---|---|---|
| JSON | `mcpServers` (common MCP client layout) | command, args, env, cwd, url, headers, type/transport, enabled/disabled |
| JSON | `servers` (VS Code-style layout) | same supported fields |
| TOML | `mcp_servers` (Codex-style layout) | same core fields; env_vars, bearer_token_env_var, http_headers, env_http_headers |

This is a small compatibility subset, **not** each host's complete schema.
Client-managed substitutions are reported as unresolved by the Doctor rather
than executed. Environment-variable availability refers to the current Doctor
process rather than the target host's eventual environment. Relative paths are
interpreted against the current working directory; client launch directories
can differ. The executable itself is never launched. Package runners may be
found even if the underlying package or image is missing.

## Diagnostic report

- **ERROR**: configuration invalid, ambiguous transport, unavailable executable.
- **WARNING**: likely problem or possible credential exposure.
- **PASS**: one narrow check succeeded, not a server-health certification.
- **INFO**: untested capability, disabled entry or client-managed substitution.

Exit statuses: **0** = no errors, **1** = one or more errors (or any warning
with `--strict`), **2** = unreadable/malformed configuration or usage error.
The output deliberately numbers servers in input order rather than printing
names, paths, commands, arguments, endpoints, header values, environment names
or secret values. Match the ordinal back to the input locally.

## Security and limitations

- Reads only the explicitly selected config; does not scan the home directory.
- Static mode is read-only: no installation, config edits, command execution or telemetry. The explicitly opted-in MCP check may create server-side session state.
- Reports heuristic warnings for possible hardcoded credentials. It is **not**
  a complete secret scanner or a guarantee that a config is safe.
- Rich client-specific substitutions and nonstandard fields are not fully supported.
- A reachable TCP port does not establish protocol compatibility, successful
  authentication, or safety of the server; it could be an unrelated service.
- Reports do not echo config strings, but the number and type of configured
  servers and findings may still be sensitive. Review a report before sharing it.
- Remote checks, authentication, HTTPS, legacy SSE/reconnection, tool listing/calls,
  package validation, config discovery and a GUI are not implemented.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Test fixtures are synthetic. Tests cover JSON/TOML, malformed inputs,
redacted output, missing executables, disabled entries, optional loopback TCP
and ensuring a configured local command is not executed. The new synthetic
HTTP tests distinguish a normal open port from an MCP initialization, exercise
timeouts, framing limits, redirects, version/ID mismatch, auth skips and
redacted CLI output. No real user configuration is used in these tests.
76 tests passed on Linux with Python 3.12.16 and 3.13.5 (71 previous checks and five entry-point/demo checks). The IPv6 fallback was exercised with a simulated IPv4 refusal and a real IPv6 loopback handshake. SSE is verified with synthetic loopback responses, not an independently implemented external MCP server. The proposed GitHub CI workflow covers Python 3.11–3.14 on Linux, Windows and macOS; it has not run on GitHub. Cross-platform support is not yet independently verified.

## Demonstration

Run `python3 scripts/demo.py` from the source directory. It creates temporary synthetic configuration and two ephemeral loopback servers, verifies that the default scan sends no MCP messages, then opts in to the two probes. Both ports accept TCP, but only one implements MCP initialization. The output also flags a missing command and a fictional literal secret; identifiers, values and URLs stay out of the report. No third-party services, credentials, or real files are contacted.

Offline builds: `python3 scripts/build_zipapp.py` builds the portable app with the standard library. The wheel can be rebuilt in an environment with setuptools and wheel already installed using `python3 -m pip wheel --no-build-isolation --no-deps --no-index -w dist .`.

## References
- [WHATWG event stream parsing](https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream)
- [MCP lifecycle specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle)
- [MCP transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- [VS Code MCP server configuration](https://code.visualstudio.com/docs/copilot/customization/mcp-servers)

## Status
Released under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) for reporting guidance.
