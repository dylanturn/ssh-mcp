# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

ssh-mcp is a FastMCP-based MCP server that lets AI agents SSH into remote Linux systems. It exposes eight tools: `execute_ssh_command`, `read_command_output`, `upload_file`, `download_file`, `find`, `systemd_service`, `reboot`, and `ping`. All configuration is via `SSH_MCP_` prefixed environment variables (see `config.py`). The primary security control is a CIDR allowlist (`SSH_MCP_ALLOWED_CIDRS`) — when empty, all connections are denied.

## Commands

```bash
# Install (editable, with dev deps)
pip install -e ".[dev]"

# Run tests
pytest

# Run a single test
pytest tests/test_security.py::test_name

# Run the server (STDIO, default)
SSH_MCP_ALLOWED_CIDRS="10.0.0.0/8" ssh-mcp

# Run the server (HTTP)
SSH_MCP_ALLOWED_CIDRS="10.0.0.0/8" ssh-mcp --transport streamable-http --port 8080

# Lint (ruff is configured in pyproject.toml)
ruff check src/ tests/
```

## Architecture

The source lives in `src/ssh_mcp/` with five modules:

- **`server.py`** — FastMCP tool definitions (`@mcp.tool()` decorators) and CLI entry point (`main()`). Each tool validates the host via `security.validate_host()` before delegating to `connection.py`. The `mcp` FastMCP instance is the module-level singleton. `read_command_output` is the one tool with no `host` parameter and therefore no `validate_host()` call — it only reads data the agent already caused to be produced through a validated call.
- **`connection.py`** — SSH connection pool (`ConnectionPool` class) and command execution. `execute_command()` wraps the remote command in a bash snippet that emits the PID via a stderr sentinel (`__SSH_MCP_PID__:`), enabling SIGTERM→SIGKILL timeout handling. File transfers (`put_file`/`get_file`) use SFTP through the same pool.
- **`output_store.py`** — on-disk spool for oversized output. `OutputStore.store()` writes a payload plus a JSON metadata sidecar to the spool directory and returns an `OutputMeta` with an `output_id`; `read()` serves head/tail/slice/grep/full slices of it. Entries are swept by TTL and by total size on every write. Output ids are validated against `^out_[0-9a-f]{12}$` before touching the filesystem, so a model-supplied id can never escape the spool directory.
- **`security.py`** — CIDR allowlist validation. `validate_host()` resolves hostnames to IPs before checking against allowed CIDRs (DNS-then-IP to prevent bypass).
- **`config.py`** — `pydantic-settings` `Settings` class with a process-wide singleton (`get_settings()`). All env vars use the `SSH_MCP_` prefix.

### Output spooling

Two limits that are easy to confuse:

- **`SSH_MCP_MAX_OUTPUT_BYTES`** (10 MiB) is the *capture cap*. Data beyond it is discarded and `truncated` is set — this is **data loss**.
- **`SSH_MCP_INLINE_OUTPUT_LIMIT`** (10 KB) is the *transport threshold*. Payloads above it are spooled to disk and the tool returns a head/tail preview plus an `output_id` — this loses **nothing**.

The spool decision lives in `server.py` (`_maybe_spool()`), not in `connection.py`. Keeping it at the server layer means one code path serves `execute_ssh_command`, `download_file`, and `find` uniformly — `find` in particular needs the complete stdout to parse before anything is spooled — and it keeps the transport layer free of filesystem concerns.

Key patterns:
- `Settings`, `ConnectionPool`, and `OutputStore` all use module-level singletons with `reset_*()` functions for test isolation. Tests point the spool at `tmp_path` via `SSH_MCP_SPOOL_DIR`.
- Tests use `pytest-asyncio` with `asyncio_mode = "auto"` and `pytest-mock` for patching paramiko.
- Build system is Hatchling (`pyproject.toml`). Entry point: `ssh-mcp = "ssh_mcp.server:main"`.
- Ruff lint rules: `E`, `F`, `I`, `UP`.
