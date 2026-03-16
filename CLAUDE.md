# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

ssh-mcp is a FastMCP-based MCP server that lets AI agents SSH into remote Linux systems. It exposes three tools: `execute_ssh_command`, `upload_file`, and `download_file`. All configuration is via `SSH_MCP_` prefixed environment variables (see `config.py`). The primary security control is a CIDR allowlist (`SSH_MCP_ALLOWED_CIDRS`) — when empty, all connections are denied.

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

The source lives in `src/ssh_mcp/` with four modules:

- **`server.py`** — FastMCP tool definitions (`@mcp.tool()` decorators) and CLI entry point (`main()`). Each tool validates the host via `security.validate_host()` before delegating to `connection.py`. The `mcp` FastMCP instance is the module-level singleton.
- **`connection.py`** — SSH connection pool (`ConnectionPool` class) and command execution. `execute_command()` wraps the remote command in a bash snippet that emits the PID via a stderr sentinel (`__SSH_MCP_PID__:`), enabling SIGTERM→SIGKILL timeout handling. File transfers (`put_file`/`get_file`) use SFTP through the same pool.
- **`security.py`** — CIDR allowlist validation. `validate_host()` resolves hostnames to IPs before checking against allowed CIDRs (DNS-then-IP to prevent bypass).
- **`config.py`** — `pydantic-settings` `Settings` class with a process-wide singleton (`get_settings()`). All env vars use the `SSH_MCP_` prefix.

Key patterns:
- Both `Settings` and `ConnectionPool` use module-level singletons with `reset_*()` functions for test isolation.
- Tests use `pytest-asyncio` with `asyncio_mode = "auto"` and `pytest-mock` for patching paramiko.
- Build system is Hatchling (`pyproject.toml`). Entry point: `ssh-mcp = "ssh_mcp.server:main"`.
- Ruff lint rules: `E`, `F`, `I`, `UP`.
