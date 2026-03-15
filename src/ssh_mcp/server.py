"""FastMCP server exposing SSH tools for remote Linux command execution.

Transport selection
-------------------
The server supports two transports, chosen via the ``SSH_MCP_TRANSPORT``
environment variable (or the ``--transport`` CLI flag):

* ``stdio``  (default) — standard MCP over stdin / stdout.
* ``streamable-http`` — HTTP server (use ``SSH_MCP_HOST`` / ``SSH_MCP_PORT``
  to configure the bind address).

Usage
-----
::

    # STDIO (default)
    python -m ssh_mcp.server

    # HTTP
    SSH_MCP_TRANSPORT=streamable-http SSH_MCP_PORT=8080 python -m ssh_mcp.server

    # Via the installed entry-point
    ssh-mcp --transport streamable-http --port 8080

Configuration
-------------
All configuration is through environment variables documented in
:mod:`ssh_mcp.config`.  The most important one is
``SSH_MCP_ALLOWED_CIDRS`` — the server **denies all connections** when it is
not set.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from typing import Annotated, Optional

from fastmcp import FastMCP
from pydantic import Field

from .config import get_settings
from .connection import execute_command, get_file, put_file
from .security import CIDRValidationError, validate_host

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

def _configure_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stderr,
    )


# ---------------------------------------------------------------------------
# FastMCP instance
# ---------------------------------------------------------------------------

mcp = FastMCP(
    "ssh-mcp",
    instructions=(
        "MCP server providing SSH access to remote Linux systems. "
        "Every tool requires specifying the target host and credentials. "
        "Connections are restricted to the configured CIDR allowlist."
    ),
)


# ---------------------------------------------------------------------------
# Shared annotation types
# ---------------------------------------------------------------------------

HostField = Annotated[str, Field(description="Hostname or IP address of the remote system.")]
UsernameField = Annotated[str, Field(description="SSH username to authenticate as.")]
PasswordField = Annotated[
    Optional[str],
    Field(default=None, description="SSH password. Omit when using key-based auth."),
]
KeyPathField = Annotated[
    Optional[str],
    Field(
        default=None,
        description=(
            "Absolute path to the SSH private key file on the *server*. "
            "Falls back to SSH_MCP_DEFAULT_KEY_PATH when omitted."
        ),
    ),
]
PortField = Annotated[int, Field(default=22, ge=1, le=65535, description="SSH port (default 22).")]


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


@mcp.tool()
def execute_ssh_command(
    host: HostField,
    username: UsernameField,
    command: Annotated[str, Field(description="Shell command to execute on the remote host.")],
    key_path: KeyPathField = None,
    port: PortField = 22,
    cwd: Annotated[
        Optional[str],
        Field(
            default=None,
            description=(
                "Working directory for this command. "
                "Does not persist across calls (stateless). "
                "Defaults to the user's home directory."
            ),
        ),
    ] = None,
    timeout: Annotated[
        Optional[int],
        Field(
            default=None,
            ge=1,
            description=(
                "Command timeout in seconds. "
                "Defaults to SSH_MCP_DEFAULT_TIMEOUT (30 s). "
                "Use a larger value for long operations such as package installs."
            ),
        ),
    ] = None,
    max_output_bytes: Annotated[
        Optional[int],
        Field(
            default=None,
            ge=1,
            description=(
                "Maximum combined stdout+stderr bytes to return. "
                "Output beyond this limit is silently dropped and "
                "``truncated`` will be set to ``true``. "
                "Defaults to SSH_MCP_MAX_OUTPUT_BYTES (1 MiB)."
            ),
        ),
    ] = None,
    sudo: Annotated[
        bool,
        Field(
            default=False,
            description=(
                "Run the command with elevated privileges via ``sudo``. "
                "The remote user must have NOPASSWD sudo configured."
            ),
        ),
    ] = False,
) -> dict:
    """Execute a shell command on a remote Linux host via SSH.

    Returns a dictionary with:

    - **stdout** (str): Standard output of the command.
    - **stderr** (str): Standard error of the command.
    - **exit_code** (int): Process exit code, or ``-1`` on timeout.
    - **timed_out** (bool): ``true`` if the command exceeded the timeout.
    - **truncated** (bool): ``true`` if output was cut off at *max_output_bytes*.
    - **duration_seconds** (float): Wall-clock execution time.
    """
    try:
        validate_host(host)
    except CIDRValidationError as exc:
        return {"error": str(exc)}

    result = execute_command(
        host=host,
        username=username,
        command=command,
        key_path=key_path,
        port=port,
        cwd=cwd,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        sudo=sudo,
    )
    return {
        "stdout": result.stdout,
        "stderr": result.stderr,
        "exit_code": result.exit_code,
        "timed_out": result.timed_out,
        "truncated": result.truncated,
        "duration_seconds": result.duration_seconds,
    }


@mcp.tool()
def upload_file(
    host: HostField,
    username: UsernameField,
    remote_path: Annotated[
        str,
        Field(description="Destination path on the remote host (absolute or relative to home)."),
    ],
    content: Annotated[
        str,
        Field(description="UTF-8 text content to write to the remote file."),
    ],
    key_path: KeyPathField = None,
    port: PortField = 22,
    sudo: Annotated[
        bool,
        Field(
            default=False,
            description=(
                "Write to a privileged path via ``sudo``. "
                "The file is staged to a temp location then moved with sudo. "
                "The remote user must have NOPASSWD sudo configured."
            ),
        ),
    ] = False,
) -> dict:
    """Upload a text file to a remote host over SFTP.

    Returns a dictionary with:

    - **success** (bool): ``true`` on success.
    - **remote_path** (str): The destination path that was written.
    - **bytes_written** (int): Number of bytes written.
    """
    try:
        validate_host(host)
    except CIDRValidationError as exc:
        return {"error": str(exc)}

    put_file(
        host=host,
        username=username,
        remote_path=remote_path,
        content=content,
        key_path=key_path,
        port=port,
        sudo=sudo,
    )
    return {
        "success": True,
        "remote_path": remote_path,
        "bytes_written": len(content.encode("utf-8")),
    }


@mcp.tool()
def download_file(
    host: HostField,
    username: UsernameField,
    remote_path: Annotated[
        str,
        Field(description="Path on the remote host to download."),
    ],
    key_path: KeyPathField = None,
    port: PortField = 22,
    max_bytes: Annotated[
        Optional[int],
        Field(
            default=None,
            ge=1,
            description=(
                "Maximum bytes to return. "
                "Defaults to SSH_MCP_MAX_OUTPUT_BYTES (1 MiB). "
                "If the file is larger, only the first *max_bytes* bytes are returned "
                "and ``truncated`` will be ``true``."
            ),
        ),
    ] = None,
    sudo: Annotated[
        bool,
        Field(
            default=False,
            description=(
                "Read a privileged file via ``sudo cat``. "
                "The remote user must have NOPASSWD sudo configured."
            ),
        ),
    ] = False,
) -> dict:
    """Download a text file from a remote host over SFTP.

    Returns a dictionary with:

    - **content** (str): UTF-8 decoded file contents.
    - **remote_path** (str): The path that was read.
    - **truncated** (bool): ``true`` if the file exceeded *max_bytes*.
    """
    try:
        validate_host(host)
    except CIDRValidationError as exc:
        return {"error": str(exc)}

    content, truncated = get_file(
        host=host,
        username=username,
        remote_path=remote_path,
        key_path=key_path,
        port=port,
        max_bytes=max_bytes,
        sudo=sudo,
    )
    return {
        "content": content,
        "remote_path": remote_path,
        "truncated": truncated,
    }


# ---------------------------------------------------------------------------
# Structured / safety tools
# ---------------------------------------------------------------------------

_FIND_SCRIPT = r"""
import json, os, pwd, stat, sys

path = sys.argv[1]
name = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None
ftype = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None
max_depth = int(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4] else None

results = []
for dirpath, dirnames, filenames in os.walk(path):
    depth = dirpath.replace(path, '', 1).count(os.sep)
    if max_depth is not None and depth >= max_depth:
        dirnames.clear()
    entries = []
    if ftype != 'd':
        entries += [(f, False) for f in filenames]
    if ftype != 'f':
        entries += [(d, True) for d in dirnames]
    for entry, is_dir in entries:
        if name and name not in entry:
            continue
        full = os.path.join(dirpath, entry)
        try:
            s = os.lstat(full)
            try:
                owner = pwd.getpwuid(s.st_uid).pw_name
            except KeyError:
                owner = str(s.st_uid)
            results.append({
                'path': full,
                'size': s.st_size,
                'mtime': int(s.st_mtime),
                'owner': owner,
                'type': 'd' if stat.S_ISDIR(s.st_mode) else ('l' if stat.S_ISLNK(s.st_mode) else 'f'),
                'mode': oct(stat.S_IMODE(s.st_mode)),
            })
        except OSError:
            pass
print(json.dumps(results))
"""


@mcp.tool()
def find(
    host: HostField,
    username: UsernameField,
    path: Annotated[str, Field(description="Directory to search in.")],
    name: Annotated[
        Optional[str],
        Field(default=None, description="Substring filter on file/directory names."),
    ] = None,
    file_type: Annotated[
        Optional[str],
        Field(
            default=None,
            description="Filter by type: 'f' for files, 'd' for directories, or omit for both.",
        ),
    ] = None,
    max_depth: Annotated[
        Optional[int],
        Field(default=None, ge=1, description="Maximum directory depth to recurse into."),
    ] = None,
    sudo: Annotated[
        bool,
        Field(
            default=False,
            description="Search privileged paths via sudo. Requires NOPASSWD sudo.",
        ),
    ] = False,
    key_path: KeyPathField = None,
    port: PortField = 22,
) -> dict:
    """Find files and directories on a remote host, returning structured JSON.

    Returns a dictionary with:

    - **results** (list): Each entry has ``path``, ``size``, ``mtime`` (epoch),
      ``owner``, ``type`` ('f'/'d'/'l'), and ``mode`` (octal string).
    - **count** (int): Number of entries found.
    """
    try:
        validate_host(host)
    except CIDRValidationError as exc:
        return {"error": str(exc)}

    # Build a remote python3 one-liner that does the walk and emits JSON.
    script_cmd = f"python3 -c {_shell_quote(_FIND_SCRIPT)} {_shell_quote(path)} {_shell_quote(name or '')} {_shell_quote(file_type or '')} {_shell_quote(str(max_depth) if max_depth else '')}"

    result = execute_command(
        host=host,
        username=username,
        command=script_cmd,
        key_path=key_path,
        port=port,
        sudo=sudo,
        timeout=60,
    )

    if result.exit_code != 0:
        return {"error": result.stderr or result.stdout, "exit_code": result.exit_code}

    try:
        entries = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"error": "Failed to parse find output", "raw_stdout": result.stdout}

    return {"results": entries, "count": len(entries)}


_SYSTEMCTL_ALLOWED_ACTIONS = frozenset({
    "start", "stop", "restart", "reload", "enable", "disable", "status",
})


@mcp.tool()
def systemd_service(
    host: HostField,
    username: UsernameField,
    unit: Annotated[str, Field(description="Systemd unit name (e.g. 'nginx', 'sshd.service').")],
    action: Annotated[
        str,
        Field(
            description=(
                "Action to perform: 'start', 'stop', 'restart', 'reload', "
                "'enable', 'disable', or 'status'."
            ),
        ),
    ] = "status",
    key_path: KeyPathField = None,
    port: PortField = 22,
) -> dict:
    """Manage a systemd service on a remote host.

    Returns a dictionary with:

    - **active_state** (str): e.g. 'active', 'inactive', 'failed'.
    - **sub_state** (str): e.g. 'running', 'dead', 'exited'.
    - **enabled** (str): e.g. 'enabled', 'disabled', 'static'.
    - **description** (str): Unit description.
    - **action_exit_code** (int): Exit code of the action command (0 = success).
    - **action_stderr** (str): Any stderr from the action command.
    """
    try:
        validate_host(host)
    except CIDRValidationError as exc:
        return {"error": str(exc)}

    if action not in _SYSTEMCTL_ALLOWED_ACTIONS:
        return {"error": f"Action '{action}' is not allowed. Must be one of: {', '.join(sorted(_SYSTEMCTL_ALLOWED_ACTIONS))}"}

    # Sanitize unit name — must be alphanumeric, hyphens, underscores, dots, @
    safe_unit = unit.strip()
    if not safe_unit or not all(c.isalnum() or c in "-_.@" for c in safe_unit):
        return {"error": f"Invalid unit name: {unit!r}"}

    action_stderr = ""
    action_exit_code = 0

    # Run the action first (unless it's just 'status')
    if action != "status":
        act_result = execute_command(
            host=host, username=username,
            command=f"sudo systemctl {action} {_shell_quote(safe_unit)}",
            key_path=key_path, port=port,
        )
        action_exit_code = act_result.exit_code
        action_stderr = act_result.stderr.strip()

    # Always collect current status afterwards
    props_cmd = (
        f"systemctl show {_shell_quote(safe_unit)} "
        "--property=ActiveState,SubState,UnitFileState,Description --no-pager"
    )
    status_result = execute_command(
        host=host, username=username, command=props_cmd,
        key_path=key_path, port=port,
    )

    props: dict[str, str] = {}
    for line in status_result.stdout.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            props[k.strip()] = v.strip()

    return {
        "unit": safe_unit,
        "action": action,
        "action_exit_code": action_exit_code,
        "action_stderr": action_stderr,
        "active_state": props.get("ActiveState", "unknown"),
        "sub_state": props.get("SubState", "unknown"),
        "enabled": props.get("UnitFileState", "unknown"),
        "description": props.get("Description", ""),
    }


@mcp.tool()
def reboot(
    host: HostField,
    username: UsernameField,
    confirm: Annotated[
        bool,
        Field(
            description=(
                "Safety flag — must be set to ``true`` to proceed. "
                "This prevents accidental reboots."
            ),
        ),
    ],
    wait_timeout: Annotated[
        int,
        Field(
            default=120,
            ge=10,
            le=600,
            description=(
                "Seconds to wait for the host to come back online after reboot. "
                "The tool will poll SSH connectivity until the host responds or "
                "the timeout expires."
            ),
        ),
    ] = 120,
    key_path: KeyPathField = None,
    port: PortField = 22,
) -> dict:
    """Reboot a remote host and optionally wait for it to come back online.

    Returns a dictionary with:

    - **rebooted** (bool): Whether the reboot command was sent.
    - **came_back** (bool): Whether the host responded to SSH within *wait_timeout*.
    - **downtime_seconds** (float): How long the host was unreachable.
    """
    try:
        validate_host(host)
    except CIDRValidationError as exc:
        return {"error": str(exc)}

    if not confirm:
        return {"error": "Reboot aborted: 'confirm' must be true."}

    # Send the reboot command. It may exit uncleanly as the connection drops.
    reboot_result = execute_command(
        host=host, username=username,
        command="sudo reboot",
        key_path=key_path, port=port,
        timeout=10,
    )
    # A non-zero exit or timeout is expected — the connection drops on reboot.

    from .connection import ConnectionPool, get_pool
    pool = get_pool()

    start = time.monotonic()
    came_back = False

    # Brief initial pause to let the host go down
    time.sleep(5)

    deadline = start + wait_timeout
    while time.monotonic() < deadline:
        try:
            test_result = execute_command(
                host=host, username=username,
                command="uptime",
                key_path=key_path, port=port,
                timeout=5,
            )
            if test_result.exit_code == 0:
                came_back = True
                break
        except Exception:
            pass
        time.sleep(3)

    downtime = round(time.monotonic() - start, 1)

    return {
        "rebooted": True,
        "came_back": came_back,
        "downtime_seconds": downtime,
    }


@mcp.tool()
def ping(
    host: HostField,
    username: UsernameField,
    key_path: KeyPathField = None,
    port: PortField = 22,
) -> dict:
    """Check SSH connectivity and basic health of a remote host.

    Returns a dictionary with:

    - **reachable** (bool): Whether SSH connection and a simple command succeeded.
    - **latency_ms** (float): Round-trip time for the test command.
    - **uptime** (str): Output of ``uptime`` on the remote host.
    - **error** (str, optional): Error message if unreachable.
    """
    try:
        validate_host(host)
    except CIDRValidationError as exc:
        return {"error": str(exc), "reachable": False}

    start = time.monotonic()
    try:
        result = execute_command(
            host=host, username=username,
            command="uptime",
            key_path=key_path, port=port,
            timeout=10,
        )
    except Exception as exc:
        return {
            "reachable": False,
            "latency_ms": round((time.monotonic() - start) * 1000, 1),
            "error": str(exc),
        }

    latency = round((time.monotonic() - start) * 1000, 1)

    if result.exit_code != 0:
        return {
            "reachable": False,
            "latency_ms": latency,
            "error": result.stderr or f"exit code {result.exit_code}",
        }

    return {
        "reachable": True,
        "latency_ms": latency,
        "uptime": result.stdout.strip(),
    }


def _shell_quote(s: str) -> str:
    """Minimally safe single-quote wrapping for shell arguments."""
    return "'" + s.replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    cfg = get_settings()
    parser = argparse.ArgumentParser(
        prog="ssh-mcp",
        description="MCP server providing SSH access to remote Linux systems.",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default=cfg.transport,
        help="Transport protocol (default: %(default)s).",
    )
    parser.add_argument(
        "--host",
        default=cfg.host,
        help="Bind host for HTTP transport (default: %(default)s).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=cfg.port,
        help="Bind port for HTTP transport (default: %(default)s).",
    )
    parser.add_argument(
        "--log-level",
        default=cfg.log_level,
        help="Logging level (default: %(default)s).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    _configure_logging(args.log_level)

    if args.transport == "streamable-http":
        mcp.run(
            transport="streamable-http",
            host=args.host,
            port=args.port,
        )
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
