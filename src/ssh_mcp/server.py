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
from .output_store import (
    OutputNotFoundError,
    get_store,
    loss_warning,
    preview,
    reset_store,
)
from .security import CIDRValidationError, validate_host

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

# Libraries that log request/response bodies.  At DEBUG, sse_starlette and the
# MCP server dump every SSE chunk — which is the full JSON-RPC payload, i.e. the
# contents of remote files and command output — straight into the container log.
_LIBRARY_LOGGERS = (
    "mcp",
    "sse_starlette",
    "fastmcp",
    "uvicorn",
    "uvicorn.access",
    "uvicorn.error",
    "starlette",
    "httpx",
    "httpcore",
    "paramiko",
)


def _level(name: str, default: int = logging.INFO) -> int:
    return getattr(logging, str(name).upper(), default)


def _configure_logging(level: str = "INFO", library_level: str = "WARNING") -> None:
    """Set up logging so ``SSH_MCP_LOG_LEVEL`` governs *this* package only.

    It used to call ``basicConfig(level=...)``, which sets the **root** logger
    and so applied to every dependency as well.  Turning on DEBUG to diagnose an
    SSH problem therefore also turned on the MCP/SSE wire tracing, which logs
    whole tool results — remote command output — to the console.
    """
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    )

    root = logging.getLogger()
    # Not basicConfig(): it is a no-op once any handler exists, which is easy to
    # trip over when a dependency configures logging first.
    for existing in root.handlers[:]:
        root.removeHandler(existing)
    root.addHandler(handler)

    # Root level is the fallback for every logger that does not set its own, so
    # this is what keeps unlisted dependencies quiet too.
    root.setLevel(_level(library_level, logging.WARNING))
    for name in _LIBRARY_LOGGERS:
        logging.getLogger(name).setLevel(_level(library_level, logging.WARNING))

    logging.getLogger("ssh_mcp").setLevel(_level(level))


# ---------------------------------------------------------------------------
# FastMCP instance
# ---------------------------------------------------------------------------

mcp = FastMCP(
    "ssh-mcp",
    instructions=(
        "MCP server providing SSH access to remote Linux systems. "
        "SSH username and key path are configured server-side via "
        "SSH_MCP_DEFAULT_USERNAME and SSH_MCP_DEFAULT_KEY_PATH. "
        "Connections are restricted to the configured CIDR allowlist."
    ),
)


# ---------------------------------------------------------------------------
# Shared annotation types
# ---------------------------------------------------------------------------

HostField = Annotated[str, Field(description="Hostname or IP address of the remote system.")]
PortField = Annotated[int, Field(default=22, ge=1, le=65535, description="SSH port (default 22).")]


# ---------------------------------------------------------------------------
# Output spooling
# ---------------------------------------------------------------------------

# How many parsed entries ``find`` returns inline alongside a spooled result set.
_FIND_PREVIEW_ENTRIES = 50


def _maybe_spool(
    text: str,
    *,
    source: str,
    stream: str,
    host: str,
    label: str,
    truncated: bool = False,
    discarded_bytes: int = 0,
    prefix: str = "",
) -> tuple[str, dict]:
    """Return ``(inline_text, extra_keys)`` for a payload of unknown size.

    Payloads at or under ``SSH_MCP_INLINE_OUTPUT_LIMIT`` pass through unchanged
    with no extra keys, so small responses look exactly as they always have.
    Anything larger is written to the spool and *inline_text* becomes a head and
    tail excerpt with an omission marker naming the handle.
    """
    cfg = get_settings()
    if len(text.encode("utf-8")) <= cfg.inline_output_limit:
        return text, {}

    try:
        meta = get_store().store(
            text,
            source=source,
            stream=stream,
            host=host,
            label=label,
            truncated=truncated,
            discarded_bytes=discarded_bytes,
        )
    except OSError as exc:
        # Spooling is an optimisation — a full disk, a read-only mount, or a
        # spool directory the server cannot write must not turn a command that
        # ran fine into a failed tool call.  Degrade to a preview and say so.
        logger.error("Could not spool %s output: %s", stream, exc)
        head, tail, omitted_lines, omitted_bytes = preview(
            text, cfg.inline_output_limit
        )
        marker = (
            f"… {omitted_lines} lines / {omitted_bytes} bytes omitted — output "
            f"could not be spooled ({exc.__class__.__name__}), so there is no "
            f"handle to read them with …"
        )
        return "\n".join(part for part in (head, marker, tail) if part), {
            f"{prefix}spool_error": (
                f"Output exceeded the inline limit but could not be written to "
                f"the spool directory: {exc}. Only the excerpt above is "
                f"available — re-run with a remote-side filter (| tail -200, "
                f"| grep …) to get what you need. This is a server-side "
                f"configuration problem, not a problem with your command."
            ),
            f"{prefix}total_lines": len(text.splitlines()),
            f"{prefix}total_bytes": len(text.encode("utf-8")),
        }
    head, tail, omitted_lines, omitted_bytes = preview(text, cfg.inline_output_limit)
    marker = (
        f"… {omitted_lines} lines / {omitted_bytes} bytes omitted — "
        f'read_command_output(output_id="{meta.output_id}") …'
    )
    return "\n".join(part for part in (head, marker, tail) if part), {
        f"{prefix}output_id": meta.output_id,
        f"{prefix}total_lines": meta.line_count,
        f"{prefix}total_bytes": meta.byte_size,
    }


def _spool_hint(
    output_ids: list[str], *, truncated: bool = False, discarded_bytes: int = 0
) -> str:
    """Tell the agent what the handle is for and how to spend fewer round trips.

    When the payload also hit the capture cap the hint *leads* with the loss.
    The tool description explains the distinction, but that is read once at
    registration; the hint is read at the moment the agent decides what to do
    next, so a reassuring "read the rest with read_command_output" there will
    talk it straight past the fact that there is no rest.
    """
    cfg = get_settings()
    ids = ", ".join(f"'{oid}'" for oid in output_ids)
    guidance = (
        f"Read it with read_command_output — prefer mode='grep' with a pattern "
        f"to search it, or mode='tail' to see how it ended. Handles expire after "
        f"{cfg.spool_ttl_seconds}s."
    )
    if truncated:
        return f"{loss_warning(discarded_bytes)} Handle: {ids}. {guidance}"
    return (
        f"Output was too large to return inline and was spooled to disk as "
        f"output_id {ids}; the text above is only its head and tail. Nothing was "
        f"lost. {guidance} To avoid spooling next time, filter on the remote host "
        f"(e.g. append '| tail -50', or use -q/--quiet)."
    )


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


@mcp.tool()
def execute_ssh_command(
    host: HostField,
    command: Annotated[str, Field(description="Shell command to execute on the remote host.")],
    port: PortField = 22,
    working_directory: Annotated[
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
    timeout: Annotated[
        Optional[int],
        Field(
            default=None,
            ge=1,
            description=(
                "Wall-clock timeout in seconds for this command. Defaults to "
                "the server's SSH_MCP_DEFAULT_TIMEOUT (30s), which is too short "
                "for builds, package installs, and image creation — raise it for "
                "those. Clamped to the server's SSH_MCP_MAX_TIMEOUT. Wrapping "
                "the remote command in `timeout N` does not help: this limit is "
                "enforced by the server, outside the remote process."
            ),
        ),
    ] = None,
) -> dict:
    """Execute a shell command on a remote Linux host via SSH.

    The command runs through a full shell, so builtins (``cd``, ``export``,
    ``source``), pipes, redirections, ``&&``/``;`` lists, and heredocs all work.

    Returns a dictionary with:

    - **stdout** (str): Standard output of the command.
    - **stderr** (str): Standard error of the command.
    - **exit_code** (int): Process exit code, or ``-1`` on timeout.
    - **timed_out** (bool): ``true`` if the command exceeded *timeout*.
    - **timeout_seconds** (int): The timeout actually applied, after clamping.
    - **truncated** (bool): ``true`` if output was cut off at *max_output_bytes*
      — this means data was permanently **lost**, not spooled.  When set, a
      **warning** leads the *hint* and **discarded_bytes** says how much went.
    - **discarded_bytes** (int): Bytes thrown away at the capture cap.
    - **duration_seconds** (float): Wall-clock execution time.

    When a stream is larger than ``SSH_MCP_INLINE_OUTPUT_LIMIT`` it is spooled
    to disk instead of returned in full.  ``stdout``/``stderr`` then hold a head
    and tail excerpt, and the response also carries **stdout_output_id** (or
    **stderr_output_id**), **stdout_total_lines**, **stdout_total_bytes**, and a
    **hint**.  Pass the id to ``read_command_output`` to page or grep the rest.
    Spooling loses nothing — unlike ``truncated``.
    """
    try:
        validate_host(host)
    except CIDRValidationError as exc:
        return {"error": str(exc)}

    cfg = get_settings()
    effective_timeout = min(timeout or cfg.default_timeout, cfg.max_timeout)
    result = execute_command(
        host=host,
        username=cfg.default_username,
        command=command,
        key_path=cfg.default_key_path,
        port=port,
        cwd=working_directory,
        sudo=sudo,
        timeout=effective_timeout,
    )

    stdout, stdout_extra = _maybe_spool(
        result.stdout,
        source="execute_ssh_command",
        stream="stdout",
        host=host,
        label=command,
        truncated=result.truncated,
        discarded_bytes=result.discarded_bytes,
        prefix="stdout_",
    )
    stderr, stderr_extra = _maybe_spool(
        result.stderr,
        source="execute_ssh_command",
        stream="stderr",
        host=host,
        label=command,
        truncated=result.truncated,
        discarded_bytes=result.discarded_bytes,
        prefix="stderr_",
    )

    payload = {
        "stdout": stdout,
        "stderr": stderr,
        "exit_code": result.exit_code,
        "timed_out": result.timed_out,
        "timeout_seconds": effective_timeout,
        "truncated": result.truncated,
        "discarded_bytes": result.discarded_bytes,
        "duration_seconds": result.duration_seconds,
        **stdout_extra,
        **stderr_extra,
    }

    spooled = [
        extra[key]
        for extra, key in (
            (stdout_extra, "stdout_output_id"),
            (stderr_extra, "stderr_output_id"),
        )
        if key in extra
    ]
    if spooled:
        payload["hint"] = _spool_hint(
            spooled,
            truncated=result.truncated,
            discarded_bytes=result.discarded_bytes,
        )
    elif result.truncated:
        # Small enough to stay inline, but still cut at the cap.
        payload["hint"] = loss_warning(result.discarded_bytes)
    return payload


@mcp.tool()
def upload_file(
    host: HostField,
    remote_path: Annotated[
        str,
        Field(description="Destination path on the remote host (absolute or relative to home)."),
    ],
    content: Annotated[
        str,
        Field(description="UTF-8 text content to write to the remote file."),
    ],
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

    cfg = get_settings()
    put_file(
        host=host,
        username=cfg.default_username,
        remote_path=remote_path,
        content=content,
        key_path=cfg.default_key_path,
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
    remote_path: Annotated[
        str,
        Field(description="Path on the remote host to download."),
    ],
    port: PortField = 22,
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
    - **truncated** (bool): ``true`` if the file exceeded the server-configured max output size.

    Files larger than ``SSH_MCP_INLINE_OUTPUT_LIMIT`` are spooled to disk:
    ``content`` becomes a head and tail excerpt and the response also carries
    **output_id**, **total_lines**, **total_bytes**, and a **hint**.  Use
    ``read_command_output`` with that id to grep or page the full file.
    """
    try:
        validate_host(host)
    except CIDRValidationError as exc:
        return {"error": str(exc)}

    cfg = get_settings()
    content, truncated = get_file(
        host=host,
        username=cfg.default_username,
        remote_path=remote_path,
        key_path=cfg.default_key_path,
        port=port,
        sudo=sudo,
    )

    content, extra = _maybe_spool(
        content,
        source="download_file",
        stream="content",
        host=host,
        label=remote_path,
        truncated=truncated,
    )
    payload = {
        "content": content,
        "remote_path": remote_path,
        "truncated": truncated,
        **extra,
    }
    if "output_id" in extra:
        payload["hint"] = _spool_hint([extra["output_id"]], truncated=truncated)
    elif truncated:
        payload["hint"] = loss_warning()
    return payload


@mcp.tool()
def read_command_output(
    output_id: Annotated[
        str,
        Field(
            description=(
                "Handle from the ``output_id`` field of a previous "
                "execute_ssh_command, download_file, or find response."
            )
        ),
    ],
    mode: Annotated[
        str,
        Field(
            default="head",
            description=(
                "'head' — first *lines* lines. 'tail' — last *lines* lines. "
                "'slice' — *lines* lines starting at *start_line*. "
                "'grep' — only lines matching *pattern* (prefer this for large "
                "output). 'full' — everything, capped by the server's per-call "
                "byte ceiling, which reports *next_start_line* to resume from."
            ),
        ),
    ] = "head",
    lines: Annotated[
        int,
        Field(
            default=100, ge=1, le=5000, description="Line count for head/tail/slice."
        ),
    ] = 100,
    pattern: Annotated[
        Optional[str],
        Field(
            default=None,
            description="Python regular expression. Required when mode='grep'.",
        ),
    ] = None,
    ignore_case: Annotated[
        bool,
        Field(default=False, description="Case-insensitive matching for mode='grep'."),
    ] = False,
    context: Annotated[
        int,
        Field(
            default=0,
            ge=0,
            le=20,
            description="Lines of context around each grep match (like ``grep -C``).",
        ),
    ] = 0,
    max_matches: Annotated[
        int,
        Field(
            default=100, ge=1, le=1000, description="Stop after this many grep matches."
        ),
    ] = 100,
    start_line: Annotated[
        int,
        Field(
            default=1,
            ge=1,
            description=(
                "1-indexed line to start from, for mode='slice' and mode='grep'. "
                "Pass back the 'next_start_line' of a capped response to continue."
            ),
        ),
    ] = 1,
) -> dict:
    """Read output that was too large to return inline and was spooled to disk.

    Returns a dictionary with:

    - **content** (str): The requested excerpt.  In ``grep`` mode each line is
      prefixed with its 1-indexed line number and blocks are separated by ``--``.
    - **start_line** / **end_line** (int): Range of the source covered.
    - **lines_returned** (int), **total_lines** (int), **total_bytes** (int).
    - **response_capped** (bool): ``true`` if *this response* hit the per-call
      ceiling.  Benign — it is not data loss; pass *next_start_line* back to
      continue.  (Distinct from ``source.truncated``, which is data loss.)
    - **next_start_line** (int | null): Feed back as *start_line* to continue
      where this response stopped.  Works for ``slice`` **and** ``grep`` — a
      resumed grep picks up after the last match already returned.
    - **matches** (int): Matches remaining from *start_line* onward.
      **matches_returned** (int): How many of them this response carried.
    - **source** (dict): Which tool, host, and command produced the output,
      plus ``truncated`` / ``discarded_bytes``.
    - **warning** (str, only when the payload was truncated): The captured
      output is incomplete.

    **If ``source.truncated`` is true, this handle is not the whole story.**
    Output past the server's capture cap was discarded, not spooled, so a search
    that returns nothing proves nothing — re-run the command with a remote-side
    filter instead of concluding the thing is absent.

    Do not loop ``mode='full'`` over a multi-megabyte payload — that re-creates
    the context blowup spooling exists to prevent.  Reach for ``grep`` first.
    """
    try:
        return get_store().read(
            output_id,
            mode=mode,
            lines=lines,
            pattern=pattern,
            ignore_case=ignore_case,
            context=context,
            max_matches=max_matches,
            start_line=start_line,
        )
    except OutputNotFoundError:
        cfg = get_settings()
        return {
            "error": (
                f"Unknown or expired output_id {output_id!r}. Spooled output expires "
                f"after {cfg.spool_ttl_seconds}s — re-run the original command to get "
                "a new handle."
            )
        }
    except ValueError as exc:
        return {"error": str(exc)}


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
    port: PortField = 22,
) -> dict:
    """Find files and directories on a remote host, returning structured JSON.

    Returns a dictionary with:

    - **results** (list): Each entry has ``path``, ``size``, ``mtime`` (epoch),
      ``owner``, ``type`` ('f'/'d'/'l'), and ``mode`` (octal string).
    - **count** (int): Number of entries found.

    A large result set is spooled to disk as JSONL (one entry per line):
    ``count`` stays exact, ``results`` holds only the first 50 entries, and
    **output_id** / **results_truncated** / **hint** are added.  Grep the
    spooled JSONL with ``read_command_output`` — or better, narrow the search
    with ``name``, ``file_type``, or ``max_depth``.
    """
    try:
        validate_host(host)
    except CIDRValidationError as exc:
        return {"error": str(exc)}

    # Build a remote python3 one-liner that does the walk and emits JSON.
    script_cmd = f"python3 -c {_shell_quote(_FIND_SCRIPT)} {_shell_quote(path)} {_shell_quote(name or '')} {_shell_quote(file_type or '')} {_shell_quote(str(max_depth) if max_depth else '')}"

    cfg = get_settings()
    result = execute_command(
        host=host,
        username=cfg.default_username,
        command=script_cmd,
        key_path=cfg.default_key_path,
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

    # Spool as JSONL rather than a single JSON blob so that grep/head/tail on
    # the spooled payload operate on whole entries.
    _, extra = _maybe_spool(
        "\n".join(json.dumps(entry) for entry in entries),
        source="find",
        stream="results",
        host=host,
        label=path,
    )
    if not extra:
        return {"results": entries, "count": len(entries)}

    return {
        "results": entries[:_FIND_PREVIEW_ENTRIES],
        "count": len(entries),
        "results_truncated": True,
        "results_format": "jsonl",
        **extra,
        "hint": _spool_hint([extra["output_id"]]),
    }


_SYSTEMCTL_ALLOWED_ACTIONS = frozenset({
    "start", "stop", "restart", "reload", "enable", "disable", "status",
})


@mcp.tool()
def systemd_service(
    host: HostField,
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

    cfg = get_settings()
    action_stderr = ""
    action_exit_code = 0

    # Run the action first (unless it's just 'status')
    if action != "status":
        act_result = execute_command(
            host=host, username=cfg.default_username,
            command=f"sudo systemctl {action} {_shell_quote(safe_unit)}",
            key_path=cfg.default_key_path, port=port,
        )
        action_exit_code = act_result.exit_code
        action_stderr = act_result.stderr.strip()

    # Always collect current status afterwards
    props_cmd = (
        f"systemctl show {_shell_quote(safe_unit)} "
        "--property=ActiveState,SubState,UnitFileState,Description --no-pager"
    )
    status_result = execute_command(
        host=host, username=cfg.default_username, command=props_cmd,
        key_path=cfg.default_key_path, port=port,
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

    cfg = get_settings()

    # Send the reboot command. It may exit uncleanly as the connection drops.
    reboot_result = execute_command(
        host=host, username=cfg.default_username,
        command="sudo reboot",
        key_path=cfg.default_key_path, port=port,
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
                host=host, username=cfg.default_username,
                command="uptime",
                key_path=cfg.default_key_path, port=port,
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

    cfg = get_settings()
    start = time.monotonic()
    try:
        result = execute_command(
            host=host, username=cfg.default_username,
            command="uptime",
            key_path=cfg.default_key_path, port=port,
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
        help="Logging level for ssh-mcp itself (default: %(default)s).",
    )
    parser.add_argument(
        "--library-log-level",
        default=cfg.library_log_level,
        help=(
            "Logging level for dependencies such as MCP and uvicorn "
            "(default: %(default)s). DEBUG makes the MCP layer log whole "
            "request/response bodies, including remote command output."
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    _configure_logging(args.log_level, args.library_log_level)

    # ``atexit`` covers a normal exit but not SIGTERM, which is how a container
    # is stopped — so clear the spool explicitly here too.
    try:
        if args.transport == "streamable-http":
            mcp.run(
                transport="streamable-http",
                host=args.host,
                port=args.port,
            )
        else:
            mcp.run(transport="stdio")
    finally:
        reset_store()


if __name__ == "__main__":
    main()
