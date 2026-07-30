"""SSH connection pool and command execution with graceful timeout handling.

Connection pooling
------------------
Connections are keyed by ``(host, port, username)``.  The pool keeps at most
``SSH_MCP_POOL_MAX_IDLE`` idle connections per key.  Before reusing a cached
connection, the transport is checked for liveness; stale connections are
discarded and a fresh one is opened.

Timeout / signal handling
--------------------------
Command execution follows the sequence required by the problem spec:

1. Execute the remote command via a dedicated paramiko channel.
2. Poll for output while wall-clock time remains.
3. **Timeout fires** → send ``SIGTERM`` to the remote process, then wait
   ``SIGTERM_GRACE_SECONDS`` for it to exit.
4. **Still alive** → send ``SIGKILL`` (collected via ``/proc`` look-up or
   channel close).
5. Collect all partial output already in the buffers.
6. Return the partial output together with ``timed_out=True``.

The remote process is identified by running the actual command through a small
wrapper shell snippet that emits the PID on a dedicated fd.
"""

from __future__ import annotations

import io
import logging
import os
import select
import socket
import stat
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

import paramiko

from .config import get_settings

logger = logging.getLogger(__name__)

# How long (seconds) to wait between SIGTERM and SIGKILL
SIGTERM_GRACE_SECONDS = 2
# How long (seconds) to wait for the channel to become ready after SIGKILL
POST_KILL_DRAIN_SECONDS = 1
# Polling interval while reading remote output
POLL_INTERVAL = 0.05


@dataclass
class CommandResult:
    """Result of a remote command execution."""

    stdout: str
    stderr: str
    exit_code: int
    timed_out: bool = False
    truncated: bool = False
    duration_seconds: float = 0.0
    # Bytes thrown away after the capture cap was reached.  Non-zero exactly
    # when *truncated* is set; this data is permanently lost, not spooled.
    discarded_bytes: int = 0


@dataclass
class _PoolEntry:
    client: paramiko.SSHClient
    lock: threading.Lock = field(default_factory=threading.Lock)


class ConnectionPool:
    """Thread-safe SSH connection pool."""

    def __init__(self, max_idle: int | None = None) -> None:
        cfg = get_settings()
        self._max_idle = max_idle if max_idle is not None else cfg.pool_max_idle
        self._pool: dict[tuple, list[paramiko.SSHClient]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _make_key(
        self,
        host: str,
        port: int,
        username: str,
    ) -> tuple[str, int, str]:
        return (host, port, username)

    def _is_alive(self, client: paramiko.SSHClient) -> bool:
        transport = client.get_transport()
        return transport is not None and transport.is_active()

    def _open_connection(
        self,
        host: str,
        port: int,
        username: str,
        password: str | None,
        key_path: str | None,
    ) -> paramiko.SSHClient:
        """Open and return a new authenticated SSH connection."""
        cfg = get_settings()
        effective_key = key_path or cfg.default_key_path

        client = paramiko.SSHClient()

        # Host key policy — configurable via SSH_MCP_HOST_KEY_POLICY
        if cfg.host_key_policy.lower() == "auto_add":
            # Accept any host key (convenient for dynamic VMs; susceptible to
            # MITM on first connect — use only on trusted networks).
            logger.warning(
                "SSH_MCP_HOST_KEY_POLICY=auto_add: host key will not be "
                "verified for %s:%s. Set SSH_MCP_HOST_KEY_POLICY=reject for "
                "production use.",
                host,
                port,
            )
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        else:
            # Default: reject unknown host keys (requires known_hosts entry)
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.load_system_host_keys()
            if cfg.known_hosts_path:
                client.load_host_keys(cfg.known_hosts_path)

        connect_kwargs: dict = {
            "hostname": host,
            "port": port,
            "username": username,
            "timeout": 10,
            "banner_timeout": 10,
            "auth_timeout": 10,
            "look_for_keys": False,
            "allow_agent": False,
        }

        if password:
            connect_kwargs["password"] = password
        if effective_key:
            connect_kwargs["key_filename"] = effective_key
            connect_kwargs["look_for_keys"] = False

        client.connect(**connect_kwargs)
        logger.debug("Opened new SSH connection to %s@%s:%s", username, host, port)
        return client

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def acquire(
        self,
        host: str,
        port: int,
        username: str,
        password: str | None,
        key_path: str | None,
    ) -> paramiko.SSHClient:
        """Return a live SSH client, reusing a pooled one if available."""
        key = self._make_key(host, port, username)
        with self._lock:
            candidates = self._pool.get(key, [])
            while candidates:
                client = candidates.pop()
                if self._is_alive(client):
                    logger.debug(
                        "Reusing pooled connection to %s@%s:%s", username, host, port
                    )
                    return client
                # stale — discard
                try:
                    client.close()
                except Exception:
                    pass

        # Nothing reusable — open fresh
        return self._open_connection(host, port, username, password, key_path)

    def release(self, host: str, port: int, username: str, client: paramiko.SSHClient) -> None:
        """Return a client to the pool if it is still alive and pool is not full."""
        if not self._is_alive(client):
            try:
                client.close()
            except Exception:
                pass
            return

        key = self._make_key(host, port, username)
        with self._lock:
            bucket = self._pool.setdefault(key, [])
            if len(bucket) < self._max_idle:
                bucket.append(client)
            else:
                client.close()

    def close_all(self) -> None:
        """Close every connection in the pool (used on shutdown)."""
        with self._lock:
            for bucket in self._pool.values():
                for client in bucket:
                    try:
                        client.close()
                    except Exception:
                        pass
            self._pool.clear()


# Process-wide default pool
_default_pool: ConnectionPool | None = None
_pool_lock = threading.Lock()


def get_pool() -> ConnectionPool:
    global _default_pool
    if _default_pool is None:
        with _pool_lock:
            if _default_pool is None:
                _default_pool = ConnectionPool()
    return _default_pool


def reset_pool() -> None:
    """Replace the default pool (used in tests)."""
    global _default_pool
    with _pool_lock:
        if _default_pool is not None:
            _default_pool.close_all()
        _default_pool = None


# ---------------------------------------------------------------------------
# Command execution
# ---------------------------------------------------------------------------

def _drain(channel: paramiko.Channel, timeout: float) -> tuple[bytes, bytes]:
    """Read remaining stdout/stderr from *channel* up to *timeout* seconds."""
    stdout_buf = io.BytesIO()
    stderr_buf = io.BytesIO()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r, _, _ = select.select([channel], [], [], POLL_INTERVAL)
        if channel in r:
            if channel.recv_ready():
                chunk = channel.recv(4096)
                if chunk:
                    stdout_buf.write(chunk)
            if channel.recv_stderr_ready():
                chunk = channel.recv_stderr(4096)
                if chunk:
                    stderr_buf.write(chunk)
        if channel.closed or channel.exit_status_ready():
            # Final drain
            while channel.recv_ready():
                stdout_buf.write(channel.recv(4096))
            while channel.recv_stderr_ready():
                stderr_buf.write(channel.recv_stderr(4096))
            break
    return stdout_buf.getvalue(), stderr_buf.getvalue()


def _take(chunk: bytes, sink: list[bytes], total: int, limit: int) -> tuple[int, int]:
    """Append as much of *chunk* to *sink* as the byte budget allows.

    Returns ``(new_total, discarded)`` where *discarded* is the number of bytes
    thrown away — including when the budget was already exhausted, which is the
    case the four hand-rolled copies of this logic used to miss.  The channel is
    drained to EOF either way, so counting what we drop is free and lets callers
    report exactly how much output was lost rather than merely that some was.
    """
    if not chunk:
        return total, 0
    room = limit - total
    if room <= 0:
        return total, len(chunk)
    if len(chunk) > room:
        sink.append(chunk[:room])
        return limit, len(chunk) - room
    sink.append(chunk)
    return total + len(chunk), 0


def execute_command(
    host: str,
    username: str,
    command: str,
    *,
    password: str | None = None,
    key_path: str | None = None,
    port: int = 22,
    cwd: str | None = None,
    timeout: int | None = None,
    max_output_bytes: int | None = None,
    sudo: bool = False,
    pool: ConnectionPool | None = None,
) -> CommandResult:
    """Execute *command* on the remote host and return structured output.

    Parameters
    ----------
    host:
        Remote hostname or IP address (already CIDR-validated by the caller).
    username:
        SSH username.
    command:
        Shell command to execute.
    password:
        SSH password (optional; used for auth).
    key_path:
        Path to an SSH private key file.
    port:
        SSH port (default 22).
    cwd:
        Working directory for the command (stateless; does not persist).
    timeout:
        Wall-clock timeout in seconds.  Defaults to
        ``SSH_MCP_DEFAULT_TIMEOUT``.
    max_output_bytes:
        Truncate combined output to this many bytes.  Defaults to
        ``SSH_MCP_MAX_OUTPUT_BYTES``.
    sudo:
        If ``True``, the command is prefixed with ``sudo``.  The remote
        user must have NOPASSWD sudo configured.
    pool:
        Connection pool to use.  Defaults to the process-wide pool.
    """
    cfg = get_settings()
    effective_timeout = timeout if timeout is not None else cfg.default_timeout
    effective_max_bytes = max_output_bytes if max_output_bytes is not None else cfg.max_output_bytes

    if pool is None:
        pool = get_pool()

    # Build the actual shell invocation
    if cwd:
        escaped_cwd = cwd.replace("'", "'\\''")
        wrapped = f"cd '{escaped_cwd}' && {command}"
    else:
        wrapped = command

    if sudo:
        # bash, not sh: the non-sudo path runs the command under bash, and on
        # Debian/Ubuntu `sh` is dash — using it here would silently break
        # bashisms (`[[ ]]`, arrays) for sudo callers only.
        full_command = f"sudo bash -c {_shell_quote(wrapped)}"
    else:
        full_command = wrapped

    start_time = time.monotonic()
    client = pool.acquire(host, port, username, password, key_path)
    timed_out = False
    remote_pid: int | None = None

    try:
        transport = client.get_transport()
        channel = transport.open_session()
        channel.set_combine_stderr(False)
        # Announce the shell's PID on stderr so a timeout can SIGTERM/SIGKILL it.
        #
        # The command is handed to a *nested* shell rather than exec'd directly:
        # `exec <cmd>` makes the shell treat the command's first word as a
        # binary to become, so anything leading with a builtin (`cd`, `export`,
        # `source`, `ulimit`) dies with "exec: cd: not found" and exit 127 —
        # and because a failed exec terminates a non-interactive shell, the rest
        # of a `;`-separated list is discarded too.  `exec bash -c ...` keeps the
        # PID we just printed (exec replaces the process in place) while letting
        # the command be a full shell script.
        pid_sentinel = "__SSH_MCP_PID__:"
        script = (
            f'printf "{pid_sentinel}%s\\n" $$ >&2; '
            f"exec bash -c {_shell_quote(full_command)}"
        )
        channel.exec_command(f"bash -c {_shell_quote(script)}")

        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        total_bytes = 0
        discarded_bytes = 0
        pid_line_buf = b""
        pid_extracted = False

        deadline = time.monotonic() + effective_timeout

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break

            wait = min(POLL_INTERVAL, remaining)
            r, _, _ = select.select([channel], [], [], wait)

            if channel in r or channel.recv_ready() or channel.recv_stderr_ready():
                # Read stdout
                if channel.recv_ready():
                    chunk = channel.recv(4096)
                    total_bytes, dropped = _take(
                        chunk, stdout_chunks, total_bytes, effective_max_bytes
                    )
                    discarded_bytes += dropped

                # Read stderr (also where our PID sentinel lives)
                if channel.recv_stderr_ready():
                    chunk = channel.recv_stderr(4096)
                    if chunk:
                        if not pid_extracted:
                            pid_line_buf += chunk
                            if b"\n" in pid_line_buf:
                                first_nl = pid_line_buf.index(b"\n")
                                first_line = pid_line_buf[:first_nl].decode("utf-8", errors="replace")
                                rest = pid_line_buf[first_nl + 1 :]
                                if pid_sentinel in first_line:
                                    try:
                                        remote_pid = int(first_line.split(pid_sentinel, 1)[1].strip())
                                    except ValueError:
                                        pass
                                    pid_extracted = True
                                    chunk = rest
                                    pid_line_buf = b""
                                else:
                                    # Not our sentinel line, keep buffering
                                    pid_extracted = True  # stop trying
                                    chunk = pid_line_buf
                                    pid_line_buf = b""
                            else:
                                continue  # keep buffering

                        total_bytes, dropped = _take(
                            chunk, stderr_chunks, total_bytes, effective_max_bytes
                        )
                        discarded_bytes += dropped

            if channel.exit_status_ready():
                # Final drain
                while channel.recv_ready():
                    total_bytes, dropped = _take(
                        channel.recv(4096),
                        stdout_chunks,
                        total_bytes,
                        effective_max_bytes,
                    )
                    discarded_bytes += dropped
                while channel.recv_stderr_ready():
                    total_bytes, dropped = _take(
                        channel.recv_stderr(4096),
                        stderr_chunks,
                        total_bytes,
                        effective_max_bytes,
                    )
                    discarded_bytes += dropped
                break

        if timed_out:
            _kill_remote(client, remote_pid, channel)
            # Brief drain of partial output
            partial_stdout, partial_stderr = _drain(channel, POST_KILL_DRAIN_SECONDS)
            total_bytes, dropped = _take(
                partial_stdout, stdout_chunks, total_bytes, effective_max_bytes
            )
            discarded_bytes += dropped
            total_bytes, dropped = _take(
                partial_stderr, stderr_chunks, total_bytes, effective_max_bytes
            )
            discarded_bytes += dropped

        exit_code = channel.recv_exit_status() if not timed_out else -1
        channel.close()

    finally:
        duration = time.monotonic() - start_time
        pool.release(host, port, username, client)

    stdout_str = b"".join(stdout_chunks).decode("utf-8", errors="replace")
    stderr_str = b"".join(stderr_chunks).decode("utf-8", errors="replace")

    logger.info(
        "CMD host=%s user=%s exit=%s timeout=%s duration=%.2fs discarded=%d cmd=%r",
        host,
        username,
        exit_code if not timed_out else "TIMEOUT",
        timed_out,
        duration,
        discarded_bytes,
        command[:200],
    )

    return CommandResult(
        stdout=stdout_str,
        stderr=stderr_str,
        exit_code=exit_code,
        timed_out=timed_out,
        truncated=discarded_bytes > 0,
        duration_seconds=round(duration, 3),
        discarded_bytes=discarded_bytes,
    )


def _kill_remote(
    client: paramiko.SSHClient,
    remote_pid: int | None,
    channel: paramiko.Channel,
) -> None:
    """Send SIGTERM → wait → SIGKILL to the remote process."""
    if remote_pid is not None:
        try:
            # Send SIGTERM via a new channel so the original keeps draining
            transport = client.get_transport()
            if transport and transport.is_active():
                # Signal the whole process group first: for a compound command
                # (`cd x && make`) the reported PID is the shell, and killing
                # only it orphans the child still doing the work.  sshd starts
                # the command as a process-group leader, so `kill -- -PID`
                # reaches its children; fall back to the bare PID if it does not.
                kill_cmd = (
                    f"kill -TERM -{remote_pid} 2>/dev/null "
                    f"|| kill -TERM {remote_pid} 2>/dev/null; "
                    f"sleep {SIGTERM_GRACE_SECONDS}; "
                    f"kill -KILL -{remote_pid} 2>/dev/null "
                    f"|| kill -KILL {remote_pid} 2>/dev/null"
                )
                kill_ch = transport.open_session()
                kill_ch.exec_command(kill_cmd)
                kill_ch.recv_exit_status()
                kill_ch.close()
        except Exception as exc:
            logger.debug("Failed to signal remote PID %s: %s", remote_pid, exc)
    else:
        # No PID captured — just close the channel; the remote may become orphaned
        logger.debug("No remote PID available; closing channel without signaling")
    try:
        channel.close()
    except Exception:
        pass


def _shell_quote(s: str) -> str:
    """Minimally safe single-quote wrapping for shell arguments."""
    return "'" + s.replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# File transfer
# ---------------------------------------------------------------------------

def put_file(
    host: str,
    username: str,
    remote_path: str,
    content: str,
    *,
    password: str | None = None,
    key_path: str | None = None,
    port: int = 22,
    sudo: bool = False,
    pool: ConnectionPool | None = None,
) -> None:
    """Write *content* (UTF-8 text) to *remote_path* on the target host.

    Parameters
    ----------
    host, username, password, key_path, port:
        Connection parameters.
    remote_path:
        Absolute or relative path on the remote host where the file is written.
    content:
        Text content to write.
    sudo:
        If ``True``, upload to a temp file then ``sudo mv`` it into place.
        The remote user must have NOPASSWD sudo configured.
    pool:
        Connection pool to use.
    """
    if pool is None:
        pool = get_pool()

    client = pool.acquire(host, port, username, password, key_path)
    try:
        if sudo:
            # SFTP can't write to privileged paths directly, so stage
            # through a temp file and sudo mv it into place.
            tmp_path = f"/tmp/.ssh_mcp_upload_{os.urandom(8).hex()}"
            sftp = client.open_sftp()
            try:
                with sftp.open(tmp_path, "w") as remote_fh:
                    remote_fh.write(content)
            finally:
                sftp.close()
            escaped_tmp = _shell_quote(tmp_path)
            escaped_dst = _shell_quote(remote_path)
            transport = client.get_transport()
            ch = transport.open_session()
            ch.exec_command(f"sudo mv {escaped_tmp} {escaped_dst}")
            exit_code = ch.recv_exit_status()
            stderr = b""
            while ch.recv_stderr_ready():
                stderr += ch.recv_stderr(4096)
            ch.close()
            if exit_code != 0:
                raise OSError(
                    f"sudo mv failed (exit {exit_code}): "
                    f"{stderr.decode('utf-8', errors='replace').strip()}"
                )
        else:
            sftp = client.open_sftp()
            try:
                with sftp.open(remote_path, "w") as remote_fh:
                    remote_fh.write(content)
            finally:
                sftp.close()
        logger.info("PUT host=%s user=%s remote_path=%r bytes=%d sudo=%s", host, username, remote_path, len(content), sudo)
    finally:
        pool.release(host, port, username, client)


def get_file(
    host: str,
    username: str,
    remote_path: str,
    *,
    password: str | None = None,
    key_path: str | None = None,
    port: int = 22,
    max_bytes: int | None = None,
    sudo: bool = False,
    pool: ConnectionPool | None = None,
) -> tuple[str, bool]:
    """Read and return the contents of *remote_path* as UTF-8 text.

    Parameters
    ----------
    host, username, password, key_path, port:
        Connection parameters.
    remote_path:
        Path on the remote host to read.
    max_bytes:
        Maximum bytes to read.  Defaults to ``SSH_MCP_MAX_OUTPUT_BYTES``.
    sudo:
        If ``True``, read the file via ``sudo cat``.  The remote user must
        have NOPASSWD sudo configured.
    pool:
        Connection pool to use.

    Returns
    -------
    tuple[str, bool]
        ``(content, truncated)`` where *truncated* is ``True`` if the file
        was larger than *max_bytes* and only a prefix was returned.
    """
    cfg = get_settings()
    effective_max = max_bytes if max_bytes is not None else cfg.max_output_bytes

    if pool is None:
        pool = get_pool()

    client = pool.acquire(host, port, username, password, key_path)
    try:
        if sudo:
            # Can't SFTP-read privileged files directly; use sudo cat instead.
            transport = client.get_transport()
            ch = transport.open_session()
            escaped_path = _shell_quote(remote_path)
            ch.exec_command(f"sudo cat {escaped_path}")
            # Accumulate into a list rather than ``raw += chunk`` — at a 10 MiB
            # cap the latter is ~13 GiB of memcpy.  We read exactly one chunk
            # past the cap so a file that is *exactly* max_bytes is not
            # mis-reported as truncated.
            chunks: list[bytes] = []
            total = 0
            truncated = False
            while True:
                chunk = ch.recv(4096)
                if not chunk:
                    break
                total, dropped = _take(chunk, chunks, total, effective_max)
                if dropped:
                    truncated = True
                    break
            raw = b"".join(chunks)
            exit_code = ch.recv_exit_status()
            stderr = b""
            while ch.recv_stderr_ready():
                stderr += ch.recv_stderr(4096)
            ch.close()
            if exit_code != 0:
                raise OSError(
                    f"sudo cat failed (exit {exit_code}): "
                    f"{stderr.decode('utf-8', errors='replace').strip()}"
                )
        else:
            sftp = client.open_sftp()
            try:
                file_stat = sftp.stat(remote_path)
                file_size = file_stat.st_size or 0
                truncated = file_size > effective_max
                with sftp.open(remote_path, "r") as remote_fh:
                    raw = remote_fh.read(effective_max)
            finally:
                sftp.close()
        logger.info(
            "GET host=%s user=%s remote_path=%r bytes_read=%d truncated=%s sudo=%s",
            host, username, remote_path, len(raw), truncated, sudo,
        )
        return raw.decode("utf-8", errors="replace"), truncated
    finally:
        pool.release(host, port, username, client)
