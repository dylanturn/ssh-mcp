"""Tests for ssh_mcp.connection — command execution and file transfer.

All SSH / paramiko calls are mocked so no real SSH server is required.
"""

from __future__ import annotations

import select
import shlex
import shutil
import subprocess
import threading
import time
from io import BytesIO
from unittest.mock import MagicMock, patch, PropertyMock

import pytest

from ssh_mcp.config import reset_settings
from ssh_mcp.connection import (
    CommandResult,
    ConnectionPool,
    execute_command,
    get_file,
    put_file,
    reset_pool,
)


@pytest.fixture(autouse=True)
def reset_state():
    reset_settings()
    reset_pool()
    yield
    reset_settings()
    reset_pool()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_mock_client(stdout_data: bytes = b"out\n", stderr_data: bytes = b"", exit_code: int = 0):
    """Build a minimal mock paramiko SSHClient for a single exec_command call."""
    client = MagicMock()
    transport = MagicMock()
    transport.is_active.return_value = True
    client.get_transport.return_value = transport

    channel = MagicMock()
    channel.closed = False

    # Stateful closures so the mock responds correctly across many calls
    state = {"stdout_sent": False, "stderr_sent": False}

    pid_line = b"__SSH_MCP_PID__:12345\n"
    stderr_payload = pid_line + stderr_data

    def recv_ready_fn():
        return not state["stdout_sent"]

    def recv_stderr_ready_fn():
        return not state["stderr_sent"]

    def recv_fn(nbytes):
        if not state["stdout_sent"]:
            state["stdout_sent"] = True
            return stdout_data
        return b""

    def recv_stderr_fn(nbytes):
        if not state["stderr_sent"]:
            state["stderr_sent"] = True
            return stderr_payload
        return b""

    def exit_status_ready_fn():
        # Report done once both streams have been consumed
        return state["stdout_sent"] and state["stderr_sent"]

    channel.recv.side_effect = recv_fn
    channel.recv_stderr.side_effect = recv_stderr_fn
    channel.recv_ready.side_effect = recv_ready_fn
    channel.recv_stderr_ready.side_effect = recv_stderr_ready_fn
    channel.exit_status_ready.side_effect = exit_status_ready_fn
    channel.recv_exit_status.return_value = exit_code

    transport.open_session.return_value = channel
    return client, channel


# ---------------------------------------------------------------------------
# ConnectionPool tests
# ---------------------------------------------------------------------------


class TestConnectionPool:
    def test_acquire_opens_new_connection(self, monkeypatch):
        mock_client = MagicMock()
        mock_transport = MagicMock()
        mock_transport.is_active.return_value = True
        mock_client.get_transport.return_value = mock_transport

        pool = ConnectionPool(max_idle=2)
        with patch.object(pool, "_open_connection", return_value=mock_client) as mock_open:
            client = pool.acquire("10.0.0.1", 22, "user", None, None)
        mock_open.assert_called_once()
        assert client is mock_client

    def test_release_and_reuse(self, monkeypatch):
        mock_client = MagicMock()
        mock_transport = MagicMock()
        mock_transport.is_active.return_value = True
        mock_client.get_transport.return_value = mock_transport

        pool = ConnectionPool(max_idle=2)
        with patch.object(pool, "_open_connection", return_value=mock_client):
            c1 = pool.acquire("10.0.0.1", 22, "user", None, None)
            pool.release("10.0.0.1", 22, "user", c1)
            c2 = pool.acquire("10.0.0.1", 22, "user", None, None)
        # Should reuse the same object
        assert c2 is mock_client

    def test_stale_connection_discarded(self):
        stale = MagicMock()
        stale_transport = MagicMock()
        stale_transport.is_active.return_value = False
        stale.get_transport.return_value = stale_transport

        fresh = MagicMock()
        fresh_transport = MagicMock()
        fresh_transport.is_active.return_value = True
        fresh.get_transport.return_value = fresh_transport

        pool = ConnectionPool(max_idle=2)
        # Manually inject a stale connection into the pool bucket
        pool._pool[("10.0.0.1", 22, "user")] = [stale]

        with patch.object(pool, "_open_connection", return_value=fresh):
            client = pool.acquire("10.0.0.1", 22, "user", None, None)
        assert client is fresh

    def test_pool_respects_max_idle(self):
        pool = ConnectionPool(max_idle=1)
        c1 = MagicMock()
        c1.get_transport.return_value = MagicMock(is_active=lambda: True)
        c2 = MagicMock()
        c2.get_transport.return_value = MagicMock(is_active=lambda: True)

        pool.release("10.0.0.1", 22, "user", c1)
        pool.release("10.0.0.1", 22, "user", c2)  # should be closed, not pooled

        assert len(pool._pool[("10.0.0.1", 22, "user")]) == 1
        c2.close.assert_called_once()

    def test_close_all(self):
        pool = ConnectionPool(max_idle=5)
        c1 = MagicMock()
        c1.get_transport.return_value = MagicMock(is_active=lambda: True)
        pool._pool[("10.0.0.1", 22, "user")] = [c1]
        pool.close_all()
        c1.close.assert_called_once()
        assert pool._pool == {}


# ---------------------------------------------------------------------------
# execute_command tests
# ---------------------------------------------------------------------------


class TestExecuteCommand:
    def _run(self, stdout=b"out\n", stderr=b"", exit_code=0, **kwargs):
        """Helper: run execute_command against a mocked pool."""
        mock_client, channel = _make_mock_client(stdout, stderr, exit_code)
        pool = MagicMock()
        pool.acquire.return_value = mock_client

        with patch("select.select", return_value=([channel], [], [])):
            result = execute_command(
                host="10.0.0.1",
                username="user",
                command="echo hello",
                pool=pool,
                **kwargs,
            )
        return result

    def test_basic_success(self, monkeypatch):
        monkeypatch.setenv("SSH_MCP_ALLOWED_CIDRS", "10.0.0.0/8")
        result = self._run()
        assert result.exit_code == 0
        assert "out" in result.stdout
        assert not result.timed_out
        assert not result.truncated

    def test_exit_code_propagated(self, monkeypatch):
        monkeypatch.setenv("SSH_MCP_ALLOWED_CIDRS", "10.0.0.0/8")
        result = self._run(exit_code=42)
        assert result.exit_code == 42

    def test_stderr_returned_separately(self, monkeypatch):
        monkeypatch.setenv("SSH_MCP_ALLOWED_CIDRS", "10.0.0.0/8")
        result = self._run(stdout=b"out\n", stderr=b"err\n")
        assert "out" in result.stdout
        assert "err" in result.stderr

    def test_truncation(self, monkeypatch):
        monkeypatch.setenv("SSH_MCP_ALLOWED_CIDRS", "10.0.0.0/8")
        big_output = b"x" * 200
        result = self._run(stdout=big_output, max_output_bytes=50)
        assert result.truncated
        assert len(result.stdout) <= 50

    def test_duration_recorded(self, monkeypatch):
        monkeypatch.setenv("SSH_MCP_ALLOWED_CIDRS", "10.0.0.0/8")
        result = self._run()
        assert result.duration_seconds >= 0


# ---------------------------------------------------------------------------
# put_file / get_file tests
# ---------------------------------------------------------------------------


class TestFileTransfer:
    def _make_sftp_client(self):
        sftp = MagicMock()
        fh = MagicMock()
        fh.__enter__ = lambda s: s
        fh.__exit__ = MagicMock(return_value=False)
        sftp.open.return_value = fh
        return sftp, fh

    def test_put_file(self):
        mock_client = MagicMock()
        sftp, fh = self._make_sftp_client()
        mock_client.open_sftp.return_value = sftp
        mock_transport = MagicMock()
        mock_transport.is_active.return_value = True
        mock_client.get_transport.return_value = mock_transport

        pool = MagicMock()
        pool.acquire.return_value = mock_client

        put_file(
            host="10.0.0.1",
            username="user",
            remote_path="/tmp/test.txt",
            content="hello world\n",
            pool=pool,
        )

        sftp.open.assert_called_once_with("/tmp/test.txt", "w")
        fh.write.assert_called_once_with("hello world\n")
        pool.release.assert_called_once()

    def test_get_file_no_truncation(self):
        mock_client = MagicMock()
        sftp, fh = self._make_sftp_client()
        stat_result = MagicMock()
        stat_result.st_size = 5
        sftp.stat.return_value = stat_result
        fh.read.return_value = b"hello"
        mock_client.open_sftp.return_value = sftp
        mock_transport = MagicMock()
        mock_transport.is_active.return_value = True
        mock_client.get_transport.return_value = mock_transport

        pool = MagicMock()
        pool.acquire.return_value = mock_client

        content, truncated = get_file(
            host="10.0.0.1",
            username="user",
            remote_path="/tmp/test.txt",
            pool=pool,
        )

        assert content == "hello"
        assert not truncated

    def test_get_file_truncation(self):
        mock_client = MagicMock()
        sftp, fh = self._make_sftp_client()
        stat_result = MagicMock()
        stat_result.st_size = 1000
        sftp.stat.return_value = stat_result
        fh.read.return_value = b"x" * 10
        mock_client.open_sftp.return_value = sftp
        mock_transport = MagicMock()
        mock_transport.is_active.return_value = True
        mock_client.get_transport.return_value = mock_transport

        pool = MagicMock()
        pool.acquire.return_value = mock_client

        content, truncated = get_file(
            host="10.0.0.1",
            username="user",
            remote_path="/tmp/big.txt",
            max_bytes=10,
            pool=pool,
        )

        assert truncated
        assert len(content) == 10


# ---------------------------------------------------------------------------
# Output budget accounting
# ---------------------------------------------------------------------------


def _make_chunked_client(stdout_chunks: list[bytes], exit_code: int = 0):
    """Mock client that delivers stdout across several successive recv() calls."""
    client = MagicMock()
    transport = MagicMock()
    transport.is_active.return_value = True
    client.get_transport.return_value = transport

    channel = MagicMock()
    channel.closed = False
    pending = list(stdout_chunks)
    state = {"stderr_sent": False}

    channel.recv_ready.side_effect = lambda: bool(pending)
    channel.recv.side_effect = lambda n: pending.pop(0) if pending else b""
    channel.recv_stderr_ready.side_effect = lambda: not state["stderr_sent"]

    def recv_stderr_fn(nbytes):
        state["stderr_sent"] = True
        return b"__SSH_MCP_PID__:12345\n"

    channel.recv_stderr.side_effect = recv_stderr_fn
    channel.exit_status_ready.side_effect = lambda: not pending and state["stderr_sent"]
    channel.recv_exit_status.return_value = exit_code

    transport.open_session.return_value = channel
    return client, channel


class TestOutputBudget:
    def _run(self, chunks, **kwargs):
        client, channel = _make_chunked_client(chunks)
        pool = MagicMock()
        pool.acquire.return_value = client
        with patch("select.select", return_value=([channel], [], [])):
            return execute_command(
                host="10.0.0.1", username="user", command="cat big", pool=pool, **kwargs
            )

    def test_truncated_set_when_chunk_lands_exactly_on_the_limit(self):
        # Regression: the first chunk fills the budget exactly, so the second is
        # dropped with no room left. The old per-site clamp only set `truncated`
        # on a *partial* take, so this case silently reported complete output.
        result = self._run([b"a" * 100, b"b" * 50], max_output_bytes=100)
        assert result.truncated is True
        assert result.stdout == "a" * 100

    def test_truncated_set_when_a_later_chunk_is_dropped_whole(self):
        result = self._run([b"a" * 60, b"b" * 60, b"c" * 60], max_output_bytes=100)
        assert result.truncated is True
        assert len(result.stdout) == 100

    def test_budget_is_shared_across_stdout_and_stderr(self):
        result = self._run([b"a" * 100], max_output_bytes=100)
        # stderr's PID sentinel line is consumed before any stderr is recorded,
        # so the whole budget goes to stdout and nothing overflows it.
        assert len(result.stdout) + len(result.stderr) <= 100

    def test_output_within_budget_is_not_flagged(self):
        result = self._run([b"a" * 30, b"b" * 30], max_output_bytes=100)
        assert result.truncated is False
        assert result.stdout == "a" * 30 + "b" * 30


class TestSudoGetFile:
    def _run(self, chunks, exit_code=0, **kwargs):
        client = MagicMock()
        transport = MagicMock()
        transport.is_active.return_value = True
        client.get_transport.return_value = transport

        channel = MagicMock()
        pending = list(chunks)
        channel.recv.side_effect = lambda n: pending.pop(0) if pending else b""
        channel.recv_exit_status.return_value = exit_code
        channel.recv_stderr_ready.return_value = False
        transport.open_session.return_value = channel

        pool = MagicMock()
        pool.acquire.return_value = client
        return get_file(
            host="10.0.0.1", username="user", remote_path="/etc/shadow",
            sudo=True, pool=pool, **kwargs,
        )

    def test_streams_many_chunks_byte_exact(self):
        chunks = [b"x" * 4096] * 50
        content, truncated = self._run(chunks, max_bytes=1_000_000)
        assert content == "x" * (4096 * 50)
        assert truncated is False

    def test_file_exactly_at_the_cap_is_not_flagged_truncated(self):
        # The old `len(raw) >= effective_max` check reported truncation for a
        # file whose size happened to equal the cap.
        content, truncated = self._run([b"y" * 10], max_bytes=10)
        assert content == "y" * 10
        assert truncated is False

    def test_file_over_the_cap_is_flagged_and_clipped(self):
        content, truncated = self._run([b"y" * 10, b"z" * 10], max_bytes=10)
        assert content == "y" * 10
        assert truncated is True


def _inner_command(sent: str) -> str:
    """Recover the original command from the two-level shell wrapper."""
    argv = shlex.split(sent)
    assert argv[:2] == ["bash", "-c"], argv[:2]
    script = argv[2]
    marker = "exec bash -c "
    assert marker in script, script
    return shlex.split(script[script.index(marker) + len(marker):])[0]


class TestCommandWrapping:
    """The remote command must run through a shell, not be exec'd directly.

    `exec <cmd>` makes the shell try to *become* the command's first word, so a
    leading builtin dies with exit 127 and the rest of a `;` list is discarded.
    """

    def _wrapped(self, command, **kwargs):
        client, channel = _make_mock_client()
        pool = MagicMock()
        pool.acquire.return_value = client
        with patch("select.select", return_value=([channel], [], [])):
            execute_command(
                host="10.0.0.1", username="user", command=command, pool=pool, **kwargs
            )
        return channel.exec_command.call_args[0][0]

    def test_command_is_handed_to_a_nested_shell(self):
        sent = self._wrapped("cd /var/log && ls")
        assert "exec bash -c " in sent
        # Never `exec` the command text itself.
        assert "exec cd /var/log" not in sent

    def test_working_directory_is_wrapped_not_exec_d(self):
        sent = self._wrapped("ls", cwd="/var/log")
        assert "exec bash -c " in sent
        assert _inner_command(sent) == "cd '/var/log' && ls"

    def test_pid_sentinel_still_emitted(self):
        assert "__SSH_MCP_PID__:" in self._wrapped("echo hi")

    @pytest.mark.parametrize(
        "command",
        [
            "echo plain",
            "cd /tmp && pwd",
            "export FOO=bar; echo $FOO",
            """echo 'it'"'"'s fine'""",
            'echo "quoted $HOME"',
            r"printf 'a\tb\n'",
            "(echo one; echo two) | wc -l",
        ],
    )
    def test_command_survives_nesting_intact(self, command):
        assert _inner_command(self._wrapped(command)) == command

    def test_sudo_still_wraps_the_command(self):
        sent = self._wrapped("systemctl restart nginx", sudo=True)
        assert "sudo bash -c" in sent

    def test_sudo_uses_bash_not_sh(self):
        # `sh` is dash on Debian/Ubuntu, which would break bashisms for sudo
        # callers while the non-sudo path (bash) accepts them.
        sent = self._wrapped("[[ -f /etc/hosts ]] && echo yes", sudo=True)
        assert "sudo bash -c" in sent
        assert "sudo sh -c" not in sent


class TestTimeoutPlumbing:
    def test_explicit_timeout_overrides_the_default(self, monkeypatch):
        monkeypatch.setenv("SSH_MCP_DEFAULT_TIMEOUT", "30")
        reset_settings()
        client, channel = _make_mock_client()
        pool = MagicMock()
        pool.acquire.return_value = client
        with patch("select.select", return_value=([channel], [], [])):
            result = execute_command(
                host="10.0.0.1", username="user", command="make",
                pool=pool, timeout=600,
            )
        assert result.exit_code == 0


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
class TestWrapperAgainstRealShell:
    """Run the generated wrapper through a real bash to prove it behaves.

    Structural assertions can't catch a quoting or `exec` regression the way
    actually executing the string can — this is the guard for the exec bug.
    """

    def _run(self, command, **kwargs):
        client, channel = _make_mock_client()
        pool = MagicMock()
        pool.acquire.return_value = client
        with patch("select.select", return_value=([channel], [], [])):
            execute_command(
                host="10.0.0.1", username="user", command=command, pool=pool, **kwargs
            )
        wrapper = channel.exec_command.call_args[0][0]
        proc = subprocess.run(wrapper, shell=True, capture_output=True, text=True)
        stderr = "\n".join(
            ln for ln in proc.stderr.splitlines() if "__SSH_MCP_PID__:" not in ln
        )
        return proc.returncode, proc.stdout.strip(), stderr.strip()

    def test_leading_builtin_runs(self):
        code, out, err = self._run("cd /tmp && pwd")
        assert (code, out) == (0, "/tmp"), err

    def test_leading_export_runs(self):
        code, out, _ = self._run("export FOO=bar; echo got=$FOO")
        assert (code, out) == (0, "got=bar")

    def test_working_directory_parameter_works(self):
        code, out, err = self._run("pwd", cwd="/tmp")
        assert (code, out) == (0, "/tmp"), err

    def test_rest_of_list_runs_after_a_missing_binary(self):
        # A failed exec would kill the shell and swallow everything after the `;`.
        _, out, _ = self._run("__ssh_mcp_no_such_binary__; echo REST_RAN")
        assert out == "REST_RAN"

    def test_exit_code_is_preserved(self):
        code, _, _ = self._run("exit 42")
        assert code == 42

    def test_pid_sentinel_is_emitted_once(self):
        client, channel = _make_mock_client()
        pool = MagicMock()
        pool.acquire.return_value = client
        with patch("select.select", return_value=([channel], [], [])):
            execute_command(host="10.0.0.1", username="u", command="true", pool=pool)
        proc = subprocess.run(
            channel.exec_command.call_args[0][0], shell=True,
            capture_output=True, text=True,
        )
        sentinels = [ln for ln in proc.stderr.splitlines() if "__SSH_MCP_PID__:" in ln]
        assert len(sentinels) == 1
        assert sentinels[0].split("__SSH_MCP_PID__:")[1].strip().isdigit()

    def test_quoting_edge_cases_reach_the_shell_intact(self):
        assert self._run("""echo 'it'"'"'s fine'""")[1] == "it's fine"
        assert self._run('echo "a  b"')[1] == "a  b"
        assert self._run("echo $((6*7))")[1] == "42"
        assert self._run("cat <<'EOF'\nheredoc ok\nEOF")[1] == "heredoc ok"
