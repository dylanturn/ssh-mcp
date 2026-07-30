"""Tests for ssh_mcp.server — FastMCP tool definitions."""

from __future__ import annotations

import json
import logging

from unittest.mock import MagicMock, patch

import pytest

from ssh_mcp.config import reset_settings
from ssh_mcp.connection import CommandResult, reset_pool
from ssh_mcp.output_store import get_store, reset_store
from ssh_mcp.security import CIDRValidationError
from ssh_mcp.server import (
    _LIBRARY_LOGGERS,
    _configure_logging,
    _parse_args,
    download_file as _download_tool,
    execute_ssh_command as _exec_tool,
    find as _find_tool,
    ping as _ping_tool,
    read_command_output as _read_output_tool,
    reboot as _reboot_tool,
    systemd_service as _systemd_tool,
    upload_file as _upload_tool,
)

# @mcp.tool() wraps functions in FunctionTool objects; unwrap to the plain callable.
execute_ssh_command = _exec_tool.fn
upload_file = _upload_tool.fn
download_file = _download_tool.fn
find = _find_tool.fn
systemd_service = _systemd_tool.fn
reboot = _reboot_tool.fn
ping = _ping_tool.fn
read_command_output = _read_output_tool.fn


@pytest.fixture(autouse=True)
def reset_state(tmp_path, monkeypatch):
    monkeypatch.setenv("SSH_MCP_SPOOL_DIR", str(tmp_path / "spool"))
    reset_settings()
    reset_pool()
    reset_store()
    yield
    reset_settings()
    reset_pool()
    reset_store()


@pytest.fixture
def small_inline_limit(monkeypatch):
    """Make spooling easy to trigger without building megabyte fixtures."""
    monkeypatch.setenv("SSH_MCP_INLINE_OUTPUT_LIMIT", "512")
    reset_settings()


class TestExecuteSshCommand:
    def test_cidr_denial_short_circuits(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = execute_ssh_command(host="10.0.0.1", command="ls")
        assert "error" in result
        assert "denied" in result["error"]

    def test_success_returns_structured_output(self, monkeypatch):
        monkeypatch.setenv("SSH_MCP_ALLOWED_CIDRS", "10.0.0.0/8")
        reset_settings()

        mock_result = CommandResult(
            stdout="hello\n",
            stderr="",
            exit_code=0,
            timed_out=False,
            truncated=False,
            duration_seconds=0.1,
        )
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            result = execute_ssh_command(host="10.0.0.1", command="echo hello")

        assert result["stdout"] == "hello\n"
        assert result["stderr"] == ""
        assert result["exit_code"] == 0
        assert result["timed_out"] is False
        assert result["truncated"] is False
        assert result["duration_seconds"] == 0.1

    def test_timeout_flag_propagated(self, monkeypatch):
        monkeypatch.setenv("SSH_MCP_ALLOWED_CIDRS", "10.0.0.0/8")
        reset_settings()

        mock_result = CommandResult(
            stdout="partial",
            stderr="",
            exit_code=-1,
            timed_out=True,
            truncated=False,
            duration_seconds=30.0,
        )
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            result = execute_ssh_command(host="10.0.0.1", command="sleep 100")

        assert result["timed_out"] is True
        assert result["exit_code"] == -1
        assert result["stdout"] == "partial"

    def test_truncated_flag_propagated(self, monkeypatch):
        monkeypatch.setenv("SSH_MCP_ALLOWED_CIDRS", "10.0.0.0/8")
        reset_settings()

        mock_result = CommandResult(
            stdout="x" * 100,
            stderr="",
            exit_code=0,
            timed_out=False,
            truncated=True,
            duration_seconds=1.0,
        )
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            result = execute_ssh_command(host="10.0.0.1", command="cat bigfile")

        assert result["truncated"] is True


class TestUploadFile:
    def test_cidr_denial(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = upload_file(
                host="10.0.0.1",
                remote_path="/tmp/f",
                content="data",
            )
        assert "error" in result

    def test_success(self):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.put_file") as mock_put:
            result = upload_file(
                host="10.0.0.1",
                remote_path="/tmp/test.txt",
                content="hello",
            )
        mock_put.assert_called_once()
        assert result["success"] is True
        assert result["remote_path"] == "/tmp/test.txt"
        assert result["bytes_written"] == 5  # len("hello")


class TestDownloadFile:
    def test_cidr_denial(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = download_file(
                host="10.0.0.1",
                remote_path="/tmp/f",
            )
        assert "error" in result

    def test_success_not_truncated(self):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.get_file", return_value=("file content", False)):
            result = download_file(
                host="10.0.0.1",
                remote_path="/tmp/test.txt",
            )
        assert result["content"] == "file content"
        assert result["truncated"] is False
        assert result["remote_path"] == "/tmp/test.txt"

    def test_success_truncated(self):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.get_file", return_value=("partial", True)):
            result = download_file(
                host="10.0.0.1",
                remote_path="/var/log/big.log",
            )
        assert result["truncated"] is True
        assert result["content"] == "partial"


class TestFind:
    def test_cidr_denial(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = find(host="10.0.0.1", path="/tmp")
        assert "error" in result

    def test_success_returns_structured_results(self):
        entries = [
            {"path": "/tmp/a.txt", "size": 100, "mtime": 1700000000, "owner": "root", "type": "f", "mode": "0o644"},
            {"path": "/tmp/subdir", "size": 4096, "mtime": 1700000001, "owner": "root", "type": "d", "mode": "0o755"},
        ]
        mock_result = CommandResult(
            stdout=json.dumps(entries) + "\n", stderr="", exit_code=0,
        )
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            result = find(host="10.0.0.1", path="/tmp")

        assert result["count"] == 2
        assert result["results"][0]["path"] == "/tmp/a.txt"
        assert result["results"][1]["type"] == "d"

    def test_remote_error_propagated(self):
        mock_result = CommandResult(
            stdout="", stderr="No such file or directory\n", exit_code=1,
        )
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            result = find(host="10.0.0.1", path="/nonexistent")
        assert "error" in result
        assert result["exit_code"] == 1


class TestSystemdService:
    def test_cidr_denial(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = systemd_service(host="10.0.0.1", unit="nginx")
        assert "error" in result

    def test_invalid_action_rejected(self):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"):
            result = systemd_service(host="10.0.0.1", unit="nginx", action="destroy")
        assert "error" in result
        assert "not allowed" in result["error"]

    def test_invalid_unit_name_rejected(self):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"):
            result = systemd_service(host="10.0.0.1", unit="nginx; rm -rf /")
        assert "error" in result
        assert "Invalid unit name" in result["error"]

    def test_status_returns_properties(self):
        status_output = (
            "ActiveState=active\n"
            "SubState=running\n"
            "UnitFileState=enabled\n"
            "Description=A high performance web server\n"
        )
        mock_result = CommandResult(stdout=status_output, stderr="", exit_code=0)
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            result = systemd_service(host="10.0.0.1", unit="nginx", action="status")

        assert result["active_state"] == "active"
        assert result["sub_state"] == "running"
        assert result["enabled"] == "enabled"
        assert result["action_exit_code"] == 0

    def test_restart_calls_action_then_status(self):
        action_result = CommandResult(stdout="", stderr="", exit_code=0)
        status_result = CommandResult(
            stdout="ActiveState=active\nSubState=running\nUnitFileState=enabled\nDescription=nginx\n",
            stderr="", exit_code=0,
        )
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", side_effect=[action_result, status_result]) as mock_exec:
            result = systemd_service(host="10.0.0.1", unit="nginx", action="restart")

        assert mock_exec.call_count == 2
        # First call is the restart action
        first_call_cmd = mock_exec.call_args_list[0].kwargs["command"]
        assert "restart" in first_call_cmd
        assert result["active_state"] == "active"
        assert result["action"] == "restart"


class TestReboot:
    def test_cidr_denial(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = reboot(host="10.0.0.1", confirm=True)
        assert "error" in result

    def test_confirm_false_aborts(self):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"):
            result = reboot(host="10.0.0.1", confirm=False)
        assert "error" in result
        assert "aborted" in result["error"].lower()

    def test_reboot_and_comeback(self):
        reboot_result = CommandResult(stdout="", stderr="", exit_code=-1, timed_out=True)
        uptime_result = CommandResult(stdout=" 12:00:00 up 0 min\n", stderr="", exit_code=0)

        call_count = {"n": 0}
        def mock_exec(**kwargs):
            call_count["n"] += 1
            if call_count["n"] == 1:
                return reboot_result
            return uptime_result

        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", side_effect=mock_exec), \
             patch("ssh_mcp.server.time.sleep"):
            result = reboot(host="10.0.0.1", confirm=True, wait_timeout=10)

        assert result["rebooted"] is True
        assert result["came_back"] is True


class TestPing:
    def test_cidr_denial(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = ping(host="10.0.0.1")
        assert result["reachable"] is False

    def test_success(self):
        mock_result = CommandResult(
            stdout=" 12:00:00 up 5 days, 3:21, 2 users\n", stderr="", exit_code=0,
        )
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            result = ping(host="10.0.0.1")

        assert result["reachable"] is True
        assert "up 5 days" in result["uptime"]
        assert result["latency_ms"] >= 0

    def test_unreachable(self):
        mock_result = CommandResult(stdout="", stderr="connection refused", exit_code=255)
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            result = ping(host="10.0.0.1")

        assert result["reachable"] is False
        assert "error" in result


# ---------------------------------------------------------------------------
# Output spooling
# ---------------------------------------------------------------------------


def _big_text(lines: int = 500, marker: str = "E: Could not get lock") -> str:
    body = "\n".join(
        f"Get:{i} http://archive.ubuntu.com/ubuntu noble InRelease"
        for i in range(1, lines + 1)
    )
    return f"{body}\n{marker}\nReading package lists... Done"


def _spool_exec(command: str = "apt-get update -y", **kwargs):
    """Run execute_ssh_command against a mocked CommandResult."""
    result = CommandResult(exit_code=0, duration_seconds=1.2, **kwargs)
    with patch("ssh_mcp.server.validate_host", return_value="10.0.0.5"), \
         patch("ssh_mcp.server.execute_command", return_value=result):
        return execute_ssh_command(host="10.0.0.5", command=command)


class TestExecuteSshCommandSpooling:
    def test_small_output_response_is_unchanged(self, small_inline_limit):
        result = _spool_exec(stdout="hello\n", stderr="")
        assert result["stdout"] == "hello\n"
        assert set(result) == {
            "stdout", "stderr", "exit_code", "timed_out", "timeout_seconds",
            "truncated", "discarded_bytes", "duration_seconds",
        }

    def test_large_stdout_is_spooled(self, small_inline_limit):
        text = _big_text()
        result = _spool_exec(stdout=text, stderr="")

        assert result["stdout_output_id"].startswith("out_")
        assert result["stdout_total_bytes"] == len(text.encode("utf-8"))
        assert result["stdout_total_lines"] == len(text.splitlines())
        assert len(result["stdout"].encode("utf-8")) < len(text.encode("utf-8"))
        assert "read_command_output" in result["hint"]

    def test_preview_shows_both_head_and_tail(self, small_inline_limit):
        result = _spool_exec(stdout=_big_text(), stderr="")
        preview = result["stdout"]
        assert preview.startswith("Get:1 http")
        # The decisive line of an apt run is at the end — it must survive.
        assert "E: Could not get lock" in preview
        assert "omitted" in preview
        assert result["stdout_output_id"] in preview

    def test_small_stderr_stays_inline_when_stdout_spools(self, small_inline_limit):
        result = _spool_exec(stdout=_big_text(), stderr="W: minor warning\n")
        assert result["stderr"] == "W: minor warning\n"
        assert "stderr_output_id" not in result

    def test_large_stderr_is_spooled_separately(self, small_inline_limit):
        result = _spool_exec(stdout=_big_text(), stderr=_big_text(marker="W: noisy"))
        assert result["stdout_output_id"] != result["stderr_output_id"]
        assert result["hint"].count("out_") == 2

    def test_capture_truncation_is_recorded(self, small_inline_limit):
        result = _spool_exec(stdout=_big_text(), stderr="", truncated=True)
        source = read_command_output(output_id=result["stdout_output_id"])["source"]
        assert source["truncated"] is True
        assert source["label"] == "apt-get update -y"

    def test_spooled_payload_is_byte_exact(self, small_inline_limit):
        text = _big_text()
        result = _spool_exec(stdout=text, stderr="")
        full = read_command_output(
            output_id=result["stdout_output_id"], mode="full", lines=10_000,
        )
        # Nothing is lost by spooling — only the inline response is abbreviated.
        assert full["total_bytes"] == len(text.encode("utf-8"))


class TestDownloadFileSpooling:
    def test_small_file_response_is_unchanged(self, small_inline_limit):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.5"), \
             patch("ssh_mcp.server.get_file", return_value=("short\n", False)):
            result = download_file(host="10.0.0.5", remote_path="/etc/hostname")
        assert result["content"] == "short\n"
        assert "output_id" not in result

    def test_large_file_is_spooled(self, small_inline_limit):
        text = _big_text()
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.5"), \
             patch("ssh_mcp.server.get_file", return_value=(text, False)):
            result = download_file(host="10.0.0.5", remote_path="/var/log/syslog")

        assert result["output_id"].startswith("out_")
        assert result["total_bytes"] == len(text.encode("utf-8"))
        assert result["remote_path"] == "/var/log/syslog"
        assert read_command_output(
            output_id=result["output_id"], mode="tail", lines=1,
        )["content"] == "Reading package lists... Done"


class TestFindSpooling:
    @staticmethod
    def _entries(count):
        return [
            {"path": f"/usr/lib/x{i}.so", "size": i, "mtime": 1,
             "owner": "root", "type": "f", "mode": "0644"}
            for i in range(count)
        ]

    def _run(self, entries):
        mock_result = CommandResult(stdout=json.dumps(entries), stderr="", exit_code=0)
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.5"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            return find(host="10.0.0.5", path="/usr")

    def test_small_result_set_is_unchanged(self, small_inline_limit):
        result = self._run(self._entries(2))
        assert result["count"] == 2
        assert len(result["results"]) == 2
        assert "output_id" not in result

    def test_large_result_set_is_spooled_as_jsonl(self, small_inline_limit):
        result = self._run(self._entries(400))
        assert result["count"] == 400  # exact, not the inline slice
        assert len(result["results"]) == 50
        assert result["results_truncated"] is True
        assert result["results_format"] == "jsonl"

    def test_spooled_results_grep_per_entry(self, small_inline_limit):
        result = self._run(self._entries(400))
        hit = read_command_output(
            output_id=result["output_id"], mode="grep", pattern=r"/usr/lib/x37\.so",
        )
        assert hit["matches"] == 1
        payload = hit["content"].split(":", 1)[1]
        assert json.loads(payload)["size"] == 37


class TestReadCommandOutput:
    @pytest.fixture
    def output_id(self):
        return get_store().store(
            "\n".join(f"line {i}" for i in range(1, 101)),
            source="execute_ssh_command", stream="stdout",
            host="10.0.0.5", label="journalctl -u nginx",
        ).output_id

    def test_head(self, output_id):
        result = read_command_output(output_id=output_id, mode="head", lines=2)
        assert result["content"] == "line 1\nline 2"
        assert result["total_lines"] == 100

    def test_tail(self, output_id):
        result = read_command_output(output_id=output_id, mode="tail", lines=2)
        assert result["content"] == "line 99\nline 100"

    def test_slice(self, output_id):
        result = read_command_output(
            output_id=output_id, mode="slice", lines=1, start_line=42
        )
        assert result["content"] == "line 42"

    def test_grep(self, output_id):
        result = read_command_output(
            output_id=output_id, mode="grep", pattern="^line 7$"
        )
        assert result["matches"] == 1
        assert result["content"] == "7:line 7"

    def test_source_metadata_is_echoed(self, output_id):
        source = read_command_output(output_id=output_id)["source"]
        assert source["label"] == "journalctl -u nginx"

    def test_unknown_id_returns_actionable_error(self):
        result = read_command_output(output_id="out_deadbeef1234")
        assert "Unknown or expired" in result["error"]
        assert "re-run" in result["error"].lower()

    def test_path_traversal_id_returns_error(self):
        assert "error" in read_command_output(output_id="../../../etc/passwd")

    def test_grep_without_pattern_returns_error(self, output_id):
        result = read_command_output(output_id=output_id, mode="grep")
        assert "requires a pattern" in result["error"]

    def test_invalid_regex_returns_error(self, output_id):
        result = read_command_output(output_id=output_id, mode="grep", pattern="[")
        assert "Invalid pattern" in result["error"]

    def test_unknown_mode_lists_valid_modes(self, output_id):
        result = read_command_output(output_id=output_id, mode="sideways")
        assert "head" in result["error"] and "grep" in result["error"]


class TestExecuteSshCommandTimeout:
    def _call(self, monkeypatch, **kwargs):
        result = CommandResult(stdout="", stderr="", exit_code=0)
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.5"), \
             patch("ssh_mcp.server.execute_command", return_value=result) as mock:
            payload = execute_ssh_command(host="10.0.0.5", command="make", **kwargs)
        return payload, mock.call_args.kwargs

    def test_defaults_to_the_server_setting(self, monkeypatch):
        monkeypatch.setenv("SSH_MCP_DEFAULT_TIMEOUT", "30")
        reset_settings()
        payload, kwargs = self._call(monkeypatch)
        assert kwargs["timeout"] == 30
        assert payload["timeout_seconds"] == 30

    def test_explicit_timeout_is_passed_through(self, monkeypatch):
        payload, kwargs = self._call(monkeypatch, timeout=900)
        assert kwargs["timeout"] == 900
        assert payload["timeout_seconds"] == 900

    def test_timeout_is_clamped_to_the_server_maximum(self, monkeypatch):
        monkeypatch.setenv("SSH_MCP_MAX_TIMEOUT", "120")
        reset_settings()
        payload, kwargs = self._call(monkeypatch, timeout=99_999)
        assert kwargs["timeout"] == 120
        assert payload["timeout_seconds"] == 120

    def test_timeout_is_exposed_in_the_tool_schema(self):
        props = _exec_tool.parameters["properties"]
        assert "timeout" in props


class TestTruncationIsNotReassuring:
    """The hint is read when the agent decides what to do next — it must warn.

    Reported: a 1 MiB-capped `ls -laR` produced `truncated: true` alongside a
    hint saying to "read the rest with read_command_output". There is no rest.
    """

    def _run(self, stdout, **kw):
        result = CommandResult(stdout=stdout, stderr="", exit_code=0, **kw)
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.5"), \
             patch("ssh_mcp.server.execute_command", return_value=result):
            return execute_ssh_command(host="10.0.0.5", command="ls -laR /usr /etc")

    def test_hint_leads_with_the_loss(self, small_inline_limit):
        payload = self._run("x\n" * 400, truncated=True, discarded_bytes=99_000)
        hint = payload["hint"]
        assert hint.startswith("WARNING")
        assert "99000 bytes" in hint
        assert "LOST" in hint
        assert "does NOT prove absence" in hint

    def test_hint_says_nothing_lost_when_only_spooled(self, small_inline_limit):
        payload = self._run("x\n" * 400)
        assert "Nothing was lost" in payload["hint"]
        assert "WARNING" not in payload["hint"]

    def test_truncated_but_inline_still_warns(self, small_inline_limit):
        # Too small to spool, but still cut at the cap — the warning is the
        # only signal, since there is no handle to carry it.
        payload = self._run("short", truncated=True, discarded_bytes=5000)
        assert "output_id" not in str(sorted(payload))
        assert payload["hint"].startswith("WARNING")

    def test_reading_the_handle_also_warns(self, small_inline_limit):
        payload = self._run("x\n" * 400, truncated=True, discarded_bytes=1)
        result = read_command_output(
            output_id=payload["stdout_output_id"], mode="grep", pattern="systemd",
        )
        assert result["matches"] == 0
        assert "warning" in result, "a zero-match grep on a cut handle must warn"
        assert result["source"]["truncated"] is True

    def test_capped_response_flag_is_not_named_truncated(self, small_inline_limit):
        payload = self._run("line\n" * 400)
        result = read_command_output(
            output_id=payload["stdout_output_id"], mode="full", lines=5000,
        )
        # `truncated` means data loss; the per-call ceiling must not reuse it.
        assert "truncated" not in result
        assert "response_capped" in result


class TestSpoolFailureDegrades:
    """A broken spool must not fail a command that ran successfully."""

    def _run(self, exc):
        result = CommandResult(stdout="line\n" * 500, stderr="", exit_code=0)
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.5"), \
             patch("ssh_mcp.server.execute_command", return_value=result), \
             patch("ssh_mcp.server.get_store") as get_store_mock:
            get_store_mock.return_value.store.side_effect = exc
            return execute_ssh_command(host="10.0.0.5", command="ls -laR /usr")

    def test_permission_denied_does_not_raise(self, small_inline_limit):
        payload = self._run(PermissionError(13, "Permission denied"))
        assert payload["exit_code"] == 0
        assert "error" not in payload

    def test_reports_the_spool_failure_actionably(self, small_inline_limit):
        payload = self._run(PermissionError(13, "Permission denied"))
        err = payload["stdout_spool_error"]
        assert "Permission denied" in err
        assert "server-side configuration problem" in err

    def test_no_handle_is_offered_when_spooling_failed(self, small_inline_limit):
        payload = self._run(OSError(28, "No space left on device"))
        assert "stdout_output_id" not in payload
        assert "could not be spooled" in payload["stdout"]

    def test_output_excerpt_is_still_returned(self, small_inline_limit):
        payload = self._run(OSError(30, "Read-only file system"))
        assert payload["stdout"].startswith("line")
        assert payload["stdout_total_lines"] == 500


class TestLoggingScope:
    """SSH_MCP_LOG_LEVEL must not turn on dependency logging.

    sse_starlette and the MCP server log whole SSE chunks at DEBUG — that is
    the full JSON-RPC payload, i.e. the contents of remote files and command
    output. basicConfig(level=...) set the *root* logger, so raising our own
    level to debug an SSH problem dumped all of it to the console.
    """

    @pytest.fixture(autouse=True)
    def restore_logging(self):
        """_configure_logging mutates global state; put it back afterwards."""
        root = logging.getLogger()
        saved = (root.level, root.handlers[:])
        levels = {n: logging.getLogger(n).level for n in _LIBRARY_LOGGERS}
        levels["ssh_mcp"] = logging.getLogger("ssh_mcp").level
        yield
        root.setLevel(saved[0])
        root.handlers[:] = saved[1]
        for name, level in levels.items():
            logging.getLogger(name).setLevel(level)

    @staticmethod
    def _effective(name):
        return logging.getLogger(name).getEffectiveLevel()

    def test_our_debug_does_not_enable_library_debug(self):
        _configure_logging("DEBUG", "WARNING")
        assert self._effective("ssh_mcp.connection") == logging.DEBUG
        for name in ("sse_starlette.sse", "mcp.server.lowlevel.server",
                     "uvicorn.access", "httpx"):
            assert self._effective(name) == logging.WARNING, name

    def test_unlisted_dependencies_are_clamped_too(self):
        _configure_logging("DEBUG", "WARNING")
        # Anything without an explicit level falls back to root.
        assert self._effective("some_future_dependency.wire") == logging.WARNING

    def test_library_debug_is_opt_in(self):
        _configure_logging("INFO", "DEBUG")
        assert self._effective("sse_starlette.sse") == logging.DEBUG
        assert self._effective("ssh_mcp.connection") == logging.INFO

    def test_defaults_are_quiet(self):
        _configure_logging()
        assert self._effective("ssh_mcp.connection") == logging.INFO
        assert self._effective("mcp.server.lowlevel.server") == logging.WARNING

    def test_unknown_level_names_fall_back_safely(self):
        _configure_logging("NOPE", "ALSO_NOPE")
        assert self._effective("ssh_mcp.connection") == logging.INFO
        assert self._effective("sse_starlette.sse") == logging.WARNING

    def test_configuring_twice_does_not_stack_handlers(self):
        _configure_logging()
        _configure_logging()
        assert len(logging.getLogger().handlers) == 1

    def test_cli_exposes_the_library_level(self):
        args = _parse_args(["--library-log-level", "ERROR"])
        assert args.library_log_level == "ERROR"
