"""Tests for ssh_mcp.server — FastMCP tool definitions."""

from __future__ import annotations

import json

from unittest.mock import MagicMock, patch

import pytest

from ssh_mcp.config import reset_settings
from ssh_mcp.connection import CommandResult, reset_pool
from ssh_mcp.security import CIDRValidationError
from ssh_mcp.server import (
    download_file as _download_tool,
    execute_ssh_command as _exec_tool,
    find as _find_tool,
    ping as _ping_tool,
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


@pytest.fixture(autouse=True)
def reset_state():
    reset_settings()
    reset_pool()
    yield
    reset_settings()
    reset_pool()


class TestExecuteSshCommand:
    def test_cidr_denial_short_circuits(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = execute_ssh_command(host="10.0.0.1", username="user", command="ls")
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
            result = execute_ssh_command(host="10.0.0.1", username="user", command="echo hello")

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
            result = execute_ssh_command(host="10.0.0.1", username="user", command="sleep 100")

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
            result = execute_ssh_command(
                host="10.0.0.1", username="user", command="cat bigfile", max_output_bytes=100
            )

        assert result["truncated"] is True


class TestUploadFile:
    def test_cidr_denial(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = upload_file(
                host="10.0.0.1",
                username="user",
                remote_path="/tmp/f",
                content="data",
            )
        assert "error" in result

    def test_success(self):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.put_file") as mock_put:
            result = upload_file(
                host="10.0.0.1",
                username="user",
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
                username="user",
                remote_path="/tmp/f",
            )
        assert "error" in result

    def test_success_not_truncated(self):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.get_file", return_value=("file content", False)):
            result = download_file(
                host="10.0.0.1",
                username="user",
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
                username="user",
                remote_path="/var/log/big.log",
                max_bytes=100,
            )
        assert result["truncated"] is True
        assert result["content"] == "partial"


class TestFind:
    def test_cidr_denial(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = find(host="10.0.0.1", username="user", path="/tmp")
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
            result = find(host="10.0.0.1", username="user", path="/tmp")

        assert result["count"] == 2
        assert result["results"][0]["path"] == "/tmp/a.txt"
        assert result["results"][1]["type"] == "d"

    def test_remote_error_propagated(self):
        mock_result = CommandResult(
            stdout="", stderr="No such file or directory\n", exit_code=1,
        )
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            result = find(host="10.0.0.1", username="user", path="/nonexistent")
        assert "error" in result
        assert result["exit_code"] == 1


class TestSystemdService:
    def test_cidr_denial(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = systemd_service(host="10.0.0.1", username="user", unit="nginx")
        assert "error" in result

    def test_invalid_action_rejected(self):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"):
            result = systemd_service(host="10.0.0.1", username="user", unit="nginx", action="destroy")
        assert "error" in result
        assert "not allowed" in result["error"]

    def test_invalid_unit_name_rejected(self):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"):
            result = systemd_service(host="10.0.0.1", username="user", unit="nginx; rm -rf /")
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
            result = systemd_service(host="10.0.0.1", username="user", unit="nginx", action="status")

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
            result = systemd_service(host="10.0.0.1", username="user", unit="nginx", action="restart")

        assert mock_exec.call_count == 2
        # First call is the restart action
        first_call_cmd = mock_exec.call_args_list[0].kwargs["command"]
        assert "restart" in first_call_cmd
        assert result["active_state"] == "active"
        assert result["action"] == "restart"


class TestReboot:
    def test_cidr_denial(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = reboot(host="10.0.0.1", username="user", confirm=True)
        assert "error" in result

    def test_confirm_false_aborts(self):
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"):
            result = reboot(host="10.0.0.1", username="user", confirm=False)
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
            result = reboot(host="10.0.0.1", username="user", confirm=True, wait_timeout=10)

        assert result["rebooted"] is True
        assert result["came_back"] is True


class TestPing:
    def test_cidr_denial(self):
        with patch("ssh_mcp.server.validate_host", side_effect=CIDRValidationError("denied")):
            result = ping(host="10.0.0.1", username="user")
        assert result["reachable"] is False

    def test_success(self):
        mock_result = CommandResult(
            stdout=" 12:00:00 up 5 days, 3:21, 2 users\n", stderr="", exit_code=0,
        )
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            result = ping(host="10.0.0.1", username="user")

        assert result["reachable"] is True
        assert "up 5 days" in result["uptime"]
        assert result["latency_ms"] >= 0

    def test_unreachable(self):
        mock_result = CommandResult(stdout="", stderr="connection refused", exit_code=255)
        with patch("ssh_mcp.server.validate_host", return_value="10.0.0.1"), \
             patch("ssh_mcp.server.execute_command", return_value=mock_result):
            result = ping(host="10.0.0.1", username="user")

        assert result["reachable"] is False
        assert "error" in result
