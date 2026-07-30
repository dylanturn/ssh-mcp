"""Tests for ssh_mcp.output_store — the on-disk spool for oversized output."""

from __future__ import annotations

import json
import os

import pytest

from ssh_mcp.config import reset_settings
from ssh_mcp.output_store import (
    MAX_LINE_CHARS,
    OutputNotFoundError,
    OutputStore,
    get_store,
    preview,
    reset_store,
)


@pytest.fixture(autouse=True)
def reset_state(tmp_path, monkeypatch):
    monkeypatch.setenv("SSH_MCP_SPOOL_DIR", str(tmp_path / "spool"))
    reset_settings()
    reset_store()
    yield
    reset_settings()
    reset_store()


@pytest.fixture
def store(tmp_path):
    return OutputStore(spool_dir=str(tmp_path / "spool"))


def _seed(store, lines=200, label="apt-get update -y"):
    text = "\n".join(f"line {i}" for i in range(1, lines + 1))
    meta = store.store(
        text,
        source="execute_ssh_command",
        stream="stdout",
        host="10.0.0.5",
        label=label,
    )
    return meta, text


# ---------------------------------------------------------------------------
# Storing
# ---------------------------------------------------------------------------


class TestStore:
    def test_store_and_meta_roundtrip(self, store):
        meta, text = _seed(store, lines=3)
        loaded = store.meta(meta.output_id)
        assert loaded.output_id == meta.output_id
        assert loaded.byte_size == len(text.encode("utf-8"))
        assert loaded.line_count == 3
        assert loaded.source == "execute_ssh_command"
        assert loaded.stream == "stdout"
        assert loaded.host == "10.0.0.5"
        assert loaded.label == "apt-get update -y"

    def test_ids_are_unique(self, store):
        ids = {_seed(store, lines=1)[0].output_id for _ in range(10)}
        assert len(ids) == 10

    def test_long_label_is_clipped(self, store):
        meta, _ = _seed(store, lines=1, label="x" * 500)
        assert len(store.meta(meta.output_id).label) == 200

    def test_truncated_flag_is_preserved(self, store):
        meta = store.store(
            "partial",
            source="execute_ssh_command",
            stream="stdout",
            host="h",
            label="l",
            truncated=True,
        )
        assert store.meta(meta.output_id).truncated is True

    def test_list_returns_entries_oldest_first(self, store):
        first, _ = _seed(store, lines=1)
        second, _ = _seed(store, lines=1)
        listed = [m.output_id for m in store.list()]
        assert listed.index(first.output_id) < listed.index(second.output_id)

    @pytest.mark.parametrize(
        "bad_id",
        ["../../../etc/passwd", "out_zzzzzzzzzzzz", "out_abc", "", "out_abcdef12345/x"],
    )
    def test_rejects_malformed_output_id(self, store, bad_id):
        with pytest.raises(OutputNotFoundError):
            store.meta(bad_id)

    def test_unknown_id_raises(self, store):
        with pytest.raises(OutputNotFoundError):
            store.read("out_deadbeef1234")


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------


class TestRead:
    def test_head(self, store):
        meta, _ = _seed(store)
        result = store.read(meta.output_id, mode="head", lines=3)
        assert result["content"] == "line 1\nline 2\nline 3"
        assert (result["start_line"], result["end_line"]) == (1, 3)
        assert result["next_start_line"] == 4
        assert result["total_lines"] == 200
        assert result["truncated"] is False

    def test_tail(self, store):
        meta, _ = _seed(store)
        result = store.read(meta.output_id, mode="tail", lines=2)
        assert result["content"] == "line 199\nline 200"
        assert (result["start_line"], result["end_line"]) == (199, 200)
        assert result["next_start_line"] is None

    def test_slice(self, store):
        meta, _ = _seed(store)
        result = store.read(meta.output_id, mode="slice", lines=2, start_line=50)
        assert result["content"] == "line 50\nline 51"
        assert result["start_line"] == 50
        assert result["next_start_line"] == 52

    def test_full(self, store):
        meta, text = _seed(store, lines=5)
        result = store.read(meta.output_id, mode="full")
        assert result["content"] == text
        assert result["truncated"] is False
        assert result["next_start_line"] is None

    def test_full_respects_byte_ceiling(self, store):
        meta, _ = _seed(store)
        result = store.read(meta.output_id, mode="full", max_bytes=30)
        assert result["truncated"] is True
        assert len(result["content"].encode("utf-8")) <= 30
        assert result["next_start_line"] == result["end_line"] + 1

    def test_slice_pagination_reconstructs_payload(self, store):
        meta, text = _seed(store, lines=500)
        seen, start = [], 1
        while start:
            page = store.read(meta.output_id, mode="slice", lines=10_000,
                              start_line=start, max_bytes=200)
            seen.extend(page["content"].split("\n"))
            start = page["next_start_line"]
        assert seen == text.split("\n")

    def test_slice_past_end_returns_empty(self, store):
        meta, _ = _seed(store, lines=5)
        result = store.read(meta.output_id, mode="slice", start_line=99)
        assert result["content"] == ""
        assert result["lines_returned"] == 0

    def test_unknown_mode_raises(self, store):
        meta, _ = _seed(store, lines=1)
        with pytest.raises(ValueError, match="Unknown mode"):
            store.read(meta.output_id, mode="bogus")

    def test_source_metadata_is_echoed(self, store):
        meta, _ = _seed(store, lines=1)
        source = store.read(meta.output_id)["source"]
        assert source["source"] == "execute_ssh_command"
        assert source["host"] == "10.0.0.5"
        assert source["label"] == "apt-get update -y"

    def test_long_single_line_is_clamped(self, store):
        # wget/curl write progress with \r, so a spooled download can be one
        # line megabytes long; head must stay small anyway.
        meta = store.store(
            "x" * 1_000_000,
            source="execute_ssh_command",
            stream="stdout",
            host="h",
            label="wget https://example.com/big.iso",
        )
        content = store.read(meta.output_id, mode="head", lines=1)["content"]
        assert len(content) < MAX_LINE_CHARS + 100
        assert content.endswith("chars]")


# ---------------------------------------------------------------------------
# Grep
# ---------------------------------------------------------------------------


class TestGrep:
    def test_matches_only(self, store):
        meta = store.store(
            "alpha\nbeta\ngamma\nalpha again",
            source="execute_ssh_command", stream="stdout", host="h", label="l",
        )
        result = store.read(meta.output_id, mode="grep", pattern="alpha")
        assert result["matches"] == 2
        assert result["content"] == "1:alpha\n--\n4:alpha again"
        assert result["truncated"] is False

    def test_ignore_case(self, store):
        meta = store.store(
            "ERROR: boom\nfine",
            source="execute_ssh_command", stream="stdout", host="h", label="l",
        )
        assert store.read(meta.output_id, mode="grep", pattern="error")["matches"] == 0
        hit = store.read(meta.output_id, mode="grep", pattern="error", ignore_case=True)
        assert hit["matches"] == 1

    def test_context_includes_neighbours(self, store):
        meta, _ = _seed(store, lines=10)
        result = store.read(meta.output_id, mode="grep", pattern="^line 5$", context=1)
        assert result["content"] == "4:line 4\n5:line 5\n6:line 6"
        assert result["matches"] == 1

    def test_max_matches_flags_truncation(self, store):
        meta, _ = _seed(store, lines=100)
        result = store.read(meta.output_id, mode="grep", pattern="line", max_matches=5)
        assert result["matches"] == 100
        assert result["matches_returned"] == 5
        assert result["truncated"] is True

    def test_byte_ceiling_flags_truncation(self, store):
        meta, _ = _seed(store, lines=100)
        result = store.read(meta.output_id, mode="grep", pattern="line", max_bytes=40)
        assert result["truncated"] is True
        assert len(result["content"].encode("utf-8")) <= 40 + MAX_LINE_CHARS

    def test_invalid_regex_raises(self, store):
        meta, _ = _seed(store, lines=1)
        with pytest.raises(ValueError, match="Invalid pattern"):
            store.read(meta.output_id, mode="grep", pattern="[")

    def test_without_pattern_raises(self, store):
        meta, _ = _seed(store, lines=1)
        with pytest.raises(ValueError, match="requires a pattern"):
            store.read(meta.output_id, mode="grep")

    def test_jsonl_payload_greps_per_entry(self, store):
        entries = [{"path": f"/usr/lib/x{i}.so", "size": i} for i in range(20)]
        meta = store.store(
            "\n".join(json.dumps(e) for e in entries),
            source="find", stream="results", host="h", label="/usr",
        )
        result = store.read(meta.output_id, mode="grep", pattern=r"x1\.so")
        assert result["matches"] == 1
        payload = result["content"].split(":", 1)[1]
        assert json.loads(payload)["path"] == "/usr/lib/x1.so"


# ---------------------------------------------------------------------------
# Preview
# ---------------------------------------------------------------------------


class TestPreview:
    def test_shows_head_and_tail_within_budget(self):
        text = "\n".join(f"line {i}" for i in range(1, 1001))
        head, tail, omitted_lines, omitted_bytes = preview(text, 200)
        assert head.startswith("line 1\n")
        assert tail.endswith("line 1000")
        assert omitted_lines > 0
        assert omitted_bytes > 0
        assert len(head.encode()) + len(tail.encode()) <= 200

    def test_short_text_is_returned_whole(self):
        head, tail, omitted_lines, omitted_bytes = preview("a\nb", 4096)
        assert head == "a\nb"
        assert (tail, omitted_lines, omitted_bytes) == ("", 0, 0)


# ---------------------------------------------------------------------------
# Housekeeping
# ---------------------------------------------------------------------------


class TestHousekeeping:
    def test_sweep_evicts_expired_entries(self, tmp_path):
        store = OutputStore(spool_dir=str(tmp_path / "spool"), ttl_seconds=60)
        meta, _ = _seed(store, lines=1)
        payload = os.path.join(store.directory, meta.output_id + ".txt")
        stale = os.stat(payload).st_mtime - 3600
        os.utime(payload, (stale, stale))

        store.sweep()
        with pytest.raises(OutputNotFoundError):
            store.meta(meta.output_id)

    def test_ttl_of_zero_disables_expiry(self, tmp_path):
        store = OutputStore(spool_dir=str(tmp_path / "spool"), ttl_seconds=0)
        meta, _ = _seed(store, lines=1)
        payload = os.path.join(store.directory, meta.output_id + ".txt")
        os.utime(payload, (0, 0))

        store.sweep()
        assert store.meta(meta.output_id).output_id == meta.output_id

    def test_sweep_evicts_oldest_first_over_budget(self, tmp_path):
        store = OutputStore(spool_dir=str(tmp_path / "spool"), max_bytes=200)
        oldest, _ = _seed(store, lines=30)
        # Storing again sweeps first; the combined size blows the 200-byte budget.
        newest, _ = _seed(store, lines=1)
        store.sweep()
        with pytest.raises(OutputNotFoundError):
            store.meta(oldest.output_id)
        assert store.meta(newest.output_id).output_id == newest.output_id

    def test_close_removes_only_spool_files_from_configured_dir(self, tmp_path):
        spool = tmp_path / "spool"
        store = OutputStore(spool_dir=str(spool))
        _seed(store, lines=1)
        (spool / "unrelated.txt").write_text("keep me")
        store.close()
        assert spool.exists()
        assert [p.name for p in spool.iterdir()] == ["unrelated.txt"]

    def test_close_removes_self_created_dir(self, monkeypatch):
        monkeypatch.delenv("SSH_MCP_SPOOL_DIR", raising=False)
        reset_settings()
        store = OutputStore()
        _seed(store, lines=1)
        directory = store.directory
        assert os.path.isdir(directory)
        store.close()
        assert not os.path.exists(directory)

    def test_close_is_idempotent(self, store):
        _seed(store, lines=1)
        store.close()
        store.close()


class TestSingleton:
    def test_get_store_returns_same_instance(self):
        assert get_store() is get_store()

    def test_reset_store_discards_entries(self):
        meta, _ = _seed(get_store(), lines=1)
        reset_store()
        with pytest.raises(OutputNotFoundError):
            get_store().meta(meta.output_id)
