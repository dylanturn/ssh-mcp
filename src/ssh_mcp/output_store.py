"""On-disk store for oversized tool output.

Tools like ``execute_ssh_command`` can produce far more text than is useful to
hand back to an agent in one response (``apt-get update``, ``wget``,
``journalctl``).  Rather than truncate and lose it, payloads larger than
``SSH_MCP_INLINE_OUTPUT_LIMIT`` are written to a spool directory and the tool
returns a short head/tail preview plus an ``output_id``.  The agent then uses
the ``read_command_output`` tool to page, tail, or grep the full text.

Layout — one flat directory, two files per entry::

    <spool_dir>/out_a3f19c2b7d10.txt     # the payload, UTF-8
    <spool_dir>/out_a3f19c2b7d10.json    # the OutputMeta record

The directory comes from ``SSH_MCP_SPOOL_DIR`` when set; otherwise a
per-process temporary directory is created and removed at interpreter exit.
Entries are swept by age (``SSH_MCP_SPOOL_TTL_SECONDS``) and by total size
(``SSH_MCP_SPOOL_MAX_BYTES``, oldest evicted first) on every write.

Like :class:`~ssh_mcp.connection.ConnectionPool`, the store is a module-level
singleton with :func:`get_store` / :func:`reset_store` for test isolation.
"""

from __future__ import annotations

import atexit
import errno
import json
import logging
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
from dataclasses import asdict, dataclass

from .config import get_settings

logger = logging.getLogger(__name__)

# Output ids are opaque and fully validated before touching the filesystem, so
# an id can never be used to escape the spool directory.
_ID_RE = re.compile(r"^out_[0-9a-f]{12}$")

READ_MODES = ("head", "tail", "slice", "grep", "full")

# Progress output from wget/curl is delimited by ``\r``, not ``\n``, so a
# spooled download can be a single line megabytes long.  Every rendered line is
# clamped so that line-oriented modes stay useful on such payloads.
MAX_LINE_CHARS = 2000


class OutputNotFoundError(KeyError):
    """Raised when an ``output_id`` is unknown, malformed, or has been swept."""


@dataclass
class OutputMeta:
    """Metadata describing one spooled payload."""

    output_id: str
    source: str  # tool that produced it, e.g. "execute_ssh_command"
    stream: str  # "stdout" | "stderr" | "content" | "results"
    host: str
    label: str  # the command, remote path, or search path
    byte_size: int
    line_count: int
    created_at: float
    truncated: bool = False  # payload itself hit SSH_MCP_MAX_OUTPUT_BYTES
    discarded_bytes: int = 0  # how much was lost when truncated

    def summary(self) -> dict:
        """Compact provenance block included in read responses."""
        return {
            "source": self.source,
            "stream": self.stream,
            "host": self.host,
            "label": self.label,
            "truncated": self.truncated,
            "discarded_bytes": self.discarded_bytes,
        }


def loss_warning(discarded_bytes: int = 0) -> str:
    """The message shown whenever a payload hit the capture cap.

    Data past the cap is discarded at read time, not spooled — so a search of
    the handle covers only the portion that survived.  An agent that greps a
    truncated handle and finds nothing must not conclude the thing is absent,
    which is the single most damaging wrong inference this tool can invite.
    """
    amount = f"{discarded_bytes} bytes" if discarded_bytes else "An unknown amount"
    return (
        f"WARNING: output exceeded the server's capture limit and was cut. "
        f"{amount} of output was permanently LOST and is NOT in the spool — the "
        f"handle holds only the portion captured before the cut. A search that "
        f"finds nothing here does NOT prove absence. Re-run the command with a "
        f"remote-side filter (| grep …, | tail -200, -q) to capture what you need."
    )


def _open_private(path: str):
    """Open *path* for writing with mode 0600, race-free."""
    return os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb"
    )


def _clamp(line: str) -> str:
    """Shorten an over-long line, noting how much was dropped."""
    if len(line) <= MAX_LINE_CHARS:
        return line
    return f"{line[:MAX_LINE_CHARS]} …[+{len(line) - MAX_LINE_CHARS} chars]"


def _fit_forward(lines: list[str], ceiling: int) -> list[str]:
    """Take lines from the front while staying under *ceiling* bytes."""
    kept: list[str] = []
    used = 0
    for line in lines:
        cost = len(line.encode("utf-8")) + 1
        if kept and used + cost > ceiling:
            break
        kept.append(line)
        used += cost
    return kept


def _fit_backward(lines: list[str], ceiling: int) -> list[str]:
    """Take lines from the back while staying under *ceiling* bytes."""
    kept: list[str] = []
    used = 0
    for line in reversed(lines):
        cost = len(line.encode("utf-8")) + 1
        if kept and used + cost > ceiling:
            break
        kept.append(line)
        used += cost
    kept.reverse()
    return kept


def preview(text: str, budget: int) -> tuple[str, str, int, int]:
    """Split *text* into head and tail excerpts fitting *budget* bytes.

    The head gets two thirds of the budget and the tail the remainder — for
    installers and package managers the decisive line is usually near the end,
    but the head is what tells you which kind of output you are looking at.

    Returns ``(head, tail, omitted_lines, omitted_bytes)``.
    """
    lines = [_clamp(line) for line in text.splitlines()]
    head_budget = (budget * 2) // 3
    head = _fit_forward(lines, head_budget)
    rest = lines[len(head) :]
    tail = _fit_backward(rest, budget - head_budget)

    head_text = "\n".join(head)
    tail_text = "\n".join(tail)
    omitted_bytes = max(
        0,
        len(text.encode("utf-8"))
        - len(head_text.encode("utf-8"))
        - len(tail_text.encode("utf-8")),
    )
    return head_text, tail_text, len(rest) - len(tail), omitted_bytes


class OutputStore:
    """Spool oversized payloads to disk and read them back in slices."""

    def __init__(
        self,
        spool_dir: str | None = None,
        ttl_seconds: int | None = None,
        max_bytes: int | None = None,
    ) -> None:
        cfg = get_settings()
        self._configured_dir = spool_dir if spool_dir is not None else cfg.spool_dir
        self._ttl = ttl_seconds if ttl_seconds is not None else cfg.spool_ttl_seconds
        self._max_bytes = max_bytes if max_bytes is not None else cfg.spool_max_bytes
        self._dir: str | None = None
        self._owns_dir = False
        self._lock = threading.Lock()

    # -- directory management ------------------------------------------------

    @property
    def directory(self) -> str:
        """Path to the spool directory, creating it on first use."""
        with self._lock:
            return self._ensure_dir()

    def _ensure_dir(self) -> str:
        """Return the spool directory.  Caller must hold ``self._lock``.

        Reading only needs the directory to exist; writability is checked
        separately by :meth:`_require_writable`, so a read-only mount can still
        serve handles spooled before it became read-only.
        """
        if self._dir is None:
            if self._configured_dir:
                os.makedirs(self._configured_dir, mode=0o700, exist_ok=True)
                self._dir = self._configured_dir
                self._owns_dir = False
            else:
                self._dir = tempfile.mkdtemp(prefix="ssh-mcp-spool-")
                self._owns_dir = True
        return self._dir

    def _require_writable(self, directory: str) -> None:
        """Raise a diagnosable error if *directory* cannot be written to.

        Deliberately no fallback to a temp directory.  The operator chose this
        location — it may be sized for the spool budget, or a tmpfs precisely so
        that captured output never reaches disk — and quietly writing remote
        command output somewhere else would defeat that while hiding the
        misconfiguration.  The caller degrades the response instead.
        """
        if os.access(directory, os.W_OK | os.X_OK):
            return
        raise PermissionError(
            errno.EACCES,
            f"spool directory {directory!r} is not writable by uid "
            f"{os.geteuid()}. Fix its ownership or permissions (the container "
            f"image creates it mode 1777), or point SSH_MCP_SPOOL_DIR "
            f"somewhere writable. Note that Docker only applies image "
            f"permissions to an empty volume — an existing one keeps its own",
            directory,
        )

    def _path(self, output_id: str, suffix: str) -> str:
        if not _ID_RE.match(output_id or ""):
            raise OutputNotFoundError(output_id)
        with self._lock:
            directory = self._ensure_dir()
        return os.path.join(directory, output_id + suffix)

    # -- writing -------------------------------------------------------------

    def store(
        self,
        data: str,
        *,
        source: str,
        stream: str,
        host: str,
        label: str,
        truncated: bool = False,
        discarded_bytes: int = 0,
    ) -> OutputMeta:
        """Write *data* to the spool and return its :class:`OutputMeta`."""
        raw = data.encode("utf-8")
        meta = OutputMeta(
            output_id="out_" + secrets.token_hex(6),
            source=source,
            stream=stream,
            host=host,
            label=label[:200],
            byte_size=len(raw),
            line_count=len(data.splitlines()),
            created_at=time.time(),
            truncated=truncated,
            discarded_bytes=discarded_bytes,
        )

        with self._lock:
            directory = self._ensure_dir()
            self._require_writable(directory)
            self._sweep_locked(directory)
            # 0600 explicitly: the spool directory may be shared-writable (so a
            # container running as any uid can use it), but captured output can
            # include the contents of privileged files, so the payloads must not
            # be readable by others.
            with _open_private(os.path.join(directory, meta.output_id + ".txt")) as fh:
                fh.write(raw)
            with _open_private(os.path.join(directory, meta.output_id + ".json")) as fh:
                fh.write(json.dumps(asdict(meta)).encode("utf-8"))

        logger.info(
            "SPOOL id=%s source=%s stream=%s host=%s bytes=%d lines=%d",
            meta.output_id,
            source,
            stream,
            host,
            meta.byte_size,
            meta.line_count,
        )
        return meta

    # -- reading -------------------------------------------------------------

    def meta(self, output_id: str) -> OutputMeta:
        """Return the metadata record for *output_id*."""
        path = self._path(output_id, ".json")
        try:
            with open(path, encoding="utf-8") as fh:
                return OutputMeta(**json.load(fh))
        except (OSError, ValueError, TypeError) as exc:
            raise OutputNotFoundError(output_id) from exc

    def read(
        self,
        output_id: str,
        *,
        mode: str = "head",
        lines: int = 100,
        pattern: str | None = None,
        ignore_case: bool = False,
        context: int = 0,
        max_matches: int = 100,
        start_line: int = 1,
        max_bytes: int | None = None,
    ) -> dict:
        """Read a slice of a spooled payload.

        Raises :class:`OutputNotFoundError` for an unknown id and
        :class:`ValueError` for a bad mode or an invalid grep pattern.
        """
        if mode not in READ_MODES:
            raise ValueError(
                f"Unknown mode {mode!r}. Expected one of: {', '.join(READ_MODES)}."
            )

        meta = self.meta(output_id)
        path = self._path(output_id, ".txt")
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                # Payloads are bounded by SSH_MCP_MAX_OUTPUT_BYTES, so reading
                # the whole file is cheap enough that a line-offset index is
                # not worth the complexity.
                all_lines = fh.read().splitlines()
        except OSError as exc:
            raise OutputNotFoundError(output_id) from exc

        if max_bytes is None:
            max_bytes = get_settings().read_output_max_bytes

        if mode == "grep":
            body = _grep(
                all_lines, pattern, ignore_case, context, max_matches, max_bytes,
                start_line,
            )
        else:
            body = _span(all_lines, mode, lines, start_line, max_bytes)

        body.update(
            {
                "output_id": output_id,
                "mode": mode,
                "total_lines": len(all_lines),
                "total_bytes": meta.byte_size,
                "source": meta.summary(),
            }
        )
        if meta.truncated:
            body["warning"] = loss_warning(meta.discarded_bytes)
        return body

    def list(self) -> list[OutputMeta]:
        """Return every live entry, oldest first."""
        with self._lock:
            directory = self._ensure_dir()
            try:
                names = os.listdir(directory)
            except OSError:
                return []

        entries: list[OutputMeta] = []
        for name in names:
            stem, _, ext = name.rpartition(".")
            if ext != "json" or not _ID_RE.match(stem):
                continue
            try:
                with open(os.path.join(directory, name), encoding="utf-8") as fh:
                    entries.append(OutputMeta(**json.load(fh)))
            except (OSError, ValueError, TypeError):
                continue
        entries.sort(key=lambda m: m.created_at)
        return entries

    # -- housekeeping --------------------------------------------------------

    def sweep(self) -> None:
        """Evict expired entries, then oldest-first until under the size budget."""
        with self._lock:
            self._sweep_locked(self._ensure_dir())

    def _sweep_locked(self, directory: str) -> None:
        """Caller must hold ``self._lock``."""
        now = time.time()
        entries: list[tuple[float, int, str]] = []
        try:
            names = os.listdir(directory)
        except OSError:
            return

        for name in names:
            stem, _, ext = name.rpartition(".")
            if ext != "txt" or not _ID_RE.match(stem):
                continue
            try:
                st = os.stat(os.path.join(directory, name))
            except OSError:
                continue
            entries.append((st.st_mtime, st.st_size, stem))

        entries.sort()
        total = sum(size for _, size, _ in entries)

        # Oldest first: once an entry is neither expired nor over budget, no
        # later (newer) entry can be either.
        for mtime, size, output_id in entries:
            expired = self._ttl > 0 and (now - mtime) > self._ttl
            if not expired and total <= self._max_bytes:
                break
            self._remove_locked(directory, output_id)
            total -= size

    def _remove_locked(self, directory: str, output_id: str) -> None:
        for suffix in (".txt", ".json"):
            try:
                os.unlink(os.path.join(directory, output_id + suffix))
            except OSError:
                pass

    def close(self) -> None:
        """Delete every spooled entry.  Safe to call more than once."""
        with self._lock:
            directory, owns = self._dir, self._owns_dir
            self._dir = None

        if directory is None:
            return
        if owns:
            shutil.rmtree(directory, ignore_errors=True)
            return

        # A user-supplied SSH_MCP_SPOOL_DIR is never removed itself — only the
        # files we created inside it.
        try:
            names = os.listdir(directory)
        except OSError:
            return
        for name in names:
            stem, _, ext = name.rpartition(".")
            if ext in ("txt", "json") and _ID_RE.match(stem):
                try:
                    os.unlink(os.path.join(directory, name))
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Read helpers
# ---------------------------------------------------------------------------


def _span(
    all_lines: list[str],
    mode: str,
    lines: int,
    start_line: int,
    ceiling: int,
) -> dict:
    """Build the response body for head / tail / slice / full."""
    total = len(all_lines)

    if mode == "head":
        first, last = 0, min(lines, total)
    elif mode == "tail":
        first, last = max(0, total - lines), total
    elif mode == "slice":
        first = min(max(start_line - 1, 0), total)
        last = min(first + lines, total)
    else:  # full
        first, last = 0, total

    window = [_clamp(line) for line in all_lines[first:last]]

    if mode == "tail":
        kept = _fit_backward(window, ceiling)
        first = last - len(kept)
        next_start_line = None
    else:
        kept = _fit_forward(window, ceiling)
        end = first + len(kept)
        next_start_line = end + 1 if end < total else None

    return {
        "content": "\n".join(kept),
        "start_line": first + 1 if kept else 0,
        "end_line": first + len(kept),
        "lines_returned": len(kept),
        "response_capped": len(kept) < len(window),
        "next_start_line": next_start_line,
    }


def _grep(
    all_lines: list[str],
    pattern: str | None,
    ignore_case: bool,
    context: int,
    max_matches: int,
    ceiling: int,
    start_line: int = 1,
) -> dict:
    """Build the response body for a regex search, in ``grep -n -C`` style.

    Searching starts at *start_line* so a capped result can be resumed: feed the
    returned ``next_start_line`` back in and the scan picks up after the last
    match already emitted.  Without that, a haystack with more matches than
    ``max_matches`` allows would have an unreachable tail.
    """
    if not pattern:
        raise ValueError("mode='grep' requires a pattern.")
    try:
        regex = re.compile(pattern, re.IGNORECASE if ignore_case else 0)
    except re.error as exc:
        raise ValueError(f"Invalid pattern {pattern!r}: {exc}") from exc

    offset = max(start_line - 1, 0)
    hits = [
        i for i, line in enumerate(all_lines) if i >= offset and regex.search(line)
    ]
    # Matches before *offset* are not re-counted, so `matches` is always "how
    # many remain from here", which is what a resuming caller needs.
    selected = set(hits[:max_matches])

    # Expand each hit by *context* lines, merging overlapping windows.
    ranges: list[list[int]] = []
    for i in hits[:max_matches]:
        lo, hi = max(0, i - context), min(len(all_lines), i + context + 1)
        if ranges and lo <= ranges[-1][1]:
            ranges[-1][1] = max(ranges[-1][1], hi)
        else:
            ranges.append([lo, hi])

    rendered: list[str] = []
    used = 0
    matches_returned = 0
    hit_ceiling = False
    first_line = 0
    last_line = 0

    # The ceiling is enforced per rendered line, not per block: a pattern that
    # matches one long contiguous region is a single block, and checking only
    # between blocks would let it through whole.
    for idx, (lo, hi) in enumerate(ranges):
        if hit_ceiling:
            break
        if idx and rendered:
            rendered.append("--")
            used += len("--") + 1
        for i in range(lo, hi):
            # Matching runs against the full line; only rendering is clamped.
            line = f"{i + 1}:{_clamp(all_lines[i])}"
            cost = len(line.encode("utf-8")) + 1
            if rendered and used + cost > ceiling:
                hit_ceiling = True
                break
            rendered.append(line)
            used += cost
            if i in selected:
                matches_returned += 1
            if not first_line:
                first_line = i + 1
            last_line = i + 1

    if rendered and rendered[-1] == "--":  # block separator with nothing after it
        rendered.pop()

    # Resume point: the line after the last match actually emitted, so a repeat
    # call with the same pattern continues rather than repeating itself.
    emitted = sorted(i for i in selected if i + 1 <= last_line)
    capped = hit_ceiling or matches_returned < len(hits)
    next_start_line = emitted[-1] + 2 if capped and emitted else None
    if next_start_line is not None and next_start_line > len(all_lines):
        next_start_line = None

    return {
        "content": "\n".join(rendered),
        "start_line": first_line,
        "end_line": last_line,
        "lines_returned": sum(1 for line in rendered if line != "--"),
        "matches": len(hits),
        "matches_returned": matches_returned,
        "response_capped": capped,
        "next_start_line": next_start_line,
    }


# ---------------------------------------------------------------------------
# Module singleton
# ---------------------------------------------------------------------------

_default_store: OutputStore | None = None
_store_lock = threading.Lock()


def get_store() -> OutputStore:
    """Return the process-wide OutputStore singleton."""
    global _default_store
    with _store_lock:
        if _default_store is None:
            _default_store = OutputStore()
        return _default_store


def reset_store() -> None:
    """Discard the singleton and delete its spooled files (used in tests)."""
    global _default_store
    with _store_lock:
        store, _default_store = _default_store, None
    if store is not None:
        store.close()


atexit.register(reset_store)
