"""Configuration for ssh-mcp loaded from environment variables."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration sourced from environment variables.

    Environment variables (all optional, with sane defaults):

    - ``SSH_MCP_ALLOWED_CIDRS``: Comma-separated list of CIDR ranges the
      agent is allowed to SSH into, e.g. ``192.168.1.0/24,10.0.0.0/8``.
      **If empty or unset, all connections are denied (deny-by-default).**
    - ``SSH_MCP_DEFAULT_USERNAME``: SSH username used for every connection
      (``root``).
    - ``SSH_MCP_DEFAULT_KEY_PATH``: Path to the default private SSH key
      used when no ``key_path`` is provided per-call.
    - ``SSH_MCP_DEFAULT_TIMEOUT``: Default command timeout in seconds (30),
      used when a call does not pass its own ``timeout``.
    - ``SSH_MCP_MAX_TIMEOUT``: Ceiling on the per-call ``timeout`` parameter
      (3600).  Longer requests are clamped to this rather than rejected.
    - ``SSH_MCP_MAX_OUTPUT_BYTES``: Hard cap on how much output the server
      will capture at all; anything beyond it is discarded and the result
      is flagged ``truncated`` (10 485 760 = 10 MiB).
    - ``SSH_MCP_INLINE_OUTPUT_LIMIT``: Payloads larger than this are written
      to the spool directory and returned as a head/tail preview plus an
      ``output_id`` the agent can pass to ``read_command_output``
      (10 240 bytes).
    - ``SSH_MCP_SPOOL_DIR``: Directory holding spooled output.  When unset,
      a per-process temporary directory is created and removed at exit.
    - ``SSH_MCP_SPOOL_TTL_SECONDS``: Age at which spooled output is swept
      (3600).  Set to 0 to disable expiry and rely on the size budget alone.
    - ``SSH_MCP_SPOOL_MAX_BYTES``: Total disk budget for the spool
      directory; oldest entries are evicted first (268 435 456 = 256 MiB).
    - ``SSH_MCP_READ_OUTPUT_MAX_BYTES``: Per-call ceiling on how much a
      single ``read_command_output`` response may return (65 536).
    - ``SSH_MCP_POOL_MAX_IDLE``: Maximum idle connections per target (5).
    - ``SSH_MCP_LOG_LEVEL``: Logging level for ssh-mcp's own messages
      (``INFO``).  Scoped to this package, so raising it to ``DEBUG`` does
      not also enable dependency logging.
    - ``SSH_MCP_LIBRARY_LOG_LEVEL``: Logging level for dependencies —
      MCP, uvicorn, starlette, paramiko (``WARNING``).  Raising this to
      ``DEBUG`` makes the MCP/SSE layer log whole request and response
      bodies, which includes captured remote output; use it only for
      protocol debugging.
    - ``SSH_MCP_TRANSPORT``: ``stdio`` (default) or ``streamable-http``.
    - ``SSH_MCP_HOST``: Bind host for HTTP transport (``0.0.0.0``).
    - ``SSH_MCP_PORT``: Bind port for HTTP transport (8000).
    - ``SSH_MCP_HOST_KEY_POLICY``: How to handle unknown SSH host keys.
      ``"reject"`` (default) — only connect to hosts whose keys are in the
      system known_hosts file (most secure).  ``"auto_add"`` — accept any
      host key and record it in memory (convenient for dynamic VMs, but
      susceptible to MITM on first connect).
    - ``SSH_MCP_KNOWN_HOSTS_PATH``: Path to a known_hosts file loaded in
      addition to the system default.  Only used when
      ``SSH_MCP_HOST_KEY_POLICY=reject``.
    """

    model_config = SettingsConfigDict(
        env_prefix="SSH_MCP_",
        populate_by_name=True,
    )

    # Security — stored as a raw comma-separated string so pydantic-settings
    # does not attempt JSON parsing.  Use the ``get_allowed_cidrs()`` method
    # to get the parsed list.
    allowed_cidrs: str = ""

    # SSH host key verification
    host_key_policy: str = "reject"
    known_hosts_path: str | None = None

    # SSH defaults
    default_username: str = "root"
    default_key_path: str | None = None
    default_timeout: int = 30
    max_timeout: int = 3600

    # Output handling.  ``max_output_bytes`` is how much the server will
    # capture at all; ``inline_output_limit`` is the much smaller threshold
    # above which a payload is spooled to disk instead of returned inline.
    max_output_bytes: int = 10_485_760  # 10 MiB
    inline_output_limit: int = 10_240  # 10 KiB

    # Spooled output store
    spool_dir: str | None = None
    spool_ttl_seconds: int = 3600
    spool_max_bytes: int = 268_435_456  # 256 MiB
    read_output_max_bytes: int = 65_536  # 64 KiB

    # Connection pool
    pool_max_idle: int = 5

    # Logging
    log_level: str = "INFO"
    library_log_level: str = "WARNING"

    # Transport
    transport: str = "stdio"
    host: str = "0.0.0.0"
    port: int = 8000

    def get_allowed_cidrs(self) -> list[str]:
        """Return the parsed list of allowed CIDR strings."""
        return [c.strip() for c in self.allowed_cidrs.split(",") if c.strip()]


_settings: Settings | None = None


def get_settings() -> Settings:
    """Return the process-wide Settings singleton."""
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def reset_settings() -> None:
    """Reset the singleton (used in tests to apply env-var overrides)."""
    global _settings
    _settings = None
