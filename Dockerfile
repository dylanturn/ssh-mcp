FROM python:3.11-slim

WORKDIR /app

# Install openssh-client so the system known_hosts file is available
# when SSH_MCP_HOST_KEY_POLICY=reject (the default)
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Copy only the files needed to install the package first so that
# Docker can cache the dependency layer independently of source changes
COPY pyproject.toml README.md ./
COPY src/ ./src/

RUN pip install --no-cache-dir .

# Default to the HTTP transport so the image works out-of-the-box when run
# with `docker run` or docker compose.  STDIO is the library default but is
# not useful inside a container.
ENV SSH_MCP_TRANSPORT=streamable-http \
    SSH_MCP_HOST=0.0.0.0 \
    SSH_MCP_PORT=8000 \
    SSH_MCP_SPOOL_DIR=/var/spool/ssh-mcp

# Spool directory for oversized command output.  Created here so the image
# works without a volume; mount one over it (see docker-compose.yml) to keep
# bulk scratch data out of the container's writable layer.
#
# Mode 1777 (like /tmp), not 0700: the image has no USER, but deployments
# routinely override it (`user:` in compose, `docker run --user`, rootless
# podman) and a root-owned 0700 directory is unwritable for any other uid —
# which turned every large-output command into a hard error.  The sticky bit
# stops one uid removing another's files, and the server writes payloads 0600
# so a shared directory does not mean shared contents.
RUN mkdir -p /var/spool/ssh-mcp && chmod 1777 /var/spool/ssh-mcp

EXPOSE 8000

ENTRYPOINT ["ssh-mcp"]
