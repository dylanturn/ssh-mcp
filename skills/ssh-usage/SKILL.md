---
name: ssh-usage
description: Usage guide for ssh-mcp MCP server tools. Load when using execute_ssh_command, read_command_output, upload_file, download_file, find, systemd_service, reboot, or ping tools to manage remote Linux hosts over SSH.
---

# ssh-mcp Usage Guide

This guide covers how to effectively use the ssh-mcp MCP server tools to manage remote Linux systems over SSH.

## Available Tools

### `ping` — Check connectivity
Test whether a host is reachable before doing anything else. Returns `reachable`, `latency_ms`, and `uptime`.

Always ping a host first if you're unsure it's online.

### `execute_ssh_command` — Run shell commands
Execute a shell command on a remote host. Returns `stdout`, `stderr`, `exit_code`, `timed_out`, `timeout_seconds`, `truncated`, `discarded_bytes`, and `duration_seconds`.

Large output is spooled to disk rather than returned in full, which adds `stdout_output_id` / `stderr_output_id` and a `hint` — see [Large output is spooled, not lost](#large-output-is-spooled-not-lost).

Key parameters:
- `host` (required): Hostname or IP address.
- `command` (required): Shell command to run.
- `working_directory`: Set the working directory for this command. Does NOT persist between calls — every invocation starts from the user's home directory unless you set this.
- `sudo`: Elevate the **whole command string**. Requires NOPASSWD sudo. Not always the right choice — see [Using `sudo`](#using-sudo).
- `timeout`: Wall-clock seconds for this command. Defaults to ~30s, which is **too short for builds, package installs, and image creation** — set it explicitly for those (e.g. `timeout: 900` for `go build`, `make`, `debootstrap`).
- `port`: SSH port, defaults to 22.

The command runs through a full `bash` shell, so builtins (`cd`, `export`, `source`), pipes, redirections, `&&`/`||`/`;` lists, subshells, and heredocs all work normally — under `sudo: true` too. It is non-interactive and **non-login**, which changes what's on PATH; see [The shell is non-login](#the-shell-is-non-login--path-is-not-what-you-expect).

### `read_command_output` — Read spooled output
When a response is too large to return inline, the full payload is written to disk and you get an `output_id` handle instead. Pass that handle here to read as much or as little of it as you need. Works for handles from `execute_ssh_command`, `download_file`, and `find`.

There is no `host` parameter — the data is already on the MCP server, so reading it costs no SSH round trip.

Key parameters:
- `output_id` (required): The handle from a previous response.
- `mode`: How to read it — `head` (default), `tail`, `slice`, `grep`, or `full`.
- `lines`: Line count for `head`/`tail`/`slice`. Defaults to 100.
- `pattern`: Regular expression. **Required** for `mode="grep"`.
- `ignore_case`: Case-insensitive matching for `mode="grep"`.
- `context`: Lines of context shown around each grep match, like `grep -C`.
- `max_matches`: Stop after this many matches. Defaults to 100.
- `start_line`: 1-indexed line to start from, for `mode="slice"` **and** `mode="grep"`. Pass back a capped response's `next_start_line` to continue.

Choosing a mode:

| Mode | Use it when |
|---|---|
| `grep` | You know roughly what you're looking for — an error, a package name, a path. **Try this first.** Matches come back prefixed with their line number. |
| `tail` | You want the outcome. For installers, builds, and logs the decisive line is at the end. |
| `head` | You want to know what kind of output this is. |
| `slice` | You're walking a region deliberately. Feed `next_start_line` back in to page. |
| `full` | The payload is genuinely small and you want all of it. |

Every response reports `total_lines`, `total_bytes`, `next_start_line`, and a `source` block naming the command and host that produced it.

**Paging works the same in every mode, including `grep`.** When a response is cut short it sets `response_capped: true` and returns a `next_start_line`; pass that back as `start_line` to continue. A resumed `grep` picks up after the last match it already returned, so a haystack with more matches than `max_matches` is still fully reachable — you do not need to keep raising `max_matches`. In grep mode `matches` counts what remains from `start_line` onward, not the whole file.

> `response_capped` is benign — it means *this response* hit its byte ceiling, nothing more. It is **not** the same as `truncated` / `source.truncated`, which means output was permanently lost. See below.

```
read_command_output(output_id="out_a3f19c2b7d10", mode="grep",
                    pattern="error|warning", ignore_case=true, context=1)
```

### `find` — Search for files and directories
Returns structured JSON results with `path`, `size`, `mtime`, `owner`, `type` (f/d/l), and `mode` for each entry. Supports `name` (substring filter), `file_type` (f or d), and `max_depth` filtering.

Prefer `find` over `execute_ssh_command` with `ls` or shell `find` — it returns structured data that's easier to work with.

Large result sets are spooled as JSONL (one JSON object per line) — `count` stays exact, `results` holds the first 50 entries, and `output_id` gets you the rest.

### `upload_file` — Write text files to remote hosts
Upload UTF-8 text content to a remote path via SFTP. Supports `sudo` for writing to privileged paths (stages to /tmp then sudo mv).

### `download_file` — Read text files from remote hosts
Download a text file's contents via SFTP. Supports `sudo` for reading privileged files (uses sudo cat). Large files are spooled — `content` becomes a head/tail excerpt and you get an `output_id` to grep or page with `read_command_output`.

### `systemd_service` — Manage systemd units
Perform actions on systemd services: `start`, `stop`, `restart`, `reload`, `enable`, `disable`, or `status`. Always returns current unit state after the action. Only these actions are allowed — anything else is rejected.

### `reboot` — Reboot a remote host
Requires `confirm: true` as a safety flag. Waits up to `wait_timeout` seconds (default 120) for the host to come back online, polling SSH connectivity. Returns `rebooted`, `came_back`, and `downtime_seconds`.

## Critical Behaviors

### Commands are stateless
Every `execute_ssh_command` call starts a fresh shell session. There is no persistent shell — `cd /tmp` in one call has no effect on the next. Use `working_directory` to set the cwd per-call.

**Wrong:**
```
call 1: execute_ssh_command(host, "cd /var/log")
call 2: execute_ssh_command(host, "cat syslog")  # runs in home dir, not /var/log
```

**Right:**
```
execute_ssh_command(host, "cat syslog", working_directory="/var/log")
```

A leading `cd` also works, but prefer `working_directory` — it survives `sudo: true`, which resets `HOME` and leaves `~` pointing somewhere else:
```
execute_ssh_command(host, "cd /var/log && cat syslog")   # works, but second choice
```

### Using `sudo`

`sudo: true` elevates the **entire shell**, so every command in the string runs as root. Inline `sudo` elevates a single command. Do not do both — setting `sudo: true` *and* writing `sudo` inline is redundant.

**Use `sudo: true` when the whole operation is privileged** — especially anything involving redirection or a heredoc. A redirect is performed by the *calling* shell, so inline `sudo` never elevates it:

```
❌ {"command": "sudo cat > /etc/app/config.json << 'EOF'\n{...}\nEOF"}
   → "Permission denied"; the file is never written

❌ {"command": "sudo tee /etc/app/config.json > /dev/null << 'EOF'\n{...}\nEOF"}
   → the `> /dev/null` runs unprivileged

✅ {"sudo": true, "command": "cat > /etc/app/config.json << 'EOF'\n{...}\nEOF\nwc -l /etc/app/config.json"}
```

**Use inline `sudo` when only part of the work needs privilege.** This is the better choice in a user-owned workspace because it keeps build artifacts owned by the invoking user:

```
✅ {"working_directory": "/home/claude/app", "command": "make build && sudo make install"}
```

#### What `sudo: true` changes about the environment

- **PATH is replaced** by sudo's `secure_path`: `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin`. An `export PATH=...` before the command does not survive — sudo discards it. Use absolute paths.
- **`HOME` becomes `/root`, but the working directory does not change.** `~` and `.` now point at different places. Always use absolute paths under sudo.
- **Files created are root-owned.** Any later unprivileged command against them fails with "Permission denied". If a subsequent step runs as the normal user, `chown` the artifacts back.

**Never run builds or `go`/`npm`/`pip` installs in a user-owned tree under `sudo: true`** — the artifacts *and* the module/package caches land in `/root` as root, and every later unprivileged command against that tree breaks. Reserve `sudo: true` for system paths (`/etc`, `/usr/local/bin`, `/var/lib`), device nodes, systemd, and package management.

#### Never use interactive elevation

`su -`, `sudo -S`, and `passwd` have no TTY here. They hang until the timeout and produce `su: Authentication failure`. NOPASSWD sudo is configured, so `sudo -n` succeeds.

### The shell is non-login — PATH is not what you expect

Commands run in a non-interactive, **non-login** `bash -c`. That does not source `/etc/profile` or `~/.profile`, so toolchains that add themselves to PATH via login-shell setup are absent **even without sudo**. On this fleet `/usr/local/go/bin/go` exists but `go` is not on PATH.

Prefer an absolute path:

```
✅ execute_ssh_command(host, "/usr/local/go/bin/go build ./...", working_directory="/src", timeout=900)
```

Reach for `bash -lc '...'` only when you genuinely need login-shell setup — `nvm`/`pyenv`/`rbenv` shims, proxy variables. It is legitimate there, not redundant.

Otherwise **pass commands directly — do not wrap them in `bash -c` or `sh -c` yourself.** The server already runs your command in a shell; wrapping just nests another one and adds a layer of quoting to get wrong.

### CIDR allowlist
The server only allows connections to hosts within the configured CIDR ranges. If a host is outside the allowlist, every tool call returns an error. You cannot change this at runtime — it's a server-side security control.

### Timeouts
`timeout` defaults to 30 seconds and accepts 1–3600; values above the server's maximum are silently clamped rather than rejected. **Set it explicitly for anything that compiles, downloads, or installs** — `go build`, `make`, `cargo build`, `apt-get install`, `debootstrap`, and image pulls all routinely exceed 30s:

```
execute_ssh_command(host, "make -j4", working_directory="/src", timeout=900)
```

Wrapping the remote command in `timeout 120 ...` does **not** raise the limit — the server enforces its own deadline outside the remote process, so the outer limit still wins. Use the `timeout` parameter.

The response always reports `timeout_seconds`, the value actually applied after clamping to the server's maximum.

On expiry the server sends SIGTERM to the remote process group, waits briefly, then SIGKILL; you get `timed_out: true`, `exit_code: -1`, and whatever partial output was captured.

**Never start a foreground daemon, even with a long timeout.** Use systemd, or background it and poll:
- Start it: `nohup ./server > /var/log/x.log 2>&1 &`
- Poll it later, in a separate call: `execute_ssh_command(host, "tail -20 /var/log/x.log")`

The same applies to any work that outlives a reasonable timeout — background it rather than raising `timeout` to an hour.

### Large output is spooled, not lost
There are two separate limits, and they mean different things:

| Limit | Signal | Meaning |
|---|---|---|
| `SSH_MCP_INLINE_OUTPUT_LIMIT` (10 KB) | `output_id` present | Output was **spooled to disk**. Nothing is lost — go read it. |
| `SSH_MCP_MAX_OUTPUT_BYTES` (10 MiB) | `truncated: true` | Output exceeded the capture cap. Data was **permanently lost** — it is *not* in the spool. |

When a stream is spooled, the inline `stdout` / `stderr` / `content` holds only a head-and-tail excerpt with an omission marker in the middle, and the response gains `stdout_output_id` (or `output_id` for `download_file` / `find`), `stdout_total_lines`, `stdout_total_bytes`, and a `hint`.

A worked example:

```
execute_ssh_command(host, "apt-get update -y", sudo=true)
-> {exit_code: 0,
    stdout: "Get:1 http://...\n… 3894 lines / 806112 bytes omitted — read_command_output(output_id=\"out_a3f19c2b7d10\") …\nReading package lists... Done",
    stdout_output_id: "out_a3f19c2b7d10", stdout_total_lines: 4021}

read_command_output(output_id="out_a3f19c2b7d10", mode="grep",
                    pattern="^E:|^W:|error", ignore_case=true)
-> {matches: 2, content: "3417:E: Could not get lock /var/lib/dpkg/lock-frontend\n--\n3418:W: ..."}
```

Handles expire (default 1 hour), so read what you need in the same session. If a handle has expired, re-run the original command. Handles are **process-global, not session-scoped** — a handle stays readable from any session against the same server until it expires. This is intended.

**Do not loop `mode="full"` over a multi-megabyte payload** — it returns one capped page at a time, and paging through all of it recreates exactly the context blowup that spooling exists to prevent. Search with `grep` first, then `tail`.

#### Check `truncated` before you trust a handle

**If `truncated: true`, the handle is not the whole story.** Output past the capture cap was *discarded*, not spooled — it is not in the handle and no amount of reading will recover it. The response carries a `warning` saying so, and `source.discarded_bytes` says how much was lost.

The failure this prevents is subtle and was seen in real use:

```
execute_ssh_command(host, "ls -laR /usr /etc")
-> truncated: true, stdout_total_lines: 22034, discarded_bytes: 1204338

read_command_output(output_id=..., mode="grep", pattern="^/usr/lib/systemd/system:")
-> matches: 0
```

Zero matches. But `ls -R` walks alphabetically and the capture died inside `/usr/lib/python3/`, so it never reached `/usr/lib/systemd/`. **A search that finds nothing in a truncated handle does not prove absence.** Concluding "the host has no systemd unit directory" from that would be wrong.

When you see `truncated: true`, do not search the handle — re-run with a remote-side filter that captures only what you need:

```
✅ execute_ssh_command(host, "ls -d /usr/lib/systemd/system")
✅ execute_ssh_command(host, "find /usr -name '*.service' | head -50")
```

### SSH credentials
Username and SSH key are configured server-side. You do not provide credentials per-call — the server handles authentication automatically.

## Best Practices

1. **Filter on the remote host first** — Spooling is a safety net, not the plan. A command whose output you don't need in full should be quieted or filtered before it crosses the wire:

   ```
   apt-get update -qq                      # not: apt-get update -y
   wget -q https://example.com/big.iso     # not: wget https://...
   journalctl -u nginx --since -1h | tail -50
   grep -c ERROR /var/log/app.log          # a count, when a count is all you need
   ```

   Every avoided spool is a saved round trip. Reach for `read_command_output` when output was *unexpectedly* large, not as a routine second step.

2. **Read the handle instead of re-running the command** — When a response came back spooled, the full output is already on the server. Searching it is free; re-running the command costs another SSH round trip, another wait, and may not even reproduce (package managers, builds, and `journalctl` are not idempotent).

   **Wrong:**
   ```
   execute_ssh_command(host, "apt-get update -y")            # spooled
   execute_ssh_command(host, "apt-get update -y | grep ^E:")  # runs it all again
   ```

   **Right:**
   ```
   execute_ssh_command(host, "apt-get update -y")            # -> out_a3f19c2b7d10
   read_command_output(output_id="out_a3f19c2b7d10", mode="grep", pattern="^E:")
   ```

3. **Set a `timeout` before you need one** — A command that compiles, downloads, or installs will exceed the ~30s default and come back `timed_out: true` with partial output, having wasted the wait. Estimate high; the timeout is a ceiling, not a delay.

4. **Ping first** — Before running commands on a host, use `ping` to verify connectivity, especially after reboots or when working with hosts you haven't touched recently.

5. **Use `find` for exploration** — When you need to locate files, prefer the `find` tool over `execute_ssh_command` with shell find/ls. It returns structured JSON you can reason about directly.

6. **Use `systemd_service` for services** — Don't manually run `systemctl` via `execute_ssh_command`. The `systemd_service` tool validates actions, sanitizes unit names, and always returns structured state.

7. **Combine related commands** — Since each call is a separate SSH session, chain related commands with `&&` to avoid multiple round trips. Remember that a chain needs a `timeout` covering *all* of it:
   ```
   execute_ssh_command(host, "apt-get update -qq && apt-get install -y -qq nginx",
                       sudo=true, timeout=600)
   ```

8. **Check exit codes** — Always check `exit_code` in the response. A command can produce stdout but still fail (exit code != 0).

9. **Choose the right sudo** — `sudo: true` for a wholly privileged operation (and always when redirection or a heredoc writes to a privileged path); inline `sudo` when only one step needs it and the rest should stay user-owned. Never both. See [Using `sudo`](#using-sudo) — the environment changes under `sudo: true` in ways that break later unprivileged steps.

10. **Be cautious with reboot** — The `reboot` tool requires explicit `confirm: true`. After a reboot, use `ping` to verify the host is back before running further commands.

11. **Use `upload_file` for config changes** — When you need to write or replace a configuration file, prefer `upload_file` over piping content through `execute_ssh_command`. It's cleaner and handles encoding correctly.
