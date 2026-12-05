# Configuration

Configuration files for Bridge MCP.

## Location

Configuration is loaded from:

```
~/.config/bridge-mcp/config.yaml
```

Or specified via `--config`:

```bash
bridge-mcp --config /path/to/config.yaml
```

## Structure

The configuration file is organised in these top-level sections:

- **hosts** — SSH host definitions (hostname, port, user, auth, jump, etc.)
- **security** — Command validation (mode, whitelist, blacklist)
- **limits** — Timeouts, output limits, retry, rate-limit settings
- **audit** — Audit logging configuration (path, format, redaction)
- **sessions** — Persistent tmux session configuration
- **tool_groups** — Per-group feature flags (disable what you don't need)
- **ssh_config** — Auto-discovery from `~/.ssh/config`
- **http** — Optional Streamable HTTP transport + OAuth 2.1 settings
- **awx** — Optional AWX/Ansible Tower integration

Observability (OpenTelemetry tracing + Prometheus metrics) is configured
via **environment variables**, not YAML — see the Observability section
below.

## Quick Start

```bash
mkdir -p ~/.config/bridge-mcp
cp config/config.example.yaml ~/.config/bridge-mcp/config.yaml
vim ~/.config/bridge-mcp/config.yaml
```

## Minimal Example

```yaml
hosts:
  my-server:
    hostname: "192.168.1.100"
    user: "admin"
    auth:
      type: key
      path: "~/.ssh/id_ed25519"

security:
  mode: strict
  whitelist:
    - "^ls\\b"
    - "^cat\\b"
    - "^docker\\s+"
```

## Authentication Methods

### SSH Key (recommended)

```yaml
auth:
  type: key
  path: "~/.ssh/id_ed25519"
  passphrase: "optional"  # only if the key is passphrase-protected
```

### SSH Agent (recommended)

```yaml
auth:
  type: agent
```

Requires `SSH_AUTH_SOCK` environment variable (Unix only).

### Password (not recommended)

```yaml
auth:
  type: password
  password: "secret"
```

## Host Key Verification

| Mode | Unknown host | Key changed | Use case |
|------|-------------|-------------|----------|
| `strict` (default) | Rejected | Rejected | Production |
| `acceptnew` | Auto-added | Rejected | First-time setup |
| `off` | Accepted | Accepted | Testing only |

```yaml
host_key_verification: strict  # default
```

## Jump Hosts

Connect to internal hosts via a bastion server:

```yaml
hosts:
  bastion:
    hostname: bastion.example.com
    user: admin
    auth:
      type: agent

  internal-db:
    hostname: 10.0.0.5
    user: deploy
    proxy_jump: bastion
    auth:
      type: key
      path: ~/.ssh/id_ed25519
```

## SOCKS Proxy

Alternative to jump hosts. `proxy_jump` and `socks_proxy` are mutually exclusive.

```yaml
hosts:
  remote-via-proxy:
    hostname: 10.0.0.5
    user: deploy
    socks_proxy:
      hostname: proxy.example.com
      port: 1080
      version: socks5
    auth:
      type: key
      path: ~/.ssh/id_ed25519
```

## Windows Hosts

```yaml
hosts:
  windows-dc:
    hostname: 192.168.1.200
    user: Administrator
    os_type: windows
    shell: powershell
    auth:
      type: key
      path: ~/.ssh/id_ed25519
```

## Ansible Control Hosts

The Ansible tools connect to every host an inventory names, with the SSH
credentials of the account on the control host, and an `ansible.cfg` in the
working directory can set the inventory, the remote user and the keys. So the
operator, not the caller, chooses these values. Under `hosts.<alias>.ansible`,
list what a call may name when that host is the control host:

```yaml
hosts:
  ansible-control:
    hostname: 192.168.1.101
    user: ansible
    auth:
      type: key
      path: ~/.ssh/id_ed25519
    ansible:
      inventories:
        - /etc/ansible/hosts
        - /srv/ansible/inventories/prod.ini
      remote_users:
        - deploy
      working_dirs:
        - /srv/ansible/playbooks
```

| Key | Used by | What a call may pass |
|---|---|---|
| `inventories` | the `inventory` of `ssh_ansible_playbook`, `ssh_ansible_recap`, `ssh_ansible_run_background`, `ssh_ansible_adhoc`, `ssh_ansible_facts` and `ssh_ansible_inventory` | One of the listed strings: an absolute path (file or directory) or a `host1,host2,` list |
| `remote_users` | the `user` of `ssh_ansible_adhoc` | One of the listed user names |
| `working_dirs` | the `working_dir` of `ssh_ansible_playbook`, `ssh_ansible_recap` and `ssh_ansible_run_background` | One of the listed absolute directories |

- A value in a call must be equal to an entry: same case, no trimming, no
  glob, no expansion of `~` or `$VAR`. A value that only resolves to an entry
  is refused. The refusal names the allowed values and shows the value of the
  call escaped and cut to its first 120 characters.
- A missing `ansible:` section, a missing key and an empty list all mean the
  same thing: a call cannot give that argument. A call that leaves the
  argument out is unaffected, and Ansible then uses what `ansible.cfg` sets
  (inventory, `remote_user`).
- In every list an entry must not be empty, hold a control character, start
  with `-` or hold a Jinja delimiter (`{{`, `{%`, `{#`). On top of that:
  - a `remote_users` entry must be a valid user name;
  - a `working_dirs` entry must be an absolute path with no `.` or `..`
    segment and no trailing `/`;
  - an `inventories` entry that holds `,` is a host list and must not hold
    `/`; the commands then enable only the `host_list` inventory plugin, so a
    file named like the list is not read as an inventory (`web1,web2,`,
    `10.0.0.1,`);
  - any other `inventories` entry is a path: absolute, with no `$`, no `~`, no
    `.` or `..` segment and no trailing `/`, because Ansible expands `$VAR`
    and `~` and joins a relative path to the current directory (`hosts.ini`
    and `~/hosts.ini` are refused).

  A bad entry stops the configuration from loading, with the key named.
- An unknown key under `ansible:` is rejected.
- Inventory files and working directories you list must exist and must not
  be writable by the SSH account or by other tools of the bridge (for example
  `ssh_file_write`): a playbook or `ansible.cfg` the caller can write there is
  still code for Ansible. An entry that is listed is trusted as written.
- The lists do not cover a call that passes the bridge `sudo` or `sudo_user`
  (Ansible then runs as that account, with its SSH keys, `ssh_config` and
  `ansible.cfg`), nor the AWX tools (`ssh_awx_*`), which AWX governs. See
  `SECURITY.md`.

## Security Modes

- **strict** (default): Only whitelisted commands are allowed. Blacklist is checked first.
- **permissive**: All commands are allowed except those matching the blacklist.

## Tool Groups

77 tool groups (476 tools). Secure by default: only the 8 core groups (core,
file_ops, directory, process, monitoring, network, systemd, sessions) are enabled
without opt-in — enable others explicitly, or disable a default group:

```yaml
tool_groups:
  groups:
    database: false
    terraform: false
    hyperv: false
```

Run `bridge-mcp list-tools --groups-only` to see the current list of
groups and tool counts for your installed version.

## Observability (feature `otel`)

The bridge always tracks Prometheus-style counters (tool calls, SSH
connections, token consumption — see `src/metrics.rs`). With the optional
`otel` feature compiled in, it also exports distributed traces to any
OTLP/gRPC collector (Jaeger, Tempo, Grafana Agent, OTel Collector…).

Spans emitted:

| Span                   | Fields                                               |
|------------------------|------------------------------------------------------|
| `mcp.tool.execute`     | `tool`, `host`, `exit_code`, `bytes_out`, `duration_ms` |
| `ssh.connect`          | `host`, `port`, `duration_ms`                        |
| `ssh.connect_via_jump` | `host`, `jump`, `port`, `duration_ms`                |
| `ssh.pool.get`         | `host`, `has_jump`, `from_cache`, `duration_ms`      |

Environment variables read at startup:

| Variable                      | Default            | Purpose                               |
|-------------------------------|--------------------|---------------------------------------|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | (unset → disabled) | OTLP/gRPC collector URL               |
| `OTEL_SERVICE_NAME`           | `bridge-mcp`   | Service name reported in spans        |
| `RUST_LOG`                    | `info`             | `tracing-subscriber` filter directive |

Build with:

```bash
cargo build --release --features "cli,otel"
# or include in the "full" bundle:
cargo build --release --features full
```

Local smoke test with Jaeger:

```bash
docker run -d --name jaeger -p 16686:16686 -p 4317:4317 \
  -e COLLECTOR_OTLP_ENABLED=true jaegertracing/all-in-one:latest

OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317 \
  ./target/release/bridge-mcp tool ssh_status

# → open http://localhost:16686 and search service "bridge-mcp"
```

## Daemon mode (shared SSH pool)

Each CLI invocation normally starts a fresh process that builds its own
SSH connection pool, pays the ~95 ms handshake, runs the command, and
dies. For workflows that launch many commands in a row against the same
host, those handshakes add up — measured overhead in Sprint 1 was
**~120 ms per invocation** on a LAN-direct Raspberry Pi.

A local daemon amortizes that cost by keeping the pool alive between
invocations. The daemon listens on a Unix socket:
`$XDG_RUNTIME_DIR/bridge-mcp.sock` by default, or
`~/.local/state/bridge-mcp/bridge-mcp.sock` when `XDG_RUNTIME_DIR` is unset
or other users can enter it, in a directory of mode `0700` that `daemon
start` creates. CLI commands detect
the socket and forward their `tools/call` requests over it, to a daemon of
the same user only; if the socket is absent, or served by another user, they
run the call themselves.

### Usage

```bash
# Start the daemon in the foreground (blocks until Ctrl+C)
bridge-mcp daemon start

# In another terminal: issue tool calls — they route through the daemon
bridge-mcp tool ssh_exec host=raspberry command="uptime"
bridge-mcp tool ssh_docker_ps host=raspberry
# The first call pays the handshake; subsequent calls reuse the pool.

# Check daemon status
bridge-mcp daemon status

# Stop the daemon (sends SIGTERM, then waits until it has shut down)
bridge-mcp daemon stop
```

Override the socket path with `--socket-path` on any `daemon`
subcommand, for testing or for a second daemon. Put it in a directory only
you can write: in a shared one another user can take the name first, and
the daemon then refuses to start.

### What the daemon supports in this release

- `tools/call`, `tools/list`, `resources/read`, `prompts/get`, all
  standard read/execute methods.
- Full cancellation via `notifications/cancelled` (thanks to the Sprint
  2 cancellation work).
- Structured tracing / OTLP export (requires `--features otel`).

### What the daemon does NOT support yet

- **Server-initiated notifications** (elicitation, sampling, logging).
  These need per-connection notification channels that the daemon
  doesn't yet plumb. If your tool requires elicitation, use the
  stateless path (stop the daemon, run the tool directly).
- **Batch requests**. JSON-RPC batches are rejected in daemon mode — with
  `-32600`, and permanently rather than pending. This line was stale for a
  release in the other direction: Sprint 3 gave the daemon `serve_session`,
  which DID dispatch batches, while this list still called them unsupported.
  3.0.0 removes batching from every transport, because revision 2025-06-18
  deleted it from the protocol and 2026-07-28 has no array form of
  `JSONRPCMessage`. The session survives the refusal; send one message per
  frame.
- **Config hot-reload from inside the daemon**. Restart the daemon
  after editing `config.yaml`.

These limitations are tracked for Sprint 3, which will unify the
`Transport` trait and bring the daemon to feature parity with stdio
mode.

### Security notes

- The socket is `0600` and the daemon serves only your user (and root),
  whatever the directory. The default directory is one only you can
  enter: `$XDG_RUNTIME_DIR` is used only when it is yours and `0700`.
- The state directory must be on storage of this machine. On a home
  shared by several machines over NFS the pid lock is shared with them and
  the socket is not: set `XDG_RUNTIME_DIR` or pass `--socket-path`.
- With `--socket-path`, choose a directory only you can write: in a shared
  one another user can take the name first, or move the socket away.
- The daemon holds a lock on its pid file (`<socket>.pid`, `0600`) to prevent
  double-start. If the daemon crashes, the kernel releases the lock and the
  next `daemon start` takes the file over. A pid file reached through a
  symbolic link or a hard link is refused.
- The CLI reads at most 64 MiB of an answer, or eight times its own
  `limits.max_output_bytes` when that is more: give the CLI and the daemon
  the same configuration.

## CLI data-reduction flags

Three ergonomic global flags short-circuit the universal data-reduction
tool parameters so you don't have to type `jq_filter=` / `columns=` /
`limit=` on every invocation:

```bash
# jq filter (requires tool output to be JSON)
bridge-mcp --json --jq '.items[].name' tool ssh_k8s_get host=k8s resource=pods

# Column selection + row limit on tabular output
bridge-mcp --json --columns user,pid,command --limit 10 tool ssh_process_list host=prod
```

Explicit `key=value` arguments always win — the flags only fill in
parameters you did NOT set explicitly. So `--limit 20` combined with
`limit=2` yields `limit=2`.

## SSH Config Auto-Discovery

When enabled (default), hosts from `~/.ssh/config` are automatically imported. YAML-defined hosts take precedence.

```yaml
ssh_config:
  enabled: true
  exclude_patterns:
    - "*.internal"
```

## Validation

The configuration file is validated on load:

- At least one host must be defined
- `hostname` and `user` must not be empty
- SSH key files must exist (for key auth)
- Regex patterns must be valid (invalid patterns are skipped with a warning)
- Entries of `hosts.<alias>.ansible` must be acceptable values (see [Ansible Control Hosts](#ansible-control-hosts))

## Testing

```bash
bridge-mcp status         # verify config loads and list hosts
bridge-mcp exec my-server "echo test"  # test a connection
```

## Full Reference

See `config.example.yaml` for all available options with comments.
