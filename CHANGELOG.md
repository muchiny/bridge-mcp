# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [9.0.1] - 2026-12-06

Patch release for the Docker image: the 9.0.0 image was never published.
The binaries are the 9.0.0 code; nothing else changes.

### Fixed

- **The Docker image passes the Trivy gate again.** The 9.0.0 image stopped
  at the scan, before the push: the `alpine:3.24` base image still held
  `busybox` 1.37.0-r31 (CVE-2026-140044, fixed in 1.37.0-r32) and `openssl`
  3.5.9-r0 (CVE-2026-124709, fixed in 3.5.9-r2, and CVE-2026-107494, fixed in
  3.5.10-r0), all reported HIGH. The runtime stage now runs `apk upgrade`
  before it installs its own packages, so it takes the fixes the 3.24 branch
  already ships without waiting for the base image to be rebuilt. There is no
  9.0.0 image: the image tags go from 8.0.0 to 9.0.1.

## [9.0.0] - 2026-12-05

**9.0.0 is a major release because of its breaking changes on the wire, in tool
confirmations and transport isolation, and in the library API.**

The official MCP conformance suite (`@modelcontextprotocol/conformance`) now
runs against the Streamable HTTP transport. Its first run found three places
where this server did not follow revision 2026-07-28: a request with no
`Origin` header was refused, `server/discover` was answered without its
`_meta` envelope, and `initialize` was answered `200` with `-32022` where the
revision asks for `404` with `-32601`. The three are corrected, and each
correction is a breaking change on the wire.

The three transports are now served by the official Rust SDK (`rmcp`), in
place of the JSON-RPC layer this project wrote: reading and framing of
messages, the per-request `_meta` envelope, the revision check, the dispatch
of each method, cancellation. The tools are as in 8.0.0. Sixteen of them,
which run a command or a statement the caller writes, are now annotated
destructive: they ask for confirmation over stdio, the daemon socket and the
CLI, and are refused over HTTP. Apart from that confirmation, what a request may do over
stdio and the daemon socket is unchanged; over HTTP it no longer names a
file of the bridge machine or opens a port, and `serve-http` no longer
starts with the confirmation of destructive tools off and OAuth disabled.
What a client sees change is listed under Changed.

The count is 21 breaking entries under `### Changed` by the bar of 6.0.0
(something that worked against 8.0.0 now needs a change): 16 wire/behaviour
`Breaking:` bullets (16 tools annotated destructive, `serve-http` startup gate,
TSV escaping, `Origin`-less HTTP requests, `server/discover` `_meta`,
`initialize` `-32601`/`404`, `notifications/message` `logLevel`, Streamable
HTTP on `rmcp`, stdio/daemon on `rmcp`, removed `tools/list` non-standard
filters, per-user daemon socket/pidfile, same-user CLI daemon handoff, HTTP
local-file refusal, HTTP port-opening refusal, `jq_filter`/`yq_filter`
process-isolation builtins, and confined `filter-child` execution) and 5
library-API breaking bullets (`jq_filter`/`yq_filter` async reduction,
`elapsed_ms`, `Session`/`BridgeHandler`, `Principal`/`TaskStore`/`SessionContext`,
and removal of the hand-written JSON-RPC layer). Additive features under
`### Added`, internal hardening lints, bug fixes, and documentation updates are
not counted.

### Added

- **A threat model, `docs/threat-model.md`.** The threats at each trust
  boundary of the server (the MCP client, the HTTP transport, local
  processes, remote hosts, the operator's files, the build, what the server
  writes about itself), by STRIDE category, each with the control that
  answers it, the tests that pin the control, and a status. It is written
  from the code: a threat that nothing answers is listed as open, and what
  is not mitigated is summed up under "What remains".
  `tests/threat_model_paths.rs` fails when a file, an item or a test the
  document names no longer exists, and when a row called mitigated names no
  test. `SECURITY.md` points to it and no longer says three things the code
  does not do: the confirmation of destructive tools is on by default, not
  opt-in; the supported line is the current major (`9.x` in this release); a
  local path is checked for `..` and nothing else.
- **An offline build kit: `make vendor`, `make vendor-verify` and
  `make vendor-check`.** `make vendor` writes every registry package of
  `Cargo.lock` to `vendor/` (about 0.8 GB, not committed).
  `scripts/vendor_verify.py` checks that the tree is the one the lock names,
  package by package and file by file, and prints one digest of it.
  `make vendor-check` builds every target with every feature from that tree
  alone, `--locked --frozen --offline`, in a target directory of its own.
  Nothing reads `vendor/` unless it is asked to: `.cargo/config.toml` names
  the source and does not make crates.io point at it. The `vendor` CI job
  does the three on every change to the lock, fetches the tree twice and
  builds with the network cut. This shows that every source the build needs
  is in a tree that can be checked. It does not show that two builds give the
  same binary: nothing compares binaries.
- **`src/kernel`: functions that are proved, not only tested.** The module
  holds pure functions on values of the standard library, and each file of it
  carries `#[kani::proof]` harnesses that the Kani model checker decides for
  every input. `kernel::convert` is the first: `elapsed_ms`, `usize_to_u64`,
  `u64_to_usize`, `u64_to_f64` and `f64_to_u64` each say what they do with a
  value that does not fit, and are proved to do it and not to panic.
  `kernel::iac::split_sequence` takes the first sequence off a chunk of a
  Telnet stream by the shape of the chunk alone, and is proved, for every
  chunk of seven bytes or fewer, to leave less than it found and to refuse an
  option with the option it was sent: the walk over what a telnet device
  sends holds no index and no arithmetic any more, and answers every short
  chunk as it did. `kernel::page::page_window` is the window of one page of
  `tools/list`, proved to lie inside the list for every cursor, page size and
  length. `make kani` and the `Kani proofs` CI job run the proofs; a file of
  the kernel without a harness fails both. `make kani` caps the address space
  of each proof (`KANI_MEMORY_KB`, 8 GB by default): a proof too heavy for
  the kernel fails and does not exhaust the machine.
- **`make conformance` and the `conformance-http` CI job** run the official
  suite against the real `bridge-mcp serve-http`, for revision 2026-07-28.
  Both run `scripts/conformance.sh`. The suite and its whole dependency tree
  are pinned by `tests/conformance-suite/package-lock.json` and installed
  with `npm ci`, install scripts disabled; npm and the suite run with an
  empty environment. The server under test loads
  `tests/conformance-config.yaml`, whose single host is unreachable, with an
  empty `HOME` and no SSH agent. The failures the suite is expected to
  report are listed in `tests/conformance-baseline.yml`, each with its reason
  and a link: the scenarios that call test fixtures of the suite (`test_*`
  tools and prompts, `test://` resources), which this server does not ship,
  and one check that needs a reachable host. A failure that is not listed
  fails the run, and so does a listed one that passes.
- **`data.uri` on a refused `resources/read`.** A `-32602` that refuses a
  `resources/read` for its URI (unknown scheme, malformed URI, host not
  configured, path not allowed) now carries `data: { "uri": … }`, the URI as
  received.
- **Library API:** `mcp::refusals`, the three refusals of this server that
  say more than a code and a sentence, each an `rmcp::ErrorData`
  (`initialize_removed`, `resource_refused`, `cancelled`);
  `TaskStore::get_task_and_result`, a task and what it ended with in one
  reading; `request_meta::keys::LOG_LEVEL`; and `mcp::BridgeHandler`, the server as an
  `rmcp::ServerHandler` (`new` for a local connection, `answer_only` for
  Streamable HTTP, `serve_stream` to serve a connection).

### Changed

- **Breaking: the tools that run a command or a statement the caller writes
  are annotated destructive.** `ssh_exec_multi`, `ssh_session_exec`,
  `ssh_pty_exec`, `ssh_canary_exec`, `ssh_rolling_exec`, `ssh_fleet_diff`,
  `ssh_docker_exec`, `ssh_podman_exec`, `ssh_crictl_exec`, `ssh_k8s_exec` and
  `ssh_cron_add` run a command written by the caller, as `ssh_exec` does;
  `ssh_db_query`, `ssh_postgresql_query` and `ssh_mysql_query` run the SQL
  statement the caller writes, `ssh_redis_cli` the Redis command, and
  `ssh_ldap_add` the LDIF, whose `changetype:` line deletes or modifies
  entries as it does for `ssh_ldap_modify`. All sixteen were annotated as an
  ordinary write. With
  `security.require_elicitation_on_destructive: true` (the default) they now
  ask for confirmation before they run, a `SELECT` included: over MCP the
  client must declare the `elicitation` capability, on the CLI a terminal
  prompts and a script without a terminal gets exit 4 unless it passes
  `--yes`, and over HTTP (`serve-http`) they are refused outright. A command
  the blacklist refuses asks first and is refused after, as with `ssh_exec`.
  `ssh_exec_multi` (group `core`) and `ssh_session_exec` (`sessions`) are in
  groups on by default; the groups `database`, `postgresql`, `mysql`,
  `redis` and `ldap` are off by default. Migration: confirm the call, pass `--yes` in
  scripts (one that only reads with `SELECT` too),
  or call them from a stdio MCP client that declares `elicitation`. Through a
  running daemon (`bridge-mcp daemon start`) the CLI cannot confirm, so these
  tools are refused there even with `--yes`, as every destructive tool is: a
  script that ran them through the daemon stops it for those calls, and
  `ssh_session_exec`, whose session lives in the daemon when called from the
  CLI, needs a stdio MCP client that declares `elicitation`. The count of
  tools annotated destructive is now 66 (50 in 8.0.0), and `README.md` states
  it. A test fails when a tool that submits a command it was given to the
  command policy, or whose schema takes a `command`, `commands`, `script`,
  `health_check`, `argv`, `query` or `ldif`, is not annotated destructive
  (`ssh_pkg_search` and `ssh_win_update_search`, whose `query` is a search
  term, excepted). See Security.
- **Breaking: `serve-http` refuses to start with
  `security.require_elicitation_on_destructive: false` unless
  `http.oauth.enabled` is true.** Over HTTP a destructive tool cannot be
  confirmed, so with the setting on it is refused, and with it off it ran
  for any caller that reached the bind address. The refusal holds on a
  loopback bind and with `allow_unsafe_bind` or `--insecure-bind`: a proxy
  that authenticates in front of the bridge is no caller the bridge can
  see. Migration: enable OAuth in the bridge, or set the setting to true
  (destructive tools are then refused over HTTP). stdio, the daemon and
  the CLI are unchanged.
- **Breaking: a TSV cell escapes a tab, a line feed, a carriage return and a
  backslash.** They are written `\t`, `\n`, `\r` and `\\`, the four escapes of
  jq's `@tsv`; every other character is kept, as jq keeps it. This applies
  to `output_format=tsv`, to the text of the tools that answer a table, and
  to `ssh_runbook_list`; the table a tool attaches in `structuredContent`
  keeps the raw values. A value that holds one of the four changes: `C:\Windows` in a
  Windows table is now `C:\\Windows`, and a filter that joined its own row
  with `join("\t")` under `output_format=tsv` now gets one cell, its tab
  written `\t`. The text of a nested array or object in a cell is escaped
  the same way, so one rule reads every cell back. Migration: unescape `\t`,
  `\n`, `\r` and `\\` when parsing TSV cells, and return structured rows
  instead of `join("\t")` under `output_format=tsv`.
- **Breaking: on the HTTP transport, a request with no `Origin` header is no
  longer refused.** In 8.0.0 and earlier it got `403 Missing Origin header`, so a
  client that is not a browser had to invent one. The revision asks for a
  `403` only when the header is "present and invalid". Now:
  - an `Origin` that is present must be in `http.allowed_origins`, as before
    (`403` otherwise). Every `Origin` header of the request is checked, and
    one that is not readable text is refused;
  - a request with no `Origin` is served when the `Host` it names (`Host`
    header, or `:authority` over HTTP/2) is the host of an entry of
    `http.allowed_origins`. With the default list that is `localhost`,
    `127.0.0.1` and `[::1]`, on any port. Any other `Host`, and a request
    with no `Host` at all, is refused `403`. This is what keeps a
    DNS-rebinding page out of the `GET` routes: its same-origin `GET`
    carries no `Origin`, and its `Host` is the page's own name.

  Behind a reverse proxy, the `Host` check sees what the proxy sends. A proxy
  that replaces `Host` with the upstream address (nginx does, unless told
  `proxy_set_header Host $host`) makes every request look local, and the
  check then stops nothing: forward the original `Host` and put the public
  origin in `http.allowed_origins`. This is the one place where this release
  protects less than 8.0.0, which refused every `Origin`-less request.

  Migration: none for a client that sends an allowlisted `Origin`. A client
  that sends no `Origin` and reaches the server under another name than
  the default ones needs that origin in `http.allowed_origins`
  (`http://bridge.internal`); in 8.0.0 that client was refused as well.
  The loopback default bind and the refusal of a non-loopback bind without
  OAuth are unchanged. Neither header is a credential.
- **Breaking: `server/discover` without its `_meta` envelope is refused
  `-32602`** (HTTP `400`), like every other request. In 8.0.0 and earlier a discover
  with no `_meta`, no `protocolVersion` or no `clientCapabilities` was
  answered with a result. Migration: send the two required keys, as the
  revision's own example does. A discover whose envelope declares a revision
  the server does not speak is refused `-32022` on every transport, and
  `data.supported` lists the revisions it does speak. In 8.0.0 it was
  answered with a result on stdio and the daemon socket.
- **Breaking: `initialize` is answered `-32601` (Method not found), no longer
  `-32022`.** Over HTTP the status is `404`, where 8.0.0 answered `200`. The
  refusal still names what to use: the message says that `initialize` was
  removed in 2026-07-28 and to open with `server/discover`, and `data` keeps
  `supported` and `requested`. Migration: a client that matched on `-32022`
  to detect this case must match on `-32601` and `data.supported`. Over
  HTTP the answer is the same whatever headers the POST carries; in 8.0.0 an
  `initialize` POST without the `Mcp-Method` header was refused earlier,
  `400` with `-32020`.
- **Breaking: `notifications/message` goes only to a request that asks for
  it, and the level is read from the key the revision defines.** A
  `tools/call` sets its minimum log level with
  `_meta["io.modelcontextprotocol/logLevel"]`. In 8.0.0 and earlier the
  server read `io.modelcontextprotocol/loggingLevel`, a key the revision does
  not define, so the level a client asked for was ignored. A call that named
  no level was logged to at `warning` and above, where the revision says the
  server "MUST NOT emit `notifications/message` for a request that does not
  include this field". Now a call without `logLevel` receives no log
  notification. Migration: set `logLevel` in the `_meta` of the calls whose
  logs are wanted; a client that sent `loggingLevel` must send `logLevel`.
  This concerns stdio and the daemon socket: in 8.0.0 the HTTP transport
  sent no log notification at all.
- **Breaking: the Streamable HTTP transport is served by the official Rust
  SDK (`rmcp` 3.11.0).** Request validation, the status of each error and the
  form of the answer are the SDK's; the checks of 8.0.0 keep their status and
  their JSON-RPC code unless listed here.
  - A request must send `Accept` with both `application/json` and
    `text/event-stream`, which the revision requires of a client; `406`
    otherwise. 8.0.0 did not read the header. Migration: send
    `Accept: application/json, text/event-stream`.
  - A `Content-Type` that is not `application/json` is `415`; it was `400`.
  - A body that is not one JSON-RPC message (an array, malformed JSON, a
    member given twice) is `415` with a plain-text reason; it was `400` with
    a JSON-RPC error (`-32600`, `-32700`). Nothing is run, as before.
  - `Mcp-Name` is required on `tasks/get`, `tasks/update` and `tasks/cancel`
    too, where it mirrors `params.taskId`; `400` with `-32020` otherwise.
  - A request with an `Origin` but no `Host` is `400`. HTTP clients send
    `Host`; this concerns hand-built requests.
  - The wording of the errors the transport raises is the SDK's: the message
    of a `-32020`, and of a `-32601` for an unknown method, which is the
    method's name. `406`, `415` and `405` have a plain-text body.
  - Closing the connection cancels the request it carried, as the revision
    requires. In 8.0.0 the tool ran to its end.
  - `limits.max_concurrent_commands` bounds the requests of this transport
    as it does those of stdio and the daemon socket. In 8.0.0 they were not
    counted.
  - `tasks/get`, `tasks/update` and `tasks/cancel` from a client that
    declares the tasks extension are answered `-32602` (no such task), no
    longer `-32021`: over HTTP no call is turned into a task, so there is
    none to find.
  - The refusal of an `initialize` POST names the `id` of the request when
    it is one of the revision: a string, or a whole number that fits a
    signed 64-bit integer. One written with a fraction or an exponent is
    read only below 2^53 (`7.0` is read as `7`, `1e18` is no id). It has no
    `id` member otherwise. 8.0.0 wrote `"id": null` for a POST without an id
    and echoed any other value (`1.5`, `true`).

  Unchanged: the `Origin` and `Host` policy, OAuth, the body limit, the
  30 s timeout, `/health` and the discovery routes, `405` on `GET` and
  `DELETE`, the absence of any session. A request still gets its answer and
  nothing else: no progress or log notification and no task over HTTP, and a
  destructive tool is still refused outright while
  `security.require_elicitation_on_destructive` is on. CORS is not in that
  list: it changes for a reason of its own ("CORS answered for the last
  entry of `http.allowed_origins` only", under Fixed), and the change
  decides which pages of a browser can call the server.
- **Breaking: stdio and the daemon socket are served by the official Rust
  SDK (`rmcp` 3.11.0).** A client that sends well-formed requests of revision
  2026-07-28 sees the same answers. What changes:
  - A line that is not JSON is ignored, as the other official SDKs do; 8.0.0
    answered `-32700` with `id: null`. A line that is JSON but not one
    JSON-RPC message (an array, an object that is neither a request, a
    notification nor a response, an object with a member given twice) is
    answered `-32600` without an `id` member, which the revision makes
    optional when the id cannot be read, and nothing it names is run. 8.0.0
    answered the array `-32600` and the two others `-32700`, each with
    `id: null`.
  - The `id` of a request is a string or an integer, as the revision defines
    it. Any other value (a decimal number, a boolean, an object, an array,
    `null`) makes the line one of those above: `-32600`, and nothing is run.
    8.0.0 took any JSON value for an id and echoed it, and read a `null` id
    as the absence of one, so that the message was a notification and got no
    answer.
  - A line longer than 16 MiB is dropped and logged, without an answer.
    8.0.0 set no limit.
  - Requests are read while every slot of `limits.max_concurrent_commands`
    is taken. 8.0.0 stopped reading the connection until a slot was free, so
    a `notifications/cancelled` or a `tasks/cancel` sent meanwhile waited
    behind the request it was meant to stop. A request cancelled while it
    waits for a slot never starts.
  - The reading keeps a bound, wider than that of 8.0.0. A connection has at
    most `limits.max_concurrent_commands` + 32 requests in flight, a request
    being in flight from the line that carries it until its handler has
    returned and its answer is written, or its client has cancelled it. The
    request after those, and whatever follows it, is read when one of them
    is over. A client that reads its answers does not meet that bound; one
    that writes requests without reading their answers is no longer read
    from, where 8.0.0 stopped at its 100 queued answers. Past that bound a
    cancellation waits like any other line: it is behind the request that
    waits, and is read when one of the requests in flight is over.
  - A connection holds at most 16 subscriptions open. One more is answered
    `-32600`, before anything is acknowledged. A subscription stops counting
    when its request is cancelled: a client at the bound that ends one and
    opens another in the same write is served, and a cancelled one that has
    not returned yet is a request in flight, under the bound above. 8.0.0
    set no limit. Over HTTP, where a subscription is a request of its own
    and 8.0.0 set no limit either, the server holds at most 128 open at
    once, and 16 for one caller (the subject of an OAuth token; without
    OAuth callers cannot be told apart, and the 128 are for whoever takes
    them). One more is answered `-32600` as JSON, status `200`, with no
    event stream and nothing acknowledged: "this caller already holds 16
    subscriptions: end one before opening another" or "this server already
    holds 128 subscriptions over HTTP: try again later". A place comes back
    when its stream ends. Both figures are constants. It is a bound on how
    many are open, not on how long: nothing but its client leaving or the
    server stopping ends a subscription.
  - A `subscriptions/listen` names at most 1024 resources, in at most
    256 KiB of URIs, on every transport. One that names more is refused,
    `-32602`, with the figures in the message, and none of its resources is
    watched. The SDK acknowledges a listen before the server is given it,
    so the acknowledgement comes first, for the topics and no resource, and
    the refusal ends the subscription. 8.0.0 set no limit, and the SDK
    narrows such a list by comparing each URI with those of another list of
    the same length before it acknowledges anything, on a worker thread
    that neither a cancellation nor the 30 s timeout interrupts. Timed on
    one core: 8 s for the 58 000 short URIs that the 1 MiB of a request
    body holds by default, a quarter of a second for 1024 URIs that fill
    the 16 MiB of a line on stdio, and 4 ms for the most the two bounds
    admit. A client that watches more opens a second subscription.
  - A request that reuses the id of a request of the same connection still
    in flight is ignored, and logged: it is not run, and it is not answered,
    as an answer under that id would read as the answer of the first. The
    id of a cancelled request is free at once: a request made under it is
    served, and nothing the cancelled request still writes (its answer, a
    notification of the subscription it was) is written under that id. The
    SDK knows each request of a connection by an id the server gives it,
    never by the one its client chose, and what it writes is given the
    client's id back on its way out. A cancellation that names no request
    in flight is dropped where it is read.
  - When the client closes its side, the calls in flight have 5 s to answer
    (2 s in 8.0.0), then they are cancelled; 8.0.0 left them running until
    the process ended. Subscriptions end at once and are not answered.
  - The message of a `-32601` for an unknown method is the method's name,
    and the message of a `-32602` for a missing envelope is the SDK's
    (`request _meta is missing or has malformed required fields: …`). A
    request whose params do not have the shape of its method (a `tools/call`
    without `name`, a `subscriptions/listen` without `notifications`) is
    still `-32602`; its message no longer names the member at fault
    (`the params of this request do not fit tools/call`).
  - `progress` and `total` of a `notifications/progress` are written as the
    SDK's model holds them, as JSON numbers with a fraction (`1.0`, `3.0`);
    8.0.0 wrote `1` and `3`. The value is the same, and the revision types
    both as `number`: a client that reads them into an integer type must
    read a number.
  - The request for the roots of a client, in the `inputRequests` of a
    `tools/call` answered `input_required`, is `{ "method": "roots/list" }`.
    8.0.0 wrote an empty `"params": {}` beside the method: the revision
    makes the member optional, and the SDK's model does not write one that
    holds nothing.

  Migration: send spec-valid string or integer `id` values, read `progress`
  and `total` as JSON numbers, and open a second subscription if watching more
  than 1024 resources.
- **Breaking: `tools/list` no longer reads `readOnlyHint`, `destructiveHint`
  and `group` in its params**, three filters outside the protocol that were
  never documented. `mcp_search_tools` and `mcp_list_tool_groups` cover the
  need.
- **Breaking: the daemon socket and its pid file belong to one user, and the
  kernel says who.** Without `XDG_RUNTIME_DIR` the default socket is
  `~/.local/state/bridge-mcp/bridge-mcp.sock` (or under `$XDG_STATE_HOME`), in
  a directory `daemon start` creates with mode `0700` and refuses when another
  user owns it or can enter it; it was `/tmp/bridge-mcp.sock`, because the
  `UID` it read is not exported by shells. An `XDG_RUNTIME_DIR` that another
  user can enter is passed over the same way, with a warning at `daemon
  start`: under WSLg it is `/mnt/wslg/runtime-dir`, mode `0777`. That state
  directory must be on storage of the machine: on a home shared over NFS, set
  `XDG_RUNTIME_DIR` or pass `--socket-path`. With neither directory there is
  no default: pass `--socket-path`. `daemon start` refuses to start where
  something already listens, before it touches the pid file, and replaces at
  its path only a socket of its own user, whose mode it sets without
  following a link. The pid file is a lock the daemon holds while it runs
  (`flock`), mode `0600`, opened without following a symbolic link and
  refused when it has another name (a hard link); one other users could open
  is replaced before its lock is asked for. `daemon stop` signals the process
  the kernel reports on the socket when the pid file records it under that
  lock, and waits up to ten seconds for it to finish; it no longer runs the
  `kill` program found through `PATH`. `daemon status` says when something
  listens on the socket without holding the lock. Migration: stop a daemon of
  8.0.0 or earlier before upgrading; `daemon stop` prints the pid that listens
  on its socket, to check with `ps -p <pid>` and stop with `kill <pid>`.
- **Breaking: `bridge-mcp tool` hands a call only to a daemon of the same
  user.** A socket served by another user (root included) is sent nothing:
  the CLI says so on stderr and runs the call itself. Connecting and sending
  give up after five seconds. The answer is read up to 64 MiB, or eight times
  `limits.max_output_bytes` when that is more, and must carry the id of the
  request; past that point every failure is exit 1, never a second run of the
  call in-process. The limit is the CLI's own: give the CLI and the daemon the
  same configuration.
- **Breaking: over HTTP, a call names no file of the machine that runs the
  bridge.** These are answered with a tool error (`isError`), and nothing is
  run: `save_output` on any tool, whatever its value but `null` (an empty
  string included);
  `ssh_upload`, `ssh_download`, `ssh_sync`, `ssh_recording_replay` and
  `ssh_recording_verify`, whatever their arguments; `ssh_files_write` when
  an entry gives a `local_path`; and a call that `mcp_call_tool` carries with
  its arguments in an array. The error names the tool and the argument. In
  8.0.0 and earlier the HTTP transport served them like any other. Stdio,
  the daemon socket and the CLI are unchanged: there the caller is the user
  the bridge runs as. Migration: over HTTP, shorten an output with
  `jq_filter`, `columns` or `limit`, or page it with `ssh_output_fetch`;
  move a transfer to a client on stdio or to the CLI. The schemas listed
  over HTTP still declare these arguments. See Security.
- **Breaking: over HTTP, the tools that open a port are refused.**
  `ssh_tunnel_create`, `ssh_k8s_port_forward` and `ssh_traefik_introspect` are
  answered with a tool error that names the argument of the port
  (`local_port`, `ports`, `api_port`), whatever their arguments, and nothing
  is run.
  `ssh_tunnel_list` and `ssh_tunnel_close` are served: the HTTP process
  holds no tunnel of another. Stdio, the daemon socket and the CLI are
  unchanged. Migration: open a tunnel or a port-forward from a client on
  stdio or from the CLI. tools/list over HTTP still lists the three tools.
  The tools that run a command the caller writes, a command that could
  listen, are destructive and so refused over HTTP as well (see above). See
  Security.
- **Breaking: a `jq_filter` or `yq_filter` reads its input and nothing of the
  process that runs it.** `env` and `halt` (and `halt_error`, which calls it)
  answer an error line saying they are not available in a filter of
  bridge-mcp, where they returned the environment of the bridge and ended
  its process; `stderr` and `debug` pass their input on and write nothing to
  the log. Every other filter of jaq runs as before. On every transport and
  in the CLI. Migration: pass needed values through tool arguments instead of
  reading process environment variables from a filter. See Security.
- **Breaking: a `jq_filter` or `yq_filter` runs in a process of its own, with
  bounds.** The bridge starts its own executable as `bridge-mcp filter-child`
  (hidden, not a stable interface; on Linux `ps -o comm` names it `exe`) for
  each filter, with an environment that holds nothing of the bridge, and
  kills it when a bound is reached or the call is dropped. A filter that
  passes a bound now fails the call with `<argument> stopped: <bound>` (an
  invalid request), where it ran inside the bridge until it ended: the
  command timeout, at most 20 seconds; a private memory of 256 MiB plus 32
  bytes per byte of input and filter; a stack of 32 MiB; 32 MiB of input and
  filter together. A filter whose outputs pass `limits.max_output_bytes` now
  fails with a message that says so, where its outputs were all computed and
  then cut. The children of one bridge hold at most 1280 MiB of memory
  limits together, and at most four run at once; a call waits up to its time
  bound for room, then fails with an error of the bridge (not an invalid
  request), which a client may retry. On Linux each child asks the kernel to
  pick it first when memory runs out (`oom_score_adj` 1000). Under systemd,
  where `OOMPolicy=stop` stops a whole service when any of its processes is
  killed for memory, a unit that runs the bridge should set
  `OOMPolicy=continue`. A machine where the child cannot start fails the
  call; nothing runs a filter in the bridge. The memory limits are enforced
  on Linux; macOS accepts them and does not enforce them, so there only the
  time and CPU bounds and the kill hold. See Security.
- **Library API, breaking:** `domain::jq_filter::apply_jq_filter`,
  `apply_jq_filter_tsv`, `domain::yq_filter::apply_yq_filter` and
  `apply_yq_filter_tsv` are removed: a filter runs in a filter process only.
  `mcp::standard_tool::apply_reduction` is `async` and takes the
  `LimitsConfig` that bounds the filter, and `apply_reduction_recorded` is
  `async`. A program that embeds the library and runs filters names a
  `bridge-mcp` executable with `filter_process::use_program` before its
  first filter.
- **`tokio-stream` is no longer a dependency of the `http` feature**; `rmcp`
  is one of the crate (`=3.11.0`, features `server` and `transport-io`, plus
  its Streamable HTTP server with `http`).
- **An `as` conversion in production code is refused by the build.**
  `clippy::as_conversions` and `clippy::todo` are on for the
  crate, and are errors in `make lint` and in CI. The 51 conversions that
  were written `as` go through `kernel::convert`, `char::from` or
  `i32::cast_unsigned`. Three have no other spelling and stay `as`, each
  under an `#[expect]` that says why: an integer to a float and a float to
  an integer, in `kernel::convert` with their proof, and a fieldless enum
  to its discriminant (`LogLevel::severity`). Nothing a caller sees
  changes, except that the elapsed time of `ssh_exec_multi` and
  `ssh_metrics_multi` now stops at `u64::MAX` milliseconds where it
  wrapped, after 584 million years.
- **No index and no bare arithmetic is left in production code, and the
  build refuses new ones.** `clippy::indexing_slicing` and
  `clippy::arithmetic_side_effects` are on for the crate, and are errors in
  `make lint` and in CI: an index out of range or a division by zero
  panics, and the release binary aborts on a panic; an overflow panics in a
  debug build and wraps without a word in the release one. The 211 places
  they named are
  rewritten. A parser takes its fields by slice pattern, `get`, `split_once`
  or `split_at_checked`; a counter or a difference saturates, or is counted
  by an iterator; the walk over a Telnet chunk and the window of a page are
  in `kernel` with their proofs. Two deadlines keep `Instant::now() +
  MAX_WAIT` under an `#[expect]` that names the five-minute constant, the
  only exceptions. The lints do not see a range taken into a `str`. Nothing
  a caller sees changes, except `ParsedTable::select_columns` (under Fixed)
  and `metrics`: its totals of characters and tokens and its counters by
  tool stay at `u64::MAX` where they wrapped, after 1.8e19 characters of
  output, and the percentages and token estimates of its summary are
  computed on 128 bits: the share saved was wrong from 1.8e17 characters on,
  and the token estimates from 1.8e18.
- **A progress token that is neither a string nor a 64-bit integer gets no
  progress.** The revision makes `_meta.progressToken` a string or a number
  and the SDK's model holds a string or a signed 64-bit integer, which is
  also how the SDK reads the `_meta` of a request. A call carrying another
  value (`1.5`, `true`, an object, an integer from 2^63 up) is served as
  before and is sent no `notifications/progress`, where the value used to be
  echoed as it came. A whole number below 2^53 written as a float (`7.0`)
  is echoed as the integer (`7`).
- **Breaking (lib API):** `mcp::tool_handlers::utils::elapsed_ms` is removed.
  `kernel::convert::elapsed_ms` takes the elapsed `Duration` and replaces it
  and the six private copies of it.
- **Breaking (lib API):** a transport hands over the two byte streams of a
  connection, says who its client is, and reads no message itself.
  `mcp::transport::Session` holds
  `reader: Box<dyn AsyncRead + Send + Unpin>`,
  `writer: Box<dyn AsyncWrite + Send + Unpin>` and `principal: Principal`; it
  is `#[non_exhaustive]` and built with `Session::new`. The traits
  `SessionReader` and `SessionWriter` are removed, with `StdioSessionReader`,
  `StdioSessionWriter`, `UnixSessionReader` and `UnixSessionWriter`. A
  `Transport` written against 8.0.0 returns its streams from `accept` in
  place of its own reader and writer. `BridgeHandler::new(server, caller)`
  binds the server to one such connection and `BridgeHandler::serve_stream`
  serves it; `BridgeHandler::answer_only(server, caller_of)` binds it to a
  transport that serves each request on its own, `caller_of` (a
  `mcp::CallerOf`) telling the caller of each.
- **Breaking (lib API):** what belongs to a caller names it.
  `domain::Principal` is new (`Stdio`, `Peer { uid }`, `Bearer`, built by
  `Principal::bearer`). `TaskStore::create_task` takes the owner of the
  task, and `TaskStore::get_task`, `get_result` and `cancel_task` take the
  caller before the id and return `None` for the task of somebody else.
  `SessionContext::new` takes the principal before the channel, and
  `SessionContext` gains the field `principal`.
- **Breaking (lib API):** the JSON-RPC layer the SDK replaces is removed
  from the library.
  - Dispatch: `McpServer::handle_request`, `McpServer::parse_incoming`,
    `ActiveRequests` with `SessionContext::active_requests` and
    `McpServer::allocate_session_active_requests_for_test`. A program that
    embedded the server and fed it requests serves a connection with
    `BridgeHandler::serve_stream`, or mounts `BridgeHandler` in an `rmcp`
    transport of its own.
  - Envelope checks: `request_meta::missing_required_envelope_field`,
    `ENVELOPE_EXEMPT_METHODS`, `MISSING_CLIENT_CAPABILITIES_MSG` and
    `MISSING_PROTOCOL_VERSION_MSG`. `RequestMeta` and `request_meta::keys`
    stay.
  - Inbound messages and the errors of the framing: `protocol::JsonRpcRequest`
    (and its re-export at the crate root), `JsonRpcMessage`,
    `JsonRpcErrorData`, `SubscriptionsListenParams`, the constants
    `HEADER_MISMATCH` and `MISSING_REQUIRED_CLIENT_CAPABILITY`,
    `JsonRpcError::{parse_error, invalid_request, method_not_found,
    unsupported_protocol_version, missing_required_client_capability,
    header_mismatch}`.
    `subscriptions::SubscriptionFilter` no longer implements `Serialize` and
    `Deserialize`.
  - `protocol::WriterMessage` and `protocol::JsonRpcNotification`, with
    every constructor of the latter: a notification is the SDK's
    `rmcp::model::ServerNotification`, and the channel a handler notifies
    its client through carries it (`mcp::notifications::Outbox`). This
    changes the type of `ToolContext::notification_tx` and
    `SessionContext::notification_tx`, and of the sender taken by
    `SessionContext::new`, `SubscriptionRegistry::register` and
    `remove_for_tx`, `McpLogger::new` and `ProgressReporter::new`. The new
    module `mcp::notifications` builds every notification of the server
    (`progress`, `log_message`, `task_status`, `tools_list_changed`,
    `prompts_list_changed`, `resources_list_changed`, `resource_updated`):
    send what one of them returns where 8.0.0 sent
    `WriterMessage::Notification(JsonRpcNotification::…)`.
  - What the registry of subscriptions no longer needs, now that the SDK
    writes the id of a subscription into its notifications:
    `SubscriptionRegistry::register` takes the filter and the channel and no
    id, `SubscriptionRegistry::filter_of` and `NotificationTopic::method`
    are removed, and so is the re-export `protocol::META_SUBSCRIPTION_ID`
    (the key is `request_meta::keys::SUBSCRIPTION_ID`).
  - `ProgressReporter::new` takes the token as an
    `rmcp::model::ProgressToken`, which `notifications::progress_token`
    reads from the value of `_meta.progressToken`.
  - `protocol::JsonRpcResponse` and `protocol::JsonRpcError`, with every
    constructor of both (`success`, `error`, `success_or_serialize_error`,
    `tool_result`; `invalid_params`, `internal_error`, `cancelled`,
    `with_data`): an answer is the SDK's. A handler of the server returns a
    result of `rmcp::model` or an `rmcp::ErrorData`, and the SDK writes the
    envelope around it. An error is built with the constructors of
    `rmcp::ErrorData`, and the three that carry more than a code and a
    sentence with the new module `mcp::refusals`.
    `protocol::tool_result_value` still gives the JSON of a `ToolCallResult`
    as `tools/call` answers it, and `protocol::CANCELLED_ERROR_CODE` stays.
    Types of `rmcp::model` are now part of the public API of the library
    (`mcp::refusals`, `mcp::notifications`, `ProgressReporter::new`), so a
    major release of `rmcp` is a major release of this crate.
  - What nothing called any more: `protocol::InitializeParams` (and its
    re-export at the crate root), `ClientCapabilities` and
    `RootsCapability`, the params of the `initialize` this server refuses,
    and `protocol::InitializeResult`, its result.
- **The fuzz targets `fuzz_jsonrpc_parse` and `fuzz_completions_params`
  write to a connection served like stdio**, where they called the removed
  parser and dispatcher. The first now checks that no line makes the
  connection stop serving, and that a line is answered with a result only
  when it is one JSON object naming `jsonrpc`, `id` and `method` once each.
- **A log record is one line.** The control characters of a field value (a
  line break, an escape sequence) are written escaped (`\n`, `\u{1b}`) in
  the log on stderr. Field names, the message and the colours of a terminal
  log are unchanged.
- **The SDK logs its faults and nothing else.** The SDK writes to its log
  each request with its arguments and each result at `DEBUG`, each
  notification and the reason of a cancellation at `INFO`, and each error
  one of its handlers answers at `WARN`: whole, the content of a file a tool writes and
  the output of a command with them. The log of this server goes to stderr,
  which an MCP client keeps, and to the OTLP collector when one is
  configured. So the log of the SDK (the targets under `rmcp`) is capped at
  `ERROR`, for stderr and for the export, whatever `RUST_LOG` asks: its
  faults are logged, and nothing a client sent is logged by it. A `RUST_LOG`
  that names `rmcp` is accepted and changes nothing below `ERROR`; the
  server says so once on stderr at start-up. A span of the SDK is capped
  like its events, so a directive that selects by the name of one
  (`[serve_inner]=debug`) selects nothing. No setting lifts the cap. What
  this server itself logs of a request (the tool, the host, the command) is
  unchanged, and follows `RUST_LOG`.
- **A `RUST_LOG` that is not a filter is said so.** `tracing-subscriber`
  refuses the whole value for one directive it cannot read (a level that
  does not exist, a space after a comma), and the server then logged at
  `info` without a word. It still logs at `info`, and now says so in one
  line on stderr at start-up, with the reason.

### Fixed

- **The telnet login sent `[REDACTED]` as the password.** A configured
  password is held in a type that prints as `[REDACTED]` wherever it is
  written, and the telnet adapter built its login from what the type prints:
  the device was sent those ten characters, and no telnet host with a password
  of its own could be logged in to. The login now sends the configured
  password. `telnet` is a cargo feature that no release binary is built with.
- **`ParsedTable::select_columns` stopped the process on a row shorter than
  the header (library API).** The cells were read by index, and the release
  binary aborts on a panic. A missing cell now reads empty, as it already did
  in `row_from`. No table the server parses holds such a row: its three
  parsers pad every row to the width of the header, so only a caller of the
  library that builds a `ParsedTable` by hand could meet it.
- **`ssh_ldap_user_info` and `ssh_ldap_group_members` searched for another
  name when the name held a character outside ASCII.** The value of the
  filter was escaped byte by byte, and each byte of a UTF-8 character was
  written as a character of its own: `José` was searched as `JosÃ©` and
  found nobody. A name is now escaped character by character: `( ) * \`
  and NUL are rewritten, and every other character is itself.
- **CORS answered for the last entry of `http.allowed_origins` only.** Each
  entry replaced the one before it, so `Access-Control-Allow-Origin` always
  named the last origin of the list (`https://[::1]` with the default list),
  whatever page asked: a browser client served from any other allowlisted
  origin could not read an answer. The header now repeats the origin of the
  request when `http.allowed_origins` admits it, by the comparison the origin
  check makes (an entry without a port admits any port), and is absent
  otherwise. In 8.0.0 and earlier.
  **It opens the server to pages it turned away by accident.** A browser
  sends a preflight before a `POST /mcp`, and the preflight of a page of any
  origin but the last of the list failed like its answers: with the default
  list, no page served from `http://localhost:<port>` or
  `http://127.0.0.1:<port>` could send a call at all, although
  `http.allowed_origins` admits them. It now can, as the list says: with
  OAuth off, a page on any local port calls every tool the HTTP transport
  serves and reads the answer (TM-209 of `docs/threat-model.md`). To admit
  one page and no other, give its origin with its port
  (`http://localhost:5173`): an entry with a port admits that port alone.
- **A subscription stopped receiving its notifications when another
  connection that held a subscription under the same request id ended.** A
  dead subscription was pruned by its id, which a client chooses, so two
  connections could share one. It is pruned by its channel.
- **`tasks/get` could answer a completed task without its `result`.** The
  handler read the task, then its payload, and a task that expired between
  the two readings was answered `completed` (or `failed`) with neither
  `result` nor `error`, which the revision requires. The two are read
  together, and a task that has expired is `-32602` (Task not found), as on
  the next poll. In 8.0.0 and earlier.
- **Shell scripts use `[[ ... ]]` conditional tests and docs match the 476-tool
  inventory.** `scripts/check-github-org.sh`, `scripts/probe_installed_binary.sh`
  and `scripts/conformance.sh` replace POSIX `[ ... ]` conditionals with
  `[[ ... ]]`, closing the three SonarQube Cloud `shell:S7688` reliability
  findings; `Cargo.toml` drops the redundant `homepage` field flagged by
  Cargo 1.100; `CLAUDE.md` and `ToolGroupsConfig` rustdoc match the 77 groups /
  476 tools inventory and current `make ci` gates.

### Security

- **A value could forge a log line.** The id of a request, an argument of a
  tool or the error text of a remote host was written to the log as it came:
  one holding a line break ended its record and started what read as
  another, at the level and with the text of its author's choice. See "A log
  record is one line" above.
- **A destructive-tool confirmation is refused on a transport that cannot
  ask for one, before any answer is read.** Over HTTP a destructive tool is
  refused while `security.require_elicitation_on_destructive` is on, but the
  refusal came after the answers of the request were read: a call carrying
  an accepted confirmation and its signed `requestState` was run. The state
  named no caller, so a state signed for a stdio or daemon client of an
  instance sharing its `MCP_REQUEST_STATE_KEY` with the HTTP one, replayed
  over HTTP within its five minutes for the same tool and arguments,
  confirmed the call there. Present since the confirmation became a round
  trip (3.0.0). A `requestState` presented over HTTP is now answered
  `-32602` by every tool the confirmation gate guards. The three listing
  tools (`mcp_list_tool_groups`, `mcp_search_tools`, `mcp_describe_tool`)
  run nothing on a host and ignore it, as on every transport.
- **A task belongs to the caller that started it.** The id of a task was all
  it took to use it: any client of the same server that had the id read the
  status and the result of the task with `tasks/get` and cancelled it with
  `tasks/cancel`. A task is now recorded with its caller. To anybody else
  `tasks/get`, `tasks/update` and `tasks/cancel` answer `-32602` "Task not
  found", the answer of an id no task has, and the task is left running;
  `tasks/update` no longer acknowledges the id of a task of somebody else.
  The caller is the one client of a stdio server; on the daemon socket, the
  user the kernel reports at the other end (every program of one user is the
  same caller, on any connection, and root, which the socket also admits, is
  another caller than the owner); over HTTP, the subject of the validated
  OAuth token at its issuer. Over HTTP without OAuth, or with a token whose
  `sub` is empty, the caller is nobody and owns nothing. In practice this
  separates root from the owner on the daemon socket: over HTTP no call is
  turned into a task. Since tasks exist.
- **The work of a task ends when the server forgets the task.** A task past
  its TTL (`limits.max_task_ttl_ms`, one hour by default) is dropped by the
  store within a minute, and its worker was left alone: one still waiting
  for a command slot ran its tool when the slot came, one already running
  went on. Its owner could no longer read or cancel it, `tasks/get` and
  `tasks/cancel` answering "Task not found", and a dropped task no longer
  counted against `limits.max_tasks`, so the workers left behind were
  bounded by nothing. The store now stops the work of every task it drops,
  as `tasks/cancel` stops it: a worker that waits never starts, and one
  that runs is cancelled. Since tasks exist.
- **A signed `requestState` is bound to the caller it was issued to.** The
  field of the state that names its principal was signed and checked, and
  empty on every transport. It now holds the caller defined above: the
  confirmation of a destructive tool, or a result sealed for a summary,
  presented by another caller with the same tool and arguments, is answered
  `-32602` and runs nothing. A state issued before the upgrade is refused
  once: the client starts the round trip again.
- **Another local user could answer for the daemon, and `daemon stop` could
  signal a process it did not start.** Without `XDG_RUNTIME_DIR` the socket
  was `/tmp/bridge-mcp.sock`, a name any user can take first, and the CLI
  wrote each call (its command, its passwords) to whatever listened there and
  printed the answer and exit code it got back. The pid file was written with
  a plain write next to the socket, so a symbolic link planted there redirected
  the write, and `daemon stop` sent `SIGTERM` to the pid it read, whatever
  process that was. Now the default socket is in a directory only the user
  can enter, the CLI checks the user at the other end before it writes, the
  pid file is never followed to another file, by a symbolic link or a hard
  link, and `stop` signals only a process that listens on the socket, runs
  as the user, and holds the daemon's lock (TM-301, TM-307, TM-511 of the
  threat model). In 8.0.0 and earlier. A daemon started with `--socket-path`
  in a directory other users can write can still be kept from starting.
- **A caller of the HTTP transport wrote and read files of the machine that
  runs the bridge.** `save_output` wrote the output of a tool to any path
  the user of the bridge could write, creating its directories and
  replacing the file there, and the output of a tool that reads a remote
  file is whatever that file holds: a shell startup file, an
  `authorized_keys` or the configuration of the bridge could be replaced by
  a client meant to reach the configured hosts only. With the
  `file_transfer` group enabled, `ssh_upload` and `ssh_sync` sent any file
  that user could read to a host, and `ssh_download` wrote one; with the
  `recording` group, `ssh_recording_replay` and `ssh_recording_verify` read
  any path. The caller is a client holding an OAuth token or, with OAuth
  off, any process of the machine that reaches the loopback port. A request
  over HTTP now names no file of that machine (see Changed), and the refusal
  comes before anything of the call runs. `save_output` with a session and
  in the CLI is as before: it follows a symbolic link and replaces an
  existing file, for the user the bridge runs as (TM-103 and TM-501 of the
  threat model). In 8.0.0 and earlier.
- **A request over HTTP could open a port.** With the `tunnels` group
  enabled, `ssh_tunnel_create` opened a listener on 127.0.0.1 of the
  bridge machine, for any destination the SSH host reaches and for every
  local user; with `kubernetes`, `ssh_k8s_port_forward` and
  `ssh_traefik_introspect` ran a `kubectl port-forward` on the host, the
  bridge machine itself when a host entry names it. A request over HTTP
  is now refused these three tools (see Changed; TM-104 and TM-804 of the
  threat model), and the tools that run a command the caller writes, which
  could start a listener, are refused as destructive (TM-201). With a
  session, a tunnel still checks no destination. In 8.0.0 and earlier.
- **A `jq_filter` read the environment of the bridge, and could end its
  process.** The filter of a tool's output runs inside the bridge with the
  standard library of jaq: `env` returned the environment of the process,
  where `MCP_REQUEST_STATE_KEY` (which signs every `requestState`), cloud
  credentials such as `AZURE_ACCESS_TOKEN` or those of AWS, and
  `MCP_RECORDING_KEY` may be; `halt` and `halt_error` ended the process at
  once (`std::process::exit`), with no answer, no drain of the audit log, and
  every other request of a daemon or HTTP server lost; `stderr` and `debug`
  wrote the caller's text to the bridge's log. Any caller that can run a tool
  whose output is JSON, or any tool with `yq_filter`, could do it: over HTTP,
  a client that is not the user of the bridge. Now a filter reads its input
  and nothing of the process (see Changed; TM-109 of the threat model).
  Since `jq_filter` exists.
- **A `jq_filter` or `yq_filter` could stall or end the bridge.** The same
  callers could send a filter that never ends (`def f: f; f`), that builds a
  value larger than the memory of the machine (`reduce range(40) as $i
  ("x"; . + .)`), that recurses past the stack of its thread (`def f: 1 + f;
  f`, or a filter text nested 100,000 deep), or that reaches a panic of the
  engine (`"ab" * 9223372036854775807`). Run on the runtime of the bridge,
  the first held a thread of the runtime and its memory for good; the others
  ended the process (a stack overflow aborts, and the release build aborts on
  a panic), and with it every session of a daemon or HTTP server. Now each
  filter runs in a process of its own, under a time, CPU, memory and stack
  bound, and ends that process only (see Changed; TM-109 of the threat
  model). Since `jq_filter` exists; `yq_filter` since 1.10.0.
- **Dependencies with an advisory.** `cargo audit` and `cargo deny` failed on
  four entries of the lock; three are updated:
  - russh 0.64.1 to 0.65.4 (RUSTSEC-2026-0495, in its SSH agent server,
    which the bridge does not use: it is only an agent client). 0.65.1 to
    0.65.4 also fix the client: the host key must be of an algorithm the
    bridge asks for, the queue of replies before authentication is bounded,
    and a channel-open answer is accepted only for an open the bridge sent.
    Inside russh, rsa 0.10.0-rc.18 becomes 0.10.0, patched for
    RUSTSEC-2023-0071;
  - kube and kube-client 4.2.0 to 4.2.1 (RUSTSEC-2026-0600, in the
    `openssl-tls` connector; the bridge builds kube with `rustls-tls`);
  - url 2.5.8 to 2.5.9 (RUSTSEC-2026-0592, `Url::origin` on a nested `blob:`
    URL; the bridge calls it nowhere, its dependencies may);
  - curve25519-dalek 5.0.0 to 5.1.0 (RUSTSEC-2026-0620, AVX-512 scalar
    multiplication bug, via `russh` / `ed25519-dalek` 3);
  - pin-project-lite 0.2.17 (yanked) to 0.2.19 (also updated in
    `fuzz/Cargo.lock`, with `supply-chain/config.toml` exemptions synced).

  chrono has no patched version (RUSTSEC-2026-0543, unmaintained, no known
  flaw): it is in the ignore lists of `deny.toml` and `.cargo/audit.toml`
  until 2027-01-27, because rmcp, russh-sftp and schemars use it as well.
  RUSTSEC-2026-0620 is ignored until 2027-02-05 for curve25519-dalek 4.1.3
  (pulled by `jsonwebtoken` 11.1.0 -> `ed25519-dalek` 2.2.0; no patch on 4.x,
  nightly-only AVX-512 backend, and unreachable because `oauth.rs` only
  verifies RSA JWTs). RUSTSEC-2023-0071 stays ignored for rsa 0.9.10, which
  jsonwebtoken and psrp-rs use (TM-603 of the threat model).
- **A value could forge a column or a row of a TSV result.** The rows of
  `output_format=tsv` and `ssh_runbook_list`, and the cells of the tables
  that tools build from a command's text (`columns`, `limit` and the list
  tools), held each value as it came: a tab in a value added a column, a
  line feed added a row, so a remote host (a container name, a log field, a
  `kubectl` label) or a runbook file could make the table the client reads
  say what it chose. A tab, line feed, carriage return and backslash inside a value are
  now written `\t`, `\n`, `\r` and `\\`, as jq's `@tsv` writes them, by one
  writer (`domain::tsv`): an output of N values is N lines with one tab
  fewer than it has cells (see Changed; TM-416 of the threat model). A
  table read from a command's text is still cut into rows at each line
  feed, and into columns at each tab when its header holds one, before
  the writer sees a cell: the escaping covers what is inside a cell.
  `output_format=tsv` since 1.10.0, the tables since they exist.
- **`serve-http` ran destructive tools for any caller with the confirmation
  policy off.** With `security.require_elicitation_on_destructive: false`
  and OAuth disabled, `ssh_exec` and every other destructive tool ran with
  no confirmation for whoever reached the bind address, a local process on
  a loopback bind included. `serve-http` now refuses to start in that case
  (see Changed; TM-214 of the threat model). With OAuth on and the setting
  off, any holder of a valid token still runs them unconfirmed (TM-203).
- **The tools that run a command or a statement the caller writes ran with
  no confirmation.** `ssh_exec_multi`, `ssh_session_exec`, `ssh_pty_exec`,
  `ssh_canary_exec`, `ssh_rolling_exec`, `ssh_fleet_diff`, `ssh_docker_exec`,
  `ssh_podman_exec`, `ssh_crictl_exec`, `ssh_k8s_exec` and `ssh_cron_add`,
  which run a command, `ssh_db_query`, `ssh_postgresql_query`,
  `ssh_mysql_query` and `ssh_redis_cli`, which run an SQL statement or a
  Redis command, and `ssh_ldap_add`, whose LDIF may delete or modify entries,
  were annotated as an ordinary write, so the confirmation
  `ssh_exec` asks for never fired for them: a client steered by text a host
  returned ran through them any command or statement the policy admits, and
  over HTTP so did any caller that reached the bind address, with OAuth off.
  With a superuser role an SQL statement runs a program on the database
  server (PostgreSQL `COPY ... TO PROGRAM`), and a Redis command deletes or
  overwrites keys (`DEL`, `RENAME`, `SET`, `RESTORE`).
  `ssh_exec_multi` (group `core`) and `ssh_session_exec` (`sessions`) are on
  by default. They are now annotated destructive (see Changed; TM-101 and
  TM-201 of the threat model). In 8.0.0 and earlier.

## [8.0.0] - 2026-11-07

**8.0.0 is a major release because of its breaking changes, and it fixes the
security advisory GHSA-p25w-m233-2gx8: the Ansible tools
(`ssh_ansible_playbook`, `ssh_ansible_recap`, `ssh_ansible_run_background`,
`ssh_ansible_adhoc`, `ssh_ansible_facts` and `ssh_ansible_inventory`) let the
caller choose the inventory, the remote user and the working directory, and
so where Ansible connects and with which configuration, using the SSH
credentials of the account on the control host. Upgrading is recommended.**
The same rule as in 7.0.0 now covers them: an argument of the caller must not
decide where a client on the target host connects while it uses a credential
of that host. The operator, not the caller, now chooses these values, in the
new `hosts.<host>.ansible` section of `config.yaml`. The git tools get the
matching rule for files: a clone does not fill the default configuration
locations that the other git tools obey. `ssh_git_clone` no longer writes
into hidden directories such as `~/.ssh` or `~/.config`, and every git tool
runs with `safe.bareRepository=explicit`. The breaking changes are the
refusals and command changes that close that advisory, and each says what to
use instead.

The count is 16 by the bar of 6.0.0 (its notes below give the rule):
something that worked against 7.0.0 now needs a change. 12 are behaviour
changes and 4 are in the library API, all as items of the `Breaking` bullets
of `### Changed` (8 under the Ansible bullet, 2 under the destructive bullet,
4 under the `ssh_git_clone` bullet and 2 under the bare repository bullet).
A change that shows both in a tool and in the library builder or validator
behind it is counted once for each. Not counted, by the same
bar: the new `ansible` config section, the new public validators and the new
`HostConfig` accessors listed under `### Added`, which are additive; a call
to an Ansible tool that names none of the three arguments and no `extra_vars`
key of the refused names (its command is the one 7.0.0 built); the checks of
the new config section at load; a refusal that now shows the offending value
escaped and cut to 120 characters; the `/.git` URL that `ssh_git_clone` no
longer refuses, which loosens a check; the URLs from which git derives no
directory name, where git itself stops; and the corrected tool descriptions.

### Added

- **`hosts.<host>.ansible` in `config.yaml`.** Three lists of exact strings
  that name what the Ansible tools may accept from a call when that host is
  the control host. A value in a call is accepted only when it is equal to
  one entry (case-sensitive, no trimming, no glob). An absent section, an
  absent list or an empty list means the call cannot give that argument at
  all.
  - `inventories`: the values a call may pass as `inventory` (a path, or a
    `host1,host2,` list), written exactly as in the call.
  - `remote_users`: the values a call may pass as the `user` of
    `ssh_ansible_adhoc`.
  - `working_dirs`: the absolute directories a call may pass as `working_dir`
    of `ssh_ansible_playbook`, `ssh_ansible_recap` and
    `ssh_ansible_run_background`.

  The lists are checked when the configuration loads, and a bad entry is a
  `ConfigInvalid` error naming `hosts.<host>.ansible.<key>`. In every list an
  entry must not be empty, hold a control character, start with `-` or hold a
  Jinja delimiter. On top of that:
  - a `remote_users` entry must be a valid user name;
  - a `working_dirs` entry must be an absolute path with no `.` or `..`
    segment and no trailing `/` (so `/` alone is refused);
  - an `inventories` entry that holds `,` is a host list: it must not hold
    `/`, and the commands enable only the `host_list` inventory plugin for it
    (see the Breaking list below);
  - any other `inventories` entry is a path: it must be absolute, with no
    `$`, no `~`, no `.` or `..` segment and no trailing `/`, because Ansible
    expands `$VAR` and `~` and joins a relative path to the current
    directory.

  An unknown key under `ansible:` is rejected like any other unknown key.

- **New public validators and accessors in the library.** They hold the
  checks the tools above now make. The builders do not call them: a library
  caller must call them first.
  `AnsibleCommandBuilder::validate_inventory_choice(host: &str, value: &str,
  allowed: &[String]) -> Result<()>`,
  `AnsibleCommandBuilder::validate_remote_user_choice(host: &str, value: &str,
  allowed: &[String]) -> Result<()>`,
  `AnsibleCommandBuilder::validate_working_dir_choice(host: &str, value: &str,
  allowed: &[String]) -> Result<()>` (each returns `CommandDenied` when
  `value` is not equal to an entry of `allowed`, and an empty `allowed`
  refuses every value; the refusal shows `value` escaped and cut to its first
  120 characters),
  `AnsibleCommandBuilder::host_list_precheck(working_dir: Option<&str>,
  inventory: Option<&str>) -> String` (the host-list guard as a foreground
  prefix, empty when `inventory` holds no `,`; the builders already carry the
  guard itself) and
  `GitCommandBuilder::validate_clone_destination(destination: Option<&str>,
  url: &str) -> Result<()>`. The type `AnsibleHostConfig` (fields
  `inventories`, `remote_users` and `working_dirs`, all `Vec<String>`) holds
  the section, and `HostConfig::ansible_inventories()`,
  `ansible_remote_users()` and `ansible_working_dirs()` return its lists as
  `&[String]`, empty when the section or the key is absent.

### Changed

- **Breaking: the Ansible tools accept only the inventory, remote user and
  working directory that the operator lists for the control host, and a few
  more values are refused or built differently.** Each item below is one
  breaking change. A refusal names the allowed values and the config key to
  edit.
  - The `inventory` of `ssh_ansible_playbook`, `ssh_ansible_recap`,
    `ssh_ansible_run_background`, `ssh_ansible_adhoc`, `ssh_ansible_facts`
    and `ssh_ansible_inventory` must be equal to an entry of
    `hosts.<host>.ansible.inventories`. Migration: list the value there, or
    leave `inventory` out and set the inventory in `ansible.cfg` on the
    control host.
  - The `user` of `ssh_ansible_adhoc` must be equal to an entry of
    `hosts.<host>.ansible.remote_users`. Migration: list the user there, or
    leave `user` out and set `remote_user` in `ansible.cfg` or in the
    inventory.
  - The `working_dir` of `ssh_ansible_playbook`, `ssh_ansible_recap` and
    `ssh_ansible_run_background` must be equal to an entry of
    `hosts.<host>.ansible.working_dirs`, because an `ansible.cfg` in that
    directory sets the inventory, the remote user, the keys and the plugin
    paths. Migration: list the directory there, or leave `working_dir` out
    and use absolute paths.
  - The `extra_vars` of the three playbook tools refuse the names of
    Ansible's special variables that do not start with `ansible_` (those were
    already refused): `delegated_vars`, `group_names`, `groups`, `hostvars`,
    `inventory_dir`, `inventory_file`, `inventory_hostname`,
    `inventory_hostname_short`, `omit`, `play_hosts`, `playbook_dir`,
    `role_name`, `role_names` and `role_path`. Ansible sets them itself, and
    a connection plugin or the inventory may read them (the `ssh` plugin
    takes its host from `inventory_hostname`). The match is exact:
    `environment`, `vars`, `group` or `host` stay allowed. Migration: use
    another variable name.
  - An `inventory` that holds `,` (a host list) now starts the command with
    `ANSIBLE_INVENTORY_ENABLED=host_list` instead of
    `ANSIBLE_INVENTORY_ENABLED=host_list,yaml,ini,toml`. Ansible does not
    resolve such a value to a path, and the `host_list` plugin refuses it
    when a file or directory of that name exists, so with that plugin alone no
    file named like the list is read as an inventory. The command also starts
    with a shell guard that stops it (exit status 2, message on stderr) when
    a file, directory or symlink of that name exists in the working
    directory, whose `group_vars` and `host_vars` Ansible would still read;
    `ssh_ansible_run_background` runs that guard in the foreground too. Any
    other `inventory` keeps the four plugins. The command text changes for these six tools, so
    a whitelist or audit pattern anchored on the old text no longer matches.
    Migration: allow the new text in the pattern.
  - **Breaking (lib API):** `HostConfig` gains the field `ansible:
    Option<AnsibleHostConfig>`. A struct literal of `HostConfig` in code that
    uses the library stops compiling until it adds `ansible: None`. The
    Ansible builders (`build_*`) and `validate_inventory` do not read the new
    field: a library caller that builds commands itself must call the three
    validators under `### Added` first.
  - **Breaking (lib API):** `AnsibleCommandBuilder::build_playbook_command`,
    `build_inventory_command`, `build_adhoc_command` and
    `build_facts_command` keep their signatures and, for an `inventory` that
    holds `,`, emit `ANSIBLE_INVENTORY_ENABLED=host_list` in place of the
    four-plugin list. The recap and background tools use
    `build_playbook_command`. A library caller that compares the command text
    must follow.
  - **Breaking (lib API):** `AnsibleCommandBuilder::validate_extra_vars`
    returns `CommandDenied` for the 14 special variable names above, where it
    accepted them.
- **Breaking: more tools are annotated destructive.** Each item below is one
  breaking change. With `security.require_elicitation_on_destructive: true`
  (the default) they now ask for confirmation before they run: over MCP the
  client must declare the `elicitation` capability, on the CLI a terminal
  prompts and a script without a terminal gets exit 4 unless it passes
  `--yes`, and over HTTP (`serve-http`) they are refused outright.
  Migration: confirm the call, pass `--yes` in scripts, or call them from a
  stdio MCP client that declares `elicitation`. The count of tools annotated
  destructive is now 50 (47 in 7.0.0), and `README.md` states it.
  - `ssh_ansible_recap` and `ssh_ansible_run_background` run a whole
    playbook, as `ssh_ansible_playbook` does, and were annotated as an
    ordinary write.
  - `ssh_git_clone` writes a new directory tree whose content the repository
    chooses, and was annotated as an ordinary write.
- **Breaking: `ssh_git_clone` writes only to a visible, absolute path.** Each
  item below is one breaking change. For a hidden target, use `ssh_exec`,
  under its own policy.
  - A `destination` that is not an absolute path is refused: an empty value,
    a relative path and `~/x` (the tilde is not expanded). Migration: pass the
    full path, for example `/srv/repos/name`.
  - A `destination` with a component that starts with `.` is refused, split on
    `/` and `\`: `.`, `..`, `.ssh`, `.config`, `.git`, `.dotfiles`. The clone
    would create or fill the hidden configuration directories of the SSH
    user. Migration: choose a path without a hidden component. (`\` is not a
    separator for git on Linux, so `/a\.b` is refused though git would
    create `a\.b`.)
  - Without `destination`, a URL whose derived directory name starts with `.`
    is refused (`https://host/r/.cfg`, `host:.x`). The name is the one git
    computes (`git_url_basename` in git's `dir.c`, compared with git 2.56 on
    343 URLs): git drops the scheme, the user information up to the last `@`
    before the first `/`, a trailing `/` and a `/.git`, then the `:port` of a
    URL with no `/`, takes what follows the last `/` or `:`, and removes a
    `.git` suffix. A URL from which git derives no name (empty, `https://`,
    `.git`) is refused too, where git itself stops. The name a git older than
    2.6 derives (without the scheme, user information and port steps) is
    checked as well. Migration: pass a `destination` as above.
  - Without `destination`, a URL that holds a byte `<= 0x20` (a space, a tab,
    a line break or another control character) or `0x7f` is refused: git
    rewrites some of those bytes in the name it derives and the check does
    not model that. Migration: pass a `destination`; with one, the URL is not
    restricted by this rule.
- **Breaking: the git tools refuse a bare repository given as `path`.** Each
  item below is one breaking change.
  - `ssh_git_status`, `ssh_git_log`, `ssh_git_diff`, `ssh_git_pull`,
    `ssh_git_branch` and `ssh_git_checkout` run `git -C PATH -c
    safe.bareRepository=explicit ...`, and `ssh_git_clone` starts git with the
    same option, so git does not discover a bare repository by itself (this
    stops a bare repository placed inside a working tree from being used as
    its git directory, with its configuration and hooks). A `path` that is a
    bare repository fails with git's "cannot use bare repository" error.
    Cloning from a bare repository or a bare remote, and pulling from one,
    are unchanged. The command text also changes, so a whitelist or audit
    pattern anchored on `^git -C 'PATH' status` no longer matches. Migration:
    pass the path of a working tree, or run `git --git-dir=PATH ...` through
    `ssh_exec`, under its own policy; allow the option in the pattern. The
    option exists since git 2.38: an older git ignores it, which is a limit
    of the protection, not a refusal (see `SECURITY.md`).
  - **Breaking (lib API):** `GitCommandBuilder::build_status_command`,
    `build_log_command`, `build_diff_command`, `build_pull_command`,
    `build_clone_command`, `build_branch_command` and
    `build_checkout_command` keep their signatures and emit
    `-c safe.bareRepository=explicit` right after `git -C PATH` (after `git`
    for `build_clone_command`), before the subcommand. They do not validate: a
    library caller must call `GitCommandBuilder::validate_clone_destination`
    first for a clone.

- **Tool descriptions corrected.** The `inventory` argument of the six
  Ansible tools, the `user` of `ssh_ansible_adhoc`, the `working_dir` of the
  three playbook tools and the `destination` of `ssh_git_clone` now state the
  rules above.

### Security

- **The Ansible tools no longer let the caller choose where Ansible connects
  or with which configuration.** The inventory, the ad-hoc remote user and the
  working directory (and so the `ansible.cfg` found there) must be values that
  the operator listed for the control host, and a host list is read by the
  `host_list` plugin alone. The `extra_vars` of the playbook tools no longer
  accept the names of Ansible's special variables. Calls that name none of
  them are unchanged. `SECURITY.md` lists what the lists do not cover: a
  playbook or `ansible.cfg` the caller can write, the bridge `sudo` and
  `sudo_user` parameters, and the AWX tools.
- **`ssh_ansible_recap`, `ssh_ansible_run_background` and `ssh_git_clone` now
  go through the confirmation gate**, like `ssh_ansible_playbook`.
- **`ssh_git_clone` no longer creates or fills hidden directories of the SSH
  user, and the git tools no longer discover a bare repository by
  themselves** (`safe.bareRepository=explicit`, git 2.38 and later). The
  rule reads the text of the path and of the URL; `SECURITY.md` lists the
  locations it does not cover.

## [7.0.0] - 2026-11-07

**7.0.0 is a major release because of its breaking changes, and it fixes the
high-severity security advisory GHSA-gfj2-7f7r-r69w (the database tools
presented the host's stored database credentials to a server chosen by the
caller): upgrading is recommended.** The same rule now holds for the Redis
tools (the host's `REDISCLI_AUTH` or `VALKEYCLI_AUTH`), the webhook tools
(the host's `~/.curlrc`), the compose tools (the host's Git and registry
credentials), `ssh_storage_mount` (Kerberos, credential files, `PASSWD`
variables and TLS certificates of network file systems), `ssh_aws_cli` (the
host's AWS identity, endpoint and files), `ssh_k8s_port_forward`,
`ssh_traefik_introspect` and the Helm tools (`~/.curlrc` and kubeconfig
files), `ssh_git_clone` and `ssh_git_pull` (`http.extraHeader` and the
`GIT_SSL_*` client certificate variables) and the `ssh_ldap_*` tools (the TLS
client certificate). The rule: an argument of the caller must not make a
client on the target host present a credential of that host to a destination
the caller chose, nor read or write the credential files of the host. The
breaking changes are the refusals and command changes that close that
advisory and that rule, and each says what to use instead.

The count is 46 by the bar of 6.0.0 (its notes below give the rule):
something that worked against 6.0.0 now needs a change. 38 are behaviour
changes and 8 are in the library API, all in the `Breaking` bullets of
`### Changed`. Not counted, by the same bar: `-w` on the PostgreSQL clients,
which changes only a call that could not get a password anyway, the
socket-directory password fix, the new `redis_password` argument and the new
public validators (`RedisCommandBuilder::validate_connection` and the ones
listed under `### Added`), which are additive, and the corrected tool
descriptions.

### Added

- **`redis_password` on `ssh_redis_cli`, `ssh_redis_info` and
  `ssh_redis_keys`.** The password of the server named by `redis_host`. It
  goes to that server only, and `redis-cli` reads it from its standard input
  (`--askpass`, which needs `redis-cli` 6.0 or later) instead of taking `-a`
  on its command line. With it, the host's `REDISCLI_AUTH` is not used, for a
  local server too. At most 1024 bytes, not empty, no line break or other
  control character. Like `db_password`, it is part of the command the shell
  runs, so it is readable with `ps` on the target for the duration of the
  call, and it is in the command text of the bridge's audit log and history,
  masked only when the sanitizer recognises it. `redis-cli` connects without
  TLS, so the password crosses the network in clear to a remote server.

- **New public validators in the library.** They hold the checks the tools
  above now make. Their builders do not call them, except
  `kubernetes::validate_port_forward_address`, which
  `build_port_forward_command` calls itself and whose `Err` it returns: a
  library caller must call the others first.
  `DockerCommandBuilder::validate_compose_path(arg, value)`,
  `PodmanCommandBuilder::validate_compose_file(file)`,
  `CloudCommandBuilder::validate_aws_operation(service, subcommand)` and
  `validate_aws_args(args)`,
  `kubernetes::validate_port_forward_address(address)`,
  `GitCommandBuilder::validate_pull_target(remote, branch)` and
  `LdapCommandBuilder::validate_uri(uri)`.

### Changed

- **Breaking: the database tools (`ssh_db_query`, `ssh_db_dump`,
  `ssh_db_restore`) use the host's stored credentials for the local server
  only.** The local server is `localhost`, a loopback address (`127.0.0.0/8`,
  `::1`, and the IPv4-mapped loopback `::ffff:127.0.0.0/104`, i.e.
  `::ffff:127.x.y.z`) or, for PostgreSQL, `/var/run/postgresql` or
  `/run/postgresql`. Each item below is one breaking change:
  - A `db_host` naming another server is refused without a non-empty
    `db_password` (give the password in the call; the credentials stored on the
    host, such as `~/.my.cnf` or `~/.pgpass`, no longer stand in for it).
  - `db_host` must be one host name or IP address: ASCII letters, digits and
    `.`, `-`, `_`, `:`, `%` only, at most 253 bytes (or, for PostgreSQL, one of
    the two socket directories above). Anything else is refused: a comma list,
    `@`, `=`, quotes, spaces, non-ASCII characters, brackets around an IPv6
    address (write `::1`, not `[::1]`) and any other socket directory (put the
    server behind `localhost` or a loopback address instead).
  - An empty `db_host` is refused (omit it for the local server).
  - `db_password` is refused above 1024 bytes.
  - For PostgreSQL, a call to another server is refused with an empty
    `db_user` or `database` (give both: the password file line is matched on
    them).
  - For MySQL and MariaDB, a call to another server reads no option file but
    the one built from the call (so `~/.my.cnf`, `~/.mylogin.cnf` and the
    `/etc` and `MYSQL_HOME` option files, TLS settings included, do not
    apply), ignores `MYSQL_PWD`, and `mysql` runs with `--local-infile=0`
    (`mysqldump` does not accept that option, so it is not passed there; put
    the user and password in the call).
  - For PostgreSQL, a call to another server ignores `PGPASSWORD`,
    `PGSERVICE`, `PGSERVICEFILE`, `PGSYSCONFDIR` and `PGHOSTADDR`, the
    password file is the one built from `db_password`, and the client
    certificate stored on the host (`~/.postgresql/postgresql.crt` or
    `PGSSLCERT`) is not presented (put the user and password in the call).
  - **Breaking (lib API):** `DatabaseCommandBuilder::build_query_command`,
    `build_dump_command` and `build_restore_command` emit the shape above for
    a `db_host` that is not the local server (their signatures are
    unchanged); a caller that passes no password gets a command with no
    option file (MySQL) or an empty password file (PostgreSQL), and
    `validate_connection` refuses that case.
- **Breaking: the Redis tools (`ssh_redis_cli`, `ssh_redis_info`,
  `ssh_redis_keys`) use the host's `REDISCLI_AUTH` for the local server
  only.** The local server is a call with no `redis_host`, `localhost` or a
  loopback address (`127.0.0.0/8`, `::1`, `::ffff:127.x.y.z`). Each item below
  is one breaking change:
  - For any other `redis_host`, the command starts with
    `unset REDISCLI_AUTH VALKEYCLI_AUTH &&` (`VALKEYCLI_AUTH` is read by
    `valkey-cli`, which runs as `redis-cli` on distributions that ship
    Valkey): `redis-cli` sends no password to that server
    unless the call gives one (give `redis_password`; a Redis server without a
    password needs nothing). The call is not refused when it has no password.
    A call to the local server is unchanged.
  - `redis_host` must be one host name or IP address: ASCII letters, digits
    and `.`, `-`, `_`, `:`, `%` only, at most 253 bytes, not starting with
    `-`. Anything else is refused, and so is an empty `redis_host` (omit it for
    the local server). Brackets around an IPv6 address are refused too (write
    `::1`, not `[::1]`).
  - **Breaking (lib API):** `RedisCommandBuilder::build_info_command`,
    `build_cli_command` and `build_keys_command` take a trailing
    `redis_password: Option<&str>` (pass `None` for the former call), and
    emit the `unset` prefix for a `redis_host` that is not the local server.
- **Breaking: `ssh_webhook_send` and `ssh_notify` no longer read
  `~/.curlrc`.** `curl` runs with `-q` as its first argument, so neither
  `~/.curlrc` nor `$CURL_HOME/.curlrc` applies to the URL the caller names (a
  `user`, `header`, `oauth2-bearer` or `netrc` line there used to be sent to
  it). A proxy set in `~/.curlrc` is no longer used: set the `https_proxy`
  environment variable of the SSH user instead, which `curl` still reads.
- **Breaking: the compose tools (`ssh_docker_compose`, `ssh_podman_compose`)
  accept only a local path for `file` and load no remote `include:`.**
  Compose can read its project file from a Git repository, an `oci://`
  reference, a `host:path` form, a `github.com/...` shorthand (on some
  versions) or standard input, and an `include:` of a compose file can name
  a Git or OCI resource. Fetching one of those makes the Git or registry
  client of the host use its own credentials toward a server the caller
  chose. Each item below is one breaking change:
  - A `file` that is a remote reference or standard input (a Git or
    `https://...git` URL, `ssh://`, `git://`, `git@host:path`, `oci://`,
    `host:path`, `user@host/path`, `-`) is refused. Migration: put the file on
    the host first (for example with `ssh_file_write`) and pass its local
    path.
  - A `file` with a character outside `[A-Za-z0-9/._-]` (a space, a quote,
    `~`, `+`, a non-ASCII letter) or starting with `-` is refused. Migration:
    use a path without such characters (rename the file, or add a symlink).
  - A relative `file` with a directory part must start with `./` or `../`:
    `deploy/compose.yml` is refused, because compose may read a value such
    as `github.com/org/repo` as a Git reference (version-dependent).
    Migration: write `./deploy/compose.yml` or an absolute path. A bare file
    name (`prod.yml`) is unchanged.
  - Compose runs with its Git and OCI remote loaders switched off: the
    command starts with `COMPOSE_EXPERIMENTAL_GIT_REMOTE=false
    COMPOSE_EXPERIMENTAL_OCI_REMOTE=false` in front of the compose program
    (after `cd -- DIR &&` for Docker). An `include:` of a Git URL or an
    `oci://` reference, inside a compose file that is already on the host,
    now fails with "remote resource is disabled" instead of being fetched
    with the Git or registry credentials of the host. The command line also
    begins with the assignments, so a whitelist or audit pattern anchored on
    `^podman compose` or on `&& docker compose` no longer matches. Migration:
    fetch the remote file or artifact to the host yourself (for example with
    `ssh_git_clone` or a registry pull) and `include:` the local copy; allow
    the assignments in the pattern, for example
    `^(COMPOSE_EXPERIMENTAL_\w+=false )*podman compose`.
  - **Breaking (lib API):** `DockerCommandBuilder::build_compose_command` and
    `PodmanCommandBuilder::build_compose_command` keep their signatures and
    emit the assignments in front of the compose program. They do not
    validate: a library caller must call
    `DockerCommandBuilder::validate_compose_path` or
    `PodmanCommandBuilder::validate_compose_file` first.
- **Breaking: `ssh_storage_mount` refuses the options that make a network
  file system use a credential of the host.** The rule covers `cifs`/`smb3`,
  `nfs`/`nfs4`, `ceph`, and a mount with no type (or `auto`) whose device is
  `//server/share` or `host:path`; for that last case the option
  lists of the first three items below all apply, because `mount` picks the
  type. The refused option names are compared without regard to case or
  surrounding spaces. Credentials given in the call (`username=`,
  `password=`, `user=`, `pass=`, `domain=`, `name=`, `sec=ntlmssp`,
  `sec=none`, `guest`, `xprtsec=tls`, and `secret=` for `ceph`) and local
  devices are unchanged. Each item below is one breaking change:
  - On `cifs`/`smb3`: `credentials`, `cred`, `cruid`, `multiuser`,
    `upcall_target`, and `sec=` with a flavor starting `krb5`, `lkey` or
    `spkm3` are refused. Migration: pass `username=`, `password=` (and
    `domain=`) in the call, or mount from an `/etc/fstab` entry.
  - On `nfs`/`nfs4`: `sec=` with a flavor starting `krb5`, `lkey` or `spkm3`
    (alone or in a `:` list) and `xprtsec=mtls` are refused. Migration: use
    `sec=sys` or `xprtsec=tls`, or mount from an `/etc/fstab` entry.
  - On `ceph`: `secretfile`, `conf` and `key` are refused. Migration: pass
    `secret=`, or mount from an `/etc/fstab` entry.
  - On `ceph` (an explicit `fs_type` that lists it): `options` must contain
    exactly one `secret=` whose value is a CephX key, 1 to 40 characters of
    `A-Z`, `a-z`, `0-9`, `+`, `/` and `=`, written exactly so (`Secret=`, or
    `secret=` after a space, does not count), and a call with no `options` is
    refused. Without it, or with a value `mount.ceph` does not keep (a longer
    one, `<hidden>`), `mount.ceph` takes the key of the client name from a
    keyring of the host. Migration: pass `secret=<key>`, or mount from an
    `/etc/fstab` entry.
  - `fs_type` `none` is refused for a device of a network form (`//`, `:` or
    `@`), and a device with `@` (the `ceph` `name@fsid.fs=/path` form) is
    refused when no type is fixed (absent or `auto`): `mount` reads `none` as
    a pattern, and an untyped device of that form as a device to try with
    every type listed in `/etc/filesystems`, which may include a network
    type. Migration: give the type (`cifs`, `nfs`, `ceph`...). `none` stays
    accepted for a local device, and for any device of a bind or move mount
    (`bind`, `rbind` or `move` in `options`), which runs no helper.
  - On any network file system (the types above and an autodetected
    `//server/share` or `host:path` device): a `"` or `'` anywhere in
    `options` is refused, because the mount helpers do not read a quoted key
    or value as written, so a check of the keys could not see what they see.
    Migration: write the options without quotes.
  - On `cifs`/`smb3`, and on a `//server/share` device with no type (or
    `auto`): the command starts with
    `unset PASSWD PASSWD_FD PASSWD_FILE PASSWD2 PASSWD2_FD PASSWD2_FILE USER &&`,
    because `mount.cifs` reads the `PASSWD` variables before `-o` and prefers
    them over the `password=` of the call, and without `username=` takes the
    whole of `USER` as the user name (which can carry `user%password`), so a
    credential of the host would go to the server the caller chose. Without
    `USER`, `mount.cifs` uses the login name of its uid. A password or user
    name supplied this way to a caller-named server no longer applies, and a
    whitelist or audit pattern anchored on `^mount` no longer matches.
    Migration: pass `username=` and `password=` in the call; allow the prefix
    in the pattern.
  - **Breaking (lib API):** `StorageCommandBuilder::build_mount_command`
    keeps its signature, now returns `Err(CommandDenied)` in the cases above,
    and starts its output with the `unset` prefix for `cifs`/`smb3` and a
    `//server/share` device.
- **Breaking: `ssh_aws_cli` runs the AWS CLI with the identity and endpoint
  configured on the host, and accepts only a fixed set of options and
  `s3://` locations.** `args` is split into words and each word is quoted on
  its own. The AWS CLI reads any unambiguous prefix of a global option, so an
  option must be one of a fixed list of resource selectors and paging
  options, matched exactly. The CLI may also
  read an allowed name as a longer option of the same operation; none of
  those chooses the endpoint, the profile, the signing or a file (checked
  against awscli 1.46.3). Each item below is one breaking change:
  - Any option not on the list is refused, abbreviations included (`--reg`
    for `--region`), and so is every global option that chooses the
    endpoint, the profile, the CA bundle, certificate checks, request
    signing, input files or logging (`--endpoint-url`, `--profile`,
    `--ca-bundle`, `--no-verify-ssl`, `--no-sign-request`, `--debug`,
    `--v2-debug`, `--cli-*`, `--output`, `--color`, `--version`,
    `--generate-cli-skeleton`). Migration: write the option in full from the
    list (a call refused for an option other than `--output` prints it); set
    endpoint, profile and CA on the host (`AWS_ENDPOINT_URL`, `AWS_PROFILE`,
    `~/.aws/config`), or use `ssh_exec` for options outside the list.
  - `args` is split into words: whitespace separates them, quotes group, a
    backslash is a plain character, and an unterminated quote is refused.
    Before, the whole string was one word, so a string with several options
    never worked. Migration: quote a value that holds spaces, for example
    `--query "Reservations[?State.Name=='running']"`.
  - A parameter value that starts with `file://`, `fileb://`, `http://` or
    `https://` is refused (the AWS CLI would load it from a file or a URL).
    Migration: pass the value itself; to read a file, transfer it and use
    `ssh_exec`.
  - A word of `args` that is not an option, the value of one or an `s3://`
    location is refused, so the tool reads and writes no file of the host.
    A word after a flag (`--recursive`, `--dry-run`, `--no-dry-run`,
    `--no-paginate`, `--human-readable`, `--summarize`) or after
    `--name=value` is a positional word. The prefix is matched in lower case,
    as the CLI does, and an `s3://` location must not have a `.` or `..`
    segment. This covers a host path in `s3 cp`, `s3 mv` and `s3 sync`, and
    any other positional word (`s3 ls mybucket`, `logs tail GROUP`).
    Migration: transfer files to or from the host with `ssh_exec`; write
    `s3://mybucket`, and name a key without `.` or `..` segments; for logs
    use `logs filter-log-events --log-group-name GROUP`.
  - The operations that write an output file of the host are refused:
    `s3api get-object`, `s3api get-object-torrent`, `lambda invoke`,
    `cloudfront get-function`, `iotwireless get-position-estimate` and
    `eks update-kubeconfig` (it writes the kubeconfig of the host).
    Migration: run them in an operator session on the host (`ssh_exec`,
    under its own policy), or copy between buckets with
    `s3 cp s3://... s3://...`.
  - A `--region` value that is not a region name (`[a-z0-9-]{2,32}`) is
    refused. Migration: pass the region name.
  - The services `configure`, `sso`, `sso-oidc`, `login`, `logout` and
    `history` are refused. Migration: configure the AWS identity on the host;
    use `ssh_exec`, under its own policy, if you must run them.
  - The operations that print or issue a credential or a bearer token are
    refused: `sts` `get-session-token`, `get-federation-token` and the
    `assume-role` family, `ecr` and `ecr-public` login and authorization
    tokens, `codeartifact` authorization tokens and login, `iam`
    `create-access-key` and the login-profile, service-specific credential
    and virtual MFA operations, `s3 presign`, `ec2` `get-password-data` and
    `create-key-pair`, `ec2-instance-connect`, the `lightsail` key pair,
    access-details and master-password operations, `acm`
    `export-certificate`, `apigateway` `get-api-key` and `get-api-keys` (the
    CLI reads the allowed `--include` as `--include-value(s)` there and prints
    the key values), the `quicksight` embed URLs, `emr` `ssh`, `socks`,
    `put` and `get`, `cloudfront sign`, and any subcommand whose name holds
    `access-token`, `auth-token`, `authorization-token`, `credentials`,
    `federation-token`, `get-token`, `login-password`, `open-id-token`,
    `presign` or `session-token` (such as `eks get-token`).
    `sts get-caller-identity`, `iam get-credential-report`,
    `iam list-access-keys` and `eks describe-cluster` stay available.
    Migration: run the refused ones in an operator session on the host
    (`ssh_exec`, under its own policy).
  - **Breaking (lib API):** `CloudCommandBuilder::build_aws_cli_command`
    keeps its signature and now emits one quoted word per word of `args`; it
    does not validate, so a library caller must call
    `CloudCommandBuilder::validate_aws_operation` and `validate_aws_args`
    first.
- **Breaking: the Kubernetes and Helm tools no longer aim a client of the host
  at a destination of the caller's choosing while it uses the host's
  credential files.** Each item below is one breaking change:
  - The `address` of `ssh_k8s_port_forward` must be `localhost` (lower case
    only: `kubectl` refuses `LOCALHOST`), `127.0.0.1`, `::1` (or another
    loopback address) or a comma-separated list of those. Any other value,
    `0.0.0.0` and the empty string included, is refused. Migration: omit
    `address` (`kubectl` then binds `localhost`), or use `localhost` in lower
    case or a loopback address; to expose a port beyond the host, run
    `kubectl port-forward --address ...` through `ssh_exec`.
  - The probe of `ssh_k8s_port_forward` and the request of
    `ssh_traefik_introspect` run `curl -q`, so the host's `~/.curlrc` is not
    read (a proxy, headers or credentials set there no longer apply).
    Migration: if the probe relied on a `.curlrc` setting, run `curl`
    yourself through `ssh_exec`.
  - A Helm `kubeconfig` (all ten `ssh_helm_*` tools) is accepted only from the
    system directories (`/etc/rancher/k3s/`, `/etc/rancher/rke2/`,
    `/etc/kubernetes/`, `/var/snap/microk8s/current/credentials/`,
    `/var/lib/k0s/pki/`) or as exactly `/root/.kube/config`,
    `~/.kube/config` or `$HOME/.kube/config`. Any other file under a `.kube`
    directory (for example `~/.kube/prod.yaml`) is refused. Migration: omit
    `kubeconfig` (the client reads `~/.kube/config` by default), or point it
    at a root-owned copy under one of the system directories.
  - **Breaking (lib API):** the signatures of `build_port_forward_command`,
    `build_traefik_introspect_command`, `validate_kubeconfig`,
    `validate_kubeconfig_opt` and `kubeconfig_env_prefix` are unchanged. The
    first now returns `Err` for an `address` that is not loopback, both
    builders emit `curl -q`, and the last three accept fewer values.
- **Breaking: `ssh_git_pull` takes only the name of a remote, and the git
  tools no longer send an unscoped `http.extraHeader` or the
  `GIT_SSL_*` client certificate of the environment.** Each item below is
  one breaking change:
  - `remote` must be the name of a remote configured in the repository:
    ASCII letters, digits, `.`, `-` and `_`, not starting with `.` or `-`. A
    URL, a path or a name with a `/` (for example `team/fork`) is refused.
    Migration: configure the remote in the repository and pass its name, or
    use `ssh_git_clone` for a URL.
  - `branch` without `remote` is refused, because git reads the first
    positional argument as the repository; it only worked when a remote had
    the branch's name. Migration: pass `remote` too (for example `origin`).
  - `ssh_git_clone` and `ssh_git_pull` start git with
    `-c http.extraHeader=`, so a header that the host's git configuration
    applies to every server (`~/.gitconfig`, `/etc/gitconfig`) is not sent.
    Migration: scope it to the server, as
    `[http "https://git.example.org/"] extraHeader = ...`; a credential
    helper keyed by host or a `~/.netrc` `machine` entry also works.
  - `ssh_git_clone` and `ssh_git_pull` start with
    `unset GIT_SSL_CERT GIT_SSL_KEY GIT_SSL_CERT_PASSWORD_PROTECTED &&`, so
    a client certificate that the environment of the SSH user supplies is not
    presented to the server the caller names (an unscoped `http.sslCert` or
    `http.sslKey` in the git configuration still is, see `SECURITY.md`). A
    whitelist or audit pattern anchored on `^git` no longer matches.
    Migration: give the certificate in a git configuration scoped to the
    server (`http.<url>.sslCert`, `http.<url>.sslKey`); allow the prefix in
    the pattern.
  - **Breaking (lib API):** `GitCommandBuilder::build_pull_command` and
    `build_clone_command` keep their signatures and emit the `unset` prefix
    and the `-c http.extraHeader=` option; `build_pull_command` also puts
    `--` before the remote and branch and ignores `branch` when `remote` is
    `None`. They do not validate: a library caller must call
    `GitCommandBuilder::validate_pull_target` first.
- **Breaking: the LDAP tools (`ssh_ldap_search`, `ssh_ldap_add`,
  `ssh_ldap_modify`, `ssh_ldap_user_info`, `ssh_ldap_group_members`) present
  the TLS client certificate of the host to a server of the host only.** They
  bind with `-x` (a simple anonymous bind: no bind DN, no password, no SASL),
  so the one credential that could go out is the certificate named by
  `TLS_CERT` and `TLS_KEY` in a user `ldaprc`, or by `LDAPTLS_CERT` and
  `LDAPTLS_KEY`. The local server is an `ldapi://` socket, or `ldap://` or
  `ldaps://` with `localhost` or a loopback address. Each item below is one
  breaking change:
  - `uri` must be one `ldap://`, `ldaps://` or `ldapi://` URI of the form
    `scheme://host[:port]`. A list (space or comma separated), user
    information, a path, a query, extensions and an empty host (`ldap:///`)
    are refused, and so are an `ldapi://` socket path that is not %-escaped,
    an IPv6 address without brackets and a `uri` over 255 bytes. Migration:
    pass one `scheme://host[:port]`, one call per server; write an IPv6
    address in brackets (`ldap://[::1]`, not `ldap://::1`) and an `ldapi`
    socket path %-escaped (`ldapi://%2Fvar%2Frun%2Fslapd%2Fldapi`, not
    `ldapi:///var/run/slapd/ldapi`); omit `uri` to use the server of the
    host's `ldap.conf`.
  - For a `uri` that is not local, the command starts with
    `LDAPTLS_CERT= LDAPTLS_KEY=`, so no client certificate is presented;
    `TLS_CACERT` and `TLS_REQCERT` still apply. A remote `ldaps://` server
    that requires a client certificate no longer authenticates the tool.
    Migration: use a server that does not require one, or omit `uri` (the
    server and certificate then come from the host's own `ldap.conf`).
  - **Breaking (lib API):** the builders of `LdapCommandBuilder` keep their
    signatures; for a `uri` that is not local they emit the
    `LDAPTLS_CERT= LDAPTLS_KEY=` prefix, and a `uri` that does not parse is
    treated as not local. They do not validate: a library caller must call
    `LdapCommandBuilder::validate_uri` first.
- **PostgreSQL: `psql` and `pg_dump` always run with `-w`** (never prompt for
  a password), local calls included. A call that needs a password and has
  none fails at once instead of prompting: with no terminal, `psql` read the
  answer from standard input, which for `ssh_db_restore` is the input file.

- **Tool descriptions corrected.** The five `ssh_ldap_*` tools said they
  authenticate with the host's `ldap.conf` or SASL (EXTERNAL, GSSAPI). They
  always did a simple anonymous bind (`-x`); the text now says so. The
  `kubeconfig` argument of the ten `ssh_helm_*` tools now lists
  `/var/lib/k0s/pki/`, which the validator already accepted.

### Fixed

- **The nightly fuzz job passes again on 6.0.0.** The first nightly run after
  the release crashed three targets. Each crash came from a stale oracle; none
  came from product code.
  - `fuzz_ansible_validation` (#277) asserted that a playbook path without
    `..` must be accepted, but 6.0.0 refuses a leading `-`. The failing input
    was `-rf/otsh$()chmo`.
  - `fuzz_ansible_command_builder` (#276) asserted that the ad-hoc command
    starts with the word `ansible`. Given a vault password file, the command now
    starts with the fail-closed file guard instead. The target failed on the
    empty input, so it had tested nothing since 6.0.0.
  - `fuzz_process_command_builder` (#222, 19 recurrences since 2026-10-03)
    searched the whole line for `head -n 0`. The fuzzer had written that text
    inside a user name, which the builder had quoted correctly. The target
    now reads the count from the builder's own trailing `head -n N`.

  The two Ansible targets now assert the 6.0.0 rules in the safe direction.
  Whatever a validator accepts satisfies the rule. Whatever the builder emits
  carries one fail-closed guard per vault source, in order. Their fixed
  known-good cases are now unit tests in `ansible.rs`, which run in
  `make ci` instead of nightly. The vault-guard reader moved to
  `fuzz/src/lib.rs`, with its own unit tests.
- **An audit of every fuzz target whose code changed in 6.0.0 found two more
  stale oracles**, before the fuzzer did:
  - `fuzz_db_command_builder` asserted that `MYSQL_PWD` and `PGPASSWORD`
    never appear in a command that echoes its input. An input spelling either
    token proves it false. The target now also pins `--binary-mode` and
    checks each field on its own.
  - The write branch of `fuzz_vault_command_builder` could never run once
    `build_write_command` started validating its entries. The target now also
    checks the `--` separator and the JSON heredoc body.
- **A PostgreSQL call with `db_host` set to `/var/run/postgresql` or
  `/run/postgresql` and a `db_password` now uses that password.** libpq looks
  up its own default socket directory as `localhost` in the password file, so
  the line the tool wrote under the directory name never matched there. The
  line now has `*` as its host field.

### Security

- **The database tools no longer present a password or PostgreSQL client
  certificate stored on the host to a server named by the caller**
  (`db_host`).
- **The Redis tools no longer present the host's `REDISCLI_AUTH` or
  `VALKEYCLI_AUTH` to a server named by the caller** (`redis_host`), and **the
  webhook tools (`ssh_webhook_send`, `ssh_notify`) no longer apply the host's
  `~/.curlrc` (credentials, headers, `netrc`) to a URL named by the caller.**
- **The compose tools no longer fetch their project file, or an `include:`
  of a compose file, from a remote source.** `file` is a local path and the
  Git and OCI loaders of compose are off, so the Git or registry client of
  the host is not used with its own credentials toward a server named by the
  caller.
- **`ssh_storage_mount` no longer lets the caller select a credential source
  of the host for a network file system** (credential files, Kerberos, the
  `PASSWD` variables of `mount.cifs`, a TLS client certificate, a Ceph key
  file, configuration or keyring). Credentials in the call are used.
- **`ssh_aws_cli` no longer lets the caller choose the endpoint, profile or
  certificate checks of the AWS CLI, load a parameter from a file or URL,
  read or write a file of the host, or run an operation that prints or issues
  a credential.** It runs with the identity and endpoint configured on the
  host.
- **`ssh_k8s_port_forward` binds loopback addresses only, its probe and
  `ssh_traefik_introspect` no longer read the host's `~/.curlrc`, and the
  Helm tools read a `kubeconfig` only from the system directories or the
  standard `config` file of a home directory.**
- **`ssh_git_clone` and `ssh_git_pull` no longer send a header that the
  host's git configuration applies to every server, nor the client
  certificate of the `GIT_SSL_*` variables, and `ssh_git_pull` takes only the
  name of a configured remote, never a URL or a path.**
- **The `ssh_ldap_*` tools no longer present the host's TLS client
  certificate to a server that is not on the host, and accept one
  `scheme://host[:port]` as `uri`.**

## [6.0.0] - 2026-11-05

**6.0.0 is a major release because of its breaking changes, and it fixes the
critical security advisory GHSA-vcgr-hw4v-9r68 (command and option injection
through tool arguments): upgrading is recommended.** Most of the breaking
changes are the refusals that close that advisory, and each says what to
use instead.

The count is 66 by this bar: something that worked against 5.0.1 (a host
entry or config file, a tool call with its arguments, a whitelist entry, the
commands a tool sends, or a crate calling the library) now needs a change.
63 are behaviour or configuration changes and 3 are in the library API.

To recount: this release marks breaking changes with `Breaking` in bold,
inside `### Changed`, `### Fixed` and `### Security` (5.0.0 used a
`### BREAKING` section). Each item of a list under a bullet marked
`Breaking` is one breaking change, and that bullet is then not counted
itself; a `Breaking` bullet without such a list is one. So the count is the
number of those list items as written: one rule that covers several tools
is one item, and a rule on two different arguments is one item for each. Not
counted, by the same bar: the dependency bumps (the dependency requirements
in `Cargo.toml` are unchanged and no public type comes from them); the 51 new
public library functions, which are additive; refusals of attacks with no
legitimate use (a line break in a crontab entry, a quote that turns a file
argument into a UNC path, a `;` in `become_user`, other spellings of a
protected namespace); the fail-closed deletion fixes
(`ssh_k8s_localpath_gc`, `ssh_cron_remove`); the `working_dir` fix, which
changes only a command whose `cd` fails; and fixes to tools that did not
work (`ssh_vault_write`, the Kubernetes tools with an auto-detected
kubectl). `cargo semver-checks` against v5.0.1 reports two of the three
library items: the removed function, and the four `VaultCommandBuilder`
methods that lost a parameter. It cannot see the third, four builders that
now return `Result<String>` instead of `String`.

### Changed

- **Dependencies: the five open Dependabot updates in one change.** Crates:
  `uuid` 1.29.0, `notify` 8.2.1, `similar` 3.2.1, `aws-sdk-ssm` 1.131.0 and
  `aws-smithy-schema` 1.1.0. In `notify`, the macOS FSEvents backend moves
  from `fsevent-sys` to `objc2-core-services`, and on Linux an
  `inotify_rm_watch` error while unwatching a deleted path is logged instead
  of returned. Workflow steps: `astral-sh/setup-uv` 10.3.3,
  `DavidAnson/markdownlint-cli2-action` 25.0.0 (markdownlint 0.42),
  `SonarSource/sonarqube-scan-action` 8.4.0 and `taiki-e/install-action`
  2.88.1. The `cargo vet` exemptions follow, and those of the crates that left
  the lockfile (`fsevent-sys`, `windows-sys` 0.60, `windows-targets` 0.53 and
  its eight `windows_*` 0.53 targets) are gone.
- **Dependencies: `aws-sdk-ssm` 1.133.0** (`ssm` feature), instead of the
  1.132.0 Dependabot proposed. It brings `aws-smithy-runtime` 1.16.2,
  `aws-smithy-types` 1.9.1, `aws-smithy-schema` 1.1.2 and the other
  `aws-smithy-*` patch releases. The aws-sdk-rust releases of 2026-10-29 and
  2026-10-30 list no change for SSM and nothing breaking. The `cargo vet`
  exemptions follow.
- **Breaking for long commands: WinRM commands carry about 360 more
  characters.** The UTF-8 switch and the
  exit-code line go with every command that is neither a preamble nor named
  blocks. winrm-rs passes the script to `powershell.exe -EncodedCommand`,
  UTF-16 then base64, on a command line WinRS caps at 8191 characters: the
  longest command that fits is about 360 characters shorter than in 5.0.1
  (some 2 600 instead of 3 000 ASCII characters). A command in between now
  fails: split it, or put the script in a file on the host and run that.
- **Breaking for some configurations: a tool is refused on a host whose
  commands run in another shell than the one it quotes for.** See Security.
  Each item below is one breaking change:
  - The Windows tools need `shell: powershell` on a Windows host over SSH
    (set it on the host entry).
  - The tools without an OS restriction, `ssh_tail` and `ssh_disk_usage` are
    refused on Windows hosts and on any host whose shell is not POSIX
    (WinRM, PSRP, `shell: powershell` or `cmd`), except `ssh_fleet_diff` and
    `ssh_canary_exec` without `health_check`, which send the command as
    written. On those hosts use the Windows tools, or `ssh_exec` with a
    PowerShell command.
  - An explicit `shell` on a WinRM or PSRP host, or on an SSM host with a
    standard document, is ignored: the protocol decides, and the loader
    warns (remove `shell` from such a host entry).
  - The AWX tools refuse an `awx.ssh_host` that is not a POSIX Linux host:
    point `awx.ssh_host` at a Linux host reached over SSH.
  - Telnet and serial refuse commands holding a control character: send
    telnet and serial commands one line at a time, with no control
    character.
- **Breaking: the injection fixes refuse values that used to pass.** See
  Security for why. Each item below is one breaking change:
  - A value starting with `-` in a name argument (Kubernetes, Helm,
    container, user, group, Git ref or remote, VM id, database, jail, chain,
    playbook, pattern) is refused (name the object without the dash, and
    write a path as `./name`).
  - `kubectl_bin`, `helm_bin`, `docker_bin`, `compose_bin` and `crictl_bin`
    must name their program (a version suffix such as `kubectl-1.31` or
    `helm3` is fine, a plugin such as `kubectl-ns` is not), bare or in
    `/usr/bin`, `/bin`, `/usr/local/bin`, `/usr/sbin`, `/sbin`,
    `/usr/local/sbin`, `/opt/bin`, `/snap/bin` or `/var/lib/rancher/rke2/bin`
    (and the Docker CLI plugin directories `/usr/libexec/docker/cli-plugins`,
    `/usr/lib/docker/cli-plugins` and `/usr/local/lib/docker/cli-plugins` for
    `compose_bin`, which still takes `docker compose` and `podman compose`);
    a `k3s_bin` that does not name `k3s` the same way is refused (point each
    argument at the real program, or leave it out).
  - `pkg_manager` must be `apt`, `apt-get`, `dnf`, `yum`, `apk`, `zypper` or
    `pacman`, bare or in `/usr/bin`, `/bin`, `/usr/sbin` or `/sbin` (no
    version suffix); any other value is ignored and auto-detection runs
    instead (set it to one of these, or leave it empty).
  - A Helm `kubeconfig` must be under `/etc/rancher/k3s/`,
    `/etc/rancher/rke2/`, `/etc/kubernetes/`,
    `/var/snap/microk8s/current/credentials/`, `/var/lib/k0s/pki/`,
    `/root/.kube/`, `~/.kube/` or `$HOME/.kube/`, then a file path of
    letters, digits, `/`, `.`, `_` and `-` without `..` (name your own home
    `~/`, not `/home/…`).
  - `ssh_nginx_test` and `ssh_nginx_reload` accept only `nginx`, `apache2`,
    `httpd` or `openresty` as `server` (use one of these four names; for
    another server, use `ssh_exec`).
  - The k3s scripts (`script_path` of `ssh_k3s_killall` and
    `ssh_k3s_uninstall`) must be in `/usr/local/bin`, `/usr/local/sbin` or
    `/opt/bin` (move the script there).
  - `ssh_session_exec` with `sudo: true` uses `sudo -n`, so it needs
    `NOPASSWD` (use `ssh_exec` with `sudo` on a host that needs the
    password).
  - `ssh_vault_write` no longer takes `sudo` (elevation would put the
    secrets in the argv of `sudo`: let the SSH user run `vault`).
  - The Vault tools no longer take `vault_addr`: the host's own
    `VAULT_ADDR` applies (set it on the host).
  - The container and pod `exec` tools, `ssh_pty_exec` and `ssh_cron_add`
    need a whitelist match in strict and standard modes (add the patterns to
    `security.whitelist`); so do `ssh_ansible_adhoc` and
    `ssh_awx_adhoc_launch`, with every module but an argument-less `ping`: a
    command module's `args`, any other module as `ansible-module MODULE ARGS`.
  - `ssh_awx_adhoc_launch` is annotated destructive (approve it as a
    destructive tool; pass `--yes` in scripts).
  - The AWX `limit` refuses Jinja and a leading `-` (move the templating
    into the inventory, drop the dash).
  - `ssh_docker_exec` is judged with its `workdir` as `cd -- DIR && …` (add
    a whitelist pattern that matches that line).
  - `ssh_k8s_exec` `argv` is judged as the shell line that passes the same
    words (an element holding a quote or a space is quoted; add a whitelist
    pattern that matches that line).
  - `ssh_cron_add` writes `%` escaped, so cron runs the command as written
    (a `%` that cron read as a line break or as standard input is now
    literal: move that into a script).
  - `ssh_cron_add` refuses a schedule field starting with `-` (write the
    schedule field without a leading dash).
  - `ssh_canary_exec` and `ssh_fleet_diff` refuse `sudo` on a host whose
    shell is not POSIX (drop `sudo`, or elevate inside a command written for
    that shell).
  - `ssh_podman_exec` runs its command through `sh -c` in the container, as
    `ssh_docker_exec` does (write the command as a shell line, as for
    `ssh_docker_exec`).
  - `ssh_docker_exec`, `ssh_podman_exec`, `ssh_crictl_exec` and
    `ssh_k8s_exec` refuse a command starting with `-`, which `sh -c` read as
    its own options (start with a program name or an absolute path).
  - Each `env` entry of `ssh_docker_exec` must be `NAME=VALUE` with a name
    that does not change what runs (`PATH`, `IFS`, `ENV`, `BASH_ENV`,
    `LD_*`, `PYTHONPATH`, `NODE_OPTIONS`, `PERL5OPT`, `TAR_OPTIONS`,
    `LESSOPEN`, … and zsh's `path`, `fpath`, `cdpath` are refused: set those
    on the host or inside the command).
  - Each `variables` key of `ssh_file_template` must be an identifier
    (`[A-Za-z_][A-Za-z0-9_]*`) and not one of those names (rename the
    variable in the template).
  - Where a whitelist applies, `ssh_docker_exec` is judged as the line
    `NAME=VALUE … COMMAND`, so an entry needs its own whitelist match (add a
    whitelist pattern that matches that line).
  - `ssh_ansible_events` takes `event_filter` as event names joined by `|`,
    not a regex (write `runner_on_failed|playbook_on_stats`, with no regex
    syntax).
  - `ssh_cron_remove` matches its pattern literally, not as a regex (pass
    the exact text of the entry instead of a regex).
  - `ssh_podman_compose` takes a known subcommand (not `exec`, `run` or
    `cp`) followed by its listed flags and service names only, refuses
    quotes and backslashes and is annotated destructive (use a listed
    subcommand; use `ssh_exec` for `exec`, `run` and `cp`).
  - `ssh_net_connections` takes one of the full `ss` state names only
    (`established`, `time-wait`, `listening`, …, in any case; the
    abbreviations `ESTAB`, `LISTEN` and `UNCONN` are refused: pass the full
    name, e.g. `established`).
  - The timer tools take letters, digits and `-_.@:\` only (the `\` and `:`
    of `systemd-escape` included; name the timer with those characters).
  - `kubectl -o` takes `json`, `yaml`, `wide`, `name` or a `custom-columns=`,
    `jsonpath=`, `jsonpath-as-json=`, `go-template=` or `template=` form only
    (the `*-file` forms are refused: give the template inline).
  - `ssh_ansible_facts` takes `filter` as a fact-name glob only (no Jinja;
    pass a name such as `ansible_*`).
  - `ssh_storage_mount` takes `fs_type` from a fixed list of file system
    types (ext2-4, xfs, btrfs, zfs, vfat, exfat, ntfs, nfs, nfs4, cifs,
    tmpfs, overlay, iso9660, squashfs, …; any other type, every `fuse*` type
    and `glusterfs` are refused: mount a FUSE file system on the host).
  - `ssh_storage_mount` refuses a `#` in the device when `fs_type` is
    absent, `auto` or `none` (give a type from the list, or a device
    without `#`).
  - `ssh_terraform_plan` writes `out` only as a plain file name in the
    Terraform directory (give a bare name such as `plan.out`).
  - The backup tools refuse an archive name with a `:` before its first `/`
    (tar reads it as `host:path`: write `./name:x`).
  - `ssh_win_event_export` writes only to an absolute drive-letter path
    (give one such as `C:\exports\x.evtx`).
  - MySQL queries run with `mysql --binary-mode`, which turns the client's
    own commands off (and its `\r\n` translation); a MySQL query with a
    backslash outside a string or comment (`\G` included), or with any
    backslash when it also holds a backtick or several statements, with a
    statement starting with a client command word (`system`, `source`, `tee`,
    `pager`, `edit`, `delimiter`, `connect`, …), and any query with a `/*!`
    or `/*M!` comment, are refused (write plain SQL, ending the statement
    with `;`).
  - A psql query starting with a backslash is refused (write the SQL the
    meta-command stands for).
  - `ssh_db_restore` runs `mysql --binary-mode` too (restore a dump that
    needs `DELIMITER` or `source` with the `mysql` client on the host).
  - A PostgreSQL database name with `=` or a `postgres://` or
    `postgresql://` prefix is refused (give the plain name; the host and the
    user have their own arguments).
  - `db_host`, `db_user`, `database` and `db_password` holding a line feed,
    a carriage return or a NUL are refused (pass the value on one line, with
    no control character).
  - LDIF with an `include:` or `control:` line, or a carriage return outside
    a CRLF line end, is refused (inline the values, end lines with a line
    feed).
  - `extra_vars` keys must be identifiers (`app-name` is refused: write
    `app_name`).
  - `extra_vars` keys starting with `ansible_` (`ansible_user`,
    `ansible_port`, `ansible_python_interpreter`, which can run local
    commands) are refused and belong in the inventory or `host_vars`.
  - `extra_vars` values and ad-hoc `args` (and AWX `module_args`) holding
    `{{`, `{%` or `{#` are refused, as they are in host patterns, `limit`,
    `tags`, `skip_tags`, `inventory` and module names (put a templated value
    in the playbook, the inventory or `host_vars`).
  - `become_user` and the ad-hoc `user` must be plain user names
    (`[A-Za-z_][A-Za-z0-9_.@-]*`, with an optional `DOMAIN\` prefix and a
    trailing `$`; pass the plain name).
  - Ad-hoc `args` (and AWX `module_args`) in Ansible's JSON form (`{…}`:
    use `key=value` words), holding a hex or named escape Ansible decodes
    (`\u0041`, `\x41`, `\N{…}`), an escaped `=`, or a backslash when a word
    may start with `=` are refused (write the characters themselves).
  - For the command modules, ad-hoc `args` holding a word starting with
    `executable=`, `chdir=` or `stdin=` are refused (run such a call from a
    playbook, or with `ssh_exec`).
  - A caller `inventory` is read with the inventory plugins `host_list`,
    `yaml`, `ini` and `toml` only (`ANSIBLE_INVENTORY_ENABLED`): a script or
    plugin-configuration inventory belongs in `ansible.cfg`.
  - A caller `vault_password_file` or `vault_id` file must be a regular file
    without execute permission, or the tool stops before Ansible starts,
    with the command's exit status 2 and a message on stderr
    (`bridge-mcp tool` itself exits 6): a vault script belongs in
    `ansible.cfg`.
  - The path of a caller `vault_password_file` or `vault_id` file may not
    hold `$`, `..` or a `~user` prefix (Ansible expands those, the check
    would not: give a literal absolute path).
  - The registry tools take paths under a hive only (`HKLM:`, `HKCU:`, …:
    write `HKLM:\SOFTWARE\…`).
  - `ssh_webhook_send` refuses a payload starting with `@`, which curl read
    as a file name (put a word before it: `hello @here`).
  - `working_dir` adds a line break to the command, so telnet and serial
    hosts refuse it (write the `cd` in the command instead).
  - `ssh_fleet_diff` is annotated mutating, not read-only: it runs any
    command, and is no longer replayed after a timeout (approve it as a
    mutating tool, and retry after a timeout yourself).
- **A refusal raised while a tool builds its command is audited**
  (`command_denied`), like one from argument validation: a builder that
  refuses a path, a `kubeconfig` or a dashed command left no trace.
- **Breaking for clients that declare roots: seven more file tools are scoped
  to them.** `ssh_file_chmod`, `ssh_file_chown`, `ssh_file_diff`,
  `ssh_file_patch`, `ssh_file_read`, `ssh_file_stat` and `ssh_file_template`
  now ask the client for its roots (`roots/list`) and refuse a path outside
  them, as `ssh_file_write` and `ssh_find` do. They were missing from the
  list, so the check ran against no roots and let every path through. Add
  the directories you use to the client's roots (a root of `/` allows every
  path). A client that declares no roots is unaffected.
- **Breaking (lib API):** three changes for a crate that calls the library.
  Each item below is one breaking change:
  - `domain::privilege::elevate_with_password_via_pipe` is removed, because
    sessions no longer type the password into the shell: use `elevate`
    (`sudo -n`, needs `NOPASSWD`), or `elevate_with_password`, which returns
    the password in `Elevated::stdin` for `exec_with_stdin`.
  - The four `VaultCommandBuilder` methods `build_status_command`,
    `build_read_command`, `build_list_command` and `build_write_command`
    lose their `vault_addr` parameter: drop the argument and set
    `VAULT_ADDR` on the host.
  - Four builders that could not fail now return `Result<String>`:
    `CronCommandBuilder::build_remove_command`,
    `FileOpsCommandBuilder::build_chmod_command` and `build_chown_command`,
    and `StorageCommandBuilder::build_mount_command`: handle the `Result` at
    each call site (`?` or `match`).

### Fixed

- **WinRM and PSRP hosts default to `shell: powershell`.** Both protocols run
  the command text in PowerShell, but a host without `shell` got the default of
  its `os_type`, `cmd` on Windows, and `-w`/`working_dir` built
  `cd /d "…" && …`, which Windows PowerShell rejects ("The token '&&' is not a
  valid statement separator"). An explicit `shell` other than `powershell` is
  ignored there (see Security), and the loader warns about it. SSH hosts keep
  `cmd` on Windows, OpenSSH's own default shell. The host's shell decides
  `working_dir`, persistent sessions, the `export LC_ALL=C;` prefix of standard
  tools, whether `sudo` is accepted and which tools run (see Security).
- **Breaking for scripts that read exit codes: WinRM and PSRP report a
  native program's exit code.** `cmd /c exit 3`
  reported 1 over WinRM (`powershell.exe` exits from `$?`) and 0 over PSRP (a
  completed pipeline has no exit code). Both now apply one rule after the
  caller's last statement: 0 if it succeeded, else `$LASTEXITCODE` when a
  native program set a non-zero one, else 1. That is the last native
  program's code, not necessarily the failing statement's:
  `cmd /c exit 3; Get-Item C:\nope` gives 3. A failing last cmdlet now gives 1
  over PSRP too, where it gave 0, `Set-StrictMode` included. Scripts with
  `begin`/`process`/`end`/`dynamicparam` named blocks keep the old codes (1 or
  0 over WinRM, 0 over PSRP): nothing may follow those blocks. An explicit
  `exit N` keeps N over WinRM but still gives 0 over PSRP: psrp-rs declares no
  host, so the server never passes `SetShouldExit` on. A caller that
  tolerated a failing last statement now sees the failure: end the script
  with a statement that succeeds (`$true`, or `$null = $true` to print
  nothing), also after a `try`/`catch`, since a caught error can leave `$?`
  false.
- **WinRM output is UTF-8.** `powershell.exe` wrote on the console's OEM code
  page (437 on an en-US Windows) and the adapter decoded UTF-8: `"héllo-€"`
  came back as `h�llo-?`. The script now switches `[Console]::OutputEncoding`
  to UTF-8 without a byte-order mark first, on the command's first line so the
  line numbers in PowerShell's errors do not move (a column on that line
  does). Measured: on PowerShell 5.1 (Server 2025) its own strings and native
  programs' output come back intact, its error records still do not; on 4.0
  (Server 2012 R2) native programs' output and error records do, its own
  strings still do not. The switch is skipped in Constrained Language Mode,
  where it is refused, and left out when the command must open the script
  (`using`, `param`, a named block such as `begin { }`). It is impossible over
  PSRP, whose server process has no console: there PowerShell's strings were
  already intact, a native program's non-ASCII output still is not. A
  top-level `Write-Error`, which PowerShell labels with the whole script text,
  now shows the added text too.
- **The Kubernetes tools that run several kubectl calls work with an
  auto-detected kubectl.** They stored the detection in a variable as quoted
  text, `K='$(if …)'`, so the command was the literal text and failed:
  `ssh_k8s_pvc_status`, the `localpath`, `endpoints`, `ingress_describe`,
  `networkpolicy`, `service_describe`, `dns_check` and `connectivity_test`
  tools, and the Traefik tools.
- **`ssh_firewall_allow` and `ssh_firewall_deny` apply `source`** when no
  `firewall_tool` is given; the rule used to open or close the port for
  everyone.
- **`ssh_cloud_cost` filters by `service`.** The filter was not valid JSON
  and AWS refused it. **`ssh_notify` sends valid JSON** whatever the message.
  **`ssh_alert_set` thresholds compare**: awk got the operator quoted.
  **`extra_vars` values with spaces** reach Ansible whole. **`ssh_ldap_add`
  and `ssh_ldap_modify`** no longer read `%` and `\` in the LDIF as `printf`
  directives. **`ssh_cert_expiry`** accepts `days` above 49710.
- **`ssh_vault_write` writes.** It sent `key=value` lines to
  `vault kv put PATH -`, which reads JSON there, so every call failed. It now
  sends one JSON object, and refuses an entry without `=`, an empty key and a
  duplicate key.
- **`ssh_ansible_run_background` runs the playbook.** The whole
  `RUN_ID=… && OUTPUT_FILE=… && nohup …` list went to the background, so the
  reply carried an empty `run_id`, and the inner shell never saw
  `OUTPUT_FILE`, so its redirection failed before the playbook started.
- **With `working_dir`, the Ansible tools get their output format.**
  `ANSIBLE_STDOUT_CALLBACK` was set on `cd` instead of `ansible-playbook`, so
  `ssh_ansible_recap`, the `jq_filter` of `ssh_ansible_playbook` and the JSON
  of `ssh_ansible_run_background` got the default human output.
- **`ssh_template_apply` with `backup`** no longer writes when the backup copy
  fails. **`ssh_webhook_send` and `ssh_notify`** send `[` and `{` in a URL
  literally (`curl --globoff`).
- **PSRP runs scripts that end on `if`, `foreach`, `try` or `while`.** The
  adapter appended `| Out-String` to the text, which does not parse after such
  a statement ("An empty pipe element is not allowed") and formatted only the
  last statement. `Out-String` is now a second command of the pipeline and
  formats all of the script's output.

### Security

- **A tool runs only on a host whose shell its quoting was written for.** Every
  built-in tool quotes the caller's arguments for one shell: a POSIX shell for
  the Linux tools and for the some 250 tools without an OS restriction (`git`,
  `docker`, `kubectl`, …), PowerShell for the Windows tools. That quoting was
  applied whatever shell the host runs, and in another shell it does not hold:
  on a WinRM or PSRP host, on a Windows host over SSH, or on a host declared
  `shell: powershell`, a crafted argument to a read-only tool could run a
  command of the caller's choosing. Built-in tool commands are not checked
  against the whitelist, so `security.mode: strict` did not stop it. A tool is
  now refused, before anything is sent, on a host whose commands run in
  another shell, and the refusal is audited. `ssh_find`, `ssh_file_write`,
  `ssh_tail`, `ssh_disk_usage`, the `file://` and `log://` resources and the
  AWX tools (on `awx.ssh_host`) get the same check. **What may stop working:**
  a Windows host over SSH without `shell` counts as `cmd.exe`, and the Windows
  tools are now refused there; if its OpenSSH DefaultShell is PowerShell, set
  `shell: powershell`, as the refusal says. The tools without an OS
  restriction are refused on a host whose shell is not POSIX, where their
  POSIX commands could not run anyway, and so are `ssh_tail` and
  `ssh_disk_usage` (also on any `os_type: windows` host), except
  `ssh_fleet_diff` and `ssh_canary_exec` without a health check, which send
  the caller's command as it is.
- **`shell` no longer overrides the protocol.** WinRM and PSRP run every
  command in PowerShell, and SSM in the shell of its document
  (`AWS-RunPowerShellScript` on Windows and `AWS-RunShellScript` on Linux,
  unless `description` names another). An explicit `shell` there was honoured
  for `working_dir`, the `LC_ALL=C` prefix of standard tools and `sudo`: with
  `shell: posix` on a WinRM host, a `working_dir` value with a `'` in it ended
  the POSIX quoting PowerShell read, past the whitelist. The protocol now
  decides, and the loader warns that the value is ignored. A custom SSM
  document is still left to `shell`.
- **Telnet and serial refuse a command with a control character in it.**
  They type the command into the remote terminal, whose line discipline and
  line editor act on `^C`, `^U`, a tab or a line break before the shell reads
  the quoting, so a quoted argument holding one could become a command. Any
  control character, line feed and tab included, is refused.
- **Tool arguments could inject commands or options on POSIX hosts too.** A
  new test calls each tool it can drive through a mock executor (449 of
  476; the rest build no command or are listed in the test) with hostile
  values in every string argument that has no fixed list of values, and
  lexes, as a shell would, each command that would reach the host
  (`src/mcp/injection_sweep.rs`). It fails when a value is not one quoted
  word, can be read as an option, or a tool stops sending commands. It and
  two security reviews found, and this release fixes:
  - **Values spliced raw or quoted twice**, so a `'` ended the quoting:
    `ssh_ansible_events` (`run_id`, `event_filter`, a read-only tool),
    `ssh_ansible_facts` (`filter`), `ssh_ldap_search` (`attributes`),
    `ssh_podman_exec` (`command` ran on the host, not in the container),
    `ssh_podman_compose` (`action`), `ssh_cloud_cost` (`service`),
    `ssh_backup_snapshot` (`label`), the probe and API paths of
    `ssh_k8s_port_forward` and `ssh_traefik_introspect`, and the `context`
    of the Kubernetes RBAC tools.
  - **Values read as options**: some 150 arguments sat where the program
    still reads options, so `find '-delete'`, `git log '--output=FILE'`,
    `git clone '--upload-pack=CMD'` or `sudo '-s'` were possible. Names that
    cannot start with `-` (Kubernetes objects, Helm releases, containers,
    users, groups, Git refs, VM ids, database names) are refused when they
    do; paths and patterns, and the unit names of the systemd, timer and
    nginx tools (`systemctl start -- UNIT`), now follow `--`, or `./` for
    `find`, `chmod` and `chown`; data is written with `printf '%s'`, never as
    a format or as `echo`'s argument.
  - **Second interpreters**: a MySQL client command (`\!`, `system`) or a
    psql meta-command in a query ran a shell; a PostgreSQL database name was
    read as a connection string (`host=…`), sending the password to another
    server; Jinja in `ssh_ansible_facts`'s `filter` or `ssh_ansible_adhoc`'s
    `args` ran on the controller, and a `become_user` holding a `;` ended the
    sudo command Ansible runs on the target; a line break in a path or
    command added a crontab line (`ssh_backup_schedule`, `ssh_cron_add`); an
    LDIF `attr:< file:///…` line read a file of the remote host into the
    directory; a webhook payload starting with `@` made curl send a file;
    `extra_vars` reached Ansible as `key=value` words and Jinja templates;
    `kubectl -o jsonpath-file=…` read a file. Each is refused.
  - **Programs chosen by the caller**: `k3s_bin` (under `sudo`),
    `kubectl_bin`, `helm_bin`, `docker_bin`, `compose_bin`, `crictl_bin`,
    `pkg_manager` and the `server` of the nginx tools only had to be made of
    safe characters, so `/bin/sh` ran with the tool's arguments; the
    `script_path` of `ssh_k3s_killall` and `ssh_k3s_uninstall` ran from any
    directory under `sudo`. The program must now be the one the argument
    names, and the k3s scripts must sit in `/usr/local/bin`,
    `/usr/local/sbin` or `/opt/bin`.
  - **The whitelist was skipped**: `ssh_pty_exec`, `ssh_docker_exec`,
    `ssh_podman_exec`, `ssh_crictl_exec`, `ssh_k8s_exec`, `ssh_cron_add`
    (whose command cron runs later), `ssh_ansible_adhoc` and
    `ssh_awx_adhoc_launch` ran a free-form command, or any other module (a
    package, a service), against the blacklist only. They now face the
    whitelist like `ssh_exec`, and `ssh_awx_adhoc_launch` is annotated
    destructive.
  - **`sudo` was wrapped in POSIX text for any non-Windows host**: on a Linux
    host whose commands run in PowerShell or `cmd.exe` (`shell:`, or WinRM
    and PSRP left at `os_type: linux`), `ssh_canary_exec` and
    `ssh_fleet_diff` with `sudo` sent `sudo -n bash -c '…'`, which that
    shell split past the whitelist. `sudo` is refused there, as `ssh_exec`
    already did.
  - **Deletions that failed open**: `ssh_k8s_localpath_gc` treated every
    directory under the storage root as an orphan when `kubectl get pv`
    failed, which it always did with an auto-detected kubectl, and a
    directory holding nested live volumes as one orphan; it now stops unless
    the PV list is complete, compares first-level directories, removes only
    `pvc-*` directories, and removes nothing when a volume covers the root or
    a volume path holds a `.` or `..` segment. `ssh_k8s_delete` missed a protected
    namespace written `namespaces`, `ns`, `Namespace.v1` or `ns/NAME`, and
    `ssh_cron_remove` installed an empty crontab when `crontab -l` failed.
  - **`working_dir` guarded only the first command**: `cd 'dir' && a; b` ran
    `b` in the wrong directory when `cd` failed. The whole command now runs
    only after a successful `cd` (POSIX, `cmd.exe` and PowerShell).
- **`ssh_session_exec` no longer types the sudo password into the session.**
  The session shell belongs to the caller, and a `sudo` or `printf` function
  or a `DEBUG` trap defined by an earlier call read the password out of the
  line. Sessions elevate with `sudo -n` only (see Changed).
- **The `file://` and `log://` resources go through the sanitizer and the
  audit log**, like `ssh_file_read`: they returned a file's content
  unredacted, and neither a read nor its refusal left an audit event.
- **Breaking for a shared daemon: the daemon's unix socket is private.** It
  is created with mode 0600, and a connection from another user than its
  owner (or root) is dropped, so a daemon shared by several users stops
  working for the others: run one daemon per user.
- **Breaking: SSM refuses `{{name:…}}` parameter references in commands**
  (`{{ssm:…}}`, `{{ssm-secure:…}}`, with or without blanks inside the
  braces), which SSM resolves on the bridge's credentials before running
  them, so a caller could read any parameter those credentials reach. Go
  templates such as `{{.Names}}` are unaffected. Read the parameter on the
  instance instead (`aws ssm get-parameter`).
- **The registry tools refuse UNC and file system paths**, which made the
  Windows host authenticate to a server of the caller's choosing;
  `ssh_reg_export` and `ssh_win_event_export` also refuse the quotes that let
  their file argument become a UNC path.
- **The Vault tools no longer send the host's token to an address of the
  caller's choosing** (`vault_addr`, from read-only tools).
- **Callers can no longer choose the program a tool runs** through the
  environment (`PATH` or `LD_PRELOAD` in `ssh_file_template` variables or
  `ssh_docker_exec` `env`, whose entries the whitelist now judges with the
  command), a FUSE file system type (`ssh_storage_mount`
  `fuse.<program>`), a GNU tar remote archive (`host:path`), or a binary in
  a directory they can write (`*_bin`, or a Helm `kubeconfig`
  whose exec credential plugin runs, as root under `sudo`), or an executable
  Ansible runs: an `inventory` (the script inventory plugin, from the
  read-only `ssh_ansible_inventory` and `ssh_ansible_facts` too) or a
  `vault_password_file` / `vault_id` source.
- **`ssh_terraform_plan`'s `out` could overwrite any file** the SSH user can
  write, from a read-only tool.

## [5.0.1] - 2026-11-02

Patch release for the Docker image: the 5.0.0 image was never published.
The binaries are the 5.0.0 code; nothing else changes.

### Fixed

- **The Docker image is published again** (`ghcr.io/muchiny/bridge-mcp`). The
  5.0.0 image stopped at the Trivy scan, before the push: its runtime stage
  was `alpine:3.20`, out of support since 2026-04-01, where Trivy reports
  CVE-2026-107891 in `musl` 1.2.5-r3 (severity unknown, fixed in 1.2.5-r4,
  which 3.20 does not ship). The runtime stage is now `alpine:3.24`,
  supported until 2028-06-01, where Trivy 0.69.3 finds nothing, with
  `ca-certificates` and `openssh-client` installed. There is no 5.0.0 image:
  the image tags go from 4.1.0 to 5.0.1.
- **The image scan fails on CRITICAL and HIGH findings only, as the step's
  name says.** With `format: sarif`, trivy-action drops the `severity`
  filter unless `limit-severities-for-sarif` is set, so `exit-code: 1` failed
  on a finding of any severity. It is now set: the uploaded SARIF holds
  CRITICAL and HIGH, and MEDIUM stays in the warn-only table.

## [5.0.0] - 2026-11-02

**5.0.0 is a major release because of the eight items under `### BREAKING`.**
Six are in the `WinRM` and PSRP adapters, which move to winrm-rs 2 and
psrp-rs 4; one is `working_dir` on hosts whose shell is cmd or PowerShell; one
is in the library API. Other hosts, and the other adapters, behave as in
4.1.0. Before upgrading, run `bridge-mcp validate`: the config loader names
each `WinRM` or PSRP host whose `auth: password` will be refused, and why.

The count is eight by this bar: something that worked against 4.1.0 (a host
entry, its network path, the server or certificate it talks to, the commands
sent to it, or a crate calling the library) needs a change. Seven are wire or
behaviour changes and one is in the library API. `cargo semver-checks`
against v4.1.0 reports only the deprecation of `shell::cd_and_run`, because
it does not see a public dependency moving to a new major version, which is
what the library item is. Not counted, by the same bar: a PowerShell command
that prompts, which now fails at once where it used to hang; and the renamed
`tracing` fields, because diagnostic logs are not a stable interface (the
audit log format is unchanged).

### BREAKING

- **winrm-rs 2.0.1 and psrp-rs 4.0.0: `auth: password` (Basic) needs
  verified HTTPS.** A `WinRM` or PSRP host with `auth: password` is refused
  when its client is built, with a configuration error that names the fix,
  over plain HTTP (port 5985 or `winrm_use_tls: false`) and with
  `winrm_accept_invalid_certs: true`. Over plain HTTP, Basic sent the
  password and every message in clear; with an unverified certificate it
  sent the password to whoever answered. Use `auth: ntlm`, which works on
  the stock `Enable-PSRemoting` listener and seals the messages, or Basic
  over HTTPS with a server certificate that chains to a public root
  (winrm-rs checks the roots it bundles, not the bridge host's certificate
  store, as 1.x did). The config loader warns at start-up about each host
  that will be refused. `auth: certificate` without HTTPS is refused the
  same way, with winrm-rs's reason.
- **`WinRM` and PSRP no longer go through the proxy environment variables**
  (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`): winrm-rs 2 reads
  them only when asked, and the bridge does not ask. A Windows host that was
  reached through such a proxy must be reachable directly.
- **A `WinRM` or PSRP `hostname` must be bare and canonical**: a host name,
  a dotted-quad IPv4 address, or a bracketed IPv6 literal in RFC 5952 form.
  A shortened IPv4 form (`10.1`) or an unbracketed IPv6 address is refused
  at the first request, before anything is sent; it is reported as an
  authentication failure. Put the bare name in `hostname` and the port in
  `port`, write an IPv4 address as a dotted quad and an IPv6 address in
  brackets, in RFC 5952 form.
- **`WinRM` commands no longer load PowerShell profiles.** winrm-rs 2 runs
  `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile
  -NonInteractive`, so aliases, `PATH` entries and modules a profile set up
  are gone. A command that relied on one must set it up itself (an
  `Import-Module …;` or a full path at the start of the command). PSRP
  sessions did not load profiles before either.
- **NTLM refuses a server whose Type 2 message negotiates less than Windows
  does** (winrm-rs 2): typically an NTLM-terminating proxy or a non-Windows
  server. Point the host entry at the Windows server itself, or use Basic
  over verified HTTPS.
- **Some listener certificates are refused.** With
  `winrm_accept_invalid_certs: true`, winrm-rs 1.4.1 and later refuse a
  certificate its verifier cannot check: X.509 v1 or v2, an RSA key under
  2048 or over 8192 bits, a P-521 key. With NTLM over HTTPS, winrm-rs 1.3.0
  and later refuse a certificate signed with Ed25519 or an unknown algorithm,
  which has no channel binding (RFC 5929), verified or not. Re-issue the
  listener certificate: `New-SelfSignedCertificate` makes X.509 v3 RSA-2048.
- **`working_dir` on a host whose shell is cmd or PowerShell** (#264). On
  cmd, a `working_dir` holding `"`, `%`, `!`, `$`, a backtick, U+201C–U+201E
  or a control character is refused before anything is sent. On PowerShell,
  `[`, `]`, `*` and `?` are literal (`Set-Location -LiteralPath`), so a
  wildcard no longer resolves to a directory, and a directory that does not
  exist stops the call instead of running the command in the default
  directory. Give the literal path of an existing directory, or `cd` inside
  the command. Details under Security, Fixed and Changed.
- **(lib API, `winrm` and `psrp` features) `bridge_mcp::winrm`,
  `bridge_mcp::psrp` and `BridgeError` take and return winrm-rs 2 and psrp-rs
  4 types**: `build_winrm_config`, `WinRmConnection::from_parts`,
  `PsrpConnection::from_parts`, and `From<winrm_rs::WinrmError>` /
  `From<psrp_rs::PsrpError>` for `BridgeError`. `build_winrm_config` also
  returns `ConfigInvalid` for the Basic cases above. A crate that names these
  types moves to winrm-rs 2 and psrp-rs 4; `build_winrm_client` is new.

### Security

- **tokio 1.54.1 and crypto-bigint 0.7.6 (0.7.10 in this release, see
  Changed), which turned `cargo deny` green again** (#252). tokio 1.54.0 was yanked (RUSTSEC-2026-0384). crypto-bigint
  0.7.5, through russh, had RUSTSEC-2026-0387, and the fixed version brings
  ctutils 0.4.5 (RUSTSEC-2026-0385 is fixed from 0.4.4). crypto-bigint 0.5.5,
  through jsonwebtoken and p256/p384 0.13, has the same advisory with no fix
  on the 0.5 line: it is ignored in `deny.toml` and `.cargo/audit.toml`, to be
  reviewed by 2027-01-24, because the bridge only verifies RSA JWTs with
  public keys and never handles a secret integer through p256/p384.
- **winrm-rs 1.4.1.** With `winrm_accept_invalid_certs: true`, winrm-rs up to
  1.4.0 accepted the TLS handshake without checking its signature, so a party
  in the middle holding only the server's public certificate could relay the
  NTLM or Kerberos authentication to the real host. 1.4.1 verifies it. It
  also refuses, under `winrm_accept_invalid_certs`, listener certificates it
  cannot check: X.509 v1/v2, RSA keys under 2048 or over 8192 bits, P-521 —
  re-issue such a certificate (`New-SelfSignedCertificate` makes X.509 v3
  RSA-2048).
- **PowerShell quoting covers every single-quote character PowerShell
  recognises.** Values passed to the Windows tools are wrapped in `'…'` with
  U+0027, U+2018, U+2019, U+201A and U+201B each doubled, as PowerShell's own
  `CodeGeneration.EscapeSingleQuotedStringContent` does. A value holding none
  of them is sent unchanged.
- **`working_dir` is quoted for the host's shell on every exec path.**
  `ssh_exec_multi` and `bridge-mcp exec` used POSIX quoting on every host. On a
  cmd host, `working_dir` now goes into `cd /d "…"` without carets, and
  characters `cmd.exe` cannot quote are refused before anything is sent.

### Fixed

- **A build with a `WinRM` client next to the AWS or Azure one, or with
  `k8s-exec` alone, no longer panics when it builds a TLS client.** rustls
  chooses a crypto provider by itself only when exactly one of its providers
  is compiled in. `winrm` enables `ring`, `ssm` and `azure` enable
  `aws_lc_rs`, and a `k8s-exec` build without them has neither, so the
  `ClientConfig::builder()` of kube-client and hyper-rustls panicked ("Could
  not automatically determine the process-level CryptoProvider"). winrm-rs
  1.x hid the first case by installing `ring` when a `WinRM` client was
  built, so it depended on which client came first; winrm-rs 2 installs
  nothing. The bridge now installs aws-lc-rs, already in every build through
  russh, at start-up (`install_tls_provider`), and the `WinRM` client uses
  it.
- **A `WinRM` client that winrm-rs refuses is reported as a configuration
  error with its reason.** It read as "SSH authentication failed for
  unknown@WinRM".
- **A `WinRM` command now stops at `command_timeout_seconds`.** Since
  winrm-rs 1.3.0 `run_powershell` has no overall time limit, and the `WinRM`
  adapter ignored the bridge's limits, so a command that never returned held
  the tool call forever. It is now stopped at `command_timeout_seconds` (or
  the per-call `timeout_seconds`), terminated, its remote shell deleted, and
  the call returns a timeout error, as over SSH.
- On cmd hosts, a `working_dir` containing `&` or `^` works (carets inside
  double quotes used to become part of the path).
- On PowerShell hosts, a `working_dir` that does not exist stops the call
  (`Set-Location -ErrorAction Stop`). The command used to run anyway, in the
  shell's default directory.
- **Six `tracing` events no longer carry two `message` fields.** The transports
  (stdio, Unix socket, HTTP) and the server read loop logged a `message = %…`
  field next to the event's own message, so one of the two was shadowed. The
  field is now `reason` on the rejection events and `payload` on the
  "sending message" debug events. Anything that greps structured logs for
  `message=` on those lines must follow.
- **Local file operations in async paths no longer block the runtime.**
  Transfers (`ssh_upload`, `ssh_download`, SFTP directory sync, the CLI
  upload/download) and the Unix-socket shutdown use `tokio::fs`. One
  behaviour shift: a read error while walking a local directory during a
  directory upload now stops that directory's walk (it is reported in the
  transfer's error list) instead of skipping the one entry. A directory is also
  now listed in full before its entries are processed, so its listing errors
  come before its upload errors in that list, and a directory of a million
  entries holds about 200 MB of paths while it is walked.

### Changed

- **winrm-rs 1.4.1 → 2.0.1 and psrp-rs 2.0.2 → 4.0.0: behaviour the bridge
  passes through**, besides the BREAKING items above. A `WinRM` command that
  prompts (`Read-Host`, a confirmation) fails at once instead of waiting
  (`-NonInteractive`). SOAP bodies are no longer traced by default. A PSRP command that fails with a terminating
  error (`throw`, `-ErrorAction Stop`) reports the exception message instead
  of "unknown error". PSRP
  gives up after three client-side timeouts in a row, at most 3 ×
  (`winrm_operation_timeout_secs` + 10 s), instead of retrying forever.
  Base64 from the host is read as strictly as .NET reads it. See the
  "Upgrading from 1.x" notes of winrm-rs 2.0.0 and "Upgrading from 3.x" of
  psrp-rs 4.0.0. `rustls` is a direct optional dependency, for
  `install_tls_provider`; the `cargo vet` exemptions follow the two crates.
- **winrm-rs 1.2.2 → 1.4.1: behaviour the bridge passes through.** NTLM over
  plain HTTP now seals the messages; several NTLM failures that were
  authentication errors now surface as execution errors; response bodies are
  capped at 2 MiB by default (`4 × max(winrm_max_envelope_size, 512 KiB)`);
  PowerShell warning, verbose and debug records now reach stderr. See the
  winrm-rs 1.3.0 "Upgrading from 1.2.x" notes for the full list.
- **Dependencies: the six open Dependabot updates in one change**
  (#262): `aws-sdk-ssm` 1.130.0 and the last workflow steps still on older
  pins, `actions/checkout` 7.0.1, `actions/download-artifact` 8.0.2,
  `Swatinem/rust-cache` 2.9.3, `actions/github-script` 9.0.0 and
  `softprops/action-gh-release` 3.0.3. With them, `crypto-bigint` 0.7.6 →
  0.7.10: 0.7.6 was yanked, which turned the required `Deny` check red on
  every branch. The `cargo vet` exemptions follow the four crate versions.
- **`src/security/` and `src/ssh/sftp.rs` no longer carry panicking indexing,
  unchecked arithmetic or silent `as` casts** (60 findings of the
  `indexing_slicing`, `arithmetic_side_effects` and `as_conversions` lints the
  Sonar job enables). Counters saturate, slices go through `get()` / `chunks()`,
  conversions use `try_from`. No behaviour change on any reachable input; the
  inputs that differ are the ones that used to panic or wrap (a retention above
  ~96 million days now deletes nothing instead of aborting the bridge; a read
  that returns more bytes than its buffer is a `FileTransfer` error).
- **CI: SonarQube Cloud analysis, and every workflow action pinned to a
  commit SHA** (#251, #253). A `sonar` job after `coverage` imports the
  llvm-cov coverage and the Clippy report. Every `uses:` names a commit SHA,
  with its tag as a comment so Dependabot keeps both current
  (`dtolnay/rust-toolchain` is pinned on its `master` branch, `# master`,
  with the toolchain given by `toolchain:`), and the zizmor policy is
  `hash-pin` for every action. The release builds (`cross` and
  `cargo`) run with `--locked`, and the registry-publish `curl` accepts only
  HTTPS with TLS 1.2 or later.
- On cmd hosts, `working_dir` refuses `"`, `%`, `!`, `$`, a backtick,
  U+201C–U+201E and control characters.
- On PowerShell hosts, `working_dir` uses `Set-Location -LiteralPath`: `[`,
  `]`, `*` and `?` in a directory name are literal, so a wildcard that used to
  resolve to one directory no longer does.

### Deprecated

- `domain::use_cases::shell::cd_and_run`; use `try_cd_and_run`.

## [4.1.0] - 2026-10-21

Minor release: the Claude Code plugin finally ships its MCP server, and the
dependency tree is tighter (the legacy rustls 0.21 stack is gone from the
lockfile). No tool added or removed, no configuration key added or removed.

### Fixed

- **The Claude Code plugin now registers its MCP server.** `plugin.json` has
  always pointed at `plugin/.mcp.json`, but the `.gitignore` line meant for the
  checkout's own `.mcp.json` was unanchored and hid that file too, so it was
  never committed and the published plugin shipped skills and a hook but no
  server. The line is now `/.mcp.json`, and `plugin/.mcp.json` is committed in
  the documented `mcpServers` form. Verified with `claude plugin validate` and
  with `claude --plugin-dir ./plugin mcp list` (`plugin:bridge-mcp:bridge-mcp
  … ✔ Connected`). If you use the plugin, drop any `claude mcp add` entry for
  bridge-mcp, or the server runs twice.

### Changed

- `.gitignore`: `/dist/` (`make dxt`, `make mcpb`), `/fuzz/target/` and
  `/fuzz/coverage/` (fuzz/ is its own workspace) and `bom.json` are ignored;
  entries for files nothing produces any more are gone. `.claude/rules/protocol-adapters.md`
  is no longer tracked, like every other file under the ignored `.claude/`.
- **`russh-sftp` 2.1 -> 3.0** (#248). The SFTP client now bounds a packet to
  `max_packet_len` (256 KiB) before allocating, instead of `u32::MAX`.
- **`aws-sdk-ssm` builds with `default-features = false`** plus
  `default-https-client` and `rt-tokio` (#248). The `ssm`/`cloud` features no
  longer pull the legacy rustls 0.21 connector, so rustls 0.21, hyper 0.14 and
  h2 0.3 are gone from `Cargo.lock`. Not exercised against a live AWS endpoint.
- Lockfile refresh (#248): `webpki-roots` 1.0.10 and `rustls-webpki` 0.103.16
  fix RUSTSEC-2026-0381, -0382 and -0383.

### Security

- `deny.toml`: seven advisory ignores (RUSTSEC-2026-0098, -0099, -0104, -0258,
  -0346, -0349, -0382) and their nine `skip` entries are removed; only
  RUSTSEC-2023-0071 (RSA, via russh) remains ignored. `multiple-versions`,
  `wildcards` and `unknown-git` are now `deny`.
- `supply-chain/` holds a `cargo vet` exemption baseline (588 exemptions, no
  audits yet), and CI gains an informational `hardening` job that counts the
  hardened clippy lints without blocking.

## [4.0.2] - 2026-10-17

Dependency updates merged after the v4.0.1 tag. No new feature, no API
change, no configuration key added or removed. The config is now parsed by
serde-saphyr 2.0, with the 1.x handling of comments kept (see below).

### Changed

- **`serde-saphyr` 1.3 -> 2.0** (#244), with one setting it needs: the YAML
  parser now passes `emit_comments: false`. serde-saphyr 2.0 retains comments
  by default and budgets that retention, and past 32 consecutive comment lines
  ahead of a nested key it refused the input ("too many consecutive comments
  before resolving collection entry") — a well-commented `config.yaml` would
  have stopped loading on upgrade. bridge-mcp never reads comments, so they are
  now validated and dropped, as with 1.x. Pinned by
  `long_comment_blocks_parse_in_every_position` (200-line comment blocks at the
  top level, before a nested key, deeper, and before sequence items; it fails
  without the setting) and `shipped_example_config_parses`. Interpolation
  (`${VAR}`) and `!include` stay off: both need a cargo feature this crate does
  not enable, and interpolation also needs a property map passed in code.
- **Patch updates** (#243): `tokio` 1.53.3, `sha2` 0.11.1, `syn` 3.0.9.
- `fuzz/Cargo.lock` re-resolved: it still pinned `serde-saphyr` 1.1.

## [4.0.1] - 2026-10-17

**4.0.1 exists because the 4.0.0 release never finished.** The `v4.0.0` tag
was pushed and its Docker image (`ghcr.io/muchiny/bridge-mcp:4.0.0`)
published, but the `linux-arm64` build crashed rustc, so the GitHub Release —
binaries, checksums, SBOM, DXT/MCPB bundles — was never created. 4.0.1 is
4.0.0 plus that fix, a raised MSRV and the dependency updates merged since.
Everything in the 4.0.0 entry below, its `### BREAKING` list included, applies
to anyone upgrading from 3.0.0.

### BREAKING

- **MSRV raised 1.98 -> 1.99, and `rust-toolchain.toml` pins 1.99.1.** Chosen,
  not forced: nothing in the code needs 1.99. It only affects building from
  source (`make install`); **migration:** `rustup update`. The Docker build
  image follows (`rust:1.99-alpine`).

### Fixed

- **The `linux-arm64` release build no longer hands rustc an x86 CPU** (#242).
  `.cargo/config.toml` had set `-C target-cpu=native` for
  `aarch64-unknown-linux-gnu` since 1.0.0. Under `cross` rustc runs on the x86
  runner, where `native` is `icelake-server`, so the ARM build was given an
  x86 CPU and its AVX-512 features. rustc 1.98 ignored them (194,370 "not a
  recognized feature for this target" lines in the v3.0.0 arm64 job); rustc
  1.99.1 segfaults in fat-LTO codegen (`MCSchedModel::getReciprocalThroughput`),
  which is what failed the 4.0.0 release. The block is gone: a config that
  produces distributed binaries must not tie them to the build machine's CPU.
  Not reproduced locally (the full aarch64 build needs `cross`'s C toolchain);
  the release job is the test.

### Security

- **`russh` 0.63.3 -> 0.64.1** (#234). It fixes GHSA-4wc5-f2rc-q74m (unbounded
  allocation in the agent-protocol *server*) and GHSA-j7h2-66j4-ghjf (signature
  algorithm not checked by the SSH *server*); bridge-mcp is an SSH client and
  runs neither, so neither applied. The fix that does apply: rekey read and time
  limits are now enforced. 0.64 also drops the parser for the legacy ed25519
  key format that russh wrote before 0.43 — such keys now fail to load; keys
  from `ssh-keygen` are unaffected.

### Changed

- **OpenTelemetry 0.33** (#241): `opentelemetry`, `opentelemetry_sdk` and
  `opentelemetry-otlp` 0.32 -> 0.33.1, `tracing-opentelemetry` 0.33 -> 0.34.0,
  bumped together — Dependabot's four one-crate PRs (#230-#233) could not build,
  each leaving two `opentelemetry` versions in the graph. `dependabot.yml` now
  groups these crates so they arrive as one PR.
- **Minor and patch updates** (#236): `tokio` 1.53.2, `tokio-util` 0.7.20,
  `serde_json` 1.0.154, `uuid` 1.28.0, `zeroize` 1.9.1, `inventory` 0.3.25,
  `syn` 3.0.8; dev-only `proptest` 1.12.0 and `insta` 1.49.0.
- `fuzz/Cargo.lock` re-resolved: it still pinned `russh` 0.63.1.

## [4.0.0] - 2026-10-16

**4.0.0 is a major release because of the `### BREAKING` list below, not
because of the protocol.** bridge-mcp still speaks MCP revision `2026-07-28`
only, exactly as 3.0.0 did. What breaks: configuration that used to load
(sanitizer patterns, `ssh_net_equip_config` host tags), the CLI contract
(exit codes, the destructive-tool prompt, undeclared arguments), MCP `isError`
on a failed remote command, the `audit.log` wire format, and the library API.
Read that list before upgrading.

Found by running 3.0.0 against a live Raspberry Pi K3s host rather than by
reading it. Every item below was reproduced before the fix and measured after.

**That provenance is the campaign's, and it stops there.** The exit-code
follow-ups added later in this same unreleased cycle — five `ToolHandler`
handlers brought into line (`ssh_file_write`, `ssh_disk_usage`, `ssh_tail`,
`ssh_exec`, `ssh_exec_multi`) and the AWX curl-transport fix — were established
by unit test and mutation testing. The sixth, `ssh_awx_job_follow`, was
established by unit test **only**: no `cargo mutants` run covers it, and the
basis for it is the generated script executed under `bash` against stub `curl`
and `sleep` binaries, plus `make ci`. The seventh, `ssh_session_exec`, is also
recorded as unit test only, but that is the absence of proof of a mutation run,
not a measurement that none exists. **None of them was ever run against a
host.**
That is a sound basis, but it is not the basis the sentence above describes, and
nothing in the text below would otherwise tell you which is which.

**`limit` is no longer swallowed when it is not a row count, so seven tools run
on the hosts they were told to.** `DataReductionArgs::extract` removed the
`limit` key from the arguments whatever its value, before the tool read its own.
`ssh_awx_job_launch`, `ssh_awx_workflow_launch`, `ssh_awx_adhoc_launch`,
`ssh_awx_job_follow`, `ssh_ansible_playbook`, `ssh_ansible_recap` and
`ssh_ansible_run_background` declare `limit` as an Ansible host pattern
(`webservers`, `host1:host2`), so `ssh_awx_job_launch template_id=42
limit=webservers` reached AWX with no `limit` and ran on the whole inventory,
without a word. `extract` now takes `limit` only when it is an integer; anything
else stays in the arguments. All seven are pinned by a test that reads the
command that was run. **Scope:** this fixes the call, not the published schema:
`describe-tool` and MCP `tools/list` still advertise `limit` as an integer on
five of the seven, so a client reading the schema will not discover the host
pattern.

**Breaking:** on a tool that does not declare `limit`, a non-integer value
(`limit=abc`) used to be dropped and the call returned its full output with
exit 0; it is now refused with ``unknown field `limit` `` plus a sentence
saying `limit` must be an integer of at least 1 (serde's
`deny_unknown_fields`). A script that relied on that silence will fail: remove
the argument, or pass an integer if a row limit was meant. That added sentence
is emitted by the `StandardTool` pipeline only: the direct handlers — about 42
of them, the read-only AWX family among them — still return serde's bare
message, which names `limit` as unknown on a tool whose published schema
advertises it. Not fixed either: on the five of seven whose output kind lets
the reduction schema apply, an integer `limit` is still taken as a row limit,
and on the two `RawText` ones it is refused by their output-kind guard — so
either way a purely numeric host pattern cannot be passed from the CLI or as a
JSON number (a JSON string `"5"` reaches them).

**Audit: the direct handlers now record the reduction params they were given.**
Until now only the `StandardTool` pipeline filled the `reduction` field of an
audit event; the 42 direct handlers that extract a `DataReductionArgs` passed
`&[]` to `process_success`, and `ssh_ls`, which writes its own event, left it
empty. They now record `used_params()`. Reading rule for the field, exceptions
included: a `reduction` key is present exactly when the caller supplied a
reduction param and the call SUCCEEDED, through the pipeline, one of those
handlers, or `ssh_ls`; a failed call (`log_failure`, an `Error` event) never
carries it, even when the caller supplied one. **Its absence does not mean the output was unfiltered**: it also
appears on events that code `&[]` by hand (`ssh_session_exec` via
`log_success`, the SFTP/file tools that build an `AuditEvent` themselves, none
of which takes a reduction param), and no event records `summarize=true`
sampling or `max_output` truncation, both of which change what the caller saw.
The field lists the params *supplied*, written before the reduction runs; a
reduction that then fails, or is skipped on a non-zero exit, is still listed.
Nine tools (`ssh_exec`, `ssh_exec_multi`, `ssh_find`, `ssh_tail`,
`ssh_disk_usage`, `ssh_file_write`, `ssh_metrics_multi` and the two
`ssh_awx_*_stdout` tools) and `bridge-mcp exec` keep `&[]`: they reject every
reduction param, so none can have acted.

**The audit-integrity entry (`AuditLogger::log` taking `tool`) has a third
basis.** The defect was measured live, against a real host through the MCP
server: `ssh_session_exec` wrote a line
`{"event_type":"ssh_exec","host":"raspberry",...}` with no `tool_name` field.
But the binary queried was `~/.local/bin/bridge-mcp`, dated 2026-09-09, which
predates this branch. The **fix** was not measured live; it rests on
compilation (the 16 anonymous call sites were enumerated by the compiler), unit
tests and a serialisation test.

### BREAKING

- **Sanitizer patterns that used to degrade silently now stop the config from
  loading.** Three conditions, on `security.sanitize.custom_patterns` and the
  legacy `security.sanitize_patterns` alike: a pattern longer than 512 bytes
  (it used to be dropped with a log line, leaving what it covered unmasked);
  more than 50 non-empty operator patterns across the two keys; and a combined
  detection set (built-ins plus yours) that will not compile. The binding
  constraint is the compiled size of that combined set, not the count, and
  `Sanitizer::check_buildable` is the real guard: measured in a debug build,
  8 patterns of the shape `SECRET-NNN-\w{24}` are refused, while 60 of
  `kNNN_[A-Za-z0-9]{32}` and 5000 plain literals are accepted. The 50 cap is a
  coarse fence that bounds the work the check does. The usual cause is a bounded
  repetition of a Unicode-aware class (`\w{24}`, `\d{8}`): write an explicit ASCII
  class such as `[A-Za-z0-9]{32}` instead. This applies at process start **and
  on hot reload** (`src/main.rs` and `src/config/watcher.rs` are the only
  `load_config` call sites outside the config module, and both run
  `validate_config`); a rejected reload keeps the previous working config.

- **(lib API) `AuditLogger::log(&self, event)` is now `log(&self, tool: &str, event)`,
  and `tool` overwrites `event.tool_name`.** `AuditLogger` is a non-hidden
  re-export, so this breaks external callers. Migration: pass the name of the
  tool that produced the event as the first argument, and drop any
  `.with_tool_name(..)` you chained on the event (it is now ignored; the sink is
  the only writer of the field). `AuditEvent::new` still builds a nameless event,
  so the guarantee is "no call to `log` without a tool", not "no `AuditEvent`
  without a `tool_name`". Why: `event_type` is the literal `ssh_exec` for
  every command event, and `tool_name` is skipped from the JSON when absent, so
  a line from a handler that bypassed the use-case read exactly like an ordinary
  `ssh_exec`. Sixteen call sites were anonymous (`ssh_ls`, `ssh_download`,
  `ssh_upload`, `ssh_sync`, `ssh_file_write`'s SFTP branch, `ssh_files_write`,
  and four in `cli/runner.rs`); they now carry their own name. Their
  `exit_code: 0` on SFTP transfers and empty `reduction` are unchanged.

  **(lib API, same entry) `CommandResult` has a fourth variant,
  `StateChanged { duration_ms }`, so an exhaustive `match` on it stops
  compiling, and a new `event_type` appears in `audit.log`.** `CommandResult`
  is a `#[doc(hidden)]` re-export (`src/lib.rs`) and `AuditEvent.result`
  serializes it, so both the Rust API and the JSONL shape change. Migration:
  add an arm; the variant carries a duration and **no exit code**. Why: the
  seven tools that change server state without running any process
  (`ssh_session_create`, `ssh_session_close`, `ssh_tunnel_create`,
  `ssh_tunnel_close`, `ssh_config_set`, `ssh_recording_start`,
  `ssh_recording_stop`) wrote no event at all, and the only two ways to give
  them one were a fabricated `exit_code: 0` — a success claimed for something
  that never ran, the `ssh_file_write`/`SessionExecResult` trap — or a variant
  that does not carry a code. The absence is the information, which is the
  doctrine `ToolCallResult::remote_exit_code` already states for its `None`.
  Three more additions come with it: `AuditEvent::tagged(event_type, host,
  command, result)`, the first constructor that lets code outside
  `src/security/audit.rs` choose **either** of those two (`new` hard-codes
  `event_type: "ssh_exec"`, `denied` hard-codes `"command_denied"`, and both
  pin the result); `ExecuteCommandUseCase::log_state_change(tool, host,
  operation, duration_ms)`, a fifth entry point beside the four that take a
  mandatory `tool` — and the named, typed facade the seven tools actually
  call, since `tagged` alone would let a caller pair any type with any
  result; and **`mcp::tool_handlers::utils::elapsed_ms(start: Instant) ->
  u64`**, which is how those seven fill `duration_ms`, since no
  `CommandOutput` brings a duration back for an operation that ran no
  process. `mcp` is not a `#[doc(hidden)]` re-export, so `elapsed_ms` is
  published API. **Migration: none**, it is an addition — an explicit `use`
  or a local definition of the same name shadows a glob import, so only a
  crate that globs `bridge_mcp::mcp::tool_handlers::utils::*` *and* globs
  another module exporting `elapsed_ms` has to disambiguate, at the point of
  use. It saturates (`u64::try_from(..).unwrap_or(u64::MAX)`). Counted: six
  `fn elapsed_ms` in the tree, this being the only public one;
  `ssh_exec_multi.rs` and `ssh_metrics_multi.rs` are a bare `as u64` that
  wraps and are untouched by this, so the six do not agree.
  Those seven lines read `{"event_type":"state_change",
  "host":"raspberry","command":"ssh_session_close session_id=…",
  "tool_name":"ssh_session_close","result":{"StateChanged":{"duration_ms":2}}}`
  — no `exit_code` key anywhere.

  On their **success** path they write **no history entry**:
  `HistoryEntry::exit_code` is a non-optional `u32` whose `0` means success,
  so the history cannot express "no code", and it is a history of commands.
  When the state-changing call itself returns `Err` they go through
  `log_failure`, which writes audit and history both — so `ssh_history` and
  `history://recent` show **some** failures of these seven tools and never a
  success.

  **Which is also why `event_type` is the wrong key to select these seven
  by.** `log_failure` builds `AuditEvent::new`, and `new` hard-codes
  `event_type: "ssh_exec"`, so the failure lines these seven write are
  spelled exactly like an ordinary command event, and
  `jq 'select(.event_type == "state_change")'` returns their **successes
  only**. Those failure lines are new in this release — the
  `inspect_err(log_failure)` that writes them is part of this change — so the
  omission is not inherited. Pinned by test:
  `a_refused_session_writes_one_line_naming_this_tool` and
  `the_line_shapes_this_tool_writes` both assert `event_type == "ssh_exec"`
  on the failure line of a state tool. **Select on `tool_name`** when you
  want everything one of the seven did, and on `result` when you want the
  kind of outcome — this selector was run against rows of each shape:
  `jq 'select(.tool_name | IN("ssh_session_create","ssh_session_close",
  "ssh_tunnel_create","ssh_tunnel_close","ssh_config_set",
  "ssh_recording_start","ssh_recording_stop"))'` — name the seven, do not
  match a prefix: `^ssh_(session|tunnel|recording)_` also catches
  `ssh_session_exec`, which logs on **every** call and is spelled
  `event_type: "ssh_exec"`, so a prefix selector hands back every session
  command as if it were a state change.

  **Amended later in this same cycle: that `IN(...)` list is no longer
  exhaustive, and the reason is the sixth `CommandResult` variant below.**
  When one of the seven is still running at shutdown, the line written about
  it carries `tool_name: "<shutdown>"` — the shutdown is the writer, and
  `AuditLogger::log` is the single writer of that field — so the seven-name
  selector misses it. The tool is still on the line, as the first token of
  `command`. To get everything one of the seven did, including the calls
  whose outcome was never read, add the sentinel:
  `jq 'select((.tool_name | IN("ssh_session_create","ssh_session_close",
  "ssh_tunnel_create","ssh_tunnel_close","ssh_config_set",
  "ssh_recording_start","ssh_recording_stop")) or (.tool_name == "<shutdown>"
  and (.command | startswith("ssh_session_") or startswith("ssh_tunnel_")
  or startswith("ssh_config_set") or startswith("ssh_recording_"))))'`.
  The prefix warning above applies to that second clause too, and more
  sharply: matched on `command` it also catches an interrupted
  `ssh_session_exec`.

  **Amended a second time in this same cycle, and the hole is wider than the
  first one: `"<resource-reaper>"` is a THIRD value `tool_name` can take, and
  it is the one the normal case lands on.** Under the default config a
  session idle for `sessions.idle_timeout_seconds` (300 s) is destroyed by a
  60 s loop that nobody asked, and a tunnel open at shutdown is aborted the
  same way; those lines are `event_type: "state_change"` with
  `tool_name: "<resource-reaper>"`, so neither the seven-name list nor the
  `"<shutdown>"` clause above sees them. An MCP client rarely calls
  `ssh_session_close` at all, so for most sessions the reaped line is the
  *only* record of the destruction. To get every session and tunnel
  destruction — asked for or not — select the outcome and read the writer:
  `jq 'select(.event_type == "state_change") | {tool_name, host, command,
  ms: .result.StateChanged.duration_ms}'`. For the reaped ones alone,
  `jq 'select(.tool_name == "<resource-reaper>")'`, and the `reason=` field
  of `command` says which bound or which failure fired. **Mind
  `duration_ms`**: on a tool's line it is how long the operation took, on a
  `<resource-reaper>` line it is the destroyed resource's **lifetime** —
  `tool_name` is what tells the two apart.

  Anything refused *before* that call writes nothing to either sink:
  bad arguments, an unknown host, a rate-limit refusal, a disabled recorder,
  and in `ssh_tunnel_create` a failed bind or a failed SSH connection
  (measured: `local_port=80`, zero new lines). `ssh_config_set` never reaches
  `log_failure` at all. That asymmetry is deliberate and documented on
  `log_state_change`; `audit.log` is the fuller record for these seven, the
  command history is not, and neither is a count of attempts.

- **(wire) `"host":"<no-host>"` is a new, reserved host value in
  `audit.log`.** The constant `bridge_mcp::security::NO_HOST`, with **five**
  production callers: `ssh_config_set` — which changes a limit of the bridge
  process and has no host parameter at all — the failure paths of
  `ssh_session_close`, `ssh_tunnel_close` and `ssh_recording_stop`, where the
  id handed in matched nothing so no host was ever resolved, and the CLI's
  destructive gate (`audited_host_from_args` in `src/security/audit.rs`,
  which was
  `cli::runner::gate_host` when this entry was written — see the sixth
  `CommandResult` variant below for why it moved). The gate's case is the broad
  one and it is not the `*_close` case: it runs before schema validation, so
  **any** destructive call that simply omits `host` lands on the sentinel,
  not only the three AWX tools whose schema has none. Pinned by test: a call
  to `ssh_service_stop`, which requires a host, writes
  `{"host":"<no-host>","event_type":"command_denied", …}` when the argument is
  left out. Any consumer that assumes `host` is a `config.yaml` alias must
  tolerate it. The angle brackets are what make it impossible to confuse with
  a real alias and trivial to grep; no such convention existed before
  (checked: every non-test caller passed a real alias).

  **And the brackets are the writer's, not the caller's**, which the first
  version of the gate did not enforce: `host` arrived there as an unresolved
  JSON argument and was written verbatim, so `--yes tool ssh_file_write
  'host=<no-host>' …` produced a line indistinguishable from a genuinely
  hostless one and `grep '<no-host>'` stopped enumerating what it claims to.
  A caller's `<` and `>` are now escaped to `\u{3c}` / `\u{3e}`
  (`audited_host` in `src/security/audit.rs`; `cli::runner::audited_host` when this
  entry was written); so are control characters, because `host`
  reached the `tracing` sink as `Display` with no rendering, and a newline
  inside it added a complete, well-formed `Audit: command denied …` record to
  the journal journald and syslog capture while `audit.log` stayed one line.
  A real alias is untouched — letters, digits, dots, dashes, colons and
  non-ASCII all pass through, because the sanitizer is deliberately not
  applied to this field.

  **It reaches the command history too**, not only `audit.log`: those failure
  paths go through `log_failure`, which writes a `HistoryEntry` as well, so
  `ssh_history` and `history://recent` can both return entries whose `host`
  is the sentinel. Checked for those consumers — `CommandHistory::for_host`
  is an unvalidated `==` filter and `ssh_history` only prints the field, so
  the value is inert. One sharp edge: `history_resource`'s `parse_query` does
  no percent-decoding, so `history://recent?host=<no-host>` matches
  literally while the correctly-encoded `host=%3Cno-host%3E` does not.

- **(lib API + wire) `CommandResult` has a fifth variant,
  `Confirmed { by }`, and `"command_confirmed"` is a new `event_type` in
  `audit.log`.** Same migration as the fourth: add an arm to any exhaustive
  `match`. The variant carries **neither an exit code nor a duration** — it
  is written the moment the CLI's destructive gate decides, before the call
  is dispatched and before it is even settled whether a daemon or the
  in-process path will serve it, so nothing has run to time or to exit. `by`
  names what answered: `"--yes"` or `"terminal prompt"`.

  Why: **the CLI's destructive gate left no trace in `audit.log` at all**,
  while `--yes`'s own help text said "the choice is recorded in the audit
  log". The decision went to a `tracing::warn!`, which reaches stderr and
  never `audit.path` — and an operator reading that sentence believes the
  two are the same file. Both refusal arms (stdin is not a terminal; the
  operator declined) returned `CommandDenied` with no audit call either.
  Structural, not a missing line: the gate ran 28 lines before the
  `ToolContext` was built, so at the moment of the decision no `AuditLogger`
  existed. The gate now **decides without writing** — `decide_destructive`
  returns a `GateDecision` value, and `apply_gate_decision` records it and
  turns a refusal into an error — so the decision is taken at the top of
  `run_tool`, before every branch, while the logger is created only for a
  call that produced a decision to record. A decision that is taken and not
  recorded is no longer expressible on either side: the recording `match` is
  exhaustive with `NotGated` as its only silent arm, and `GateDecision` is
  `#[must_use]`, without which `decide_destructive(…);` in statement position
  compiled in silence (clippy's `must_use_candidate` is pedantic-only and this
  crate does not enable it). The gate itself did **not** move down
  to where the context is built: the daemon branch ends in a `return`, so a
  gate placed after it would never be reached by a call a live daemon serves,
  which is exactly the 2026-08-31 regression this release fixed. That
  ordering is now pinned by a test that stands up a stub daemon on
  `$XDG_RUNTIME_DIR/bridge-mcp.sock` and checks the gate still refuses.

  **All five of the gate's exits are covered**, including the one this change
  found: a prompt whose answer cannot be read off stdin returns
  `BridgeError::Io` and used to refuse without writing anything. It is now
  recorded as a denial while keeping its own error kind, so an unreadable
  stdin does not report as a security denial's exit code.

  **The line carries the call's arguments, bounded, and the bound is
  visible.** Any single argument value over `GATE_AUDIT_MAX_VALUE_CHARS`
  (256 characters) is replaced by `<elided: N chars>`, and the whole
  operation string is cut at `GATE_AUDIT_MAX_OPERATION_CHARS` (2048) with
  `<truncated: N chars total>`. Without it,
  `--yes tool ssh_file_write … content=<a file>` wrote a `command_confirmed`
  line carrying that whole file. **Through `argv` the ceiling is
  `MAX_ARG_STRLEN` — 32 pages, 128 KB per argument, and `ARG_MAX` for the
  whole line; past that `execve` fails with `E2BIG` and the binary never
  starts.** Measured by hand, not by a test: `fork` + `execv("/bin/true",
  [prog, "A" × n])` succeeds for n = 131071 and fails with `E2BIG` (errno 7)
  for n = 131072, `getconf PAGESIZE` = 4096. No test in the repository
  establishes it —
  `tests/cli_exit_code.rs` asserts it in a docstring to justify passing the
  100 KB that *succeeds*, and the 400 KB figure is an in-memory unit test
  that calls no `execve`. The number was right and the citation was not.
  That ceiling is the real
  one for this line, and it is worth saying why: the gate is CLI-only, and its
  arguments come from `argv` even when the call is then forwarded to a daemon,
  because the forwarding happens after the gate. An MCP-served call never
  reaches this gate at all. So 128 KB per argument is not a worst case someone
  else could exceed — it is the ceiling, and it is already three orders of
  magnitude past what belongs on an audit line. This bounds volume — 128 KB a
  line fills a 100 MB archive in 800 calls, and any JSONL consumer with a
  line-length bound breaks — and it
  bounds content at any size, since it defeated a deliberate exclusion: that
  handler's own event is `SFTP_WRITE <path>` with no content at all. The rule
  is a size rule rather
  than a list of content-bearing field names on purpose: the gate sees an
  opaque JSON object for any of 476 tools, so a name list would leak in
  silence the first time a payload was called something else.

  Costs, and one that was measured and then removed: the audit wiring is
  built before the daemon branch only for a call the gate decided about. Built
  for every call it cost the daemon fast path **391 ms in debug** (74 ms ->
  465 ms; ~332 ms of it two `Sanitizer`s at 70 patterns, measured by rerunning
  with `security.sanitize.enabled: false` at 133 ms) — on a path that exists
  to save a ~95 ms handshake, for the 431 of 476 tools that are not
  destructive and can never produce a gate line. What remains: a destructive
  call now opens the audit file even when a daemon serves it, and its refusal
  waits for the writer to drain, bounded by the existing 2 s timeout.

  **Two processes now append to one `audit.log` on a destructive call** (the
  CLI writes the gate line, the daemon writes the execution line). Appends of
  one line interleave cleanly; **rotation does not** — two writers that
  rename the live file race, and `audit.max_size_mb` is what triggers that.
  The CLI's writer rotates on its own byte counter, seeded from the file's
  length at open.

  `--yes`'s decision also **changed `tracing` level, from WARN to INFO**: it
  is now emitted by the audit sink like every other audit line. The CLI's
  default filter is `info`, so it is still on stderr, but `RUST_LOG=warn` no
  longer shows it.

  One reading consequence, from a limitation that is unchanged: the gate runs
  **before** the blacklist, so a blacklisted destructive command is confirmed
  and then refused anyway (it fails closed). That pair now shows in the trail
  as a `command_confirmed` line followed by a `command_denied` one for the
  same tool. A `command_confirmed` line therefore means "the gate let it
  past", not "it ran".

  **The allow path is audited, not only the refusals**, through the new
  `ExecuteCommandUseCase::log_confirmed(tool, host, command, by)` — a
  sixth entry point beside the five that take a mandatory `tool`, built on
  `AuditEvent::tagged` like `log_state_change` rather than as a third
  mechanism. A trail of refusals alone cannot distinguish a destructive call
  that ran *after* the gate from one that ran without ever meeting it, and
  the second is precisely what the CLI did before 2026-08-31 on the default
  configuration. Like `log_denied`, it writes **no history entry**: nothing
  ran, and `HistoryEntry::exit_code` is a non-optional `u32`. `host` is the
  call's `host` argument when it has one and `NO_HOST` otherwise — at the
  gate the host is an unresolved JSON argument, and 3 of the 45 destructive
  tools declare no `host` at all.

  **A missing `command_confirmed` line does not mean a bypassed gate.** The
  MCP server's own destructive gate writes **no** audit event today, and the
  CLI, the daemon and the MCP server all append to the same file, so on a
  shared trail the absence only means "this call did not come through the CLI
  gate". The inference holds for CLI-served calls and nowhere else — and on a
  shared trail it cannot be applied at all, because `AuditEvent` carries no
  field naming what served a call, so a reader cannot select the CLI-served
  lines to reason over. Usable on a CLI-only trail.

  **Recorded only while audit logging is on.** With `audit.enabled: false`
  there is no trail; and a run whose `audit.path` cannot be opened used to
  fall back to no audit **in silence**, so it looked exactly like a run that
  was audited. It now warns on stderr ("THIS RUN IS NOT AUDITED").

  **(lib API, same entry) `ExecuteCommandUseCase::log_denied` now redacts
  `command` before logging**, like the five entry points beside it. It was
  the only one that did not, and the asymmetry leaked: the use case's
  sanitizer carries the legacy `security.sanitize_patterns` while the audit
  logger's own sanitizer is built from `security.sanitize` alone, so a token
  matched **only** by a legacy pattern reached the denial line in clear next
  to a masked confirmation line. Visible only with a non-empty
  `sanitize_patterns` (empty by default). The root asymmetry — the audit
  sink's sanitizer not being legacy-aware, which still affects the **11
  `AuditLogger::log` call sites in six handlers** (`ssh_ls`, `ssh_upload`,
  `ssh_sync`, `ssh_file_write`, `ssh_files_write`, `ssh_download`), plus four
  in `src/cli/runner.rs` that are not handlers — is left alone here. The
  "sixteen" above is the count of sites that were *anonymous before* this
  release, which is a different quantity and one short of today's fifteen
  anyway: `ssh_download` merged its two calls into one.

  **Not covered by a test:** nothing now, for the gate's own branches. The
  prompt's answer is mapped by a pure `decision_from_prompt_answer`, which is
  tested for both answers, so the human-confirmation line is pinned without a
  TTY; what no test exercises is `IsTerminal` returning true, i.e. the prompt
  being printed and read at all.

- **(lib API + wire) `CommandResult` has a sixth variant,
  `Interrupted { reason, events_recorded }`; `"command_interrupted"` is a new
  `event_type` in `audit.log`; and `"<shutdown>"` is a new, reserved
  `tool_name`.** Same
  migration as the fourth and fifth: **add an arm to any exhaustive `match`**.
  `CommandResult` is a `#[doc(hidden)]` re-export (`src/lib.rs`) and
  `AuditEvent.result` serializes it, so both the Rust API and the JSONL shape
  change. In-tree the compile cost is **one arm**: counted after the change
  with a multi-line-aware probe, `src/` holds **17** `CommandResult::<V> =>`
  arms, **6** of which are the arms of the only production `match` on it,
  `AuditLogger::log_to_tracing`. The other 11 sit in `#[cfg(test)]` modules
  behind catch-all arms that panic — which the build proves rather than the
  grep: the crate compiles with the sixth variant and no warnings, so no
  other exhaustive `match` existed. (A single-line regex returns 14 and is
  wrong: `Interrupted`'s two-member pattern wraps onto three lines, so the
  `=>` is not on the same line as the variant. The count did not change
  between rounds; the probe did.)

  The line, as written by
  `a_call_still_in_flight_at_shutdown_leaves_one_line_with_no_exit_code` and
  read back off disk:

  ```json
  {"timestamp":"2026-10-08T20:51:00.712312715Z","event_type":"command_interrupted","host":"raspberry","command":"ssh_session_exec {command,host,session_id}","tool_name":"<shutdown>","result":{"Interrupted":{"reason":"the server stopped before this call returned","events_recorded":0}}}
  ```

  **No `exit_code` key and no `duration_ms` key**, and both absences are
  asserted on the raw text, not on a parsed field. `command` is the tool and
  the NAMES of its arguments — no values; `reason` is one stable phrase with
  no number in it; `events_recorded` is how many audit lines this call had
  already written when the shutdown found it, as a **field**, so nothing has
  to be parsed out of prose.

  Select them with `jq 'select(.event_type == "command_interrupted")'`, and
  read how far each got with
  `jq 'select(.event_type == "command_interrupted") | {host, command, n: .result.Interrupted.events_recorded}'`:
  `n == 0` means nothing of that call was recorded, `n > 0` means n lines
  were and the call still had not returned, so those n lines are elsewhere in
  the file. The equivalent `select(.tool_name == "<shutdown>")` works too and
  is the weaker of the two: `event_type` is a kind of outcome by contract,
  `tool_name` happens to be the sentinel because the shutdown is the
  writer.

  **Why: a bounded shutdown had started dropping the fact that a command was
  running.** Bounding the teardown earlier in this cycle was measured in the
  audit file as **two lines before and one after** — the lost one being
  `ssh_session_exec` with `duration_ms: 45003`, which had landed only because
  the daemon stayed alive 44 s for it. And the loss is not the one it looks
  like: a tool call's audit event is **built after the command returns**
  (step 12/13 of the `standard_tool` pipeline; step 8, "Log intent", is a
  bare `info!` and constructs nothing), so an abandoned call never had an
  event to lose. Holding the audit channel open longer would have recovered
  exactly nothing. The server therefore keeps a registry of dispatched calls
  and, immediately before closing the channel, writes one line per call still
  in it. "A command started and nobody will ever know how it ended" is a
  fact; a trail that omits it says instead that nothing happened.

  **Why not reuse `Error { message }`**, whose own doc already covers "an
  unread exit code" and which would have cost no migration at all: an auditor
  selecting `.result.Error` is asking which commands FAILED, and answering
  that with "and these, about which nothing is known" conflates a verdict
  with the absence of one — the exact confusion this cycle's audit work
  exists to remove.

  **`tool_name` is no longer always a tool**, and that is the one reading
  habit this breaks. `AuditLogger::log` is the single writer of the field and
  the writer here is the shutdown, so a line *about* an `ssh_exec` call
  carries `"tool_name":"<shutdown>"`. The tool is the first token of
  `command`. Any rule that groups by `tool_name`, including the seven-name
  `IN(...)` selector for the state-changing tools above, silently stops
  seeing the interrupted calls; that entry now carries the amended selector.
  The angle brackets are the same convention as `NO_HOST`: of the 503
  `name()` / `const NAME` literals under `src/` (tools, prompts and resources
  together), **0** contain `<` or `>`, so nothing can collide with it.

  Three additions come with it, none of them published API. `ExecuteCommandUseCase::
  log_interrupted(host, operation)` — a **seventh** entry point beside the six
  that take a mandatory `tool`, and the only one that does **not**: the sole
  honest value is the sentinel, and a parameter would invite the one value
  that must never be passed. Like `log_state_change` and `log_confirmed` it
  writes **no history entry**: `HistoryEntry::exit_code` is a non-optional
  `u32` whose `0` means success, so the history could only record "it
  succeeded". `McpServer::audit_interrupted_in_flight()` is `pub(crate)`.
  `security::SHUTDOWN_TOOL` and `security::INTERRUPTED_BY_SHUTDOWN` are
  `pub(crate)` too — the sentinel is pinned by test, not exported.
  **Migration: none** for any of the three.

  **Not covered, measured and left open rather than papered over:**

  - *The emission is conditional on a non-empty registry*, so an ordinary
    shutdown still writes nothing. That is a contract, not an optimisation:
    four assertions count the lines in `audit.log` exactly after a teardown —
    `tests/daemon_integration.rs` twice (`DRAIN_TEST_CALLS`, then exactly 1),
    `src/mcp/transport/http.rs` once, and `src/cli/runner.rs` once (the gate
    line plus the run line, exactly 2).
  - *The HTTP transport has no resource-pool teardown and no cleanup loops at
    all* (stated without a grep: a citation that counts a literal in a file
    whose comments then contain it falsifies itself, which happened to this
    very sentence — see the `<resource-reaper>` entry's known gap 1 for the
    comment-stripped probe). The
    emission is wired into its teardown too, so commands in flight are
    covered there — but a session or tunnel opened over HTTP is still
    destroyed only by process exit, with no line of any kind.
  - *The five background loops are `abort()`ed unbounded and wordlessly* by
    `McpServer::serve`. A handler running inside one is dropped by that
    abort, which runs its claim's `Drop` before the snapshot, so it gets no
    line by this mechanism either. Bounding that abort would reopen the
    unbounded wait the teardown bound exists to close.
  - *Two fragile anchors remain, both in the feed guard*: a prose sentence
    (`/// Whether THIS request declared the tasks extension.`) as a slice
    terminator in a file this release rewrote four times, and a long
    `.execute(&call_params.name, call_params.arguments, &ctx)` literal that
    `rustfmt` would fold if the line grew. Both fail noisily and both fail
    with a misleading message.
  - *The remaining double-write window.* If the snapshot reports a call and
    the handler then finishes, the handler's own lines still go out — which
    is correct now that the shutdown's line says how many results had been
    recorded, and is in any case bounded by `close_audit()`, the next
    statement. What is gone is the version where that second line claimed
    nothing had been recorded.
  - *The second abandonment path.* `session_manager.close_all()` runs
    **before** the snapshot and closes the SSH session under a live handler;
    that handler's `exec` then fails and it writes its own `Error` line, which
    **counts** the write and leaves the entry in place. So that call gets a
    `<shutdown>` line too, with `events_recorded: 1` beside its `Error` line,
    and a reader sees both what failed and that the process stopped before the
    call returned. (An earlier revision had the facade REMOVE the entry, so
    this path wrote no `<shutdown>` line and this bullet said the nominal
    `daemon stop` probably wrote zero of them. That mechanism is gone.) What
    remains true: the five background loops are `abort()`ed before the
    snapshot and a handler inside one is dropped without counting anything, so
    **zero `<shutdown>` lines still does not prove zero abandoned calls.**
  - *The tasks worker has no explicit `finish()`.* `handle_tools_call` calls
    one after `execute` so a handler that parked a `ToolContext` clone in a
    detached task cannot keep the entry alive; the
    `io.modelcontextprotocol/tasks` worker relies on its claim being dropped
    instead, so a clone it leaked would hold the entry to the end of the
    process. No tool does that today.
  - *`host` is the only path by which an argument VALUE still reaches the
    line*, rendered but not sanitized — deliberately, so a real alias stays
    greppable.
  - *The wiring in both teardowns is pinned as source text*, not at runtime:
    driving a real in-flight command through either needs a remote host. No
    test crosses `serve` or `serve_with_shutdown` end to end.
  - *A rotation can now run inside the 2 s audit-drain window.*
    `AuditWriterTask` calls `rotate_if_needed()` after every event, and this
    emission is the last write before the channel closes, so a teardown that
    used to write nothing can now trigger a rotation **and its retention
    sweep** (`read_dir` + `remove_file` per expired archive) inside
    `DRAIN_TIMEOUT`. On a large or slow archive directory the sweep can
    exceed it: the drain warns, returns, and the rotation in progress is
    lost. New in kind, not in volume — the volume is at most
    `max_concurrent_commands` lines once per process lifetime.

  **The handler side of "claim then log" was backwards, and is fixed — in
  the third shape, because the first two each broke something else.** The
  entry used to survive until `registry.execute` RETURNED, while the
  handler's own line goes out at step 13 **inside** that call, with steps 14
  to 19 still to run — among them `truncate_output_with_cache(..).await`,
  `save_output_to_file(..).await` (a real, awaited disk write of the whole
  output) and `T::enrich(..).await`. A snapshot landing in that window wrote
  a second, `Interrupted` line about a call that had already written its
  `Success` one, and the window was as long as a file write, not "a few
  instructions".

  Shape two had each facade **remove** the entry before writing. That is the
  literal "remove then log", and it made a multi-event call unreportable from
  its first event on: a shutdown between host 1 and host 2 of an
  `ssh_metrics_multi` — which audits **per host** in a plain `for` loop in
  one task — found an empty registry and wrote **nothing**, while hosts 2..N
  wrote into a channel `close_audit()` had closed. Nothing false, a line
  **missing**, which is the defect this whole entry exists to remove.
  (Suppressing instead — "write only if my remove won" — fails the same way
  and worse: a one-shot claim cannot tell "I already reported this call" from
  "the shutdown reported it", so hosts 2..N would have gone unaudited even
  without a shutdown.)

  Shape three, which is what ships: a write **transitions** the entry instead
  of taking it. Each of the **six** `ExecuteCommandUseCase` facades
  increments the call's event counter as its first statement, before writing
  — `log_denied`, `log_confirmed`, `log_state_change`, `log_failure` and,
  through `record_success_redacted`, `process_success` and `log_success`. Six,
  not seven: `log_interrupted` is the shutdown's own write. The snapshot then
  reports **every** remaining entry, carrying the count in
  `events_recorded`: `0` reads "nothing of this call was recorded", `N`
  reads "N were, and the call still had not returned". Both are true,
  including for a call that had written everything and not yet left
  `execute` — and the reader has those success lines beside this one. The
  count is a **field** and the `reason` is one fixed phrase; an intermediate
  revision interpolated the number into the sentence, which would have made a
  `jq` consumer pull an integer out of prose the next commit could reword.

  The claim reaches the facades through a **per-call
  `ExecuteCommandUseCase`** placed in `ToolContext::execute_use_case`, not
  through a `tokio::task_local` as an earlier revision had it. `ToolContext`
  is built per request and already carries per-call state of this kind
  (`mrtr`), and all **100** call sites of those six facades reach them
  *through* `ctx.execute_use_case`, so the claim arrives with zero call-site
  edits, sits in a visible struct field rather than a hidden channel, and —
  unlike a task-local — **crosses `tokio::spawn`**, which is what brings
  `ssh_exec_multi`'s per-host writes, issued inside `join_set.spawn`, under
  the same rule as everything else.

  **Four things a caller could put on this line, and could before this
  release too — the new sink is simply the first path to disk for some of
  them.**

  - **Secrets, and the ruling is that this line carries argument NAMES and
    no values at all.** Three measured ways a value reached the file:
    `ssh_db_query` / `ssh_db_dump` / `ssh_db_restore` take a `db_password`,
    and the `Sanitizer`'s key-anchored patterns do not match the JSON that
    used to be rendered here — the quoted family needs the `"` glued to
    `password` and the bare family needs `password` glued to the `:`, and
    `{"db_password":…}` satisfies neither, with `entropy_min_length` at 16 as
    the only backstop. A redaction keyed on the argument NAME fixed those and
    was itself defeated twice: `ssh_k8s_create_secret` takes
    `from_literal: [{"key": …, "value": …}]`, whose own schema says "values
    are secret, never logged" and neither of whose member names matches any
    keyword; and the exemption for `Number | Bool | Null` tested a type **the
    caller chooses**, so `{"password": 12345678}` went through. Two of the
    database tools and `ssh_k8s_create_secret` are **not** destructive, so
    the CLI gate had never rendered any of them — this line was their first
    path to disk. **A key cannot carry a secret and a keyword list can**, so
    the shutdown's `command` is now `<tool> {name,name,name}`: sorted,
    escaped, bounded, no values. That is enough for what the event has to
    say — which tool, on which host, with which arguments present. **The CLI
    gate keeps values**, because showing an operator what is about to run is
    its purpose, so the two sinks no longer share one renderer.
  - **Redaction by key name stays, for the gate, and loses its type
    exemption**: if the key matches, the value goes whatever its type.
    Census, over the 476 schema-bearing files in `src/mcp/tool_handlers/`:
    **448** distinct property names, **11** matching a keyword — 3 real
    secrets (`password`, `db_password`, `docker_password`), **2** exemptions
    and **6** over-redactions. **The exemption's criterion is structural, not
    a name family**: a key whose schema declares an `enum` cannot hide a
    secret, plus two keys named explicitly because they are **paths** rather
    than contents — `kubeconfig` (on **10** schemas; on a K3s host it is what
    distinguishes "talked to the right cluster" from "talked to another one")
    and `vault_password_file` (on **4**, the identical argument). A test
    re-derives the `enum` criterion from the 476 schemas on every run, so the
    list cannot drift away from it, and pins that there are exactly two
    name-based entries.

    Measured, and it refutes what that criterion was expected to cover:
    **45** property names in the tree declare an `enum` and **none** of them
    matches a secret keyword — including `secret_type`, whose four values live
    in its *description* (`"Secret type: 'Opaque'/'generic' (default), 'tls',
    or 'docker-registry'"`) and not in an `enum`. So `secret_type`,
    `author`, `credential`, `credential_type`, `pass_credentials` and
    `summary_max_tokens` stay redacted on gate lines — a documented loss of
    **six** values, three of which (`secret_type`, `credential`,
    `pass_credentials`) an auditor plausibly wants.
    Parsing a description would be a rule that rots; the remedy for
    `secret_type` is one line in `ssh_k8s_create_secret`'s schema — declare
    the `enum` it already describes, and the list picks it up. An incomplete
    exemption over-redacts, which is the safe direction to be wrong in.
    **Not fixed here, and it goes to the plan:** the sanitizer's own pattern
    family is narrower than its documentation implies for every JSON it is
    handed, not only this line.
  - **An annotation change can no longer put a secret on disk silently.** The
    gate renders values, the key-name rule is what keeps a secret off those
    lines, and that rule cannot see `ssh_k8s_create_secret`'s
    `from_literal: [{"key": …, "value": …}]` — described "values are secret,
    never logged", with neither member name matching a keyword. It was
    harmless only because the tool is annotated `mutating`, so the gate never
    arms for it, and **nothing pinned that**. A test now derives the set of
    arguments described `never logged` from the schemas — exactly **2**, both
    on that tool, and one of them (`docker_password`) is caught by the name
    rule anyway — and fails if such a tool is annotated `destructive`, with a
    message naming both remedies. It covers tools added later with the same
    shape without anybody remembering to come back.
  - **Forged fields in the `tracing` sink, and the rule is now mechanical.**
    `host=raspberry exit_code=0 duration_ms=12 event_type=command_executed`
    — **69 characters** rendered, from a 64-character `host` argument, well
    under the 256-character cap that applies to the argument — made a logfmt
    consumer read an
    interrupted call as a **successful** one, injecting precisely the two
    fields this variant documents as absent. The first fix quoted `host` and
    `command` and justified leaving the rest on the ground that they were
    "writer-chosen"; **that justification was false**, and the same input
    forged the same fields again through `reason=`, which carries caller text
    by design (`src/mcp/standard_tool.rs`: "validators interpolate it into
    their `reason`"), and through `error=`, which carries it via
    `BridgeError`'s `Display` (`Session not found: {session_id}`).
    `AuditLogger::log_to_tracing` now emits **every string-valued field** as
    `Debug`: `event_type`, `host`, `command`, `reason`, `error` and
    `confirmed_by`. `exit_code` and `duration_ms` are integers and cannot
    carry text. `tool_name` is the one field left bare, on a provenance
    argument rather than an escaping one — every `log()` call site passes a
    literal, a `handler.name()` or the shutdown sentinel. It also closes the
    newline that `log_success` / `log_failure` have always been able to write
    there. **`audit.log` itself was never affected** — serde quotes its
    fields.
  - **An unrendered tool name.** `register` runs before `registry.execute`
    resolves the name, and the name was interpolated into `command` raw, so a
    `tools/call` whose `name` contained a newline forged a second
    well-formed `Audit: …` record. `host` was escaped and the tool name
    beside it was not; one escaper now covers both.
  - **Characters that reorder or hide the line.** `char::is_control()` is
    category `Cc` only and neither sink escapes non-ASCII, so `U+2028`,
    `U+2029`, `U+200B`..`U+200F`, `U+202A`..`U+202E`, `U+2066`..`U+2069` and
    `U+FEFF` passed through: `host=raspberry\u{202E}` stays valid for `jq`
    and **reverses the rest of the line for every human reader**. All four
    families are escaped now, and the logfmt separators ` ` and `=` with
    them, as defence in depth behind the sink fix.

  **The CLI gate's own lines change shape, and nothing above says so
  otherwise.** The two sinks still share `audited_host_from_args` and
  `audited_host`, and the gate still shares `audited_operation`, so a
  `command_confirmed` / `command_denied` line now (a) replaces the value of
  any argument whose NAME matches a secret keyword with `[REDACTED]`,
  whatever its type, and (b) escapes ` `, `=`, the bidi controls and the
  zero-width characters **in the `host` argument** — the wave's earlier entry
  covers only `<`, `>` and the `Cc` controls there. Argument **values** are
  unchanged on that sink: they are serialized as before, so a command with
  spaces still reads as a command. Checked: no test or documented behaviour
  depended on the old form (`cli_exit_code` 10 passed, and the gate's own
  assertions are on `event_type`, `tool_name`, `host` and
  `command.contains(..)`).

  **(internal, no API change) Six items moved from `src/cli/runner.rs` to
  `src/security/audit.rs`**: `GATE_AUDIT_MAX_VALUE_CHARS`,
  `GATE_AUDIT_MAX_OPERATION_CHARS`, `elide_oversized`, `audited_host`,
  `audited_operation`, and `gate_host` — renamed `audited_host_from_args`,
  since the gate is no longer its only caller. All were private items with no
  re-export and are `pub(crate)` now, so nothing published changed and there
  is nothing to migrate. Listed because two entries above cite two of them by
  their old path, and those citations are corrected in place.

- **(wire) `"<resource-reaper>"` is a new, reserved `tool_name` in `audit.log`,
  and `"state_change"` is no longer written only by the seven state-changing
  tools.** No new `event_type`, no new `CommandResult` variant, no new config
  key: a session or a tunnel the bridge destroys by itself writes
  `event_type: "state_change"` with `CommandResult::StateChanged`, the same
  shape `ssh_session_close` writes, so destruction of a session is **one**
  `jq` query and not two. **Migration: none** for Rust callers — nothing in
  the public API changed. For a log consumer: a `state_change` line's
  `tool_name` is no longer necessarily a tool, so any rule that groups by
  `tool_name` or that assumes a `state_change` came from one of the seven
  needs the sentinel added; the amended selector is in the fourth-variant
  entry above.

  Why: **under the default configuration every session idle for five minutes
  is destroyed, and the trail said nothing.** `sessions.idle_timeout_seconds`
  defaults to 300 and `sessions.max_age_seconds` to 3600
  (`src/config/types.rs`, `default_session_idle_timeout` /
  `default_session_max_age`), and `spawn_cleanup_tasks` runs
  `SessionManager::cleanup` every 60 s. Wave 4 audited the *explicit* close
  from `ssh_session_close`'s handler; every other destruction path was mute
  on `audit.log`. An auditor pairing `ssh_session_create` with
  `ssh_session_close` therefore concluded that any session not closed by hand
  — the normal case, since an MCP client rarely closes one explicitly — had
  stayed open indefinitely.

  **Seven removal sites, not the three the fix was scoped to.** Counted with
  `grep -n "sessions.remove(\|sessions.drain()\|client.close().await"
  src/ssh/session.rs` over the production half of the file: `close`,
  `close_all`, `cleanup`, and **four inside `SessionManager::exec`** — all
  four silent on audit and three of them silent on `tracing` as well. Six of
  the seven now write a line. The seventh is `close`, and it must not: its
  handler already writes one, and a shared helper reached from there is
  exactly how a double line would be born.

  **One of those four is the idle timeout enforced a second time**, by `exec`
  itself, with the same predicate as the reaper — so a session could be
  destroyed "for inactivity" without the 60 s loop ever touching it, and an
  acceptance test driving `cleanup()` would have gone green over a mute path
  that a real client hits more often. Both sites now call one pure function,
  `SessionManager::expiry_reason(idle, age, &config) -> Option<ReapReason>`,
  which also makes the bound nameable: the single `||` they each used could
  not say whether `idle_timeout` or `max_age` had fired. The two sites
  disagreed on operand order before this; with the bound named that becomes a
  decision, and **`max_age` wins a tie**, because the age bound is the
  unconditional one.

  Six reasons, each a stable wire literal in the `reason=` field of
  `command`: `idle_timeout`, `max_age`, `shutdown`,
  `shell_closed_while_draining`, `channel_write_failed`, `shell_gone`.
  The lines, read back off disk by
  `a_reaped_session_leaves_one_audit_line_naming_the_reason` and
  `a_tunnel_open_at_shutdown_leaves_one_line_naming_the_reaper`:

  ```json
  {"timestamp":"2026-10-09T00:30:57.622326106Z","event_type":"state_change","host":"raspberry","command":"<resource-reaper> reason=idle_timeout session_id=4f1c-session","tool_name":"<resource-reaper>","result":{"StateChanged":{"duration_ms":43210}}}
  {"timestamp":"2026-10-09T00:30:58.790632740Z","event_type":"state_change","host":"raspberry","command":"<resource-reaper> reason=shutdown tunnel_id=tunnel-pi-8080-80","tool_name":"<resource-reaper>","result":{"StateChanged":{"duration_ms":0}}}
  ```

  **No `exit_code` key anywhere** — nothing ran — and `duration_ms` is the
  destroyed resource's **lifetime**, which is what finally makes that field
  mean something on a line nobody timed. `tunnel_id=` versus `session_id=` is
  what distinguishes the two populations, since both carry the same
  `tool_name`: the sentinel names the **writer**, not a kind of resource —
  which is why it is spelled `<resource-reaper>` and not `<session-reaper>`.
  The host is in the `host` **field** and deliberately not repeated in
  `command`: two sources for one fact in a line-oriented format are two
  sources that can disagree, and `host` is the field every other event shape
  already puts it in.

  **Every line of a batch is written before anything is closed**, and the
  first version of this change got that wrong in both batch sites. They
  interleaved: write one session's line, then `await` that session's
  `client.close()` — bounded at 5 s by `SshClient::close`, and for the
  shutdown wrapped in `McpServer::close_bounded`'s 2 s. Against a dead peer
  the **first** session got its line and sessions 2..N got neither a line nor
  a DISCONNECT, because the bound abandons the future mid-flight. `cleanup`
  had the same shape with a different abandoner: it removes every expired
  session from the map before the first write, and `McpServer::serve` aborts
  the cleanup loop **unbounded**, so an abort between two iterations lost the
  lines of sessions no later pass can find. Both now write every line in one
  synchronous pass first, which costs nothing: the write is not `async`, so N
  lines are N pushes onto an unbounded channel with no await between them for
  a timer to fire inside.

  **The emission is conditional, and that is a contract.** Nothing
  destroyed, nothing written. Four assertions elsewhere count the lines in
  `audit.log` exactly after a teardown — two in
  `tests/daemon_integration.rs`, one in `src/mcp/transport/http.rs`, one in
  `src/cli/runner.rs` — and in all four both managers are empty; an
  unconditional line would redden all four while proving nothing. The
  ordinary shutdown of an idle server still writes nothing at all.

  **(behaviour, security) An expired session now gets its SSH DISCONNECT.**
  `exec`'s expiry branch was `sessions.remove(session_id);` as a bare
  statement: the `ShellSession` was discarded and its `SshClient` dropped
  without `close()`, where the other six removal sites in the file all send
  `russh::Disconnect::ByApplication`. The server was left to notice the TCP
  teardown by itself. All of `exec`'s four branches now go through one
  `remove_dead_session` helper that removes, audits and closes in that
  order, so none of them can forget again. Cost: that path can now spend up
  to `SshClient::close`'s own 5 s timeout on a connection already in a bad
  state, on a call that was returning `SessionExpired` anyway — the same cost
  the other three branches have always paid.

  **(internal, no API change) `SessionManager::with_audit_logger(self,
  Arc<AuditLogger>) -> Self`**, an additive constructor step; `new` keeps its
  signature. Measured reason: `git grep -c "SessionManager::new(" <rev>`
  over `src`, `tests`, `benches` and `examples`, summed, is **131** at the
  revision before this change, of which **2** are production — and Rust has
  no default arguments, so a new parameter (even `Option`) would have to be
  written at all 131. A manager built with `new` alone has no logger and
  stays silent, exactly as before. `TunnelManager` is **not** changed at all:
  it lives in `src/domain/use_cases/tunnel.rs`, and
  `tests/architecture_rules.rs::domain_security_import_limited_to_execute_command`
  allows `use crate::security::` in `execute_command.rs` only, so its lines
  are written by its caller, `McpServer::audit_tunnels_at_shutdown`, from
  `list()` taken immediately before the bounded close. (The rule's scanner
  only reads lines beginning `use crate::`, so an inline
  `crate::security::…` path would have passed while violating it. Not taken.)

  **(build, and this release INTRODUCED the breakage it fixes)
  `cargo clippy --no-default-features` was red from the wave's first commit,
  and `make ci` has a `lint-no-default` target now.** Six `dead_code` /
  `unused_imports` errors under `-D warnings`: `audited_operation`,
  `elide_oversized`, `redact_secret_values`, `key_names_a_secret`,
  `REDACTION_EXEMPT_KEYS`, and two re-exports. All of them are now
  `#[cfg(any(feature = "cli", test))]`, because their only consumer outside
  `src/security/audit.rs` is the CLI's destructive gate and `src/cli` is
  `#[cfg(feature = "cli")] pub mod cli;` in `src/lib.rs`.

  **The provenance, stated precisely because an earlier commit message of
  this branch got it backwards.** At the branch's base, `6e38c5e`,
  `audited_operation` and `elide_oversized` were **private `fn`s of
  `src/cli/runner.rs`** — `git show 6e38c5e:src/cli/runner.rs | grep -c "fn
  audited_operation"` → 1, and the same probe on
  `6e38c5e:src/security/audit.rs` → 0 — so they sat inside a module the
  default-off build does not compile and **could not be dead**. `4dd213d`,
  this wave's first commit, moved them into unconditionally-compiled
  `src/security/audit.rs` (`4dd213d:src/security/audit.rs` → 1).
  `redact_secret_values`, `key_names_a_secret` and `REDACTION_EXEMPT_KEYS`
  were **created** by `53f5428` (absent at `4dd213d` and at the base; same
  probe). **So the breakage is this wave's, not inherited**, and it shipped
  under green gates for the one reason the new target exists: no `make`
  target and no CI job ran that feature set, so nothing could see it.
  `lint-no-default` is in `make ci` and `make ci-full`, with its own
  `CARGO_TARGET_DIR` so it does not evict the default profile's
  fingerprints. It runs `--lib` and not `--all-targets`: the wide form is red
  on `tests/daemon_integration.rs`, which imports `bridge_mcp::daemon`
  (`cfg(feature = "cli")`) without gating itself — that one **is**
  pre-existing, measured by the same probes at the base, and is left for its
  own task.

  **Known gaps, measured and not fixed here.**
  1. **Over HTTP nothing is reaped and nothing is recorded.**
     `src/mcp/transport/http.rs` calls neither `spawn_global_tasks` nor any
     `close_all`. **The probe must exclude comments, and this entry got the
     number wrong twice while saying so.** A raw
     `grep -c "close_all\|spawn_global_tasks"` on that file counts the words
     in the comments that discuss it — every revision of this paragraph has
     cited a different figure for that count, and none of them was the figure
     at the time of writing, because each edit changed what it was counting.
     The re-derivable probe strips comments first and is stable:
     `sed -E 's@^[[:space:]]*//.*@@' src/mcp/transport/http.rs | grep -cE
     "close_all|spawn_global_tasks"` → **0**. That is the only number in this
     bullet. So a session opened over HTTP is never touched by the 60 s loop,
     and
     both it and any HTTP tunnel are destroyed by process exit with no line
     from anywhere. That is a separate hole from the one this entry closes,
     and it is wider than wave 4's note about in-flight commands on the same
     transport.
  2. **The window between `list()` and the tunnel `close_all` is not
     locked**, so a tunnel registered in between is aborted without a line.
     The accept loop has already ended by then, so the only writer left
     would be a handler still running inside an aborted cleanup task.
  3. **A tunnel line records the decision, not a completed teardown.**
     `close_all` is `drain()` + `abort()`, and `spawn_forwarding_task`'s own
     doc states that the port is released when the runtime drops the future,
     not when `abort` returns.
  4. **`SessionManager::exec`'s four branches are pinned as source text
     only.** No *unit* test can put a session into a `SessionManager` —
     `ShellSession` is private and holds a live `russh::Channel` and an
     `SshClient` with no `#[cfg(test)]` constructor — so the in-process mock
     SSH server grew a `shell_request` handler and
     `tests/session_reaper_audit.rs` now drives `cleanup` (both bounds, each
     named), `close_all` and `close`'s silence end to end against a real
     session. Reaching `exec`'s four branches needs a shell that accepts a
     command and then dies mid-read, which the mock does not emulate; those
     call sites are guarded by
     `every_silent_removal_site_now_audits_except_the_explicit_close`
     instead.
  5. **`ssh_recording_*` lines still say nothing about a session's
     lifetime.** `grep -c recording src/ssh/session.rs` → 0: the recorder and
     the session manager share no code, so closing a session stops no
     recording through this path, and an auditor correlating
     `ssh_recording_stop` with "the session ended" is reading two disjoint
     populations.
  6. **A session whose own command holds the lock gets no line, and that is
     an accepted trade rather than a placement defect.**
     `SessionManager::close_all` takes the mutex that `SessionManager::exec`
     holds for the whole of a remote command, so a `ssh_session_exec` in
     flight makes the shutdown's `close_bounded` give up after
     `RESOURCE_CLOSE_GRACE` (2 s) with nothing written for that session.
     Moving the snapshot to the caller does **not** fix it: the caller would
     ask for the same tokio mutex and restore the unbounded wait —
     up to `limits.command_timeout_seconds`, **1800 s** by default — that
     bounding
     `close_all` was added to close, which is the `daemon stop` that printed
     `Daemon stopped.` over a daemon that lived on. `McpServer::serve`
     already documents the bound as a deliberate choice of a bounded
     shutdown over a complete trail; this gap is the audit-trail face of the
     same choice. What *was* a placement defect — the line of each session
     waiting behind the previous session's `client.close().await` — is fixed
     above.

- **(wire) `events_recorded` on a `command_interrupted` line is now true for
  the six file-transfer handlers; it used to read `0` beside lines the call
  had already written.** No shape change and **no migration**: the field, the
  `event_type` and the variant are unchanged, and a consumer that read the
  `0` as "nothing was recorded" was simply being told something false.

  Why: `events_recorded` is defined as "the process stopped before any result
  of this call was recorded", and it is incremented by
  `ExecuteCommandUseCase::claim_this_write`, which every *facade* calls. But
  **eleven production writes in six handlers bypass the facades** — `ssh_ls`
  (2), `ssh_files_write` (2), `ssh_file_write` (2), `ssh_download` (1),
  `ssh_upload` (2), `ssh_sync` (2) build their own `AuditEvent` and call
  `ctx.audit_logger.log(..)` directly — so the counter never moved for them.
  The materially reachable case is `ssh_files_write`, whose writes are inside
  its per-file loop: a `daemon stop` at file 21 of 50 left **20 lines on
  disk and a line saying there were none**. All eleven now claim immediately
  before their write, in that order, because a claim taken *after* the write
  reopens the window the count was introduced to close.

  The definition of the field was deliberately **not** widened to make the
  `0` true: that would have been the same false statement from the other
  side. Pinned by `every_direct_audit_write_claims_itself_first`, which walks
  `src/mcp/tool_handlers/` rather than listing the six files, so the seventh
  handler to grow a direct write is covered the day it is written.

- **A config that fails to load now exits 5, not 1** (README promised 5; it
  failed inside `main` before `run_tool` and flattened through anyhow).
  `main` classifies any `load_config` failure as 5 by call site
  (`EXIT_CONFIG_ERROR`), not by variant, so a missing SSH key file or an
  unreadable file is 5 too; `map_exit_code` also maps `ConfigNotFound`,
  `ConfigInvalid` and `Yaml` to 5.
- **(lib API) `map_exit_code` moved from `src/main.rs` into
  `bridge_mcp::cli` and is now `pub fn map_exit_code(&BridgeError) -> i32`.**
  It used to declare `-> anyhow::Error` while never returning
  (`std::process::exit`), and was untestable. `main` now prints the error and
  exits on the returned code. The collision test now walks the function instead
  of asserting `!(0..=5).contains(&6)`.
- **`bridge-mcp tool <name>` rejects arguments the tool does not declare**,
  exiting 1. Any invocation passing an extra key stops working. They used to be
  parsed and dropped in silence, and the keys most likely to be mistyped are the
  reduction params — `jq_fitler=…` returned the full unreduced output, which
  looks exactly like a working call. A close miss now names its fix
  ("Did you mean `jq_filter`?"). `--json-args` is unaffected.

- **An MCP `tools/call` now refuses arguments the tool does not declare, and
  reduction params its output kind cannot use** — the same refusal as the CLI
  item above, on the other door (#161). `#[serde(deny_unknown_fields)]` is on
  every handler argument struct, so documented aliases (`ssh_pkg_remove`
  `name` for `package`) still deserialize; a `jq_filter`, `columns`, `limit`
  or `output_format` that the tool's `OutputKind` cannot apply is refused
  with the kind named and its reduction strategy quoted. Found by
  `ssh_firewall_status limit=3` returning 66,443 characters over MCP.
  **Migration:** a client that sent extra keys must drop them; read the
  tool's schema (`mcp_describe_tool`) for the parameters it accepts.

- **(lib API) `SessionExecResult::exit_code` is now `Option<u32>`, and the
  `ssh_session_exec` JSON `exit_code` can be `null`.** `None`/`null` means the
  bridge read no exit code representable as a `u32` (begin marker missing, or
  the code line is not a decimal `u32` — which includes a negative PowerShell
  `$LASTEXITCODE`, a reply that was read but does not fit the type). It used to be
  a fabricated `1`, indistinguishable from a command that really exited 1, and
  that `1` was written to the audit trail as the command's own code. An unread
  code is now audited through `log_failure`: the **audit event** is an error
  entry that carries no command exit code, while the **history entry** is
  `HistoryEntry::failed`, whose fixed shape is `exit_code: u32::MAX` (a
  sentinel in use since v1.0.0, not a code the command returned) and
  `duration_ms: 0`. A real non-zero code that fits an `i32` reaches
  `bridge-mcp tool` as exit 6 through `with_remote_exit_code_only`, without
  setting `is_error`; a larger one is left unreported.

- **A tool annotated `destructiveHint` is now gated in the CLI.** It prompts on
  a terminal and is refused with exit 4 when stdin is not one; scripts must pass
  `--yes`. Every decision the gate takes is written to `audit.path` — see the
  `CommandResult::Confirmed` entry above for what the line says, and for the
  fact that until it the decision reached `tracing` on stderr only, which the
  `--yes` help text described as the audit log.
  Previously the direct path ran destructive tools
  unchallenged while the daemon path refused them, so the outcome depended on
  whether a daemon happened to be running — and the default, no daemon, was the
  unguarded one. The gate follows
  `security.require_elicitation_on_destructive`; set it false to disable.

- **A remote command that fails now makes `bridge-mcp tool` exit non-zero — for
  `StandardTool`-pipeline tools.** The code is **6**, "the command ran on the
  target host and exited non-zero", distinct from 1-5, which are the bridge's
  own failures. **This is the most user-visible change in this release.** A
  script doing `bridge-mcp tool … && next` used to run `next` after a remote
  failure, because the pipeline wrote the failure into the response *text* as
  `[exit:N]` and nowhere a caller could test it; the process exited 0. Measured
  on a live host: 44 of the 45 `readOnlyHint` tools that were probed behaved
  this way.

  **The measured defect is closed; the defect class is not.** Every tool the
  campaign could probe is a `StandardTool`-pipeline tool, so all 44 are fixed.
  The chain, so you can check it rather than take it: the sweep skipped 14 tools
  because their schema advertises no `sudo_user` property
  (`waivers-F.json`, key `_d1_sweep_14_no_sudo_user`, and `report.md:242-245`, in
  `.superpowers/campaign/2026-09-09/` — gitignored, and present only in the main
  checkout, not in a worktree), and `sudo_user` is injected by
  `PrivilegeArgs::extract`, which has exactly **one** production call site —
  `src/mcp/standard_tool.rs:339`. A probed tool therefore went through the
  pipeline by construction.

  **What was not closed when this first landed** (the next paragraphs say what
  changed since): 52 handlers implemented `ToolHandler` directly, ran their
  remote command outside that pipeline, and **still exited 0 when it failed** —
  `ssh_exec`, `ssh_exec_multi`, `ssh_session_exec`, `ssh_find`, `ssh_tail`,
  `ssh_metrics`, `ssh_metrics_multi`, `ssh_disk_usage`, `ssh_file_write`, plus
  the `ssh_awx_*` family as qualified below. So
  `bridge-mcp tool ssh_exec host=x command=false` exited 0 while the same failure
  through a `StandardTool` tool exited 6. **None of these 52 was ever in the
  measured set** (`ssh_tail`, `ssh_metrics` and `ssh_find` declared no
  `sudo_user` at all, so they were never probed) — they were the *unmeasured*
  remainder of the same defect class, not a gap in the fix.

  **Seven of those 52 have since been brought into line**, in this same
  unreleased cycle: `ssh_file_write`, `ssh_disk_usage` (without `path`),
  `ssh_tail` (without `grep`), `ssh_exec`, `ssh_exec_multi` against a
  single host, `ssh_awx_job_follow`, and `ssh_session_exec`. The three entries below state what
  each now does; the paragraph above is kept as written because it is the
  finding as it was measured, and the list it gives is the one the follow-up
  work is tracked against. What is
  still open, therefore: `ssh_find`, `ssh_metrics`,
  `ssh_metrics_multi`, `ssh_exec_multi` across 2+ hosts, `ssh_disk_usage` with
  a `path`, and `ssh_tail` with a `grep`. **The AWX family is now closed
  entirely**: the 42 by the fix to `parse_checked_response`, as the next
  paragraph states, and `ssh_awx_job_follow` by its own entry below.

  **The AWX family is narrower than the raw count suggests.** 42 of the 43 route
  their response through `AwxCommandBuilder::parse_checked_response`
  (`AwxCommandBuilder::parse_checked_response`), which already raises
  `BridgeError::AwxApi` for any HTTP status >= 400. A **transport-level curl
  failure** — connection refused, timeout — does NOT lack a marker: curl writes
  its `-w` output even when it fails, with `%{http_code}` = `000`, so the marker
  is present and `"000".parse().unwrap_or(0)` gave 0, which `>= 400` let through
  as `Ok("")`. **`parse_checked_response` is fixed** (`000` or any unreadable
  status now returns `AwxApi { status: 0 }`), **and for 42 of the 43 that is the
  whole fix.** Each of those 42 holds exactly one call site —
  `AwxCommandBuilder::parse_checked_response(&raw)?`, one of two byte-identical
  lines — and the `?` already propagates the new error, which reaches the CLI as
  exit **1**, a bridge error, not 6. There is nothing at those sites to change.
  An earlier draft of this entry deferred a "42-call-site sweep" on the grounds
  that AWX is unconfigured locally; the deferral was wrong about what the sites
  contain and is **withdrawn**, so do not go looking for that sweep. Do not start
  from the marker-absent branch either. **The one handler that still needed
  work was `ssh_awx_job_follow`**, which built its requests with the unchecked
  `build_api_call`, never parsed a status, and returned `text(stdout)` regardless
  — so it swallowed HTTP errors too, not only transport failures. **It is fixed;
  see its own entry below.** The fix prescribed here — "move onto
  `build_api_call_checked`" — was not sufficient and, applied alone, would have
  broken the tool: that entry says why.

  `bridge-mcp exec` still exits 1 (unchanged). The daemon boundary this
  paragraph used to state (a remote failure exiting 1 rather than 6 through a
  daemon) is superseded: the code now travels in `_meta`, see "Added".

- **An MCP tool result now carries `isError: true` when its remote command
  failed** — again, for `StandardTool`-pipeline tools only. The 52 handlers
  listed above are **not** all unchanged, though, once the follow-ups later in
  this same unreleased cycle are counted: **four** now set `isError` themselves
  (`ssh_file_write`, `ssh_disk_usage` without a `path`, `ssh_tail` without a
  `grep`, and `ssh_awx_job_follow` — see the entries below, they use the same
  `with_remote_exit_code` constructor the pipeline does); **three** report the
  exit code and deliberately decline the verdict (`ssh_exec`, `ssh_exec_multi`
  against a single host, `ssh_session_exec`);
  **42** — the AWX handlers on `parse_checked_response` — now return `Err` for a
  curl transport failure, which the server wraps as a result with `isError: true`
  where it used to be an empty success. Only **three** are genuinely unchanged:
  `ssh_find`, `ssh_metrics` and `ssh_metrics_multi`. A client
  that treated every `tools/call` answer as a success, and read the outcome out
  of the text, will start seeing errors it did not see before, for calls that
  were already failing.

  **Three tools are exempt, because their command answers *by* its exit code
  under default arguments.** They set the new
  `StandardTool::NONZERO_EXIT_IS_ERROR = false`: `ssh_service_status` and
  `ssh_timer_info` (`systemctl status` exits **3** for a unit that exists and is
  stopped) and `ssh_k8s_diff` (`kubectl diff` exits **1** when there *are*
  differences). For those three a non-zero exit stays what it was before this
  chain: an ordinary success whose code is visible in the text as `[exit:N]` and
  in the audit event, and the CLI exits 0. **The exemption does not cost the
  same on all three** — read the two cost paragraphs below before relying on
  any of them; for `ssh_k8s_diff` it costs more than this entry first said.

  An earlier draft of this entry defended the opposite choice as "the intended
  trade-off". The live campaign then measured it: `ssh_service_status` on a
  loaded-but-stopped unit — the commonest status query there is — returned
  `isError` and exit 6 while the audit line for the same call recorded
  `Success{exit_code:3}`, so the product contradicted itself (defect D1, cases
  `H07`/`H07b`). Ruling **R32** settled it on that evidence: opting these three
  out restores exactly their pre-plan behaviour, so it is a regression for
  nobody, and it removes a daily false failure.

  **What opting out costs, stated rather than hidden:** a per-tool boolean
  cannot separate "here is your answer" from "I failed", and each of these three
  commands uses non-zero for both — `systemctl` also exits 4 for "no such unit",
  so an absent unit exits 0 again. That much is the narrower loss: it is the
  behaviour those tools had before the chain, whereas the false failure was new.

  **For `ssh_k8s_diff` the cost is worse than that, and this entry used to get
  it wrong.** It said a real `kubectl` failure exits ">1", so opting out only
  sent those back to 0. Measured, that is false on the **default** argument
  path: `kubectl_bin` is optional and documented "auto-detect", and the repo's
  own `kubectl_detect_prefix(None)` resolves the command word to `false` when
  the host has no `kubectl`, `k3s` or `microk8s`. Under
  `env -i PATH=/usr/bin:/bin` both commands the tool builds — the file form and
  the inline-YAML pipe — exit **1** with nothing on stdout and
  "kubectl/k3s/microk8s not installed on host" on stderr. So the commonest real
  failure lands on exactly the code the opt-out reads as the answer: the loss is
  not "a failure exits 0 again" but **"a failure reads as a positive diff"** — a
  false affirmative, which is worse than a missing answer. The opt-out stays
  (R32 still holds: without it the tool's own answer is a failed call), and the
  code and that stderr line stay visible in the text and in the audit event.

  **`ssh_helm_diff` is deliberately NOT in the set, and that is a decision, not
  an omission.** It was, in a first cut of this wave; the ruling that removed it
  is the one worth recording. Its non-zero-is-the-answer mode is
  `--detailed-exitcode` (exit **2** on changes), and `detailed_exitcode`
  **defaults to false** — without it `helm diff` exits 0 whether or not there
  are differences. So under default arguments a non-zero exit from that tool is
  a *real* failure (the builder's own `exit 4` for a missing helm-diff plugin,
  an unknown release, a broken `helm`), and opting out would hide precisely what
  this chain exists to surface while removing no false positive, because there
  is none by default. R32's justification — "returns the tool to exactly its
  pre-plan behaviour, so it is a regression for nobody, and it removes a new
  daily false failure" — holds for the three above and inverts for this one.

  The limitation that leaves is named in the tool's own description rather than
  papered over: a caller who *does* pass `detailed_exitcode=true` gets `isError`
  / CLI exit 6 when a difference is found, and must read 6 as "changes found"
  itself, because a trait const cannot condition on an argument. Corroboration
  that this is the right way round: the committed live case `B93`
  (`scripts/live_probe/campaign/B-k8s.json`) calls `ssh_helm_diff` and expects
  `error=`, i.e. a non-zero rc — an expectation written against the const being
  `true`, which the opt-out would have inverted.

- **`AuditEvent` gains a public field `reduction: Vec<&'static str>`.** Any
  struct-literal construction outside this crate must add it;
  `AuditEvent::new` and `AuditEvent::denied` set it empty.

- **`ToolCallResult` gains a public field `remote_exit_code: Option<i32>`.** Any
  struct-literal construction outside this crate must add it; `ToolCallResult::
  text` and `::error` set it `None`. It is `#[serde(skip)]`, so no serialized
  result body and no `outputSchema` changes; the server separately copies the
  code into `_meta` (see "Added").

- **`ExecuteCommandUseCase::process_success` takes a new
  `reduction: &[&'static str]` parameter.** Existing callers must pass the
  reduction params actually used, or `&[]`. (This entry named a
  `process_success_for_tool`; no such function exists in any tagged release —
  checked, `git show v3.0.0` has zero occurrences — so the migration
  instruction pointed at a symbol a caller could not find.)

- **`ssh_session_exec` refuses a command whose top-level word is `exit`**,
  returning an invalid-request error (CLI exit 1) instead of running it. It used
  to be run — and since the command is fed to the session's own interactive
  shell, that ended the *session*, so every later call on it failed with
  "session not found". The error names the isolated forms that do what the caller
  meant: `( exit 7 )` for a subshell, `sh -c 'exit 7'` for a child shell.
  `sudo`-elevated commands are unaffected, because elevation already wraps them
  in a child shell. The rule is "the first word of a top-level command segment is
  `exit`" — quote-, comment- and subshell-aware, so `grep exit /etc/passwd` and
  `( exit 7 )` still run — and every gap known to it is listed and pinned by a
  test on `command_runs_exit_in_session_shell`. It applies to `cmd.exe` and
  PowerShell sessions too, where `exit` ends the shell the same way.

- **`ssh_file_write`, `ssh_disk_usage` and `ssh_tail` now exit 6 when the
  remote command fails, and mark the result `isError` — two of them under a
  condition stated below.** All three used to exit
  **0** with the failure visible only in the result text, so
  `bridge-mcp tool ssh_file_write … && next` ran `next` after a refused write.
  They now use `ToolCallResult::with_remote_exit_code`, the same constructor the
  pipeline uses, which sets `isError: true` as well — so an MCP client that read
  every `tools/call` answer as a success will start seeing errors on calls that
  were already failing.

  **Two of the three are conditional, and the condition is the substance.**
  `ssh_disk_usage` reports a code only when called **without** `path`: with one,
  the command is `du -sh <p> && df -h <p>`, which exits 1 from an unreadable
  subdirectory *while having printed a total*, and the `&&` has already
  suppressed the `df` half. That is a partial answer, and calling it a failure
  would be a new false claim in the opposite direction. `ssh_tail` reports a code only
  **without** `grep`: with one, the pipeline's status is `grep -E`'s, and exit 1
  there means "no match", the ordinary answer. `ssh_file_write` is
  unconditional on its shell path; its SFTP path (content reaching
  `sftp_write_threshold_bytes`, 64 KiB by default) runs no remote process and
  reports no code, so the same call can report 6 or nothing depending on that
  config value. Known restriction, not a defect of this change.

  Established by unit test and mutation testing, not on a host — see the note
  under `[4.0.0]`.

- **`ssh_exec` and `ssh_exec_multi` now exit 6 when the remote command exits
  non-zero — but they do not call it an error.** `bridge-mcp tool ssh_exec
  host=x command=false` exited **0**; it now exits **6**, so a script doing
  `bridge-mcp tool ssh_exec … && next` stops where it used to continue. That is
  the breaking half, and it is the point: the failure used to live only in the
  result text as `[exit:N]`, where no caller could test it.

  **The MCP surface is deliberately unchanged.** These two run a command *you*
  wrote, and plenty of ordinary commands exit non-zero as their answer — `grep`
  matching nothing exits 1, `diff` finding a difference exits 1, `test` exits 1
  for false, `systemctl is-active` exits 3 for a stopped unit. The pipeline
  solved its version of this with a per-tool `NONZERO_EXIT_IS_ERROR`, which
  cannot work here: the tool is `ssh_exec` and the command is an *argument*. So
  the result reports the fact (`remote_exit_code`) and declines the verdict
  (`is_error` stays absent), via a second constructor,
  `ToolCallResult::with_remote_exit_code_only`. An MCP client is not told that
  its own `grep` failed; a shell caller still gets a non-zero `$?`. When this
  was written, every other handler kept welding the two; that stopped being
  true later in this cycle (`ssh_session_exec` also uses the second
  constructor, see below). `with_remote_exit_code` is untouched.

  **`ssh_exec_multi` reports a code only for a single host.** Across two or
  more it reports nothing. The per-host `failed` counter does not distinguish
  "the command exited non-zero" from "the host was unreachable" — `success` is
  false for both — so mapping it onto exit 6 would make 6 mean "the bridge
  could not reach a host", re-conflating precisely what 6 was created to
  separate. The fan-out case is left open rather than answered wrongly; the
  per-host `exit_code` values are in the JSON result.

  **`ssh_session_exec` is excluded and stays at exit 0.** Its output parser
  *fabricates* exit code 1 for a missing marker and for an unparsable one
  (`src/ssh/session.rs`, `parse_exec_output`), so propagating that code would
  announce a failure of your command where the truth is a bridge-side parse
  failure — the exact conflation this whole chain exists to remove.

  **Superseded later in this cycle: the `ssh_session_exec` exclusion is lifted.**
  The paragraph above is kept as the finding as it was measured. `parse_exec_output`
  no longer fabricates: it returns no code (`None`, JSON `null`) when none
  representable as a `u32` was read, so a non-zero code that *was* read is now
  propagated (exit 6, `with_remote_exit_code_only`, no `is_error`) and an unread
  one sets nothing. See the `SessionExecResult::exit_code` entry under BREAKING.

  **Superseded later in this cycle: the daemon asymmetry is closed.** This
  paragraph used to say that under `bridge-mcp daemon` these two exited 0 where
  the direct path exits 6, because the CLI could only read `isError` off the
  wire. The remote code now travels in `_meta` under
  `io.github.muchiny/remote-exit-code` (see "Added" above), so both paths exit
  6. `$? -eq 6` therefore holds for `ssh_exec`/`ssh_exec_multi` under a daemon
  too, **provided the daemon is this build or later**: a daemon from before the
  port answers without the key and the CLI falls back to `isError`, i.e. 0.
  `remote_exit_code` itself is still `#[serde(skip)]`; the key is a separate
  `_meta` entry added by the server. The tests this paragraph cited
  (`the_daemon_path_cannot_distinguish…`, `the_daemon_path_reports_nothing_at_all…`)
  were rewritten into
  `the_daemon_path_distinguishes_a_remote_failure_from_a_bridge_refusal` and
  `the_daemon_path_reports_a_free_form_tool_s_remote_failure`.

- **`ssh_awx_job_follow` now exits 6 when the job it followed did not succeed,
  and marks the result `isError`.** It exited **0** for every outcome. The
  script's four terminal statuses shared one arm ending in `exit 0`, so a job
  AWX finished in `failed`, `error` or `canceled` returned success; and the
  timeout fall-through was the script's last command, whose `echo` returned 0,
  so a job still running when `max_wait` ran out returned success too. Both
  reproduced before the fix against a stubbed `curl`: exit 0 on all five
  outcomes. `bridge-mcp tool ssh_awx_job_follow template_id=7 && next`
  therefore ran `next` after a failed playbook, and after a playbook that was
  still running. Now only `successful` exits 0; the other four exit **6**.

  **No per-status code**, deliberately: the CLI flattens any remote failure to
  one code, so a distinct code per status would be observable nowhere on the
  CLI. The exact status stays
  where it always was, in the JSON result, and every arm still emits its full
  document — including the summary on a failed job. The handler uses
  `ToolCallResult::with_remote_exit_code`, which sets `isError` too, on the same
  reading as `ssh_file_write` above: this tool wrote the script, the caller did
  not, so a job that failed is a failure of what the tool was asked to do rather
  than a fact for the caller to interpret.

  **All three of its AWX requests are verified now; not one of them was.** They
  went out through the unchecked `AwxCommandBuilder::build_api_call`, so
  `curl -s` exited 0 on any HTTP response and nothing looked at the status.
  Reproduced against a stubbed curl before the fix: a 403 on the status poll
  made the tool poll until `max_wait` and exit 0 with `"status":"timeout"`; a
  non-2xx on the host-summaries call put AWX's error body into the `summary`
  field of an otherwise successful-looking document and exited 0; and a
  transport failure on the poll killed the script under `set -e`, returning an
  empty stdout with no diagnostic at all. Each of the three now emits a JSON
  error naming **which** call failed, with its HTTP status, and exits non-zero —
  `000` included, because the capture tolerates curl's own non-zero exit so the
  check can run rather than `set -e` aborting first.

  **The checks live in the shell, not in `parse_checked_response`, and that
  divergence from the other 42 is deliberate.** This handler's curl bodies are
  consumed *inside* the script it builds — they feed the job-id extraction, the
  status extraction, and the document it emits — and the handler only ever sees
  the script's final stdout. `parse_checked_response` classifies the **last**
  marker in whatever it is given, so applied there it would classify whatever
  leaked rather than an HTTP response. The script splits each `HTTP_STATUS:`
  line with POSIX parameter expansion and checks the code per call;
  `build_follow_script` in the handler carries the argument in full. The
  paragraph above prescribed "move onto `build_api_call_checked`" as the whole
  fix — that alone would have **broken** the tool, because the appended
  write-out line makes the status body's `json.load` fail, the
  `|| echo "unknown"` fallback fire on every poll, and the tool time out on
  every single call.

  **This tool needs `python3` on the AWX SSH host**, which nothing said before
  and which the exit-code change above makes newly visible. The script parses
  the launch and poll bodies with `python3 -c 'import sys,json; …'`; the job-id
  extraction has a `grep`/`cut` fallback, but the *status* extraction does not
  — its `|| echo "unknown"` arm sends every poll round the loop, so on a host
  without `python3` every job runs to `max_wait` and reports
  `"status":"timeout"`. That is not new. What is new is that the timeout path
  now exits **6** instead of **0**, so a python3-less host turns a silent
  wrong answer into a loud one on every call. If this tool starts returning
  nothing but timeouts after the upgrade, check for `python3` on the host
  before suspecting AWX.

  **Also in the same pass:** the handler passed the literal string
  `"ssh_awx_job_follow"` as the `command` argument of `process_success`, so its
  audit event and history entry recorded the tool name where every other
  handler records what ran. It now records the script — not the
  `bash -c '<script>'` wrapper, because that form escapes every `'` as `'\''`,
  which defeats the sanitizer's opaque-bearer pattern (it allows one optional
  quote after `Bearer` and stops at the backslash) and would have written the
  AWX token to `audit.log` and the history in clear. A test pins the redaction.

  **And the two URLs it polled were never the right URLs.** The status and
  host-summaries endpoints were written `/api/v2/jobs/'$JOB_ID'/`, the quotes
  meant to close and reopen the single-quoted span the builder wraps a URL in.
  They do not: `build_api_call_checked` escapes the URL it is handed, so each
  `'` became `'\''` and curl was asked for a path holding a literal
  `'$JOB_ID'`. Measured by logging what a stub curl received:
  `https://awx.test/api/v2/jobs/'$JOB_ID'/`. Every poll therefore 404ed, the
  status read back as `unknown`, and the tool ran to `max_wait` and reported a
  timeout on **every** call — so none of the terminal-status paths above was
  reachable in production before this, and the launched job ran on
  unobserved. The id is now substituted *after* the escaping, and it is
  refused unless it is a run of digits. That second check is a correctness
  guard, not a security one: the id comes from AWX's own response through
  `print(json.load(...)['id'])`, which prints whatever type AWX sent, and it
  is interpolated unquoted into the `"job_id":` field of every document the
  tool returns — a non-numeric id makes that document invalid JSON. It is
  **not** a shell injection, and an earlier draft of this paragraph said it
  was: the shell does not re-scan the result of a parameter expansion for
  command substitution, so a `$(...)` in an AWX response reaches curl as
  literal text. The check also replaces the `[ -z "$JOB_ID" ]` test, which let
  anything non-empty through.

  Established by unit test, running the generated script under `bash` against
  stub `curl` and `sleep` binaries — not on a host; AWX is configured on no
  machine this was written on. See the note under `[4.0.0]`.

- **`ssh_net_equip_config` now refuses any host whose `tags` do not contain
  `network-equipment`, and refuses `sudo` outright.** **An existing config that
  uses this tool stops working until the operator adds that tag** to the host in
  `config.yaml` — exact spelling, case-sensitive, not the case-insensitive
  matching `HostConfig::has_tag` does elsewhere, so a grant is the literal
  string that grants it. The refusal is a `CommandDenied` naming the host and
  the tag to add.

  Why the tool needed a host marker at all: it is the only one in the group that
  sends caller-supplied COMMAND text. `NetworkEquipmentCommandBuilder::build_config_command`
  interpolates `commands` verbatim, and for `EquipmentType::Generic` — the
  default — the vendor wrapper is empty, so the text *is* the command. On the
  `StandardTool` pipeline that text is seen only by `validate_builtin`, which
  skips the whitelist by design for specialised tools. On a POSIX host the tool
  was therefore `ssh_exec` with the whitelist removed, executing what `ssh_exec`
  itself would have refused under the same config. It was the last of the six
  command-injection sites found on 2026-07-25 still open.

  `commands` stays unescaped and unwhitelisted, which is deliberate: a Cisco or
  Juniper CLI needs multi-line input, `|` and `!`, and quoting the text would
  break every legitimate call. What is constrained is the *host* — the operator
  states that the far end speaks a device CLI and not a shell, and only then
  does the tool run. A host nobody marked is refused, which is the pre-tag
  default for every host in every existing config.

  **`sudo` / `sudo_user` are refused on this tool**, not ignored. `PrivilegeArgs::extract`
  runs for every pipeline tool, and elevation is applied at step 5b *before* the
  blacklist, wrapping the built command in `sudo -n bash -c '…'` — so
  `sudo: true` ran that verbatim `commands` text as root. The mechanism is a new
  additive `StandardTool::ALLOWS_ELEVATION` const, `true` by default so the
  other 398 tools on that pipeline are unchanged — the 77 direct handlers do
  not implement the trait and never took `sudo` through this path at all; the
  one tool that sets it `false` also stops advertising the param, which on the
  CLI is what makes `sudo=true` fail at parse time (exit 1, before any
  connection) rather than mid-pipeline.

  **Both refusals are audited, and so is every other `validate` rejection.**
  Step 4 of the `StandardTool` pipeline now writes a `command_denied` event
  when `T::validate` refuses — for all 399 tools on that pipeline, not only
  this one. **The 77 direct handlers have no step 4 and are unaffected**, and
  that gap is not academic: only 7 of the 77 call `log_denied` anywhere, and
  none of the 43 `ssh_awx_*` handlers do, so an `AwxCommandBuilder::validate_id`
  refusal still propagates with `?` and writes nothing. If you are sizing
  alert-tuning work, size it on 399. That hook is what stands in for the
  whitelist on the specialised tools, since `validate_builtin` at step 6 skips
  the whitelist precisely on the assumption that they check their own inputs.
  Until now the 90 handlers that implement it
  refused injection attempts — `validate_service_name("x; rm -rf /")` among
  them — and left no trace, while the blacklist denial in the same pipeline was
  recorded. **This adds no audit volume to normal operation**: the event fires
  only on a call that was refused. The event's `command` is empty at step 4,
  where no command has been built yet and a synthetic one would be a
  fabrication; most of these validators interpolate the offending input into
  `reason` instead.

  **What a `command_denied` event from step 4 does and does not tell you.** It
  means the tool refused the input, not that an attack was refused, so read
  `reason` before alerting on it. Among the validators reachable from those 90
  `validate` bodies, some are genuine injection guards (`validate_service_name`)
  and others are typo-class checks the repo happens to spell `CommandDenied` —
  `validate_port` ("Invalid port number: '99999'"),
  `validate_duration`, `validate_dimensions`, `validate_count`,
  `validate_bench_type`, `validate_provider`, `validate_tag_action`. Two do not
  return `CommandDenied` at all: `validate_vm_name` and `validate_snapshot_name`
  (`domain::use_cases::hyperv`, reached from the five `ssh_hyperv_*` handlers)
  return `McpInvalidRequest`. Its message is carried *inside* `reason` rather
  than being it: the fallback arm stringifies the variant, and that variant's
  `Display` is `"MCP invalid request: {0}"`, so `reason` reads
  `"MCP invalid request: <message>"`. Nothing is dropped, but a matcher
  anchored at the start of `reason` will not see the validator's own text. **If
  you alert on `command_denied`, this widens what reaches that alert**; filter
  on `tool_name` and `reason`, not on the event type alone.

  **And it does not cover the guards that live in the builders.** A specialised
  tool can also refuse inside `T::build_command` at step 5 — `validate_identifier`
  (`domain::use_cases::network_equipment`), which rejects a shell metacharacter
  in an interface or config-section name, is reached from
  `build_show_run_command` and `build_show_interfaces_command` and from no
  handler's `validate`. Step 5 propagates that error with `?` and no
  `log_denied`, so such a refusal writes **no** audit event, before this change
  or after it. Widening step 5 the way step 4 was widened is not part of this
  release; it is recorded so nobody reads `command_denied` coverage as
  "every input a tool refused".

  The reserved tag is a `const NETWORK_EQUIPMENT_TAG` in
  `src/domain/use_cases/network_equipment.rs`, on the existing `HostConfig.tags`
  rather than a new `HostConfig` field: `tags` is already `#[serde(default)]`
  and a new field would have meant editing 987 struct literals across 415
  files, since only one of them uses `..Default::default()` and `HostConfig`
  derives no `Default`. `build_config_command` and `EquipmentType` are
  unchanged.

- **`hosts.<name>.sudo_password` no longer appears in the remote `ps`.**
  `ssh_exec` and `ssh_exec_multi` used to send
  `printf '%s\n' '<pw>' | sudo -S ...` as the SSH exec request, which becomes
  the argv of the remote shell for the whole call. The password now travels on
  the SSH channel's stdin (`sudo -S` reads it there) and the command text no
  longer contains it. `ssh_session_exec` still delivers the password in the line it
  writes to a live shell, which remains its legitimate form (the pipe form was
  never in an argv there); it now also detaches the child's stdin and treats an
  empty password as absent.
  - **Library API.** `domain::privilege::elevate_with_password` now returns the
    new `pub struct Elevated { command, stdin }` instead of `String`
    (`stdin: Option<RedactedSecret>`, password plus `\n`);
    `elevate_with_password_via_pipe` is the old string form, kept for
    `ssh_session_exec`. `ConnectionGuard`, the pool guard and `SshClient` gain
    `exec_with_stdin`; `exec` is unchanged.
  - **Behaviour.** A host whose `protocol` is `telnet`, `serial`, `k8s-exec`,
    `ssm`, `azure` or `gcp`, with `os_type: linux` and a `sudo_password`, no
    longer has the password used by `ssh_exec` / `ssh_exec_multi`: only SSH has
    a channel stdin to carry it, so those hosts get `sudo -n` and a `warn!`
    naming the host and protocol (never the password). The old pipe form put
    the password in the pod exec argv, a cloud API invocation record, or the
    bridge host's own `gcloud` argv. Configure `NOPASSWD` in sudoers for such a
    host, or reach it over SSH. An empty `sudo_password` is treated as absent.
  - **`sudo: true` on a non-POSIX host is now refused**, in `ssh_exec` and
    `ssh_exec_multi`, with `'sudo' requires a POSIX shell; host '<host>' uses '<shell>'.`,
    where `<shell>` is the host's effective shell (`cmd` or `powershell`), which
    a `shell:` override can set on a Linux host too. In `ssh_exec_multi` the
    refusal is per host: the others still run. `ssh_exec_multi` also no longer
    replays a command that may have run, because the command it replayed was the one
    carrying the password: three argv exposures for one call.
  - **The `StandardTool` pipeline now uses `hosts.<name>.sudo_password` too: the
    command it emits changes on a password host.** On any host that has a
    `sudo_password` (SSH transport, `sudo: true`), the 398 pipeline tools that
    accept elevation emit `sudo -S -p '' bash -c 'exec 0</dev/null; …'` instead
    of `sudo -n bash -c '…'`. **A `security.blacklist` entry or SIEM rule keyed
    on the literal `sudo -n` silently stops matching on those hosts**, so a rule
    meant to forbid elevation no longer denies it. Re-key such rules on `sudo`.
    Hosts without a `sudo_password`, and every non-SSH transport, still emit
    `sudo -n`. Details in the "now reaches the 398 `StandardTool` tools" entry
    under Known issues.

### Fixed

- **The sanitizer no longer stops masking when its detection `RegexSet` cannot be
  built.** The set is only a pre-filter in front of the per-pattern
  replacements, but on a build failure the code fell back to an empty set, and
  an empty set answers "nothing matches": every built-in pattern was skipped,
  only the entropy pass survived, and the only trace was an `error!` line.
  With the fixture of the new tests, `password=hunter22 and ghp_...` came out as
  `password=hunter22 and [HIGH_ENTROPY_REDACTED]`; it is now
  `password=[REDACTED] and [GITHUB_PAT_REDACTED]`. When a set fails to build the
  sanitizer now applies every pattern (slower, never weaker), for the operator
  patterns' own tier-1 set as well, and the same holds if the keyword automaton
  of tier 1 ever fails to build. At load, `security.sanitize.custom_patterns` now
  gets the per-pattern regex check that only the legacy
  `security.sanitize_patterns` had; errors name the key and the zero-based index
  of the entry (for example `security.sanitize.custom_patterns[3]`) and our own wrapper text no longer
  echoes the pattern. This halves the exposure rather than ending it: the
  `regex` error text is kept, and for a syntax error it embeds the pattern, so
  `bridge-mcp --config bad.yaml validate` still prints it to stderr and the
  same text reaches the journal. A literal secret used as a `custom_patterns`
  value can still surface in a parse error. The runtime constructors still
  drop an over-512-byte pattern with a log line only, for callers that bypass
  the loader: the load-time refusal below does not cover every construction
  path. A reload that changes `security.sanitize` or `security.sanitize_patterns`
  now logs a warning that the running sanitizer is rebuilt only on restart.

- **Your own sanitizer patterns (`security.sanitize.custom_patterns` and the
  legacy `security.sanitize_patterns`) were inert whenever the text held none of the
  built-in secret keywords.** The sanitizer skipped its whole regex stage
  unless a built-in keyword (`password`, `token`, `secret`, ...; there is no bare
  `key`) appeared somewhere in the text, and your patterns were not consulted
  before that skip. A pattern such as `WIDGETKEY-\d+` masked `--token
  WIDGETKEY-4242` but not `--key WIDGETKEY-4242`, nor the token alone on a line,
  on every output (tool output, audit and history lines). The keyword-only
  construction of that stage dates from v1.0.0 (`git log -S literal_detector`
  on the sanitizer file lists 5f25f0a as the first commit). Your patterns are
  now checked on their own when the keyword stage finds nothing, and only they
  are applied there; the built-in patterns still run only where they did
  before. With no custom or legacy pattern configured, nothing changes. If you
  do have a broad pattern configured, expect redactions in outputs that escaped
  before, including ones you read every day: it now applies to all output, not
  only to lines near a keyword. For example, a legacy entry
  `security.sanitize_patterns: ["[0-9a-f]{32}"]` now masks every 32-hex
  checksum (`md5sum` output, a `crictl images` IMAGE ID, a `git ls-tree` sha).
  Anchor your patterns: one that ends in `.*` or `\S*` eats the closing quote
  and breaks the JSON of the output, which makes a call with `jq_filter` fail.
  Empty patterns are now skipped (an empty regex matches between every
  character).

- **The output sanitizer now masks a JSON key whose name ENDS in the keyword:
  `{"db_password":"…"}`, `{"dbPassword":"…"}`, `{"admin_token":"…"}`,
  `{"x-api-key":"…"}`.** The two quoted-key families required the opening
  quote glued to the keyword, so `"password"` was masked and `"db_password"`
  was not, in every output that passes the sanitizer (tool output, pagination,
  `save_output`, the audit log). The prefix is tolerant on the **left only**:
  the closing quote must still follow the keyword, so `secretName`,
  `secretKeyRef`, `AccessKeyId`, `public_key`, `keyword`, `max_tokens`,
  `vault_password_file` and `"password_db"` are unchanged. The `password`,
  `passwd` and `pwd` family accepts a prefix of letters, digits, `_`, `.` or `-` (`db_password`,
  `dbPassword`, `keystore_password`) and masks the usual defaults (`changeit`, `postgres`,
  `hunter2`) as it does under the exact key, but leaves alone the shapes that
  are not passwords: `true`/`null`, the words `yes`, `no`, `on`, `off`,
  `auto`, `default`, `enabled`, `disabled`, `required`, `optional`, a number
  shorter than 8 digits, and a path under `/etc/`, `/var/`, `/usr/`, `/opt/`,
  `/home/`, `/root/`, `/srv/`, `/mnt/`, `/tmp/`, `/boot/`, `/dev/`, `/proc/`,
  `/sys/`, `/run/`, `/media/`, `/lib/`, `./`, `../`, `~/`, a drive letter or a UNC `\\` — so `usePassword: true`,
  `MYSQL_ALLOW_EMPTY_PASSWORD: "yes"`, `OLDPWD: "/var/lib/rancher/k3s"` and
  `db_password: 90` are unchanged while `db_password: 12345678` is masked. A path
  under any other root is masked (the safe direction). The weak keys (`token`,
  `secret`, `credential`, `api_key`…) accept a prefix only if it ends in `_`,
  `.` or `-` (`admin_token`, `api_secret`, `x-api-key`) and, like the password
  family, leave a boolean, enum word, short number or known-root path unmasked
  (`GOOGLE_APPLICATION_CREDENTIALS: "/etc/gcp/sa.json"`); this leaves short
  camelCase pagination cursors (`nextPageToken`, `pageToken`) and
  `existingSecret` alone. Long cursors such as `NextToken` are masked by the
  entropy tier, as before this change.
  **No existing verdict changes:** the shared `plausible_secret` gate is
  untouched. Measured by running the unmodified `849234c` sanitizer and this
  one on generated inputs: no input with an unprefixed key differs; every one
  that differs has a prefixed key and went from clear to masked; none went from
  masked to clear, and none under a listed root changed. That is a
  measurement on a generated corpus, not a guarantee on real outputs.
  **Not covered, declared:** a camelCase weak key carrying a real secret
  stays in clear — `botToken`, `jwtSecret`, `appSecret`, `webhookSecret`,
  `vaultToken`, `dbSecret`, `myApiKey`, `registryCredentials`, `adminToken` —
  none of them was masked before this change either. Note the asymmetry:
  `dbPassword` is masked and `dbSecret` is not. A key name containing `/`, `:`
  or a space (`app/db/password`, `mysql::server::root_password`,
  `db password`) is not matched either. Both are tracked in T69.

- **The audit writer is drained when any of the three MCP transports shuts
  down, and `SIGTERM` is handled at all.** `McpServer::serve` and
  `mcp::transport::http::serve` each spawned the `AuditWriterTask` and threw
  the `JoinHandle` away. The writer's loop ends only when its channel closes,
  and the channel closes only when the last sender is dropped — which never
  happened, because `McpServer` holds an `Arc<AuditLogger>` and every
  `ToolContext` holds a clone. So whatever was still queued when the process
  exited was lost, and lost **silently**: `AuditLogger::log` ends in
  `let _ = sender.send(event)` on an unbounded channel, which cannot report a
  thing. Both sites now close the channel and **join** the writer, bounded at
  2 s, as the five CLI entry points already did through `finish_audit`.

  Joined and never `abort()`ed, which is why the handle is not in `serve`'s
  `cleanup_handles` vec: the write runs in a `tokio::task::spawn_blocking`
  followed by `rotate_if_needed`, so an abort would lose the event in flight
  **and** the rotation it was about to trigger. Both halves are pinned, the
  rotation one on the only configuration where it can be seen (`max_size_mb:
  1`, the last of 16 events crossing the bound inside the drain): with the
  join replaced by an abort, no archive is created at all.

  **"The three transports' shutdown" is the exact scope, and it is narrower
  than "no event can be lost".** EVERY dispatched request runs in a bare
  `tokio::spawn` — the per-request task in `serve_session_with_context` and
  the `io.modelcontextprotocol/tasks` worker in `handle_tools_call_async`
  alike. None is in a vec or a `JoinSet`, all hold a `ToolContext` and so a
  clone of the logger, and one still running when the channel closes logs to
  `tracing` and not to the file. The request task is covered for about the
  2 s + 4 s of the session drain, because its `Sender` clone is what the
  session waits on; the tasks worker is not waited on at all. So
  `ssh_exec command='sleep 20'` followed by `daemon stop` loses its event.
  Not a regression — that queue used to die with the process — but not
  covered either.

  **Measured**, on a test that serves five `tools/call` requests over the
  daemon socket and reads the audit file on the statement after `serve`
  returns, with the runtime's single blocking thread held so the writer cannot
  finish on its own: without the drain, **0 of 5** lines on disk, ten runs out
  of ten. With it, 5 of 5. The twin test on the HTTP transport measures the
  same, the same way.

  **`mcp::transport::http::serve` had no shutdown block at all** — plain
  `axum::serve(listener, router).await`, no `with_graceful_shutdown`, no
  signal handler — so there was no point at which to close and join anything.
  It now stops on SIGINT or SIGTERM and drains afterwards, in that order: the
  router owns the `Arc<McpServer>`, so the audit logger is only reachable for
  closing once axum has returned and the router is gone.

  **`SIGTERM` was listened for nowhere in the process**, while
  `bridge-mcp daemon stop` sends exactly that (`PidFile::stop`) and
  `run_daemon`'s own doc-comment promised "`SIGINT` (Ctrl+C) or `SIGTERM`".
  The only handler was `tokio::signal::ctrl_c()`. The documented way of
  stopping a daemon therefore killed it by the signal's default disposition,
  skipping the whole of `serve`'s teardown — the pools' `close_all`, the
  socket cleanup, and now this drain. Both signals are handled, in one shared
  `mcp::transport::shutdown_signal()`; the tokio `signal` feature was already
  enabled, so this adds no dependency. **Stdio is deliberately left without a
  handler**: its session ends on EOF of stdin, which is what a parent closing
  the pipe already provides.

  **`daemon stop` now bounds its session drain, which is the other half of
  handling the signal.** `serve` joined its session tasks with no bound, and a
  session's reader loop parked on `reader.recv()` with no second exit — so a
  client that was connected and silent held the shutdown for ever. That
  predates this release, but SIGTERM used to kill the process before it could
  matter, and tokio's SIGTERM handler is permanent ("the default platform
  behavior will NOT be reset"), so handling the signal removed the escape.
  Measured on the built binary, one client connected without EOF:
  `daemon stop` printed `Daemon stopped.` and returned 0, the log stopped at
  `Transport accept loop ended, draining in-flight sessions`, the process was
  **still alive 16.3 s later**, a second `daemon stop` printed
  `Daemon stopped.` again with no effect, and `kill -9` was the only way out.
  The drain now waits 2 s for the sessions to end on their own, then cancels
  their reader loops, then waits 4 s more, then aborts the tasks — the same
  three steps, in the same order, as the per-session writer backstop beside
  it. Same scenario after the fix: the process is gone **2.3 s** after
  `daemon stop`, the log reaches `All sessions drained` and `Daemon stopped`,
  and the second `daemon stop` correctly reports no PID file.

  Only for a transport that says it was asked to stop
  (`Transport::shutdown_requested`, new, defaulted to `false`). **Stdio says
  `false` and must**: its accept loop ends after the one session is handed
  out, long before that session does, so bounding there would end
  `bridge-mcp serve` a couple of seconds after start-up. Measured, with the
  bound made unconditional: the binary answers the first request and then
  stops answering with stdin still open.

  **The three `close_all` calls are bounded too, and without that the
  un-killable daemon came back through them.** `SessionManager::close_all`
  begins by taking the lock that `SessionManager::exec` holds for the WHOLE
  of a remote command, and `limits.command_timeout_seconds` defaults to
  **1800 s**. (A tool's own `timeout_seconds` ARGUMENT is a different knob,
  capped at 3600 by the per-tool schemas; it bounds one call, not the config
  default, and there is no validation ceiling on the config key itself.)
  Measured against a real host, one session running
  `sleep 45` whose client had already closed its socket: the bounded session
  drain finished in **1.7 s**, then `close_all` parked **42.0 s** on that
  lock — with `Daemon stopped.` already printed and exit 0 already returned,
  which is the symptom above, word for word, bounded by the command's
  deadline instead of by the drain. Each `close_all` now gets **2 s**
  (`RESOURCE_CLOSE_GRACE`) and is then abandoned: the process is exiting, the
  kernel closes the sockets, and `sshd` sees a dropped connection. Same
  scenario after: the process is gone **4.0 s** after `daemon stop`, with a
  `WARN` naming the resource it gave up on.

  **The trade that buys, stated plainly: an in-flight command's audit event
  is now lost where it used to be waited for.** Same measurement, the audit
  file: **two** lines before the bound (`ssh_session_create`, then
  `ssh_session_exec` with `duration_ms: 45003` — it landed only because the
  daemon stayed alive 44 s for it) and **one** after. On the `daemon stop`
  path nothing regressed relative to 3.0.0 — SIGTERM was not handled there, it
  killed the process outright, and that event was already lost. **On SIGINT
  and on stdio EOF the trade is real**: those paths did wait for the command,
  without a bound, so the event could land; they are now bounded like the
  rest. Either way it is a bounded shutdown chosen over a complete trail, and
  the loss is wider than one command — any handler still in flight past the
  bound loses its event, including `ssh_exec` on a long command and the tasks
  worker.

  **Cost, and the earlier figure in this entry was wrong twice.** It first
  said "up to 2 s longer", which is the audit drain alone; its replacement
  then put the 5 s-per-connection term in the bound, which the `close_all`
  bound removes. On the `daemon stop` path the whole of `serve`'s teardown is
  new — it never ran there at all — and every step of it is now bounded:
  **2 s** waiting for sessions to end, **4 s** more after their reader loops
  are cancelled, **2 s** for each of the three `close_all` calls, **2 s** for
  the audit writer. **14 s, a constant**, with no term in the number of
  sessions or pooled connections — plus `Transport::shutdown`, which is not
  bounded by this code but is synchronous in both implementations
  (`UnixSocketTransport` cancels a token and unlinks a file, `StdioTransport`
  does nothing), so an out-of-tree transport is the only way past the
  constant. Measured end to end on the built binary:
  **356 ms** when the client closed its socket (nothing to wait for),
  **2.27 s** when it stayed connected and silent, **4.10 s** with a session
  running a 45 s command — against **44.03 s** for that last case before the
  `close_all` bound. The hot path pays one uncontended
  `std::sync::Mutex` lock/unlock per audited event (see "Added").

  **What is NOT covered by a test:** the signal wiring itself. No test raises
  a signal at the process — doing so from one test reaches every other test in
  the same binary, and tokio's registration is process-wide — so the in-process
  tests cancel the transport's shutdown token or resolve the shutdown future
  directly. What stands in for it is a measurement on the built binary
  (`daemon start`, a tool call, `daemon stop`, then the audit file and the
  pid), recorded in the T12 report with `SigCgt` from `/proc/<pid>/status`.

- **A slow command no longer destroys its session.** Every `Err` from reading a
  session's output evicted and closed the session, under a comment asserting
  "Shell is dead" — a diagnosis the code had never made. A deadline expiring
  proves nothing about the shell, so eviction now happens only on a channel EOF
  or close, decided by error **variant** and never by message text. What a
  timeout does leave behind is handled too: the timed-out command is still
  running, and its output and its markers arrive later on the same channel, so
  its end marker is remembered and drained before the next command is sent.
  Without that, the next call's result would have been the previous command's
  bytes — a wrong answer where there had been a loud failure. If the earlier
  command still has not finished 10 s into the drain, the session is kept and the
  call is refused with a message saying so; only a closed channel closes it.

- **Session output that does not end in a newline is no longer lost.**
  `parse_exec_output` cut the output back to the last `\n` before the marker, so
  when a command had not ended its output with one the marker shared that line
  and the whole output became the empty string. `printf sans-nl`, and any `cat`
  of a file with no final newline, looked as if they had produced nothing at all.

- **A redacted secrets YAML parses again.** The entropy marker replaced a
  base64 token but left its `=` padding behind (`tls.key:
  [HIGH_ENTROPY_REDACTED]==`), which is not YAML, so every `yq_filter` on
  `kubectl get secrets -o yaml` failed. The marker now covers the padding
  when the token is base64-shaped and the padded length is a multiple of
  four. The corpus auditor parses every `-o yaml` / `-o json` capture whole,
  so this class is a DEFECT from now on.
- **`limit` on `kubectl get -o name` caps lines.** A bare list went through
  the table parser, which upper-cased the first name as a header and
  returned one line too many. The Auto arm now recognises a bare list (one
  token per line, no upper-case header) and caps it like a filter result.

- **`ssh_k8s_get output=yaml` came back as a table, `yq_filter` failed on every
  helm chart, and `limit` was ignored in four situations.** The MCP Apps table
  hook of `ssh_k8s_get`, `ssh_helm_list` and `ssh_helm_history` re-rendered every
  non-JSON output as TSV (`apiVersion: v1` became `APIVERSION: V1`); it now runs
  only for the formats kubectl/helm print as a table. `yq_filter` parsed a
  single document while `helm template` always emits a `---` stream; it now runs
  per document. `limit` now caps filter results (one per line), a JSON object's
  single top-level array (`items`, `results`), a YAML stream's documents and a
  YAML list's items — and an Auto tool whose output looks like a YAML
  document (a `---` or `key:` first significant line) never goes through the
  table parser: `limit` caps its documents or list items and is otherwise a
  no-op, which also means `limit` is now a no-op rather than a mangled table
  on `Key: value` prose such as `kubectl describe`. `Auto` tools accept
  `yq_filter`. The 43 custom handlers reject a reduction param their output
  kind cannot use, as the standard pipeline does, and feed the reduction
  metrics. Found by probing the reduction params against a live K3s host on
  2026-09-06.

- **Sanitizer no longer corrupts structured output.** Two generic patterns
  rewrote structure, not values: `"secret": {` became `"secret": "[REDACTED]"`
  with the object's members left dangling (every kubectl pod with a secret
  volume, every AWX `summary_fields.credentials`, every `aws sts`
  `Credentials`), and `secret:` at the end of a YAML line swallowed the line
  break and the first token of the next line. Keyed patterns are now
  line-local (`[ \t]*`, never `\s*`) and structure-safe (bare values exclude
  `{ } [ ] , ; " '`); weak keys (`secret`, `token`, `credential`, `api_key`)
  replace only a value that looks like a secret (gitleaks' letters-only /
  digits-only / length gate), so `"credential": 5` and `secretName: tls`
  survive. Entropy redaction replaces the flagged span instead of every
  substring occurrence. `tests/sanitizer_structure.rs` parses the output.

- **Sanitizer redacts the value and nothing else.** Keyed patterns rewrote
  `password: x` to `password=[REDACTED]` (and some renamed the key), which
  broke the YAML mapping the value sat in. For `key=value` and `key: value`
  patterns, key, quotes, separator and indentation now come back
  byte-identical, and the value's own quotes are rewritten as double quotes
  (`password: 'x'` → `password: "[REDACTED]"`) — a bare-value pattern (no
  quotes added around the marker) drops the value's quotes instead. A guard
  test holds every pattern spelling its separator as `[ \t]*[=:][ \t]*` or
  `[ \t]*=[ \t]*` to it; at least nine keyed patterns spell it some other
  way and sit outside the guard's selection — docker login's `-p` flag and
  `--vault-password-file` comply with the rule anyway, while the rest
  don't: the Vault KV tabular pattern normalises its key/value separator
  down to exactly two spaces, the three kubeconfig patterns normalise both
  the separator and the key's own case to their hard-coded lower-case
  spelling (`CLIENT-KEY-DATA:abc` → `client-key-data: [REDACTED]`), Docker
  config auth and Terraform sensitive values each collapse a run of
  spacing around their colon to exactly one space, and the HTTP Basic
  Authorization header pattern both collapses spacing and rewrites the
  key's case to `Authorization: Basic` (plus a space) — all pre-existing and out of
  scope here. Brace- or bracket-wrapped scalars
  (`password={x}`) are redacted; nested structures are not, and neither is
  an EMPTY brace, bracket or angle pair (`password={}`, `password=[]`,
  `password=<>`), which is structure — an empty object, array or
  placeholder — not a value. The last patterns that could match across a
  newline (`docker login -p`, `--vault-password-file`) are line-local, and
  Vault tokens are recognised with `hvs.`/`hvb.`/`hvr.` prefixes. Docker
  login's old `docker login [CREDENTIALS REDACTED]` reply, which discarded
  the whole match including flags like `-u bob`, is gone — the value alone
  is redacted in place — and its `-p` must now either follow `login`
  directly or be preceded by whitespace, so it still matches
  `docker login -p hunter2` and `docker login -u bob -p hunter2` but no
  longer matches the `-p` inside `--password-stdin`. Verified by a
  differential audit of real host output
  (`scripts/live_probe/corpus.py`). Also from that audit: `kubectl describe
  pod` prints a placeholder — `<set to the key 'auth' in secret
  'argocd-redis'>`, `<none>`, `<nil>`, `<unset>`, `<invalid>` — for an env
  var sourced from a secret it cannot read; a bare value can no longer start
  with `<`, so the placeholder is left alone instead of its leading word
  being redacted as if it were one — the accepted cost of that narrowing is
  that a real secret written unquoted and starting with `<`
  (`MYSQL_ROOT_PASSWORD=<Xk9!pQ2z`) is missed by every alternative too, left
  to the entropy detector.

- **The daemon refused all 279 tools.** With a daemon up, every
  `bridge-mcp tool …` returned `-32602 missing
  _meta["io.modelcontextprotocol/protocolVersion"]`. The CLI forwards
  `tools/call` over the Unix socket and the Modern-only cut made the `_meta`
  envelope mandatory; nothing updated the forwarding client. Nothing covered
  `try_forward_to_daemon`, so a green suite stayed green.

- **The direct CLI path printed MCP Apps components.** 3377 of 3950 bytes on
  `ssh_storage_df`, and 412 bytes appended to a 6-byte answer `jq_filter` had
  just reduced — a 69x overhead on the reduced payload. `McpServer` already
  stripped them; the stateless path called the registry and never met that
  filter. Now 3950 → 573 bytes.

- **`--json` was ignored by five of seven commands** — `status`, `validate`,
  `config-diff`, `history`, `exec` — while its help text claimed "applies to all
  commands". A script parsing `bridge-mcp --json status` got prose and exit 0.

- **A timed-out command was replayed up to three times.** `timeout_seconds=5`
  blocked for 15s, and worse, a timeout proves nothing about whether the remote
  command ran, so an arbitrary command was silently re-run.
  `is_retryable_error_for` already existed for this; four callers driving their
  own retry loop never met it.

- **Output over `max_output_bytes` failed outright.** The caller's own
  `max_output` never ran, `save_output=<path>` wrote zero bytes, and the pooled
  connection was discarded — so the one case truncation and pagination exist for
  was the one case that failed. Reading now stops at the cap and says so, naming
  both the limit and what the command actually produced.

- **`describe-tool` printed no annotations**, so a CLI user could not learn that
  `ssh_exec` is destructive before invoking it.

- The jq parse error echoed the caller's own filter back inside Rust struct
  syntax (`(File { code: …, path: () }, Lex(…))`).

- **The build stamp went stale on a dependency bump.** `build.rs` re-ran on
  `src/` and git metadata only, so editing `Cargo.toml` / `Cargo.lock` left
  `BUILD_REV` without its `-dirty` suffix — caught by
  `test_build_rev_matches_live_head_or_is_unknown` on the first such bump.
  Both manifests are now watched.

- **CLI runs now write their audit events.** `create_context` dropped the
  `AuditWriterTask` on return, so every `bridge-mcp tool …` left a 0-byte
  `audit.log` and an empty rotated archive. The CLI entry points keep the
  writer, drop the context and wait up to 2 s for the drain. Tool events carry
  `reduction: [...]` when reduction params were used — standard tools and, since
  the audit-integrity wave, the direct handlers (see that entry). `bridge-mcp status` reports
  `"written_by": "mcp-server-and-cli"`.

- **A patch is no longer reinterpreted by `printf`.**
  `FileAdvancedCommandBuilder::build_patch_command` passed the patch as
  `printf`'s **format** (`printf '<patch>'`). Correctly quoted, so never an
  injection, but `printf` interprets its format: a `%s` in a hunk was consumed
  and dropped, a `%d` printed `0`, a two-character `\t` became a real tab. Each
  silently applied a patch that was not the one sent. It is now
  `printf '%s' '<patch>'`, with the patch as data.

- **`tool_handlers::utils::shell_escape` delegates to
  `domain::use_cases::shell::escape`** instead of carrying its own copy of the
  same quoting. Two implementations of a security primitive that agreed and that
  nothing kept in agreement; behaviour is unchanged, the byte-for-byte identical
  body is gone.

- **`rustls` 0.23.45 -> 0.23.46, and the advisory exception list is net
  unchanged at seven.** Four `rustls` advisories were published on 2026-10-14
  (RUSTSEC-2026-0346 `Debug` impls expose TLS secrets, -0347 buffered
  application data after ECH rejection, -0348 brotli certificate decompression
  allocating up to 1 GiB before authentication, -0349 unauthenticated
  ServerHello downgrading later connections to classical key exchange). The
  lockfile bump removes -0347 and -0348 outright: they are 0.23-only features
  and 0.23.46 fixes them. The other two also match the SECOND `rustls` in the
  tree, 0.21.12, which has no fix on its own major line — all four advisories
  say "upgrade to >=0.23.46" — and which arrives only through
  `aws-smithy-http-client` -> `hyper-rustls` 0.24 -> `tokio-rustls` 0.24, pulled
  by `aws-config`/`aws-sdk-ssm` under the optional `ssm`/`cloud` features. No
  shipped binary compiles it (`full` is `cli,mimalloc,http,jq,otel` and
  `RELEASE_FEATURES` is `full,winrm,psrp`), but `cargo audit` reads the lockfile
  and not the feature graph, so the gate fails regardless; both are now ignored
  with that reachability written down. Against that, the two `quick-xml`
  exceptions are **gone**: `psrp-rs` 2.0.2 resolves `quick-xml` 0.42.0, past the
  >=0.41 fix, and `cargo deny` answered "no crate matched advisory criteria" for
  both — which is precisely the removal condition those entries documented.
  Nothing else moved in the lockfile.

### Changed

- **`--vault-password-file <path>` is no longer redacted when the value is a
  path.** The sanitizer's "Ansible vault password file path" pattern turned
  every value into `[REDACTED]`, `--vault-password-file /root/.vault_pass`
  included, while the audit log exempts the same name (`vault_password_file`,
  with `kubeconfig`) because it is a path and not a content, and
  `kubeconfig: /etc/rancher/k3s/k3s.yaml` already came out of the sanitizer
  unchanged. A path to a secret is not the secret: the control on the file is
  its filesystem permissions, and the path says which vault a run used, which
  masking destroys. The pattern stays, behind `Gate::Shape`
  (`plausible_shape`): the sanitizer, unlike the audit log, sees only a token
  after a flag and not a path-typed parameter, so `--vault-password-file
  hunter2` (a real misuse) is still masked. **Clear:** values under `/etc/`,
  `/var/`, `/usr/`, `/opt/`, `/home/`, `/root/`, `/srv/`, `/mnt/`, `/tmp/`,
  `/boot/`, `/dev/`, `/proc/`, `/sys/`, `/run/`, `/media/`, `/lib/`, and `./`,
  `../`, `~/`, UNC and Windows drive paths. **Still masked, deliberately:**
  every other value, including a path under an unlisted root
  (`/data/vault_pass`) and a bare filename (`vault_pass.txt`); that is the safe
  direction, so keep the file under a listed root if you want to read it in the
  output. Measured on a 2574-input matrix against the previous commit: 630
  inputs changed, all `--vault-password-file <path-shaped value>` (flag followed
  by a space), all from masked to clear; `docker login -p`, the Anthropic key
  cases and every input without the flag are byte-identical. (The value `true`
  is also clear, as `plausible_shape` treats it as a boolean.) The two
  "Anthropic API Key" patterns are not duplicates: one matches the `sk-ant-api…`
  shape, the other the `ANTHROPIC_API_KEY=` / `CLAUDE_API_KEY=` variable name,
  and removing the keyed one leaves `ANTHROPIC_API_KEY=hunter2` in clear. Only
  their descriptions changed, to "Anthropic API Key (sk-ant- shape)" and
  "Anthropic API Key (env variable name)". The built-in pattern count is
  unchanged.

- **The entropy tier's real floor is `2^threshold` bytes, and the prose now
  says so.** A token's Shannon entropy is at most `log2(len)`, so at the default
  `entropy_threshold` of 4.5 nothing under 23 bytes (characters, for ASCII
  tokens) can ever be flagged (`2^4.5` is about 22.6), whatever `entropy_min_length` says. The default
  `entropy_min_length` **stays 16**: it is inert at the general threshold but it
  is the binding floor for the opt-in hex tier (`entropy_hex_threshold`, e.g.
  3.1, whose mathematical floor is about 8.6), and raising it to 23 would stop
  masking hex tokens of 16 to 22 characters. No behaviour changes. Documentation
  and tests only: `audit.rs` had given 16 as the reason the entropy backstop
  does not save a `db_password` argument, which was the wrong reason.

- **`winrm-rs` 1.2.2 and `psrp-rs` 2.0.2.** 1.2.2 stamps `wsmv:SessionId` on the
  Create envelope, so Windows grants the shell the disconnect capability it had been
  refusing — the whole `psrp-rs` disconnect/reconnect path had never run against a
  real server, only against `MockTransport`. 2.0.2 makes reconnect resume an
  existing-client pool instead of replaying the handshake.

### Added

- **`tests/cli_exit_code.rs` — the first test that observes a real process's
  exit code.** It runs the built binary with no network and no SSH host and
  asserts 4 (destructive gate, no terminal), 3 (unknown host) and 5 (config that
  fails to load). It does NOT observe a remote command
  failing under the daemon (`ssh_exec host=X command=false`): that needs a
  reachable SSH host and remains unmeasured by any test.
- **`tools/call` results carry the remote command's exit code in `_meta`,
  under `io.github.muchiny/remote-exit-code`** (a JSON integer, present only
  when a command ran on the target host and reported a code). Public protocol
  surface: the key is vendor-owned, derived from the registry name in
  `server.json` like the existing `io.github.muchiny/build`, and not under the
  spec's reserved `io.modelcontextprotocol/` prefix. The result body and every
  `outputSchema` are unchanged (`remote_exit_code` stays `#[serde(skip)]`).
  Effect: `bridge-mcp tool ssh_exec host=X command=false` now exits **6**
  through the daemon, as it does on the direct path. Before, `ssh_exec` and
  `ssh_exec_multi` — which report the code without setting `isError` — exited
  **0** through the daemon, so a script that stopped on `&&` on the direct path
  silently stopped stopping. The code also survives the MCP `summarize=true`
  round trip (`SealedResult`). Pinned at `print_daemon_response` on a response
  built by the real serializer; no test spawns a daemon process.

- **`McpServer::serve`'s teardown is bounded end to end, at 14 s.** Sessions
  2 s + 4 s, the three `close_all` calls 2 s each
  (`RESOURCE_CLOSE_GRACE`), the audit writer 2 s. No step can wait on a
  remote host, a lock held by a remote command, or a count of connections.
  See the "Fixed" entry for what each bound replaces and what it costs.

- **(lib API) `Transport::shutdown_requested(&self) -> bool`**, with a
  default of `false`. Says whether `accept()` returned `None` because the
  transport was ASKED to stop or merely because it has no further sessions to
  hand out — two readings of the same `None` that `McpServer::serve` has to
  tell apart, since one calls for a bounded drain and the other forbids it.
  `UnixSocketTransport` overrides it (its `accept` returns `None` only when
  its token fires); `StdioTransport` keeps the default. A defaulted method, so
  an out-of-tree `Transport` keeps compiling and keeps today's behaviour, and
  the default is the conservative one ("wait for them").

- **(lib API) `AuditLogger::close(&self)`.** `AuditLogger` is re-exported from
  `src/lib.rs` **without** `#[doc(hidden)]`, so this enters the documented
  API. Adding a method is not a breaking change — no signature or variant
  moves, nothing existing stops compiling — but it is the missing half of a
  public contract: `AuditLogger::new` hands the caller an `AuditWriterTask`
  whose only documented stopping condition was "every sender dropped", and an
  embedder holding an `Arc<AuditLogger>` had no way to reach that state. It
  takes `&self` because every owner holds an `Arc`.

  **Why a method and not `drop`:** the drop form works if and only if every
  clone of the `Arc<AuditLogger>` dies before the join, and nothing in the
  crate establishes that — background tasks and every `ToolContext` hold one.
  Measured, with the close removed and the bounded join kept: the drain waits
  out its full 2 s and warns, and the daemon shutdown went from ~0.5 s to ~2.5
  s (2.51, 2.44, 2.81 over three runs). The events still landed inside that
  window, so the drop form's cost here is two seconds and an untrue warning
  rather than lost events — but it degrades to real loss as soon as the writer
  is slower than the window, and it would break silently for the next caller
  who clones the logger.

  **Consequence for the field it guards:** `AuditLogger.sender` is now a
  `std::sync::Mutex<Option<_>>`, so an audited event costs one uncontended
  lock/unlock. No `.await` is taken while the lock is held. A `log` after a
  `close` still emits its `tracing` line and reaches the file sink not at all,
  which is why `close` belongs at shutdown and nowhere else.

- **`sudo` / `sudo_user` on every standard tool.** Three handlers took them;
  the other 473 did not, so on a host where the interesting state is root-owned
  every specialised tool failed and the only way through was `ssh_exec` — which
  the server's own instructions tell clients to avoid. On a K3s host that was
  the whole `cri` group, `ssh_firewall_status`, and every systemd write.

  Elevation is applied by the shared pipeline **before** the blacklist runs, so
  `sudo=true` cannot launder a denied command past the policy. The whole line is
  wrapped rather than prefixed — a bare `sudo` leaves redirections and pipes
  unelevated. `sudo -n`, so a password prompt fails immediately instead of
  becoming a command timeout that names the wrong cause. `sudo_user` is
  constrained to `[A-Za-z0-9._-]` and refused if it starts with `-`. Windows
  hosts refuse elevation and do not advertise the params.

  **The wrapper shell is bash, and that is forced rather than chosen:** 43
  domain builders emit `&>/dev/null`, which is bash-only. Under dash that
  backgrounds the probe and leaks its output, corrupting any builder that wraps
  one in a command substitution. Those 43 remain a latent portability bug on a
  dash-login host.

### Known issues

- **The flag form `--password <value>` (and `--db-password <value>`) is not
  masked by the sanitizer.** No pattern in the `password` family targets a secret that follows a
  flag after a space; only `docker login -p` and `--vault-password-file` have
  one, and the vault one masks only a value that is not shaped like a path
  (see Changed). (Other flags do: `--api-key <v>` and `--auth-token <v>` are masked by
  the generic API-key pattern, whose key class accepts a space by design.) Accepting a space as separator for the `password` family would also
  mask `password required pam_unix.so` in PAM output, so it needs its own
  measurement (tracked as T66). Until then, do not pass a secret as a
  command-line argument.

- **A secret in a JSON document nested inside a JSON string is not masked by
  the sanitizer, whatever the key name.** When a JSON document is carried as
  a string value (an argument holding a request body, say), `serde_json`
  renders its quotes as `\"`, and the sanitizer's quoted-key families anchor
  on a quote glued to the keyword: `{\"password\":\"S3cr3t!x\"}` and
  `{\"db_password\":\"S3cr3t!x\"}` both come out unchanged (measured, with an
  8-character and a 20-character value; the entropy tier cannot catch the
  20-character one either: the Shannon entropy of a token's own bytes is at
  most `log2(length)`, so at the 4.5 threshold no token under 23 characters
  can be flagged, and this one measures 4.322, its maximum). The by-key redaction of the audit sinks does not
  help, because the outer key is innocent. This is the same mechanism as the
  re-encoding limit the threat model accepts (base64, hexdump), with one
  difference: here the re-encoding is performed by our own serializer, not by
  the caller. Closing it needs the value class widened as well as the key
  anchor, so it is tracked as its own task (T68) rather than folded into the
  prefixed-key fix above.

- The output cache is MCP-server-only, so CLI truncation emits no `output_id`
  and the omitted bytes are unrecoverable. The tool says so when called from the
  CLI; the docs previously implied otherwise.
- `limits.max_concurrent_commands` does not apply to CLI invocations, which are
  one process each.
- **Nothing tests the exit-6 seam end to end.** No test at any level runs a
  `bridge-mcp` process and observes its exit code, so the headline claim — that
  a failed remote command now makes the CLI exit 6 — is assembled from two
  separately-tested halves that nothing exercises together: `--lib` unit tests
  on the `ToolCallResult` a handler returns, and unit tests on `tool_exit_code`
  (`src/cli/runner.rs:64`) in isolation. **`make e2e-docker` does not close
  this**, contrary to what an earlier note claimed:
  `test_docker_ssh_exec_nonzero_exit` (`tests/e2e_docker.rs:277-294`,
  `#[ignore]`, and therefore skipped by `make ci`) asserts on the struct the
  handler returned and never spawns a process or reads a process exit status.
  Closing it needs a test that actually runs the binary — spawn
  `env!("CARGO_BIN_EXE_bridge-mcp")` with `tool …` against a reachable host and
  assert on `status.code()`.

- **52 handlers still exit 0 when their remote command fails**, because they run
  it outside the `StandardTool` pipeline that the exit-code fix above lives in.
  They implement `ToolHandler` directly, and each still does `warn!(…)` on a
  non-zero exit and then returns `ToolCallResult::text(…)`, whose `is_error` is
  `None`. **None of them was in the campaign's measured population** — the
  measured 44 are all pipeline tools (see the BREAKING entry for the chain) —
  so this is the unmeasured remainder of the same defect class.

  **Nine confirmed, with the exit code plainly dropped:** `ssh_exec`
  (`src/mcp/tool_handlers/ssh_exec.rs:246-279` — warns, then `:279` returns
  `text(...)`), `ssh_exec_multi`, `ssh_session_exec`, `ssh_find`, `ssh_tail`,
  `ssh_metrics`, `ssh_metrics_multi`, `ssh_disk_usage`, `ssh_file_write`.

  **Superseded later in this cycle for `ssh_session_exec`:** it now propagates a
  read non-zero exit code (see the BREAKING entry on `SessionExecResult`). The
  list above is kept as measured.

  **The 43 `ssh_awx_*`, but narrower than the count suggests:** 42 route their
  response through `AwxCommandBuilder::parse_checked_response`
  (`AwxCommandBuilder::parse_checked_response`), which already raises
  `BridgeError::AwxApi` on HTTP >= 400. A transport-level curl failure (connection
  refused, timeout) used to reach `Ok("")` and exit 0 — not through a missing
  marker (curl writes `-w` even on failure, with `%{http_code}` = `000`) but
  because `000` parsed as 0 and `0 >= 400` is false; fixed in the function,
  which is the whole fix for those 42 — each holds one
  `parse_checked_response(&raw)?` call site and the `?` already propagates.
  `ssh_awx_job_follow` is the exception: it uses the
  unchecked `build_api_call`, parses no status, and returns `text(stdout)`
  regardless, so it swallows HTTP errors too.

  **Shape of the fix — and it does not fit AWX.** For the nine confirmed
  handlers it is a mechanical sweep, one edit each: after the result is built,
  `if response.exit_code != 0 { result = result
  .with_remote_exit_code(i32::try_from(response.exit_code).unwrap_or(1)); }` —
  the same line the pipeline's step 19 runs, placed last so a post-processing
  hook cannot mask it. The builder already exists and is public.
  **The AWX handlers need a different fix:** they never read `exit_code` at all,
  so there is nothing for that line to test. Their failure mode was a curl
  transport error whose marker reads `000` (not an absent marker);
  `parse_checked_response` now rejects it, and the 42 call sites need nothing:
  each is a single `parse_checked_response(&raw)?` that already propagates. What
  remains is moving `ssh_awx_job_follow` onto `build_api_call_checked`. Do not
  start from the one-line shape there.

  Watch, in either group, for handlers where a non-zero exit is the *answer*
  rather than a failure — the same judgment the `NONZERO_EXIT_IS_ERROR` note
  above describes, which for a direct handler has to be made per call site since
  there is no trait const to set. `ssh_exec` is the one to think hardest about:
  it runs whatever the caller asked for, so its exit code is arguably the
  caller's to interpret — but exiting 0 on a failed `command=false` is what the
  fix above exists to stop.

  **The three candidates that stood here as UNVERIFIED are not candidates at
  all** — checked, rather than passed on: none of the three runs a remote
  command, so none of them can exit 0 when one fails. `ssh_runbook_execute`
  resolves a runbook into a plan and returns the text of it
  (`format_execution_plan`); the steps are meant to be run *afterwards* through
  `ssh_exec`, which is where the "many exec call sites" impression came from.
  `ssh_health` and `ssh_history` read `ctx.history`, `ctx.session_manager` and
  `ctx.connection_pool` — local state — and the `entry.exit_code` they touch is
  a tally over already-recorded history, not a code they receive from a host.
  Decisive check: `grep -nE 'execute_use_case|execute_command|\.exec\('` over
  the three files matches nothing. So the remainder is the 52 above, and that
  list is now closed rather than open-ended.

  **Three of the nine now carry, in the code, the reason they report nothing** —
  with no change to what they report. `ssh_metrics` and `ssh_metrics_multi` send
  a `;`-joined list of metric sections, so the status describes only the last
  one (four of five sections can fail while the code reads 0), and both already
  carry a finer signal: the per-metric field stays `None` when its section did
  not parse. `ssh_find` runs a `find` that exits non-zero as soon as one entry
  is unreadable while printing all the rest, and its own `2>/dev/null` has
  already dropped the diagnostic. The `ssh_find` comment also states that its
  abstention holds **for want of a probe** rather than because it is proven, and
  names the probe that would settle it. Behaviour is unchanged — all three still
  exit 0 when their remote command fails — so the list of what is still open
  above stands as written.

- **The seven handlers that changed server state without writing an audit
  event now write one. Thirteen local reads still write none.** This was the
  complement of the question asked about the audit on this branch: that one
  inventoried which *events* carry no `tool_name`, and nobody asked which
  *operations* produce no event to name. Making the name mandatory on the four
  entry points could not reach these, by construction — they called none of
  them. They now call a fifth one, `log_state_change` (see the BREAKING entry
  on `CommandResult::StateChanged` above for its shape and for why it carries
  no exit code).

  Counted, not estimated, when the defect was written up: of the 77 files
  under `src/mcp/tool_handlers/` with an `impl ToolHandler for`, 20 mentioned
  none of `log_success`, `log_failure`, `log_denied`, `process_success`,
  `AuditEvent` or `audit_logger` outside their `#[cfg(test)]` module.
  **Seven of the 20 open a connection or change server state, and those are
  the ones that mattered:** `ssh_session_create`, `ssh_session_close`,
  `ssh_tunnel_create`, `ssh_tunnel_close`, `ssh_config_set`,
  `ssh_recording_start`, `ssh_recording_stop` — all seven fixed here, so the
  count that still holds is **13 of 77**. The remaining 13 are local reads:
  `ssh_status`, `ssh_health`, `ssh_history`, `ssh_config_get`,
  `ssh_output_fetch`, `ssh_session_list`, `ssh_tunnel_list`,
  `ssh_runbook_execute`, `ssh_runbook_list`, `ssh_runbook_validate`,
  `ssh_recording_list`, `ssh_recording_replay`, `ssh_recording_verify`. They
  are deliberately left alone, and `ssh_runbook_execute` is the one to check
  before trusting that classification: its name suggests an execution, and
  the entry above establishes only that it runs no remote command.

  **Measured live, before the fix**: `ssh_session_create` then
  `ssh_session_close` against a real Raspberry Pi host, through the MCP
  server, wrote **zero** lines — a persistent remote shell created and
  destroyed, invisible in the trail. The two recording tools were the worst
  in kind: the control plane of compliance recording left nothing in the
  compliance journal. The **fix** was not measured live; it rests on
  compilation, unit tests over the handlers (`ssh_config_set`,
  `ssh_session_close`, `ssh_tunnel_close` both ways, `ssh_recording_start`,
  `ssh_recording_stop` both ways) and a serialised-line test. The success
  paths of `ssh_session_create` and `ssh_tunnel_create` need a live SSH
  connection and are covered by compilation only.

  **Nothing central covers them, which is still true.** Neither the MCP
  dispatcher nor the CLI's tool path writes an audit event per tool call.
  Outside the handlers themselves, the only code that constructs an
  `AuditEvent` is `src/domain/use_cases/execute_command.rs` — now five entry
  points, which a caller has to invoke by name, as the `bridge-mcp exec`
  subcommand does — and the four SFTP sites of `bridge-mcp upload` /
  `download` in `src/cli/runner.rs`
  (`grep -rn 'AuditEvent::new\|AuditEvent::denied\|AuditEvent::tagged' src/`).

- **A refused `ssh_tunnel_create` leaked the bound local port — and, very
  likely, the SSH connection with it.** `TunnelManager::register` takes the forwarding task's
  `JoinHandle` by value and drops it when it refuses (`max_tunnels` reached);
  dropping a tokio handle **detaches** the task rather than cancelling it, so
  the listener kept running for the life of the process, holding
  `127.0.0.1:<local_port>` bound and the only `Arc<SshClient>` alive, for a
  tunnel that was never registered — and so one that `ssh_tunnel_close` could
  never reach, since it looks the tunnel up by id in the manager. `execute`
  now takes an `AbortHandle` before the move and cancels on that path.
  Predates the audit work and was found while bounding a docstring that
  claimed more than the code did. The port release is **established**: a test
  fails without the `abort()`. The SSH half is **not** — it rests on dropping
  the last `Arc<SshClient>`, which is the same RAII the `jump_client` field
  documents, but russh does not state that the socket closes with the
  `Handle` it hands out, and `SshClient` has no `impl Drop` of its own. So the
  cancellation is known to release that `Arc`; that the TCP connection goes
  with it is very likely and unmeasured. An `ss -tnp` on the bridge host
  across a `max_tunnels` refusal would settle it.

- **`ssh_metrics_multi` audited a fabricated `exit_code: 0` for every host it
  reached, and nothing at all for the hosts it did not.** The worse of the two
  is the `0`: a **success** claimed for a command that may have failed, which
  is the direction PR #218 and #219 spent two PRs removing elsewhere. The loop
  handed `process_success` a hand-built `CommandOutput { exit_code: 0, .. }`,
  and `process_success` writes the audit event **and** the history entry, so
  the fabricated code went into `audit.log` too — the in-code comment claimed
  only the history entry was affected, and that understatement is corrected in
  the source. The second half: the loop was guarded by `if result.success`, so
  an SSH failure, a rate-limit refusal or a `fail_fast` cancellation produced
  no event and no history entry whatsoever.

  The real code was never lost, only dropped: `collect_from_host` deconstructed
  the `CommandOutput` and kept `stdout` alone. `RawHostOutput` now carries it,
  `HostMetricsResult` carries it under `#[serde(skip)]` — so the tool's own
  JSON answer is unchanged, no new key in `results[]` — and unreached hosts go
  through `log_failure`, which is what the single-host `ssh_metrics` has always
  done. **What the tool reports is unchanged**; only what it records is.

  **The limit of the remedy, written into the code so it is not overstated:**
  the real code is no more informative than the `0` was — it is only *true*.
  It is the status of a `;`-joined list, i.e. of the last metric section
  alone, so four of five sections can fail while the recorded code reads 0.
  The audit line does not describe the five metrics; the per-metric `None` in
  the JSON does.

- **All 399 tools on the pipeline have now been read against the
  `NONZERO_EXIT_IS_ERROR` criterion, and the opt-out still has three users.**
  The exit-code change flips the behaviour of every `StandardTool` tool at once
  — 399 of them
  (`grep -rho 'impl StandardTool for' src/mcp/tool_handlers/ | wc -l`; 399 plus
  the 77 direct handlers is the whole 476-tool baseline). An earlier version of
  this entry said "355 of the 399 have never been measured", which was true of
  the live campaign's 44 probes and is no longer the state of what is known: a
  sweep has since passed all **399** tools and all **67** groups that have
  `StandardTool` implementations. **No new opt-out is justified.** That is the
  result, and it is the part worth keeping, because it says this work does not
  need redoing.

  **The honest numbers, not the flattering one.** 399 tools read, 67 groups
  passed — but only **79 distinct tools**, about **20 %** of the pipeline, were
  explicitly adjudicated one way or the other (that count comes from the sweep's own
  reports, which are gitignored, so it cannot be reproduced from the tree; the 399, 77,
  476 and 67 can). The remaining four fifths are
  classed "a non-zero exit is a plain failure" **by default, not by
  examination**. Of the three opt-outs, `ssh_service_status` was measured live
  (case `H07`, `report-pass4-B.json`) and `ssh_timer_info` has since been
  measured too, on the dev host (systemd 258): `systemctl show` on a
  *nonexistent* unit exits **0** — which is what keeps its `&&` chain from
  short-circuiting, so the chain returns `systemctl status`'s code — and on a
  loaded-but-inactive timer the whole chain exits **3**, the code the comment
  on that const had until now only read off the man page.
  `ssh_k8s_diff` is measured in its own entry above.
  The ten groups the sweep did not cover (`awx`, `core`, `recording`,
  `monitoring`, `sessions`, `file_transfer`, `runbooks`, `tunnels`, `config`,
  `directory`) have only **direct** handlers, for which this const does not
  exist.

  **44 candidates were proposed; 42 were refuted by the counter-proof, and the
  last two were cancelled on measurement.** The two cancelled candidates were
  `ssh_net_ping` and `ssh_win_process_by_name`, so 42 + 2 closes the 44. Two
  structural reasons carry those cancellations, and they are the generalisable
  part, so they are recorded rather than the 42. A reason is not a candidate
  count: the first covers two tools — the cancelled `ssh_net_ping` and
  `ssh_latency_test`, which the counter-proof had already refuted on the same
  grounds — and the second a whole family excluded by construction, of which
  four members were proposed (`ssh_win_net_ping`, `ssh_win_net_dns` and
  `ssh_win_net_connections` were refuted individually; `ssh_win_process_by_name`
  survived and was cancelled by the structural reason). So neither bullet below
  is a count of candidates:

  - **`ssh_net_ping` / `ssh_latency_test` fail because `ping`'s exit code has
    three values, not two.** 0 is a reply, 1 is "no reply" — the verdict the
    tool is asked for — and **2** is an unresolvable name, a socket error or a
    permission failure, which is a real failure. A per-tool boolean cannot
    separate 1 from 2, and the separation runs the wrong way: measured, exit 1
    still prints its statistics block while exit **2 prints nothing at all on
    stdout**. Opting out would therefore convert into successful calls
    precisely the failures that return no output. The rule this establishes,
    now written into the trait's own documentation: **an opt-out is justified
    only if *every* non-zero code the command can produce is an answer** — not
    merely the one the author had in mind.
  - **Every Windows tool is excluded by construction, which is not a per-tool
    judgement.** A PowerShell cmdlet has no exit code of its own, so the number
    step 19 tests is not a command's code. `src/psrp/mod.rs` maps
    `PipelineState` to 0 `Completed` / 2 `Stopped` / 1 for everything else, so a
    non-terminating cmdlet error leaves 0; `src/winrm/mod.rs` does
    `u32::try_from(output.exit_code).unwrap_or(1)` over a value `winrm-rs`
    reports as `-1` when the server sends no `ExitCode`, so "no `ExitCode`"
    arrives as 1, i.e. as a tool failure. Either way the number is a wrapper's
    summary that conflates a DNS failure, a WMI access-denied and an
    unreachable RPC endpoint, and a summary cannot be a verdict about a
    command.

  If a genuine case does turn up later, the fix is still one const on that one
  tool — and `ssh_helm_diff` above is the worked example of a candidate that
  looks like one and is not, because its non-zero answer depends on an argument
  the const cannot see.

- **`hosts.<name>.sudo_password` now reaches the 398 `StandardTool` tools that accept elevation.**
  The pipeline's step 5b used to call the password-less
  `domain::privilege::elevate`, so `sudo: true` on a host that demands a
  password worked on `ssh_exec`, `ssh_exec_multi` and `ssh_session_exec` and
  failed at once (`sudo -n`) on every other tool. Step 5b now calls
  `elevate_with_password` and the password goes to `exec_with_stdin` — on the
  SSH channel's stdin, never in the command line. `ALLOWS_ELEVATION = false`
  tools are still refused before any elevation, so a password is not
  reachable on them. On a non-SSH protocol the password is ignored with a
  `warn!` and `sudo -n` is kept; an empty `sudo_password` counts as absent.
  - **Operator-visible: the emitted command changes.** For a host that has a
    `sudo_password`, the pipeline now emits `sudo -S -p '' …` instead of
    `sudo -n …`. **A blacklist entry or SIEM rule keyed on the literal
    `sudo -n` silently stops matching** — a rule meant to forbid elevation no
    longer denies it. Re-key such rules on `sudo`.
  - **Hardening: the elevated child's stdin is detached.** `sudo -S` reads
    stdin only when it must authenticate; under `NOPASSWD` or a warm
    credential cache it does not, and the unread `password\n` became fd 0 of
    `bash -c '<cmd>'` (`printf 'pw\n' | sudo -S -p '' bash -c cat` prints
    it). A caller-supplied command (`ssh_exec`, `ssh_exec_multi`,
    `ssh_session_exec`) could read it back, e.g. through `base64`, which the
    exact-match masker does not catch. Both `elevate_with_password` and
    `elevate_with_password_via_pipe` now wrap the command as
    `exec 0</dev/null` followed by the command; `sudo` still authenticates
    from the channel. Nothing was written to a channel stdin before, so no
    tool can depend on its content.

### Fuzz lot D2 — the twenty builder oracles (2026-09-04)

Twenty command-builder fuzz targets asserted only the PROGRAM NAME —
`assert!(cmd.contains("docker"))`, `…("systemctl")`, `…("git")`. That is a
string the builder writes itself in every branch, whatever the caller passed,
so **no input could ever fail it**. A builder that pastes its argument into a
shell line in bare does not panic and does not drop the program name; it
produces a dangerous command and the target stays green. 136 such assertions
were replaced by 104 that say what the caller's value did to the command, plus
15 that assert an input-independent command is at least parseable.

### Security — found by lot D2

- **Command injection in `ssh_ad_user_list`.**
  `ActiveDirectoryCommandBuilder::build_user_list_command` interpolated
  `ps_escape(filter)` inside a PowerShell **double-quoted** string
  (`-Filter "Name -like '*{}*'"`). `ps_escape` produces a single-quoted string,
  and inside double quotes those quotes are inert characters while `$` and the
  backtick are expanded — so a filter of `$(Get-Content C:\secret)` was
  evaluated by the remote shell before `Get-ADUser` saw it. The handler was
  also the only AD tool that never called `validate_ad_identity`; its two
  siblings, `ssh_ad_user_info` and `ssh_ad_group_members`, both did. The check
  now lives in the builder — the single place that constructs the command —
  rather than being added to the one handler that forgot it.

  The nesting was wrong for benign input too: the template already quotes the
  value, so `john` became `Name -like '*'john'*'` with stray quotes. Three unit
  tests asserted exactly that shape, and one asserted the doubled quotes of an
  injection attempt as though doubling were the defence. All rewritten.

  **Breaking (lib API):** `build_user_list_command` returns `Result<String>`.

  Found by `fuzz_active_directory_builder` on the input `$`, during the
  false-positive gate — before any counter-proof was applied.

- **`WindowsServiceCommandBuilder::build_config_command` documented a defence
  it does not provide.** Same shape — the WMI filter sits inside a
  double-quoted PowerShell string — and the comment claimed that doubling
  single quotes "prevents injection in the WMI filter clause". It does not: a
  name carrying `"` closes the string early. **Not reachable in production** —
  all seven `ssh_win_service_*` handlers call `validate_service_name` first,
  which refuses `"`, `$` and the backtick. The precondition is now stated
  where the builder is, and `fuzz_windows_service_builder` models the real
  path by gating on the validator. Found on `S%3W3\"%3`.

### Added — fuzz oracles

- **A PowerShell oracle in `fuzz/src/lib.rs`**: `powershell_words`,
  `powershell_shape`, `assert_survives_as_one_word_ps`,
  `assert_same_powershell_skeleton`, and `assert_arrives_as_text{,_ps}`.
  Eight of the twenty builders escape through
  `shell::escape(s, ShellType::PowerShell)`, which doubles the quote
  (`it's` -> `'it''s'`) where POSIX closes and reopens it (`'it'\''s'`). The
  POSIX reader parses the PowerShell form as two adjacent words and yields
  `its`, silently dropping the apostrophe — so reusing it would have been red
  on healthy code for every value containing a quote. The counter-proof on
  `fuzz_iis_builder` caught the removal of `ps_escape` on a **backtick**, a
  character the POSIX reader does not treat as syntax.

- `assert_arrives_as_text` — `assert_survives_as_one_word` generalised to the
  builders that emit pipelines, which is most of them. It also records a
  measured correction: the plan this work follows held that
  `assert_same_shell_skeleton` was unusable when a value may contain a NUL,
  "because `\0` is `shell_shape`'s own skeleton marker". It is not — the
  skeleton only ever receives a `\0` from `flush!`, one per literal run, while
  a NUL in the input lands in `literals`. A regression test pins it.

### CI — fuzz budget

- The shell dictionary is **decoupled from the 300-second tier**. It used to be
  welded to `BUILDER_TARGETS`, so a target could only get the tokens by also
  getting 300s — which made these twenty unaffordable (20 x 270s = +90 min on a
  phase already at 69 of the job's 120). They take the dictionary at the
  60-second tier instead: **79 minutes total, 41 to spare**. The workflow's own
  comment already said why that is the right trade: "the tokens are what makes
  the difference, not the wall clock".

### Toolchain — MSRV raised 1.94 -> 1.98 (2026-09-03)

- **MSRV is now 1.98.0**, and `rust-toolchain.toml` pins the same. Forced, not
  chosen: `winrm-rs` 1.2.0 declares `rust-version = "1.98.0"` and cargo refuses
  the dependency outright on an older compiler. 1.2.0 is where
  RUSTSEC-2026-0190 / -0185 / -0098 are fixed, so staying on 1.1.2 meant
  carrying three advisories.

  Consumers on 1.94-1.97 must upgrade their toolchain. `Cargo.toml`,
  `crates/bridge-mcp-macros/Cargo.toml`, `rust-toolchain.toml`, the
  `MSRV (1.94)` CI job (now `MSRV (1.98)`), the `Dockerfile` base image,
  `README.md` and the constitution all follow.

  **Stated plainly, because it is a real loss:** 1.98.0 is the current stable,
  so the MSRV guard is temporarily vacuous — the MSRV job and the Clippy job
  now compile with the same rustc, and a 1.98-only feature would pass both.
  The guard returns the first time stable moves past 1.98.

- `winrm-rs` 1.1.2 -> 1.2.0 and **`psrp-rs` 1.0.0 -> 2.0.0**. Both are
  security releases:

  - `psrp-rs` 2.0.0 caps CLIXML nesting at `MAX_NESTING_DEPTH` (64). The
    parser is recursive and the document comes from the REMOTE host, so ~10 KiB
    of nested `<Obj><MS>` overflowed the stack and **aborted the process** — a
    stack overflow is not a catchable panic, so `#![forbid(unsafe_code)]`
    bought nothing. It also replaces the recursive `known_hosts` glob matcher,
    where a pattern like `*a*a*a*a*b` hung the trust decision itself, and
    refuses OpenSSH host certificates under every policy but `AcceptAny`.
  - `winrm-rs` 1.2.0 carries RUSTSEC-2026-0190 / -0185 / -0098.

  `psrp-rs` 2.0.0's one breaking change — `SshConfig` becomes
  `#[non_exhaustive]` with a builder — does not reach this crate: the psrp
  adapter goes through `WinrmPsrpTransport` and never constructs an
  `SshConfig`. `PsrpError`'s variant set is unchanged between 1.0.0 and 2.0.0,
  so the mapping in `src/error.rs` still routes every condition, and the new
  CLIXML depth refusal arrives as `PsrpError::Clixml` with its message intact.

- `wnaf` 0.14.0 -> 0.14.1, unrelated to the above and carried here only because
  `cargo deny` turns red without it. 0.14.0 was yanked upstream on 2026-09-03;
  it reaches this tree through `russh` -> `p256`/`p384`/`p521` ->
  `primeorder`, and was already on `main`.

### Fuzz lot D1 — the four remaining mute targets (2026-09-03)

Four targets that asserted only "did not panic" now assert a property, and one
of them found a defect on its first seed.

- **`completion/complete` reported the page size as the total, and could never
  say the list was cut.** `DefaultCompletionProvider::complete_hosts`
  truncated to `MAX_COMPLETIONS` before `handle_completions_complete` counted,
  so `total` maxed out at 100 and `has_more = total > 100` was false by
  construction. A client completing `host` against a 150-host config was told
  there were exactly 100 and that nothing had been withheld — a page that
  reads as a complete inventory. The truncation was one rule written in two
  layers with only the inner one in force; it now lives only in the handler,
  which is also where `total` and `hasMore` are filled in. Wire-visible: a
  client with more than 100 matching hosts now sees the real `total` and
  `hasMore: true`.

- **`fuzz_regex_redos` is renamed `fuzz_whitelist_grant`.** The `regex` crate
  does not backtrack, so the ReDoS the old name promised cannot happen and the
  target measured nothing. It now asserts what the call site decides: a
  whitelist pattern the engine refuses grants nothing, an empty whitelist
  grants nothing in strict and standard mode, an empty command is refused in
  every mode, and adding a pattern only ever widens the grant.

- **`fuzz_tool_params`** builds a `params` object and asserts each wire key
  reaches the field it names — through `from_value`, the door
  `handle_tools_call` uses, not `from_str`, which disagrees with it on
  duplicate keys. **`fuzz_parse_metrics`** renders a constrained record in the
  exact format of the command it parses and compares against the values as
  written in the text, which pins every column index in `parse_cpu`,
  `parse_memory`, `parse_disk` and `parse_load`.
  **`fuzz_completions_params`** drives `handle_request` itself.

- `fuzz_whitelist_grant` and `fuzz_completions_params` join `SECURITY_TARGETS`
  in `fuzz.yml` (60s rather than 30s): the first compiles a regex per
  iteration and runs two orders of magnitude slower than a parser target.

### Windows interop campaign (2026-09-04)

Found by running the `winrm` and `psrp` adapters against live Windows Server
2012 R2 and 2025 hosts rather than by reading them. Reference scores after the
fixes, on Server 2025: WinRM Basic, NTLM and NTLM over HTTPS 54/60 each, PSRP
49/60. The six misses shared by the WinRM transports are the refusals below —
POSIX-only tools on a Windows host — and the five PSRP-only ones are the Hyper-V
role and the AD cmdlets, absent on that server.

- **A failed PSRP pipeline leaked its runspace, and a successful one could be
  thrown away by its own cleanup.** `exec` and `exec_with_cancel` applied `?`
  to the pipeline result before `pool.close()` ran, so every failing command
  left a live shell on the server. Those accumulate until `MaxShellsPerUser`
  (30 by default), after which every Create answers `InternalError` and the
  host looks broken. The close now runs first, and is best-effort: after
  `CommandState/Done` the server may already have torn the shell down, in
  which case Delete answers `InvalidSelectors: the shell was not found`, and
  propagating that discarded output the pipeline had already produced — on
  Server 2012 R2 every PSRP call failed this way.

- **POSIX-only tools refuse a Windows host instead of shipping it a shell
  script.** `ssh_find`, `ssh_file_write` and `ssh_file_stat` emit `find`,
  `printf`, `stat -c … && file -b`; over WinRM that came back as a PowerShell
  `CommandNotFoundException`, over PSRP the error record failed the whole
  pipeline. `ssh_file_stat` is a `StandardTool` and now carries `OS_GUARD`;
  the two hand-written handlers share `reject_posix_only_on_windows`.

- **`ssh_reg_set` creates the key.** `Set-ItemProperty` fails on a missing
  key — `Cannot find path '…' because it does not exist` — so the
  set → export → delete chain fell over at its first step on any key not
  already present. The command now runs `New-Item -Force | Out-Null` first,
  which is idempotent on an existing key and matches what `reg add` does.

- **`ssh_win_update_search` failed on every query.** `Get-WindowsUpdate
  -Title` takes a regex, not a glob; the `*query*` wrapper produced
  `*Security*`, which the .NET engine rejects outright — `Quantifier {x,y}
  following nothing`. Regex metacharacters in the query are now escaped and
  the pattern is wrapped in `.*`, so a query still matches anywhere in the
  title.

- **`export LC_ALL=C;` is prefixed to POSIX shells only.** `export` is not a
  cmd.exe or PowerShell verb, so on a Windows host every standard tool
  answered `export : The term 'export' is not recognized` — noise plus exit 1
  over WinRM, a hard `pipeline failed` over PSRP. Windows output is already
  locale-stable for the cmdlets the builders use.
- **The WinRM and PSRP pools used the config alias as the network target.**
  A host declared as `win2012:` with `hostname: 10.0.0.5` was dialled as
  `http://win2012:5985/wsman`; both pools now hand `host_config.hostname` to
  the connection.
- **SFTP tools refuse a non-SSH host.** `connect_with_jump` opened a raw SSH
  connection to the WinRM port and failed with `SSH connection failed:
  Disconnected`. `ssh_ls`, `ssh_upload` and `ssh_download` now answer
  `ConfigInvalid` naming the host's protocol.
- **`winrm-rs` 1.2.0 -> 1.2.1, `psrp-rs` 2.0.0 -> 2.0.1**, both pinned as
  minimums. They carry the other half of the runspace leak: `winrm-rs` 1.2.0
  addressed every shell Delete to the `cmd` plugin, so closing a PSRP pool
  answered `InvalidSelectors` and left the PowerShell shell running (28
  orphans measured after one campaign), and a failed `disconnect` in either
  crate destroyed the caller's only handle to the live shell. `winrm-rs`
  1.2.1 also completes CredSSP against Server 2025. The `[patch.crates-io]`
  used while those releases were pending is gone; the lockfile resolves both
  from the registry.

### Merged in this cycle without a CHANGELOG line

Recorded at release time from the pull requests themselves (#142 to #227):
these merged without touching this file. Nothing below was re-measured for
this entry; each line says what its PR measured.

**Security**

- **The destructive confirmation prompt could be forged (#171, #173).**
  `confirm_destructive_request` put a client-chosen command inside a fixed
  three-backtick fence, and `ssh_exec`'s `command` may carry real newlines: a
  command could close the fence and show the operator a benign `**Command:**`
  section and a "this is a dry run" line. Since 3.0.0 this prompt is the whole
  of `require_elicitation_on_destructive`. The fence is now one backtick longer
  than the longest run in the content, which CommonMark cannot close, for the
  command and the JSON arguments (#171) and for a tool name that is not a plain
  identifier (#173; not reachable from a client today, since an unknown name
  never gets a prompt).
- **stdio and HTTP disagreed on the same bytes (#171, #175).** HTTP went
  through `serde_json::Value`, which keeps the last of two duplicate members,
  so `{"method":"tools/list","method":"tools/call"}` was refused on stdio and
  dispatched as `tools/call` on HTTP. HTTP now calls the same `parse_incoming`.
  And a JSON-RPC positional array (`["2.0",1,"tools/call",{…}]`) deserialized
  into a complete `tools/call`, refused only by a textual `starts_with('[')`
  guard; `JsonRpcMessage`'s `Deserialize` now refuses a sequence at the level
  of the type (#175).
- **`ssh_pkg_list` `filter` chose grep's options (#171).** It was pasted into
  `grep -i {}` with no `-e`, so `-rf<file>` read the SSH user's home
  recursively into the output of a `read_only` tool. The filter is validated,
  passed as `-e`, and a leading hyphen is refused; `--` now precedes every
  package-manager operand.
- **`ssh_net_equip_show_interfaces` and `ssh_net_equip_show_run` passed the
  interface name and config section to the device unvalidated (#167):**
  `eth0; id` went through verbatim, and `validate_builtin` skips the whitelist
  for specialised tools. `validate_identifier` now refuses anything but
  letters, digits, space and `/._-:`; it refuses rather than escapes, since no
  escaping is correct across a POSIX shell, a Cisco CLI and JunOS.
- **Smaller defects from the same fuzz pass (#171):** `validate_network_target`
  accepted a leading hyphen and `interface` / `server` / `record_type` had no
  validator (`dig '-f/etc/passwd'`); `history://recent?since=100000000d`
  reached chrono's panicking constructors and, with `panic = "abort"`, killed
  the bridge; `AuthConfig` accepted unknown fields (`passphraze` loaded
  silently and surfaced later as `SshKeyInvalid`); YAML parse errors printed
  three source lines around the fault, close enough to a `password:` to echo
  it, and now print line and column only; `build_top_command` wrapped
  `count + 1` to `head -n 0`; `entropy_threshold: .nan` left the entropy
  detector enabled and redacting nothing, and is now refused at load.
- **`rustls` 0.23.43 -> 0.23.45, RUSTSEC-2026-0285 (#212):** TLS 1.3
  handshake messages accepted at the wrong encryption level. Superseded by
  the 0.23.46 bump under **Fixed** above.
- **`russh` 0.62.7 -> 0.63.1 (#157, #160).** The bump merged unbuilt and
  `main` did not compile. `check_server_key` now receives a
  `PublicKeyOrCertificate`, and **a CA-signed host certificate is refused**:
  `known_hosts` pins a bare key and cannot judge a CA. `hardened_preferred`
  advertises no certificate algorithm, so a conforming server never offers
  one. `chacha20` 0.10.1 (yanked) -> 0.10.2.

**Fixed**

- **Twenty-three AWX tools ignored `timeout_seconds` (#165).** The schema
  published it; the handlers passed `awx.api_timeout` regardless. It is now
  honoured, and a value outside the published `1..=3600` is refused rather
  than clamped.
- **`ssh_config` parsing (#177):** a `Host *` block followed by another `Host`
  line was finalised as a real host named `*`; `Port 0` was taken at face
  value and produced a host that could never connect, and now warns and falls
  back to 22 like any other invalid port.

**Development only — no change to the shipped binary's behaviour**

- `cargo test` no longer rotates the developer's real
  `~/.local/share/bridge-mcp/audit.log` (#227); twenty Makefile targets no
  longer report success when the tool they wrap failed, so `make ci` cannot go
  green on an open advisory (#162); the dev profile builds with
  `line-tables-only` and dependencies without debuginfo (#225).
- Tests and CI: clippy 1.99 `assert_is_empty` (#221), host-key decision
  matrix (#166), daemon readiness probe (#163), two `dead_code` warnings on a
  default build (#149), mutation score published by CI (#164), three red
  workflows greened (#199).
- Fuzz: shell dictionary and asserting targets (#170, #172, #176), eight mute
  targets deleted and 34 seeded (#177). Live-probe harness and Raspberry
  campaigns (#188, #195, #211). README: five claims the tree did not support
  (#150).
- Dependencies: `dirs` 6 -> 7 (#215), `syn` 2 -> 3 (#144), `uuid` (#156),
  `rust-minor-patch` groups (#213, #217), `actions/setup-python` 6 -> 7
  (#143), `actions/labeler` 5 -> 7 (#142).

## [3.0.0] - 2026-08-26

**bridge-mcp is now a Modern-only MCP server.** It speaks MCP revision
`2026-07-28` and nothing else. There is no dual-era mode, no negotiation
window, and no deprecation period.

### MIGRATION — read this before upgrading

**Any client older than the Modern era stops working the moment you install
3.0.0, and it cannot recover on its own.**

A legacy client opens a connection by sending `initialize`. bridge-mcp 3.0.0
answers that method with exactly one thing:

```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32022,
 "message":"Unsupported protocol version",
 "data":{"supported":["2026-07-28"],"requested":"2025-11-25"}}}
```

`-32022` tells the client which revision would work. It does **not** let the
client fall forward: a client that only implements `initialize` has no code
path that can issue `server/discover`, so the connection is dead. This arm
exists because the spec requires a self-describing refusal, not because it
provides compatibility. Upgrade the client, or stay on 2.2.0.

Concretely: if `bridge-mcp serve` used to work under your MCP host and now
logs nothing but `-32022`, your host is pre-Modern. Pin `bridge-mcp = "2"`
until it ships Modern support.

#### Methods removed

| Removed | Replacement |
|---|---|
| `initialize` | `server/discover` — see below |
| `notifications/initialized` | none; there is no handshake to complete |
| `ping` | none; liveness is the transport's problem (process liveness on stdio, HTTP keepalive) |
| `logging/setLevel` | per-request `_meta`; the level is now declared on each request instead of latched onto the connection |
| `resources/subscribe` | `subscriptions/listen` with `params.notifications.resourceSubscriptions` |
| `resources/unsubscribe` | ending the `subscriptions/listen` request |
| `notifications/roots/list_changed` | none |
| `completions/complete` (plural) | `completion/complete` (singular) is now the only accepted spelling |

#### Wire shapes that changed

- **Connection opening.** `server/discover` replaces the `initialize` /
  `notifications/initialized` pair. Its result is a new shape:
  `resultType`, `supportedVersions`, `capabilities`, `instructions`,
  `ttlMs`, `cacheScope` — and **`serverInfo` has moved** out of the top
  level into `result._meta["io.modelcontextprotocol/serverInfo"]`. Any
  client reading `result.serverInfo.name` reads `null` now.

- **Per-request `_meta` envelope.** Protocol revision, client identity and
  client capabilities are no longer negotiated once; every client→server
  request carries them:

  ```json
  "_meta": {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "…", "version": "…"},
    "io.modelcontextprotocol/clientCapabilities": {}
  }
  ```

  This is what feeds the destructive-operation elicitation gate. A
  `tools/call` on a `destructive_hint: true` tool that omits
  `clientCapabilities.elicitation` while
  `security.require_elicitation_on_destructive: true` is set is refused —
  the gate is fail-closed, exactly as it was when the flags came from
  `initialize`.

- **Notifications are opt-in.** The server emits no notification until a
  `subscriptions/listen` request asks for it, and every notification it
  does emit carries `params._meta["io.modelcontextprotocol/subscriptionId"]`.
  The server's acknowledgement echoes back the *subset it actually
  supports* — treat the ack, not your request, as the source of truth.

- **`capabilities.extensions`.** Tasks are no longer core protocol; they are
  the `io.modelcontextprotocol/tasks` extension, declared as a key of
  `capabilities.extensions`.

- **HTTP transport: three REQUIRED request headers.** Every POST must carry
  `MCP-Protocol-Version`, and every request must carry `Mcp-Method` (the
  JSON-RPC method). `Mcp-Name` is required for `tools/call`,
  `resources/read` and `prompts/get`, mirroring `params.name` or
  `params.uri`. These are not routing hints: *"These headers are REQUIRED
  for compliance."*

  A missing required header, or one whose value contradicts the body, is a
  Server Validation failure — **HTTP `400` plus JSON-RPC `-32020`
  HeaderMismatch**, both mandated. `MCP-Protocol-Version` and
  `_meta.protocolVersion` are a header/body pair and must agree; a
  disagreement is a mismatch (`-32020`), not an unsupported version.

  ORDER MATTERS AND IS OBSERVABLE: header validation runs before
  version-support checking. A Legacy `initialize` POST trips both — it is
  missing `Mcp-Method` and names an unsupported revision — and the
  Compatibility Matrix resolves that row to server validation, so the
  answer is `-32020`, not `-32022`.

  Browser clients: `Mcp-Method` and `Mcp-Name` are in the CORS allowlist. A
  required header that preflight strips is a header the browser can never
  send.

- **The declared revision is enforced on BOTH transports.** A request whose
  `_meta["io.modelcontextprotocol/protocolVersion"]` names a revision this
  server does not speak is refused `-32022`, carrying `data.supported` and
  `data.requested`. In 2.2.0 this field was parsed and read by nobody, so
  any value was served. An ABSENT `protocolVersion` is still served:
  nothing establishes it as mandatory the way `clientCapabilities` is.

  `server/discover` is exempt, because the discovery result is where a
  client reads `supportedVersions` and picks one — refusing it would deny
  the client the list it needs to recover.

- **BREAKING: JSON-RPC batching is refused on every transport.** Batching was
  removed in revision 2025-06-18 and 2026-07-28 does not reinstate it:
  `JSONRPCMessage` is `JSONRPCRequest | JSONRPCNotification | JSONRPCResponse`
  — three object forms, no array form — the word "batch" appears nowhere in
  the published schema, and Streamable HTTP adds *"The body of the HTTP POST
  MUST be a single JSON-RPC request or notification."* An array is answered
  `-32600` (`400` over HTTP). The code is this server's choice — the spec
  states the client-side MUST but defines no server-side procedure.

  `-32600 Invalid Request`, deliberately, and not `-32700 Parse error`: the
  array is well-formed JSON that this protocol has no shape for, and telling
  a client its JSON was malformed sends it looking in the wrong place.

  **stdio and the daemon socket are included, and that is the change.** For
  one release the refusal was HTTP-only, on the reasoning that the quoted
  MUST is written for the HTTP POST body. That held for the quote and not for
  the schema, which has no array form on any transport — so the server's
  answer depended on which door the client knocked at. A client that batched
  over the daemon socket will now get `-32600` per frame; the session is not
  closed, and ordinary single requests on the same connection continue to be
  served.

  Removed from the public API with it: `mcp::protocol::IncomingMessage` (both
  variants) and `WriterMessage::BatchResponse`.
  `McpServer::parse_incoming` now returns `Result<JsonRpcMessage,
  JsonRpcError>` instead of `Result<IncomingMessage, serde_json::Error>`, and
  `SessionReader::recv` yields `Result<JsonRpcMessage, JsonRpcError>` instead
  of `Result<IncomingMessage, String>` — the error type changed because a
  `String` cannot carry the `-32600`/`-32700` distinction the caller has to
  make.

- **HTTP: sessions and stream resumption are gone.** No `Mcp-Session-Id`
  header, no session lifecycle, no `DELETE /mcp`. `GET /mcp` no longer
  serves an SSE stream — `subscriptions/listen`, issued as an ordinary
  POST, is the only server-to-client notification path. `GET` and `DELETE`
  on `/mcp` return **405** with `Allow: POST` — the path exists, the method
  does not. There is no `Last-Event-ID` and no redelivery buffer: a broken
  stream means the client re-issues with a **new** request id, so plan for
  duplicate work rather than assuming id-keyed idempotency. List endpoints
  no longer vary per connection.

  An accepted `subscriptions/listen` answers on the response body of the
  POST that carried it, as `text/event-stream`, and holds its request id
  open. A REFUSED listen answers as JSON — it has no stream to hold open,
  and dressing a refusal as a stream turns an error into a hang. The
  subscription is dropped when the response body is dropped, by whatever
  route: client disconnect, cancellation, or the server dropping it. The
  stream now carries `X-Accel-Buffering: no`, the header the transport page
  SHOULD-requires when opening SSE. It matters most for this stream
  precisely because it is quiet by design: a buffering reverse proxy holds
  each notification until it has bytes enough to flush, and the symptom is
  not a broken connection but an event arriving minutes late, which reads as
  "the server never sent it".

- **BREAKING: an unimplemented method over HTTP is `404`, not `200`.**
  *"If the server does not implement the requested RPC method, it MUST
  respond with `404 Not Found` and a JSON-RPC error with code `-32601`."*
  The body was already right; the status was `200`. The two are a pair, and
  the spec says why in the same paragraph — the JSON-RPC body is what
  distinguishes this `404` from one returned by a legacy HTTP+SSE server
  that does not host the modern endpoint. `200` broke the client half:
  a dual-era client falls back to `initialize` on `400`/`404`/`405` unless
  the body is a recognised modern error, and `200` is not a status it
  inspects at all. Scoped to `-32601` exactly; every other JSON-RPC error
  comes from a method this server does implement and still answers `200`,
  because remapping those would claim the endpoint is missing whenever a
  tool rejected its arguments.

- **`/.well-known/mcp.json` no longer advertises `"roots": true`.** `roots`
  is a CLIENT capability, declared per request in `_meta`; a server claiming
  it states something that cannot be true, on the one endpoint whose job is
  to say what this server is. It was knowingly left in place once as "a
  separate decision" because the payload may have third-party parsers — this
  is where that decision is taken, alongside every other breaking wire change
  rather than deferred into a release that promises stability. `tools`,
  `resources` and `prompts` remain and are all real server capabilities.

  Not changed, and worth stating because it looks like the same bug: the
  `Accept` header is still not validated. *"The client MUST include an
  `Accept` header"* is a client MUST with no server counterpart — Server
  Validation enumerates three failure conditions and `Accept` is in none of
  them — so refusing on it would mint a `-32020` outside what the spec
  allocates.

  `/health` no longer reports `sessions` or `max_sessions`.
  **`http.max_sessions` and `http.session_timeout_seconds` are now REJECTED
  at load.** They governed the `Mcp-Session-Id` lifecycle this release
  deletes, so they cap and expire nothing; a config that still sets either
  one fails to start with a message naming the key and what replaced it.
  Leaving them parsed-and-inert was the same mistake this project called out
  in 2.2.0 for `audit.retain_days` — documented in every release, executed
  in none — and the cost is not the wasted field but the operator who
  believes a limit is in force. Remove them; use
  `limits.max_concurrent_commands` and `limits.command_timeout_seconds`
  instead. `sessions.max_sessions` is a different key and still governs the
  SSH connection pool.
  Cross-call state must travel as explicit handles in tool arguments —
  which is what `ssh_session_create` → `session_id` → `ssh_session_exec`
  and `output_id` → `ssh_output_fetch` already were.

#### 2.2.0 fixes that 3.0.0 supersedes

If you are reading 2.2.0's notes alongside these, four of its changes no
longer describe the code. This is intentional; do not re-apply them.

- 2.2.0 changed `capabilities.resources.subscribe` to `false` because
  `notifications/resources/updated` was never emitted. 3.0.0 emits it, so the
  flag is back to `true`. The flag survives the folding of the RPC pair into
  `subscriptions/listen`: it says whether resource-update notifications exist
  at all, not which method opens them.
- 2.2.0 taught the server to accept **both** `completion/complete` and
  `completions/complete`. 3.0.0 accepts only the singular spelling the
  spec defines.
- 2.2.0 made the HTTP layer reject an unsupported `MCP-Protocol-Version`
  header with 400, and ACCEPTED an absent one by assuming `2025-03-26`. The
  400 stands and is now a JSON-RPC body rather than a bare string; the
  assumption is gone, because assuming a Legacy revision for a header-less
  POST was the door a pre-Modern client walked through. The header is
  required, not advisory. The `_meta` revision is enforced separately, on
  both transports.
- 2.2.0 hardened `initialize` param parsing (raising a swallowed `debug!`
  to `warn!` and recovering `protocolVersion` from the raw value). All of
  that code is deleted: `initialize` is now a single `-32022` arm.

Everything else 2.2.0 fixed still stands — the concurrency-permit deadlock
on `tasks/result`, the permit escape on task-augmented calls, the notification
that got a `Response`, the stdio EOF hang, the unstable `mcp_search_tools`
ordering, the pagination-cursor, cancellation, unknown-tool and root-scoping
corrections, and the five command-injection sites.

### Added

- **`subscriptions/listen`** (MCP 2026-07-28) — clients opt into
  `toolsListChanged`, `promptsListChanged`, `resourcesListChanged` and a
  list of `resourceSubscriptions` URIs. The request gets **no immediate
  result**: its JSON-RPC `id` IS the subscription id and stays open until
  teardown, and the server acknowledges out of band with
  `notifications/subscriptions/acknowledged` carrying the subset it can
  actually honour (URIs whose scheme no resource handler serves are
  dropped from the echo).
- **`notifications/resources/updated`** now has a real producer.
  `history://recent` is change-detected exactly, via a new monotonic
  revision counter on `CommandHistory`; remote-backed schemes
  (`metrics://`, `services://`, `health://`, `file://`, `log://`) are
  emitted on a 30 s poll interval as a "poll again" hint, because the
  bridge has no change feed for the remote host.

### Changed

- **BREAKING**: protocol revision is `2026-07-28` and
  `SUPPORTED_PROTOCOL_VERSIONS` is a one-element list. `server.json`
  (`mcpVersion`), `.well-known/mcp/server-card.json` (`mcp_version`) and
  the `GET /.well-known/mcp.json` endpoint all read the same
  `PROTOCOL_VERSION` constant, guarded by `tests/discovery_metadata.rs`.
- `.claude-plugin/marketplace.json` and `plugin/.claude-plugin/plugin.json`
  are now synced by `make sync-server-json` and drift-guarded in CI. Both
  had sat at `1.20.0` through two releases and were only brought to `2.2.0`
  by hand; nothing kept them there.

- **BREAKING**: `resources/subscribe` and `resources/unsubscribe` are
  removed — folded into `subscriptions/listen`'s `resourceSubscriptions`,
  per the 2026-07-28 schema ("It replaces the former
  `resources/subscribe` RPC"). Since 2.2.0 both already answered `-32601`
  from live dispatch arms; now the arms are gone too, so the refusal is
  the ordinary unknown-method one.
- **BREAKING**: notifications are opt-in. A session that never sent
  `subscriptions/listen` now receives no `list_changed` notifications at
  all; config hot-reload previously broadcast them to every live session.
- `resources.subscribe` is advertised as `true` again (2.2.0 set it to
  `false` because nothing emitted `resources/updated`).
- **BREAKING (lib API)**: `NotificationFanout` and `FanoutGuard` are
  removed from `bridge_mcp::mcp::session_context`, superseded by
  `bridge_mcp::mcp::subscriptions::SubscriptionRegistry`.
  `SessionContext::resource_subs` and
  `McpServer::allocate_session_resource_subs_for_test` are removed with
  the RPC pair they existed for.

### Removed

- The `Mcp-Session-Id` session lifecycle, the standalone `GET /mcp` SSE
  handler, `DELETE /mcp`, and the `Last-Event-ID` resumption buffer.
- **BREAKING (lib API)**: `bridge_mcp::mcp::transport::session_store` and
  `build_router_with_store`. The store existed to be swapped for a shared
  backend "once the stateless-transport spec lands"; that spec landed and
  removed sessions rather than distributing them.
- **BREAKING (lib API)**: `bridge_mcp::mcp::session_capabilities` and its
  `SessionCapabilities` type, `SessionContext::caps`, and
  `McpServer::allocate_session_capabilities_for_test`. Capabilities are
  per-request; a request that declares none is refused before any handler
  reads one.
- The `initialize` / `notifications/initialized` handshake, `ping`,
  `logging/setLevel`, `notifications/roots/list_changed`,
  `resources/subscribe`, `resources/unsubscribe`.

### Conformance sweep (2026-08-22)

Everything below was found by probing the reference client — Claude Code
2.1.239 with `MCP_PROTOCOL_NEGOTIATION=auto`, which negotiates Modern over
stdio — rather than by reading. Before it, that client connected and then
refused `tools/list` outright, so a Modern client saw ZERO tools.

**Result members this server did not emit.**

- `resultType`, missing from every result. *"All results must now include a
  `resultType` field."* The companion rule, *"Clients MUST treat an absent
  `resultType` as `complete`"*, is a CLIENT-side bridge for pre-2026-07-28
  servers; a server that declares this revision and leans on it is asking for
  the compatibility path for a revision it claims not to speak. Now stamped
  centrally in `JsonRpcResponse::success`.
- `ttlMs` + `cacheScope`, missing from five of the six cacheable operations.
  The published schemas make both mandatory on `server/discover`, `tools/list`,
  `prompts/list`, `resources/list`, `resources/templates/list` and
  `resources/read`; only discovery sent them. `resources/read` gets
  `ttlMs: 0` and `cacheScope: "private"` — it returns log contents and shell
  history off a host this server has no change feed for, so any positive TTL
  would assert freshness it cannot observe.
- `io.modelcontextprotocol/serverInfo` in every result's `_meta`, not only on
  discovery. The protocol is stateless and a client may interleave unrelated
  requests on one transport, so nothing else on the wire says which server
  answered.

**`_meta.protocolVersion` is now REQUIRED.** The per-request protocol fields
table marks it `Required: Yes` alongside `clientCapabilities`, and *"A request
missing any required field is malformed; the server MUST reject it with
JSON-RPC error code `-32602`."* It used to be served. `server/discover` and
`initialize` stay exempt, for the reason already documented for the capability
gate and one more: a client that does not yet know which revisions this server
speaks cannot honestly declare one.

**HTTP: `Mcp-Name` Base64 sentinel decoding.** *"servers MUST decode an encoded
`Mcp-Name` or `Mcp-Param-{Name}` value before comparing it to the corresponding
request body value."* Nothing decoded anything, so the `=?base64?…?=` wrapper
was compared against the raw body value and never matched. The failure mode ran
backwards: a client is REQUIRED to encode when the value is not
plain-ASCII-safe, so the better it conformed the more reliably it was refused —
and `Mcp-Name` mirrors `params.uri` on `resources/read`, where this server
serves `file://` and `log://` paths off remote hosts.

**OAuth: the refusals were not discoverable.**

- `GET /.well-known/oauth-protected-resource` did not exist. *"MCP servers MUST
  implement OAuth 2.0 Protected Resource Metadata (RFC9728)."*
- The 401 carried no `WWW-Authenticate` header, so a client had no way to find
  the authorization server the flow tells it to extract from there.
- An insufficient scope answered 401 instead of 403, so a client re-authorized
  with the same scope set and looped. It also reported only the FIRST missing
  scope, which is the incremental challenge the spec forbids by name.

Not changed, because it was already correct: token audience IS validated, by
`Validation::set_audience` inside `jsonwebtoken`.

**Two latent bugs, both invisible until a third case existed.**

- `ResultType` carried `rename_all = "camelCase"`. `Complete` and `Task` are
  identical under either convention, so nothing caught it; `InputRequired`
  would have gone out as `"inputRequired"`, which a client MUST treat as
  invalid.
- `ElicitationCreateParams` had no `mode`, so every elicitation request this
  server built was missing the discriminator of the union it belongs to.

### Multi Round-Trip Requests

**The destructive-confirmation gate is MRTR-shaped.** What the previous
revision of this file called "the largest known gap in the release" is closed
for the caller that mattered.

`security.require_elicitation_on_destructive` no longer rests on a
server-initiated `elicitation/create` no conforming client is obliged to
answer. The server returns an `InputRequiredResult` and the client retries the
same call under a new id with the answer attached. The gate runs before
execution, before task promotion and before any audit write, so replaying the
call has no side effects to repeat — a property of this gate, not of the
pattern.

`requestState` is HMAC-SHA256 over base64url JSON, constant-time compared, and
binds all three replay defences the spec asks for: the request identity (method
plus a digest of the tool name AND its arguments, so a confirmation for
`ssh_exec rm /tmp/x` cannot authorise `ssh_exec rm /`), a 5-minute TTL, and the
authenticated principal. The principal is empty on every transport that reaches
the gate today and structurally so — stdio authenticates nobody, and HTTP
dispatches ordinary POSTs with no session, so the gate refuses destructive
tools there before any state is issued.

Deliberately NOT the `Sha256(key || data)` construction in
`security::recording`: that is a length-extendable prefix-MAC. It is not
exploitable there and is not being changed, but it must not be copied into a
path where the attacker chooses the payload.

Key from `MCP_REQUEST_STATE_KEY`, else per-process random. **Set it on any
deployment running more than one bridge-mcp behind one address**, or a retry
landing on another instance fails its signature and the user confirms forever.

`inputResponses` are honoured ONLY alongside a `requestState` this server
signed for this principal and this exact call. Without that binding a client
posts an acceptance on its first call and runs any destructive tool with nobody
asked.

**One confirmation, not two.** Nineteen handlers ran their own
`elicitation/create` on top of the global gate — a second server-to-client path
that `ClientRequester`'s own doc did not count. All nineteen are annotated
destructive, so with the flag on (the default) every one of them asked twice.
The handler-level path is removed and the flag is now the whole of the
confirmation policy. **If you turned the flag OFF while relying on the
per-handler prompt, turn it back on.**

**The machinery is gone.** `mcp::client_requester`, `mcp::sampling`,
`mcp::pending_requests`, `ElicitationService`, `WriterMessage::Request`,
`JsonRpcOutboundRequest`, `SessionContext::pending` and
`ToolContext::pending_requests` are deleted. An inbound JSON-RPC response is
dropped with a log line: JSON-RPC 2.0 has no reply to a Response.

### Everything MRTR, and what each caller cost

All three callers of the deleted server-initiated pattern are converted. They
needed three different shapes, and the differences are the interesting part.

**The destructive-confirmation gate** — replay is free. It runs before
execution, before task promotion and before any audit write, so answering
`input_required` and re-running the whole call on the retry repeats nothing.

**Client roots** — replay is free too, and the cost is a round trip per
request rather than per session. Roots are asked for at the GATE, because
`validate_root_scope` runs inside `execute` and a question asked from there
would arrive after the write it guards. `ROOT_SCOPED_TOOLS` names the seven
tools that need them, and a test reads the handler sources so the two cannot
drift. A Modern server may not carry a previous request's answer forward —
"Servers MUST NOT rely on prior requests over the same connection to establish
context" — so this is per-call, and caching it is exactly what that sentence
forbids.

**`summarize=true` sampling** — replay is NOT free, and the naive conversion
is wrong rather than merely slow. `ToolContext::sample` was called from the
middle of `execute`, on output that does not exist until the remote command has
run. Answering `input_required` and re-running would summarise the FIRST run's
output while showing the SECOND run's, and every caller is a diagnostic that
changes between runs: process tables, journal tails, uptime, scan timestamps.
A summary of data the user is not looking at is worse than no summary.

So the finished result travels INSIDE the `requestState` instead, and the
remote command runs exactly once. `ToolContext::request_summary` records the
request and returns; the dispatcher seals the result, asks, and appends the
model's reply on the retry without dispatching the tool again. Above 48 KiB of
serialized result the round trip is skipped and the raw output returned, which
is what a client that declares no `sampling` already receives.

Sealed as three fields — the concatenated text, `structuredContent`, `isError` —
and not as a serialized `ToolCallResult`: deriving `Deserialize` on that type
drags it through every content variant it can hold, for a payload enrichment
throws away. The thirteen identical copies of the enrichment collapse into one
`append_summary`, marker byte-for-byte unchanged.

Asking is batched. A destructive path-scoped tool asks for the confirmation AND
the roots in one result, because `inputRequests` is a map and challenging
piecemeal "forces multiple authorization round-trips for a single operation and
degrades user experience".

**`inputResponses` are honoured only alongside a `requestState` this server
signed for that exact call** — for all three. Forging a confirmation runs a
destructive tool with nobody asked; forging a root set widens the client's own
scope; forging a sealed result answers a call with output the server never
produced. Each has its own bypass test.

### Known non-conformance

- **`notifications/progress` is unreachable over HTTP.** `handle_post`
  dispatches with no session, so a tool has no channel to emit on. The spec
  makes the progress stream a MAY, so this is a gap rather than a violation,
  but a client sending `progressToken` over HTTP gets nothing and no error.
- **`Mcp-Param-{Name}` headers are not validated.** This server publishes no
  `x-mcp-header` annotations, so no conforming client sends one, and the
  MUST that would apply ("Servers MUST reject requests with a recognized
  `Mcp-Param-{Name}` header that ... does not match") has no recognized header
  to act on. It becomes real the day a tool schema carries the annotation.

### Raspberry Pi campaign fixes (2026-08-23)

Four defects found by a live end-to-end campaign against a Raspberry Pi, all
one family: a mechanism reporting a state it had not established.

- **BREAKING (lib API)**: `ParsedTable::select_columns`
  (`src/mcp/tool_handlers/utils.rs`) now takes `self` by value instead of
  `&self`. `ParsedTable` is publicly reachable
  (`bridge_mcp::mcp::tool_handlers::utils::ParsedTable`), so
  `let a = table.select_columns(x); let b = table.select_columns(y);` on the
  same binding no longer compiles — the second call needs a table rebuilt
  from the first result. (`ParsedTable` also gained and then lost
  `#[derive(Clone)]` within this same range; net effect on the public surface
  is only this signature change.)
- **A `columns=` filter that matches no header now returns the full table
  instead of an empty one.** `ssh_net_connections listening=true
  columns=["Netid","Local Address:Port"]` — the labels `ss` prints, where the
  handler normalizes to `LOCAL_ADDRESS`/`PEER_ADDRESS` — reported zero rows
  on a Pi with twenty-odd sockets listening, and nothing told the caller that
  apart from a host with nothing listening at all. Two documented contracts
  already said otherwise: unknown columns are silently ignored, and the
  header is always preserved. `select_columns` now leaves the table
  unfiltered when none of the requested names match, rather than emptying it.
- **`registry::unknown_tool_message` is new (lib API).** It tells a tool that
  is registered but whose group is disabled apart from one that is not
  registered at all — both used to answer the identical
  `"Unknown tool: …"` text.
- **`server/discover` now reports `cacheScope: "private"`, not `"public"`.**
  Its `instructions` vary by caller — the `LIMITS:` line states a per-client
  override — so a shared cache could otherwise replay one caller's stated
  limit to a different caller entitled to a different one.
- **The `LIMITS:` line in server instructions now states the limit the
  calling client actually gets.** It read the base
  `config.limits.max_output_chars` (40000) while the server applied
  `effective_max_output_chars(client_name)`, which doubles that to 80000 for
  a Claude client under the built-in Tier 1 override — an agent budgeting
  against the advertised figure was under-using its own allowance by half.
- **An app table no longer announces a column a `columns=` filter removed.**
  Four handlers declared a fixed app-table column list and then built the rows
  from a table `maybe_reduce_table` may have narrowed, so
  `columns=["USER","COMMAND"]` still published
  `keys = [user, pid, cpu, mem, command]` with `""` in every filtered cell.
  The structured half said "this field exists and is empty" about data the
  caller had asked not to receive, while the text half of the same result was
  right — a client reading it could not tell an absent column from a genuinely
  empty value. The columns are now derived from what survived the reduction.
- **`ssh_session_exec` now leaves an audit-log and history trace on both
  success and failure.** Previously only a denied session command was
  recorded — under `security.mode: permissive` almost nothing is denied, so
  a session command that ran (including a destructive one) or failed with a
  session-manager error left no trace at all in `audit.log` or
  `ssh_history`.

### Lint and documentation fixes (2026-08-23)

- **32 clippy errors and two broken rustdoc links, none of them reachable
  before this release.** `ci.yml` only runs on push-to-main and on pull
  requests, so the 149 commits that became 3.0.0 were never linted as a
  branch. The Clippy job also carries no `RUSTUP_TOOLCHAIN`, unlike every
  other job, so it follows real stable — 1.98 since 2026-08-18 — while a
  local `cargo clippy` uses the 1.94.0 pinned by `rust-toolchain.toml` and
  sees none of this. Two of the new lints contradict each other:
  `unused_async_trait_impl` rejects an `async fn` impl body with no `.await`,
  and `manual_async_fn` rejects the `fn -> impl Future { async move { … } }`
  rewrite of that same function. The form both accept is the one the
  `StandardTool` trait already uses for its own default impls, so 29 impls —
  19 `enrich`, 3 `pre_execute`, the five `MockSshConnector`/`MockSshClient`
  methods, `ClientHandler::check_server_key` and `SerialConnection::connect`
  — now return `std::future::ready(…)` from a plain `fn`. Every caller
  awaits immediately, so evaluation order is unchanged. Also boxes the
  280-byte `HostMetricsResult` `Err` variant, replaces two
  `map(…).unwrap_or(…)` with `map_or`, and repairs three intra-doc links
  that pointed at a private or non-existent item (`schema`,
  `Self::with_request_meta`, `Self::sample`).

### Fuzz target repairs (2026-08-26)

- **Four nightly fuzz crashes were assertions in the targets, not panics in
  the product** (issue #135). The harness did not compile for six weeks, so
  its invariants drifted away from the code underneath.
  `fuzz_db_command_builder` asserted `MYSQL_PWD=` and `PGPASSWORD=` were
  present — FIND-031 removed exactly those, moving the builders to
  `--defaults-extra-file` and `PGPASSFILE` so the password stays out of the
  process table; the target was demanding the vulnerability back and failed
  on every input. It now asserts the secret does **not** travel in an env
  var. `fuzz_k8s_validation` was missing `pause` and `resume` from its
  allowlist. `fuzz_db_query_validation` rejected any string *containing*
  `truncate`, flagging `kortruncate`, while the validator matches at token
  boundaries — replaced with a boundary-aware helper, applied to the
  `drop table` and `drop database` invariants too. `fuzz_sanitizer` required
  non-empty output from non-empty input, which input made only of ANSI
  escapes and invalid UTF-8 cannot satisfy; the assertion is now conditional
  on the input carrying printable content. All four crashing inputs are in
  `fuzz/corpus/` so every future run replays them first.

## [2.2.0] - 2026-08-19

> **Never tagged.** No `v2.2.0` tag or release exists; the version went
> straight from `v1.20.0` to `v3.0.0`. This entry is kept because the changes
> it describes shipped inside 3.0.0, and because the numbers `2.0.0`, `2.0.1`,
> `2.1.0` and `2.2.0` are burnt and must not be reused.

Major version because this release breaks compatibility in **21 places, ten
of them in the public library API**. The bar used, so the number is checkable
rather than asserted: a change counts as breaking if it can make a
previously-working client, operator config or downstream crate stop working —
or silently behave differently — with no change on their side.

Numbered **2.2.0** rather than 2.0.0: the changelog already carries 2.0.0,
2.0.1 and 2.1.0 from an earlier 2.x line that was never tagged, and reusing
those numbers would make two different releases share one version string.
1.20.0 is the last tagged release; 2.0.0 through 2.1.0 are skipped, not
repeated. See "Migrating from 1.20.0" at the end of this section.

### Added

- **`tool_groups.listing: progressive`** — `tools/list` exposes only the 3
  discovery meta-tools plus a new generic `mcp_call_tool` dispatcher (the
  inner tool it rewrites to keeps its own annotations and
  destructive-elicitation gate — the dispatch rewrite happens before those
  checks run).
- **Per-param reduction adoption metrics** — `bridge_mcp_reduction_param_used_total`
  and `bridge_mcp_reduction_calls_with_params_total` (Prometheus), plus a
  "Reduction Param Adoption" section in `ssh_health`.
- **Truncation messages now suggest a next step** — each truncated response
  appends an `OutputKind`-specific tip recommending `jq_filter`/`columns`/`limit`
  as appropriate.
- **`serverInfo._meta["io.github.muchiny/build"]`** — every `initialize`
  response now carries the git revision the binary was compiled from
  (`{"rev": "8f75f0aa35c7", "version": "2.2.0"}`; `rev` gains a `-dirty`
  suffix for uncommitted trees, and is `unknown` when built outside a git
  checkout). `bridge-mcp --version` prints the same revision, and
  `make verify-install` exits non-zero when the installed binary was not
  built from the current tree. Added because the binary deployed to
  `~/.local/bin` sat 23 commits stale for 17 days with nothing able to
  detect it: `CARGO_PKG_VERSION` is byte-identical across every build of a
  release, so `--version` could not tell the two apart.

### Changed

- **BREAKING (MCP clients)**: `tools/call` with a `name` that is not in the
  registry now returns a JSON-RPC error `-32602 Invalid params` instead of a
  successful result carrying `isError: true`. Both the synchronous and the
  task-augmented paths agree. `isError` is reserved for a tool that ran and
  failed; an unregistered name never ran. **Side effect**: tool groups
  disabled via `tool_groups.groups` are absent from the registry, so calling
  a tool in a disabled group also changes from `isError` to `-32602`. Clients
  that only inspected `result.isError` must now also inspect `error.code`.
- **BREAKING (lib API)**: `ServerInfo` gained a public
  `meta: Option<serde_json::Value>` field, serialized as `_meta`. Any
  struct-literal construction of `ServerInfo` outside this crate must add
  `meta: None`.
- **BREAKING (no-`jq` builds)**: binaries built without the `jq` feature now
  return an explicit error when `jq_filter`, `yq_filter`, or `output_format`
  are supplied (previously silently ignored), and no longer advertise those
  params in `tools/list`. Lib API: `DataReductionArgs::extract` now returns
  `Result`; `truncate_output_with_cache` takes a 4th `reduction_tip` argument;
  `Metrics::record_pipeline_stats` takes a 5th `params_used` argument.
- **Discovery surface is now deterministic and self-describing.**
  `ToolRegistry::list_tools` returns tools sorted by name (it iterated a
  `HashMap` with `RandomState`, so `tools/list` pagination cursors and
  `mcp_search_tools` results differed in every process), and
  `mcp_search_tools` ranks matches — exact name, name prefix, name substring,
  then description — instead of truncating an arbitrary subset. With the
  default `limit: 20`, queries like "list" (117 matches under a 279-tool
  config, 218 with every group enabled) or "restart" used to drop the best hit
  outright. `mcp_describe_tool` and `mcp_search_tools` now also return each
  tool's `annotations`, which were unreachable in `listing: progressive` mode,
  and `mcp_describe_tool` reports `task_support`. `mcp_describe_tool` returns
  the full annotation object; `mcp_search_tools` returns only
  `readOnlyHint`/`destructiveHint` — it emits up to 200 entries in the one
  mode whose whole point is keeping schema out of context, and the other three
  fields carry nothing a client can act on (`title` restates the `name` in the
  same entry, `openWorldHint` is `true` registry-wide, `idempotentHint`
  follows from `readOnlyHint`). Measured over every group enabled at the
  default `limit: 20`: "list" 9314 → 7271 bytes, "restart" 8855 → 6903,
  "file" 9224 → 7213, "status" 9201 → 7154.
- **BREAKING (MCP clients): `execution.taskSupport` now matches dispatch, with
  one documented exception.** `mcp_list_tool_groups`, `mcp_search_tools` and
  `mcp_describe_tool` declare `"forbidden"` (they are dispatched ahead of the
  task branch, so a `task` object was accepted and silently dropped) and a
  task-augmented call to one of them now returns `-32601`. `mcp_call_tool`
  declares `"optional"`, which is what it already did in practice, and is
  advertised in `tools/list` in **both** listing modes — it was dispatchable
  in both but listed only in progressive mode. It also carries conservative
  annotations of its own (`destructiveHint: true`, matching the MCP default
  for an absent hint) instead of none. **The exception**: `mcp_call_tool`'s
  `"optional"` holds for every inner tool *except* those same three
  meta-tools. The dispatcher rewrites `params.name` before the meta-tool
  guard, so a task-augmented `mcp_call_tool` wrapping one of them still
  returns `-32601`. Reordering dispatch to make the advertisement literally
  true moves logic the destructive-elicitation gate depends on and is deferred
  past 2.2.0; instead the dispatcher's own `description` states the exception
  and the error names both tools and carries structured `data` — see "A
  task-augmented `mcp_call_tool` was refused under a tool name the client
  never sent" under **Fixed**.
- **`tasks/result` no longer reports "Task not found" for a cancelled task.**
  Cancelled tasks store no result, but they remain visible through `tasks/get`
  and `tasks/list`; the error now names the terminal state and points at
  `tasks/get`.
- **BREAKING: `rbac.enabled: true` is now rejected at config load** — a
  config file that loaded successfully before this change can now fail to
  load. Nothing in the request path ever called `RbacEnforcer::is_allowed`
  — no `ToolContext`, `SessionContext` nor `Session` carries a principal
  to check against — so `enabled: true` granted unrestricted access while
  reading as an active security control. `validate_config` now refuses it
  with: "security.rbac is not enforced by this build: `rbac.enabled: true`
  would grant unrestricted access. Set it to false and restrict access
  with `tool_groups.groups` (unlisted groups are already disabled),
  `security.mode` + whitelist/blacklist, or per-host configuration."
- **BREAKING: `verify_checksum` with `mode=resume` or `mode=append` is
  now refused** — instead of silently returning `checksum: None`. No transfer
  mode has ever compared the computed hash against anything on the
  remote host: `verify_checksum` has always been a local
  (upload)/received-bytes (download) SHA256 only, never a
  source-vs-destination comparison. In `resume`/`append` the hash was
  not even computed. The tool now says so explicitly instead of
  returning a success an operator could read as "integrity verified" —
  full remote-side verification is not implemented. Applies to both MCP
  handlers (`ssh_upload`, `ssh_download`) and the CLI
  (`bridge-mcp upload`/`download`). The new shared error message also
  fixed a wording split between the two surfaces: both have always
  accepted `fail_if_exists` and `fail-if-exists` alike (they share one
  `TransferMode::parse`), but each *advertised* only its own spelling in
  the "valid modes" error text. The shared message now names both.

### Security

- **Command injection in five domain builders.** Arguments reaching the shell
  unescaped are now either escaped or validated:
  - `log_aggregation` — `log_files` was interpolated bare into `tail`,
    `grep -r` and `for f in …` by `ssh_log_tail_multi`, `ssh_log_search_multi`
    and `ssh_log_aggregate` (all annotated `read_only`, so exempt from the
    destructive-elicitation prompt). A new `validate_log_files` enforces a
    character allowlist that keeps globbing usable while making command
    substitution and chaining unrepresentable. `build_log_aggregate_command`
    now returns `Result<String>` (**BREAKING**, lib API), and an empty
    `log_files` is now an error rather than a silent no-op (**BREAKING**:
    a call that previously succeeded doing nothing now fails).
  - `diagnostics` — `symptom` sat inside a *double-quoted* `echo`, where
    command substitution needs no breakout at all; `since` sat inside single
    quotes. Both are now `shell::escape`d.
  - `database` — the pgpass tempfile escaped `\` and `:` for host, database
    and user but not `'`, while emitting each as a single-quoted `printf`
    argument. The POSIX single-quote escape is now applied to all three.
  - `file_advanced` — `build_template_command` escaped `output_path` for the
    redirection then re-inserted the raw value into the trailing `echo`.
  - `orchestration` — `ssh_canary_exec`, `ssh_rolling_exec` and
    `ssh_fleet_diff` take a free-form `command` (and `health_check`) exactly
    like `ssh_exec`, but only went through the blacklist-only
    `validate_builtin`, escaping the whitelist that `ssh_exec` is subject to.
    They now validate those fragments with the full policy via a new
    `standard_tool::validate_free_form_command`.
- **Unvalidated `chunk_size` truncated remote files.** The value went straight
  from the request to `vec![0u8; n]`. With `0`, the remote handle was already
  open with `TRUNCATE` when the copy loop exited immediately: the remote file
  was emptied and the call reported success (`write_bytes` looped forever
  instead); with `u64::MAX`, allocation failure aborted the process. Chunk
  sizes are now clamped to 4 KB..=64 MB at every point of use, and both the
  upload and download schemas declare `minimum`/`maximum`. **BREAKING** for
  any caller passing a value outside that range: it is silently clamped
  rather than honoured.
- **AWX bearer token stored verbatim in command history.** `process_success`
  and `log_failure` (`src/domain/use_cases/execute_command.rs`) passed the
  *raw* command to `AuditEvent::new`, `CommandHistory::record_success` /
  `record_failure`, and the returned `command` field — only the command
  *output* was sanitized. `AuditLogger` already re-sanitized `event.command`
  defensively before writing, but `CommandHistory` had no sanitizer at all,
  so a token typed on the command line (e.g. an AWX
  `-H 'Authorization: Bearer {token}'`) was re-exported verbatim by
  `ssh_history` and the `history://recent` MCP resource, both enabled by
  default. The command is now sanitized once at the fan-out point, before it
  reaches audit, history, or the response.
  **BREAKING (output shape):** `SanitizeConfig::default()` has `entropy_detection:
  true` (threshold 4.5, min length 16). Commands are now fed through that
  detector too, so any opaque argument 16+ characters long with high
  entropy — a base64 blob, a generated ID, a UUID without hyphens — will be
  replaced with a redaction marker in `ssh_history` output and the
  `history://recent` resource, even when it wasn't a secret. Ordinary
  commands (paths, flags, hostnames) are unaffected.

### Fixed

- **A task-augmented `mcp_call_tool` was refused under a tool name the client
  never sent.** The dispatcher rewrites `params.name` to the inner tool before
  the meta-tool guard runs, so wrapping `mcp_search_tools` in an
  `mcp_call_tool` call carrying a `task` object answered `-32601 … :
  mcp_search_tools` — naming a tool absent from the request at transport
  level. In `listing: progressive` this is the client's only tool advertising
  `taskSupport: "optional"`, so it is also its only legal async move. The
  refusal stands (the three discovery meta-tools are dispatched ahead of the
  task branch and genuinely cannot honour a task), but it now names both ends
  — "… : mcp_search_tools, reached via mcp_call_tool" — and every
  `taskSupport: "forbidden"` refusal now carries `data: {"tool": …}`, plus
  `"via"` when it came through the dispatcher, so a client can branch without
  parsing English. Direct calls keep their original message and omit `via`.
  `mcp_call_tool`'s own `description` states the exception. New lib API:
  `JsonRpcError::task_not_supported_via`.
- **`tasks/result` emitted Rust `Debug` casing on the wire.** The
  terminal-state error was built with `{:?}` on a `TaskStatus` carrying
  `#[serde(rename_all = "lowercase")]`, so this endpoint reported `Cancelled`
  while `tasks/get` reported `cancelled` for the same task. It now uses the
  serde form, and the error carries `data: {"taskId": …, "status": …}` so the
  terminal state is reachable without string-matching the English message.
  New lib API: `JsonRpcError::with_data`.
- **`tools/list` panicked on a huge pagination cursor.** A cursor of
  `18446744073709551615` parses cleanly to `usize::MAX`, and the page end was
  computed as `start + page_size` *before* being clamped to the tool count —
  an "attempt to add with overflow" panic in debug builds, and in release a
  wrap to `49` that the `start < len` guard happened to render as an empty
  page. Now `saturating_add`, so both profiles return the same empty page a
  past-the-end cursor already did.
- **Test contexts ignored their own security config.** `create_test_context_with_config`
  hardcoded `CommandValidator::new(&SecurityConfig::default())`, so no test
  could exercise a custom whitelist or security mode and every assertion about
  `validate()` was vacuous. It now builds the validator from the config passed in.
- **jq error hint named a nonexistent param** — the hint referenced `fields`
  instead of the real `columns` param.
- **Handler schemas understated the default output cap** — docs said
  "typically 20000" while the real default is 40000.
- **The server answered JSON-RPC notifications (G-3).** `route_incoming_message`
  special-cased three known notification methods and then unconditionally built
  a request from whatever was left, copying `message.id` with no check — so an
  unrecognized notification (the reachable case: `notifications/progress`
  against a server-issued `progressToken`) got dispatched and answered, in
  violation of JSON-RPC 2.0 §4.1 ("the receiver must not send a response to a
  notification"). `route_incoming_message` now drops any message with no `id`
  before dispatch, regardless of method name. Wire-visible in passing:
  `JsonRpcResponse.id` no longer carries `#[serde(skip_serializing_if)]`, so a
  Response whose id could not be determined (e.g. a JSON parse error) now
  serializes an explicit `"id": null` instead of omitting the key — JSON-RPC
  2.0 §5 requires the member to always be present.
- **`completion/complete` (singular) was unreachable — the whole
  `DefaultCompletionProvider` was dead code over the wire.** The MCP
  2025-06-18 schema names this method `completion/complete`, and the
  installed Claude Code client sends only that spelling; the router matched
  only the plural `completions/complete` carried over from an earlier
  draft, so every real completion request got `-32601 Method not found`.
  Both spellings now dispatch to the same handler.
- **A cancelled request still got answered (G-17).** After
  `notifications/cancelled`, the spec says the receiver SHOULD NOT send a
  result or an error for that request id — we were still returning a
  `-32800 Request cancelled` response. The stdio transport now suppresses
  that write-back. **Wire-visible**: a stdio client that relied on reading
  the `-32800` response as its cancellation confirmation now gets nothing
  at all for that request id, per spec. The HTTP transport is unaffected —
  it has no `notifications/cancelled` path and still returns the `-32800`
  envelope as its terminal answer.
- **An unsupported `MCP-Protocol-Version` header was silently accepted
  (G-5).** `POST /mcp` only ever read the header name to add it to the CORS
  allowlist; the value itself was never checked, so `1900-01-01` or garbage
  like `not a version!!` got a normal `200`. The Streamable HTTP spec MUST-
  rejects a version the server does not implement. `handle_post` now
  validates `MCP-Protocol-Version` up front and returns `400 Bad Request`
  for anything outside `SUPPORTED_PROTOCOL_VERSIONS` plus the assumed
  legacy default `2025-03-26`; an absent header is still accepted (assumed
  `2025-03-26`) for backwards compatibility. **BREAKING (HTTP clients)**,
  **Wire-visible**: a client that sent an unrecognised version string
  previously got a normal `200` and now gets `400`. By this release's own bar
  it is breaking, and it is the same class as the `200` -> `202` change two
  entries down, which was marked. Out of scope: detecting *drift*
  between this header and the version actually negotiated by `initialize`
  for the session — that needs new per-session state and is a separate
  change.
- **The HTTP single-message POST path answered JSON-RPC notifications
  (G-18), same defect class as G-3.** `handle_post` built and dispatched a
  `JsonRpcRequest` from any message carrying a `method`, without checking
  whether `id` was present, then always wrote the result back as an HTTP
  response body — violating JSON-RPC 2.0 §4.1/§5 the same way the stdio
  transport did before that was fixed. The single-message path now gates on
  `id` presence exactly like the pre-existing *batch* path already did
  (`request.id.is_none()`), still dispatching through `handle_request` so
  the method is at least attempted, but suppressing the response write-back
  when `id` is absent.
  **Wire-visible, both paths:** a suppressed response is now `202 Accepted`
  with no body, per the Streamable HTTP transport spec's MUST for a POST
  body consisting solely of notifications/responses. This also corrects the
  pre-existing all-notifications *batch* case, which used to return `200`
  with an empty `[]` — that was left in place as "matches the batch path"
  in an earlier draft of this fix, then reversed on review, because a known
  MUST violation staying in place because it agreed with another MUST
  violation is exactly the failure shape this corrections pass exists to
  remove. Both arms move to `202` together so they cannot re-diverge.
- **An invalid pagination cursor was silently clamped instead of rejected
  (G-16).** `TaskStore::list_tasks` mapped a cursor naming no live task to
  "start from the head" (`.map_or(0, |pos| pos + 1)`), which is
  indistinguishable from a legitimate first page — a client polling
  `tasks/list` whose cursor went stale mid-loop (TTL eviction can do this)
  silently replayed page 1 instead of learning its cursor was gone.
  `list_tasks` now returns `Err(InvalidCursor)` for an unknown cursor, and
  `handle_tasks_list` turns that into `-32602 Invalid params` naming the
  offending cursor. `handle_tools_list`'s cursor parse had the same
  `unwrap_or(0)` shape for a non-numeric cursor and is fixed the same way,
  though it is unreachable in practice — this server's own pagination only
  ever emits numeric cursors, so the fix only matters against a
  hand-crafted request. **BREAKING (lib API)**: `TaskStore::list_tasks` now
  returns `Result<(Vec<TaskInfo>, Option<String>), InvalidCursor>` instead
  of a bare tuple; `InvalidCursor` is a new public type re-exported from
  `crate::domain`. **Wire-visible**: a `tasks/list` call with a cursor that
  names no live task previously succeeded with page 1; it now returns
  `-32602`.
- **`initialize` advertised `resources.subscribe: true` with no emitter
  behind it (G-6; corrected in fix round 1 — see below).**
  `notifications/resources/updated` had zero occurrences in the whole
  repo — `SessionContext::resource_subs` was written on
  `resources/subscribe` and removed on `resources/unsubscribe`, but never
  read anywhere else, so a client that trusted the capability and
  subscribed would wait forever for a notification that could never arrive.
  The sibling `listChanged` flag stays `true` — config reload really does
  broadcast `notifications/resources/list_changed`. **Wire-visible**:
  `capabilities.resources.subscribe` in the `initialize` response flips from
  `true` to `false`; no client could have relied on a notification that was
  never sent, so nothing that worked stops working. Fix round 1 closed the
  other half of this: `resources/subscribe` originally kept handing out a
  `subscriptionId` even after the handshake stopped advertising the
  capability — a client that ignored the handshake and called it anyway
  still got told to wait for a notification that could never come. It now
  refuses every call with `-32601 Method not found`, matching what a
  client should expect from a capability the server does not advertise, and
  writes nothing into the per-session map. `resources/unsubscribe` now
  refuses identically: leaving it returning `{}` success meant a client
  probing which half of the subscription pair existed got two contradictory
  answers about one disclaimed capability, and succeeding at cancelling a
  subscription that can never be created is the same defect one method over.
  Reference MCP servers register neither handler when `subscribe` is
  undeclared. **BREAKING (MCP clients)**, **Wire-visible**: a client that
  called `resources/subscribe` despite the `false` capability previously got
  a `subscriptionId` back, and `resources/unsubscribe` previously returned
  `{}` success; both now return `-32601`. Restore both bodies in the same
  commit that adds the notification emitter, never before.
- **The published resource template was `ssh://{host}/{path}`, a scheme no
  handler answers (G-7).** `create_default_resource_registry` never
  registered an `ssh` handler, so every expansion of the one template
  `resources/templates/list` advertised failed in `ResourceRegistry::read`.
  Meanwhile the two genuinely template-based handlers, `file://` and
  `log://`, were published nowhere. Templates are now derived from each
  registered handler's own `scheme()` and a new `path_template()`, one
  template per (templated handler x configured host); a new test asserts
  every published `uriTemplate` resolves to a registered scheme.
  **Wire-visible**: `resources/templates/list` now returns
  `file://<host>/{+path}` and `log://<host>/{+path}` entries instead of the
  phantom `ssh://<host>/{path}`; no client could have successfully expanded
  the old template, so nothing that worked stops working. Fix round 1
  corrected the expansion variable from `{path}` (RFC 6570 simple
  expansion, which percent-encodes `/`, breaking a nested path) to
  `{+path}` (reserved expansion, `/` passes through unencoded) before this
  had shipped in a release, and strengthened the covering test to actually
  route an expanded URI through `resources/read` rather than only checking
  the published template's shape.
- **`resources/read` on an unroutable URI returned `-32603` Internal error
  instead of `-32602` Invalid params (G-7; corrected in fix round 1 — see
  below).** An unsupported scheme, a malformed URI, or a host name that
  isn't configured (`BridgeError::UnknownHost`) are all the caller's
  mistake, not a server malfunction. **Wire-visible**: error codes exist to
  be machine-parsed, and the original round of this fix only remapped
  `McpInvalidRequest`, which left two real cases inverted: `UnknownHost` (a
  genuine caller mistake) still returned `-32603`, while a per-host rate
  limit — where the request was well-formed — was itself built as
  `McpInvalidRequest` in all four resource handlers (`file://`, `log://`,
  `metrics://`, `services://`) and so newly returned `-32602`, telling a
  throttled client its parameters were malformed and risking it giving up
  instead of retrying. Fix round 1 adds `UnknownHost` to the `-32602` arm
  and gives rate limiting its own `BridgeError::RateLimitExceeded` variant
  that stays on `-32603`. A client that backed off on the old `-32603` for a
  rate limit and now sees `-32602` instead needs to treat that as transient
  again, not permanent.
  Note on `-32603`: it is kept here because it restores prior behaviour and
  because `-32602` is actively harmful, **not** because it carries retry
  semantics. JSON-RPC 2.0 defines `-32603` as "Internal JSON-RPC error" and
  says nothing about retryability; MCP defines no rate-limit code. A
  dedicated code from the implementation-defined `-32000..=-32099` range,
  carrying `error.data.retryAfter`, is the correct destination and is filed
  for 3.0.0 rather than changing the code twice inside one release.
- **`serverInfo.icons[0].src` was a hard 404 (G-27).** It pointed at the
  `muchini` org while `serverInfo.websiteUrl` and every repository URL
  (`Cargo.toml`, `server.json`, `README.md`, `LICENSE`) use `muchiny` — an
  earlier sweep (see the 1.19.0 entry below) corrected every other instance
  of this typo but missed this constant. `scripts/check-github-org.sh`, run
  in CI, now fails the build if the two spellings ever diverge again.
  `src/mcp/registry.rs`'s group-icon `ICON_BASE_URL` gets the same
  org-spelling fix and nothing more — it still 404s because `dxt/icons/`
  does not exist, which its own doc comment already documents as tolerated.
- **BREAKING: audit `retain_days` starts deleting files for the first time
  ever (G-26; corrected in fix round 1 — see below).** `rotate()`,
  `needs_rotation()` and `cleanup_old_files()` existed and were correct in
  isolation — eight passing tests already covered them — but had no
  production caller in any branch or tag. `max_size_mb` promising a bounded
  file was a documented lie with no effect; wiring it is a correction.
  `retain_days` promising **deletion** of old archives is different: that
  code had never executed once in any release, so turning it on is not
  correcting a claim, it is performing a destructive operation for the
  first time. Three things make this BREAKING rather than a quiet fix:
  (1) it deletes files an operator has never had deleted before — the sweep
  emits `audit retention swept archives` at `info!` with the number removed
  and the cutoff, and a `warn!` per file it could not remove, but a log line
  is not a prompt and nothing asks first (it was entirely silent —
  `let _ = std::fs::remove_file(...)` — until the fix round that added the
  logging);
  (2) `AuditWriterTask::written_bytes` is seeded from the live file's
  existing length at startup, so an operator already carrying a log over
  `max_size_mb` gets rotation — and therefore the retention sweep — on the
  very FIRST event after upgrading, not gradually; (3) fix round 1 of this
  audit's review caught that the sweep, as first wired, deleted **every
  file in `audit.path`'s parent directory** older than `retain_days`, with
  no filename check — with `audit.path: ~/audit.log`, that would have swept
  the operator's entire home directory. It is now scoped to only this log's
  own rotated archives, matching the exact `<file name>.<YYYYmmdd_HHMMSS>`
  shape `rename_with_timestamp` produces, plus the optional `.<n>`
  same-second collision counter; nothing else in that directory is ever
  touched. The first version of that filter matched a bare `<file name>.`
  prefix — "anything after a dot" — which still swept a second instance's
  LIVE log at `audit.path: .../audit.log.staging`, and an external
  logrotate's `audit.log.1` / `audit.log.gz`. Matching the archive shape
  exactly is what makes the sweep safe. **Before upgrading**: confirm
  `audit.path` lives in a directory dedicated to the audit log, not a shared
  directory like `$HOME` — the filename filter protects unrelated files, but
  a stray file named `<your audit file name>.<14-digit timestamp>` is not
  distinguishable from a real rotated archive. **Opt out**: set
  `retain_days: 0`, which disables
  the retention sweep entirely; rotation by `max_size_mb` still runs.
  Decision to wire rather than delete the keys outright: `AuditConfig` is
  `deny_unknown_fields`, so removing `max_size_mb`/`retain_days` would break
  every existing `config.yaml` that sets them, for less functionality than
  adding one caller. `AuditWriterTask` — the owner of the open file handle,
  so the only place that can safely rename and reopen without leaving later
  events appended to a renamed inode — now calls `rotate_if_needed()` after
  every write; `max_size_mb: 0` disables rotation (and therefore the sweep,
  since nothing ever rotates) rather than rotating on every event. A rotation
  that fails — on either the rename or the reopen — is logged once at
  `error!` and then disables rotation for the remainder of the process:
  every cause of a failing rotation here is persistent (read-only remount,
  permission change, parent directory moved or deleted), so retrying once
  per audit event would emit an unbounded stream of doomed syscalls that can
  never succeed. Events keep being written either way. Growth is
  otherwise slow on the rotation side (roughly 350 bytes/line, ~300k
  commands to reach the 100 MB default `max_size_mb`) — but the retention
  sweep is a one-time step function at upgrade for anyone already over the
  limit, not a gradual thing, which is exactly why this needed the marker.
- **`bridge-mcp status` claimed CLI audit events are persisted when they are
  not (G-13).** `create_context` binds the `AuditWriterTask` to `_audit_task`
  and drops it, so `AuditLogger::log`'s `let _ = sender.send(event)` discards
  every CLI-mode event — they still reach `log_to_tracing`, so they are
  non-durable rather than absent. `status` printed a bare `Enabled: true`
  next to the configured `Path:`, reading as a promise that the file is
  being written. The status text now says CLI events reach tracing only and
  that the path is written by the MCP server, not by CLI commands. Durable
  CLI audit (threading the writer task out of `create_context` and joining
  it before exit) is out of scope for this release.

### Migrating from 1.20.0

Twenty-one breaking changes, ten of them in the public library API. In rough
order of how likely you are to hit them.

How that number is derived, so you can check it rather than trust it: take
every **BREAKING**-marked bullet above (14 distinct bullets), add every row of
the library table below (10 rows), and subtract the 3 that appear in both
(`build_log_aggregate_command`, `ServerInfo`, `TaskStore::list_tasks`).
14 + 10 − 3 = 21.

Two earlier drafts of this line were wrong, and both failures are worth naming
because they are the reason the arithmetic is now spelled out. The first said
"seven, four of them in the public library API" while the numbered list and
table below already enumerated more than that — a count that never reconciled
against its own page. The second said "23", which is not reachable by the
method it claimed: it came from `grep -c BREAKING` returning 14 *lines* (the
`retain_days` bullet carries the word twice) plus 9 table rows, with no
deduplication. Counting lines is not counting changes.

**1. `rbac.enabled: true` no longer loads.** If your config has it, the server
now refuses to start. There is no drop-in replacement, because there never was
a working implementation: nothing in the request path ever consulted
`RbacEnforcer`, so the setting granted unrestricted access while reading as a
security control. Set `enabled: false` and express the restriction with what is
actually enforced — `tool_groups.groups` (anything unlisted is already
disabled), `security.mode` with the whitelist/blacklist, or per-host config.

**2. `verify_checksum` with `mode=resume` or `mode=append` now errors.** It
previously returned success with `checksum: null`. Drop `verify_checksum`, or
transfer with `mode=overwrite` to get a source-side SHA256. Be aware of what
that SHA256 is and is not: it hashes the local file on upload, or the received
bytes on download. **No mode has ever compared it against the remote host.**
Remote-side verification is not implemented in 2.2.0.

**3. Builds without the `jq` feature reject reduction params.** `jq_filter`,
`yq_filter` and `output_format` used to be accepted and silently ignored; they
now error, and no longer appear in `tools/list`. Either build with `--features
jq` or stop sending them.

**4. `ssh_history` output changes shape.** Commands now pass through the same
sanitizer as output, and `SanitizeConfig::default()` enables entropy detection
(threshold 4.5, minimum length 16). Any opaque argument of 16+ characters — a
base64 blob, a generated ID, a hyphen-less UUID — is replaced by a redaction
marker even when it is not a secret. If you parse `ssh_history` or
`history://recent` programmatically and depend on exact command text, this will
break you. It is deliberate: an AWX bearer token typed on a command line used
to be stored and re-exported verbatim.

**5. `chunk_size` outside 4 KB..=64 MB is clamped, not honoured.** Previously
any value was passed through to `vec![0u8; n]`; `0` truncated the remote file
and reported success, and `u64::MAX` aborted the process.

**6. Audit retention starts DELETING files, for the first time in any release.**
`audit.retain_days` (default **30**) has always been documented and has never
executed once — the cleanup had no production caller. Wiring rotation into the
writer task also wired retention, and because the rotation counter is seeded
from the existing file's length, an operator already over `max_size_mb` gets the
first sweep on the **first event after upgrading**, not gradually.
**Before upgrading: confirm `audit.path` lives in a directory dedicated to the
audit log.** The default is already dedicated
(`~/.local/share/bridge-mcp/audit.log`); this matters if you set `audit.path`
yourself, and especially if you pointed it somewhere shared like `~` or
`/var/log`. The sweep only removes files matching this log's own
rotated-archive shape — `<your audit file name>.` followed by a 14-digit
timestamp and an optional `.<n>` collision suffix — and never the live log
itself. It cannot distinguish a real archive from a stray file that happens to
carry that exact shape, so a dedicated directory is the guarantee, not the
predicate. Set `retain_days: 0` to opt out entirely.

**7. A task on one of the three discovery meta-tools returns `-32601`.**
`execution.taskSupport` now matches dispatch: `mcp_list_tool_groups`,
`mcp_search_tools` and `mcp_describe_tool` declare `"forbidden"` because they
are answered locally, ahead of the task branch. This holds whether the tool is
called directly or wrapped in `mcp_call_tool` — the dispatcher still advertises
`"optional"`, and its description now names the carve-out. The refusal names
both the inner tool and the dispatcher, and carries `data.tool` / `data.via`,
so a client can branch without parsing prose. If you issued task-augmented
discovery calls, issue them synchronously instead.

**8. `tools/call` with a name that is not in the enabled registry now fails.**
It previously fell through to a generic path. Check your tool names against
`tools/list` for the groups you actually enabled.

**9. `resources/subscribe` and `resources/unsubscribe` both return `-32601`.**
The handshake advertises `resources.subscribe: false` because nothing emits
`notifications/resources/updated`. Subscribe used to hand out a `subscriptionId`
anyway and unsubscribe used to return `{}` success; both now refuse. No
notification was ever sent, so nothing that worked stops working.

**10. `resources/templates/list` publishes `{+path}`, not `{path}`.** RFC 6570
reserved expansion, so a nested path round-trips instead of being
percent-encoded into an unroutable URI. A client that hardcoded the old template
string must update it.

**11. Two error codes moved.** `resources/read` on an unconfigured host returns
`-32602` instead of `-32603` (it is a caller mistake); a per-host rate limit
stays on `-32603` after briefly being remapped. A client branching on these
codes must re-check both.

**12. HTTP: an unrecognised `MCP-Protocol-Version` header returns `400`.**
The value used to be ignored entirely — `POST /mcp` read the header name only,
to add it to the CORS allowlist — so `1900-01-01` or `not a version!!` got a
normal `200`. Accepted values are `2025-11-25`, `2025-06-18`, `2024-11-05` and
the assumed legacy `2025-03-26`. An absent header is still accepted and assumed
to be `2025-03-26`, so a client that never sent one is unaffected.

**13. HTTP: a POST carrying only notifications or responses returns `202
Accepted` with no body**, per the Streamable HTTP transport spec's MUST. It
previously returned `200`. A client asserting `status == 200` must accept `202`.

**14. stdio: a cancelled request gets no response at all.** The `-32800 Request
cancelled` write-back is suppressed, per the spec's SHOULD NOT. A stdio client
that read `-32800` as its cancellation confirmation now gets nothing for that
request id. The HTTP transport is unaffected.

**15. A Response whose id cannot be determined now serializes `"id": null`**
instead of omitting the key, which is what JSON-RPC 2.0 requires. A client that
rejects a null id will need to accept one.

**Library API** (only if you depend on `bridge-mcp` as a crate):

| Item | 1.20.0 | 2.2.0 |
|---|---|---|
| `DataReductionArgs::extract` | returns the args | returns `Result<_>` |
| `truncate_output_with_cache` | 3 arguments | 4 — adds `reduction_tip` |
| `Metrics::record_pipeline_stats` | 4 arguments | 5 — adds `params_used` |
| `build_log_aggregate_command` | returns `String` | returns `Result<String>` |
| `BridgeError` | matchable exhaustively | `#[non_exhaustive]` — a `match` over it needs a `_ =>` arm |
| `BridgeError::RateLimitExceeded` | — | new variant, `{ host: String }` |
| `AuditLogger::needs_rotation` / `::rotate` | `pub` | test-only; removed from the public API |
| `ServerInfo` | no `meta` field | gained public `meta: Option<Value>` |
| `TaskStore::list_tasks` | returns a tuple | returns `Result<_, InvalidCursor>`; `InvalidCursor` is a new public type |
| `TaskStore::wait_for_result` | returns `Option<Value>` | returns `TaskWaitOutcome`; `TaskWaitOutcome` is a new public type |

An empty `log_files` passed to `build_log_aggregate_command` is now an error
rather than producing a command that did nothing.

`BridgeError` gained a variant (`RateLimitExceeded`, for a per-host rate limit
that used to surface as `McpInvalidRequest`) and, in the same release,
`#[non_exhaustive]`. Adding the variant on its own would have broken every
downstream exhaustive `match` silently — nothing in this repo's own test suite
notices. `#[non_exhaustive]` makes that a compile error once, in a release that
is already breaking, and makes every future variant additive. Add a `_ =>` arm
to any `match` over `BridgeError`.

`AuditLogger::needs_rotation` and `AuditLogger::rotate` are gone from the
public API (test-only, like `ResourceRegistry::schemes`). They never had a
production caller in any branch or tag, and their semantics now contradict the
writer task that actually does rotate: `needs_rotation` reports true for
`max_size_mb: 0`, the value that means "rotation disabled", and `rotate`
renames without reopening, so calling it while an `AuditWriterTask` holds the
handle leaves every later event appended to the renamed inode. Rotation is
`AuditWriterTask`'s job because it is the only owner of the open file handle;
there is no supported way to drive it from outside.

**What has NOT changed, despite appearances.** Refusing the dishonest
`verify_checksum` modes is not the same as implementing honest verification,
and rejecting `rbac.enabled` is not the same as enforcing RBAC. Both are
fail-closed stopgaps. If you were relying on either as a security control, you
were not protected in 1.20.0 either — you now get an error instead of a false
assurance.

## [1.20.0] - 2026-07-02

### Added

- **K3s / K8s triage expansion** (2026-06-24 audit follow-up) — the registry
  grows to **476 tools across 77 groups**:
  - New `cri` group (`ssh_crictl_ps`) and `k3s` group covering the full K3s
    lifecycle: etcd snapshot save/list/restore, `k3s_status`, `check_config`,
    `ctr_images`, `kubeconfig_get`/`config_get`, plus destructive-gated
    `upgrade`, `uninstall`, `killall`, `cert_rotate`.
  - K8s storage & network triage: `pvc_status`, `pvc_usage`,
    `localpath_inspect`, `localpath_gc`, `volume_expand`,
    `connectivity_test`, `dns_check`, `service_describe`, `endpoints`,
    `ingress_describe`, `networkpolicy`, `proxy_get`, `port_forward`.
  - Traefik: `ingressroute`, `introspect` (bounded port-forward to
    `/api/rawdata`).
  - Helm: 12 new tools (repo, show, pull, lint, dependency, diff, test,
    search, plugin) and parameter extensions on the 9 existing ones
    (`atomic`, `wait_for_jobs`, `set_string`, `include_crds`, …).
- **MSRV job in CI** — `cargo check --all-targets --all-features` on the
  declared MSRV (1.94) so `rust-version` can no longer silently regress.
- **Test gates before publishing** — `release.yml` and `docker.yml` now run
  the full nextest suite before building binaries, images, SBOM and
  provenance attestations (tags previously shipped un-CI'd commits).
- **RUSTSEC ignore-list sync guard** — the Security workflow fails if
  `deny.toml` and `.cargo/audit.toml` ignore lists diverge.

### Changed

- **russh 0.61 → 0.62** — server `Handler` channel-open callbacks now receive
  a `ChannelOpenHandle` that must be explicitly accepted; full dependency
  refresh (`clap_complete` 4.6.7, `uuid` 1.23.4, transitives).
- **CI hardening** — least-privilege `permissions:` on every workflow
  (plus `issues: write` where the fuzz crash-reporter needs it),
  `timeout-minutes` on all long jobs, concurrency group on `security.yml`,
  dispatch inputs routed through `env:` instead of `${{ }}` shell
  interpolation, doc-only changes skip the heavy non-required jobs
  (`dorny/paths-filter`), prebuilt tool installs via
  `taiki-e/install-action` (cargo-audit, cargo-machete, cargo-cyclonedx),
  `actions/checkout@v6` everywhere.
- **`make ci` now runs cargo-deny** and the local coverage threshold is
  aligned with CI (`--fail-under 70`).
- **Plugin 1.19.1 → 1.20.0** (re-aligned with the binary): enriched the
  `bridge` and `discover` skill `description` frontmatter with concrete
  trigger phrases (docker, kubernetes, systemd, logs, metrics, ports, host
  names) so Claude auto-invokes them more reliably, per Anthropic's
  skill-authoring guidance. Dropped the removed ZeroMQ/NATS/MQTT/SNMP/NETCONF
  stubs from the `discover` skill.

### Fixed

- **Stale tool counts everywhere** — README, `server.json`, `dxt/manifest.json`
  and the plugin still advertised 357 tools / 75 groups; all synced to the
  `.migration-baseline.json` source of truth (476 / 77). The README now also
  documents the FIND-024 secure-by-default behaviour (only the 8 core groups
  are enabled without explicit `tool_groups` opt-in) instead of the outdated
  "all enabled by default".

### Security

- **RUSTSEC-2026-0194 / RUSTSEC-2026-0195** (quick-xml 0.36 DoS, published
  2026-06-29) added to the ignore lists: only reachable through the optional
  `psrp` / `all-protocols` features via psrp-rs; default and air-gapped
  builds never compile the vulnerable path. Proper fix tracked as a
  quick-xml >= 0.41 bump inside psrp-rs.

## [1.19.0] - 2026-06-19

### Added

- **Claude Code plugin marketplace** — `.claude-plugin/marketplace.json` lets the
  plugin install via `claude plugin marketplace add muchiny/bridge-mcp` then
  `claude plugin install bridge-mcp@muchiny`. The `SessionStart` hook now detects a
  missing `bridge-mcp` binary and prints the `cargo install --git` bootstrap.

### Fixed

- **Structured output for tabular tools** — `ssh_process_list`, `ssh_service_list`
  and `ssh_net_connections` returned empty or garbled structured rows on real host
  output: the space-gutter parser merged columns on tight `ps aux` spacing (8-char
  user + 7-digit PID), lost the header on `systemctl --no-legend`, and sliced the
  `ss` header mid-word (Process packed onto Peer). These known-schema tools are now
  parsed positionally via `utils::parse_fixed_columns`; `net_connections` adapts to
  the `Netid` column only emitted by `ss -tunap`. `docker_ps`/`docker_stats` gain a
  positional name fallback. Verified live across all variants.
- Corrected the GitHub handle typo `muchini` → `muchiny` in every repository URL,
  manifest, and `CODEOWNERS` entry (the unix username `muchini` is unchanged).

### Changed

- Bumped `kube` 3.1→4.0, `k8s-openapi` 0.27→0.28, `tower-http` 0.6→0.7, plus 73
  semver-compatible lockfile updates (all compile with no code changes).
- Rebranded user-facing display strings `"MCP SSH Bridge"` → `"Bridge MCP"`.
- Added +79 targeted unit tests (session capabilities, telemetry, known_hosts,
  pidfile, and several tool handlers).

## [1.18.0] - 2026-05-31

### Added

- **`RedactedSecret` newtype** (`src/config/secret.rs`) — a leak-proof,
  zeroize-on-drop string secret whose `Debug`, `Display`, and `Serialize`
  impls emit `"[REDACTED]"` by construction, with transparent `Deserialize`
  and a `Deref<Target = str>` / `as_str()` audited escape hatch. Intentionally
  omits `PartialEq`/`Hash` (timing-side-channel rationale documented).

### Security

- Migrated **every in-memory secret** to `RedactedSecret`: SSH password, key
  passphrase, NTLM password, `sudo_password`, SOCKS proxy password, AWX OAuth
  token, the three DB-handler `db_password` args, and vault `data` pairs.
  - **F1** — closes a `Debug` cleartext leak (`zeroize::Zeroizing` forwards
    `Debug`, so any `{:?}` on a credential-bearing struct printed the secret).
  - **F2** — closes the matching `Serialize` cleartext leak.
  - **F3** — the AWX OAuth token (previously a bare `String`) is now zeroized
    and redacted.
- **F4** — added an `Authorization: Bearer` sanitizer pattern that redacts
  opaque (non-JWT) bearer tokens from command output/audit even when the
  entropy detector is disabled; ordered after the JWT pattern so JWTs keep
  their `[JWT_TOKEN_REDACTED]` marker.

### Changed

- Dependency bumps: `russh` 0.60 → 0.61, `serde-saphyr` 0.0.21 → 0.0.27,
  `jsonwebtoken` 9 → 10, `sha2` 0.10 → 0.11, `similar` 2 → 3, OpenTelemetry
  stack 0.31 → 0.32, `winrm-rs` 1.0 → 1.1.2 (drops the git-fork patch).

## [1.17.0] - 2026-05-10

### Summary

**Full security audit (2026-05-09) — 30+ findings remediated across YAML
parsing, JWT validation, transport defaults, session isolation, secret
zeroization, and tool-group exposure.** Two BREAKING default flips
(FIND-022 elicitation + FIND-024 tool_groups) plus per-session isolation
hardening (FIND-033/034/035/036/037/038), Zeroizing on every cred-bearing
struct (FIND-014/028/029/030), saphyr Budget on every YAML parse site
(FIND-001/002/004/032), OAuth/JWT spec compliance (FIND-006/007),
russh algo pinning + rekey limits (FIND-008), HTTP middleware hardening
(FIND-005), SSH error sanitization (FIND-016), `deny_unknown_fields`
on every config struct (FIND-017), and supply-chain cleanup
(FIND-018/025/026/027). Test suite: ~6,973 → 7,200+ tests (new
integration suites: `cross_session_cancel`, `multisession_isolation`,
`per_session_state`, `per_session_log_level`, `oauth_keys_loaded`,
`saphyr_budget`, `deny_unknown_fields`, `destructive_default`,
`http_middleware`, `ssh_config_discovery_default`, `ssh_preferred_algos`,
`sudo_password_zeroizing`, `security_audit_redaction`).

### Changed (BREAKING)

- **Security: `tool_groups` default-disabled, ships an 8-group minimal
  profile** (FIND-024). The pre-FIND-024 behaviour was "unlisted =
  enabled": `tool_groups: { groups: {} }` registered all 75 groups /
  357 handlers out of the box. An operator who only needed `docker` +
  `service` was also exposed to AD/LDAP/Vault/K8s/AWS/ESXi/HyperV /
  Windows-only handlers. Unlisted groups now resolve via membership in
  the new `MINIMAL_DEFAULT_GROUPS` const: `[core, file_ops, directory,
  process, monitoring, network, systemd, sessions]` — everything else
  requires explicit opt-in via `tool_groups.groups: { groupname: true }`.
  Operators who relied on the old all-enabled behaviour must enumerate
  the groups they need (or set every group they want to `true`).
  Migration documented in `config/config.example.yaml`.

- **Security: `security.require_elicitation_on_destructive` now defaults to
  `true`** (was `false`). Destructive tools annotated `destructive_hint: true`
  (e.g., `ssh_process_kill`, `ssh_file_write`, `ssh_k8s_delete`,
  `ssh_terraform_apply`, …) now require MCP `elicitation/create`
  confirmation by default. Operators who relied on the old permissive
  behaviour must explicitly set
  `security.require_elicitation_on_destructive: false` in their config
  (NOT RECOMMENDED in production — a compromised MCP client could
  otherwise mass-execute destructive tools without surfacing to a human).

- **Security: `SshConfigDiscovery` default off** (FIND-023). `~/.ssh/config`
  is no longer parsed unless the operator explicitly opts in. Eliminates
  the implicit on-disk attack surface for hosts not declared in
  `config.yaml`.

### Security

- **YAML parser: enforce saphyr `Budget` on every parse site**
  (FIND-001/002/004/032). Caps node count + alias depth + recursion to
  prevent resource-exhaustion via crafted runbooks/configs.
- **HTTP transport: defaults to loopback; refuses anonymous public bind.**
  Public bind requires explicit auth + origin allowlist.
- **HTTP middleware: timeout + body-limit + request-id + sensitive-header
  redaction** (FIND-005).
- **JWT: signature verification via `jsonwebtoken` (Vuln 2)** + require
  `sub`/`iss`/`aud` spec claims (FIND-007).
- **OAuth: load keys at boot, share `Arc<OAuthValidator>`** (FIND-006).
- **russh: pin `Preferred` algorithms + rekey limits** (FIND-008).
- **SSH errors: sanitize at every connect-phase site** (FIND-016) —
  no more leaking key paths/host details on auth failure.
- **Path traversal: canonicalize in `validate_root_scope` (Vuln 11).**
- **Audit log: sanitize commands before write** — no plaintext secrets.
- **Heredoc: randomize terminator in `template_apply`** — defeats
  attacker-supplied terminator injection.
- **Env vars: validate names in `file_template` builder.**
- **LDAP: RFC 4515-escape values in filters.**
- **systemd: allowlist `unit_type` in `list_command`.**
- **Firewall: allowlist protocol values.**
- **Blacklist matcher: normalize `${IFS}` / `$'\t'` / line-continuation
  before match** (defeats common bypass tricks).
- **Per-session isolation:**
  - `PendingRequests` (Vuln 8 part 2) + UUID-based unguessable IDs
    (Vuln 8 part 1)
  - `SessionCapabilities` (Vuln 9)
  - `active_requests` map (FIND-038)
  - `runtime` / `notification` / `resource_subs` / `roots` (FIND-033/034/036/037)
  - `log_level` (FIND-035)
- **Secret zeroization:**
  - `HostConfig.sudo_password` (FIND-028)
  - `db_password` Args (FIND-029)
  - vault `Args.data` (FIND-030)
  - `SocksProxyConfig.password` (FIND-014)
  - vault/db secrets piped via stdin/tempfile (FIND-031)
- **`deny_unknown_fields` on every config + runbook struct** (FIND-017) —
  unknown keys are now hard errors, not silent ignores.

### Changed

- **Reliability: replace `expect`/`unwrap` with `?`/`Err` on Result-returning
  functions** (FIND-010/011/012/013).
- **Clippy clean across `--workspace --all-targets --all-features`**
  (FIND-019/020).
- **CI: `cargo-geiger` fallback + baseline** (FIND-021).
- **Domain layer: move YAML helper into domain/** (hexagonal compliance).

### Removed / Deps

- **Drop archived `shellexpand`, use `dirs::home_dir`** (FIND-025).
- **Patch `winrm-rs` to drop obsolete `reqwest` feature** (FIND-018).
- **Supply-chain monitoring entries for `saphyr` + `tokio-socks`**
  (FIND-026/027).

## [1.16.0] - 2026-05-03

### Summary

**MCP interactive integration: Phase D/E/F/G across 38 handlers + mutation
testing harden across 27 modules.** Long-running tools now stream
per-step progress, destructive tools confirm via elicitation, diagnostic
tools optionally enrich output via LLM sampling, and multi-step tools
emit structured logs through `notifications/message`. Test suite grew
from 6,934 to 6,973 tests; mutation kill rate is now 99 %+ on the
testable surface across 27 hot files.

### Added

- **Phase D — Per-step progress notifications.** Long-running multi-host
  tools (`ssh_exec_multi`, `ssh_metrics_multi`, `ssh_runbook_execute`,
  `ssh_log_search_multi`, `ssh_log_tail_multi`) now emit
  `notifications/progress` for each host or step, so clients with a
  progress UI can render real-time completion instead of a single
  black-box wait.
- **Phase E — Elicitation on destructive tools.** 18 destructive
  handlers gain a `security.require_elicitation_on_destructive`
  opt-in: when enabled and the client advertises the elicitation
  capability, the server sends `elicitation/create` and short-circuits
  with a structured error if the user declines. Affected tools include
  `ssh_cron_remove`, `ssh_file_patch`, `ssh_file_write`,
  `ssh_files_write`, `ssh_firewall_deny`, `ssh_group_delete`,
  `ssh_helm_uninstall`, `ssh_hyperv_vm_stop`, `ssh_k8s_delete`,
  `ssh_net_equip_config`, `ssh_process_kill`, `ssh_reg_delete`,
  `ssh_service_stop`, `ssh_template_apply`, `ssh_win_feature_remove`,
  `ssh_win_firewall_remove`, `ssh_win_process_kill`,
  `ssh_win_service_stop`.
- **Phase F — Optional LLM sampling on diagnostic tools.** 13
  diagnostic handlers add a `summarize=true` flag (with
  `summary_max_tokens` cap) that asks the client's LLM to analyse the
  raw output via `sampling/createMessage` and appends the summary
  alongside the raw data. Falls through to raw-only when the client
  doesn't advertise sampling. Tools: `ssh_diagnose`,
  `ssh_security_audit`, `ssh_log_aggregate`, `ssh_compliance_check`,
  `ssh_compliance_score`, `ssh_compliance_report`, `ssh_vuln_scan`,
  `ssh_journal_query`, `ssh_compare_state`, `ssh_env_diff`,
  `ssh_env_drift`, `ssh_incident_correlate`, `ssh_incident_triage`.
- **Phase G — MCP-side structured logging.** 8 long-running tools
  (`ssh_runbook_execute`, `ssh_ansible_playbook`, `ssh_helm_install`,
  `ssh_helm_upgrade`, `ssh_helm_rollback`, `ssh_terraform_apply`,
  `ssh_k8s_rollout`, `ssh_security_audit`) emit per-step
  `notifications/message` so clients can stream the playbook /
  rollout / audit log to their UI instead of waiting for the bulk
  result.
- **Async pre-execute and enrich hooks** on `StandardTool` so handlers
  can drive elicitation / sampling / logging without re-implementing
  the 16-step pipeline.

### Changed

- **Tool count: 338 → 357 across 75 groups** (was 74). The
  `total_tools` and `total_groups` fields on the `mcp_list_tool_groups`
  response, the DXT manifest, and the `.well-known/mcp/server-card.json`
  all reflect the new totals.
- **`Metrics::render_token_summary` arithmetic refactor.** The two
  inner `if before > 0 { saved * 100 / before } else { 0 }` and
  `if total_kind > 0 { *count * 100 / total_kind } else { 0 }` checks
  are now removed — the outer guards already prove both denominators
  positive, so the dead branches are inlined as direct divisions.
  Behaviour identical, surface for arithmetic mutations reduced.

### Tests

- **Mutation testing: 27 modules, ~99 % kill rate on viable mutants.**
  Files now at 100 % kill rate (excluding provably-equivalent or
  feature-gated mutants): `mcp/{elicitation, sampling, progress,
  logger, meta_tools, pending_requests, client_requester,
  instructions, protocol}.rs`, `domain/{output_kind, output_cache,
  diff, output_truncator, runbook, history, task_store,
  data_reduction}.rs`, `metrics.rs`, `security/{rbac, validator,
  audit, rate_limiter}.rs`, `ports/{tools, executor, protocol}.rs`.
  Two mutants on `mcp/standard_tool.rs` (audit-log content + warn
  tracing) remain — killing them needs a tracing-subscriber and
  audit-log file harness, deferred.
- **Test count: 6 934 → 6 973 lib tests** (+39 net new). New tests
  include `tokio::time::timeout`-bounded shortcuts on
  `ToolContext::elicit_confirm` / `sample`, async-cache twins of the
  truncator arithmetic invariants, two-kind percentage assertions on
  `render_token_summary`, single-field `is_empty` cases on
  `ToolAnnotations`, exact-byte 160/161-char truncation cases, and a
  threaded `floor_char_boundary` / `ceil_char_boundary` termination
  check that catches `i /= 1` / `i *= 1` infinite-loop mutants.
- **`.cargo/mutants.toml` `exclude_re`** now lists ten classes of
  provably equivalent or untestable-without-Clock-injection
  mutations: `ToolHandler::output_kind` defaults, empty-vec
  `scoped_paths`, jq-feature-gated bodies, OutputCache TTL
  boundaries, `floor`/`ceil` short-circuit equivalents, infinite-loop
  arithmetic on the boundary scanners, ConfigWatcher fs-timing /
  filter mutations, AuditLogger TTL boundary, and the `> -> <`
  `u64`-zero comparison family in `render_token_summary`.

## [1.15.1] - 2026-04-30

### Summary

**Stdio transport silent-exit regression fix** — `bridge-mcp serve` now actually responds to JSON-RPC requests. Affects every client that spawns the binary in stdio mode (Claude Desktop, DXT, Claude Code via `.mcp.json`).

### Fixed

- **Stdio MCP server died before reading any client message** (regression introduced in 1.13.0 by commit `927f278`, "feat(transport): factor run() into serve<T: Transport> + serve_session()"). The refactor moved the per-session reader loop into a detached `tokio::spawn`, but the `JoinHandle` was discarded. For the single-session stdio transport, `accept()` returned `Some(Session)` once and then `None` on the next call, the accept loop exited, `serve()` returned, `main()` exited, and tokio aborted the still-warming-up `serve_session` task before it had read a single byte from stdin. Symptom: `MCP SSH Bridge server starting...` immediately followed by `Transport accept loop ended, shutting down` on stderr, empty stdout, exit 0. Versions 1.13.0 / 1.14.0 / 1.15.0 are all affected — 1.11.0 and earlier are fine because the reader loop was inlined in `run()`.
- **Daemon mode shutdown now drains in-flight Unix-socket sessions** instead of abandoning them when the listener stops.

### Internal

- **`McpServer::serve<T: Transport>`** now collects spawned session tasks in a `tokio::task::JoinSet` and drains the set after the accept loop exits, before tearing down `session_manager`, `connection_pool`, and the transport. New log lines `Transport accept loop ended, draining in-flight sessions` and `All sessions drained, shutting down` make the lifecycle explicit.
- **New regression test `tests/stdio_transport_e2e.rs`** spawns the real binary, pipes a JSON-RPC `initialize` request to its stdin, and asserts that a well-formed response comes back on stdout within 5 seconds. The pre-existing 6857-test suite missed this regression because `accept()` and `serve_session()` were tested in isolation but never their composition via `serve<T>()`.

## [1.15.0] - 2026-04-27

### Summary

**`jq_filter` no-longer silently no-ops** | **DNS-1123 namespace validation across all 16 k8s/helm handlers** | **`ssh_k8s_top` gains `--all-namespaces`** | **`parse_columnar_output` handles tab-separated and ss-style headers**

### Added

- **`KubernetesCommandBuilder::validate_namespace`** — DNS-1123 label validator (`[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`) wired into all 16 k8s/helm handlers' `build_command`. Rejects flag-like values such as `namespace=--all-namespaces` (previously accepted as a literal name and silently producing "No resources found"), uppercase, and oversized inputs at the boundary, before the command reaches kubectl/helm. Returns `BridgeError::CommandDenied` with a descriptive reason.
- **`ssh_k8s_top` `all_namespaces` flag** — `SshK8sTopArgs` and the JSON schema gain a boolean field; `build_top_command` propagates `-A` to kubectl. Users no longer need to fall back to `ssh_exec command="kubectl top pods -A"`.
- **Tab-separated branch in `parse_columnar_output`** — when the header line contains `\t` (e.g. `helm list -A`), columns are split on tab. The space-aligned algorithm previously emitted a single concatenated header cell (`"name   namespace  revision …"`) that broke `--columns` filtering.
- **JSON-shape guard in `parse_columnar_output`** — input whose first non-empty char is `{` or `[` is rejected. Without the `jq` feature, raw kubectl JSON used to fall through to `post_process` and produce mangled TSV with tab-padded JSON lines.
- **Runtime warning when `jq_filter` is requested without the feature** — `DataReductionArgs::extract` now strips `jq_filter`/`yq_filter`/`output_format` from the JSON args and emits a `tracing::warn!` pointing the user at `--features jq` (or `full`). Previously these keys silently survived into the handler args and were dropped without trace.
- **15+ tests** — 4 `validate_namespace` cases, 1 handler-level rejection (`test_build_command_rejects_flag_like_namespace`), 1 builder test for `top -A`, 4 parser tests (tab-separated helm, ss `tunap`, JSON object/array rejection), 1 CLI-flag rejection test under `cfg(not(feature = "jq"))`.

### Changed

- **CLI flags `--jq` and `--output-format` are feature-gated** — clap only registers them when `cfg(feature = "jq")`. A binary built without the feature now rejects them as unknown arguments instead of silently no-op'ing the filter. The `DataReductionFlags` runner struct mirrors the gating.
- **`parse_columnar_output` uses data-only gap detection** — phase 1 previously required `header has space AND all data rows have space`, which collapsed the column boundaries on tools like `ss -tunap` whose header packs single-space gaps even though the data is multi-space aligned. The relaxed rule (data-only + the existing `≥ 2` run-width filter) keeps multi-word values like `Up 2 hours` and multi-word headers like `CONTAINER ID` intact, and now produces meaningful columns on `ss` output (4 detected columns instead of an empty `columns: []` envelope).
- **`KubernetesCommandBuilder::build_top_command` signature** — gains a `all_namespaces: bool` parameter. Library consumers calling it directly need to thread the flag (false preserves prior behavior).
- **`Makefile install`** — `release` now passes `--features full` (cli + mimalloc + http + jq + otel) and `install` lands the binary in `~/.local/bin` (with `mkdir -p`), matching where most users have it on PATH.

### Fixed

- **Silent `jq_filter` no-op when binary lacks the `jq` feature** — three layered guards (clap-level rejection, runner-side struct gating, runtime warn in `extract`) close the trap that previously let `--jq '.items'` succeed-but-do-nothing on a `default = ["cli"]` build.
- **Mangled JSON TSV on `ssh_k8s_get output=json`** without the `jq` feature — the JSON-shape guard in `parse_columnar_output` blocks the columnar fallback that produced tab-padded raw JSON lines.
- **`namespace=--all-namespaces` accepted as a literal** — `validate_namespace` rejects flag-like values across all k8s/helm handlers with a clear error.
- **`ssh_helm_list` `App.columns` returned the whole header line as a single concatenated cell** — fixed by the tab-separated branch in `parse_columnar_output`.

### Internal

- **All 16 k8s/helm handlers** (`ssh_k8s_*`, `ssh_helm_*`) call `KubernetesCommandBuilder::validate_namespace(ns)?` at the top of `build_command` when a namespace is supplied. Helm handlers gained a `KubernetesCommandBuilder` import alongside `HelmCommandBuilder`.

## [1.14.0] - 2026-04-26

### Summary

**SEP-973 Icons on `Tool` / `ServerInfo`** | **MCP 2025-11-25 anti-DNS-rebinding Origin guard** | **SEP-1686 `notifications/tasks/status` on task creation** | **CORS allowlist replaces `permissive()`**

### Added

- **SEP-973 Icons support** — new `Icon { src, mime_type, sizes, theme }` struct in `src/mcp/protocol.rs`, surfaced on `Tool` and `ServerInfo`. Lets MCP clients render per-tool / per-server visual affordances. All fields optional; serialization stays byte-identical when `icons = None`.
- **Anti-DNS-rebinding Origin guard** (`origin_guard` axum middleware in `src/mcp/transport/http.rs`) — closes the hole called out in MCP 2025-11-25 §"Streamable HTTP / Security Warning". Requests with no `Origin` (non-browser clients like Claude Desktop) are forwarded; an `Origin` not in the allowlist returns HTTP 403 with a JSON-RPC error body. Covers the MCP routes and the `/health` + `.well-known` endpoints so attackers cannot fingerprint the server cross-origin.
- **`http.allowed_origins`** — new YAML config field on `HttpTransportConfig`. Default is the localhost set (`http://localhost`, `http://127.0.0.1`, `http://[::1]` + HTTPS variants). Operators with a public origin must add it explicitly.
- **CORS allowlist** — explicit origin list (built from `allowed_origins`) replaces `CorsLayer::permissive()`. Browsers receive `Access-Control-Allow-Origin` only for allowlisted origins; the origin guard is the actual MUST-comply spec hook layered underneath.
- **SEP-1686 task-status notification on creation** — `handle_tools_call` emits `notifications/tasks/status` (`status: "working"`) synchronously when an async task is registered, so clients see the non-existent → working transition without polling. The worker still fires the matching terminal-status notification on completion / failure / cancellation.
- **12 new tests** — 8 unit tests on `is_allowed_origin` (exact match, port suffix, lookalike rejection like `http://localhost.evil.com`); 4 end-to-end full-router tests covering invalid origin (403), localhost allowed, no Origin header (forwarded), `/health` cross-origin probe (403); 1 server-level test asserting `notifications/tasks/status` on task creation; round-trip + minimal-form tests for `Icon`, `Tool { icons }`, `ServerInfo { icons }`.

### Changed

- **`CorsLayer::permissive()` → explicit allowlist** — browsers no longer receive `*` for `Access-Control-Allow-Origin`. Aligns with the server-side `origin_guard`.
- **`HttpTransportConfig.allowed_origins`** is the single source of truth — `default_http_allowed_origins()` provides the localhost set used by both the YAML config layer (`src/config/types.rs`) and the transport layer (`src/mcp/transport/http.rs`).
- **`McpServer::initialize`** sets `serverInfo.icons = None` explicitly so downstream renderers see the field.
- **`config_watcher` integration test** — added a 200 ms grace period after `ConfigWatcher::new()` so the first event isn't lost under instrumented (llvm-cov) builds where the inotify watcher thread is slow to come online.
- **`mcp_search_tools` test assertion** — relaxed to compare against the registry's full description rather than the truncated search-entry text, fixing a flake when a match's description exceeds the truncation limit.
- **README** — top-of-file counts updated to reflect the current registry (357 tools / 75 groups) and protocol surface (9 adapters: SSH, WinRM, PSRP, Telnet, K8s Exec, Serial, AWS SSM, Azure, GCP). Mentions daemon mode and the WinRM/K8s pools shipped in 1.12.0.

### Security

- **Spec compliance** — `origin_guard` closes the DNS-rebinding hole flagged by MCP 2025-11-25. Operators upgrading from 1.13.0 with browser clients on a non-localhost origin **must** add their origin to `http.allowed_origins` or the gate will reject them with HTTP 403.
- **CORS does not opt into `allow_credentials`** — preserves the previous (safe) behavior.

## [1.13.0] - 2026-04-23

### Summary

**Destructive-op confirmation via MCP elicitation** | **Progressive discovery meta-tools** | **`SessionStore` trait for future stateless HTTP transport**

### Added

- **`security.require_elicitation_on_destructive`** (opt-in, default `false`) — when enabled, the server sends `elicitation/create` to the client before executing any tool annotated `destructive_hint: true` (`ssh_terraform_apply`, `ssh_k8s_delete`, `ssh_cron_remove`, `ssh_win_update_reboot`, `ssh_helm_uninstall`, and ~30 more). The tool call is rejected on decline, cancel, or when the client does not advertise the `elicitation` capability (fail-closed). Addresses Anthropic's 2026 MCP roadmap "destructive-op confirmation" recommendation.
- **`ElicitationService::confirm_destructive(tool_name, summary)`** — builds a boolean `{confirm: bool}` schema, parses the client's reply, propagates `Declined`/`Cancelled` as user-facing errors.
- **`McpServer.client_supports_elicitation`** — captures `InitializeParams.capabilities.elicitation` during the handshake so the gate can fail fast without a round-trip.
- **Progressive discovery meta-tools** — three read-only MCP tools let clients browse the registry on demand instead of loading all 338 schemas up front (~100 K tokens):
  - `mcp_list_tool_groups` — 74 groups with tool counts (~2 K tokens).
  - `mcp_search_tools(query, group?, limit=20)` — case-insensitive substring search over name + description, compact entries without the full schema.
  - `mcp_describe_tool(name)` — full input schema + output_kind + Reduction Strategy for one tool.
  - All three populate `structuredContent` (MCP 2025-06-18+) and advertise `task_support: "optional"` to preserve the registry invariant.
- **`mcp::meta_tools` module** — pure logic that consumes a `ToolRegistry` reference; dispatched specially from `handle_tools_call` before the elicitation gate and before the task/progress plumbing.
- **`SessionStore` async trait** in `src/mcp/transport/session_store.rs` — pluggable backing store for the streamable HTTP transport with `insert`, `get_tx`, `update_tx`, `remove`, `count`. Default impl `InMemorySessionStore` preserves current behavior.
- **`build_router_with_store(server, config, store)`** — variant of `build_router` that accepts a caller-provided `Arc<dyn SessionStore>`. Drop-in extension point for a future `RedisSessionStore` / `ValkeySessionStore` once the 2026 stateless-transport SEP lands.
- **`.well-known/mcp/server-card.json`** — new `extensions.progressive_discovery` entry listing the three meta-tools so crawlers and registries can detect the capability without connecting.
- **17 new tests** — 3 for the elicitation gate (unit + integration via `handle_tools_call`), 12 for meta-tools (8 unit + 4 dispatch round-trip), 4 for `InMemorySessionStore`.

### Changed

- **`handle_tools_call` dispatch order** — progressive-discovery meta-tools are intercepted right after params parsing; the elicitation gate runs next, covering both the synchronous path and the task-augmented async path.
- **`HttpTransportState.sessions`** goes from owning a `RwLock<HashMap<String, HttpSession>>` to holding an `Arc<dyn SessionStore>`; the four HTTP handlers (POST init, GET SSE, DELETE, /health) route through the trait methods.
- **`tools/list` response** — the three meta-tools are surfaced at the front of the list so clients find them before paginating through the 338 real tools.
- **`config/config.example.yaml`** — documents the new `require_elicitation_on_destructive` flag.

### Removed

- **`HttpSession::is_expired`** and the two tests that exercised it — dead code; the transport never called the expiry helper.

## [1.12.0] - 2026-04-12

### Summary — Sprint 3 (complete)

**Transport unified** | **Daemon inherits stdio features** | **WinRM + K8sExec pools** | **Multi-host output diffing** | **`#[mcp_tool]` auto-registration — 357/357 handlers migrated** | **Server-side data-reduction for custom handlers**

### Added

- **Unified `Transport` trait** with session-based `accept() -> Option<Session>` API in `src/mcp/transport/mod.rs`. One trait drives both stdio and the daemon's Unix socket listener; each session gets its own reader/writer halves that can be moved into independent tokio tasks.
- **`McpServer::serve<T: Transport>`** — generic accept loop that replaces the stdio-hardcoded `run()`. `run()` now delegates to `serve(StdioTransport::new(), …)`. `run_daemon()` plugs in a new `UnixSocketTransport` and gets every feature the stdio loop has (batch requests, parse_error responses, elicitation/sampling/logging via per-session `notification_tx`, config hot-reload) for free.
- **`UnixSocketTransport`** — multi-session Transport impl backed by `tokio::net::UnixListener` with a `CancellationToken` for graceful shutdown on SIGINT.
- **Per-session `notification_tx` in `ToolContext`** — tool handlers running inside a live MCP session now reach the originating client directly via their session's writer channel, instead of racing against a global `McpServer::notification_tx` slot. Multi-session daemon clients no longer step on each other's server-initiated messages.
- **`WinRmPool`** (`src/winrm/pool.rs`) — caches `reqwest::Client` instances per host for 120 seconds so back-to-back WinRM calls reuse the existing HTTPS connection pool instead of paying a fresh TLS handshake on every invocation.
- **`K8sExecPool`** (`src/k8s_exec/pool.rs`) — same pattern for `kube::Client`, 300-second idle TTL. Cold cost (kubeconfig walk + auth plugin refresh + TLS stack) is amortized across subsequent calls.
- **Multi-host output diffing** in `ssh_exec_multi` — new `diff`, `diff_baseline`, `normalize` args add a structured diff section to the response comparing the output of the same command across every host against a baseline. Useful for detecting config drift on a fleet. Backed by a new pure-domain module `src/domain/diff.rs` using the `similar` crate. Large outputs (>100 KB) skip the unified-diff generation and fall back to a hash-based match/differ comparison to keep per-call cost bounded.
- **Sanitizer YAML custom patterns** — explicit end-to-end tests proving that `SanitizeConfig.custom_patterns` compose with builtin patterns and that invalid regexes in YAML are skipped rather than fatal.
- **New daemon integration tests**: batch request dispatch + parse_error response for malformed JSON, both proving that behaviors `daemon/connection.rs` used to reject are now inherited from the shared `serve_session` path.
- **Server-side data-reduction for custom (non-`StandardTool`) handlers.** `apply_typed_reduction` is renamed to `apply_reduction` and made `pub` in `src/mcp/standard_tool.rs` so handlers that opt out of the `StandardTool` pipeline can still consume `jq_filter`, `yq_filter`, `columns`, `limit`, and `output_format`. 12 AWX handlers (`ssh_awx_*`), `ssh_ls`, and `ssh_metrics` now participate in the reduction pipeline.
- **`OutputKind::short_marker()` + `strategy_hint()`** — new helpers on the domain enum used by the CLI to surface per-tool reduction metadata without leaking enum details.
- **CLI `list-tools`** — text table gains a `REDUCE` column; JSON output adds a `reduce` field per tool. A legend at the bottom explains the markers (`jq+tsv`, `yq+tsv`, `cols`, `*`, `—`).
- **CLI `describe-tool`** — text mode prints `Output Kind` and `Reduction Strategy`; JSON mode adds `output_kind` + `reduction_strategy` fields.
- **CLI `--output-format` flag** on `DataReductionFlags` maps to the `output_format` tool parameter. Explicit tool args still win over the flag.

### Changed

- **`McpServer::handle_request_with_cancel`** signature gains a `notification_tx` parameter propagated through `handle_tools_call` and `create_tool_context` so the per-session sender reaches every handler.
- **`ExecutorRouter`** stores `WinRmPool` + `K8sExecPool` (feature-gated) and delegates `Protocol::WinRm` / `Protocol::K8sExec` routing to them instead of constructing a fresh connection on every call. `cleanup()` and `close_all()` forward to every pool so the shared cleanup tasks clear stale entries.

- **`crates/bridge-mcp-macros/`** — new proc-macro crate providing `#[mcp_tool(name, group, annotation)]` and `#[mcp_standard_tool(...)]` attributes. Both emit an `inventory::submit!` that populates a static `ToolRegistryEntry` table at compile time; the main crate walks that table to build the registry, map names to groups, and map names to annotation kinds.
- **`ToolRegistryEntry`, `ToolAnnotationKind`** public types in `src/mcp/registry.rs` backing the inventory entries. Two `OnceLock<HashMap>` caches (`inventory_group_map` / `inventory_annotation_map`) are built on first call and reused for the life of the process.
- **`Cargo.toml`** is now a workspace (`[workspace] members = [".", "crates/bridge-mcp-macros"]`) and depends on `inventory = "0.3"` + the local macro crate + `similar = "2.6"` (multi-host diff).
- **`src/lib.rs`** adds `extern crate self as mcp_ssh_bridge;` so the proc-macro-generated fully-qualified paths (`::mcp_ssh_bridge::mcp::registry::…`) resolve both when building the main crate and from downstream consumers.
- **All 357 tool handlers migrated to `#[mcp_tool]` / `#[mcp_standard_tool]`.** Each handler file gained a single-line attribute (329 `#[mcp_standard_tool]` markers + 28 `#[mcp_tool]` direct-impl structs). Migration done by a dedicated Python tooling suite (`scripts/extract_tool_metadata.py`, `scripts/migrate_handler.py`, `scripts/validate_baseline.py`) in 18 group-at-a-time waves, each with its own atomic commit and a full `cargo test --lib` + `cargo clippy -D warnings` + baseline-count gate.
- **`src/mcp/registry.rs`: 4312 → ~2700 lines (-37 %).** The legacy `all_handlers: Vec<Arc<dyn ToolHandler>>` (309 entries + 309 `use` imports), the 340-arm `tool_group()` match table, and the 340-arm `tool_annotations()` match table all collapse into ~4-line inventory lookups. The function that used to require `#[allow(clippy::too_many_lines, clippy::large_stack_arrays)]` annotations is now a trivial 5-line for-loop.
- **78 static test-count assertions → dynamic.** Assertions like `assert_eq!(registry.len(), 357)` were rewritten to `assert_eq!(registry.len(), all_tools_count())` using two helper functions (`all_tools_count()`, `group_size(group)`) that read the inventory at runtime. Adding a new tool no longer requires touching any test file.
- **`.migration-baseline.json`** committed at repo root — a frozen snapshot of `(total, groups_count, groups[])` that `scripts/validate_baseline.py` checks against at every migration wave and that any future tool addition must update intentionally via `--force-baseline`.

### Removed

- `src/daemon/connection.rs` — the per-connection handler is now replaced by `McpServer::serve_session`, which already has cancellation plumbing, the request registry, and the full dispatch surface.
- **`/sync-counts` skill** (`.claude/skills/sync-counts/`) and every reference to it in `.claude/` docs, rules, settings, and agent memory. The "manually update 78 test count assertions after adding a tool" maintenance chore is dead code since commit D.
- The "Adding a tool = 8 steps" procedure. The new procedure is **3 steps**: annotate the struct, add the `mod` + `pub use` line, and (only if introducing a new group) update `ToolGroupsConfig`.

### Fixed

- **Clippy `--all-features`** — `ExecutorRouter` tagged with `#[allow(clippy::struct_field_names)]` (all three fields legitimately end in `_pool`), and `doc_markdown` violations on `host_name` / `WinRM` in `k8s_exec/pool.rs` + `winrm/pool.rs` module docs. Local `cargo clippy` without `--all-features` masked these; CI now validates `--all-features` on every push.
- **Markdownlint MD024** — two sibling `### Changed` headings in the Unreleased block collapsed into one.
- **Coverage job `test_docker_file_write_and_read`** — the shell path of `ssh_file_write` returns raw stdout which is empty on success, so the "Write should return confirmation" assertion always failed under CI's `sftp_write_threshold_bytes` default. Assertion dropped; the read-back in the same test is the real semantic check.
- **Coverage job `e2e_raspberry` leakage** — tests in `tests/e2e_raspberry.rs` are now wrapped in `mod rpi { ... }` so the CI filter `--skip rpi::` (previously `--skip e2e_raspberry`, which never matched since libtest `--skip` filters test function names, not file/binary names) correctly excludes them under `--include-ignored`.

## [1.11.0] - 2026-04-10

### Summary

**Remove 5 unused protocols** | **Rewrite Telnet (zero deps)** | **CLI data-reduction** | **GCP runtime check** | **-7 dependencies**

### Removed

- **5 protocol adapters** — MQTT (`rumqttc`), NATS (`async-nats`), NETCONF (`netconf-rs`), SNMP (`snmp`), ZeroMQ (`zeromq`). These were non-functional stubs with no real-world usage. Removing them eliminates 7 transitive dependencies and simplifies the feature matrix.
- **`messaging` feature bundle** — was `zeromq + nats + mqtt`, no longer exists.
- **`RemoteExecutor::supports_structured_config()`** — only used by NETCONF/SNMP, removed from the port trait.

### Changed

- **Telnet adapter rewritten** — replaced `mini-telnet` crate with an in-house minimal RFC 854 client using raw `tokio::net::TcpStream`. Zero unmaintained transitive dependencies. Negotiation policy: refuse all options (`DONT`/`WONT`), drop subnegotiation blocks. Sufficient for command-line network gear.
- **`air-gapped` feature** — now `winrm + telnet` (was `winrm + telnet + netconf`).
- **`all-protocols` feature** — now 7 adapters (was 12): SSH, WinRM, Telnet, K8s Exec, Serial, SSM, Azure, GCP.
- **CLI `describe-tool`** — now shows data-reduction parameters (`jq_filter`, `yq_filter`, `columns`, `output_format`, `limit`) based on the tool's `OutputKind`. Previously these were only visible in MCP mode.
- **CLI `tool` invocation** — type coercion now uses the enriched schema including data-reduction parameters for correct auto-detection of argument types.
- **README CLI section** — expanded with data-reduction examples, exit codes, shell completions, and Claude Code integration instructions.

### Added

- **GCP `gcloud` runtime check** — `warn_if_gcloud_missing()` logs a warning on first use when `gcloud` CLI is not in `$PATH`. Uses `OnceLock` for one-shot check.
- **`config/claude-code/`** — Claude Code rule (`cli-bridge.md`) and skill (`/bridge`) for CLI-aware AI assistance. Copy to `.claude/` to enable.
- **`inject_reduction_schema()` is now `pub`** — allows CLI runner to reuse the same schema enrichment as MCP mode.

## [1.10.0] - 2026-04-08

### Summary

**TSV output for jq/yq filters** | **YAML filtering via yq_filter** | **0 new dependencies**

Adds two complementary features to the data reduction pipeline:

1. **`output_format=tsv`** parameter on all `Json`/`Auto`/`Yaml` tools to serialize jq/yq results as tab-separated values instead of JSON. Reduces token consumption by 60-80% on tabular data.
2. **`yq_filter`** parameter for tools producing YAML output. Uses the existing jaq-core engine on a YAML→JSON converted value tree (via the existing `serde-saphyr` dependency, no new crates).

### Added

- **`apply_jq_filter_tsv()`** in `src/domain/jq_filter.rs` — TSV serializer for jq results. Arrays are joined with tabs, rows with newlines. Strings are unquoted. Null becomes empty string. Object iteration order is alphabetical (use array filters `[.foo, .bar]` for predictable column order).
- **`apply_yq_filter()` and `apply_yq_filter_tsv()`** in new `src/domain/yq_filter.rs` — jq-syntax filtering on YAML inputs. Parses YAML to `serde_json::Value` via `serde-saphyr` then runs the existing jaq pipeline.
- **`OutputKind::Yaml`** — new variant in `src/domain/output_kind.rs` for tools producing YAML output. Supports `yq_filter` + `limit` + `output_format`.
- **`DataReductionArgs::yq_filter`** and **`DataReductionArgs::output_format`** — new fields with `wants_tsv()` helper.
- **Schema injection** in `src/mcp/registry.rs` `inject_reduction_schema()` exposes `output_format` (json/tsv enum) on all `Json`/`Yaml`/`Auto` tools and `yq_filter` on `Yaml` tools.
- **30+ new tests** covering TSV serialization (arrays, objects, nulls, scalars, token efficiency) and yq filtering (nested access, arrays, TSV combo, invalid YAML).

### Why

- `jaq-core 3.0.0` does **not** support the `@tsv` jq builtin (verified by direct test). The previous `join("\t")` workaround produces literal `\t` strings, not real tabs. Server-side post-conversion was the only way to get true TSV from jq filters.
- For YAML-first technologies (kubectl/helm `-o yaml`, ansible-navigator), there was no way to filter server-side. Now the same jq-syntax expressions work on both JSON and YAML inputs.

### Token efficiency example

```
ssh_awx_job_summary(job_id=123)
  → 600 chars JSON (per-host fields)

ssh_awx_job_summary(
  job_id=123,
  jq_filter=".results[] | [.host_name, .ok, .changed, .failures]",
  output_format="tsv"
)
  → 50 chars TSV (web01\t12\t2\t0\nweb02\t8\t0\t1)
```

## [1.9.1] - 2026-04-07

### Fixed

- **Docker workflow Trivy scan** — fix `MANIFEST_UNKNOWN` error by scanning the local image tag instead of trying to pull from `ghcr.io` before the push step
- **Pre-existing CI lint failures** — resolve all `cargo fmt`, `cargo clippy --all-features`, `typos`, and `markdownlint` errors that were failing CI before this release

## [1.9.0] - 2026-04-07

### Summary

**338 → 357 tools** | **74 → 75 groups** | 19 new tools, 1 new group (`awx`)

### Added

- **AWX REST API integration** (`awx` group, 13 tools): Full AWX lifecycle management via SSH-relayed curl commands for air-gapped environments. Includes `awx_status`, `awx_templates`, `awx_template_detail`, `awx_job_launch`, `awx_job_status`, `awx_job_events`, `awx_job_summary`, `awx_job_stdout`, `awx_job_cancel`, `awx_inventories`, `awx_inventory_hosts`, `awx_project_sync`, `awx_job_follow`
- **AWX config** (`AwxConfig` in config.yaml): `ssh_host`, `url`, `token`, `api_timeout`, `verify_ssl` for air-gapped AWX relay
- **Ansible enhanced tools** (6 new tools in `ansible` group): `ansible_recap` (compact PLAY RECAP extraction), `ansible_facts` (targeted fact gathering with filter), `ansible_lint` (playbook validation), `ansible_config` (active config dump), `ansible_run_background` (nohup + JSON callback), `ansible_events` (background run event parser)
- **Ansible playbook callback support**: New `callback` parameter on `ssh_ansible_playbook` to force `json`, `yaml`, `dense`, or `minimal` stdout callback plugins
- **Ansible OutputKind::Auto**: `ssh_ansible_playbook` now supports `jq_filter`, `columns`, and `limit` data reduction parameters for token-efficient output
- **AWX job follow**: `ssh_awx_job_follow` launches a job and polls until completion, returning a structured per-host summary (~500 tokens vs ~5000+ for raw stdout)
- **Background Ansible runs**: `ssh_ansible_run_background` + `ssh_ansible_events` for non-blocking playbook execution with incremental event monitoring
- **All AWX tools support jq_filter**: `OutputKind::Json` enables server-side jq filtering on all AWX API responses

## [1.6.1] - 2026-03-24

### Fixed

- **Revert serde-saphyr to 0.0.21** — v0.0.22 generates invalid YAML for empty arrays, breaking config hot-reload (`load_config` fails on re-serialized files)
- **Config watcher reliability** — replace `std::thread::spawn` + mini tokio runtime with `blocking_write()` for config updates in the file watcher callback; the previous approach was unreliable (spawned thread could fail to propagate writes back to the shared config)

## [1.6.0] - 2026-03-22

### Summary

**281 → 337 tools** | **55 → 57 groups** | **5697 tests** | 56 new tools across 21 new groups

### Added

- **Performance profiling** (`performance` group, 4 tools): perf_trace, io_trace, latency_test, benchmark
- **Container log analysis** (`container_logs` group, 4 tools): container_log_search, container_log_stats, container_events, container_health_history
- **Cron analysis** (`cron_analysis` group, 3 tools): cron_analyze, cron_history, at_jobs
- **Network security** (`network_security` group, 4 tools): port_scan, ssl_audit, network_capture, fail2ban_status
- **Compliance** (`compliance` group, 4 tools): cis_benchmark, stig_check, compliance_score, compliance_report
- **Cloud** (`cloud` group, 4 tools): aws_cli, cloud_metadata, cloud_tags, cloud_cost
- **Inventory** (`inventory` group, 3 tools): discover_hosts, inventory_sync, host_tags
- **Multi-cloud** (`multicloud` group, 3 tools): multicloud_list, multicloud_sync, multicloud_compare
- **Alerting** (`alerting` group, 3 tools): alert_check, alert_list, alert_set
- **Capacity** (`capacity` group, 3 tools): capacity_collect, capacity_trend, capacity_predict
- **Incident** (`incident` group, 2 tools): incident_timeline, incident_correlate
- **Log aggregation** (`log_aggregation` group, 3 tools): log_aggregate, log_search_multi, log_tail_multi
- **Key management** (`key_management` group, 3 tools): key_generate, key_distribute, key_audit
- **ChatOps** (`chatops` group, 2 tools): webhook_send, notify
- **Config templates** (`templates` group, 5 tools): template_list, template_show, template_apply, template_validate, template_diff
- **Interactive PTY** (`pty` group, 3 tools): pty_exec, pty_interact, pty_resize
- **Backup extensions**: backup_snapshot, backup_verify, backup_schedule (3 tools added to existing `backup` group)
- **TSV post_process** on 5 tools (port_scan, log_aggregate, discover_hosts, sbom_generate, runbook_list) for ~30-40% token savings
- **DXT packaging** for Claude Desktop extension
- **MCP server card** (`.well-known/mcp/server-card.json`)

### Changed

- **Tool Count**: 281 → 337 tools
- **Group Count**: 55 → 57 groups (42 Linux + 13 Windows + 2 cross-platform)
- **Test Count**: 4782 → 5697 tests
- Updated all documentation (README.md, CLAUDE.md, config.example.yaml, dxt/, server-card.json)
- Log aggregation output now uses TSV format instead of key=value

## [1.5.0] - 2026-03-21

### 🎯 Summary

**262 → 281 tools** | **47 → 55 groups** | **4782 tests** | 10 major features implemented from the research roadmap

### Added

#### 🔒 Security

- **Session Recording & Replay** (`recording` group, 5 tools): `ssh_recording_start`, `ssh_recording_stop`, `ssh_recording_list`, `ssh_recording_replay`, `ssh_recording_export` — Compliance-grade session recording with tamper-proof hash-chain integrity, asciinema v2 / JSON export, and automatic secret masking (SOC2, HIPAA, PCI-DSS)
- **SBOM & Vulnerability Scanning** (`security_scan` group, 3 tools): `ssh_sbom_generate`, `ssh_vuln_scan`, `ssh_compliance_check` — Software Bill of Materials generation, CVE scanning against installed packages, and CIS/STIG compliance verification
- **Advanced Secrets Detection**: Entropy-based detection (Shannon entropy) alongside regex patterns for catching unknown secret formats; configurable threshold, min-length, and whitelist

#### 🏥 SRE Platform

- **Intelligent Diagnostics** (`diagnostics` group, 3 tools): `ssh_diagnose`, `ssh_incident_triage`, `ssh_compare_state` — Single-call comprehensive host diagnostics (CPU, RAM, disk, load, top processes, failed services, recent errors, OOM kills), automated incident triage with log/metric/service correlation, and baseline state comparison
- **Runbook Engine** (`runbooks` group, 4 tools): `ssh_runbook_list`, `ssh_runbook_execute`, `ssh_runbook_status`, `ssh_runbook_validate` — YAML-based runbook definitions with conditions, loops, rollback; built-in templates for common incidents (disk full, OOM, service crash, cert expiry); async execution via MCP Tasks

#### 🚀 Orchestration

- **Multi-Host Orchestration** (`orchestration` group, 4 tools): `ssh_orchestrate`, `ssh_fleet_diff`, `ssh_rolling_exec`, `ssh_canary_exec` — Advanced fan-out/fan-in workflows with serial/parallel/canary strategies, rolling execution with automatic rollback on failure, and cross-host result diffing

#### 🔄 DevOps

- **Environment Drift Detection** (`drift` group, 3 tools): `ssh_env_snapshot`, `ssh_env_diff`, `ssh_env_drift` — Full environment snapshots (packages, configs, services, users), cross-environment comparison, and desired-state drift detection
- **File Diff & Patch**: `ssh_file_diff`, `ssh_file_patch`, `ssh_file_template`, `ssh_file_search` — Cross-host file comparison, patch application, Jinja2/Handlebars template rendering, and remote ripgrep with context

#### 📦 Distribution

- **MCP Server Cards**: `.well-known/mcp/server-card.json` for automated server discovery
- **DXT Packaging**: One-click Claude Desktop installation package

#### 🏗️ Infrastructure

- **`session_recorder` field** added to `ToolContext` (`Option<Arc<SessionRecorder>>`) for optional recording integration across all tool handlers
- **5 new domain builders**: `RecordingCommandBuilder`, `DiagnosticsCommandBuilder`, `RunbookCommandBuilder`, `OrchestrationCommandBuilder`, `DriftCommandBuilder`
- **Recording configuration section** in `config.yaml`: `enabled`, `path`, `format`, `hash_chain`, `hash_key_env`, `max_duration_seconds`, `auto_mask_secrets`

### Changed

- **Tool Count**: 262 → 281 tools
- **Group Count**: 47 → 55 groups (42 Linux + 13 Windows)
- **Test Count**: ~4200 → 4782 tests
- Updated `config.example.yaml` with recording configuration and 6 new tool groups
- Updated all documentation to reflect new tool counts and features

## [2.1.0] - 2026-03-21

### Added

- **53 new SSH tools** across 9 new groups, bringing total from 197 to **250 tools** across **47 groups**:
  - **File Operations** (`file_ops`, 5 tools): `ssh_file_read`, `ssh_file_write`, `ssh_file_chmod`, `ssh_file_chown`, `ssh_file_stat`
  - **User Management** (`user_management`, 8 tools): `ssh_user_list`, `ssh_user_info`, `ssh_user_add`, `ssh_user_modify`, `ssh_user_delete`, `ssh_group_list`, `ssh_group_add`, `ssh_group_delete`
  - **Storage** (`storage`, 7 tools): `ssh_storage_lsblk`, `ssh_storage_df`, `ssh_storage_mount`, `ssh_storage_umount`, `ssh_storage_lvm`, `ssh_storage_fdisk`, `ssh_storage_fstab`
  - **Journald** (`journald`, 4 tools): `ssh_journal_query`, `ssh_journal_follow`, `ssh_journal_boots`, `ssh_journal_disk_usage`
  - **Systemd Timers** (`systemd_timers`, 5 tools): `ssh_timer_list`, `ssh_timer_info`, `ssh_timer_enable`, `ssh_timer_disable`, `ssh_timer_trigger`
  - **Security Modules** (`security_modules`, 5 tools): `ssh_selinux_status`, `ssh_selinux_booleans`, `ssh_apparmor_status`, `ssh_apparmor_profiles`, `ssh_security_audit`
  - **Network Equipment** (`network_equipment`, 8 tools): `ssh_net_equip_show_run`, `ssh_net_equip_show_interfaces`, `ssh_net_equip_show_routes`, `ssh_net_equip_show_arp`, `ssh_net_equip_show_version`, `ssh_net_equip_show_vlans`, `ssh_net_equip_config`, `ssh_net_equip_save`
  - **Podman** (`podman`, 6 tools): `ssh_podman_ps`, `ssh_podman_logs`, `ssh_podman_inspect`, `ssh_podman_exec`, `ssh_podman_images`, `ssh_podman_compose`
  - **LDAP** (`ldap`, 5 tools): `ssh_ldap_search`, `ssh_ldap_user_info`, `ssh_ldap_group_members`, `ssh_ldap_add`, `ssh_ldap_modify`
- **6 new MCP protocol features**: batches, roots, app management, HTTP streaming, OAuth, and discovery
- **AI discoverability**: improved tool descriptions for better LLM understanding
- **9 new domain builders**: `FileOpsCommandBuilder`, `UserManagementCommandBuilder`, `StorageCommandBuilder`, `JournaldCommandBuilder`, `SystemdTimerCommandBuilder`, `SecurityModulesCommandBuilder`, `NetworkEquipmentCommandBuilder`, `PodmanCommandBuilder`, `LdapCommandBuilder`

### Changed

- **Tool Count**: 197 → 250 tools
- **Group Count**: 38 → 47 groups (34 Linux + 13 Windows)
- README rewritten to focus on installation, purpose, and configuration
- Documentation cleaned up across all modules

## [1.1.0] - 2026-02-19

### Added

- **MCP Tasks Support (MCP 2025-11-25)**: Async request primitive for long-running tool executions
  - `tools/call` with `"task": true` returns `CreateTaskResult` immediately, background worker executes
  - **Task lifecycle**: Working → Completed | Failed | Cancelled, with `CancellationToken` and `Notify` for blocking wait
  - **4 new MCP methods**: `tasks/get`, `tasks/cancel`, `tasks/result`, `tasks/list`
  - **`TaskStore`**: In-memory async task store with `RwLock<HashMap>`, TTL-based expiry, capacity limits, cursor-based pagination
  - **Task configuration**: `tasks.max_tasks` (default: 100), `tasks.default_ttl_ms` (default: 3600000) in `config.yaml`
  - All **197 tools** advertise `taskSupport: "optional"` via `execution` field
- **27 new fuzz targets** (53 total, was 26):
  - **Protocol/Domain** (6): `fuzz_task_params`, `fuzz_initialize_params`, `fuzz_prompts_get_params`, `fuzz_resource_uri`, `fuzz_task_store`, `fuzz_output_cache`
  - **Linux Builders** (13): `fuzz_docker_command_builder`, `fuzz_terraform_command_builder`, `fuzz_vault_command_builder`, `fuzz_redis_command_builder`, `fuzz_nginx_command_builder`, `fuzz_firewall_command_builder`, `fuzz_cron_command_builder`, `fuzz_certificate_command_builder`, `fuzz_git_command_builder`, `fuzz_systemd_command_builder`, `fuzz_network_command_builder`, `fuzz_process_command_builder`, `fuzz_package_command_builder`
  - **Windows Builders** (8): `fuzz_windows_service_builder`, `fuzz_windows_event_builder`, `fuzz_active_directory_builder`, `fuzz_scheduled_task_builder`, `fuzz_windows_firewall_builder`, `fuzz_iis_builder`, `fuzz_hyperv_builder`, `fuzz_windows_registry_builder`
- **26 new tests** for MCP Tasks:
  - `task_store.rs`: 15 tests (state transitions, get_result edges, wait_for_result, pagination, TTL capping, is_empty)
  - `server.rs`: 10 tests (cancel completed/cancelled, get completed, result cancelled/already-completed, missing params, dispatch)
  - `tool_filtering.rs`: 1 test (`test_every_tool_has_execution_task_support`)

### Fixed

- **TTL capping bug** in `TaskStore`: Expression `t.min(self.default_ttl_ms.max(t))` simplified to just `t` — custom TTLs were not actually capped at the configured default. Fixed to `t.min(self.default_ttl_ms)`

### Changed

- **Fuzz Targets**: 26 → 53 targets (100% coverage of all command builders + protocol types)
- **Test Count**: ~3788 → ~3888 tests
- **MCP Protocol**: `2025-11-25` Tasks support (experimental)

## [2.0.1] - 2026-02-16

### Changed

- Deduplicate 17 local `shell_escape` functions into centralized `shell::escape(s, ShellType::Posix)`
- Integrate `validate_terraform_dir` into all `TerraformCommandBuilder` methods
- Integrate `validate_vault_path` into `VaultCommandBuilder` read/list/write methods
- Integrate `validate_network_target` into `NetworkCommandBuilder` and `WindowsNetworkCommandBuilder`
- Add 8 missing Windows groups to `config.example.yaml` documentation
- Fix `ssh_win_disk_usage` group placement in `config.example.yaml`
- Update handler count comment in `lib.rs` (111 → 197)

## [2.0.0] - 2026-02-15

### Added

- **Windows Support**: 74 new tools across 13 groups for Windows Server management via PowerShell:
  - **Windows Services** (`windows_services`, 8 tools): `ssh_win_service_status`, `ssh_win_service_start`, `ssh_win_service_stop`, `ssh_win_service_restart`, `ssh_win_service_list`, `ssh_win_service_enable`, `ssh_win_service_disable`, `ssh_win_service_config`
  - **Windows Events** (`windows_events`, 5 tools): `ssh_win_event_logs`, `ssh_win_event_query`, `ssh_win_event_sources`, `ssh_win_event_tail`, `ssh_win_event_export`
  - **Active Directory** (`active_directory`, 6 tools): `ssh_ad_user_list`, `ssh_ad_user_info`, `ssh_ad_group_list`, `ssh_ad_group_members`, `ssh_ad_computer_list`, `ssh_ad_domain_info`
  - **Scheduled Tasks** (`scheduled_tasks`, 5 tools): `ssh_schtask_list`, `ssh_schtask_info`, `ssh_schtask_run`, `ssh_schtask_enable`, `ssh_schtask_disable`
  - **Windows Firewall** (`windows_firewall`, 5 tools): `ssh_win_firewall_status`, `ssh_win_firewall_list`, `ssh_win_firewall_allow`, `ssh_win_firewall_deny`, `ssh_win_firewall_remove`
  - **IIS** (`iis`, 6 tools): `ssh_iis_status`, `ssh_iis_list_sites`, `ssh_iis_list_pools`, `ssh_iis_start`, `ssh_iis_stop`, `ssh_iis_restart`
  - **Windows Updates** (`windows_updates`, 5 tools): `ssh_win_update_list`, `ssh_win_update_history`, `ssh_win_update_install`, `ssh_win_update_search`, `ssh_win_update_reboot`
  - **Windows Performance** (`windows_perf`, 6 tools): `ssh_win_perf_cpu`, `ssh_win_perf_memory`, `ssh_win_perf_disk`, `ssh_win_perf_network`, `ssh_win_perf_overview`, `ssh_win_disk_usage`
  - **Hyper-V** (`hyperv`, 8 tools): `ssh_hyperv_vm_list`, `ssh_hyperv_vm_info`, `ssh_hyperv_vm_start`, `ssh_hyperv_vm_stop`, `ssh_hyperv_snapshot_list`, `ssh_hyperv_snapshot_create`, `ssh_hyperv_host_info`, `ssh_hyperv_switch_list`
  - **Windows Registry** (`windows_registry`, 5 tools): `ssh_reg_query`, `ssh_reg_set`, `ssh_reg_list`, `ssh_reg_export`, `ssh_reg_delete`
  - **Windows Features** (`windows_features`, 4 tools): `ssh_win_feature_list`, `ssh_win_feature_info`, `ssh_win_feature_install`, `ssh_win_feature_remove`
  - **Windows Network** (`windows_network`, 6 tools): `ssh_win_net_adapters`, `ssh_win_net_ip`, `ssh_win_net_routes`, `ssh_win_net_connections`, `ssh_win_net_ping`, `ssh_win_net_dns`
  - **Windows Process** (`windows_process`, 5 tools): `ssh_win_process_list`, `ssh_win_process_info`, `ssh_win_process_kill`, `ssh_win_process_top`, `ssh_win_process_by_name`
- **OS Detection**: `OsType` (Linux/Windows) and `ShellType` (Posix/Cmd/PowerShell) for per-host OS routing
- **Shell Utilities**: `shell::escape()` with PowerShell-aware quoting (`shell.rs`)
- **13 Windows Domain Command Builders**: `WindowsServiceCommandBuilder`, `WindowsEventCommandBuilder`, `ActiveDirectoryCommandBuilder`, `ScheduledTaskCommandBuilder`, `WindowsFirewallCommandBuilder`, `IisCommandBuilder`, `WindowsUpdateCommandBuilder`, `WindowsPerfCommandBuilder`, `HyperVCommandBuilder`, `WindowsRegistryCommandBuilder`, `WindowsFeatureCommandBuilder`, `WindowsNetworkCommandBuilder`, `WindowsProcessCommandBuilder`
- **New Linux Tools**:
  - `ssh_disk_usage` (monitoring group): Disk usage analysis
  - `ssh_find` (directory group): File search with filters
  - `ssh_pkg_remove` (package group): Package removal
  - `ssh_service_enable`, `ssh_service_disable`, `ssh_service_daemon_reload` (systemd group): Service management
  - `ssh_docker_volume_ls`, `ssh_docker_volume_inspect`, `ssh_docker_network_ls`, `ssh_docker_network_inspect` (docker group): Docker volume and network management
- **SOCKS Proxy Support**: Connect through SOCKS5 proxies
- **SSH Config Auto-Discovery**: Enabled by default

### Changed

- **MCP Protocol**: Upgraded to `2025-11-25` (from `2025-06-18`)
- **Tool Count**: 113 → 197 tools across 38 groups (was 25 groups)
- **Tool Groups**: 25 → 38 groups (25 Linux + 13 Windows)
- **Test Count**: ~3788 tests

## [1.9.0] - 2026-02-14

### Added

- **Tool Annotations (MCP 2025-06-18)**: All 113 tools now have behavioral hints (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`, `title`) enabling Claude Code to optimize tool selection and confirm dangerous operations
- **New Config Tools** (`config` group, 2 tools):
  - `ssh_config_get`: Query runtime configuration (max_output_chars, timeouts)
  - `ssh_config_set`: Modify max_output_chars dynamically per session
- **Prompts** (4 new MCP prompts):
  - `backup-verify`: Backup verification workflow
  - `docker-health`: Docker health diagnostics
  - `k8s-overview`: Kubernetes cluster overview
  - `troubleshoot`: Troubleshooting assistant
- **Resources** (2 new MCP resources):
  - `history://recent`: Command execution history
  - `services://list`: System services listing
- **Security Documentation**:
  - `SECURITY.md`: Vulnerability reporting policy
  - `docs/THREAT_MODEL.md`: Comprehensive threat analysis
- **Security Audit**: CI workflow + test suite for security validation
- **Per-client output limits**: `ClientOverride` config, `runtime_max_output_chars` in server
- **Output management**: `OutputCache` for pagination, `save_output` parameter, configurable `max_output_chars`

### Changed

- **MCP Protocol**: Upgraded to `2025-06-18` (from `2024-11-05`)
- **Content types**: `ToolContent` now supports Text, Image, Audio, Resource variants
- **Structured content**: `ToolCallResult.structured_content` field for machine-readable data
- **Instructions**: `InitializeResult` includes server guidance for LLM tool selection
- **Tool Groups**: 24 → 25 groups (added `config`)
- **Tool Count**: 111 → 113 tools

## [1.8.3] - 2026-02-12

### Added

- **11 new tool groups** (45 tools) for system administration:
  - **Systemd** (`systemd` group, 6 tools): `ssh_service_status`, `ssh_service_start`, `ssh_service_stop`, `ssh_service_restart`, `ssh_service_list`, `ssh_service_logs`
  - **Network** (`network` group, 6 tools): `ssh_net_connections`, `ssh_net_interfaces`, `ssh_net_routes`, `ssh_net_ping`, `ssh_net_traceroute`, `ssh_net_dns`
  - **Process** (`process` group, 3 tools): `ssh_process_list`, `ssh_process_kill`, `ssh_process_top`
  - **Package** (`package` group, 4 tools): `ssh_pkg_list`, `ssh_pkg_search`, `ssh_pkg_install`, `ssh_pkg_update`
  - **Firewall** (`firewall` group, 4 tools): `ssh_firewall_status`, `ssh_firewall_list`, `ssh_firewall_allow`, `ssh_firewall_deny`
  - **Cron** (`cron` group, 3 tools): `ssh_cron_list`, `ssh_cron_add`, `ssh_cron_remove`
  - **Certificates** (`certificates` group, 3 tools): `ssh_cert_check`, `ssh_cert_info`, `ssh_cert_expiry`
  - **Nginx** (`nginx` group, 4 tools): `ssh_nginx_status`, `ssh_nginx_test`, `ssh_nginx_reload`, `ssh_nginx_list_sites`
  - **Redis** (`redis` group, 3 tools): `ssh_redis_info`, `ssh_redis_cli`, `ssh_redis_keys`
  - **Terraform** (`terraform` group, 5 tools): `ssh_terraform_init`, `ssh_terraform_plan`, `ssh_terraform_apply`, `ssh_terraform_state`, `ssh_terraform_output`
  - **Vault** (`vault` group, 4 tools): `ssh_vault_status`, `ssh_vault_read`, `ssh_vault_list`, `ssh_vault_write`
- **11 domain command builders**: `SystemdCommandBuilder`, `NetworkCommandBuilder`, `ProcessCommandBuilder`, `PackageCommandBuilder`, `FirewallCommandBuilder`, `CronCommandBuilder`, `CertificateCommandBuilder`, `NginxCommandBuilder`, `RedisCommandBuilder`, `TerraformCommandBuilder`, `VaultCommandBuilder`
- **28 new E2E tests** on Raspberry Pi (phases 11-20): systemd, network, process, package, cron, certificates, firewall, nginx, redis, and security validation tests
- **Input validation hardening**: 18 security findings fixed across command builders (shell injection prevention, empty input rejection, path traversal protection)

### Changed

- **Tool Count**: From 66 to 111 tools across 24 groups (was 13 groups)
- **E2E Test Count**: From 28 to 56 tests (20 phases)

## [1.8.2] - 2026-02-10

### Added

- **Docker Tools** (`docker` group): 7 new tools for Docker container management
  - `ssh_docker_ps`: List containers (all or running, with optional filters)
  - `ssh_docker_logs`: View container logs (with tail, since, timestamps)
  - `ssh_docker_inspect`: Inspect container/image details (JSON output)
  - `ssh_docker_exec`: Execute commands inside running containers
  - `ssh_docker_compose`: Run docker-compose commands (up, down, restart, ps, logs, build, pull)
  - `ssh_docker_images`: List Docker images (with optional repository filter)
  - `ssh_docker_stats`: Show container resource usage (CPU, memory, network)
- **ESXi Tools** (`esxi` group): 7 new tools for VMware ESXi host management
  - `ssh_esxi_vm_list`: List virtual machines on ESXi host
  - `ssh_esxi_vm_info`: Get detailed VM information (CPU, memory, disks, NICs)
  - `ssh_esxi_vm_power`: Power on/off/reset/suspend VMs
  - `ssh_esxi_snapshot`: Create, list, remove, or revert VM snapshots
  - `ssh_esxi_host_info`: Get ESXi host hardware and version info
  - `ssh_esxi_datastore_list`: List datastores with capacity info
  - `ssh_esxi_network_list`: List virtual switches and port groups
- **Git Tools** (`git` group): 7 new tools for remote Git repository management
  - `ssh_git_status`: Show working tree status (with optional short format)
  - `ssh_git_log`: View commit history (with filters: max_count, oneline, author, since, format)
  - `ssh_git_diff`: Show changes between commits or working tree (staged, file, commit)
  - `ssh_git_pull`: Fetch and integrate remote changes (with rebase, ff-only options)
  - `ssh_git_clone`: Clone a repository (with branch, depth, single-branch options)
  - `ssh_git_branch`: Manage branches (list, create, delete)
  - `ssh_git_checkout`: Switch branches or restore files (with create -b flag)
- **Tool Groups**: 10 → 13 groups, 44 → 66 tools
- Domain command builders: `DockerCommandBuilder`, `EsxiCommandBuilder`, `GitCommandBuilder`

## [1.8.1] - 2026-02-09

### Improved

- **LLM-optimized tool descriptions**: Rewritten all 44 tool descriptions for better LLM comprehension
  - Added output format guidance (e.g., "Returns JSON", "Returns stdout, stderr, exit code")
  - Added discovery workflow hints (e.g., "Use ssh_status first to discover host aliases")
  - Added tool alternatives (e.g., "For single files, prefer ssh_upload instead of ssh_sync")
  - Added inter-tool workflow guidance (e.g., "Use ssh_k8s_rollout after ssh_k8s_apply")
  - Added error handling hints (e.g., "If command denied, the security whitelist may need updating")
  - Kubernetes tools: ssh_k8s_get identified as entry point, tools cross-reference each other
  - Helm tools: ssh_helm_list as entry point, history→rollback workflow documented
  - Ansible tools: ssh_ansible_inventory as entry point, playbook vs adhoc distinction clarified
  - Database tools: workflow guidance (query→dump→download, upload→restore)
  - Backup tools: workflow guidance (create→list→restore)

## [1.8.0] - 2026-02-09

### Added

- **Kubernetes Tools** (`kubernetes` group): 9 new tools for kubectl management
  - `ssh_k8s_get`: List and inspect Kubernetes resources
  - `ssh_k8s_logs`: View pod logs with container/tail/since filters
  - `ssh_k8s_describe`: Describe resources in detail
  - `ssh_k8s_apply`: Apply manifests (file or inline YAML)
  - `ssh_k8s_delete`: Delete resources with namespace protection (blocks kube-system, kube-public, default, kube-node-lease)
  - `ssh_k8s_rollout`: Manage rollouts (status, restart, undo, history)
  - `ssh_k8s_scale`: Scale deployments/statefulsets
  - `ssh_k8s_exec`: Execute commands inside pods
  - `ssh_k8s_top`: View resource usage (pods/nodes)
- **Helm Tools** (`kubernetes` group): 7 new tools for Helm chart management
  - `ssh_helm_list`: List Helm releases
  - `ssh_helm_status`: Show release status
  - `ssh_helm_upgrade`: Upgrade releases with set values, values files
  - `ssh_helm_install`: Install new releases
  - `ssh_helm_rollback`: Rollback to previous revisions
  - `ssh_helm_history`: View release history
  - `ssh_helm_uninstall`: Uninstall releases
- **Ansible Tools** (`ansible` group): 3 new tools for Ansible automation
  - `ssh_ansible_playbook`: Run playbooks with inventory, tags, extra vars, check/diff modes
  - `ssh_ansible_inventory`: Query inventory (list, graph, host)
  - `ssh_ansible_adhoc`: Run ad-hoc commands with dangerous module/pattern blocking
- **Domain Command Builders**: `KubernetesCommandBuilder`, `HelmCommandBuilder`, `AnsibleCommandBuilder` with security validation
- **5 new fuzz targets**: `fuzz_k8s_command_builder`, `fuzz_k8s_validation`, `fuzz_helm_command_builder`, `fuzz_ansible_command_builder`, `fuzz_ansible_validation`
- **Architecture refactoring**:
  - Moved `CommandHistory` to domain layer (was in mcp adapter)
  - Moved `RealSshConnector` to ssh adapter (was in ports layer)
  - Moved protocol contract types (`ToolCallResult`, `PromptMessage`, etc.) to `ports/protocol.rs`
  - Centralized test context creation across all 37 handler files
- **Tool Groups**: 8 → 10 groups, 25 → 44 tools

## [1.7.0] - 2026-02-05

### Added

- **Database Tools** (`database` group): 3 new tools for MySQL/PostgreSQL management
  - `ssh_db_query`: Execute SQL queries with automatic dangerous query blocking
    (DROP DATABASE, DROP TABLE, TRUNCATE, DELETE FROM, GRANT, REVOKE)
  - `ssh_db_dump`: Database dump with optional compression (gzip/bzip2/xz)
  - `ssh_db_restore`: Restore database from dump files
  - `DatabaseCommandBuilder` domain service for safe command construction
  - Password handling via environment variables (MYSQL_PWD/PGPASSWORD)

- **Backup & Restore** (`backup` group): 3 new tools for tar archive management
  - `ssh_backup_create`: Create tar archives with optional compression and exclude patterns
  - `ssh_backup_list`: List archive contents with verbose mode
  - `ssh_backup_restore`: Extract archives with destination and strip_components support

- **SSH Tunnels** (`tunnels` group): 3 new tools for port forwarding
  - `ssh_tunnel_create`: Create local port forwarding tunnels
  - `ssh_tunnel_list`: List active tunnels with metadata
  - `ssh_tunnel_close`: Close tunnels by ID
  - `TunnelManager` domain service for tunnel lifecycle management

- **Directory Operations** (`directory` group):
  - `ssh_ls`: Structured directory listing with recursive, sort, and hidden file support

- **Recursive Directory Transfer**:
  - `ssh_sync`: Upload/download entire directories via SFTP with exclude patterns

- **SSH Config Auto-Discovery**: Parse `~/.ssh/config` to auto-discover hosts
  - Supports Host, HostName, Port, User, IdentityFile, ProxyJump, Include directives
  - Configurable exclude list and custom path
  - Discovered hosts use `AcceptNew` host key verification

- **Sudo Support**: Execute commands with sudo on ssh_exec, ssh_exec_multi, ssh_session_exec
  - Per-host `sudo_password` configuration
  - `sudo` and `sudo_user` parameters on execution tools

- **Tool Groups System**: Enable/disable tool groups to reduce LLM context
  - 8 groups: core, file_transfer, sessions, monitoring, tunnels, directory, database, backup
  - Hot-reload aware (restart required for tool group changes)

- **Docker Distribution**: Multi-stage Dockerfile (~15MB Alpine image)
  - docker-compose.yml with read-only volume mounts
  - Non-root container user

- **Fuzz Testing**: 5 new fuzz targets (21 total)
  - `fuzz_db_command_builder`, `fuzz_db_query_validation`, `fuzz_db_type_parse`
  - `fuzz_ssh_config_parser`, `fuzz_tunnel_manager`

- **Mutation Testing**: New `make mutants-db` target for database/domain module

### Changed

- **Tool Count**: From 15 to 25 tools across 8 groups
- **Test Count**: From 945 to 1113 tests
- **Fuzz Targets**: From 16 to 21 targets

## [1.6.0] - 2026-02-05

### Fixed

- **Hot-Reload for Whitelist/Blacklist/Mode**: Fixed `ConfigWatcher` not detecting
  configuration changes made by editors (vim, nano, VS Code) that use atomic saves
  (write temp file, rename over original):
  - **Root cause**: inotify watches file inodes, not paths. Atomic saves create a new
    inode, causing the watcher to lose track of the file
  - **Watch parent directory**: Now watches the config directory instead of the file
    directly, so rename events are captured
  - **Accept Create events**: In addition to Modify events, the watcher now reacts to
    Create events generated by atomic saves
  - **Debounce (500ms)**: Prevents duplicate reloads when editors generate multiple
    filesystem events per save

### Changed

- **Test Count**: From 929 to 945+ tests (25 new `ConfigWatcher` hot-reload tests)
- **Hot-Reload Test Coverage**: Comprehensive tests for whitelist add/remove/replace,
  blacklist add/remove/override, mode switching (strict/permissive), multiple
  consecutive reloads, debounce, invalid YAML resilience, and both atomic and
  direct write scenarios

## [1.5.0] - 2026-02-01

### Added

- **Claude Agent Pipeline**: TypeScript-based local CI/CD pipeline in `agents/`:
  - 7 orchestrated agents: lint, test, coverage, audit, fuzz, mutant, summary
  - Blocking/non-blocking execution modes
  - AI-powered summary generation (requires `ANTHROPIC_API_KEY`)
  - Configurable via CLI arguments (`--agent`, `-s/--skip`)

- **Mutation Testing Infrastructure**: cargo-mutants configuration in `.cargo/mutants.toml`:
  - Security module achieves ~88% mutation score
  - Makefile targets: `make mutants`, `make mutants-full`
  - Configured to skip logging calls and use nextest

- **Code Coverage**: cargo-tarpaulin integration:
  - LLVM engine for ptrace compatibility
  - Current coverage: ~54% (SSH modules require real server)

- **Documentation Updates**: Enhanced CLAUDE.md with:
  - Agent pipeline documentation
  - Testing tools section (mutation, coverage, fuzz)
  - Known advisories section

### Changed

- Updated fuzz target count from 9 to 16 in documentation

### Security

- Added `.cargo/audit.toml` to ignore RUSTSEC-2023-0071 (Marvin Attack on RSA):
  - Transitive dependency from russh -> rsa crate
  - No upstream fix available
  - Medium severity (5.9), timing attack requires network observation

## [1.4.0] - 2026-02-01

### Added

- **Comprehensive Fuzzing Infrastructure**: 16 fuzz targets covering all security-critical functions:
  - `fuzz_shell_escape`: Shell command escaping (149M+ executions)
  - `fuzz_validate_path`: Path traversal protection (82M+ executions)
  - `fuzz_sanitizer`: Password/secret masking (optimized: 12,800/s)
  - `fuzz_command_validator`: Whitelist/blacklist validation (optimized: 61,400/s)
  - `fuzz_parse_metrics`: System metrics parsing
  - `fuzz_truncate_output`: UTF-8 boundary-safe truncation
  - `fuzz_jsonrpc_parse`: MCP JSON-RPC protocol parsing
  - `fuzz_yaml_config`: Configuration file parsing
  - `fuzz_regex_redos`: ReDoS vulnerability detection
  - `fuzz_transfer_mode`: SFTP transfer mode parsing
  - `fuzz_tool_params`: MCP tool parameter parsing
  - `fuzz_host_config`: Host configuration parsing
  - `fuzz_rate_limiter`: Rate limiting logic
  - `fuzz_char_boundary`: UTF-8 character boundary functions
  - `fuzz_audit_serialize`: Audit event serialization
  - `fuzz_security_config`: Security configuration parsing

- **Corpus Seeds**: 67 seed files across all 16 fuzz targets for guided fuzzing

- **New Fuzzing Exports**: Exposed internal functions for fuzzing via `#[doc(hidden)]`:
  - `floor_char_boundary`, `ceil_char_boundary` from output truncator
  - `RateLimiter`, `CommandValidator`, `AuditEvent`, `CommandResult`
  - `TransferMode`, `SecurityConfig`, `HostConfig`

### Changed

- **Fuzz Harness Optimization**: Used `lazy_static!` to pre-compile regex patterns once:
  - `fuzz_sanitizer`: 4/s → 12,856/s (**3,214x faster**)
  - `fuzz_command_validator`: 39/s → 61,410/s (**1,574x faster**)

### Fixed

- **Fuzz Assertion**: Removed overly strict password masking assertion that caused
  false positives on edge cases like "Aassword=secret" (not a password pattern)

## [1.3.0] - 2026-01-31

### Added

- **Comprehensive Test Suite Expansion**: Added 72 new tests across multiple modules:
  - `mcp/protocol.rs`: JSON-RPC serialization/deserialization tests
  - `mcp/prompts/*.rs`: Tests for system-health, deploy, and security-audit prompts
  - `config/watcher.rs`: Config hot-reload and file watching tests
  - `mcp/tool_handlers/*.rs`: Schema validation, error handling, and description tests

### Fixed

- **JSON-RPC Null ID Handling**: Corrected test expectation for `"id": null` in JSON-RPC
  requests. Per serde_json behavior, `null` is correctly deserialized as `None` for
  `Option<Value>` fields, which aligns with JSON-RPC 2.0 spec (null id = notification).

### Changed

- **Test Count**: From 626 to 698 tests (+72 tests, +11.5% coverage)

## [1.2.0] - 2026-01-31

### Fixed

- **SFTP Division by Zero**: Fixed potential division by zero when calculating
  progress percentage for empty files (0 bytes). Now returns 100% correctly.

- **SFTP Checksum in Resume/Append Mode**: Disabled checksum calculation for
  Resume and Append transfer modes. Previously, the checksum only covered the
  transferred portion, not the complete file, which was misleading. Checksum
  is now only returned for Overwrite and FailIfExists modes where it represents
  the complete file.

- **SSH History JSON Parsing**: Changed from silent fallback to explicit error
  reporting when JSON arguments are malformed. Now consistent with other tool
  handlers that return `McpInvalidRequest` errors.

- **Parallel Sanitization Data Loss**: Fixed a subtle bug in the parallel
  sanitization code path where regex replacements that changed text length
  could cause data loss or duplication at chunk boundaries. The sanitizer now
  falls back to sequential processing when secrets are detected, ensuring
  correct output in all cases.

### Changed

- **Sanitizer Simplification**: Removed unused parallel chunk processing code
  (`create_chunks`, `apply_patterns_to_chunk`, `merge_chunks`) since the
  sanitizer now uses sequential processing when patterns match. Parallel
  detection via `RegexSet` is still used for fast-path rejection.

## [1.1.0-dev] - 2026-01-30

### Added

- **Configurable Sanitizer** with fine-grained control:
  - `security.sanitize.enabled`: Enable/disable sanitization entirely
  - `security.sanitize.disable_builtin`: Disable specific pattern categories
  - `security.sanitize.custom_patterns`: Add custom patterns with custom replacements
  - 17 pattern categories: `github`, `gitlab`, `slack`, `discord`, `openai`, `aws`, `k3s`, `jwt`, `certificates`, `kubeconfig`, `docker`, `database`, `ansible`, `azure`, `gcp`, `hashicorp`, `generic`

- **New Sanitizer APIs**:
  - `Sanitizer::from_config()`: Create from `SanitizeConfig`
  - `Sanitizer::from_config_with_legacy()`: Support legacy `sanitize_patterns` field
  - `Sanitizer::disabled()`: Create a pass-through sanitizer
  - `Sanitizer::is_enabled()`: Check if sanitization is active

- **New Config Types**:
  - `SanitizeConfig`: Advanced sanitizer configuration
  - `CustomSanitizePattern`: Custom pattern with replacement and description

### Changed

- **SFTP Documentation**: Removed artificial 50GB limit mentions - streaming supports unlimited file sizes
- **Pattern Categories**: All ~50 builtin patterns now have a category for filtering
- **Backward Compatibility**: Legacy `sanitize_patterns` field still works alongside new `sanitize` config

### Fixed

- Integration test for default security config now validates new `SanitizeConfig` fields

## [1.0.0] - 2026-01-30

### 🎉 First Stable Release

This release marks the first stable version of MCP SSH Bridge with a completely rewritten, high-performance output sanitizer.

### Added

- **High-Performance Sanitizer** (complete rewrite):
  - **~50 secret patterns** covering: GitHub, GitLab, Slack, OpenAI, AWS, K3s, Kubernetes, Docker, Ansible, databases, and more
  - **5-tier pattern architecture**: Specific patterns first (unique markers), generic patterns last
  - **Aho-Corasick pre-filter**: O(n) keyword detection for fast-path rejection
  - **RegexSet detection**: Single-pass to identify which patterns match
  - **Zero-copy optimization**: `Cow<str>` returns borrowed reference when no secrets found
  - **Parallel processing**: Rayon-based chunked processing for outputs >512KB
  - **New pattern categories**:
    - CI/CD: `ghp_*`, `gho_*`, `glpat-*`, GitLab CI tokens
    - AI APIs: OpenAI (`sk-*`), Anthropic, NVIDIA
    - Messaging: Slack (`xoxb-*`), Discord webhooks
    - Kubernetes: K3s tokens (`K10*`), kubeconfig certificates, JWT service account tokens
    - Docker: Registry auth, compose passwords
    - Ansible: Vault passwords, encrypted content, SSH passwords
    - Cloud: AWS, Azure, GCP, DigitalOcean credentials
    - Certificates: RSA, OpenSSH, EC, PGP private keys

- **New dependency**: `aho-corasick` 1.x for multi-pattern literal matching

### Changed

- `Sanitizer::sanitize()` now returns `Cow<'a, str>` instead of `String` for zero-copy optimization
- Added `Sanitizer::sanitize_to_string()` for backward compatibility
- Added `Sanitizer::pattern_count()` method
- Patterns are now ordered by specificity (specific markers like `[GITHUB_PAT_REDACTED]` before generic `[REDACTED]`)

### Performance

| Scenario | Before (v0.9) | After (v1.0) |
|----------|---------------|--------------|
| No secrets detected | O(n × 7 patterns) | **Zero-copy** (borrowed) |
| With secrets (<512KB) | O(n × 7) | O(n × matched patterns only) |
| Large output (>512KB) | Sequential | **Parallel (Rayon chunks)** |

## [0.9.0] - 2026-01-29

### Added

- **New MCP Tool**:
  - `ssh_metrics_multi`: Collect system metrics from multiple hosts in parallel
    - Uses rayon for parallel parsing of results
    - Same metrics as `ssh_metrics`: cpu, memory, disk, network, load
    - Supports `fail_fast` option to stop on first failure
    - Returns aggregated results with per-host success/failure status

### Changed

- **Dependencies**:
  - Added `rayon` 1.10 for data parallelism in multi-host metrics parsing
  - Updated `clap` to 4.5.56

- **Documentation Updates**:
  - Updated tool count from 13 to 14 tools
  - Added `ssh_metrics_multi` documentation to README

## [0.8.0] - 2026-01-29

### Added

- **New MCP Tool**:
  - `ssh_health`: Diagnostic tool providing internal state information (connection pool stats, active sessions, command history, configuration summary)

- **Code Quality Improvements**:
  - Added `#[must_use]` attributes to important functions returning values that should be used
  - Added `# Errors` documentation sections to all public functions returning `Result`
  - Made appropriate functions `const fn` for compile-time evaluation
  - Used `mul_add` for floating-point multiply-add operations (rate limiter)

### Changed

- **Documentation Updates**:
  - Updated feature flags documentation (removed deprecated `audit`, added `mimalloc`)
  - Updated tool count from 12 to 13 tools
  - Added `ssh_health` documentation to tool handlers README
  - Added hot-reload documentation to security module README

### Fixed

- **Config Watcher Panic Risk**: Replaced `.expect()` with proper error handling when creating tokio runtime for config reload
- **Clippy Pedantic/Nursery Compliance**: Fixed all warnings from `clippy::pedantic` and `clippy::nursery` lints:
  - Replaced `match` with `map_or`/`map_or_else` idioms
  - Fixed `future_not_send` warnings by adding `+ Send` to callback types
  - Added `#[allow]` attributes for `significant_drop_tightening` where appropriate
  - Fixed `option_if_let_else` warnings in test code

## [0.7.0] - 2026-01-28

### Added

- **New MCP Tools**:
  - `ssh_tail`: Read last N lines of remote files with optional grep filtering
  - `ssh_metrics`: Collect system metrics (CPU, memory, disk, network, load) as structured JSON
  - `ssh_exec_multi`: Execute commands in parallel across multiple hosts with fail-fast option

- **Persistent Shell Sessions**:
  - `ssh_session_create`: Create persistent interactive shell with cwd/env state
  - `ssh_session_exec`: Execute commands in existing session (maintains state)
  - `ssh_session_list`: List active sessions with metadata (age, idle time)
  - `ssh_session_close`: Close and cleanup sessions
  - Configurable max sessions, idle timeout, and max age
  - Automatic zombie session cleanup on channel failure

- **MCP Resources**:
  - Resource registry with URI-based resolution
  - `hosts://list` and `hosts://{name}/config`: Host configuration resources
  - `security://policy` and `security://blacklist`: Security policy resources

### Fixed

- **Session Zombie Cleanup**: Dead sessions are now removed from the session
  manager when the shell channel fails (exit, crash, or timeout)
- **Empty Command Validation**: Empty or whitespace-only commands are now
  rejected with `CommandDenied` error instead of being sent to the remote host
- **Blacklist Pattern Improvement**: `rm` blacklist pattern now catches all
  dangerous variants (`rm -r`, `rm -fr`, `rm --recursive`, `rm --force`)
  instead of only `rm -rf`

## [0.6.0] - 2026-01-27

### Added

- **Smart Output Truncation**: Head+tail truncation for large command outputs
  - New `output_truncator` module in domain layer (`src/domain/output_truncator.rs`)
  - Keeps 20% from start (context) + 80% from end (results), cuts at line boundaries
  - Default limit: 20,000 characters (configurable via `max_output_chars`)
  - `max_output` parameter on `ssh_exec` tool (0 = disabled)
  - Truncation message: `[truncated: X lines total, Y lines omitted, A → B chars]`

## [0.5.0] - 2026-01-27

### Fixed

- **SFTP Jump Host Support**: Upload and download handlers now correctly route
  through bastion/proxy hosts when `proxy_jump` is configured
  - Extracted `connect_with_jump()` utility in `utils.rs`
  - Both `ssh_upload` and `ssh_download` use the same jump host resolution as `ssh_exec`

## [0.4.0] - 2026-01-27

### Changed

- **Build Optimizations**: Release profile tuned for smaller/faster binaries
  - `panic = "abort"`, LTO, single codegen unit
  - mimalloc allocator for better memory performance
  - Optimized tokio feature flags

## [0.3.0] - 2026-01-26

### Added

- Complete documentation for v0.2.0 features:
  - Updated CHANGELOG, README, and module READMEs
  - Documented RateLimiter (Token Bucket algorithm)
  - Documented async AuditLogger with AuditWriterTask
  - Documented ConfigWatcher for hot-reload
  - Documented concurrent MCP request handling architecture

### Fixed

- v0.2.0 release was incomplete (missing documentation commit)

## [0.2.0] - 2026-01-26

### Added

- **Async Audit Logging**: Non-blocking audit writes using tokio mpsc channels
  - Background file writing with `spawn_blocking` to avoid blocking async runtime
  - `AuditWriterTask` for dedicated audit file writer
  - Tracing logs remain synchronous for fast structured logging

- **Per-Host Rate Limiting**: Token Bucket algorithm implementation
  - Configurable via `limits.rate_limit_per_second` (0 = disabled)
  - Independent rate limits per host
  - Protects against accidental command flooding

- **Hot-Reload Infrastructure**: Configuration file watching
  - `ConfigWatcher` using notify crate (v8.2) for file change detection
  - `Arc<RwLock<Config>>` for thread-safe config updates
  - Ready for future server integration

- **Concurrent Request Handling**: MCP server processes requests in parallel
  - Worker pool limited by `max_concurrent_commands`
  - Semaphore-based concurrency control
  - Single writer task for stdout serialization

### Changed

- `AuditLogger::new()` now returns `(AuditLogger, Option<AuditWriterTask>)` tuple
- `McpServer::new()` now returns `(McpServer, Option<AuditWriterTask>)` tuple
- `McpServer::run()` now takes `Arc<Self>` and `audit_task` parameter
- `McpServer.initialized` is now `AtomicBool` for thread-safe access

## [0.1.0] - 2025-01-25

### Added

- Initial release
- MCP server mode (JSON-RPC over stdio) for Claude Code integration
- CLI mode with subcommands:
  - `exec` - Execute remote commands
  - `status` - Show configured hosts
  - `history` - View command history
  - `upload` - Upload files via SSH
  - `download` - Download files via SSH
- Security features:
  - Command whitelist/blacklist validation
  - Output sanitization (password/secret masking)
  - Audit logging
- SSH connection pooling with retry logic
- Multiple authentication methods: SSH key, agent, password
- Host key verification modes (strict/accept-new/off)
- Hexagonal architecture (ports & adapters)
- Extensible tool handler registry (Open/Closed principle)

[Unreleased]: https://github.com/muchiny/bridge-mcp/compare/v9.0.1...HEAD
[9.0.1]: https://github.com/muchiny/bridge-mcp/compare/v9.0.0...v9.0.1
[9.0.0]: https://github.com/muchiny/bridge-mcp/compare/v8.0.0...v9.0.0
[8.0.0]: https://github.com/muchiny/bridge-mcp/compare/v7.0.0...v8.0.0
[7.0.0]: https://github.com/muchiny/bridge-mcp/compare/v6.0.0...v7.0.0
[6.0.0]: https://github.com/muchiny/bridge-mcp/compare/v5.0.1...v6.0.0
[5.0.1]: https://github.com/muchiny/bridge-mcp/compare/v5.0.0...v5.0.1
[5.0.0]: https://github.com/muchiny/bridge-mcp/compare/v4.1.0...v5.0.0
[4.1.0]: https://github.com/muchiny/bridge-mcp/compare/v4.0.2...v4.1.0
[4.0.2]: https://github.com/muchiny/bridge-mcp/compare/v4.0.1...v4.0.2
[4.0.1]: https://github.com/muchiny/bridge-mcp/compare/v4.0.0...v4.0.1
[4.0.0]: https://github.com/muchiny/bridge-mcp/compare/v3.0.0...v4.0.0
[3.0.0]: https://github.com/muchiny/bridge-mcp/compare/v1.20.0...v3.0.0
[1.20.0]: https://github.com/muchiny/bridge-mcp/compare/v1.19.0...v1.20.0
[1.19.0]: https://github.com/muchiny/bridge-mcp/compare/v1.18.0...v1.19.0
[1.18.0]: https://github.com/muchiny/bridge-mcp/compare/v1.17.0...v1.18.0
[1.17.0]: https://github.com/muchiny/bridge-mcp/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/muchiny/bridge-mcp/compare/v1.15.1...v1.16.0
[1.15.0]: https://github.com/muchiny/bridge-mcp/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/muchiny/bridge-mcp/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/muchiny/bridge-mcp/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/muchiny/bridge-mcp/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/muchiny/bridge-mcp/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/muchiny/bridge-mcp/compare/v1.9.1...v1.10.0
[1.9.1]: https://github.com/muchiny/bridge-mcp/compare/v1.9.0...v1.9.1
[1.1.0]: https://github.com/muchiny/bridge-mcp/compare/v1.0.0...v1.1.0
[2.0.1]: https://github.com/muchiny/bridge-mcp/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/muchiny/bridge-mcp/compare/v1.9.0...v2.0.0
[1.9.0]: https://github.com/muchiny/bridge-mcp/compare/v1.8.3...v1.9.0
[1.8.3]: https://github.com/muchiny/bridge-mcp/compare/v1.8.2...v1.8.3
[1.8.2]: https://github.com/muchiny/bridge-mcp/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/muchiny/bridge-mcp/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/muchiny/bridge-mcp/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/muchiny/bridge-mcp/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/muchiny/bridge-mcp/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/muchiny/bridge-mcp/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/muchiny/bridge-mcp/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/muchiny/bridge-mcp/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/muchiny/bridge-mcp/compare/v1.1.0-dev...v1.2.0
[1.1.0-dev]: https://github.com/muchiny/bridge-mcp/compare/v1.0.0...v1.1.0-dev
[1.0.0]: https://github.com/muchiny/bridge-mcp/compare/v0.9.0...v1.0.0
[0.9.0]: https://github.com/muchiny/bridge-mcp/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/muchiny/bridge-mcp/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/muchiny/bridge-mcp/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/muchiny/bridge-mcp/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/muchiny/bridge-mcp/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/muchiny/bridge-mcp/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/muchiny/bridge-mcp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/muchiny/bridge-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/muchiny/bridge-mcp/releases/tag/v0.1.0
