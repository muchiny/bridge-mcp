# Integration tests

Tests that go through the public API of the `bridge_mcp` library or run the
`bridge-mcp` binary. Unit tests live next to the code they test, in the
`#[cfg(test)] mod tests` of each module under `src/`.

## Where a test belongs

| What is tested | Where |
|---|---|
| What reaches a handler from the wire, and how an answer is written | `src/mcp/server/sdk.rs`, on a real connection (`Wire`) |
| What an application handler computes | `src/mcp/server.rs`, calling the handler |
| One tool handler | its own file under `src/mcp/tool_handlers/` (eight standard tests, see `.claude/rules/testing.md`) |
| The HTTP transport as a router | `src/mcp/transport/http.rs` (`tower::ServiceExt::oneshot`) |
| Several modules through the public API, or a real process | this directory |
| Conformance to the MCP revision | the official suite, `make conformance` |
| A parser or a builder on arbitrary input | `fuzz/fuzz_targets/` |

## Running

```bash
make test                          # everything: nextest, all targets, all features, then doctests
cargo test --test security_audit   # one file of this directory
cargo test --lib <name>            # one unit test, without building the integration binaries
```

`make test` is what `make ci` runs. On a machine with little memory prefer the
two narrow forms: each file of this directory is its own test binary.

Six files need a feature: `http_audit_trail.rs`, `http_middleware.rs` and
`oauth_keys_loaded.rs` need `http`; `filter_child.rs`, `reduction_filters.rs`
and `reduction_yaml.rs` need `jq` and `cli`, because a filter runs in the
`bridge-mcp` executable cargo builds for them. `make test` builds with
`--all-features`; alone, add `--features http` or `--features jq,cli`.

## What is here

### Layering and metadata guards

| File | What it holds to |
|---|---|
| `architecture_rules.rs` | The layering the build enforces: the domain and the ports import no adapter; the SDK is driven by `server/sdk.rs` and `transport/http.rs` only, and its model of the protocol is named by a closed list of files; a file of `src/kernel` names nothing but the standard library and holds a proof; the jq engine is named by `src/domain/jq_filter.rs` and called by the filter process alone, which imports no adapter |
| `annotation_audit.rs` | Tool annotations and groups: a tool cannot silently lose its `destructive` or `read_only` hint |
| `discovery_metadata.rs` | The discovery metadata published in the repository matches the code |
| `tool_filtering.rs` | Enabling and disabling tool groups filters the registry |
| `vendor_verify.rs` | `scripts/vendor_verify.py` tells a vendored tree that is the one `Cargo.lock` names from one that is not. Needs `python3` 3.11 or later |
| `threat_model_paths.rs` | `docs/threat-model.md` points at code that exists: every file, item and test it names; a row called mitigated names a control and a test; every partial or open row is listed under What remains |

### Configuration

| File | What it holds to |
|---|---|
| `config_validation.rs` | Validation of a loaded configuration |
| `deny_unknown_fields.rs` | A configuration with an unknown key is refused, at every level |
| `destructive_default.rs` | The confirmation of destructive tools is on by default |
| `ssh_config_discovery_default.rs` | Reading `~/.ssh/config` is opt-in |
| `sudo_password_zeroizing.rs` | `sudo_password` is held in a zeroizing type that does not print |
| `saphyr_budget.rs` | YAML is parsed under a budget |

### Security

| File | What it holds to |
|---|---|
| `security_audit.rs` | Injection, traversal and validation cases against the command builders and the validator |
| `security_audit_redaction.rs` | No secret reaches the audit log |
| `security_history_redaction.rs` | No secret reaches the command history |
| `sanitizer_structure.rs` | Redaction keeps the structure of the output it redacts |
| `session_reaper_audit.rs` | A reaped session writes the audit line that says why |
| `audit_2026_05_09_proptests.rs` | Property tests kept from the audit of 2026-05-09 |

### Protocol and transports

| File | What it holds to |
|---|---|
| `mcp_protocol.rs` | The protocol types the application handlers speak |
| `mcp_conformance.rs` | Shapes the revision requires of results and errors |
| `multisession_isolation.rs` | What a request declares does not leak to another request or session |
| `per_session_state.rs` | State that is per connection stays per connection |
| `stdio_transport_e2e.rs` | The stdio accept loop and its shutdown; the log cap of the real process |
| `daemon_integration.rs` | The daemon over its Unix socket: start, status, a request, stop |
| `http_middleware.rs`, `http_audit_trail.rs`, `oauth_keys_loaded.rs` | The HTTP transport: middleware order, audit trail, OAuth keys loaded at boot |
| `cli_exit_code.rs` | The exit code of the real binary |

The isolation of a connection on the wire (a cancellation reaches only the
connection it arrives on, a response from a client answers nothing) is tested
in `src/mcp/server/sdk.rs`.

### SSH and SFTP without a host

| File | What it holds to |
|---|---|
| `ssh_mock_server.rs` | The in-process SSH server the two files below connect to |
| `ssh_client_mock.rs` | `SshClient` against that server |
| `sftp_mock.rs` | `SftpClient` against the in-process SFTP server |
| `ssh_preferred_algos.rs` | The client pins its algorithms and rekey limits |
| `network_simulation.rs` | Fault injection: latency, resets, partial reads |

### Pipeline, builders and reduction

| File | What it holds to |
|---|---|
| `integration.rs` | Configuration, validation, sanitizing and history together |
| `e2e_mock.rs` | The whole tool pipeline with a mock executor |
| `error_propagation.rs` | An error keeps its kind from the executor to the answer |
| `output_cache_integration.rs` | The output cache and its pagination |
| `reduction_yaml.rs` | A YAML document is reduced as YAML |
| `reduction_filters.rs` | A `jq_filter` or `yq_filter` selects from a tool's output, and `limit` caps its results |
| `filter_child.rs` | A hostile filter (never ending, memory, recursion, an engine panic, an endless output) is stopped by its process, which holds its limits, reads nothing of the bridge and ends with its call; a recursion past a default thread stack runs, and the exit code of the child says what it could not do |
| `builder_syntax.rs` | Every command builder produces valid Bash |
| `pwsh_parse_oracle.rs` | PowerShell quoting, parsed by the real parser; skipped when `pwsh` is not on `PATH` |
| `snapshot_commands.rs` | Snapshots of built commands (`tests/snapshots/`, reviewed with `cargo insta review`) |
| `proptest_commands.rs`, `proptest_invariants.rs` | Properties of the builders, of the configuration round trip and of truncation |
| `replay_tests.rs` | Recorded sessions replayed deterministically (`tests/fixtures/*.json`) |
| `stress_tests.rs` | Validation, sanitizing, pool and sessions under concurrency |

## Suites that need something outside

Every test of these files is `#[ignore]`: `make test` does not run them.

| File | Needs | Run |
|---|---|---|
| `e2e_docker.rs` | Docker (an OpenSSH server from `docker-compose.test.yml`, port 2222) | `make e2e-docker` |
| `ssh_integration.rs` | An SSH host described in `tests/ssh_test_config.yaml` | `cargo test --test ssh_integration -- --ignored` |
| `sftp_integration.rs` | The same host, with SFTP | `cargo test --test sftp_integration -- --ignored` |
| `e2e_raspberry.rs` | The same file pointing at a Raspberry Pi | `cargo test --test e2e_raspberry -- --ignored --test-threads=1` |

`tests/ssh_test_config.yaml` is not committed; copy
`tests/ssh_test_config.example.yaml`. The Raspberry Pi suite writes under
`/tmp/bridge-mcp-tests/` on the host and removes what it wrote.

## Conformance suite

`make conformance` runs the official `@modelcontextprotocol/conformance` suite
against the real `bridge-mcp serve-http`. It is not part of `make test`: it
needs Node and the npm registry.

| File | Role |
|---|---|
| `conformance-suite/` | `package.json` and `package-lock.json` pinning the suite and its dependency tree |
| `conformance-config.yaml` | The configuration the server under test loads; its single host is unreachable |
| `conformance-baseline.yml` | The failures the suite is expected to report, each with its reason and a link |

A failure that is not in the baseline fails the run, and so does a listed one
that passes.

## Fixtures

| Path | Used by |
|---|---|
| `fixtures/*.json` | `replay_tests.rs` |
| `fixtures/docker-sshd/` | the image of `e2e_docker.rs` |
| `fixtures/oauth/` | `oauth_keys_loaded.rs` |
| `fixtures/reduction/` | `reduction_yaml.rs` |
| `fixtures/sanitizer/` | `sanitizer_structure.rs` |
| `snapshots/` | `snapshot_commands.rs` |

## Coverage and mutation

```bash
make coverage          # cargo-llvm-cov on the library, HTML under coverage/
make coverage-check    # the same, failing under COVERAGE_MIN (93 % of lines)
make mutants-file FILE=src/path/to/file.rs
```

Mutation testing runs through the Makefile targets only: they carry the
settings that keep it within the memory of a small machine.
