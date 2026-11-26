//! Tool Handler Port
//!
//! This module defines the trait for MCP tool handlers,
//! enabling a plugin-like architecture where each tool
//! can be implemented independently.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::RwLock;

use super::protocol::ToolCallResult;
use crate::config::Config;
use crate::domain::CommandHistory;
use crate::domain::{ExecuteCommandUseCase, OutputCache, TunnelManager};
use crate::error::Result;
use crate::security::{AuditLogger, CommandValidator, RateLimiter, Sanitizer};
use crate::ssh::SessionManager;

use super::executor_router::ExecutorRouter;

/// Lexically normalize a POSIX-style absolute path: collapse `.`, `..`,
/// and repeated `/` without touching the filesystem. Output stays
/// absolute (leading `/`). Used by `validate_root_scope` so a path
/// `/root/../etc/passwd` resolves to `/etc/passwd` before the prefix
/// check rather than after.
fn normalize_path_lexical(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {} // empty (leading/trailing/double slash) or current
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

/// Schema definition for a tool
#[derive(Debug, Clone)]
pub struct ToolSchema {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: &'static str,
}

/// Server-to-client requests an execution asked for but did not send.
///
/// MRTR inverts the direction: a server that needs something from the client
/// returns an `InputRequiredResult` instead of sending a request. A tool
/// handler is in the middle of `execute` and cannot return one, so it records
/// here and the dispatcher lifts the recording into the result.
///
/// Keys are `sample_0`, `sample_1`, … by call order rather than derived from
/// the content. *"`inputRequests` keys are server assigned identifiers and MUST
/// be unique within the scope of the request"*, and a content-derived key would
/// not survive the round trip — the answer comes back against the key issued on
/// the way out.
#[derive(Clone, Default)]
pub struct MrtrSlot {
    pending: Arc<std::sync::Mutex<serde_json::Map<String, Value>>>,
}

impl std::fmt::Debug for MrtrSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MrtrSlot")
            .field("pending", &self.len())
            .finish()
    }
}

impl MrtrSlot {
    /// Prefix of the keys this slot assigns.
    pub const SAMPLE_KEY_PREFIX: &'static str = "sample_";

    /// Record one server-to-client request, returning the key assigned to it.
    ///
    /// A poisoned lock is treated as "record nothing": the only cost is a
    /// missing summary, and panicking on the request path to preserve an
    /// optional enrichment would be the wrong trade.
    pub fn record(&self, request: Value) {
        if let Ok(mut pending) = self.pending.lock() {
            let key = format!("{}{}", Self::SAMPLE_KEY_PREFIX, pending.len());
            pending.insert(key, request);
        }
    }

    /// How many requests were recorded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.lock().map_or_default(|p| p.len())
    }

    /// Whether nothing was recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Take the recorded requests, leaving the slot empty.
    #[must_use]
    pub fn take(&self) -> serde_json::Map<String, Value> {
        self.pending
            .lock()
            .map_or_default(|mut p| std::mem::take(&mut *p))
    }
}

/// Context provided to tool handlers during execution
///
/// This struct contains all the dependencies that tools might need
/// to execute their operations.
pub struct ToolContext {
    pub config: Arc<Config>,
    pub validator: Arc<CommandValidator>,
    pub sanitizer: Arc<Sanitizer>,
    pub audit_logger: Arc<AuditLogger>,
    pub history: Arc<CommandHistory>,
    pub connection_pool: Arc<ExecutorRouter>,
    pub execute_use_case: Arc<ExecuteCommandUseCase>,
    pub rate_limiter: Arc<RateLimiter>,
    pub session_manager: Arc<SessionManager>,
    pub tunnel_manager: Arc<TunnelManager>,
    pub output_cache: Option<Arc<OutputCache>>,
    /// Runtime override for `max_output_chars`, shared with `McpServer`.
    /// Written by `ssh_config_set` or auto-detected from MCP client info.
    pub runtime_max_output_chars: Option<Arc<RwLock<Option<usize>>>>,
    /// Multi Round-Trip Requests recorded during this execution.
    ///
    /// Written by [`Self::request_summary`], read by `handle_tools_call` after
    /// the handler returns. Shared by `Arc` so a `ToolContext` cloned into a
    /// sub-task still records into the same slot.
    pub mrtr: MrtrSlot,
    /// Client-declared workspace roots for path scoping.
    pub roots: Vec<crate::mcp::protocol::RootEntry>,
    /// Optional session recorder for compliance auditing.
    pub session_recorder: Option<Arc<crate::security::SessionRecorder>>,
    /// Optional metrics collector for token consumption analytics.
    pub metrics: Option<Arc<crate::metrics::Metrics>>,
    /// Cancellation token for the in-flight MCP request.
    ///
    /// When `Some`, long-running handlers (SSH exec, helm upgrade, ansible
    /// playbook...) should race the underlying work against
    /// `token.cancelled()` in a `tokio::select!` so that
    /// `notifications/cancelled` from the MCP client can interrupt them.
    ///
    /// `None` disables cancellation — the default for test contexts and any
    /// handler invoked outside an MCP request lifecycle.
    pub cancel_token: Option<tokio_util::sync::CancellationToken>,
    /// Channel of the notifications this call sends its client (progress,
    /// logs). It carries nothing but notifications: what a tool needs FROM
    /// its client (a confirmation, a summary) is returned in the result of
    /// the call, never sent. It is `None` in test contexts and for handlers
    /// invoked outside a live MCP request.
    ///
    /// This replaces the legacy `McpServer::notification_tx` global slot
    /// with a per-session sender so that multi-session transports (the
    /// daemon Unix socket) route notifications back to the originating
    /// connection instead of racing against a shared last-writer-wins
    /// slot.
    pub notification_tx: Option<crate::mcp::notifications::Outbox>,
    /// Client-provided progress token for `notifications/progress`.
    ///
    /// Present when the MCP client passed a `_meta.progressToken` on the
    /// request. Handlers obtain a [`ProgressReporter`](crate::mcp::progress::ProgressReporter) via
    /// [`ToolContext::progress_reporter`] which couples this token with
    /// the per-session [`Self::notification_tx`]; long-running handlers
    /// (`ssh_exec_multi`, `ssh_metrics_multi`, `ssh_diagnose`, runbook
    /// engines, ansible runners…) should report incremental progress
    /// through that helper so the client UI can render real-time
    /// completion instead of a single black-box wait.
    ///
    /// `None` when the client did not request progress reporting. The
    /// value is as the client sent it: what is neither a string nor an
    /// integer gets no reporter.
    pub progress_token: Option<serde_json::Value>,
    /// Snapshot of `MCPServer::client_supports_elicitation` taken at the
    /// time the request was dispatched. When `false`, the
    /// The sampling helper short-circuits without sending a
    /// request — saves a network round-trip for clients that do not
    /// advertise the elicitation capability.
    pub client_supports_elicitation: bool,
    /// Snapshot of `MCPServer::client_supports_sampling` taken at the
    /// time the request was dispatched. When `false`, the
    /// [`Self::request_summary`] helper short-circuits without sending a
    /// `sampling/createMessage` request — handlers can still proceed
    /// with the raw output, just without the LLM-side summary.
    pub client_supports_sampling: bool,
    /// Per-session MCP logger for `notifications/message`.
    ///
    /// Handlers that want to surface step-level events to the client
    /// (`ssh_runbook_execute` per-step, `ssh_ansible_playbook` per-task,
    /// `ssh_security_audit` per-CVE…) can use this to emit structured
    /// log entries. The level is filtered server-side via the shared
    /// `log_level` atomic so messages below the client's chosen
    /// threshold are dropped without any wire traffic.
    ///
    /// `None` in test contexts and when the session has no notification
    /// channel attached. Callers should fall back to `tracing::*` for
    /// local diagnostics in that case.
    pub mcp_logger: Option<Arc<crate::mcp::logger::McpLogger>>,
}

impl ToolContext {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        config: Arc<Config>,
        validator: Arc<CommandValidator>,
        sanitizer: Arc<Sanitizer>,
        audit_logger: Arc<AuditLogger>,
        history: Arc<CommandHistory>,
        connection_pool: Arc<ExecutorRouter>,
        execute_use_case: Arc<ExecuteCommandUseCase>,
        rate_limiter: Arc<RateLimiter>,
        session_manager: Arc<SessionManager>,
    ) -> Self {
        Self {
            mrtr: MrtrSlot::default(),
            config,
            validator,
            sanitizer,
            audit_logger,
            history,
            connection_pool,
            execute_use_case,
            rate_limiter,
            session_manager,
            tunnel_manager: Arc::new(TunnelManager::new(20)),
            output_cache: None,
            runtime_max_output_chars: None,
            roots: Vec::new(),
            session_recorder: None,
            metrics: None,
            cancel_token: None,
            notification_tx: None,
            progress_token: None,
            client_supports_elicitation: false,
            client_supports_sampling: false,
            mcp_logger: None,
        }
    }

    /// Build a [`ProgressReporter`](crate::mcp::progress::ProgressReporter) for the current request, or `None`
    /// when the client did not provide a `progressToken`, provided one
    /// that is neither a string nor an integer
    /// ([`progress_token`](crate::mcp::notifications::progress_token)), or
    /// the request has no notification channel attached. `total` is the number of
    /// expected steps and enables percentage display on the client side
    /// — pass `None` for indeterminate progress.
    ///
    /// Designed to be called once at the top of long-running handlers:
    ///
    /// ```ignore
    /// let progress = ctx.progress_reporter(Some(args.hosts.len() as u64));
    /// for (i, host) in args.hosts.iter().enumerate() {
    ///     run_step(host).await?;
    ///     if let Some(p) = progress.as_ref() {
    ///         p.report((i + 1) as u64, Some(&format!("{host} done")));
    ///     }
    /// }
    /// ```
    #[must_use]
    pub fn progress_reporter(
        &self,
        total: Option<u64>,
    ) -> Option<crate::mcp::progress::ProgressReporter> {
        let tx = self.notification_tx.clone()?;
        let token = crate::mcp::notifications::progress_token(self.progress_token.as_ref()?)?;
        Some(crate::mcp::progress::ProgressReporter::new(
            token, tx, total,
        ))
    }

    /// Ask the client's LLM to summarize `content`, through Multi Round-Trip
    /// Requests.
    ///
    /// RECORDS the request and returns. It does not send anything and it does
    /// not return the summary: 2026-07-28 removed the server-initiated
    /// `sampling/createMessage` this used to block on — *"Servers MUST send
    /// server-to-client requests ... using the MRTR pattern. The previous
    /// pattern of server-initiated requests is no longer supported."*
    ///
    /// What happens to the recorded request: the handler finishes normally and
    /// returns its result WITHOUT a summary; `handle_tools_call` then sees the
    /// recording, seals that finished result inside the `requestState`, and
    /// answers `input_required` carrying this `sampling/createMessage`. When
    /// the client retries with the model's reply, the server unseals the result
    /// and appends the summary to it.
    ///
    /// # Why the result is carried rather than the call replayed
    ///
    /// The obvious MRTR shape — answer `input_required`, then re-run the tool
    /// on the retry — is wrong here in a way that is easy to miss. The summary
    /// would describe the FIRST run's output while the client is shown the
    /// SECOND run's, and every caller of this method is a diagnostic that
    /// changes between runs: process tables, journal tails, uptime, scan
    /// timestamps. A summary of data the user is not looking at is worse than
    /// no summary.
    ///
    /// So the finished result travels in the state instead, and the remote
    /// command runs exactly once. The state is signed, not encrypted — which is
    /// fine, because its payload is a result this same client is about to be
    /// handed anyway.
    ///
    /// Nothing is recorded when the client did not declare `sampling`: the
    /// server MUST NOT put a request in `inputRequests` for a capability the
    /// client has not declared, and a client that cannot answer would be asked
    /// forever.
    pub fn request_summary(&self, prompt: &str, content: &str, max_tokens: u32) {
        if !self.client_supports_sampling {
            return;
        }
        self.mrtr.record(crate::mcp::protocol::sampling_request(
            prompt, content, max_tokens,
        ));
    }

    /// Check if a path is within the declared client roots.
    /// Returns Ok if no roots are declared (backward compatible) or if the
    /// lexically-normalized path is a descendant of a declared root.
    pub fn validate_root_scope(&self, path: &str) -> Result<()> {
        if self.roots.is_empty() {
            return Ok(());
        }
        let normalized = normalize_path_lexical(path);

        for root in &self.roots {
            let raw = root.uri.strip_prefix("file://").unwrap_or(&root.uri);
            let root_norm = normalize_path_lexical(raw);
            if root_norm == "/"
                || normalized == root_norm
                || normalized.starts_with(&format!("{root_norm}/"))
            {
                return Ok(());
            }
        }
        Err(crate::error::BridgeError::McpInvalidRequest(format!(
            "Path '{path}' is outside declared workspace roots"
        )))
    }
}

/// Trait for tool handlers
///
/// Each tool in the MCP server implements this trait, providing
/// a consistent interface for tool registration and execution.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not implement `ToolHandler`",
    label = "this type cannot be used as an MCP tool handler",
    note = "see src/mcp/tool_handlers/README.md for the handler pattern"
)]
#[async_trait]
pub trait ToolHandler: Send + Sync {
    /// Get the tool's name (used for routing)
    fn name(&self) -> &'static str;

    /// Get the tool's description
    fn description(&self) -> &'static str;

    /// Get the tool's input schema as a JSON string
    fn schema(&self) -> ToolSchema;

    /// Execute the tool with the given arguments
    ///
    /// # Arguments
    /// * `args` - The tool arguments as a JSON value
    /// * `ctx` - The execution context with dependencies
    ///
    /// # Returns
    /// The tool result, either success or error
    async fn execute(&self, args: Option<Value>, ctx: &ToolContext) -> Result<ToolCallResult>;

    /// Declares the expected output format of this tool.
    ///
    /// Used by the registry to inject the appropriate data-reduction params
    /// (`jq_filter` for JSON, `columns` for tabular, both for auto)
    /// and by `StandardToolHandler` to apply the correct reduction pipeline.
    ///
    /// Custom handlers return `RawText` (default) — no params advertised.
    ///
    /// `RawText` is `#[default]` on `OutputKind`, so any cargo-mutants
    /// rewrite to `Default::default()` is behaviorally identical
    /// (equivalent mutant) — filtered via `exclude_re` in
    /// `.cargo/mutants.toml`.
    fn output_kind(&self) -> crate::domain::output_kind::OutputKind {
        crate::domain::output_kind::OutputKind::RawText
    }

    /// Declares the JSON Schema for this tool's `structuredContent`
    /// return value (MCP 2025-06-18+, JSON Schema 2020-12).
    ///
    /// Returning `Some(schema)` advertises the schema in `tools/list`
    /// under `outputSchema`; clients can then validate or strongly type
    /// the `structuredContent` a tool returns. The schema SHOULD include
    /// `"$schema": "https://json-schema.org/draft/2020-12/schema"`.
    ///
    /// Default `None` — the tool emits no typed output contract.
    fn output_schema(&self) -> Option<Value> {
        None
    }

    /// Whether this tool accepts `sudo` / `sudo_user`.
    ///
    /// Used by the registry to advertise the elevation params, so a client can
    /// see them in `tools/list` rather than discovering by trial that a
    /// specialised tool cannot reach root-owned state.
    ///
    /// Custom handlers opt out by default: they run their own pipeline and
    /// would have to apply the elevation themselves.
    fn supports_elevation(&self) -> bool {
        false
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub mod mock {
    use super::*;
    use crate::config::{
        AuditConfig, AuthConfig, Config, HostConfig, HostKeyVerification, HttpTransportConfig,
        LimitsConfig, OsType, SecurityConfig, SessionConfig, SshConfigDiscovery, ToolGroupsConfig,
    };
    use crate::domain::history::HistoryConfig;
    use crate::ports::ExecutorRouter;
    use crate::security::{AuditLogger, CommandValidator, RateLimiter, Sanitizer};
    use crate::ssh::SessionManager;
    use std::collections::HashMap;

    /// Create a minimal test context with no hosts configured
    #[must_use]
    pub fn create_test_context() -> ToolContext {
        create_test_context_with_config(Config {
            hosts: HashMap::new(),
            security: SecurityConfig::default(),
            limits: LimitsConfig::default(),
            // Test fixture: AuditConfig::default() carries the REAL path
            // (~/.local/share/bridge-mcp/audit.log).
            audit: AuditConfig {
                enabled: false,
                ..AuditConfig::default()
            },
            sessions: SessionConfig::default(),
            tool_groups: ToolGroupsConfig::default(),
            ssh_config: SshConfigDiscovery::default(),
            http: HttpTransportConfig::default(),
            rbac: crate::security::rbac::RbacConfig::default(),
            awx: None,
        })
    }

    /// Create a test context with a single host "server1" at 192.168.1.100
    #[must_use]
    pub fn create_test_context_with_host() -> ToolContext {
        let mut hosts = HashMap::new();
        hosts.insert(
            "server1".to_string(),
            HostConfig {
                hostname: "192.168.1.100".to_string(),
                port: 22,
                user: "admin".to_string(),
                auth: AuthConfig::Key {
                    path: "~/.ssh/id_rsa".to_string(),
                    passphrase: None,
                },
                description: None,
                host_key_verification: HostKeyVerification::default(),
                proxy_jump: None,
                socks_proxy: None,
                sudo_password: None,
                tags: Vec::new(),
                os_type: OsType::Linux,
                shell: None,
                retry: None,
                protocol: crate::config::Protocol::default(),
                #[cfg(feature = "winrm")]
                winrm_use_tls: None,
                #[cfg(feature = "winrm")]
                winrm_accept_invalid_certs: None,
                #[cfg(feature = "winrm")]
                winrm_operation_timeout_secs: None,
                #[cfg(feature = "winrm")]
                winrm_max_envelope_size: None,
                ansible: None,
            },
        );

        create_test_context_with_config(Config {
            hosts,
            security: SecurityConfig::default(),
            limits: LimitsConfig::default(),
            // Test fixture: AuditConfig::default() carries the REAL path
            // (~/.local/share/bridge-mcp/audit.log).
            audit: AuditConfig {
                enabled: false,
                ..AuditConfig::default()
            },
            sessions: SessionConfig::default(),
            tool_groups: ToolGroupsConfig::default(),
            ssh_config: SshConfigDiscovery::default(),
            http: HttpTransportConfig::default(),
            rbac: crate::security::rbac::RbacConfig::default(),
            awx: None,
        })
    }

    /// Create a test context whose validator runs in [`SecurityMode::Standard`]
    /// with the given command whitelist, on top of the "server1" host.
    ///
    /// Used by handlers that take a free-form shell command and must therefore
    /// go through `validate()` (whitelist + blacklist) rather than the
    /// `validate_builtin()` path reserved for trusted command builders.
    #[must_use]
    pub fn create_test_context_with_whitelist(whitelist: &[&str]) -> ToolContext {
        let base = create_test_context_with_host();
        let mut config = (*base.config).clone();
        config.security.mode = crate::config::SecurityMode::Standard;
        config.security.whitelist = whitelist.iter().map(|s| (*s).to_string()).collect();
        create_test_context_with_config(config)
    }

    /// Create a test context with custom hosts
    #[must_use]
    #[allow(clippy::implicit_hasher)]
    pub fn create_test_context_with_hosts(hosts: HashMap<String, HostConfig>) -> ToolContext {
        create_test_context_with_config(Config {
            hosts,
            security: SecurityConfig::default(),
            limits: LimitsConfig::default(),
            // Test fixture: AuditConfig::default() carries the REAL path
            // (~/.local/share/bridge-mcp/audit.log).
            audit: AuditConfig {
                enabled: false,
                ..AuditConfig::default()
            },
            sessions: SessionConfig::default(),
            tool_groups: ToolGroupsConfig::default(),
            ssh_config: SshConfigDiscovery::default(),
            http: HttpTransportConfig::default(),
            rbac: crate::security::rbac::RbacConfig::default(),
            awx: None,
        })
    }

    /// Create a test context with a pre-populated command history
    #[must_use]
    pub fn create_test_context_with_history(history: Arc<CommandHistory>) -> ToolContext {
        let config = Config {
            hosts: HashMap::new(),
            security: SecurityConfig::default(),
            limits: LimitsConfig::default(),
            // Test fixture: AuditConfig::default() carries the REAL path
            // (~/.local/share/bridge-mcp/audit.log).
            audit: AuditConfig {
                enabled: false,
                ..AuditConfig::default()
            },
            sessions: SessionConfig::default(),
            tool_groups: ToolGroupsConfig::default(),
            ssh_config: SshConfigDiscovery::default(),
            http: HttpTransportConfig::default(),
            rbac: crate::security::rbac::RbacConfig::default(),
            awx: None,
        };

        let validator = Arc::new(CommandValidator::new(&SecurityConfig::default()));
        let sanitizer = Arc::new(Sanitizer::with_defaults());
        // `for_test` and not `disabled`: identical behaviour (`for_test` is
        // `disabled` plus an in-memory capture), but it lets a pipeline test
        // assert that a denial was RECORDED and not only that it was refused.
        // Every denial site in the pipeline calls `log_denied` itself — there
        // is no catch-all upstream — so "was it audited" is a property each
        // site needs its own test for, and a `disabled()` fixture cannot see
        // it. The same `Arc` goes to `execute_use_case` and to the context, so
        // `ctx.audit_logger.drain_for_test()` observes what the use case logged.
        let audit_logger = Arc::new(AuditLogger::for_test());

        let execute_use_case = Arc::new(ExecuteCommandUseCase::new(
            Arc::clone(&validator),
            Arc::clone(&sanitizer),
            Arc::clone(&audit_logger),
            Arc::clone(&history),
        ));

        ToolContext {
            mrtr: crate::ports::MrtrSlot::default(),
            config: Arc::new(config),
            validator,
            sanitizer,
            audit_logger,
            history,
            connection_pool: Arc::new(ExecutorRouter::with_defaults()),
            execute_use_case,
            rate_limiter: Arc::new(RateLimiter::new(0)),
            session_manager: Arc::new(SessionManager::new(SessionConfig::default())),
            tunnel_manager: Arc::new(TunnelManager::new(20)),
            output_cache: None,
            runtime_max_output_chars: None,
            roots: Vec::new(),
            session_recorder: None,
            metrics: None,
            cancel_token: None,
            notification_tx: None,
            progress_token: None,
            client_supports_elicitation: false,
            client_supports_sampling: false,
            mcp_logger: None,
        }
    }

    /// Create a test context with a mock executor that blocks before returning.
    ///
    /// The mock SSH call sleeps for `delay` before returning `mock_output`.
    /// Used by cancellation tests to verify that a `CancellationToken`
    /// propagated via `ToolContext.cancel_token` races ahead of the sleep.
    #[must_use]
    #[allow(clippy::implicit_hasher)]
    pub fn create_test_context_with_blocking_mock_executor(
        hosts: HashMap<String, HostConfig>,
        mock_output: crate::ssh::CommandOutput,
        delay: std::time::Duration,
    ) -> ToolContext {
        let config = Config {
            hosts,
            ..Config::default()
        };

        let validator = Arc::new(CommandValidator::new(&SecurityConfig::default()));
        let sanitizer = Arc::new(Sanitizer::with_defaults());
        let audit_logger = Arc::new(AuditLogger::for_test());
        let history = Arc::new(CommandHistory::new(&HistoryConfig::default()));

        let execute_use_case = Arc::new(ExecuteCommandUseCase::new(
            Arc::clone(&validator),
            Arc::clone(&sanitizer),
            Arc::clone(&audit_logger),
            Arc::clone(&history),
        ));

        ToolContext {
            mrtr: crate::ports::MrtrSlot::default(),
            config: Arc::new(config),
            validator,
            sanitizer,
            audit_logger,
            history,
            connection_pool: Arc::new(ExecutorRouter::mock_with_delay(mock_output, delay)),
            execute_use_case,
            rate_limiter: Arc::new(RateLimiter::new(0)),
            session_manager: Arc::new(SessionManager::new(SessionConfig::default())),
            tunnel_manager: Arc::new(TunnelManager::new(20)),
            output_cache: None,
            runtime_max_output_chars: None,
            roots: Vec::new(),
            session_recorder: None,
            metrics: None,
            cancel_token: None,
            notification_tx: None,
            progress_token: None,
            client_supports_elicitation: false,
            client_supports_sampling: false,
            mcp_logger: None,
        }
    }

    /// Create a test context with a mock executor that returns pre-configured output.
    ///
    /// This enables testing the full `StandardToolHandler` pipeline (steps 7-18)
    /// without real SSH connections. The mock executor returns the given output
    /// for any `exec()` call.
    #[must_use]
    #[allow(clippy::implicit_hasher)]
    pub fn create_test_context_with_mock_executor(
        hosts: HashMap<String, HostConfig>,
        mock_output: crate::ssh::CommandOutput,
    ) -> ToolContext {
        let config = Config {
            hosts,
            ..Config::default()
        };

        let validator = Arc::new(CommandValidator::new(&SecurityConfig::default()));
        let sanitizer = Arc::new(Sanitizer::with_defaults());
        let audit_logger = Arc::new(AuditLogger::for_test());
        let history = Arc::new(CommandHistory::new(&HistoryConfig::default()));

        let execute_use_case = Arc::new(ExecuteCommandUseCase::new(
            Arc::clone(&validator),
            Arc::clone(&sanitizer),
            Arc::clone(&audit_logger),
            Arc::clone(&history),
        ));

        ToolContext {
            mrtr: crate::ports::MrtrSlot::default(),
            config: Arc::new(config),
            validator,
            sanitizer,
            audit_logger,
            history,
            connection_pool: Arc::new(ExecutorRouter::mock(mock_output)),
            execute_use_case,
            rate_limiter: Arc::new(RateLimiter::new(0)),
            session_manager: Arc::new(SessionManager::new(SessionConfig::default())),
            tunnel_manager: Arc::new(TunnelManager::new(20)),
            output_cache: None,
            runtime_max_output_chars: None,
            roots: Vec::new(),
            session_recorder: None,
            metrics: None,
            cancel_token: None,
            notification_tx: None,
            progress_token: None,
            client_supports_elicitation: false,
            client_supports_sampling: false,
            mcp_logger: None,
        }
    }

    /// Like [`create_test_context_with_mock_executor`], but takes the whole
    /// `Config` instead of only the host table.
    ///
    /// Needed because the other helper pins `SecurityConfig::default()`, i.e.
    /// Standard mode with an empty whitelist, where `CommandValidator` refuses
    /// **every** command (`src/security/validator.rs:173-186`). Free-form
    /// tools such as `ssh_exec` and `ssh_exec_multi` cannot be tested through
    /// it, and `ssh_find.rs:415-455` already hand-assembled a context for that
    /// very reason.
    #[must_use]
    pub fn create_test_context_with_config_and_mock_executor(
        config: Config,
        mock_output: crate::ssh::CommandOutput,
    ) -> ToolContext {
        let validator = Arc::new(CommandValidator::new(&config.security));
        let sanitizer = Arc::new(Sanitizer::with_defaults());
        let audit_logger = Arc::new(AuditLogger::for_test());
        let history = Arc::new(CommandHistory::new(&HistoryConfig::default()));

        let execute_use_case = Arc::new(ExecuteCommandUseCase::new(
            Arc::clone(&validator),
            Arc::clone(&sanitizer),
            Arc::clone(&audit_logger),
            Arc::clone(&history),
        ));

        ToolContext {
            mrtr: crate::ports::MrtrSlot::default(),
            config: Arc::new(config),
            validator,
            sanitizer,
            audit_logger,
            history,
            connection_pool: Arc::new(ExecutorRouter::mock(mock_output)),
            execute_use_case,
            rate_limiter: Arc::new(RateLimiter::new(0)),
            session_manager: Arc::new(SessionManager::new(SessionConfig::default())),
            tunnel_manager: Arc::new(TunnelManager::new(20)),
            output_cache: None,
            runtime_max_output_chars: None,
            roots: Vec::new(),
            session_recorder: None,
            metrics: None,
            cancel_token: None,
            notification_tx: None,
            progress_token: None,
            client_supports_elicitation: false,
            client_supports_sampling: false,
            mcp_logger: None,
        }
    }

    /// Create a test context with a custom config
    #[must_use]
    pub fn create_test_context_with_config(config: Config) -> ToolContext {
        // Build the validator from the config that was actually passed in —
        // it used to be hardcoded to `SecurityConfig::default()`, so a test
        // context could never exercise a custom whitelist or security mode and
        // any assertion about `validate()` was vacuous.
        let validator = Arc::new(CommandValidator::new(&config.security));
        let sanitizer = Arc::new(Sanitizer::with_defaults());
        let audit_logger = Arc::new(AuditLogger::for_test());
        let history = Arc::new(CommandHistory::new(&HistoryConfig::default()));

        let execute_use_case = Arc::new(ExecuteCommandUseCase::new(
            Arc::clone(&validator),
            Arc::clone(&sanitizer),
            Arc::clone(&audit_logger),
            Arc::clone(&history),
        ));

        ToolContext {
            mrtr: crate::ports::MrtrSlot::default(),
            config: Arc::new(config),
            validator,
            sanitizer,
            audit_logger,
            history,
            connection_pool: Arc::new(ExecutorRouter::with_defaults()),
            execute_use_case,
            rate_limiter: Arc::new(RateLimiter::new(0)), // Disabled for tests
            session_manager: Arc::new(SessionManager::new(SessionConfig::default())),
            tunnel_manager: Arc::new(TunnelManager::new(20)),
            output_cache: None,
            runtime_max_output_chars: None,
            roots: Vec::new(),
            session_recorder: None,
            metrics: None,
            cancel_token: None,
            notification_tx: None,
            progress_token: None,
            client_supports_elicitation: false,
            client_supports_sampling: false,
            mcp_logger: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(uri: &str, name: Option<&str>) -> crate::mcp::protocol::RootEntry {
        crate::mcp::protocol::RootEntry {
            uri: uri.to_string(),
            name: name.map(String::from),
        }
    }

    #[test]
    fn test_validate_root_scope_no_roots_allows_any_path() {
        let ctx = mock::create_test_context();
        assert!(ctx.validate_root_scope("/any/path").is_ok());
    }

    #[test]
    fn test_progress_reporter_returns_none_without_token() {
        let ctx = mock::create_test_context();
        assert!(ctx.progress_reporter(Some(5)).is_none());
    }

    /// A client that did not declare `sampling` gets no request recorded.
    ///
    /// "Servers MUST NOT send an `inputRequests` that the client has not
    /// declared support for in its capabilities" — and a client that cannot
    /// answer would otherwise be asked on every retry, forever.
    #[test]
    fn no_summary_is_recorded_for_a_client_that_cannot_sample() {
        let ctx = mock::create_test_context();
        assert!(!ctx.client_supports_sampling, "fixture premise");
        ctx.request_summary("p", "c", 100);
        assert!(ctx.mrtr.is_empty());
    }

    /// A declaring client gets one `sampling/createMessage` recorded, shaped as
    /// the `{method, params}` pair `inputRequests` holds.
    #[test]
    fn a_declaring_client_records_one_sampling_request() {
        let mut ctx = mock::create_test_context();
        ctx.client_supports_sampling = true;
        ctx.request_summary("Summarise this", "the output", 256);

        let pending = ctx.mrtr.take();
        assert_eq!(pending.len(), 1);
        let request = &pending["sample_0"];
        assert_eq!(request["method"], "sampling/createMessage");
        assert_eq!(request["params"]["systemPrompt"], "Summarise this");
        assert_eq!(request["params"]["maxTokens"], 256);
        assert_eq!(
            request["params"]["messages"][0]["content"]["text"],
            "the output"
        );
        // Taking empties the slot: the dispatcher lifts once.
        assert!(ctx.mrtr.is_empty());
    }

    /// Keys are assigned by call ORDER, not derived from the content.
    ///
    /// A content-derived key would not survive the round trip: the answer comes
    /// back against the key issued on the way out, and these tools summarise
    /// output that differs between runs.
    #[test]
    fn recorded_keys_are_ordinal_and_unique() {
        let mut ctx = mock::create_test_context();
        ctx.client_supports_sampling = true;
        ctx.request_summary("a", "1", 10);
        ctx.request_summary("b", "2", 10);

        let pending = ctx.mrtr.take();
        assert_eq!(pending.len(), 2);
        assert!(pending.contains_key("sample_0"));
        assert!(pending.contains_key("sample_1"));
    }

    #[tokio::test]
    async fn test_mcp_logger_is_none_in_test_context() {
        let ctx = mock::create_test_context();
        assert!(ctx.mcp_logger.is_none());
    }

    #[tokio::test]
    async fn test_mcp_logger_emits_when_attached() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let level = Arc::new(std::sync::atomic::AtomicU8::new(
            crate::mcp::protocol::LogLevel::Debug.severity(),
        ));
        let mut ctx = mock::create_test_context();
        ctx.mcp_logger = Some(Arc::new(crate::mcp::logger::McpLogger::new(level, tx)));

        ctx.mcp_logger
            .as_ref()
            .unwrap()
            .info("ssh_runbook", "step 1/3 complete");

        let msg = rx.try_recv().expect("notification on channel");
        let n = crate::mcp::notifications::wire(&msg);
        assert_eq!(n["method"], "notifications/message");
        let params = &n["params"];
        assert_eq!(params["level"], "info");
        assert_eq!(params["logger"], "ssh_runbook");
        assert_eq!(params["data"], "step 1/3 complete");
    }

    #[test]
    fn test_progress_reporter_returns_none_with_token_but_no_tx() {
        let mut ctx = mock::create_test_context();
        ctx.progress_token = Some(serde_json::json!("tok-test"));
        assert!(ctx.progress_reporter(Some(3)).is_none());
    }

    #[test]
    fn test_progress_reporter_emits_when_token_and_tx_present() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let mut ctx = mock::create_test_context();
        ctx.notification_tx = Some(tx);
        ctx.progress_token = Some(serde_json::json!("tok-99"));

        let reporter = ctx.progress_reporter(Some(2)).expect("reporter built");
        reporter.report(1, Some("first"));
        reporter.report(2, Some("done"));

        // Two notifications must land on the channel.
        let n1 = crate::mcp::notifications::wire(&rx.try_recv().expect("first notification"));
        let n2 = crate::mcp::notifications::wire(&rx.try_recv().expect("second notification"));
        assert_eq!(n1["method"], "notifications/progress");
        assert_eq!(n2["method"], "notifications/progress");
        let p1 = &n1["params"];
        let p2 = &n2["params"];
        assert_eq!(p1["progressToken"], "tok-99");
        assert_eq!(p1["progress"], serde_json::json!(1.0));
        assert_eq!(p1["total"], serde_json::json!(2.0));
        assert_eq!(p2["progress"], serde_json::json!(2.0));
    }

    /// The revision makes a progress token a string or a number, and the
    /// model the notification is built in holds a string or an integer. What
    /// is neither gets no reporter, where it used to be echoed as it came.
    #[test]
    fn test_progress_reporter_returns_none_for_what_is_not_a_token() {
        for token in [
            serde_json::json!(1.5),
            serde_json::json!(true),
            serde_json::json!({ "token": "tok-99" }),
        ] {
            let (tx, mut rx) = tokio::sync::mpsc::channel(8);
            let mut ctx = mock::create_test_context();
            ctx.notification_tx = Some(tx);
            ctx.progress_token = Some(token.clone());
            assert!(ctx.progress_reporter(Some(2)).is_none(), "{token}");
            assert!(rx.try_recv().is_err(), "{token}");
        }
    }

    #[test]
    fn test_validate_root_scope_matching_file_uri_root() {
        let mut ctx = mock::create_test_context();
        ctx.roots = vec![root("file:///home/user/project", Some("project"))];
        assert!(
            ctx.validate_root_scope("/home/user/project/src/main.rs")
                .is_ok()
        );
    }

    #[test]
    fn test_validate_root_scope_slash_root_allows_all() {
        let mut ctx = mock::create_test_context();
        ctx.roots = vec![root("/", None)];
        assert!(ctx.validate_root_scope("/anything").is_ok());
    }

    #[test]
    fn test_validate_root_scope_outside_root_rejected() {
        let mut ctx = mock::create_test_context();
        ctx.roots = vec![root("file:///home/user/project", None)];
        let err = ctx.validate_root_scope("/etc/passwd").unwrap_err();
        assert!(err.to_string().contains("outside declared workspace roots"));
    }

    #[test]
    fn test_validate_root_scope_rejects_prefix_collision() {
        let mut ctx = mock::create_test_context();
        ctx.roots = vec![root("file:///home/user/project", None)];
        // "/home/user/projectile" must NOT match root "/home/user/project"
        let err = ctx
            .validate_root_scope("/home/user/projectile/file.txt")
            .unwrap_err();
        assert!(err.to_string().contains("outside declared workspace roots"));
    }

    #[test]
    fn test_validate_root_scope_exact_match() {
        let mut ctx = mock::create_test_context();
        ctx.roots = vec![root("file:///home/user/project", None)];
        assert!(ctx.validate_root_scope("/home/user/project").is_ok());
    }

    #[test]
    fn validate_root_scope_rejects_parent_traversal() {
        let mut ctx = mock::create_test_context();
        ctx.roots = vec![root("file:///srv/app", None)];
        assert!(
            ctx.validate_root_scope("/srv/app/../../etc/shadow")
                .is_err()
        );
        assert!(
            ctx.validate_root_scope("/srv/app/foo/../../../etc/passwd")
                .is_err()
        );
    }

    #[test]
    fn validate_root_scope_accepts_clean_descendant() {
        let mut ctx = mock::create_test_context();
        ctx.roots = vec![root("file:///srv/app", None)];
        assert!(ctx.validate_root_scope("/srv/app/data/foo.txt").is_ok());
        assert!(ctx.validate_root_scope("/srv/app/data/./foo.txt").is_ok());
    }

    #[test]
    fn validate_root_scope_no_roots_still_passes() {
        let ctx = mock::create_test_context();
        assert!(ctx.validate_root_scope("/anywhere").is_ok());
    }

    #[test]
    fn validate_root_scope_handles_root_with_trailing_slash() {
        let mut ctx = mock::create_test_context();
        ctx.roots = vec![root("file:///srv/app/", None)];
        assert!(ctx.validate_root_scope("/srv/app/data").is_ok());
        assert!(ctx.validate_root_scope("/srv/app").is_ok());
        assert!(ctx.validate_root_scope("/srv/applications").is_err());
    }

    #[test]
    fn a_mock_context_can_carry_both_a_config_and_a_nonzero_exit_code() {
        // `HostConfig` n'a pas de `Default` : on part de l'hôte "server1" de
        // `create_test_context_with_host` plutôt que d'en construire un.
        let config = (*mock::create_test_context_with_host().config).clone();

        let ctx = mock::create_test_context_with_config_and_mock_executor(
            config,
            crate::ssh::CommandOutput {
                exit_code: 3,
                stdout: "out".to_string(),
                stderr: String::new(),
                duration_ms: 1,
            },
        );
        // Ce test ne prouve que la construction : la config passée survit. Il
        // ne prouve PAS que la sortie simulée est câblée ; c'est le test
        // `a_failing_df_reaches_the_caller_as_data` (ssh_disk_usage) qui le
        // prouve, en faisant traverser `exit_code: 1` à un vrai handler.
        assert!(ctx.config.hosts.contains_key("server1"));
    }
}
