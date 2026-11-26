use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU8;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{RwLock, Semaphore, mpsc};
use tokio::task::JoinSet;
use tracing::{Instrument, debug, error, info, warn};

use crate::config::{Config, ConfigWatcher};
use crate::domain::output_truncator::truncate_chars;
use crate::domain::{ExecuteCommandUseCase, OutputCache, TaskStore, TunnelManager};
use crate::error::Result;
use crate::mcp::instructions;
use crate::ports::ExecutorRouter;
use crate::ports::{MrtrSlot, ToolContext};
use crate::security::{
    AuditLogger, AuditWriterTask, CommandValidator, InFlightCall, InFlightCalls, RateLimiter,
    Sanitizer,
};
use crate::ssh::SessionManager;

use super::completion_provider::{DefaultCompletionProvider, MAX_COMPLETIONS};
use super::logger::McpLogger;
use super::progress::ProgressReporter;
use super::protocol::{JsonRpcMessage, RootEntry, RootsListResult};
use super::request_meta::{
    RequestMeta, VERSION_SUPPORT_EXEMPT_METHODS, missing_required_envelope_field,
};
use super::request_state::{RequestStateSigner, params_digest};
use super::session_context::SessionContext;
use super::subscriptions::{NotificationTopic, SubscriptionRegistry, SubscriptionsListenParams};
use super::transport::{Session, Transport, stdio::StdioTransport};

mod sdk;
pub use sdk::BridgeHandler;

use super::history::CommandHistory;
use super::prompt_registry::{PromptRegistry, create_default_prompt_registry};
use super::protocol::{
    BUILD_META_KEY, BUILD_REV, CANCELLED_ERROR_CODE, CacheHints, CacheScope, CompletionRef,
    CompletionResult, CompletionsCapability, CompletionsCompleteParams, CompletionsCompleteResult,
    DISCOVER_TTL_MS, DetailedTask, DiscoverMeta, DiscoverResult, DiscoverResultType, Icon,
    InputRequiredResult, JsonRpcError, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse,
    LoggingCapability, PROTOCOL_VERSION, PromptsCapability, PromptsGetParams, PromptsGetResult,
    PromptsListResult, ResourceTemplatesListResult, ResourcesCapability, ResourcesListResult,
    ResourcesReadParams, ResourcesReadResult, SERVER_ICON_URL, SERVER_NAME, SERVER_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS, ServerCapabilities, ServerInfo, TaskCancelParams, TaskGetParams,
    TaskNotificationParams, TaskStatus, TaskUpdateParams, ToolCallParams, ToolCallResult,
    ToolContent, ToolsCapability, ToolsListResult, WriterMessage,
};
use super::registry::{ToolRegistry, create_filtered_registry};
use super::resource_registry::{ResourceRegistry, create_default_resource_registry};

/// The parts of the opening-handshake payload that are identical for the
/// Legacy `initialize` response and the Modern `server/discover` response.
///
/// `server/discover` wraps these three values and adds `resultType`,
/// `supportedVersions`, `ttlMs` and `cacheScope` on top; `initialize` wraps
/// them with a negotiated `protocolVersion`. Keeping the assembly in one place
/// means a capability added here reaches both without a second edit.
pub(crate) struct DiscoveryPayload {
    pub(crate) capabilities: ServerCapabilities,
    pub(crate) server_info: ServerInfo,
    pub(crate) instructions: String,
}

/// MCP Server that communicates over stdio
/// How often the resource-update watch loop looks for changes.
///
/// `history://` is change-detected exactly, through the monotonic
/// revision counter on `CommandHistory`. Every other published resource
/// scheme is backed by the REMOTE host — `metrics://`, `services://` and
/// `health://` shell out on each read, `file://` and `log://` read remote
/// paths — so this process has no change feed for them and must not
/// pretend to. For those, a tick means "poll again", not "it changed".
/// That is deliberate: the alternative is either advertising
/// `subscribe: true` with nothing behind it, or opening an inotify
/// channel per subscribed path over SSH, which the bridge does not do.
const RESOURCE_WATCH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// How long [`McpServer::serve`] waits for its in-flight sessions to end by
/// themselves, once the transport has said it was ASKED to stop.
///
/// Only then, and only for such a transport: for stdio the accept loop ends
/// after the first session is handed out, long before that session does, so
/// bounding there would cut `bridge-mcp serve` off mid-conversation. See
/// `Transport::shutdown_requested`.
const SESSION_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// How long [`McpServer::serve`]'s teardown gives EACH of the three pool
/// `close_all` calls before abandoning it.
///
/// Those closes are a courtesy: `SshClient::close` sends an SSH
/// `DISCONNECT` and waits up to 5 s for it, per connection, sequentially.
/// A process that is exiting does not need any of it — the kernel closes
/// the sockets and `sshd` treats that as a dropped connection — so the
/// shutdown must not be allowed to wait on it.
///
/// Unbounded, it was not merely slow but **open-ended**:
/// `SessionManager::close_all` starts by taking the same lock that
/// `SessionManager::exec` holds for the whole of a remote command, and
/// `limits.command_timeout_seconds` defaults to **1800 s**
/// (`default_command_timeout`). Measured against a real host, one session
/// running `sleep 45` whose client had closed its socket: the bounded session
/// drain finished in 1.7 s and then `close_all` parked **42.0 s** on that
/// lock, `Daemon stopped.` having already been printed with exit 0. With that
/// key at its default, half an hour.
///
/// **These lines used to name a `sessions.*` key for that bound, and no such
/// key exists**: `SessionConfig` is `max_sessions` / `idle_timeout_seconds` /
/// `max_age_seconds` under `#[serde(deny_unknown_fields)]`, so an operator
/// who copied the old name out of this paragraph got a **load error** rather
/// than the bound it described. The wrong name is not reproduced here — a
/// config key is the one kind of string a reader may paste straight into
/// their YAML, so naming it even to disown it is a trap.
///
/// Two seconds, so the whole teardown is bounded by a CONSTANT rather than
/// by `5 s x connections`: a healthy disconnect is a single packet, and
/// anything slower is exactly what must not hold the process.
const RESOURCE_CLOSE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// How long [`McpServer::serve`] then waits after cancelling the sessions'
/// reader loops, before aborting the tasks outright.
///
/// Longer than [`SESSION_DRAIN_GRACE`] on purpose: a cancelled reader loop
/// still runs the session's OWN bounded teardown, which is 2 s for the
/// natural drain of its writer plus 1 s after cancelling it (see
/// `serve_session_with_context`). A shorter bound here would abort sessions
/// that were about to finish flushing.
///
/// **And one arm of that loop never sees the token at all**, which is the
/// other thing this second bound is for: a reader parked on
/// `concurrent_limit.acquire_owned()` is inside the loop BODY, not in its
/// `select!`, so a cancellation is invisible to it. Only the `abort` at the
/// end of `McpServer::drain_sessions_bounded` ends that one. That arm has no
/// test — reaching it needs `limits.max_concurrent_commands` requests in
/// flight at the instant of the shutdown.
const SESSION_BACKSTOP_GRACE: std::time::Duration = std::time::Duration::from_secs(4);

/// Decide which subscribed URIs get `notifications/resources/updated` on
/// one tick of the watch loop.
///
/// Split out of the loop so the decision is unit-testable without waiting
/// 30 s of wall clock.
fn resource_update_tick(uris: &[String], history_changed: bool) -> Vec<String> {
    uris.iter()
        .filter(|uri| history_changed || !uri.starts_with("history://"))
        .cloned()
        .collect()
}

/// Run ONE tick of the resource-update watch loop: read the live
/// subscriptions, decide what changed, publish, and advance
/// `last_revision`.
///
/// Extracted out of the spawned loop in
/// [`McpServer::spawn_resource_update_watch`] because that loop could not
/// be driven from a test. With a 30 s `RESOURCE_WATCH_INTERVAL` the
/// interval's first tick fires immediately but with zero subscriptions,
/// so it takes the `continue`, and the second tick is a wall-clock
/// interval away. The tick-to-publish wiring was therefore covered only
/// by hand-composed calls: gutting `publish_resource_updated` inside the
/// loop body left the whole suite green (measured at commit `3f7c2fa`,
/// 9112 passed / 0 failed), so the call could have been deleted by a
/// later refactor with nothing to notice.
///
/// Returns how many notifications were actually delivered, so a test can
/// assert on the wiring itself rather than on the loop merely being
/// alive.
fn watch_once(
    subscriptions: &SubscriptionRegistry,
    history: &CommandHistory,
    last_revision: &mut u64,
) -> usize {
    let uris = subscriptions.subscribed_resource_uris();
    if uris.is_empty() {
        return 0;
    }
    let revision = history.revision();
    let history_changed = revision != *last_revision;
    *last_revision = revision;
    resource_update_tick(&uris, history_changed)
        .iter()
        .map(|uri| subscriptions.publish_resource_updated(uri))
        .sum()
}

/// What `subscriptions/listen` decided, for the dispatch layer to act on.
///
/// MCP 2026-07-28 gives `subscriptions/listen` **no immediate result**.
/// The server acknowledges with a notification, keeps the request `id`
/// alive for the lifetime of the subscription, and answers it only at
/// graceful teardown ("it SHOULD respond to the original
/// `subscriptions/listen` request with an empty result before closing the
/// stream"). Returning a result at registration time would do two wrong
/// things at once: close a request that must stay open, and invent a
/// `{"subscriptionId": N}` shape the spec does not define.
///
/// So the handler yields an intention and each transport honours it. This
/// lives at the shared dispatch chokepoint deliberately — stdio and HTTP
/// both go through it, so neither has to re-derive the rule, and neither
/// can drift from the other.
pub(crate) enum ListenOutcome {
    /// Registered. The request `id` stays open and unanswered; the
    /// teardown response belongs to the stream owner, not to this handler.
    Streaming {
        /// Byte-for-byte the JSON-RPC `id` of the listen request.
        subscription_id: Value,
    },
    /// Refused before any subscription existed. The transport writes this
    /// response immediately, exactly as for any other rejected request.
    Rejected(Box<JsonRpcResponse>),
}

impl ListenOutcome {
    /// Build a [`ListenOutcome::Rejected`] carrying `error` for `id`.
    fn rejected(id: Option<Value>, error: JsonRpcError) -> Self {
        Self::Rejected(Box::new(JsonRpcResponse::error(id, error)))
    }
}

/// What the destructive-confirmation gate decided about a `tools/call`.
///
/// An enum rather than `Result<(), String>` because there are now THREE
/// outcomes, and the middle one is not an error: an `InputRequiredResult` is a
/// successful response that happens not to be the final one. Collapsing it into
/// the error arm is how a round trip gets reported to the user as a failure.
#[derive(Debug)]
enum ConfirmGate {
    /// Everything this call needed is in hand. Carries the client roots when
    /// the request supplied them, because they are per-REQUEST: a Modern server
    /// may not reuse the ones a previous request delivered
    /// ("Servers MUST NOT rely on prior requests over the same connection to
    /// establish context"), so they travel with the decision instead of being
    /// stashed on the session.
    Proceed { roots: Vec<RootEntry> },
    /// Answer the client with this and run nothing.
    NeedInput(Box<InputRequiredResult>),
    /// Refuse, as a tool error the model can read.
    Refuse(String),
    /// Refuse a `requestState` that failed verification, as a JSON-RPC error.
    ///
    /// Separate from [`Self::Refuse`] because it is a malformed PARAMETER, not
    /// a tool that ran and failed — the same distinction `-32602` draws for an
    /// unknown tool name.
    BadState(&'static str),
}

/// The parts of a finished result that survive an MRTR round trip.
///
/// NOT a serialized [`ToolCallResult`]. Deriving `Deserialize` on that type
/// drags it through every content variant it can hold — embedded resources, app
/// content, actions — for a payload that would then be thrown away: enrichment
/// keeps the concatenated text, `structuredContent` and `isError`, and nothing
/// else. Sealing exactly those three is lossless with respect to what the
/// enriched result contains, and keeps the state small.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedResult {
    text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    structured: Option<Value>,
    #[serde(default)]
    is_error: bool,
    /// The remote command's exit code. Sealed because the retry rebuilds the
    /// result from this struct alone, and the retry is the answer the caller
    /// scripts against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_exit_code: Option<i32>,
}

impl SealedResult {
    fn of(result: &ToolCallResult) -> Self {
        let mut text = String::new();
        for content in &result.content {
            if let ToolContent::Text { text: t } = content {
                text.push_str(t);
            }
        }
        Self {
            text,
            structured: result.structured_content.clone(),
            is_error: result.is_error.unwrap_or(false),
            remote_exit_code: result.remote_exit_code,
        }
    }

    fn into_result(self) -> ToolCallResult {
        // NOTE: this rebuilds the result from the four fields a sealed result
        // carries. `remote_exit_code` is one of them since the daemon path
        // started reading it (`_meta[REMOTE_EXIT_CODE_META_KEY]`): a
        // `summarize=true` retry answers from here, so dropping it would
        // exit 0 for exactly the calls that took the summary round trip.
        // Any NEW field of `ToolCallResult` that a client reads must be added
        // to `SealedResult` too; this rebuild is not an invariant.
        let mut result = ToolCallResult::text(self.text);
        result.structured_content = self.structured;
        result.is_error = Some(self.is_error);
        result.remote_exit_code = self.remote_exit_code;
        result
    }
}

/// Whether a `tools/call` is a retry that can be answered from its own state.
#[derive(Debug)]
enum SealedResume {
    /// Not a sealed-result retry. Dispatch normally.
    None,
    /// Answer with this; the tool already ran.
    Done(Box<ToolCallResult>),
    /// A `requestState` that failed verification.
    BadState(&'static str),
}

/// The destructive-confirmation half of the MRTR gate's decision.
#[derive(Debug)]
enum Confirmation {
    /// The flag is off, or the tool is not destructive.
    NotRequired,
    /// The client answered, and the answer is consent.
    Granted,
    /// Ask the client this `elicitation/create`.
    Ask(Value),
    /// Do not run the tool, and say why.
    Refused(String),
}

/// The authenticated principal to bind a `requestState` to.
///
/// Empty today on every transport that reaches the gate, and structurally so
/// rather than by oversight:
///
/// - stdio and the daemon socket authenticate nobody. There is no principal to
///   bind, and the check is vacuously satisfied.
/// - HTTP authenticates via OAuth, but ordinary POSTs dispatch with no
///   `SessionContext` at all, so the gate refuses destructive tools outright
///   before any state is issued. It never reaches this function.
///
/// The field is bound into the MAC regardless, so the cross-principal check
/// activates the day a transport supplies one instead of needing to be
/// remembered then. This is the line to change.
const fn request_principal(_session: Option<&SessionContext>) -> &'static str {
    ""
}

pub struct McpServer {
    config: Arc<RwLock<Config>>,
    validator: Arc<CommandValidator>,
    sanitizer: Arc<Sanitizer>,
    audit_logger: Arc<AuditLogger>,
    history: Arc<CommandHistory>,
    connection_pool: Arc<ExecutorRouter>,
    execute_use_case: Arc<ExecuteCommandUseCase>,
    rate_limiter: Arc<RateLimiter>,
    registry: ToolRegistry,
    prompt_registry: PromptRegistry,
    resource_registry: ResourceRegistry,
    session_manager: Arc<SessionManager>,
    tunnel_manager: Arc<TunnelManager>,
    output_cache: Arc<OutputCache>,
    task_store: Arc<TaskStore>,
    concurrent_limit: Arc<Semaphore>,
    /// Live `subscriptions/listen` subscriptions (MCP 2026-07-28).
    ///
    /// A notification type is delivered only to the subscriptions that
    /// named it; a session that never sent `subscriptions/listen`
    /// receives nothing. Entries are dropped when the session ends
    /// (`serve_session`) or when their channel closes (publish-time
    /// pruning).
    subscriptions: SubscriptionRegistry,
    /// Completion provider for argument auto-completion.
    completion_provider: DefaultCompletionProvider,
    /// Application metrics for token consumption analytics.
    metrics: Arc<crate::metrics::Metrics>,
    /// Signs and verifies the MRTR `requestState`.
    ///
    /// Holds a key and nothing else — deliberately no map of issued states.
    /// The whole point of Multi Round-Trip Requests is that the server keeps
    /// none: *"it allows servers to request additional information without
    /// maintaining any server-side state."*
    request_state: RequestStateSigner,
    /// Tool calls dispatched and not yet finished, so the shutdown can say so.
    ///
    /// On the server and not on `SessionContext`, because the shutdown is the
    /// reader and it has only `self: Arc<Self>`: `serve_session_with_context`
    /// has dropped every `SessionContext` before [`Self::serve`] reaches the
    /// close steps, and the tasks worker outlives its session anyway. See
    /// [`InFlightCalls`].
    in_flight: InFlightCalls,
}

/// Per-session map of in-flight JSON-RPC request ids to their
/// `CancellationToken`.
///
/// FIND-038 (audit 2026-05-09): the previous implementation kept a
/// server-singleton map keyed on the JSON-RPC `id` alone. Because the
/// `id` is caller-chosen and is NOT scoped to a session, a concurrent
/// client B could send `notifications/cancelled { requestId: "<A's id>" }`
/// and cancel an in-flight request belonging to client A.
///
/// Allocating a fresh `ActiveRequests` per session in
/// `serve_session()` makes lookups session-local: a cancel notification
/// arriving on session B can only ever drain session B's map.
///
/// `std::sync::Mutex` (not `tokio::sync::Mutex`) because we only hold the
/// lock for hashmap insert/remove — no `.await` inside the critical
/// section.
#[derive(Clone, Default)]
pub struct ActiveRequests(
    Arc<std::sync::Mutex<HashMap<String, tokio_util::sync::CancellationToken>>>,
);

impl ActiveRequests {
    /// Build a fresh empty active-requests map.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(std::sync::Mutex::new(HashMap::new())))
    }

    /// Register a new in-flight request and return its `CancellationToken`.
    ///
    /// The caller must call [`Self::unregister`] when the request completes
    /// (success or error) to avoid the map growing unbounded.
    #[must_use]
    pub fn register(&self, request_id: String) -> tokio_util::sync::CancellationToken {
        let token = tokio_util::sync::CancellationToken::new();
        if let Ok(mut map) = self.0.lock() {
            map.insert(request_id, token.clone());
        }
        token
    }

    /// Remove a request from the in-flight map.
    ///
    /// No-op if the request was already removed (e.g. cancelled before
    /// completion). Tolerates a poisoned mutex silently — losing track of
    /// one request is not worth a panic in a long-running server.
    pub fn unregister(&self, request_id: &str) {
        if let Ok(mut map) = self.0.lock() {
            map.remove(request_id);
        }
    }

    /// Cancel an in-flight request by ID.
    ///
    /// Returns `true` if a matching request was found and cancelled,
    /// `false` if the ID is unknown (already completed or never existed).
    ///
    /// The map entry is removed atomically with the cancel signal so a
    /// follow-up [`Self::unregister`] call from the spawned task becomes
    /// a no-op.
    pub fn cancel(&self, request_id: &str) -> bool {
        let token = match self.0.lock() {
            Ok(mut map) => map.remove(request_id),
            Err(_) => return false,
        };
        if let Some(token) = token {
            token.cancel();
            true
        } else {
            false
        }
    }

    /// Number of currently-registered in-flight requests. Test helper.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.lock().map_or(0, |m| m.len())
    }

    /// Whether `id` is still registered. Test helper.
    ///
    /// The doc above this said "snapshot of currently-registered request ids",
    /// which describes a function that returns a collection — this one answers
    /// a single membership question. `len()` cannot stand in for it: a count is
    /// equally satisfied by the WRONG id being present, and the question an
    /// accepted `subscriptions/listen` raises is whether THIS id survived.
    #[cfg(test)]
    fn contains(&self, id: &str) -> bool {
        self.0.lock().is_ok_and(|m| m.contains_key(id))
    }
}

/// Character cap on the serialized-arguments summary embedded in the
/// destructive-confirmation prompt.
const SUMMARY_MAX_CHARS: usize = 300;

/// Character cap on the `command` rendered into the destructive-confirmation
/// prompt. Mirrors the 4000-char cap `ElicitationService` already applies to
/// the diff: an uncapped command produces a prompt the operator cannot read,
/// let alone approve.
const PLAN_COMMAND_MAX_CHARS: usize = 2000;

/// Extract the `command` field from tool arguments for the destructive
/// confirmation plan, if present and a string. Returns `None` otherwise.
///
/// The command is truncated by **characters**, never bytes — a byte slice
/// through a multi-byte character panics, and the release profile aborts on
/// panic.
fn plan_command_from_args(arguments: Option<&Value>) -> Option<String> {
    arguments
        .and_then(|v| v.get("command"))
        .and_then(Value::as_str)
        .map(|cmd| {
            if cmd.chars().count() > PLAN_COMMAND_MAX_CHARS {
                format!(
                    "{}\n… (command truncated)",
                    truncate_chars(cmd, PLAN_COMMAND_MAX_CHARS)
                )
            } else {
                cmd.to_string()
            }
        })
}

impl McpServer {
    /// Create a new MCP server with the given configuration
    ///
    /// Returns the server and an optional audit writer task that must be spawned.
    pub fn new(config: Config) -> (Self, Option<AuditWriterTask>) {
        // Create command validator with pre-compiled regex patterns
        let validator = Arc::new(CommandValidator::new(&config.security));

        // Create sanitizer with advanced config (supports categories and custom replacements)
        // Also includes legacy sanitize_patterns for backward compatibility
        let known_secrets = config.collect_secret_values();
        let sanitizer = Arc::new(
            Sanitizer::from_config_with_legacy(
                &config.security.sanitize,
                &config.security.sanitize_patterns,
            )
            .with_known_secrets(&known_secrets),
        );

        // Create audit logger (async with background writer task)
        // Vuln 3 (audit 2026-05-09): wire a sanitizer so `event.command` is
        // masked before tracing emission AND before file write — the audit
        // log used to leak MYSQL_PWD/PGPASSWORD/Bearer tokens/webhook URLs.
        let sanitizer_for_audit =
            crate::security::Sanitizer::from_config(&config.security.sanitize)
                .with_known_secrets(&known_secrets);
        let (audit_logger, audit_task) =
            match AuditLogger::new_with_sanitizer(&config.audit, sanitizer_for_audit) {
                Ok((logger, task)) => (logger, task),
                Err(e) => {
                    warn!(error = %e, "Failed to create audit logger, using disabled logger");
                    (AuditLogger::disabled(), None)
                }
            };
        let audit_logger = Arc::new(audit_logger);

        // Create command history
        let history = Arc::new(CommandHistory::with_defaults());

        // Create executor router (protocol-aware connection dispatcher)
        let connection_pool = Arc::new(ExecutorRouter::with_defaults());

        // Create execute command use case
        let execute_use_case = Arc::new(ExecuteCommandUseCase::new(
            Arc::clone(&validator),
            Arc::clone(&sanitizer),
            Arc::clone(&audit_logger),
            Arc::clone(&history),
        ));

        // Create tool registry filtered by tool group configuration
        let registry = create_filtered_registry(&config.tool_groups);

        // Create prompt registry with default prompts
        let prompt_registry = create_default_prompt_registry();

        // Create resource registry with default handlers
        let resource_registry = create_default_resource_registry();

        // Create concurrency limiter using config value
        let max_concurrent = config.limits.max_concurrent_commands;
        let concurrent_limit = Arc::new(Semaphore::new(max_concurrent));

        // Create rate limiter (0 = disabled by default)
        let rate_limiter = Arc::new(RateLimiter::new(config.limits.rate_limit_per_second));

        // Create session manager for persistent shells. The logger is handed
        // in by a setter and not by `new`, because `new` has 129 test call
        // sites and Rust has no default arguments; see
        // `SessionManager::with_audit_logger`. Without it the idle reaper
        // destroys a session every 300 s under the default config and the
        // trail says nothing at all.
        let session_manager = Arc::new(
            SessionManager::new(config.sessions.clone())
                .with_audit_logger(Arc::clone(&audit_logger)),
        );

        // Create tunnel manager
        let tunnel_manager = Arc::new(TunnelManager::new(20));

        // Create output cache for paginated retrieval of truncated outputs
        let output_cache = Arc::new(OutputCache::new(
            config.limits.output_cache_ttl_seconds,
            config.limits.output_cache_max_entries,
        ));

        // Create task store for async task management (MCP 2025-11-25+)
        let task_store = Arc::new(TaskStore::new(
            config.limits.max_tasks,
            config.limits.max_task_ttl_ms,
            config.limits.task_poll_interval_ms,
        ));

        let server = Self {
            config: Arc::new(RwLock::new(config)),
            validator,
            sanitizer,
            audit_logger,
            history,
            connection_pool,
            execute_use_case,
            rate_limiter,
            registry,
            prompt_registry,
            resource_registry,
            session_manager,
            tunnel_manager,
            output_cache,
            task_store,
            concurrent_limit,
            subscriptions: SubscriptionRegistry::new(),
            completion_provider: DefaultCompletionProvider,
            metrics: Arc::new(crate::metrics::Metrics::new()),
            request_state: {
                let signer = RequestStateSigner::from_env();
                if signer.is_ephemeral() {
                    // Warned once at boot rather than per refusal. A single
                    // process is fine; a fleet behind one address is not,
                    // because a retry landing on another instance fails its
                    // signature check and the user re-confirms forever.
                    debug!(
                        env = super::request_state::KEY_ENV,
                        "No shared request-state key configured; using a per-process key. \
                         Set it when running more than one bridge-mcp behind one address."
                    );
                }
                signer
            },
            in_flight: InFlightCalls::default(),
        };

        (server, audit_task)
    }

    /// Allocate a fresh per-session `ActiveRequests` handle.
    ///
    /// Test helper used by `tests/cross_session_cancel.rs` to verify
    /// that two sessions on the same `McpServer` instance get independent
    /// `ActiveRequests` instances (FIND-038 audit 2026-05-09).
    /// Integration tests live in their own crate so this helper cannot
    /// be `#[cfg(test)]`; it is gated `#[doc(hidden)]` instead so it
    /// stays out of the public docs.
    #[doc(hidden)]
    #[must_use]
    /// Build a `ToolContext` the way an ordinary request would, for tests that
    /// need to assert what it does and does not carry.
    ///
    /// Public because `tests/per_session_state.rs` asserts that roots never
    /// come from the session — a property with no other observable surface now
    /// that the session slot they used to live in is gone.
    pub async fn create_tool_context_for_test(
        &self,
        session: Option<&SessionContext>,
    ) -> ToolContext {
        self.create_tool_context(None, None, session).await
    }

    pub fn allocate_session_active_requests_for_test(&self) -> ActiveRequests {
        ActiveRequests::new()
    }

    /// Allocate a fresh per-session `runtime_max_output_chars` slot.
    ///
    /// Test helper used by `tests/per_session_state.rs` to verify
    /// that two sessions on the same `McpServer` instance get independent
    /// runtime override slots (FIND-033 audit 2026-05-09).
    #[doc(hidden)]
    #[must_use]
    pub fn allocate_session_runtime_max_output_for_test(&self) -> Arc<RwLock<Option<usize>>> {
        Arc::new(RwLock::new(None))
    }

    /// Server-assigned key for the destructive-confirmation `inputRequest`.
    ///
    /// One constant, used to write the key on the way out and to read the
    /// answer on the way back. *"`inputRequests` keys are server assigned
    /// identifiers and MUST be unique within the scope of the request"* — a
    /// `Map` gives that for free.
    const CONFIRM_KEY: &'static str = "confirm_destructive";

    /// Server-assigned key for the `roots/list` `inputRequest`.
    const ROOTS_KEY: &'static str = "client_roots";

    /// Tools whose path arguments are scoped to the client's declared roots.
    ///
    /// The list is here rather than derived from the handlers because the
    /// decision has to be made BEFORE dispatch: `validate_root_scope` runs
    /// inside `execute`, and by the time a handler could ask for roots the
    /// write it guards may already have happened. A gate that fires after the
    /// side effect is not a gate.
    ///
    /// `root_scoped_tools_matches_the_handlers_that_check` keeps it honest by
    /// reading the handler sources, so adding a `validate_root_scope` call, or
    /// a `StandardTool::scoped_paths` override (the seven `ssh_file_*` tools
    /// below declare their paths that way), without adding the tool here fails
    /// the build rather than silently leaving that tool unscoped.
    const ROOT_SCOPED_TOOLS: &'static [&'static str] = &[
        "ssh_download",
        "ssh_file_chmod",
        "ssh_file_chown",
        "ssh_file_diff",
        "ssh_file_patch",
        "ssh_file_read",
        "ssh_file_stat",
        "ssh_file_template",
        "ssh_file_write",
        "ssh_files_write",
        "ssh_find",
        "ssh_ls",
        "ssh_sync",
        "ssh_upload",
    ];

    /// Largest result this server will seal into a `requestState`.
    ///
    /// The state round-trips through the client, so a result bigger than this
    /// buys a summary at the price of shipping the whole output there and back.
    /// Above the cap the summary is simply skipped and the raw result returned
    /// — the same outcome a client that declares no `sampling` already gets.
    ///
    /// 48 KiB of serialized JSON: comfortably above the 40000-char default
    /// output cap, and well under any plausible message limit.
    const MAX_SEALED_RESULT_BYTES: usize = 48 * 1024;

    /// `requestState` context key holding a finished result.
    const SEALED_RESULT: &'static str = "result";

    /// Answer a retry from the result sealed into its own `requestState`.
    ///
    /// This is the half of the MRTR round trip that makes `ToolContext::
    /// request_summary` correct rather than merely conformant. Re-running the
    /// tool would summarise one run and display another; carrying the finished
    /// result means the remote command runs exactly once.
    fn resume_sealed_result(
        &self,
        call_params: &ToolCallParams,
        session: Option<&SessionContext>,
    ) -> SealedResume {
        let Some(state) = call_params.request_state.as_deref() else {
            return SealedResume::None;
        };
        let Some(answers) = call_params.input_responses.as_ref() else {
            return SealedResume::None;
        };
        // Only a state that actually carries a result is ours to answer. Every
        // other retry — a confirmation, a roots answer — falls through to the
        // gate, which verifies the same state itself.
        if !answers
            .keys()
            .any(|k| k.starts_with(MrtrSlot::SAMPLE_KEY_PREFIX))
        {
            return SealedResume::None;
        }

        let principal = request_principal(session);
        let digest = params_digest(&json!({
            "name": call_params.name,
            "arguments": call_params.arguments,
        }));
        let context = match self
            .request_state
            .verify(state, principal, "tools/call", &digest)
        {
            Ok(context) => context,
            Err(err) => {
                warn!(reason = ?err, "Rejected a requestState carrying a sealed result");
                return SealedResume::BadState(err.client_message());
            }
        };
        let Some(sealed) = context.get(Self::SEALED_RESULT) else {
            return SealedResume::None;
        };
        let Ok(sealed) = serde_json::from_value::<SealedResult>(sealed.clone()) else {
            // The state verified, so this is our own encoding failing to
            // round-trip rather than tampering. Fall through and let the call
            // run again: a duplicate run of a read-only diagnostic beats
            // refusing a request whose signature was good.
            error!("A sealed result failed to decode; falling through to a fresh run");
            return SealedResume::None;
        };

        let mut result = sealed.into_result();
        for (key, answer) in answers {
            if !key.starts_with(MrtrSlot::SAMPLE_KEY_PREFIX) {
                continue;
            }
            if let Some(text) = super::protocol::sampling_answer_text(answer) {
                result = Self::append_summary(result, text);
            }
        }
        SealedResume::Done(Box::new(result))
    }

    /// Append an LLM summary to a finished result.
    ///
    /// One implementation, where thirteen identical copies used to live in the
    /// handlers. They all built the same thing — the text content concatenated,
    /// a `=== LLM SUMMARY ===` marker, the summary — and preserved
    /// `structuredContent` and `isError`. The marker is kept byte-for-byte so
    /// anything downstream that greps for it still matches.
    fn append_summary(result: ToolCallResult, summary: &str) -> ToolCallResult {
        let mut text = String::new();
        for content in &result.content {
            if let ToolContent::Text { text: t } = content {
                text.push_str(t);
            }
        }
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str("\n=== LLM SUMMARY ===\n");
        text.push_str(summary);

        // NOTE: same as `SealedResult::into_result` — this rebuilds the result,
        // so every field a client reads must be copied by hand.
        // `remote_exit_code` is one (it is the daemon path's exit code), and
        // the summary is appended AFTER a sealed result is unsealed, so this
        // is the last place it could be lost.
        let mut enriched = ToolCallResult::text(text);
        enriched.structured_content = result.structured_content;
        enriched.is_error = result.is_error;
        enriched.remote_exit_code = result.remote_exit_code;
        enriched
    }

    /// Turn a recorded request into an `InputRequiredResult`, sealing the
    /// finished result so the retry need not re-run the tool.
    ///
    /// `None` when nothing was recorded, or when the result is too large to
    /// seal — in which case the caller returns it unenriched, which is what a
    /// client that cannot sample already receives.
    fn seal_for_input(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        digest: &str,
        session: Option<&SessionContext>,
        result: &ToolCallResult,
    ) -> Option<InputRequiredResult> {
        if ctx.mrtr.is_empty() {
            return None;
        }
        let pending = ctx.mrtr.take();
        let sealed = serde_json::to_value(SealedResult::of(result)).ok()?;
        if serde_json::to_vec(&sealed).map_or(usize::MAX, |v| v.len())
            > Self::MAX_SEALED_RESULT_BYTES
        {
            debug!(
                tool = tool_name,
                "Result too large to seal into a requestState; returning it without a summary"
            );
            return None;
        }

        let state = self.request_state.issue(
            request_principal(session),
            "tools/call",
            digest,
            json!({ Self::SEALED_RESULT: sealed }),
        );
        Some(InputRequiredResult::with_requests(pending, state))
    }

    /// Decide whether a `tools/call` may proceed, needs input, or is refused.
    ///
    /// # Why this is not a blocking call any more
    ///
    /// It used to send `elicitation/create` as a server-initiated JSON-RPC
    /// request and await the answer inline. 2026-07-28 deleted that pattern
    /// outright: *"Servers MUST send server-to-client requests (such as
    /// `roots/list`, `sampling/createMessage`, or `elicitation/create`) using
    /// the MRTR pattern. The previous pattern of server-initiated requests is
    /// no longer supported. This is a breaking change."* A conforming client is
    /// under no obligation to answer a request the server invents, so the
    /// operator's confirmation gate was resting on a mechanism that could
    /// silently stop working.
    ///
    /// Now the server RETURNS an [`InputRequiredResult`] and the client retries
    /// the same call under a new id with the answers attached. Nothing has run
    /// by the time this fires — it sits ahead of argument execution, ahead of
    /// task promotion, and ahead of any audit write — so replaying the whole
    /// call on the retry is free of side effects. That is what makes these
    /// callers convertible at all, and it is why `ToolContext::sample` is not
    /// among them.
    ///
    /// # Both questions in ONE round trip
    ///
    /// A destructive tool that also takes a path needs a confirmation AND the
    /// client's roots. They are asked together, because `inputRequests` is a
    /// map and asking twice would make the operator answer, wait, and answer
    /// again — the incremental-challenge shape the spec calls out as degrading
    /// the user experience.
    ///
    /// # The check that matters
    ///
    /// `inputResponses` are honoured ONLY when accompanied by a `requestState`
    /// this server signed for THIS principal and THIS exact call. Without that
    /// binding a client could post
    /// `inputResponses: {"confirm_destructive": {"action": "accept"}}` on the
    /// first try and confirm on the user's behalf, and could hand itself an
    /// arbitrary root set to widen its own scoping. The state is the evidence;
    /// the answers alone are not.
    async fn check_destructive_elicitation(
        &self,
        call_params: &ToolCallParams,
        session: Option<&SessionContext>,
    ) -> ConfirmGate {
        let tool_name = call_params.name.as_str();
        let principal = request_principal(session);
        // The "identifier for the originating request" the spec asks be bound
        // into the state. Tool name AND arguments: same tool with different
        // arguments is a different operation, so a confirmation for
        // `ssh_exec rm /tmp/x` must not authorise `ssh_exec rm /`.
        // `inputResponses`, `requestState` and `_meta` are excluded by
        // construction — all three differ between the original and the retry.
        let digest = params_digest(&json!({
            "name": tool_name,
            "arguments": call_params.arguments,
        }));

        // ONE verification for every question this call asks. Answers arriving
        // without a state that verifies are not answers — they are a client's
        // opinion about what it should be allowed to do.
        let answers = match call_params.request_state.as_deref() {
            Some(state) => {
                if let Err(err) = self
                    .request_state
                    .verify(state, principal, "tools/call", &digest)
                {
                    warn!(
                        tool = tool_name,
                        reason = ?err,
                        "Rejected a requestState on a tools/call"
                    );
                    return ConfirmGate::BadState(err.client_message());
                }
                call_params.input_responses.clone().unwrap_or_default()
            }
            None => serde_json::Map::new(),
        };

        let mut pending = serde_json::Map::new();

        match self
            .confirmation_needed(call_params, session, &answers)
            .await
        {
            Confirmation::NotRequired | Confirmation::Granted => {}
            Confirmation::Refused(message) => return ConfirmGate::Refuse(message),
            Confirmation::Ask(request) => {
                pending.insert(Self::CONFIRM_KEY.to_string(), request);
            }
        }

        let mut roots = Vec::new();
        if Self::ROOT_SCOPED_TOOLS.contains(&tool_name)
            && session.is_some_and(SessionContext::supports_roots)
        {
            if let Some(answer) = answers.get(Self::ROOTS_KEY) {
                // A malformed `ListRootsResult` yields no roots, which means no
                // scoping — the same place a client that declares nothing ends
                // up, and not a refusal: roots are advisory, and failing the
                // call because the client's answer was odd would be worse than
                // the scoping it buys.
                roots = serde_json::from_value::<RootsListResult>(answer.clone())
                    .map_or_default(|r| r.roots);
            } else {
                pending.insert(
                    Self::ROOTS_KEY.to_string(),
                    json!({ "method": "roots/list", "params": {} }),
                );
            }
        }

        if pending.is_empty() {
            return ConfirmGate::Proceed { roots };
        }
        let state = self.request_state.issue(
            principal,
            "tools/call",
            &digest,
            json!({ "tool": tool_name }),
        );
        ConfirmGate::NeedInput(Box::new(InputRequiredResult::with_requests(pending, state)))
    }

    /// The destructive-confirmation half of [`Self::check_destructive_elicitation`].
    async fn confirmation_needed(
        &self,
        call_params: &ToolCallParams,
        session: Option<&SessionContext>,
        answers: &serde_json::Map<String, Value>,
    ) -> Confirmation {
        let require = {
            let cfg = self.config.read().await;
            cfg.security.require_elicitation_on_destructive
        };
        if !require {
            return Confirmation::NotRequired;
        }
        let tool_name = call_params.name.as_str();
        if !super::registry::tool_annotations(tool_name)
            .destructive_hint
            .unwrap_or(false)
        {
            return Confirmation::NotRequired;
        }

        if let Some(answer) = answers.get(Self::CONFIRM_KEY) {
            // BOTH halves, via one predicate: the action must be `accept` AND
            // the form's `confirm` must be true. Reading only the action would
            // take an accepted form with the box left unticked as consent —
            // which is the check the blocking implementation already made, and
            // which is easy to lose when the transport changes underneath it.
            if super::elicitation::destructive_confirmation_granted(answer) {
                return Confirmation::Granted;
            }
            // Fail closed. `decline` and `cancel` get their own wording because
            // they are the user's own answer; anything unrecognised is refused
            // too, because treating what is not a recognised refusal as consent
            // is how a confirmation gate becomes a rubber stamp.
            return Confirmation::Refused(match answer.get("action").and_then(Value::as_str) {
                Some("decline") => {
                    format!("User declined execution of destructive tool `{tool_name}`.")
                }
                Some("cancel") => {
                    format!("User cancelled confirmation for destructive tool `{tool_name}`.")
                }
                _ => format!(
                    "Confirmation for destructive tool `{tool_name}` was not granted; the \
                     operation was not run."
                ),
            });
        }

        // Fail closed without a session, exactly as before. The gate cannot
        // prove the caller can be asked, so it does not run the tool. Note this
        // is what makes the HTTP transport refuse destructive tools outright
        // today: ordinary POSTs dispatch with no session.
        let Some(session) = session else {
            return Confirmation::Refused(format!(
                "Tool `{tool_name}` is destructive and `require_elicitation_on_destructive` is \
                 enabled, but no session context is available — the operation cannot be confirmed."
            ));
        };
        // "Servers MUST NOT send an `inputRequests` that the client has not
        // declared support for in its capabilities. For example, if a client
        // does not declare support for `elicitation`, the server MUST NOT
        // include any `elicitation/create` requests in the `inputRequests`
        // field." So this is a MUST NOT on the wire, not only a local policy —
        // and the refusal is still the fail-closed one, because a client that
        // cannot be asked cannot confirm.
        if !session.supports_elicitation() {
            return Confirmation::Refused(format!(
                "Tool `{tool_name}` is destructive and `require_elicitation_on_destructive` is \
                 enabled, but the client did not declare the `elicitation` capability on this \
                 request. Either declare it in `_meta` or set \
                 `security.require_elicitation_on_destructive: false`."
            ));
        }

        let summary = call_params.arguments.as_ref().map_or_else(
            || "(no arguments)".to_string(),
            |v| {
                let s = serde_json::to_string(v).unwrap_or_default();
                // Truncate by CHARACTERS: `&s[..300]` panics when byte 300
                // lands inside a multi-byte char (accented args are routine),
                // and `panic = "abort"` in the release profile turns that into
                // a full server kill.
                if s.chars().count() > SUMMARY_MAX_CHARS {
                    format!("{}… (truncated)", truncate_chars(&s, SUMMARY_MAX_CHARS))
                } else {
                    s
                }
            },
        );

        let elicit = super::elicitation::confirm_destructive_request(
            tool_name,
            &summary,
            plan_command_from_args(call_params.arguments.as_ref()),
        );
        match serde_json::to_value(&elicit) {
            Ok(value) => {
                Confirmation::Ask(json!({ "method": "elicitation/create", "params": value }))
            }
            Err(e) => {
                error!(error = %e, "Failed to build the confirmation request");
                Confirmation::Refused(format!(
                    "Could not build a confirmation prompt for `{tool_name}`; the operation was \
                     not run."
                ))
            }
        }
    }

    async fn create_tool_context(
        &self,
        cancel_token: Option<tokio_util::sync::CancellationToken>,
        progress_token: Option<Value>,
        session: Option<&SessionContext>,
    ) -> ToolContext {
        // Read config snapshot
        let mut config_snapshot = {
            let guard = self.config.read().await;
            guard.clone()
        };

        // Resolve the `client_overrides` profile from THIS request's
        // `io.modelcontextprotocol/clientInfo` (MCP 2026-07-28). Modern
        // clients never send `initialize`, so the handshake-time resolution
        // in `handle_initialize` never runs for them and the profile would
        // otherwise be silently ignored.
        if let Some(name) = session.and_then(SessionContext::request_client_name) {
            config_snapshot.limits.max_output_chars = config_snapshot
                .limits
                .effective_max_output_chars(Some(name));
        }

        // Apply per-session runtime override to the snapshot so handlers
        // see THIS session's effective value (FIND-033 audit 2026-05-09).
        // Applied AFTER the per-request profile above: `runtime_max_output`
        // is written by an explicit operator action (`ssh_config_set`) or by
        // a legacy `initialize`, and either must beat a name-matched profile.
        if let Some(s) = session
            && let Some(runtime_val) = *s.runtime_max_output.read().await
        {
            config_snapshot.limits.max_output_chars = runtime_val;
        }

        let mut ctx = ToolContext::new(
            Arc::new(config_snapshot),
            Arc::clone(&self.validator),
            Arc::clone(&self.sanitizer),
            Arc::clone(&self.audit_logger),
            Arc::clone(&self.history),
            Arc::clone(&self.connection_pool),
            Arc::clone(&self.execute_use_case),
            Arc::clone(&self.rate_limiter),
            Arc::clone(&self.session_manager),
        );
        ctx.tunnel_manager = Arc::clone(&self.tunnel_manager);
        ctx.output_cache = Some(Arc::clone(&self.output_cache));
        // Per-session runtime override slot exposed to `ssh_config_set`
        // (FIND-033 audit 2026-05-09). When the writer mutates this slot,
        // subsequent `create_tool_context` calls on the SAME session pick
        // up the new value — and only this session's tool calls are
        // affected.
        if let Some(s) = session {
            ctx.runtime_max_output_chars = Some(Arc::clone(&s.runtime_max_output));
        }
        // `ctx.roots` is deliberately NOT filled from the session here. Roots
        // are per-REQUEST in this revision — they arrive as the answer to a
        // `roots/list` `inputRequest` on the retry of the call that needs them
        // — and copying a previous request's answer forward is precisely what
        // "Servers MUST NOT rely on prior requests over the same connection to
        // establish context" forbids. `handle_tools_call` sets it from the
        // verified answer; every other caller leaves it empty, which means no
        // scoping, which is what `validate_root_scope` already does with an
        // empty list.
        ctx.metrics = Some(Arc::clone(&self.metrics));
        ctx.cancel_token = cancel_token;
        ctx.notification_tx = session.map(|s| s.notification_tx.clone());
        ctx.progress_token = progress_token;
        // Per-session capabilities (Vuln 9 audit 2026-05-09): the server no
        // longer holds global `client_supports_*` flags. Snapshot the
        // current session's flags into `ToolContext`; default to `false`
        // when no session handle is available (legacy non-MCP code paths).
        ctx.client_supports_elicitation = session.is_some_and(SessionContext::supports_elicitation);
        ctx.client_supports_sampling = session.is_some_and(SessionContext::supports_sampling);
        ctx
    }

    /// Run the server over stdio (reading JSON-RPC from stdin, writing
    /// responses to stdout).
    ///
    /// This is a thin wrapper around [`Self::serve`] that plugs in the
    /// default [`StdioTransport`]. It exists so existing entry points
    /// (binary `main.rs`, tests) keep working unchanged while the daemon
    /// path can use [`Self::serve`] with a different transport.
    ///
    /// # Arguments
    ///
    /// * `audit_task` — optional background task for async audit logging.
    /// * `config_path` — optional path to config file for hot-reload support.
    ///
    /// # Errors
    ///
    /// Propagates any I/O error from the transport or its sessions.
    pub async fn run(
        self: Arc<Self>,
        audit_task: Option<AuditWriterTask>,
        config_path: Option<&Path>,
    ) -> Result<()> {
        let transport = StdioTransport::new();
        self.serve(transport, audit_task, config_path).await
    }

    /// Serve MCP requests over an arbitrary [`Transport`].
    ///
    /// Generic entry point that drives the accept loop: one `Session`
    /// per client, one spawned task per session. Cleanup tasks and the
    /// config watcher are owned by this method (global to the server
    /// instance, shared across all sessions).
    ///
    /// # Arguments
    ///
    /// * `transport` — any type implementing [`Transport`]. For stdio
    ///   this yields a single session and then `None`; for a Unix
    ///   socket listener it yields one session per client connection.
    /// * `audit_task` — optional audit writer background task.
    /// * `config_path` — optional config path for hot-reload watching.
    ///
    /// # Shutdown
    ///
    /// After the accept loop ends and the in-flight sessions are drained,
    /// this tears down the global state in a fixed order, and **every step of
    /// it is bounded** — on the transports whose accept loop ends on a
    /// shutdown signal, which today means the daemon socket. Stdio ends on
    /// EOF and its session drain stays open-ended by design, because for it
    /// "nobody is talking any more" is the normal state and not a shutdown.
    /// The steps: the sessions (2 s, then their reader loops are
    /// cancelled, then 4 s, then aborted), the cleanup loops (aborted),
    /// `close_all` on the tunnel / session / connection managers (2 s each,
    /// see `RESOURCE_CLOSE_GRACE`), the transport, and last the audit
    /// channel closed and its writer joined (2 s). **14 s in all**, a
    /// constant with no term in the number of sessions or connections —
    /// plus `Transport::shutdown`, which this code does not bound but which
    /// is synchronous in both in-tree implementations. The audit writer comes
    /// last because every step before it can still log, and it is closed
    /// rather than dropped because clones of the `Arc<AuditLogger>` outlive
    /// this function. Before the audit-integrity wave the writer's
    /// `JoinHandle` was discarded here, so whatever was still queued when the
    /// process exited was lost without a word — and the whole of this block
    /// was unbounded, so `daemon stop` could leave a daemon no signal could
    /// then kill.
    ///
    /// Returning is what triggers all of that, and nothing in this function
    /// listens for a signal. The caller decides: the daemon cancels the
    /// transport's shutdown token on SIGINT or SIGTERM, stdio ends on EOF.
    /// **An `abort()` on this future skips the whole block.** Of the seven
    /// tests in `tests/daemon_integration.rs`, three end their `run_daemon`
    /// future with `abort()` and so measure no part of it, two never start a
    /// server at all, and **two drive this block to its end** by cancelling
    /// the transport's shutdown token instead:
    /// `serve_returns_only_after_the_audit_lines_are_on_disk` and
    /// `a_silent_connected_client_cannot_hold_the_shutdown`. Recount this
    /// split before trusting it: it was already wrong once, in the form "the
    /// daemon tests measure no part of this block" — true when written, and a
    /// trap from the first test that drove the block to its end.
    ///
    /// **What can still be lost, and it is not any of the above:** every
    /// dispatched request runs in a bare `tokio::spawn` — the per-request
    /// task in `serve_session_with_context` and the
    /// `io.modelcontextprotocol/tasks` worker in `handle_tools_call_async`
    /// alike. Neither is in a vec or a `JoinSet`, both hold a
    /// `ToolContext` and therefore a clone of the `Arc<AuditLogger>`, and
    /// one still running when this function closes the channel logs to
    /// `tracing` and not to the file. The request task is covered for about
    /// the 2 s + 4 s of the session drain (its `Sender` clone is what the
    /// session waits on); the tasks worker is not waited on at all.
    ///
    /// Which leaves an asymmetry worth stating rather than discovering:
    /// **`ssh_exec command='sleep 20'` is abandoned after a few seconds,
    /// while `ssh_session_exec command='sleep 600'` used to hold the whole
    /// shutdown for ten minutes** — because the latter's handler holds
    /// `SessionManager`'s lock and `close_all` queued behind it. The bound on
    /// `close_all` makes the two behave alike: both are abandoned. That is a
    /// deliberate choice of a bounded shutdown over a complete trail; see
    /// `RESOURCE_CLOSE_GRACE`.
    ///
    /// **What an abandoned call leaves behind is no longer nothing.** Its own
    /// event is still lost, and that loss is not the one it looks like: the
    /// event is built after the command returns, so an abandoned call never
    /// constructed one. In its place this teardown writes a line of its own —
    /// `event_type: "command_interrupted"`, `tool_name: "<shutdown>"`, no
    /// exit code and no duration — one per call still registered, from
    /// `Self::audit_interrupted_in_flight`, immediately before the channel is
    /// closed. "A command started and we will never know how it finished" is
    /// a fact, and a trail that drops it says instead that nothing happened.
    ///
    /// # Errors
    ///
    /// Returns an error only if the transport itself produces one.
    /// Per-session I/O errors are logged and close that session
    /// without aborting the accept loop.
    pub async fn serve<T: Transport>(
        self: Arc<Self>,
        mut transport: T,
        audit_task: Option<AuditWriterTask>,
        config_path: Option<&Path>,
    ) -> Result<()> {
        // Spawn audit writer task if enabled (global, shared). The handle is
        // KEPT, unlike the cleanup handles below: this one is closed and
        // joined at the end of the function, never aborted (see there).
        let audit_writer = audit_task.map(|task| tokio::spawn(task.run()));

        // Spawn cleanup tasks (global, shared across sessions), plus the
        // resource-update watch loop that feeds
        // `notifications/resources/updated` to live subscriptions.
        let cleanup_handles = self.spawn_global_tasks();

        // Start config watcher. The watcher holds a closure that reads
        // the *current* `notification_tx` from the server each time a
        // reload fires — this keeps A.2 regression-free for stdio
        // (single session) and A.3 will make it per-session aware.
        let _config_watcher = config_path.and_then(|path| self.spawn_config_watcher(path));

        info!("Bridge MCP server starting...");

        // Accept loop: one session at a time, spawn into a JoinSet so we
        // can drain in-flight sessions before tearing down shared state.
        // Without the drain, a single-session transport like stdio would
        // exit `serve()` immediately after accept() returns None, killing
        // the spawned `serve_session` task before it has read a single
        // byte from stdin.
        let mut sessions: JoinSet<()> = JoinSet::new();
        // Backstop for the session reader loops. Not a cancellation of the
        // sessions: nothing fires it unless the bounded drain below gives up.
        let session_shutdown = tokio_util::sync::CancellationToken::new();
        while let Some(session) = transport.accept().await {
            let server = Arc::clone(&self);
            let backstop = session_shutdown.clone();
            sessions.spawn(async move {
                server.serve_session(session, backstop).await;
            });
        }

        info!("Transport accept loop ended, draining in-flight sessions");

        // TWO shapes, because `accept()` returning `None` does not mean the
        // same thing on both transports, and conflating them breaks one or
        // the other.
        //
        // On the daemon socket it means "you were asked to stop", and a
        // session whose client is connected and silent parks on
        // `reader.recv()` for ever — so an unbounded join here let
        // `daemon stop` leave a daemon that NO signal could then kill:
        // measured on the real binary, `Daemon stopped.` printed, the log
        // stopping at the line above, the process still alive 16 s later, a
        // second `daemon stop` with no effect. It was invisible before this
        // wave only because SIGTERM was unhandled and killed the process
        // outright — and tokio's SIGTERM handler is permanent ("the default
        // platform behavior will NOT be reset"), so that escape is gone for
        // good.
        //
        // On stdio it means "there is only ever one session", and that
        // session is the whole conversation: bounding it would end
        // `bridge-mcp serve` a couple of seconds after start-up.
        if transport.shutdown_requested() {
            Self::drain_sessions_bounded(&mut sessions, &session_shutdown).await;
        } else {
            Self::drain_sessions(&mut sessions).await;
        }

        info!("All sessions drained, shutting down");

        // Shutdown global resources.
        for h in cleanup_handles {
            h.abort();
        }
        // Each one BOUNDED, and the reason is in `RESOURCE_CLOSE_GRACE`:
        // `session_manager.close_all()` takes the lock that
        // `SessionManager::exec` holds for the whole of a remote command, so
        // unbounded it reopened — through another door — exactly the defect
        // the session drain above closes: `daemon stop` printing
        // `Daemon stopped.` with exit 0 over a daemon that then lived on for
        // the command's timeout.
        // One line per tunnel still open, written from HERE and not from
        // inside the manager: `TunnelManager` lives in `src/domain/`, which
        // `tests/architecture_rules.rs::domain_security_import_limited_to_execute_command`
        // forbids from importing `crate::security` — see
        // `audit_tunnels_at_shutdown`. Sessions audit themselves, because
        // `SessionManager` is an adapter and its reaper runs where no caller
        // can see it.
        let open_tunnels = self.tunnel_manager.list().await;
        self.audit_tunnels_at_shutdown(&open_tunnels);
        Self::close_bounded("tunnels", self.tunnel_manager.close_all()).await;
        Self::close_bounded("sessions", self.session_manager.close_all()).await;
        Self::close_bounded("connection pool", self.connection_pool.close_all()).await;
        transport.shutdown().await;

        // Audit writer LAST, and in two steps. Last because every teardown
        // step above can still log. Two steps because the writer's loop ends
        // only when the channel closes, and dropping this `Arc<Self>` would
        // not close it: clones of the `Arc<AuditLogger>` live in the tool
        // contexts handed to background tasks. So close the channel
        // explicitly, then join — joining a writer that is still blocked on
        // `recv()` would just burn the whole timeout.
        //
        // Joined, never `abort()`ed: the write runs in a `spawn_blocking`
        // followed by `rotate_if_needed`, so an abort loses the event in
        // flight and the rotation it was about to trigger. That is why this
        // handle is not in `cleanup_handles`.
        // Last thing written before the channel closes: one line per tool
        // call this teardown abandoned. It MUST be here and not one statement
        // later — see `audit_interrupted_in_flight`.
        self.audit_interrupted_in_flight();
        self.close_audit();
        crate::security::drain_audit_writer(audit_writer).await;

        Ok(())
    }

    /// Join every in-flight session task, logging the ones that panicked.
    ///
    /// Cancel-safe, because `JoinSet::join_next` is: the bounded caller drops
    /// this future on a timeout and calls it again afterwards, and no session
    /// is lost between the two.
    async fn drain_sessions(sessions: &mut JoinSet<()>) {
        while let Some(res) = sessions.join_next().await {
            if let Err(e) = res
                && !e.is_cancelled()
            {
                error!(error = %e, "session task failed");
            }
        }
    }

    /// [`Self::drain_sessions`] with a bound, for a transport that said it
    /// was asked to stop.
    ///
    /// Same three steps, same reasoning and in the same order as the
    /// per-session writer backstop in [`Self::serve_session_with_context`]:
    /// wait for the natural drain FIRST, because a client that is still
    /// reading its replies should get them; only then cancel the reader
    /// loops; and bound that too, because a session must not be able to hang
    /// teardown by ignoring the cancellation either.
    ///
    /// `JoinSet::shutdown` is the last resort, and it is an `abort` — which
    /// is acceptable here and nowhere near the audit writer: a session task
    /// owns no `spawn_blocking` and no rotation, and the audit drain still
    /// runs afterwards, in `serve`.
    async fn drain_sessions_bounded(
        sessions: &mut JoinSet<()>,
        backstop: &tokio_util::sync::CancellationToken,
    ) {
        if tokio::time::timeout(SESSION_DRAIN_GRACE, Self::drain_sessions(sessions))
            .await
            .is_ok()
        {
            return;
        }

        warn!(
            grace_s = SESSION_DRAIN_GRACE.as_secs(),
            "Sessions did not end on their own; cancelling their reader loops"
        );
        backstop.cancel();

        if tokio::time::timeout(SESSION_BACKSTOP_GRACE, Self::drain_sessions(sessions))
            .await
            .is_err()
        {
            warn!(
                grace_s = SESSION_BACKSTOP_GRACE.as_secs(),
                "Sessions ignored cancellation, aborting them"
            );
            sessions.shutdown().await;
        }
    }

    /// Run one pool's `close_all` under [`RESOURCE_CLOSE_GRACE`], warning and
    /// moving on if it does not finish.
    ///
    /// Abandoning the future mid-flight is safe and is the point: the values
    /// it had already drained are dropped with it, which closes their
    /// transports anyway, and nothing it has not reached yet is touched. The
    /// process is on its way out.
    async fn close_bounded<F>(resource: &str, closing: F)
    where
        F: std::future::Future<Output = ()>,
    {
        if tokio::time::timeout(RESOURCE_CLOSE_GRACE, closing)
            .await
            .is_err()
        {
            warn!(
                resource,
                grace_s = RESOURCE_CLOSE_GRACE.as_secs(),
                "Shutdown gave up closing this resource gracefully; the process is \
                 exiting, so its connections are dropped instead"
            );
        }
    }

    /// Close this server's audit channel so its writer task can be joined.
    ///
    /// [`Self::serve`] does this inline; the HTTP transport
    /// (`crate::mcp::transport::http::serve`) needs it from the outside,
    /// because it owns the writer handle but hands the `Arc<McpServer>` to
    /// the axum router. `pub(crate)`: this is a shutdown step, not something
    /// a request handler may call.
    pub(crate) fn close_audit(&self) {
        self.audit_logger.close();
    }

    /// Write one audit line for every tool call still in flight, saying the
    /// process stopped before it finished — no exit code, no duration.
    ///
    /// **This has to build the event, not merely flush one**, and that is the
    /// measurement the obvious fix fails on. A tool call's audit event is
    /// constructed at step 12 or 13 of the `standard_tool` pipeline, i.e.
    /// strictly AFTER the remote command returns (step 8, "Log intent", is a
    /// bare `info!` and no `AuditEvent` exists at that point). So a command
    /// abandoned by the bounded teardown does not lose a queued event: it
    /// never had one. Holding the audit channel open longer would recover
    /// nothing at all.
    ///
    /// **Called immediately before `close_audit()`, on both of the teardowns
    /// that have one**, and nowhere else: after the channel is closed
    /// `AuditLogger::log` still writes its `tracing` line and the file sink
    /// is gone, so a line emitted later is silently not in `audit.log` —
    /// which is the exact failure mode this method exists to remove.
    ///
    /// **Conditional on there being something, and that is a contract rather
    /// than an optimisation.** Four assertions elsewhere count the lines in
    /// `audit.log` exactly after `serve` returns — two in
    /// `tests/daemon_integration.rs` (`DRAIN_TEST_CALLS`, then exactly 1),
    /// one in `crate::mcp::transport::http`, one in `src/cli/runner.rs` —
    /// and an unconditional line would redden all four while proving
    /// nothing. An empty registry is also the normal case: the ordinary
    /// shutdown has nothing in flight and must stay silent.
    ///
    /// **ZERO `<shutdown>` LINES DOES NOT PROVE ZERO ABANDONED CALLS**, and
    /// that is the inference this docstring exists to forbid. Two steps of
    /// the teardown run BEFORE this snapshot and both can empty the registry
    /// first:
    ///
    /// 1. `for h in cleanup_handles { h.abort(); }` kills the five background
    ///    loops, unbounded and without a word. A handler running inside one
    ///    of them is dropped by that abort, its claim's `Drop` removes the
    ///    entry, and nothing is written by either mechanism. Bounding that
    ///    abort would reopen the unbounded wait the teardown bound exists to
    ///    close, so it stays as it is.
    /// 2. `session_manager.close_all()` closes the SSH session **under a live
    ///    handler**. That handler's `exec` then fails, it writes its own
    ///    `Error` line through `log_failure`, which COUNTS the write and
    ///    leaves the entry in place. So this call still gets a
    ///    `<shutdown>` line, now with `events_recorded: 1` beside its own
    ///    `Error` line — a reader sees both what failed and that the process
    ///    stopped before the call returned. (Until round 2 the facade
    ///    REMOVED the entry, so this path wrote no `<shutdown>` line at all
    ///    and this paragraph said the nominal `daemon stop` probably wrote
    ///    zero of them. That mechanism is gone; the sentence is not what it
    ///    was.)
    ///
    /// So the population this line enumerates is "calls still registered at
    /// the moment of the snapshot", which is narrower than "calls abandoned
    /// by the shutdown". No test drives `serve` or `serve_with_shutdown` end
    /// to end (that needs a slow command in a real handler, so a remote
    /// host); the tests call this method directly and the ordering inside
    /// both teardowns is pinned as source text.
    ///
    /// **A call that has already written some of its lines is still reported,
    /// and round 2 is why that had to change.** For one revision the
    /// handler's own audit write REMOVED the entry, which made a multi-event
    /// call unreportable from its first event on: a shutdown between host 1
    /// and host 2 of an `ssh_metrics_multi` found an empty registry and said
    /// nothing, while hosts 2..N wrote into a channel `close_audit()` had
    /// closed. Nothing false, a line **missing** — this task's own defect,
    /// reintroduced by its own fix. A write now only increments
    /// `InFlightCall::events_recorded`, and this method copies it onto the
    /// line as a FIELD — one stable `reason` plus a count, which reads two
    /// ways: nothing was recorded, or N were recorded and the call had not
    /// returned. Both are true statements; a count inside the sentence (which
    /// is what an earlier revision wrote) made a `jq` consumer regex an
    /// integer out of prose.
    ///
    /// **One new availability risk, in kind and not in degree.**
    /// `AuditWriterTask` calls `rotate_if_needed()` after EVERY event it
    /// writes, and this emission is now the last write before
    /// `close_audit()`. So a teardown that used to write nothing can now
    /// trigger a rotation **and its retention sweep** — a `read_dir` plus a
    /// `remove_file` per expired archive — inside `DRAIN_TIMEOUT`'s 2 s. On a
    /// large or slow archive directory that sweep can exceed the budget:
    /// `drain_audit_writer` warns and returns, and the rotation in progress
    /// is lost. The volume itself is negligible (at most
    /// `max_concurrent_commands` lines, once per process lifetime), so this
    /// is about *when* a rotation can happen, not how often.
    pub(crate) fn audit_interrupted_in_flight(&self) {
        let stranded = self.in_flight.take_all();
        if stranded.is_empty() {
            return;
        }

        warn!(
            count = stranded.len(),
            "Stopping with tool calls still in flight; auditing each as interrupted"
        );
        for call in stranded {
            // `self.execute_use_case`, not a per-call one: this write is the
            // shutdown's own, so it must not count itself against anybody's
            // claim. `log_interrupted` is the one facade that never claims.
            self.execute_use_case.log_interrupted(
                &call.host,
                &call.operation,
                call.events_recorded,
            );
        }
    }

    /// One audit line per tunnel the shutdown is about to abort.
    ///
    /// **Written from the adapter, by the caller, and that is a layering
    /// decision rather than a convenience.** `TunnelManager` is in
    /// `src/domain/use_cases/tunnel.rs`, and
    /// `tests/architecture_rules.rs::domain_security_import_limited_to_execute_command`
    /// allows `use crate::security::` in `execute_command.rs` only — so a
    /// logger inside the manager would redden that test. The letter-of-the-law
    /// escape exists (the rule's scanner only reads lines beginning
    /// `use crate::`, so an inline `crate::security::…` path would pass while
    /// violating it) and is not taken. `TunnelManager` is unchanged by this
    /// wave, which also leaves wave 4's leak fix where it lives — on the
    /// handler side of `ssh_tunnel_create`, whose `abort_handle` is what the
    /// port-rebinding fixture depends on.
    ///
    /// `list()` rather than a return value from `close_all`: `close_all`'s
    /// signature is pinned as source text by
    /// `every_close_all_in_the_teardown_is_bounded`, which looks for the
    /// literal `self.tunnel_manager.close_all()`.
    ///
    /// **Not wrapped in `close_bounded`, and it does not need to be.** The
    /// session manager's lock is held for the whole of a remote command,
    /// which is why its `close_all` is bounded; `TunnelManager`'s mutex is
    /// never held across an `await` in any of `register` / `list` / `close` /
    /// `close_all`, so `list()` cannot park on a live handler. A fourth
    /// `Self::close_bounded(` in `serve` would also redden the guard named
    /// above, which counts exactly three.
    ///
    /// **What the line claims is the decision, not a completed teardown.**
    /// `close_all` is `drain()` + `abort()`, and `spawn_forwarding_task`'s
    /// own doc states the semantics: the port is released when the runtime
    /// drops the future, not when `abort` returns, and a per-connection
    /// subtask already spawned holds its own. So this records "the shutdown
    /// gave up this tunnel", which is what was true at that instant.
    ///
    /// Two things it does not cover, said rather than implied. The window
    /// between `list()` and `close_all()` is not locked, so a tunnel
    /// registered in between is aborted without a line — the accept loop has
    /// already ended, so the only writer left would be a handler still
    /// running inside an aborted cleanup task. And the HTTP transport calls
    /// neither this nor the tunnel pool's teardown at all, so a tunnel
    /// opened over HTTP is destroyed by process exit with nothing recorded
    /// anywhere. **No grep is cited for that**, and the omission is the
    /// point: the citation that used to be here counted a literal in a file
    /// whose comments then contained it, which is the fourth recurrence of
    /// that defect in this release. The re-derivable form, if you want one,
    /// strips comments before counting — it is written out once, in
    /// `crate::mcp::transport::http`'s own teardown comment, rather than
    /// copied to every place that states the fact.
    pub(crate) fn audit_tunnels_at_shutdown(&self, tunnels: &[crate::domain::TunnelInfo]) {
        if tunnels.is_empty() {
            return;
        }

        warn!(
            count = tunnels.len(),
            "Stopping with tunnels still open; auditing each as destroyed by the shutdown"
        );
        for tunnel in tunnels {
            // Straight to the logger: `reaped_event` already fixes the
            // `event_type`, the `result` and the `tool_name` this line can
            // have, so there is nothing for a facade to decide. Going
            // through `ExecuteCommandUseCase` would also add a sixth
            // `claim_this_write()` and redden
            // `every_writing_facade_claims_before_it_logs` for a line the
            // in-flight registry has no business counting.
            self.audit_logger.log(
                crate::security::RESOURCE_REAPER_TOOL,
                crate::security::reaped_event(
                    // The ENUM, not the string `"shutdown"` this used to
                    // pass: one wire literal, one source. The type is what
                    // makes that enforceable from a module that cannot see
                    // the reaper.
                    crate::security::ReapReason::Shutdown,
                    "tunnel_id",
                    &tunnel.id,
                    &tunnel.host,
                    tunnel.created_at.elapsed(),
                ),
            );
        }
    }

    /// Assemble every process-global background task: the cleanup loops
    /// plus the resource-update watch.
    ///
    /// Split out of [`Self::serve`] so the composition is drivable from a
    /// test. `serve()` needs a transport and an accept loop, so nothing
    /// could assert that the watch handle really joins the vec shutdown
    /// aborts — deleting the `push` reddened nothing.
    ///
    /// The audit writer is NOT one of them, and that is the point of the
    /// split's sibling: it is spawned by `serve()` itself and joined there,
    /// because this vec's contract is "abort on shutdown" and aborting the
    /// writer loses the event in its `spawn_blocking`.
    fn spawn_global_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = self.spawn_cleanup_tasks();
        handles.push(self.spawn_resource_update_watch());
        handles
    }

    /// Spawn the resource-update watch loop.
    ///
    /// Deliberately NOT part of [`Self::spawn_cleanup_tasks`]: that
    /// function's contract (and its test) is "one loop per expiring
    /// resource", and this loop expires nothing. It is appended to the
    /// same handle vec in `serve()` so shutdown aborts it too.
    ///
    /// The loop does no work at all while nobody is subscribed, and emits
    /// nothing for `history://` while the bridge is idle.
    fn spawn_resource_update_watch(&self) -> tokio::task::JoinHandle<()> {
        let subscriptions = self.subscriptions.clone();
        let history = Arc::clone(&self.history);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(RESOURCE_WATCH_INTERVAL);
            let mut last_revision = history.revision();
            loop {
                interval.tick().await;
                watch_once(&subscriptions, &history, &mut last_revision);
            }
        })
    }

    /// Spawn the four per-server cleanup tasks (session manager, task
    /// store, output cache, connection pool) and return their join handles
    /// so the serve loop can abort them on shutdown.
    fn spawn_cleanup_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let cleanup_sm = Arc::clone(&self.session_manager);
        let sm_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_mins(1));
            loop {
                interval.tick().await;
                cleanup_sm.cleanup().await;
            }
        });

        let cleanup_ts = Arc::clone(&self.task_store);
        let ts_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_mins(1));
            loop {
                interval.tick().await;
                cleanup_ts.cleanup().await;
            }
        });

        let cleanup_oc = Arc::clone(&self.output_cache);
        let oc_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_mins(1));
            loop {
                interval.tick().await;
                cleanup_oc.cleanup().await;
            }
        });

        let cleanup_cp = Arc::clone(&self.connection_pool);
        let cp_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_mins(1));
            loop {
                interval.tick().await;
                cleanup_cp.cleanup().await;
            }
        });

        vec![sm_handle, ts_handle, oc_handle, cp_handle]
    }

    /// Start a config file watcher that publishes `list_changed`
    /// notifications on reload.
    ///
    /// FIND-034 (audit 2026-05-09) replaced a single global sender with a
    /// fanout, so the reload reached every live session. MCP 2026-07-28
    /// narrows that again: a server MUST NOT deliver a notification type
    /// nobody subscribed to. The reload therefore publishes through
    /// [`SubscriptionRegistry`], which delivers only to the subscriptions
    /// that named each topic in `subscriptions/listen` — a session that
    /// never subscribed now receives nothing at all.
    fn spawn_config_watcher(&self, path: &Path) -> Option<ConfigWatcher> {
        let subscriptions = self.subscriptions.clone();
        let on_reload: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            subscriptions.publish_topic(NotificationTopic::ToolsListChanged);
            subscriptions.publish_topic(NotificationTopic::ResourcesListChanged);
        });

        ConfigWatcher::with_notifications(
            path,
            Arc::clone(&self.config),
            Some(Arc::clone(&self.validator)),
            on_reload,
        )
        .map_err(|e| {
            warn!(error = %e, "Failed to start config watcher, hot-reload disabled");
            e
        })
        .ok()
    }

    /// Methods that must never queue behind the command-concurrency
    /// semaphore.
    ///
    /// G-1 (audit 2026-08-19): `limits.max_concurrent_commands` exists to
    /// cap concurrent *command execution*. Applying it to every method
    /// froze whole sessions, because the reader loop acquires the permit
    /// BEFORE it spawns the handler — so N parked `tasks/result` long polls
    /// (N = the limit, 5 by default) meant the client's next message was
    /// never read at all. Measured: N=4 still answered a control-plane
    /// probe; N=5 answered neither the probe nor `tasks/cancel` — the one
    /// request that could have released the parked polls — and was still
    /// dead after 208 s. (The audit's probe was `ping`; 2026-07-28 deleted
    /// that method, so the exemption is now `tasks/*` only. The freeze it
    /// prevents is unchanged.)
    ///
    /// `tasks/result` was deleted in 3.0.0, so that exact scenario is no
    /// longer reachable; the measurement is recorded as the historical
    /// reason the exemption exists, not as a description of any method
    /// this server still dispatches. The exemption itself still earns its
    /// keep: task WORKERS legitimately hold all N permits during normal
    /// operation, and the control plane must stay answerable through it.
    ///
    /// No `tasks/*` method does remote work, so exempting them costs no
    /// concurrency budget. Task-augmented `tools/call` work is governed
    /// instead by the permit the task worker itself takes in
    /// `handle_tools_call_async`.
    fn is_concurrency_exempt(method: &str) -> bool {
        method.starts_with("tasks/")
    }

    /// Drive one full client session: spawn a per-session writer task,
    /// then run the reader loop dispatching JSON-RPC requests.
    ///
    /// The writer is moved into its own `tokio::spawn` so it can run
    /// concurrently with the reader; notifications and responses are
    /// multiplexed through the `mpsc::Sender<WriterMessage>` that
    /// [`Self::notification_tx`] caches for this session.
    ///
    /// Allocates the per-session bundle — pending-requests map (Vuln 8),
    /// active-requests map (FIND-038), notification tx, runtime override slot
    /// (FIND-033), roots vec (FIND-037) — and hands it to
    /// [`Self::serve_session_with_context`], which is the whole of the
    /// behaviour. The split exists so a test can hold a handle on that bundle;
    /// see that function's docs.
    ///
    /// `backstop` is [`Self::serve`]'s session-shutdown token: it is only
    /// cancelled if the bounded drain there gives up, and it is the ONLY way
    /// out of the reader loop other than the client closing its end.
    async fn serve_session(
        self: Arc<Self>,
        session: Session,
        backstop: tokio_util::sync::CancellationToken,
    ) {
        let (tx, rx) = mpsc::channel::<WriterMessage>(100);
        let session_ctx = SessionContext::new(tx);
        self.serve_session_with_context(session, session_ctx, rx, backstop)
            .await;
    }

    /// [`Self::serve_session`] with the per-session bundle supplied by the
    /// caller.
    ///
    /// THE SEAM EXISTS FOR ONE GUARANTEE THAT HAD NO OTHER WITNESS. An
    /// accepted `subscriptions/listen` must keep its request `id` registered
    /// in `active_requests` for the lifetime of the subscription — that is
    /// what lets `notifications/cancelled` find and close it. `serve_session`
    /// built the bundle internally and never exposed it, so no test could
    /// name the map, and the obligation sat unpinned. Not for want of trying:
    /// there is nothing to assert on from the outside, because the guarantee
    /// is precisely that something INVISIBLE stays present.
    ///
    /// Same shape and same remedy as `live_subscription_count`, added so a
    /// test could prove the HTTP stream guard actually fires.
    ///
    /// Taking the `Receiver` too, rather than creating the channel here, keeps
    /// `notification_tx` and the writer's `rx` two halves of ONE channel — a
    /// seam that let a caller pass a bundle wired to a different channel would
    /// be a way to build a session whose notifications go nowhere.
    ///
    /// A test that keeps a whole `SessionContext` clone also keeps a
    /// `notification_tx` clone, which is a sender the teardown census counts:
    /// the writer will not see `None` and teardown takes its bounded 2s path.
    /// Clone the one field under test (`ActiveRequests` is `Clone` and holds
    /// no sender) rather than the bundle.
    #[allow(clippy::too_many_lines)]
    async fn serve_session_with_context(
        self: Arc<Self>,
        session: Session,
        session_ctx: SessionContext,
        mut rx: mpsc::Receiver<WriterMessage>,
        backstop: tokio_util::sync::CancellationToken,
    ) {
        let tx = session_ctx.notification_tx.clone();

        // Writer task: consume the channel, forward every message to
        // the session's writer half. The writer is moved in here; it
        // cannot be shared (SessionWriter is Send but not Sync).
        let mut session_writer = session.writer;
        // The writer had exactly two exits: `rx.recv()` yielding `None`, and a
        // send error. Neither is under the server's control. A sink that never
        // fails a send — which is every long-lived stream whose peer has
        // stopped reading without closing, and both test writers — leaves the
        // task alive for as long as any `Sender` clone survives, and the
        // teardown below could only DETACH it.
        //
        // The token is a third exit, used only as a backstop: teardown still
        // waits for the natural drain first, because cancelling immediately
        // would discard messages already queued for a client that is still
        // reading them.
        let writer_shutdown = tokio_util::sync::CancellationToken::new();
        let writer_token = writer_shutdown.clone();
        let writer_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = writer_token.cancelled() => break,
                    msg = rx.recv() => match msg {
                        Some(msg) => {
                            if let Err(e) = session_writer.send(msg).await {
                                error!(error = %e, "Session writer failed, closing");
                                break;
                            }
                        }
                        None => break,
                    },
                }
            }
        });

        // Reader loop: pull parsed messages from the session reader
        // and dispatch them exactly like the legacy stdin loop.
        let mut reader = session.reader;
        info!("MCP session started");

        // `reader.recv()` had exactly ONE exit: the client closing its end.
        // A client that stays connected and says nothing parks this loop for
        // ever, and `serve`'s drain waits on it — which is how `daemon stop`
        // could leave a daemon alive that no signal would then kill. The
        // token is a second exit, used only as a backstop: `serve` waits for
        // the natural end first, exactly as this function's own writer
        // teardown does, and cancels only if that wait runs out.
        //
        // `biased;` with the token first: once teardown has decided to stop,
        // a client that keeps writing must not be able to keep the loop
        // alive by starving the other branch.
        while let Some(msg_result) = tokio::select! {
            biased;
            () = backstop.cancelled() => {
                info!("Session reader cancelled by shutdown backstop");
                None
            }
            msg = reader.recv() => msg,
        } {
            let message = match msg_result {
                Ok(m) => m,
                Err(e) => {
                    // The reader hands back the JSON-RPC error to answer with,
                    // already discriminated: `-32700` for malformed JSON,
                    // `-32600` for an array body. Re-deriving it here would
                    // flatten both into a parse error again.
                    error!(code = e.code, reason = %e.message, "Rejecting incoming line");
                    let response = JsonRpcResponse::error(None, e);
                    let _ = tx.send(WriterMessage::Response(Box::new(response))).await;
                    continue;
                }
            };

            let Some(request) = Self::route_incoming_message(message, &session_ctx) else {
                continue;
            };

            // Acquire permit (blocks if at concurrency limit).
            // Control-plane methods are exempt — see
            // `is_concurrency_exempt` for why blocking here is a
            // whole-session freeze and not just a queue.
            let permit = if Self::is_concurrency_exempt(&request.method) {
                None
            } else if let Ok(permit) = self.concurrent_limit.clone().acquire_owned().await {
                Some(permit)
            } else {
                error!("Semaphore closed unexpectedly");
                break;
            };

            let server = Arc::clone(&self);
            let tx = tx.clone();

            // Register the request so `notifications/cancelled`
            // can find its `CancellationToken`. We normalize
            // the id to a String the same way
            // `route_incoming_message` does.
            let request_id: Option<String> = request.id.as_ref().map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            });
            let cancel_token = request_id
                .as_ref()
                .map(|id| session_ctx.active_requests.register(id.clone()));
            // Kept alongside the token moved into the handler below
            // so the send site can confirm the token ACTUALLY fired
            // — see `should_write_back`.
            let cancel_token_for_suppression = cancel_token.clone();
            let rid_cleanup = request_id;
            let session_ctx_for_task = session_ctx.clone();

            // Attach request-scoped tracing fields. `.instrument()`
            // (not `.entered()`) because `EnteredSpan` is not
            // `Send` and can't cross await points in a spawned
            // task.
            let span = tracing::info_span!(
                "mcp.request",
                id = ?rid_cleanup,
                method = %request.method,
            );
            tokio::spawn(
                async move {
                    let Some(response) = server
                        .handle_request_with_cancel(
                            request,
                            cancel_token,
                            Some(&session_ctx_for_task),
                        )
                        .await
                    else {
                        // A live `subscriptions/listen`: MCP
                        // 2026-07-28 requires the request `id` to
                        // stay alive for the lifetime of the
                        // subscription and to be answered only at
                        // graceful teardown, so nothing is written
                        // now. The id is deliberately left
                        // registered in `active_requests` too —
                        // unregistering it is exactly the "keep the
                        // id alive" rule inverted, and keeping it
                        // is what lets `notifications/cancelled`
                        // close the subscription.
                        drop(permit);
                        return;
                    };
                    let token_was_cancelled = cancel_token_for_suppression
                        .as_ref()
                        .is_some_and(tokio_util::sync::CancellationToken::is_cancelled);
                    if McpServer::should_write_back(&response, token_was_cancelled) {
                        let _ = tx.send(WriterMessage::Response(Box::new(response))).await;
                    } else {
                        debug!(
                            id = ?rid_cleanup,
                            "Suppressing response for a cancelled request"
                        );
                    }
                    if let Some(rid) = rid_cleanup {
                        session_ctx_for_task.active_requests.unregister(&rid);
                    }
                    drop(permit);
                }
                .instrument(span),
            );
        }

        info!("Client disconnected, session ending");

        // Drop every subscription this session opened. This is also the
        // first step of the G-15 teardown below: a live subscription holds
        // its own clone of `tx`, so the channel cannot close while any
        // remain. The spec's "never deliver an unrequested notification
        // type" invariant is only maintainable if dead subscriptions cannot
        // linger behind a reused channel.
        //
        // NO GRACEFUL-CLOSURE RESPONSE IS SENT HERE, AND THAT IS THE
        // CONFORMANT CHOICE — not an omission, which is what it looks like.
        //
        // Subscriptions says a server that ends a subscription "on its own
        // initiative (for example, during shutdown)" SHOULD answer the
        // original `subscriptions/listen` with `{"resultType": "complete",
        // "_meta": {"io.modelcontextprotocol/subscriptionId": <id>}}` before
        // closing the stream. That response is what distinguishes a clean end
        // from a drop: "a transport that closes without it indicates an
        // unexpected disconnect, which the client MAY treat as a trigger to
        // reconnect."
        //
        // This line is reached when `reader.recv()` returned `None` — stdin
        // EOF, socket closed, client gone. That is the spec's THIRD ending,
        // "the underlying transport closes", of which it says outright: "an
        // abrupt transport drop, which carries no response". Emitting here
        // would tell a client that reconnects on an unclean close that the
        // close was clean, which is the one thing this response exists to
        // discriminate — and it would write to a channel whose reader has
        // already gone.
        //
        // The server has no path of its OWN today: `serve()` ends its accept
        // loop and then blocks draining live sessions, so a session only ever
        // ends because its client ended it, and the HTTP side's
        // `SubscriptionStreamGuard` fires when the response body is dropped,
        // which is the same event. The SHOULD has no site to apply to. When
        // one is added — a shutdown signal that closes live sessions — that is
        // where the completion result belongs, and `remove_for_tx` will need
        // to return the ids it removed rather than a count.
        //
        // `a_transport_drop_closes_a_subscription_without_a_response` pins
        // this, so a future graceful-closure implementation cannot quietly
        // acquire the abrupt-drop case as well.
        self.subscriptions.remove_for_tx(&tx);

        // G-15: the writer task's `rx.recv()` yields `None` only when EVERY
        // sender clone is gone. The audit counted three — the local `tx`,
        // the clone inside `session_ctx`, and the clone owned by
        // `FanoutGuard`. The fanout was deleted with the subscriptions work,
        // so two remain here, plus any the registry held until the sweep
        // above.
        //
        // The census is larger than "three clones", and the difference
        // matters: `SessionContext::notification_tx` is a bare `Sender`, not
        // an `Arc`, and `SessionContext` derives `Clone` — so EVERY clone of
        // the bundle mints another sender. Per-request scoping
        // (`with_request_meta`), each dispatched request's
        // `session_ctx_for_task`, each batch task, each request's
        // `ProgressReporter` and `McpLogger`, and the detached task worker in
        // `handle_tools_call_async` all hold one. (This list named
        // `spawn_fetch_roots` until the audit-honesty wave; that function was
        // deleted with the MRTR cut and `grep -rn spawn_fetch_roots src/`
        // returned this comment and nothing else.)
        // The last of those is the longest-lived by far — it parks on
        // `concurrent_limit.acquire_owned()` BEFORE running the tool, so it
        // can outlive the client by the length of the queue ahead of it. It
        // is the concrete reason the bounded wait below exists.
        drop(tx);
        drop(session_ctx);

        // Wait for the natural drain first: the writer should see `None` once
        // the last straggler drops its clone, and flush whatever is queued on
        // the way out.
        let mut writer_handle = writer_handle;
        if tokio::time::timeout(std::time::Duration::from_secs(2), &mut writer_handle)
            .await
            .is_ok()
        {
            return;
        }

        // It did not. Previously this branch just logged and ABANDONED the
        // task, which is how a writer whose sink never fails outlives its
        // session indefinitely. Tell it to stop, then bound that too — a
        // wedged sink must not be able to hang teardown either.
        warn!("Session writer did not drain within 2s, cancelling it");
        writer_shutdown.cancel();
        if tokio::time::timeout(std::time::Duration::from_secs(1), &mut writer_handle)
            .await
            .is_err()
        {
            warn!("Session writer ignored cancellation, aborting");
            writer_handle.abort();
        }
    }

    /// How many subscriptions are live, across all sessions.
    ///
    /// Exists so an HTTP test can prove the STREAM GUARD actually fires. That
    /// guarantee has no other observable: the guard runs on `Drop`, and
    /// without a count the only way to "test" it would be to assert the guard
    /// exists, which asserts nothing about whether it runs.
    ///
    /// `feature = "http"` as well as `test`, for the same reason as
    /// `remove_subscriptions_for_tx` below: that HTTP test is the only caller,
    /// so a default-feature test build compiled this with nobody calling it.
    #[cfg(all(test, feature = "http"))]
    pub(crate) fn live_subscription_count(&self) -> usize {
        self.subscriptions.len()
    }

    /// Drop every subscription registered against `tx`.
    ///
    /// `serve_session` reaches the registry directly, because it owns the
    /// session and the teardown. The HTTP transport does not: an accepted
    /// `subscriptions/listen` there lives for exactly as long as its SSE
    /// response body, so the cleanup belongs to a guard owned by the STREAM.
    /// This is the seam that lets the guard do it without exposing the
    /// registry itself.
    ///
    /// Gated on the feature that owns the only caller: `serve_session` reaches
    /// `remove_for_tx` directly, so without the HTTP transport compiled in this
    /// method has no callers at all and `dead_code` fires on a default build.
    #[cfg(feature = "http")]
    pub(crate) fn remove_subscriptions_for_tx(&self, tx: &mpsc::Sender<WriterMessage>) -> usize {
        self.subscriptions.remove_for_tx(tx)
    }

    /// Whether a finished request's response should be written back.
    ///
    /// MCP: after a `notifications/cancelled`, the receiver SHOULD NOT send
    /// a result or an error for the cancelled request id. Returning the
    /// -32800 envelope violated that. The envelope is still built inside
    /// `handle_tools_call` — the HTTP transport has no cancellation
    /// notification path and needs a terminal answer — so the suppression
    /// lives here, at the stdio write site.
    fn should_send_response(response: &JsonRpcResponse) -> bool {
        response
            .error
            .as_ref()
            .is_none_or(|e| e.code != CANCELLED_ERROR_CODE)
    }

    /// Whether a finished request's response should be written back, given
    /// whether its own per-request `CancellationToken` actually fired.
    ///
    /// `should_send_response` alone keys on the error CODE. That is correct
    /// today only because `CANCELLED_ERROR_CODE` has exactly one producer:
    /// the token registered for this request id, fired by
    /// `notifications/cancelled` (see `handle_cancellation_notification`).
    /// Requiring `token_was_cancelled` too means a future -32800 producer
    /// unrelated to a real cancellation cannot silently vanish here.
    fn should_write_back(response: &JsonRpcResponse, token_was_cancelled: bool) -> bool {
        Self::should_send_response(response) || !token_was_cancelled
    }

    /// Parse one line as a single JSON-RPC message.
    ///
    /// Returns the JSON-RPC error to answer with, rather than a
    /// `serde_json::Error`, because the two failures here are NOT the same
    /// failure and the caller cannot tell them apart from a parse error alone:
    /// a syntactically valid array is well-formed JSON that this protocol has
    /// no shape for, and answering `-32700 Parse error` to it would tell a
    /// client its JSON was malformed when it was not.
    ///
    /// JSON-RPC batching was removed in revision 2025-06-18 and 2026-07-28
    /// does not bring it back: `JSONRPCMessage` is `JSONRPCRequest |
    /// JSONRPCNotification | JSONRPCResponse` — three object types, no array
    /// form — and the word "batch" does not appear anywhere in the published
    /// schema. Until 3.0.0 this function accepted an array on stdio and the
    /// daemon socket while the HTTP transport refused one, which made the
    /// server's own answer depend on which door the client knocked at.
    pub fn parse_incoming(trimmed: &str) -> std::result::Result<JsonRpcMessage, JsonRpcError> {
        let trimmed = trimmed.trim_start();
        if trimmed.starts_with('[') {
            return Err(JsonRpcError::invalid_request(
                "an MCP message must be a single JSON-RPC request or notification; \
                 JSON-RPC batching was removed in revision 2025-06-18",
            ));
        }
        serde_json::from_str(trimmed)
            .map_err(|e| JsonRpcError::parse_error(format!("Invalid JSON: {e}")))
    }

    /// Route a single incoming message: client response or client request.
    ///
    /// Returns `Some(JsonRpcRequest)` if it's a request to be dispatched,
    /// or `None` if it was handled inline (e.g., a client response or notification).
    ///
    /// The `session_pending` argument is the per-session pending-requests
    /// map (Vuln 8 audit 2026-05-09). Client responses to server-initiated
    /// requests are resolved against THIS session's map only — a different
    /// client on the same daemon cannot resolve a request another session
    /// initiated.
    ///
    /// The `session_active_requests` argument is the per-session
    /// active-requests map (FIND-038 audit 2026-05-09). Client cancel
    /// notifications are dispatched against THIS session's map only — a
    /// different client cannot cancel a request another session is
    /// running.
    /// Synchronous by design (audit 2026-08-02): this runs inside
    /// `serve_session`'s reader loop, so anything awaited here stalls the
    /// only task able to read the client's next message. Work that needs
    /// to await — including the `roots/list` round-trip — is spawned.
    fn route_incoming_message(
        message: JsonRpcMessage,
        session: &SessionContext,
    ) -> Option<JsonRpcRequest> {
        // A message with no method is a RESPONSE, and this server no longer
        // issues anything for a client to respond to.
        //
        // It used to be routed to the pending-requests map that resolved
        // server-initiated `elicitation/create`, `sampling/createMessage` and
        // `roots/list` calls. 2026-07-28 deleted that pattern — server-to-client
        // requests travel as `inputRequests` inside an `InputRequiredResult`
        // now, and their answers come back as `inputResponses` on the client's
        // RETRY of its own request, which is an ordinary request with a method.
        //
        // Dropped rather than answered: JSON-RPC 2.0 has no reply to a
        // Response, and a client sending one is either speaking an older
        // revision or confused.
        if message.method.is_none() {
            debug!(
                id = ?message.id,
                "Ignoring a JSON-RPC response: this server initiates no requests"
            );
            return None;
        }

        // Handle client notifications (no response needed per JSON-RPC 2.0)
        if message.method.as_deref() == Some("notifications/cancelled") {
            Self::handle_cancellation_notification(
                &session.active_requests,
                message.params.as_ref(),
            );
            return None;
        }

        // Anything still here with no `id` is a JSON-RPC Notification we do
        // not act on — `notifications/progress` against a server-issued
        // progressToken is the reachable case. JSON-RPC 2.0 §4.1 forbids
        // replying to a Notification; the old code fell through and built a
        // request whose response carried no id at all.
        if message.id.is_none() {
            debug!(
                method = message.method.as_deref().unwrap_or("<none>"),
                "Ignoring unhandled JSON-RPC notification (no id, no response sent)"
            );
            return None;
        }

        // It's a client request — convert to JsonRpcRequest
        Some(JsonRpcRequest {
            jsonrpc: message.jsonrpc,
            id: message.id,
            method: message.method.unwrap_or_default(),
            params: message.params,
        })
    }

    /// Handle a single JSON-RPC request and return the response.
    ///
    /// This is the public stable API — it always calls the dispatch with
    /// `cancel_token = None`, meaning cancellation is not wired for this
    /// request. The stdio `run()` loop uses the internal
    /// `handle_request_with_cancel` variant to honor MCP
    /// `notifications/cancelled`.
    ///
    /// Server-to-client features (elicitation, sampling) are unavailable on
    /// this code path because no per-session pending-requests map is
    /// supplied. Use [`Self::serve`] / `Self::serve_session` (private) for full
    /// MCP feature support.
    /// The `tasks/*` methods a client may only use after declaring the
    /// extension ON THE REQUEST.
    ///
    /// Named methods, never the `tasks/` PREFIX. `tasks/list` and
    /// `tasks/result` were deleted in 3.0.0 and must keep answering `-32601`
    /// to everyone: a prefix gate would tell a non-declaring client to declare
    /// a capability that would not make those methods exist. The prefix is
    /// right for `is_concurrency_exempt`, which is about scheduling; it is
    /// wrong here, where the answer has to distinguish "you may not" from
    /// "there is no such thing".
    const TASK_METHODS_REQUIRING_EXTENSION: [&'static str; 3] =
        ["tasks/get", "tasks/update", "tasks/cancel"];

    pub async fn handle_request(&self, request: JsonRpcRequest) -> JsonRpcResponse {
        let id = request.id.clone();
        self.handle_request_with_cancel(request, None, None)
            .await
            .unwrap_or_else(|| {
                // Only `subscriptions/listen` yields no response, and only
                // once it has actually registered — which needs a session.
                // This entry point passes `None`, so listen is refused with
                // -32600 long before that point and this arm is dead.
                //
                // AN EARLIER VERSION OF THIS COMMENT PREDICTED OTHERWISE, and
                // the prediction is worth keeping because it was wrong in an
                // instructive way. It said the HTTP transport would be given a
                // session and that this arm would go live "the moment it
                // lands". It landed. The arm is still dead — because HTTP does
                // not reach listen through THIS signature at all. It calls
                // `handle_request_with_cancel` directly, honours
                // `ListenOutcome::Streaming` itself, and answers with an SSE
                // body. Giving a transport a session was never what would
                // revive this arm; only `handle_request` itself starting to
                // supply one would.
                //
                // It MUST stay an error and MUST NOT become a fabricated
                // success. Returning a synthesized `result` here would
                // silently reintroduce the exact defect this refactor
                // removed — an immediate answer to a request the spec says
                // must stay open until graceful teardown. A caller that
                // needs a live subscription has to go through a path that
                // can honour `ListenOutcome::Streaming`, not through here.
                // No `unreachable!()`: panicking a third-party transport is
                // worse than answering it honestly.
                JsonRpcResponse::error(
                    id,
                    JsonRpcError::invalid_request(
                        "subscriptions/listen requires a session-aware transport",
                    ),
                )
            })
    }

    /// Dispatch a JSON-RPC request with an optional cancellation token
    /// and an optional per-session notification sender.
    ///
    /// The token is propagated to `handle_tools_call` (synchronous path),
    /// where it reaches the `ToolContext` so long-running handlers can race
    /// their SSH work against `token.cancelled()`.
    ///
    /// The `notification_tx` channel lets tool handlers send
    /// server-initiated messages (elicitation, sampling, progress,
    /// logging) back to *this specific client session* — which is the
    /// critical bit for multi-session transports like the daemon Unix
    /// socket, where a global sender would race across clients.
    ///
    /// Other methods ignore the token either because they are fast
    /// (tools/list, prompts/get, resources/read) or because they have their
    /// own cancellation mechanism (tools/call async via `tasks/cancel`).
    ///
    /// Returns `None` for the one method that has no immediate response:
    /// a successful `subscriptions/listen` keeps its request `id` open for
    /// the lifetime of the subscription (see [`ListenOutcome`]).
    /// The dispatch itself. Wrapped by [`Self::handle_request_with_cancel`],
    /// which stamps `serverInfo` on whatever this returns — do not call this
    /// directly, or the result goes out unidentified.
    async fn dispatch_request(
        &self,
        request: JsonRpcRequest,
        cancel_token: Option<tokio_util::sync::CancellationToken>,
        session: Option<&SessionContext>,
    ) -> Option<JsonRpcResponse> {
        let id = request.id.clone();

        // Per-request `_meta` envelope (MCP 2026-07-28). Parsed ONCE here,
        // at the single dispatch chokepoint, and attached to a per-request
        // clone of the session bundle. Every downstream consumer already
        // receives `Option<&SessionContext>`, so no handler signature
        // changes. Parsing must happen before `handle_tools_call`, which
        // consumes `params` by value into `ToolCallParams`.
        let request_meta = RequestMeta::from_params(request.params.as_ref());

        // C3: 2026-07-28 marks TWO `_meta` keys `Required: Yes` on every
        // client-to-server request — `protocolVersion` and
        // `clientCapabilities` — and the absence of either makes the request
        // MALFORMED: "A request missing any required field is malformed; the
        // server MUST reject it with JSON-RPC error code `-32602` (Invalid
        // params). On HTTP, the response status MUST be `400 Bad Request`."
        // So this is a malformed-request refusal, not a capability-specific
        // one. `clientInfo` and `logLevel` are `Required: No` and are not
        // gated here.
        //
        // The predicate reads `request.params` rather than the scoped session
        // below, and that is load-bearing rather than stylistic: the scoped
        // session is built with `session.map(..)`, so on the HTTP transport
        // and the stdio BATCH path — both of which reach here through
        // `handle_request` with `session: None` — the envelope is never
        // parsed at all. A gate hung off `SessionContext` would be inert
        // exactly where the HTTP `400` is required.
        //
        // Ahead of the `-32021` tasks gate on purpose. `-32021` answers "you
        // did not declare capability X" and presumes a well-formed envelope;
        // when the envelope itself is absent, "add the envelope" is the
        // actionable first step, and the message names the key.
        if let Some(msg) =
            missing_required_envelope_field(&request.method, id.is_some(), request.params.as_ref())
        {
            return Some(JsonRpcResponse::error(
                id,
                JsonRpcError::invalid_params(msg),
            ));
        }

        // The envelope's protocol revision was PARSED AND THEN READ BY
        // NOBODY. `RequestMeta::protocol_version` had no production consumer
        // at all — the only `unsupported_protocol_version` call site reads
        // `params.protocolVersion`, the LEGACY handshake field — so a Modern
        // client declaring `"1999-01-01"` was served normally on both
        // transports, and the release notes claiming otherwise were false on
        // both.
        //
        // This arm answers DECLARED-and-unsupported only. The ABSENT case is
        // no longer its problem: it is a malformed envelope and C3 above
        // already refused it `-32602`, per the per-request protocol fields
        // table that marks `protocolVersion` `Required: Yes`. An earlier
        // revision of this comment left absence permissive on the reasoning
        // that "nothing in this tree establishes it as mandatory" — the table
        // does, and it was simply not read.
        //
        // The two errors stay distinct because they tell a client different
        // things. `-32602` says "you sent no version"; `-32022` says "you sent
        // one I do not speak" and carries `data.supported` so the client can
        // pick another. Collapsing them would hand a recoverable client the
        // unrecoverable message.
        //
        // Two methods are exempt from THIS check, and the list is not the one
        // the presence gate above uses (`VERSION_SUPPORT_EXEMPT_METHODS`).
        // `server/discover` must answer a DISCOVERY RESULT even to a client
        // declaring a version this server does not speak, because that result
        // is where the client reads `supportedVersions` and picks one — the
        // probe says "if the server returns a discovery result, it is modern
        // and the client should select a mutually supported version".
        // Refusing it would deny the client the very list it needs to
        // recover. Its envelope must still be present: C3 above has already
        // refused a discover without one. `initialize` is refused from its
        // own arm, whatever revision it names.
        if !VERSION_SUPPORT_EXEMPT_METHODS.contains(&request.method.as_str())
            && let Some(declared) = request_meta.protocol_version.as_deref()
            && !SUPPORTED_PROTOCOL_VERSIONS.contains(&declared)
        {
            return Some(JsonRpcResponse::error(
                id,
                JsonRpcError::unsupported_protocol_version(declared),
            ));
        }

        let scoped_session = session.map(|s| s.with_request_meta(request_meta));
        let session = scoped_session.as_ref();

        // The tasks extension is gated per REQUEST: "Servers MUST return this
        // error for non-declaring clients issuing `tasks/get`,
        // `tasks/update`, and `tasks/cancel` requests", and "Servers MUST NOT
        // infer capabilities from prior requests" — so a declaration made on
        // an earlier request, or at a handshake, grants nothing here.
        //
        // Ahead of the match, so that a `tasks/*` method cannot be added below
        // without meeting this list.
        if Self::TASK_METHODS_REQUIRING_EXTENSION.contains(&request.method.as_str())
            && !Self::request_declares_tasks_extension(session)
        {
            return Some(JsonRpcResponse::error(
                id,
                JsonRpcError::missing_required_client_capability(&json!({
                    "extensions": { super::protocol::extensions::TASKS: {} }
                })),
            ));
        }

        // `subscriptions/listen` is the only method with no immediate
        // result, so it is dispatched before the response-returning match
        // rather than inside it. Handling it here — at the shared
        // chokepoint — fixes stdio and any future streaming transport at
        // once, instead of leaving each transport to re-derive the rule.
        if request.method == "subscriptions/listen" {
            return match self
                .handle_subscriptions_listen(id, request.params, session)
                .await
            {
                ListenOutcome::Rejected(response) => Some(*response),
                ListenOutcome::Streaming { subscription_id } => {
                    debug!(
                        subscription_id = %subscription_id,
                        "subscriptions/listen registered; holding its request id open until teardown"
                    );
                    None
                }
            };
        }

        Some(match request.method.as_str() {
            "server/discover" => self.handle_discover(id, session).await,
            "initialize" => Self::handle_initialize(id, request.params.as_ref()),
            "tools/list" => self.handle_tools_list(id, request.params.as_ref()).await,
            "tools/call" => {
                self.handle_tools_call(id, request.params, cancel_token, session)
                    .await
            }
            "prompts/list" => self.handle_prompts_list(id),
            "prompts/get" => self.handle_prompts_get(id, request.params).await,
            "resources/list" => self.handle_resources_list(id).await,
            "resources/read" => self.handle_resources_read(id, request.params).await,
            // No `tasks/result` and no `tasks/list` arm: MCP 2026-07-28 has
            // neither method. `tasks/result`'s payload is inlined into the
            // `tasks/get` below; `tasks/list` was removed deliberately, so
            // that a server cannot leak one caller's task ids to another
            // (spec 5.15, cross-caller correlation). Both names now fall
            // through to -32601 like any other unknown method.
            "tasks/get" => self.handle_tasks_get(id, request.params).await,
            "tasks/update" => self.handle_tasks_update(id, request.params).await,
            "tasks/cancel" => self.handle_tasks_cancel(id, request.params).await,
            // The 2025-06-18 schema (and Modern after it) names this
            // method `completion/complete`, singular. The plural spelling
            // was a 2.2.0 compatibility alias for one release; 3.0.0 is
            // Modern-only, so it is gone.
            "completion/complete" => self.handle_completions_complete(id, request.params),
            "resources/templates/list" => self.handle_resource_templates_list(id),
            _ => {
                error!(method = %request.method, "Unknown method");
                JsonRpcResponse::error(id, JsonRpcError::method_not_found(&request.method))
            }
        })
    }

    /// Dispatch a request and stamp server identity on the result.
    ///
    /// 2026-07-28: *"Servers **SHOULD** include the following
    /// `io.modelcontextprotocol/*` field in every result's `_meta`, unless
    /// specifically configured not to do so, to identify themselves without
    /// relying on any prior connection state"* — the field being
    /// `io.modelcontextprotocol/serverInfo`.
    ///
    /// "Every result" is the whole point, and is why this wraps the dispatch
    /// instead of living inside it: the protocol is stateless, a client may
    /// interleave unrelated requests on one transport, and nothing else on the
    /// wire says which server answered. Before this, only `server/discover`
    /// identified itself — so a client that cached discovery and then only
    /// called tools had no per-response evidence of who it was talking to.
    ///
    /// Stamped here, at the single chokepoint both transports funnel through,
    /// rather than at the ~43 result sites, for the same reason `resultType`
    /// is stamped in `JsonRpcResponse::success`: a universal rule enforced
    /// per-site is a rule one site will miss silently.
    pub(crate) async fn handle_request_with_cancel(
        &self,
        request: JsonRpcRequest,
        cancel_token: Option<tokio_util::sync::CancellationToken>,
        session: Option<&SessionContext>,
    ) -> Option<JsonRpcResponse> {
        self.dispatch_request(request, cancel_token, session)
            .await
            .map(Self::stamp_server_info)
    }

    /// Insert `_meta["io.modelcontextprotocol/serverInfo"]` into a result that
    /// does not already carry it.
    ///
    /// Three deliberate non-actions:
    ///
    /// - An ERROR response is untouched. The rule says "every result's
    ///   `_meta`", and an error carries no `result` member to hold one.
    /// - `server/discover` is untouched, because its result already sets the
    ///   key — with the rich form (description, icons, website). `or_insert`
    ///   never overwrites, so discovery keeps the identity it built.
    /// - A non-object `result`, or an `_meta` that is somehow not an object,
    ///   is left alone rather than reshaped.
    fn stamp_server_info(mut response: JsonRpcResponse) -> JsonRpcResponse {
        let Some(Value::Object(result)) = response.result.as_mut() else {
            return response;
        };
        let meta = result
            .entry("_meta")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Value::Object(meta) = meta {
            meta.entry(super::request_meta::keys::SERVER_INFO)
                .or_insert_with(Self::result_server_info);
        }
        response
    }

    /// The identity stamped on an ordinary result.
    ///
    /// Deliberately the MINIMAL `Implementation`: name, version, and the build
    /// provenance that distinguishes two binaries of the same version. The
    /// description, `websiteUrl` and icons that `server/discover` carries are
    /// display material for a client deciding whether to connect at all —
    /// repeating them on every `tools/call` result would add a few hundred
    /// bytes per response to say nothing new.
    ///
    /// Built with `json!` rather than by serialising a [`ServerInfo`] so it
    /// cannot fail and needs no fallback arm;
    /// `an_ordinary_result_identifies_the_same_server_as_discovery` pins that
    /// the two agree on name and version.
    fn result_server_info() -> Value {
        json!({
            "name": SERVER_NAME,
            "version": SERVER_VERSION,
            "_meta": build_provenance_meta(),
        })
    }

    /// Build the server extensions map based on current configuration.
    ///
    /// Auto-detects: tasks (always), output-pagination (always, since
    /// `OutputCache` is always created), multi-host (if >1 host configured).
    async fn build_server_extensions(&self) -> Option<HashMap<String, Value>> {
        let host_count = self.config.read().await.hosts.len();
        Some(Self::server_extensions(host_count))
    }

    /// The extensions declared by a server configured with `host_count` hosts.
    fn server_extensions(host_count: usize) -> HashMap<String, Value> {
        use super::protocol::extensions;

        let mut exts = HashMap::new();
        exts.insert(extensions::TASKS.to_string(), json!({}));
        exts.insert(extensions::OUTPUT_PAGINATION.to_string(), json!({}));

        if host_count > 1 {
            exts.insert(
                extensions::MULTI_HOST.to_string(),
                json!({ "hosts": host_count }),
            );
        }

        exts
    }

    /// The capabilities this server declares, given its extensions map.
    ///
    /// Synchronous and free of `self` on purpose: the SDK binding
    /// (`sdk::BridgeHandler::get_info`) reads the declaration from a
    /// synchronous method, and it must be the very declaration
    /// `server/discover` hands out, not a second literal kept in step by hand.
    fn capabilities(extensions: Option<HashMap<String, Value>>) -> ServerCapabilities {
        ServerCapabilities {
            tools: Some(ToolsCapability { list_changed: true }),
            prompts: Some(PromptsCapability { list_changed: true }),
            resources: Some(ResourcesCapability {
                // G-6 (audit 2026-08-19) set this to `false` because
                // nothing in the crate emitted
                // `notifications/resources/updated`, and left a standing
                // instruction: "flip this back to `true` in the same
                // commit that adds the emitter". That emitter exists now
                // — `spawn_resource_update_watch` polls at
                // `RESOURCE_WATCH_INTERVAL` and publishes through
                // `SubscriptionRegistry` — so the flag is honest again.
                //
                // The per-URI `resources/subscribe` RPC is gone with it
                // (MCP 2026-07-28: "It replaces the former
                // `resources/subscribe` RPC"); a client now asks for
                // updates through `subscriptions/listen`'s
                // `resourceSubscriptions`. The capability flag survives
                // that folding: it says whether resource-update
                // notifications exist at all, not which method opens
                // them.
                subscribe: true,
                list_changed: true,
            }),
            completions: Some(CompletionsCapability {}),
            logging: Some(LoggingCapability {}),
            extensions,
        }
    }

    /// Assemble the shared handshake payload: capabilities, server identity,
    /// and the dynamic instructions string.
    ///
    /// Every field here is a verbatim move out of `handle_initialize`,
    /// including `server_info.meta` (build provenance via
    /// `build_provenance_meta()`) — the plan this was written against
    /// omitted that field from its literal, but `handle_initialize` has
    /// unconditionally populated it since before this cluster started, and
    /// `test_server_discover_full_wire_shape` pins it. Two callers:
    /// `handle_discover` (the JSON-RPC `server/discover` method) and
    /// `handle_mcp_discovery` in `src/mcp/transport/http.rs` (the
    /// `.well-known/mcp` HTTP discovery endpoint, which reads only
    /// `.capabilities` off the returned payload and passes `None` for
    /// `client_name` since a plain GET carries no per-request `_meta`). It
    /// was shared with `handle_initialize` until that arm stopped building a
    /// payload at all and became a bare `-32022`.
    pub(crate) async fn build_discovery_payload(
        &self,
        client_name: Option<&str>,
    ) -> DiscoveryPayload {
        let instructions = {
            let config = self.config.read().await;
            instructions::build_instructions(&config, self.registry.len(), client_name)
        };

        DiscoveryPayload {
            capabilities: Self::capabilities(self.build_server_extensions().await),
            server_info: ServerInfo {
                name: SERVER_NAME.to_string(),
                version: SERVER_VERSION.to_string(),
                description: Some(
                    "Secure SSH bridge for remote server management via MCP".to_string(),
                ),
                website_url: Some("https://github.com/muchiny/bridge-mcp".to_string()),
                icons: Some(vec![Icon {
                    src: SERVER_ICON_URL.to_string(),
                    mime_type: Some("image/svg+xml".to_string()),
                    sizes: Some(vec!["any".to_string()]),
                    theme: None,
                }]),
                meta: Some(build_provenance_meta()),
            },
            instructions,
        }
    }

    /// Handle `server/discover` (MCP 2026-07-28) — the Modern entry point.
    ///
    /// Unlike `initialize` this is a plain request with no follow-up
    /// notification and no connection-scoped state: nothing here writes to the
    /// server. Client identity, client capabilities and the per-request
    /// protocol version all arrive in each request's `_meta` envelope instead,
    /// which is why `params` is not read here.
    ///
    /// `cacheScope: "private"` — `instructions` states
    /// `effective_max_output_chars(client_name)` on its LIMITS line, which
    /// reads a per-client override (the built-in Tier 1 override alone
    /// doubles the base limit for Claude clients). A `"public"` result
    /// asserts every caller gets a byte-identical response that any
    /// intermediary MAY replay to any other caller (`CacheScope`'s own doc,
    /// quoting the caching page); that is no longer true here, so `"public"`
    /// would tell some caller the wrong limit.
    ///
    /// `capabilities` and the tool inventory ARE still byte-identical for
    /// every caller — group enablement comes from `config.tool_groups`
    /// (global, process-wide) and never from who is asking, and
    /// `rbac.enabled: true` is rejected at config load
    /// (`src/config/loader.rs:226`) precisely because nothing in the request
    /// path enforces it — but that is no longer why this method is
    /// `"private"`; it is a SECOND, independent reason this could never
    /// safely revert to `"public"` even if a future change moved the LIMITS
    /// number out of `instructions`. The tripwire test
    /// `test_cache_scope_is_private_for_two_independent_reasons` pins both
    /// by behavior: it builds two payloads with different `client_name`s and
    /// asserts the instructions differ, and it separately re-checks the RBAC
    /// precondition.
    async fn handle_discover(
        &self,
        id: Option<Value>,
        session: Option<&SessionContext>,
    ) -> JsonRpcResponse {
        // Modern carries client identity per request; there is deliberately
        // no server-wide `client_info` to read instead. Shares
        // `SessionContext::request_client_name` with `create_tool_context`
        // (the limit this advertises and the limit it applies must come from
        // the same lookup, or the two diverge the moment that helper gains
        // normalization).
        let client_name = session.and_then(SessionContext::request_client_name);
        let payload = self.build_discovery_payload(client_name).await;

        let result = DiscoverResult {
            result_type: DiscoverResultType::Complete,
            supported_versions: SUPPORTED_PROTOCOL_VERSIONS
                .iter()
                .map(|v| (*v).to_string())
                .collect(),
            capabilities: payload.capabilities,
            meta: Some(DiscoverMeta {
                server_info: payload.server_info,
            }),
            instructions: Some(payload.instructions),
            ttl_ms: DISCOVER_TTL_MS,
            cache_scope: CacheScope::Private,
        };

        JsonRpcResponse::success_or_serialize_error(id, &result)
    }

    /// Handle the Legacy `initialize` handshake.
    ///
    /// bridge-mcp 3.0.0 speaks MCP 2026-07-28 only, where `initialize` and
    /// `notifications/initialized` no longer exist — `server/discover` opens
    /// the connection instead (see `handle_discover`).
    ///
    /// The arm is kept, rather than falling through to the generic `-32601
    /// Method not found`, because a Legacy client cannot fall *forward* on its
    /// own and the generic refusal names no revision. The
    /// spec's compatibility contract is a client-side probe
    /// (`/specification/2026-07-28/basic/transports/stdio`, "Backward
    /// Compatibility"): *"Clients supporting both modern and legacy MCP
    /// versions should probe using `server/discover` before sending other
    /// requests. If the server returns a discovery result, it is modern and
    /// the client should select a mutually supported version. If the server
    /// returns a specific modern protocol error, it is modern but requires a
    /// different version. If the server returns other errors or fails to
    /// respond, it is treated as a legacy server, and the client should fall
    /// back to the `initialize` handshake."*
    ///
    /// The server-side rule is on `/specification/2026-07-28/basic/versioning`:
    /// *"A server that supports only modern versions **SHOULD** name the
    /// protocol versions it supports in any error it returns to an
    /// `initialize` request, on any transport: legacy clients have no
    /// fall-forward mechanism, and this message may be the only diagnostic
    /// they can surface to users."* The SHOULD constrains what the error must
    /// *contain*, not which code it carries; `data.supported` is that naming,
    /// in machine-readable form.
    ///
    /// **The code is `-32601`, on every transport.** The Compatibility Matrix
    /// addresses this exact row — Legacy client, Modern server — and splits it
    /// by transport: *"stdio: the server rejects `initialize` with a JSON-RPC
    /// error; the exact code is implementation-defined (`initialize` is an
    /// unknown method and the request also lacks the required `_meta` fields).
    /// HTTP: the request is missing the required headers and is rejected per
    /// server validation with `400 Bad Request`."*
    ///
    /// Over HTTP that leaves two cases. A Legacy `initialize` POST carries no
    /// `Mcp-Method`, and `check_modern_headers` in `transport::http` refuses it
    /// before dispatch with `400` and `-32020 HeaderMismatch`: it never reaches
    /// this arm. A POST that DOES carry the modern headers reaches it, and for
    /// that one Streamable HTTP leaves no choice: *"If the server does not
    /// implement the requested RPC method, it **MUST** respond with `404 Not
    /// Found` and a JSON-RPC error with code `-32601` (`Method not found`)."*
    /// `handle_post` turns the `-32601` into the `404`.
    ///
    /// In 8.0.0 and earlier this arm answered `-32022`, on the reasoning that stdio
    /// leaves the code free and that code is more informative. Over HTTP it
    /// went out as `200`, i.e. as a server that implements `initialize` and
    /// merely dislikes the version — the official conformance suite
    /// (`sep-2575-http-server-method-not-found-404-initialize`) fails that.
    /// One code on both transports, and the informative part moved into the
    /// message and `data` (`JsonRpcError::initialize_removed`), which is where
    /// the SHOULD above puts it.
    ///
    /// The requested version is read straight off the raw `Value` rather than
    /// through `InitializeParams`, so a payload that fails deserialization —
    /// missing `clientInfo`, missing `capabilities` — still echoes back what
    /// the client asked for. Nothing here mutates server or session state.
    fn handle_initialize(id: Option<Value>, params: Option<&Value>) -> JsonRpcResponse {
        let requested = params
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str)
            .unwrap_or_default();

        warn!(
            requested_version = requested,
            "Legacy `initialize` rejected; this server speaks {PROTOCOL_VERSION} only \
             (use server/discover)"
        );

        JsonRpcResponse::error(id, JsonRpcError::initialize_removed(requested))
    }

    async fn handle_tools_list(
        &self,
        id: Option<Value>,
        params: Option<&Value>,
    ) -> JsonRpcResponse {
        use super::registry::tool_group;
        use crate::config::types::ToolListingMode;

        let page_size = 50;
        let listing = self.config.read().await.tool_groups.listing;

        // Filtering by annotation hints and tool group
        let filter_read_only = params
            .and_then(|p| p.get("readOnlyHint"))
            .and_then(Value::as_bool);
        let filter_destructive = params
            .and_then(|p| p.get("destructiveHint"))
            .and_then(Value::as_bool);
        let filter_group = params.and_then(|p| p.get("group")).and_then(|v| v.as_str());

        // Progressive mode: only the discovery meta-tools + the generic
        // dispatcher are listed — the full registry (~2K chars of schema
        // per tool) stays out of the client's context and is fetched on
        // demand via mcp_describe_tool.
        let mut all_tools = if listing == ToolListingMode::Progressive {
            Vec::new()
        } else {
            self.registry.list_tools()
        };
        let mut meta_defs = super::meta_tools::definitions();
        // Advertised in BOTH modes because it is dispatchable in both: the
        // rewrite at the top of `handle_tools_call` is not gated on the listing
        // mode (audit G-21, 2026-08-19).
        meta_defs.push(super::meta_tools::call_tool_definition());
        meta_defs.extend(all_tools);
        all_tools = meta_defs;

        if let Some(group_name) = filter_group {
            all_tools.retain(|t| tool_group(&t.name) == group_name);
        }
        if let Some(read_only) = filter_read_only {
            all_tools.retain(|t| {
                t.annotations
                    .as_ref()
                    .and_then(|a| a.read_only_hint)
                    .unwrap_or(false)
                    == read_only
            });
        }
        if let Some(destructive) = filter_destructive {
            all_tools.retain(|t| {
                t.annotations
                    .as_ref()
                    .and_then(|a| a.destructive_hint)
                    .unwrap_or(false)
                    == destructive
            });
        }

        // Cursor-based pagination (only when cursor is provided)
        let cursor = params
            .and_then(|p| p.get("cursor"))
            .and_then(|c| c.as_str());

        let (page, next_cursor) = if let Some(cursor_val) = cursor {
            // `unwrap_or(0)` silently turned a garbage cursor into "start
            // over", which is indistinguishable from a legitimate first page.
            let Ok(start) = cursor_val.parse::<usize>() else {
                return JsonRpcResponse::error(
                    id,
                    JsonRpcError::invalid_params(format!(
                        "Invalid pagination cursor: {cursor_val}"
                    )),
                );
            };
            // Saturating: a cursor of `usize::MAX` parses cleanly, and the
            // plain `start + page_size` overflowed before `.min()` could clamp
            // it — panic in debug, silent wrap in release (audit D-F7,
            // 2026-08-20).
            let end = start.saturating_add(page_size).min(all_tools.len());
            let page = if start < all_tools.len() {
                all_tools[start..end].to_vec()
            } else {
                Vec::new()
            };
            let next = if end < all_tools.len() {
                Some(end.to_string())
            } else {
                None
            };
            (page, next)
        } else {
            // No cursor: return all tools (no pagination)
            (all_tools, None)
        };

        let result = ToolsListResult {
            cache: CacheHints::CONFIG_DERIVED,
            tools: page,
            next_cursor,
        };

        JsonRpcResponse::success_or_serialize_error(id, &result)
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_tools_call(
        &self,
        id: Option<Value>,
        params: Option<Value>,
        cancel_token: Option<tokio_util::sync::CancellationToken>,
        session: Option<&SessionContext>,
    ) -> JsonRpcResponse {
        let Some(params) = params else {
            return JsonRpcResponse::error(id, JsonRpcError::invalid_params("Missing params"));
        };

        let mut call_params: ToolCallParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(e) => {
                return JsonRpcResponse::error(
                    id,
                    JsonRpcError::invalid_params(format!("Invalid params: {e}")),
                );
            }
        };

        info!(tool = %call_params.name, "Tool call");

        // Generic dispatcher (progressive listing mode): rewrite to the inner
        // tool BEFORE the elicitation gate and annotation lookups, so the
        // target tool's own safety semantics apply. A rewritten name equal to
        // CALL_TOOL again falls through to the registry and fails as unknown —
        // no recursion. Any future runtime RBAC enforcement must likewise key
        // on this REWRITTEN (inner) name — enforcement keyed on the
        // transport-level outer name (`mcp_call_tool`) would be bypassable
        // via this dispatcher.
        if call_params.name == super::meta_tools::CALL_TOOL {
            match super::meta_tools::unwrap_call_tool(call_params.arguments.as_ref()) {
                Ok((inner_name, inner_args)) => {
                    info!(inner_tool = %inner_name, "mcp_call_tool dispatch");
                    call_params.name = inner_name;
                    call_params.arguments = inner_args;
                }
                Err(msg) => {
                    return JsonRpcResponse::success_or_serialize_error(
                        id,
                        &ToolCallResult::error(msg),
                    );
                }
            }
        }

        // Progressive-discovery meta-tools are dispatched before the registry
        // so they can inspect the registry itself. They are read-only and
        // argument-validated locally, so they skip the elicitation gate and
        // the task/progress plumbing.
        if super::meta_tools::is_meta_tool(&call_params.name) {
            let result = super::meta_tools::execute(
                &call_params.name,
                call_params.arguments.as_ref(),
                &self.registry,
            )
            .unwrap_or_else(|| ToolCallResult::error("unreachable: meta-tool dispatch"));
            return JsonRpcResponse::success_or_serialize_error(id, &result.without_apps());
        }

        // Create progress reporter if the client sent a progressToken.
        // Use the per-session `notification_tx` only — there is no
        // cross-session fallback (FIND-034 audit 2026-05-09).
        let progress_reporter = call_params
            .meta
            .as_ref()
            .and_then(|m| m.progress_token.clone())
            .and_then(|token| {
                let tx = session.map(|s| s.notification_tx.clone())?;
                Some(ProgressReporter::new(token, tx, Some(3)))
            });

        // Destructive-op gate: when `security.require_elicitation_on_destructive`
        // is set, ask the client to confirm via `elicitation/create` before
        // executing any tool annotated `destructive_hint: true`. Runs before the
        // task branch so async task creation itself is gated.
        // A retry carrying a sealed result: the tool already ran on the first
        // pass and only the summary was missing. Answered from the state, so
        // the remote command is not repeated and the summary describes the
        // output the caller is shown.
        //
        // Ahead of the gate on purpose: the sealed result exists only because
        // the call already got past that gate once, and the state binds this
        // exact call. Re-asking for a confirmation already given would be a
        // second prompt for one operation.
        match self.resume_sealed_result(&call_params, session) {
            SealedResume::None => {}
            SealedResume::Done(result) => {
                return JsonRpcResponse::tool_result(id, &result);
            }
            SealedResume::BadState(detail) => {
                return JsonRpcResponse::error(id, JsonRpcError::invalid_params(detail));
            }
        }

        // Client roots for THIS request, empty unless the retry supplied them.
        let request_roots: Vec<RootEntry> = match self
            .check_destructive_elicitation(&call_params, session)
            .await
        {
            ConfirmGate::Proceed { roots } => roots,
            // A SUCCESS response, not an error: the round trip is the normal
            // path. `resultType: "input_required"` is what tells the client to
            // gather the input and retry under a new id.
            ConfirmGate::NeedInput(result) => {
                return JsonRpcResponse::success_or_serialize_error(id, &*result);
            }
            ConfirmGate::Refuse(msg) => {
                return JsonRpcResponse::success_or_serialize_error(
                    id,
                    &ToolCallResult::error(msg),
                );
            }
            // A bad `requestState` is a malformed parameter, not a tool that
            // ran and failed, so it is a JSON-RPC error rather than an
            // `isError` result — the same line `tools/call` already draws for
            // an unknown tool name.
            ConfirmGate::BadState(detail) => {
                return JsonRpcResponse::error(id, JsonRpcError::invalid_params(detail));
            }
        };

        // Server-elected task. MCP 2026-07-28 deleted `params.task`: "The
        // server is the sole decider; clients do not signal task preference on
        // the request itself." The policy lives in `task_policy`.
        //
        // BOTH conditions are required, and the second is a MUST NOT, not a
        // courtesy: "A server MUST NOT return `CreateTaskResult` to a client
        // that did not include the extension capability on its request,
        // regardless of prior declarations." A non-declaring client asking for
        // a long-running tool gets the ordinary synchronous answer — the same
        // one it got before this release — never a handle it cannot poll.
        //
        // MCP Tasks have their own cancellation via `tasks/cancel`; we don't
        // propagate the request-level `cancel_token` here because the task
        // lives beyond the enclosing request.
        if super::task_policy::is_long_running(&call_params.name)
            && Self::request_declares_tasks_extension(session)
        {
            // The progress token is deliberately NOT forwarded: it is not
            // part of this call's signature at all. See the context built
            // below.
            return self
                .handle_tools_call_async(call_params.name, call_params.arguments, id, session)
                .await;
        }

        // Synchronous path
        if let Some(ref reporter) = progress_reporter {
            reporter.report(1, Some("Preparing execution..."));
        }

        // Modern (2026-07-28) per-request logging: the level arrives in
        // THIS call's `_meta`, not from a connection-scoped
        // `logging/setLevel`. A request that names no level gets no logger
        // at all: "The server MUST NOT emit `notifications/message` for a
        // request that does not include this field." Through 8.0.0 an absent
        // level meant `Warning`, so a failing tool logged to a client that
        // had asked for nothing. The task-augmented path deliberately gets
        // no logger: its enclosing request has already returned, so its
        // progress is reported through `notifications/tasks/status`.
        let request_logger: Option<Arc<McpLogger>> = session.and_then(|s| {
            let level = call_params.meta.as_ref().and_then(|m| m.logging_level)?;
            Some(Arc::new(McpLogger::new(
                Arc::new(AtomicU8::new(level.severity())),
                s.notification_tx.clone(),
            )))
        });

        let mut ctx = self
            .create_tool_context(
                cancel_token,
                call_params
                    .meta
                    .as_ref()
                    .and_then(|m| m.progress_token.clone()),
                session,
            )
            .await;
        ctx.mcp_logger = request_logger.clone();
        ctx.roots = request_roots;

        if let Some(ref reporter) = progress_reporter {
            reporter.report(2, Some(&format!("Executing {}...", call_params.name)));
        }

        let start = Instant::now();
        let tool_name = call_params.name.clone();
        let host_for_metrics = call_params
            .arguments
            .as_ref()
            .and_then(|v| v.get("host"))
            .and_then(|v| v.as_str())
            .unwrap_or("local")
            .to_string();

        // Computed BEFORE `execute` consumes `arguments`, and it is the same
        // digest the gate bound into any state it issued — the retry must match
        // the original on tool name AND arguments.
        let call_digest = params_digest(&json!({
            "name": call_params.name,
            "arguments": call_params.arguments,
        }));

        // Registered HERE and not at the dispatch `tokio::spawn`, for two
        // measured reasons: that spawn has neither a tool name nor arguments
        // to put on a line, and a request that dies before reaching this
        // point writes no audit line in normal operation either — so a trail
        // that says nothing about it stays consistent with itself.
        //
        // The host is derived again rather than reusing `host_for_metrics`
        // above: that one falls back to `"local"`, which is the metrics
        // convention, and the audit convention for "no host was named" is
        // `NO_HOST`. Two derivations of one value is a drift risk, so it is
        // worth being explicit that they answer different questions.
        // The claim goes into the context's OWN use case, so the handler's
        // audit write — six frames down, through `ExecuteCommandUseCase` —
        // counts this call before it logs. A field and not a task-local: see
        // `ExecuteCommandUseCase::in_flight` for the three measurements that
        // made the field cheaper on every axis, including the one a
        // task-local could not reach (a handler that writes from inside
        // `tokio::spawn`).
        let in_flight = Arc::new(
            self.in_flight
                .register(&tool_name, call_params.arguments.as_ref()),
        );
        ctx.execute_use_case = Arc::new(ctx.execute_use_case.with_claim(Arc::clone(&in_flight)));

        let outcome = self
            .registry
            .execute(&call_params.name, call_params.arguments, &ctx)
            .await;

        // The entry's life is exactly `execute`'s. `InFlightClaim::drop` would
        // do this too, but only once every `Arc` is gone — and a handler that
        // left a `ToolContext` clone in a detached task would hold one. This
        // bounds it to the call whatever a handler did with its context.
        in_flight.finish();
        drop(in_flight);

        match outcome {
            Ok(result) => {
                let elapsed_ms = start.elapsed().as_millis();

                if let Some(ref reporter) = progress_reporter {
                    reporter.report(3, Some("Done"));
                }

                // Compute output size for logging and metrics
                let output_chars: usize = result
                    .content
                    .iter()
                    .map(|c| match c {
                        ToolContent::Text { text } => text.len(),
                        _ => 0,
                    })
                    .sum();
                let is_truncated = result.content.iter().any(|c| {
                    matches!(c,
                    ToolContent::Text { text } if text.contains("output_id:"))
                });

                // Record metrics
                self.metrics.record_tool_call(&tool_name, &host_for_metrics);
                self.metrics
                    .record_tool_output(&tool_name, output_chars as u64);

                // Contextual log: give Claude structured info about the execution
                if let Some(logger) = request_logger.as_ref() {
                    logger.log(
                        super::protocol::LogLevel::Debug,
                        "bridge-mcp",
                        json!({
                            "event": "tool_complete",
                            "tool": tool_name,
                            "duration_ms": elapsed_ms,
                            "output_chars": output_chars,
                            "truncated": is_truncated,
                        }),
                    );
                }

                // Strip non-standard App content items — clients that don't
                // advertise MCP Apps support reject unknown content types.
                let result = result.without_apps();

                // The handler asked the client for something mid-execution and
                // could not return an `InputRequiredResult` from there, so it
                // recorded the request instead. Lift it now, sealing the
                // finished result into the state so the retry does not re-run
                // the remote command.
                if let Some(asking) =
                    self.seal_for_input(&ctx, &tool_name, &call_digest, session, &result)
                {
                    return JsonRpcResponse::success_or_serialize_error(id, &asking);
                }

                JsonRpcResponse::tool_result(id, &result)
            }
            Err(e) => {
                let elapsed_ms = start.elapsed().as_millis();
                error!(error = %e, "Tool call failed");
                self.metrics.record_tool_call(&tool_name, "unknown");
                self.metrics.record_tool_error();

                if let Some(logger) = request_logger.as_ref() {
                    logger.log(
                        super::protocol::LogLevel::Error,
                        "bridge-mcp",
                        json!({
                            "event": "tool_failed",
                            "tool": tool_name,
                            "duration_ms": elapsed_ms,
                            "error": e.to_string(),
                        }),
                    );
                }
                if let Some(ref reporter) = progress_reporter {
                    reporter.report(3, Some(&format!("Failed: {e}")));
                }

                // Cancellation gets a proper JSON-RPC error with the
                // `-32800` "Request Cancelled" code so clients can tell it
                // apart from a plain tool failure.
                if matches!(e, crate::error::BridgeError::Cancelled) {
                    return JsonRpcResponse::error(id, JsonRpcError::cancelled(None));
                }

                // An unregistered tool name is a bad `name` PARAMETER, not a
                // tool that ran and failed. The `isError` envelope is
                // reserved for the latter, so an unknown name gets -32602.
                if let crate::error::BridgeError::McpUnknownTool { ref tool } = e {
                    return JsonRpcResponse::error(
                        id,
                        JsonRpcError::invalid_params(super::registry::unknown_tool_message(tool)),
                    );
                }

                // Everything else — a tool that executed and failed — stays
                // in the tool-result envelope.
                let error_result = ToolCallResult::error(e.to_string());
                JsonRpcResponse::success_or_serialize_error(id, &error_result)
            }
        }
    }

    /// Whether THIS request declared the tasks extension.
    ///
    /// Reads `request_meta` and nothing else. There is deliberately no
    /// `SessionContext::supports_tasks_extension()` alongside
    /// `supports_elicitation()` / `supports_sampling()` / `supports_roots()`:
    /// those three fall back to the connection handshake when the request
    /// declares nothing, and for the tasks extension that fallback is
    /// forbidden — "regardless of prior declarations", and "Servers MUST NOT
    /// infer capabilities from prior requests". An accessor built on the
    /// neighbouring pattern would be a capability cache wearing the right
    /// clothes.
    ///
    /// A session with no `request_meta` at all (the non-MCP internal call
    /// path) declares nothing, so it is `false` — never a handle.
    fn request_declares_tasks_extension(session: Option<&SessionContext>) -> bool {
        session
            .and_then(|s| s.request_meta.as_ref())
            .is_some_and(|meta| meta.declares_extension(super::protocol::extensions::TASKS))
    }

    /// Handle a server-elected task: create the task, spawn a background
    /// worker, and return the flat task handle immediately.
    #[allow(clippy::too_many_lines)]
    async fn handle_tools_call_async(
        &self,
        tool_name: String,
        arguments: Option<Value>,
        id: Option<Value>,
        session: Option<&SessionContext>,
    ) -> JsonRpcResponse {
        // Get the handler first to validate the tool exists. Must agree with
        // the synchronous path: an unregistered name is -32602, not an
        // isError tool result.
        let Some(handler) = self.registry.get(&tool_name) else {
            return JsonRpcResponse::error(
                id,
                JsonRpcError::invalid_params(super::registry::unknown_tool_message(&tool_name)),
            );
        };
        let handler = Arc::clone(handler);

        // Create the task
        // `None`: the server picks the TTL unilaterally (spec 5.9). The
        // client used to propose one through `params.task.ttl` and the store
        // capped it; there is no client proposal left to cap.
        let Some((task_id, cancel_token)) = self.task_store.create_task().await else {
            return JsonRpcResponse::error(
                id,
                JsonRpcError::internal_error("Task limit reached, try again later"),
            );
        };

        // Get the initial task info for the response
        let Some(task_info) = self.task_store.get_task(&task_id).await else {
            return JsonRpcResponse::error(
                id,
                JsonRpcError::internal_error("Task created but expired immediately (TTL too low)"),
            );
        };

        // Clone dependencies for the background worker.
        let task_store = Arc::clone(&self.task_store);
        // G-9 (audit 2026-08-19): the enclosing `tools/call` releases its own
        // permit the instant this function returns `CreateTaskResult`, and
        // the worker below used to acquire nothing — so task-augmented calls
        // escaped `limits.max_concurrent_commands` entirely (measured: 12/12
        // accepted with `task`, 0/12 without). The effective ceiling became
        // `max_tasks` (50), i.e. up to 50 concurrent SSH connections against
        // an sshd whose MaxStartups is 10:30:100. The worker takes its own
        // permit instead.
        //
        // This is only safe because every `tasks/*` method is exempt from
        // that same semaphore (see `is_concurrency_exempt`):
        // workers legitimately holding all five permits is now the normal
        // busy state, and the control plane must stay answerable through it.
        let concurrent_limit = Arc::clone(&self.concurrent_limit);
        // Per-session tx ONLY (FIND-034 audit 2026-05-09): the task
        // notification must reach the SAME client that created the task,
        // never any other live session. If no session is attached
        // (legacy non-MCP code path), the notification is silently
        // dropped — same effect as before.
        let task_notification_tx = session.map(|s| s.notification_tx.clone());

        // Emit `notifications/tasks` for the initial non-existent → working
        // transition. The worker emits the matching terminal notification.
        // A `working` task has no payload to carry.
        if let Some(tx) = task_notification_tx.as_ref() {
            let params = TaskNotificationParams::new(task_info.clone(), None);
            let msg = WriterMessage::Notification(JsonRpcNotification::task_notification(&params));
            let _ = tx.try_send(msg);
        }

        // Propagate the task's cancel_token into the ToolContext so the
        // handler can do clean shutdown (e.g. evicting the SSH connection
        // from the pool) when the task is cancelled via `tasks/cancel`.
        // `None` for the progress token, and the parameter no longer reaches
        // this function at all: "`notifications/progress` and
        // `notifications/message` notifications MUST NOT be sent on the
        // `subscriptions/listen` stream for a task, and are not supported on
        // tasks in general in this specification."
        //
        // Structure, not vigilance: `ToolContext::progress_reporter` hands a
        // handler `None` when the token is absent, so a promoted tool CANNOT
        // report progress even if it asks. Progress for a task lives in
        // `statusMessage` instead. This matters most for the tool most likely
        // to join the promotion list once the elicitation gate speaks MRTR —
        // `ssh_runbook_execute` is one of the four handlers that do call
        // `progress_reporter`.
        let ctx = self
            .create_tool_context(Some(cancel_token.clone()), None, session)
            .await;

        // Rendered out here, where `arguments` is still readable, and
        // REGISTERED inside the worker only once it holds a permit — see
        // `InFlightCalls::register_rendered`. Two bounded strings cross into
        // the future, not a clone of the arguments.
        let in_flight = self.in_flight.clone();
        let in_flight_call = InFlightCall::render(&tool_name, arguments.as_ref());

        // Spawn the background worker
        tokio::spawn(async move {
            // Wait for a concurrency slot before doing any remote work. A
            // `tasks/cancel` arriving while we are queued here must still
            // win — otherwise cancelling a queued task would do nothing
            // until it finally started.
            let _permit = tokio::select! {
                permit = concurrent_limit.acquire_owned() => if let Ok(permit) = permit {
                    permit
                } else {
                    error!("Semaphore closed unexpectedly, dropping task worker");
                    return;
                },
                () = cancel_token.cancelled() => return,
            };

            // Now it is really in flight. The claim is held by this future
            // and by the context's use case, so every path out of here drops
            // the entry: the cancellation arm's `return`, a panic, or the
            // runtime dropping the whole task.
            let claim = Arc::new(in_flight.register_rendered(in_flight_call));
            let mut ctx = ctx;
            ctx.execute_use_case = Arc::new(ctx.execute_use_case.with_claim(Arc::clone(&claim)));

            let result = tokio::select! {
                res = handler.execute(arguments, &ctx) => res,
                () = cancel_token.cancelled() => {
                    // Task was cancelled, no need to store result
                    return;
                }
            };

            // Store the result and send notification.
            //
            // The `failed`/`completed` boundary is a MUST that is easy to
            // implement backwards, and 2025-11-25 said the OPPOSITE of what
            // 2026-07-28 says: "The `failed` status MUST NOT be used to
            // represent non-JSON-RPC errors, such as a tool result that
            // completed with `isError: true`. Errors within the context of a
            // protocol method result MUST use the `completed` status with the
            // error details in the `result` field."
            //
            // The rule that makes each arm decidable: `tasks/get` "returns
            // exactly what the underlying request would have returned". So
            // this match mirrors the SYNCHRONOUS path arm for arm — whatever
            // `handle_tools_call` answers with an isError envelope is
            // `completed` here, and only what it answers with a JSON-RPC error
            // is `failed`.
            let (info, payload) = match result {
                Ok(tool_result) => {
                    let tool_result = tool_result.without_apps();
                    let result_value =
                        super::protocol::tool_result_value(&tool_result).unwrap_or_else(|e| json!({
                            "content": [{"type": "text", "text": format!("Serialization error: {e}")}],
                            "isError": true,
                        }));
                    (
                        task_store
                            .complete_task(&task_id, result_value.clone())
                            .await,
                        Some(result_value),
                    )
                }
                // Cancellation is the one arm the synchronous path answers
                // with a JSON-RPC error (`-32800`), so it is the one arm that
                // is `failed` — and `error` then carries that error OBJECT,
                // not a tool result. `McpUnknownTool`, the other JSON-RPC arm
                // over there, cannot occur here: the handler was resolved
                // before the spawn.
                Err(crate::error::BridgeError::Cancelled) => {
                    let error_value = serde_json::to_value(JsonRpcError::cancelled(None))
                        .unwrap_or_else(|_| {
                            json!({
                                "code": CANCELLED_ERROR_CODE,
                                "message": "Request cancelled by client",
                            })
                        });
                    (
                        task_store
                            .fail_task(
                                &task_id,
                                "Task was cancelled during execution.",
                                error_value.clone(),
                            )
                            .await,
                        Some(error_value),
                    )
                }
                // A tool that ran and failed. The synchronous path returns
                // this as a successful result carrying `isError: true`, so the
                // task is COMPLETED. An operator filtering on
                // `status == "failed"` will no longer see these; the probe is
                // `result.isError == true`.
                Err(e) => {
                    let error_result = ToolCallResult::error(e.to_string());
                    let result_value =
                        serde_json::to_value(&error_result).unwrap_or_else(|e| json!({
                            "content": [{"type": "text", "text": format!("Serialization error: {e}")}],
                            "isError": true,
                        }));
                    (
                        task_store
                            .complete_task(&task_id, result_value.clone())
                            .await,
                        Some(result_value),
                    )
                }
            };

            // Send the terminal notification (best-effort) on the per-session
            // tx so it reaches the originating client only.
            //
            // It carries the PAYLOAD, not just the status: "The notification
            // includes the full task object, allowing clients to access the
            // complete task state and final results without polling the
            // `tasks/get` method." A notification a client must follow with a
            // poll would be a notification that saved nobody anything.
            if let Some(info) = info
                && let Some(tx) = task_notification_tx.as_ref()
            {
                let params = TaskNotificationParams::new(info, payload);
                let msg =
                    WriterMessage::Notification(JsonRpcNotification::task_notification(&params));
                let _ = tx.try_send(msg);
            }
        });

        // Return the task handle immediately. `resultType: "task"` is the
        // MUST that lets a client tell this apart from a standard
        // `ToolCallResult`; it says nothing about progress, which lives in
        // `status`. The client polls `tasks/get`.
        //
        // The handle is FLAT: `taskId`/`status`/`ttlMs` sit at the root of
        // `result`, not under a nested `task` object.
        let create_result = DetailedTask::handle(task_info);
        JsonRpcResponse::success_or_serialize_error(id, &create_result)
    }

    fn handle_prompts_list(&self, id: Option<Value>) -> JsonRpcResponse {
        let result = PromptsListResult {
            cache: CacheHints::CONFIG_DERIVED,
            prompts: self.prompt_registry.list(),
        };

        JsonRpcResponse::success_or_serialize_error(id, &result)
    }

    async fn handle_prompts_get(
        &self,
        id: Option<Value>,
        params: Option<Value>,
    ) -> JsonRpcResponse {
        let Some(params) = params else {
            return JsonRpcResponse::error(id, JsonRpcError::invalid_params("Missing params"));
        };

        let get_params: PromptsGetParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(e) => {
                return JsonRpcResponse::error(
                    id,
                    JsonRpcError::invalid_params(format!("Invalid params: {e}")),
                );
            }
        };

        info!(prompt = %get_params.name, "Prompt get");

        let ctx = self.create_tool_context(None, None, None).await;

        match self
            .prompt_registry
            .get_messages(&get_params.name, get_params.arguments, &ctx)
            .await
        {
            Ok(messages) => {
                let result = PromptsGetResult { messages };
                JsonRpcResponse::success_or_serialize_error(id, &result)
            }
            Err(e) => {
                error!(error = %e, "Prompt get failed");
                JsonRpcResponse::error(id, JsonRpcError::invalid_params(e.to_string()))
            }
        }
    }

    async fn handle_resources_list(&self, id: Option<Value>) -> JsonRpcResponse {
        let ctx = self.create_tool_context(None, None, None).await;

        match self.resource_registry.list(&ctx).await {
            Ok(resources) => {
                let result = ResourcesListResult {
                    cache: CacheHints::CONFIG_DERIVED,
                    resources,
                };
                JsonRpcResponse::success_or_serialize_error(id, &result)
            }
            Err(e) => {
                error!(error = %e, "Resources list failed");
                JsonRpcResponse::error(id, JsonRpcError::internal_error(e.to_string()))
            }
        }
    }

    async fn handle_resources_read(
        &self,
        id: Option<Value>,
        params: Option<Value>,
    ) -> JsonRpcResponse {
        let Some(params) = params else {
            return JsonRpcResponse::error(id, JsonRpcError::invalid_params("Missing params"));
        };

        let read_params: ResourcesReadParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(e) => {
                return JsonRpcResponse::error(
                    id,
                    JsonRpcError::invalid_params(format!("Invalid params: {e}")),
                );
            }
        };

        info!(uri = %read_params.uri, "Resource read");

        let ctx = self.create_tool_context(None, None, None).await;

        match self.resource_registry.read(&read_params.uri, &ctx).await {
            Ok(contents) => {
                let result = ResourcesReadResult {
                    cache: CacheHints::LIVE_REMOTE,
                    contents,
                };
                JsonRpcResponse::success_or_serialize_error(id, &result)
            }
            Err(e) => {
                error!(error = %e, "Resource read failed");
                // G-7 (audit 2026-08-19; corrected in fix round 1): an
                // unroutable scheme, a malformed URI (`McpInvalidRequest`),
                // or a host name that isn't configured (`UnknownHost`) are
                // all the caller's mistake. A rate limit is deliberately
                // NOT in this arm — the request was well-formed, so it keeps
                // the `-32603` it returned before task 33 touched this path
                // (`BridgeError::RateLimitExceeded` falls to the `_` arm
                // below). A real execution failure (SSH down, a remote
                // error) also stays `-32603`.
                //
                // F10 (batch H re-review): `-32603` is NOT a spec signal to
                // retry. JSON-RPC 2.0 calls it "Internal JSON-RPC error" and
                // says nothing about retryability; MCP defines no rate-limit
                // code. It is used here because it restores prior behaviour
                // and `-32602` was actively harmful. A dedicated
                // `-32000..=-32099` code with `error.data.retryAfter` is
                // filed for 3.0.0.
                //
                // Both `-32602` arms carry `data.uri`, the shape of the spec's
                // example for a resource that does not exist (Resources,
                // "Error Handling").
                let error = match &e {
                    crate::error::BridgeError::McpInvalidRequest(msg) => {
                        JsonRpcError::resource_not_found(msg.clone(), &read_params.uri)
                    }
                    crate::error::BridgeError::UnknownHost { .. } => {
                        JsonRpcError::resource_not_found(e.to_string(), &read_params.uri)
                    }
                    _ => JsonRpcError::internal_error(e.to_string()),
                };
                JsonRpcResponse::error(id, error)
            }
        }
    }

    // =========================================================================
    // Resource template & subscription handlers
    // =========================================================================

    /// List the per-host resource templates.
    ///
    /// G-7 (audit 2026-08-19): this used to publish a single hardcoded
    /// `ssh://{host}/{path}`, a scheme no handler answers — every expansion
    /// failed — while `file://` and `log://`, the two genuinely
    /// template-based handlers, were published nowhere. Templates are now
    /// derived from the registry: one per (templated handler x configured
    /// host). Hosts are sorted so the list is stable across processes
    /// (`config.hosts` is a `HashMap`).
    fn handle_resource_templates_list(&self, id: Option<Value>) -> JsonRpcResponse {
        use super::protocol::ResourceTemplate;

        let Ok(config) = self.config.try_read() else {
            return JsonRpcResponse::success_or_serialize_error(
                id,
                &ResourceTemplatesListResult {
                    cache: CacheHints::CONFIG_DERIVED,
                    resource_templates: Vec::new(),
                },
            );
        };

        let mut hosts: Vec<&String> = config.hosts.keys().collect();
        hosts.sort();

        let mut templates: Vec<ResourceTemplate> = Vec::new();
        for handler in self.resource_registry.templated_handlers() {
            let Some(path_expr) = handler.path_template() else {
                continue;
            };
            let scheme = handler.scheme();
            for host in &hosts {
                templates.push(ResourceTemplate {
                    uri_template: format!("{scheme}://{host}/{path_expr}"),
                    name: format!("{scheme} on {host}"),
                    description: Some(handler.description().to_string()),
                    mime_type: None,
                });
            }
        }

        JsonRpcResponse::success_or_serialize_error(
            id,
            &ResourceTemplatesListResult {
                cache: CacheHints::CONFIG_DERIVED,
                resource_templates: templates,
            },
        )
    }

    /// Handle `subscriptions/listen` (MCP 2026-07-28,
    /// `basic/patterns/subscriptions`).
    ///
    /// Registers this session's opt-in filter under the JSON-RPC `id` of
    /// the request, and emits the
    /// `notifications/subscriptions/acknowledged` notification carrying
    /// the subset the server actually honours.
    ///
    /// Returns an intention, never an immediate `JsonRpcResponse`. An
    /// earlier revision answered right away with `{"subscriptionId": N}`,
    /// justified by "the spec leaves this open". It does not: §Graceful
    /// Closure resolves it explicitly — the server SHOULD answer the
    /// original request with an empty result *before closing the stream*,
    /// and "a conformant server must keep the request `id` alive for the
    /// lifetime of the subscription and answer it at teardown". The
    /// teardown result has a defined shape (`resultType: "complete"` plus
    /// `_meta["io.modelcontextprotocol/subscriptionId"]`) which
    /// `{"subscriptionId": N}` was not.
    ///
    /// The G-1 long-poll worry does not apply either: nothing parks here.
    /// The handler returns immediately; only the request `id` stays
    /// unanswered, held by the transport rather than by a blocked task.
    /// SPEC: verify against
    /// <https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions>
    async fn handle_subscriptions_listen(
        &self,
        id: Option<Value>,
        params: Option<Value>,
        session: Option<&SessionContext>,
    ) -> ListenOutcome {
        let Some(session) = session else {
            return ListenOutcome::rejected(
                id,
                JsonRpcError::invalid_request(
                    "subscriptions/listen requires an active MCP session",
                ),
            );
        };
        // The subscription id IS the request id, so a listen without one
        // has nowhere to correlate its notifications and cannot be honoured.
        let Some(subscription_id) = id.clone() else {
            return ListenOutcome::rejected(
                id,
                JsonRpcError::invalid_request(
                    "subscriptions/listen requires a JSON-RPC id: the subscription is identified by it",
                ),
            );
        };
        let Some(params) = params else {
            return ListenOutcome::rejected(
                id,
                JsonRpcError::invalid_params("subscriptions/listen requires params.notifications"),
            );
        };
        let listen: SubscriptionsListenParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(e) => {
                return ListenOutcome::rejected(
                    id,
                    JsonRpcError::invalid_params(format!(
                        "Invalid subscriptions/listen params: {e}"
                    )),
                );
            }
        };

        // Echo only what we can honour: a URI whose scheme no resource
        // handler serves would never produce a single notification.
        let schemes = self.resource_registry.schemes();
        let filter = listen.notifications.restricted_to_schemes(&schemes);

        let ack_filter = match serde_json::to_value(&filter) {
            Ok(v) => v,
            Err(e) => {
                return ListenOutcome::rejected(
                    id,
                    JsonRpcError::internal_error(format!("Serialization error: {e}")),
                );
            }
        };

        self.subscriptions.register(
            subscription_id.clone(),
            filter.clone(),
            session.notification_tx.clone(),
        );

        // MUST be the first message on the subscription, and MUST precede
        // any notification delivered because of it.
        let _ = session
            .notification_tx
            .send(WriterMessage::Notification(
                JsonRpcNotification::subscriptions_acknowledged(&subscription_id, &ack_filter),
            ))
            .await;

        ListenOutcome::Streaming { subscription_id }
    }

    // =========================================================================
    // Cancellation notification handler
    // =========================================================================

    /// Handle a `notifications/cancelled` notification from the client.
    ///
    /// Looks up the `requestId` in the **session-local** [`ActiveRequests`]
    /// map and fires the associated `CancellationToken`. Long-running tool
    /// handlers see the fired token and bail out cleanly via their
    /// `tokio::select!` branch (see
    /// [`crate::mcp::standard_tool::StandardToolHandler::execute`]).
    ///
    /// FIND-038 (audit 2026-05-09): the previous implementation looked up
    /// the request in a server-singleton map, allowing a concurrent client
    /// to cancel any other client's in-flight request by guessing or
    /// observing the JSON-RPC `id`. The lookup is now scoped to
    /// `session_active_requests`, the per-session map allocated in
    /// `serve_session()`.
    ///
    /// Silently ignores:
    /// - Notifications with no `requestId` (malformed).
    /// - Notifications for unknown request IDs (already completed, the
    ///   request belongs to a different session, or the caller mistakenly
    ///   used a task `taskId` — tasks are cancelled via the separate
    ///   `tasks/cancel` request).
    ///
    /// This follows MCP 2025-11-25 spec guidance:
    /// *"Invalid cancellation notifications SHOULD be ignored by the
    ///  receiver."*
    fn handle_cancellation_notification(
        session_active_requests: &ActiveRequests,
        params: Option<&Value>,
    ) {
        let Some(request_id_val) = params.and_then(|p| p.get("requestId")) else {
            debug!("notifications/cancelled with no requestId, ignoring");
            return;
        };

        // JSON-RPC ids can be strings or numbers; normalize to String.
        let request_id: String = match request_id_val {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };

        // Optional reason for logs.
        let reason = params
            .and_then(|p| p.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("");

        if session_active_requests.cancel(&request_id) {
            info!(
                request_id = %request_id,
                reason = %reason,
                "Cancelled in-flight request"
            );
        } else {
            debug!(
                request_id = %request_id,
                "Cancellation for unknown or already-completed request"
            );
        }
    }

    // =========================================================================
    // Task handlers (MCP 2025-11-25+)
    // =========================================================================

    /// Point-in-time snapshot of a task — the ONLY way to read one.
    ///
    /// Never blocks. MCP 2026-07-28 deleted `tasks/result` and folded its
    /// payload in here: the answer carries the status AND, at a terminal
    /// status, the stored `result` (completed) or `error` (failed), inlined
    /// flat alongside the task fields.
    ///
    /// `resultType` is `"complete"` on every answer, whatever the status —
    /// it names the result SHAPE, not the progress. A `working` snapshot is
    /// still a complete `tasks/get` result.
    async fn handle_tasks_get(&self, id: Option<Value>, params: Option<Value>) -> JsonRpcResponse {
        let Some(params) = params else {
            return JsonRpcResponse::error(id, JsonRpcError::invalid_params("Missing params"));
        };

        let get_params: TaskGetParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(e) => {
                return JsonRpcResponse::error(
                    id,
                    JsonRpcError::invalid_params(format!("Invalid params: {e}")),
                );
            }
        };

        // Unknown or TTL-evicted id is -32602. This is also where eviction
        // surfaces: as an error from a non-blocking call, never as a hang.
        let Some(info) = self.task_store.get_task(&get_params.task_id).await else {
            return JsonRpcResponse::error(
                id,
                JsonRpcError::invalid_params(format!("Task not found: {}", get_params.task_id)),
            );
        };

        let status = info.status;
        let snapshot = DetailedTask::snapshot(info);
        let snapshot = match status {
            // `result` MUST be present on a completed task. `get_result`
            // returning None here would mean the store completed a task
            // without storing anything, which `complete_task` cannot do.
            TaskStatus::Completed => match self.task_store.get_result(&get_params.task_id).await {
                Some(result) => snapshot.with_result(result),
                None => snapshot,
            },
            TaskStatus::Failed => match self.task_store.get_result(&get_params.task_id).await {
                Some(error) => snapshot.with_error(error),
                None => snapshot,
            },
            // `working` carries no payload; `cancelled` carries none either
            // — `CancelledTask` extends `Task` with no `result` field, so
            // inventing one would be an extension of our own.
            TaskStatus::Working | TaskStatus::InputRequired | TaskStatus::Cancelled => snapshot,
        };

        JsonRpcResponse::success_or_serialize_error(id, &snapshot)
    }

    /// `tasks/update` — deliver `inputResponses` for a task waiting on input.
    ///
    /// A no-op acknowledgement, and conformant as one. bridge-mcp never enters
    /// `input_required`: no tool suspends mid-execution to elicit, and the
    /// destructive-confirmation gate resolves on the ORIGINAL `tools/call`
    /// before any task exists — which is the ordering the spec prescribes ("a
    /// server that needs client input _before_ returning a `CreateTaskResult`
    /// uses the multi round-trip request flow on the original request").
    ///
    /// **Both the ordering and the mechanism are right now.** Two earlier
    /// revisions of this comment were each half wrong, and the history is
    /// worth keeping because the halves were wrong in opposite directions.
    /// The first said the gate resolves "through core multi-round-trip" when
    /// it did not; the second corrected that to "the MECHANISM is not" and was
    /// accurate until the gate was converted.
    /// `check_destructive_elicitation` now returns `resultType:
    /// "input_required"` with an integrity-protected `requestState`, and the
    /// client retries under a new id — which is what the MRTR page requires:
    /// "Servers MUST send server-to-client requests (such as `roots/list`,
    /// `sampling/createMessage`, or `elicitation/create`) using the MRTR
    /// pattern. The previous pattern of server-initiated requests is no longer
    /// supported. This is a breaking change."
    ///
    /// It does not change what THIS method should do, because the gate is
    /// upstream of any
    /// task: whichever way the confirmation is carried, it is finished before
    /// a `CreateTaskResult` exists, so no task of this server's ever waits on
    /// input.
    ///
    /// So this server never issues an `inputRequest`, so no key a client sends
    /// can be outstanding, and the spec says what to do with those: "A server
    /// SHOULD ignore any `inputResponses` responses mapped to a key that is
    /// not currently outstanding for the task — including keys that were never
    /// issued". Ignoring all of them is that rule at its limit.
    ///
    /// It exists rather than answering `-32601` because the extension
    /// declaration promises the method: advertising a capability whose methods
    /// the server then refuses is worse than the no-op.
    async fn handle_tasks_update(
        &self,
        id: Option<Value>,
        params: Option<Value>,
    ) -> JsonRpcResponse {
        let Some(params) = params else {
            return JsonRpcResponse::error(id, JsonRpcError::invalid_params("Missing params"));
        };

        let update_params: TaskUpdateParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(e) => {
                return JsonRpcResponse::error(
                    id,
                    JsonRpcError::invalid_params(format!("Invalid params: {e}")),
                );
            }
        };

        // "Servers SHOULD return a JSON-RPC error if the `taskId` does not
        // correspond to a known task." Checked before the ack, so the no-op
        // does not silently absorb a typo'd or TTL-evicted id.
        if self
            .task_store
            .get_task(&update_params.task_id)
            .await
            .is_none()
        {
            return JsonRpcResponse::error(
                id,
                JsonRpcError::invalid_params(format!("Task not found: {}", update_params.task_id)),
            );
        }

        // "On success, the server MUST acknowledge the request with an empty
        // result", and "The `resultType` field MUST be set to `"complete"` on
        // `UpdateTaskResult`".
        JsonRpcResponse::success(id, json!({ "resultType": "complete" }))
    }

    async fn handle_tasks_cancel(
        &self,
        id: Option<Value>,
        params: Option<Value>,
    ) -> JsonRpcResponse {
        let Some(params) = params else {
            return JsonRpcResponse::error(id, JsonRpcError::invalid_params("Missing params"));
        };

        let cancel_params: TaskCancelParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(e) => {
                return JsonRpcResponse::error(
                    id,
                    JsonRpcError::invalid_params(format!("Invalid params: {e}")),
                );
            }
        };

        // "On success, the server MUST acknowledge the request with an empty
        // result", and `CancelTaskResult = Result` — so the ack carries the
        // discriminator and nothing else. It deliberately does NOT echo the
        // task: a client reading a status here would be reading a value the
        // spec calls eventually consistent, and `tasks/get` is where status
        // lives.
        //
        // Only an unknown id is an error ("Servers SHOULD return a JSON-RPC
        // error if the `taskId` does not correspond to a known task"). An
        // already-terminal task is acknowledged like any other: cancellation
        // is cooperative, and the client "MAY delete all state associated with
        // the task as soon as it sends a cancellation", so it cannot know the
        // work had already finished.
        if self
            .task_store
            .cancel_task(&cancel_params.task_id)
            .await
            .is_none()
        {
            return JsonRpcResponse::error(
                id,
                JsonRpcError::invalid_params(format!("Task not found: {}", cancel_params.task_id)),
            );
        }

        JsonRpcResponse::success(id, json!({ "resultType": "complete" }))
    }

    // ========================================================================
    // Completions
    // ========================================================================

    fn handle_completions_complete(
        &self,
        id: Option<Value>,
        params: Option<Value>,
    ) -> JsonRpcResponse {
        use crate::ports::CompletionProvider;

        let Some(params) = params else {
            return JsonRpcResponse::error(id, JsonRpcError::invalid_params("Missing params"));
        };

        let complete_params: CompletionsCompleteParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(e) => {
                return JsonRpcResponse::error(
                    id,
                    JsonRpcError::invalid_params(format!("Invalid params: {e}")),
                );
            }
        };

        // We need a sync config snapshot for completion. Use try_read to avoid
        // blocking; if the config lock is held, return empty completions.
        let Ok(config) = self.config.try_read() else {
            return JsonRpcResponse::success_or_serialize_error(
                id,
                &CompletionsCompleteResult {
                    completion: CompletionResult {
                        values: Vec::new(),
                        total: None,
                        has_more: None,
                    },
                },
            );
        };

        // Build a minimal ToolContext with just the config for completion lookups.
        // CompletionProvider only uses ctx.config.
        let ctx = ToolContext::new(
            Arc::new(config.clone()),
            Arc::clone(&self.validator),
            Arc::clone(&self.sanitizer),
            Arc::clone(&self.audit_logger),
            Arc::clone(&self.history),
            Arc::clone(&self.connection_pool),
            Arc::clone(&self.execute_use_case),
            Arc::clone(&self.rate_limiter),
            Arc::clone(&self.session_manager),
        );

        let values = match &complete_params.reference {
            CompletionRef::Prompt { name } => self
                .completion_provider
                .complete_prompt_argument(
                    name,
                    &complete_params.argument.name,
                    &complete_params.argument.value,
                    &ctx,
                )
                .unwrap_or_default(),
            CompletionRef::Resource { uri } => self
                .completion_provider
                .complete_resource_argument(
                    uri,
                    &complete_params.argument.name,
                    &complete_params.argument.value,
                    &ctx,
                )
                .unwrap_or_default(),
        };

        // The single capping point. `total` is how many completions EXIST for
        // this prefix and `hasMore` says whether any were withheld, so both
        // have to be read off the full list — which is why
        // `DefaultCompletionProvider` no longer truncates. When it did, this
        // `total` was the page size, `has_more` could not become true, and a
        // client with 150 matching hosts was told there were 100 and that the
        // list was complete.
        let total = values.len();
        let has_more = total > MAX_COMPLETIONS;
        let values: Vec<String> = values.into_iter().take(MAX_COMPLETIONS).collect();

        JsonRpcResponse::success_or_serialize_error(
            id,
            &CompletionsCompleteResult {
                completion: CompletionResult {
                    values,
                    total: Some(total),
                    has_more: if has_more { Some(true) } else { None },
                },
            },
        )
    }
}

/// Vendor-namespaced build provenance for `serverInfo._meta`.
///
/// Built through `serde_json::Map` rather than `json!` so the key stays a
/// single source of truth (`BUILD_META_KEY`) instead of a duplicated literal.
fn build_provenance_meta() -> Value {
    let mut map = serde_json::Map::new();
    map.insert(
        BUILD_META_KEY.to_string(),
        json!({
            "rev": BUILD_REV,
            "version": SERVER_VERSION,
        }),
    );
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AuditConfig, HttpTransportConfig, LimitsConfig, SecurityConfig, SessionConfig,
        SshConfigDiscovery, ToolGroupsConfig,
    };

    /// The textual `[` guard in `parse_incoming` is now defence in depth, and
    /// this test is what keeps it that way.
    ///
    /// It used to be the ONLY thing refusing a positional array: the derived
    /// `Deserialize` for `JsonRpcMessage` filled the struct from a JSON
    /// sequence by position, so the array below was a complete, dispatchable
    /// `tools/call` on `ssh_exec` to anything that reached the type without
    /// passing through this one function. Found by `fuzz_jsonrpc_parse`, and
    /// closed by the hand-written `Deserialize` in `src/mcp/protocol.rs`.
    ///
    /// Both halves are asserted because they fail independently: the type
    /// refuses the SHAPE, the guard answers `-32600` rather than `-32700`, and
    /// a client told its JSON was malformed when it was not goes looking in
    /// the wrong place.
    #[test]
    fn a_positional_array_is_refused_by_the_type_and_by_the_guard() {
        const ARRAY: &str =
            r#"["2.0",1,"tools/call",{"name":"ssh_exec","arguments":{"command":"id"}}]"#;

        // What the TYPE does with it, guard bypassed. This is the assertion
        // that used to read the other way round.
        serde_json::from_str::<JsonRpcMessage>(ARRAY)
            .expect_err("a sequence must not fill JsonRpcMessage by position");

        // What the SERVER does with it: an invalid request, not a parse error.
        let err = McpServer::parse_incoming(ARRAY).expect_err("the guard must refuse an array");
        assert_eq!(err.code, -32600, "got: {err:?}");

        // Leading whitespace does not slip past it.
        McpServer::parse_incoming(&format!("  \n\t{ARRAY}"))
            .expect_err("the guard trims before it looks");
    }
    use crate::mcp::transport::{SessionReader, SessionWriter};
    use serde_json::json;
    use std::collections::HashMap;

    /// Build the `Config` used by `create_test_server()`.
    ///
    /// Tests in this module exercise the full handler inventory
    /// (pagination, group filters, etc.). FIND-024 changed the
    /// default profile to a minimal 8-group set, so we explicitly
    /// opt every group in for the test fixture. Production code paths
    /// continue to use whatever the operator put in `tool_groups`.
    ///
    /// Extracted from `create_test_server()` so other tests (e.g. the
    /// progressive-listing test) can start from the same baseline and
    /// then flip a single field, instead of duplicating the whole
    /// struct literal.
    pub(super) fn test_config() -> Config {
        Config {
            hosts: HashMap::new(),
            security: SecurityConfig::default(),
            limits: LimitsConfig::default(),
            // AuditConfig::default() carries the REAL path
            // (~/.local/share/bridge-mcp/audit.log). Test fixtures must not
            // open a developer's actual audit file.
            audit: AuditConfig {
                enabled: false,
                ..AuditConfig::default()
            },
            sessions: SessionConfig::default(),
            tool_groups: crate::mcp::registry::all_enabled_tool_groups_config_for_test(),
            ssh_config: SshConfigDiscovery::default(),
            http: HttpTransportConfig::default(),
            rbac: crate::security::rbac::RbacConfig::default(),
            awx: None,
        }
    }

    /// A session whose CURRENT request declares the tasks extension.
    ///
    /// Goes through `with_request_meta(RequestMeta::from_params(..))`, which
    /// is exactly what `handle_request_with_cancel` does at the chokepoint —
    /// so a test using this exercises the real capability seam instead of a
    /// flag set by hand. Nothing here touches `session.caps`: the handshake
    /// must not be able to grant this extension.
    /// Params carrying the tasks-extension declaration the way a Modern
    /// client sends it: inside this request's own `_meta`.
    ///
    /// Dispatcher-level tests must put it HERE rather than on the session,
    /// because the chokepoint replaces the session's `request_meta` with
    /// whatever it parses from the request it is handling. That is the whole
    /// point of a per-request capability, and it makes these tests exercise
    /// the real seam end to end.
    /// The MINIMAL conforming envelope: capabilities declared, none supported.
    ///
    /// C3 refuses any request whose `_meta.clientCapabilities` is absent, so a
    /// dispatcher-level test that is not ABOUT the envelope has to carry one.
    /// `{}` is the smallest conforming value and asserts nothing about what
    /// the client supports, which is what keeps these tests testing DISPATCH
    /// rather than accidentally testing capability negotiation.
    ///
    /// Deliberately not a bare constant: `params["_meta"] = ..` lets a test
    /// keep whatever real params it needs and add only the envelope.
    /// Params carrying a complete, minimal `_meta` envelope: both keys the
    /// per-request protocol fields table marks `Required: Yes`, and nothing
    /// else. `clientCapabilities: {}` declares no capabilities — an
    /// authoritative declaration, not an omission.
    fn params_declaring_nothing(mut params: Value) -> Value {
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {}
        });
        params
    }

    fn params_declaring_tasks(mut params: Value) -> Value {
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {
                "extensions": { "io.modelcontextprotocol/tasks": {} }
            }
        });
        params
    }

    /// A session scoped to a request declaring exactly `caps`.
    ///
    /// Task 68 deleted `SessionCapabilities`, so a test that used to grant a
    /// capability with `session_ctx.caps.set_supports_elicitation(true)` now
    /// declares it the way a Modern client does: in the request's own `_meta`.
    ///
    /// Not a mechanical substitution. The old flag was per SESSION and
    /// outlived the request; the declaration is per REQUEST and does not.
    /// That is why this builds the context from params instead of mutating
    /// one after the fact — a test that mutated would be describing a
    /// lifetime the server no longer has.
    /// Params declaring `roots`, for tests that go through
    /// `route_incoming_message`.
    ///
    /// Those tests CANNOT use [`session_declaring`]: the router scopes the
    /// session to the message it is routing, replacing `request_meta`
    /// wholesale, so a declaration parked on the session is discarded before
    /// `supports_roots()` is asked. Declaring on the message is not a
    /// workaround for that — it is the only place a Modern client ever
    /// declares anything.
    fn params_declaring_roots() -> Value {
        json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": { "roots": {} }
            }
        })
    }

    fn session_declaring(caps: &Value) -> (SessionContext, mpsc::Receiver<WriterMessage>) {
        let (tx, rx) = mpsc::channel::<WriterMessage>(64);
        let params = json!({
            "_meta": { "io.modelcontextprotocol/clientCapabilities": caps }
        });
        let session =
            SessionContext::new(tx).with_request_meta(RequestMeta::from_params(Some(&params)));
        (session, rx)
    }

    fn session_declaring_tasks() -> (SessionContext, mpsc::Receiver<WriterMessage>) {
        let (tx, rx) = mpsc::channel::<WriterMessage>(64);
        let params = json!({
            "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {
                    "extensions": { "io.modelcontextprotocol/tasks": {} }
                }
            }
        });
        let session =
            SessionContext::new(tx).with_request_meta(RequestMeta::from_params(Some(&params)));
        (session, rx)
    }

    pub(super) fn create_test_server() -> McpServer {
        let (server, _audit_task) = McpServer::new(test_config());
        server
    }

    // ================= in-memory session harness (G-1 / G-9) =================
    //
    // `serve_session`'s reader loop is one of two places the concurrency
    // semaphore is taken (the other is the task worker spawned from
    // `handle_tools_call_async`, G-9) — and the only one that also gates
    // reading the client's *next* message, so a test that calls the
    // handlers directly cannot see the reader-loop freeze at all. These
    // two adapters let a test drive the real reader loop with a scripted
    // message sequence and read back everything it writes.

    /// Feeds `serve_session` a scripted sequence of client messages.
    struct ChannelReader {
        rx: mpsc::UnboundedReceiver<JsonRpcMessage>,
    }

    #[async_trait::async_trait]
    impl SessionReader for ChannelReader {
        async fn recv(&mut self) -> Option<std::result::Result<JsonRpcMessage, JsonRpcError>> {
            self.rx.recv().await.map(Ok)
        }
    }

    /// Collects everything the session writes back.
    struct ChannelWriter {
        tx: mpsc::UnboundedSender<WriterMessage>,
    }

    #[async_trait::async_trait]
    impl SessionWriter for ChannelWriter {
        async fn send(&mut self, msg: WriterMessage) -> crate::error::Result<()> {
            let _ = self.tx.send(msg);
            Ok(())
        }
    }

    /// Build an in-memory `Session` plus the two ends used to drive it:
    /// a sender that plays the client, and a receiver of server output.
    fn in_memory_session() -> (
        Session,
        mpsc::UnboundedSender<JsonRpcMessage>,
        mpsc::UnboundedReceiver<WriterMessage>,
    ) {
        let (client_tx, client_rx) = mpsc::unbounded_channel::<JsonRpcMessage>();
        let (server_tx, server_rx) = mpsc::unbounded_channel::<WriterMessage>();
        let session = Session {
            reader: Box::new(ChannelReader { rx: client_rx }),
            writer: Box::new(ChannelWriter { tx: server_tx }),
        };
        (session, client_tx, server_rx)
    }

    /// One JSON-RPC request, shaped exactly as a reader hands it to the loop.
    fn client_request(id: i64, method: &str, params: Option<Value>) -> JsonRpcMessage {
        JsonRpcMessage {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(id)),
            method: Some(method.to_string()),
            params,
            result: None,
            error: None,
        }
    }

    /// G-1 regression, straight from the audit's own reproduction.
    ///
    /// `tasks/result` used to be a long poll that took a permit from
    /// `limits.max_concurrent_commands` (default 5) INSIDE the reader loop,
    /// so N parked polls froze the entire session: the loop blocks on
    /// `acquire_owned()` before it spawns the handler, so the client's next
    /// message is never read. The audit measured the boundary exactly —
    /// N=4 still answered the probe, N=5 answered neither the probe nor
    /// `tasks/cancel` (the one call that could have released the polls),
    /// and it was still dead 208 s later.
    ///
    /// 3.0.0 deletes the long poll — and then the method: MCP 2026-07-28 has
    /// no `tasks/result` at all, and `tasks/get` is a non-blocking snapshot.
    /// The original reproduction (many never-completing tasks, each held open
    /// by a blocking poll) can no longer be built.
    ///
    /// The exemption this guards, `is_concurrency_exempt`, survives both
    /// changes and is still load-bearing — it keys on the method PREFIX, so
    /// what needs proving is that `tasks/*` never reaches `acquire_owned()`
    /// at all. That matters more now, not less: task workers legitimately
    /// hold every permit during normal operation, so a full semaphore is
    /// the busy state, not a fault. This re-anchors the original shape onto
    /// the surviving methods — N `tasks/get` polls at and past the
    /// concurrency limit (5), with every permit held by an entirely separate
    /// mechanism, plus a `tasks/cancel`. All must still answer.
    ///
    /// The probe is `tasks/cancel` rather than `ping` because 2026-07-28
    /// deleted `ping`, and `is_concurrency_exempt` no longer matches it —
    /// a deleted method would be answered `-32601` and would prove the
    /// reader loop is alive but say nothing about the exemption. It is also
    /// the audit's own named victim: `tasks/cancel` was the one request
    /// that could have released the parked polls, and could not be read.
    ///
    /// The other cluster's re-anchoring of this same test (a walk over
    /// N = 1..6 parked polls) could not be carried across: it parks on
    /// `tasks/result`, calls `create_task(Some(600_000))` and probes with
    /// `tasks/list`, and 3.0.0 deleted all three. Holding the semaphore
    /// directly reproduces the same full-semaphore state without them.
    ///
    /// This is the ONLY execution coverage of `is_concurrency_exempt`;
    /// deleting it would leave the exemption pinned by nothing.
    #[tokio::test]
    async fn control_plane_survives_a_full_concurrency_semaphore() {
        let server = Arc::new(create_test_server());
        assert_eq!(
            server.concurrent_limit.available_permits(),
            5,
            "fixture must keep the default max_concurrent_commands"
        );

        // Hold every permit: no ordinary (non-exempt) command may run.
        let permits = Arc::clone(&server.concurrent_limit)
            .acquire_many_owned(5)
            .await
            .unwrap();

        // 6 tasks, one past the 5-permit limit — the same "at and past"
        // shape the original `parked_polls` table walked.
        let mut task_ids = Vec::new();
        for _ in 0..6 {
            let (task_id, _cancel) = server.task_store.create_task().await.unwrap();
            task_ids.push(task_id);
        }

        let (session, client_tx, mut server_rx) = in_memory_session();
        let serve = tokio::spawn(
            Arc::clone(&server).serve_session(session, tokio_util::sync::CancellationToken::new()),
        );

        let mut expected_ids: std::collections::HashSet<Option<Value>> =
            std::collections::HashSet::new();
        for (i, task_id) in task_ids.iter().enumerate() {
            let id = i64::try_from(i).unwrap();
            client_tx
                .send(client_request(
                    id,
                    "tasks/get",
                    // The envelope is not decoration here: `tasks/get` is
                    // capability-gated per request, so without it these polls
                    // would be answered with `-32021` and the test would be
                    // measuring the gate instead of the semaphore.
                    Some(json!({
                        "taskId": task_id,
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                            "io.modelcontextprotocol/clientCapabilities": {
                                "extensions": { "io.modelcontextprotocol/tasks": {} }
                            }
                        }
                    })),
                ))
                .unwrap();
            expected_ids.insert(Some(json!(id)));
        }
        // The probe: a DIFFERENT exempt method, sent after the polls, so
        // this proves the exemption is prefix-wide and the reader loop is
        // still consuming new messages -- not merely that six identical
        // requests queued before the semaphore filled.
        client_tx
            .send(client_request(
                9999,
                "tasks/cancel",
                Some(json!({
                    "taskId": task_ids[0],
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {
                            "extensions": { "io.modelcontextprotocol/tasks": {} }
                        }
                    }
                })),
            ))
            .unwrap();
        expected_ids.insert(Some(json!(9999)));

        let mut answered = std::collections::HashSet::new();
        while answered.len() < expected_ids.len() {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(3), server_rx.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "session froze with every concurrency permit held: only answered \
                         {answered:?} of {expected_ids:?} so far"
                    )
                })
                .expect("session writer channel closed");

            match msg {
                WriterMessage::Response(response) => {
                    assert!(response.error.is_none(), "unexpected error: {response:?}");
                    answered.insert(response.id.clone());
                }
                WriterMessage::Notification(_) => {
                    panic!("expected a response, got a notification")
                }
            }
        }

        assert_eq!(
            answered, expected_ids,
            "every tasks/get poll and the tasks/cancel probe must all be answered \
             despite every concurrency permit being held"
        );

        drop(permits);
        serve.abort();
    }

    /// `spawn_cleanup_tasks` must actually spawn one loop per expiring
    /// resource. Returning an empty vec compiles and lets the serve loop
    /// run normally, but silently disables session/task/output-cache/pool
    /// expiry for the lifetime of the process — nothing else in the tree
    /// notices. Caught as a MISSED mutant on 2026-08-11.
    #[tokio::test]
    async fn test_spawn_cleanup_tasks_spawns_one_loop_per_resource() {
        let server = create_test_server();
        let handles = server.spawn_cleanup_tasks();

        assert_eq!(
            handles.len(),
            4,
            "expected one cleanup loop per expiring resource \
             (session manager, task store, output cache, connection pool)"
        );
        assert!(
            handles.iter().all(|h| !h.is_finished()),
            "a cleanup loop exited immediately instead of ticking forever"
        );

        for handle in handles {
            handle.abort();
        }
    }

    /// 2026-07-28 has no handshake, so the server holds no "initialized"
    /// state. This test is a grep-in-a-test: if someone reintroduces a
    /// connection-scoped readiness flag, it fails and points them at
    /// `server/discover`, which is stateless by construction.
    ///
    /// It searches only the PRODUCTION half of the file. Do not "simplify"
    /// this back to `src.contains(...)`: the needle also occurs in this
    /// test's own assertion, so searching the whole file matches itself and
    /// the test can never pass — which is exactly how it was first written.
    /// Splitting beats escaping the literal because it also survives a future
    /// test that mentions the field name in passing.
    ///
    /// `expect` rather than a lenient fallback: if the anchor ever stops
    /// matching, this must fail loudly on the anchor instead of silently
    /// widening the search back to the whole file.
    #[test]
    fn test_server_holds_no_handshake_state() {
        let src = include_str!("server.rs");
        let (production, _tests) = src
            .split_once("#[cfg(test)]\nmod tests {")
            .expect("anchor `#[cfg(test)]\\nmod tests {` not found; fix this test's split");
        assert!(
            !production.contains("initialized: AtomicBool"),
            "McpServer regained an `initialized` flag; 2026-07-28 has no handshake \
             and server/discover must stay stateless"
        );
    }

    /// G-6 (audit 2026-08-19) forced `resources.subscribe: false` because
    /// nothing in the crate emitted `notifications/resources/updated`, and
    /// left a standing instruction to flip it back in the same commit that
    /// adds the emitter. `spawn_resource_update_watch` is that emitter.
    ///
    /// The flag on its own would be satisfied by a server that simply
    /// started lying again, so this also pins the producer it advertises:
    /// a subscribed URI really does get published.
    ///
    /// Re-pointed from `handle_initialize` to `server/discover` in the 3.0.0
    /// integration merge. The handshake is gone; the JSON path is unchanged,
    /// so the assertion survives the move verbatim.
    #[tokio::test]
    async fn test_resources_capability_advertises_subscribe() {
        let server = create_test_server();
        let response = server.handle_discover(Some(json!(1)), None).await;

        assert!(response.error.is_none());
        let result = response.result.expect("server/discover result");

        assert_eq!(
            result["capabilities"]["resources"]["subscribe"],
            json!(true),
            "a real emitter exists, so the flag is honest again"
        );
        assert_eq!(
            result["capabilities"]["resources"]["listChanged"],
            json!(true),
            "listChanged IS honored (config reload broadcasts \
             resources_list_changed) and must stay advertised"
        );

        // The producer the flag promises, exercised end to end.
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        server
            .handle_subscriptions_listen(
                Some(json!(2)),
                Some(json!({
                    "notifications": { "resourceSubscriptions": ["history://recent"] }
                })),
                Some(&session_ctx),
            )
            .await;
        let _ack = rx.try_recv().expect("ack notification");
        server.history.record_success("host", "uptime", 0, 5);
        let mut last_revision: u64 = 0;
        assert_eq!(
            watch_once(&server.subscriptions, &server.history, &mut last_revision),
            1,
            "resources.subscribe: true must be backed by a producer that fires"
        );
    }

    /// A Legacy client that still opens with `initialize` gets `-32601` — the
    /// method does not exist in 2026-07-28 — and the refusal names the revision
    /// that does work, in the message and in `data.supported`. Not a fake
    /// handshake, and not the bare "Method not found: initialize" the generic
    /// arm would give.
    ///
    /// A dual-era client never sees this: it probes with `server/discover`
    /// first (`/specification/2026-07-28/basic/transports/stdio`, "Backward
    /// Compatibility"). A Legacy-only client never probes, so this error is
    /// the only place it can learn which revision would have worked.
    #[tokio::test]
    async fn test_legacy_initialize_is_method_not_found_and_names_the_revision() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "initialize".to_string(),
            params: Some(json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {"elicitation": {}},
                "clientInfo": {"name": "legacy-client", "version": "1.0.0"}
            })),
        };

        let response = server.handle_request(request).await;

        assert!(response.result.is_none(), "initialize must not succeed");
        let error = response.error.expect("initialize must return an error");
        assert_eq!(error.code, -32601);
        assert!(
            error.message.starts_with("Method not found: initialize"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("2026-07-28") && error.message.contains("server/discover"),
            "the message is all a Legacy client may show its user: {}",
            error.message
        );

        let data = error.data.expect("data payload");
        assert_eq!(data["supported"], json!(["2026-07-28"]));
        assert_eq!(data["requested"], json!("2025-11-25"));
    }

    /// Malformed `initialize` params must not change the answer. The handler
    /// reads `protocolVersion` straight off the raw `Value`, so a payload that
    /// would fail `InitializeParams` deserialization still round-trips the
    /// requested version back to the client.
    #[tokio::test]
    async fn test_legacy_initialize_malformed_params_still_echoes_version() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(2)),
            method: "initialize".to_string(),
            // No clientInfo, no capabilities — `InitializeParams` cannot parse
            // this, but `protocolVersion` is still right there.
            params: Some(json!({"protocolVersion": "2024-11-05"})),
        };

        let response = server.handle_request(request).await;

        let error = response.error.expect("initialize must return an error");
        assert_eq!(error.code, -32601);
        assert_eq!(error.data.unwrap()["requested"], json!("2024-11-05"));
    }

    /// No params at all: still `-32601`, with an empty `requested`.
    #[tokio::test]
    async fn test_legacy_initialize_without_params() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(3)),
            method: "initialize".to_string(),
            params: None,
        };

        let response = server.handle_request(request).await;

        let error = response.error.expect("initialize must return an error");
        assert_eq!(error.code, -32601);
        assert_eq!(error.data.unwrap()["requested"], json!(""));
    }

    /// `initialize` must mutate nothing. Before 3.0.0 it wrote three
    /// `SessionCapabilities` `AtomicBool`s, the per-session
    /// `runtime_max_output` slot, and a server-wide `client_info` — a Legacy
    /// client could therefore hand itself elicitation rights through a
    /// handshake this server no longer honors.
    ///
    /// Only the capability flags are asserted here because they are all that
    /// still exists to assert. `McpServer::client_info` was deleted once this
    /// arm stopped writing it: Modern carries `clientInfo` per request in the
    /// `_meta` envelope (`RequestMeta::client_info`), so a server-wide "the
    /// client" is meaningless for a stateless server serving concurrent
    /// sessions. That guarantee is now structural — there is no field left to
    /// record an identity into — which is stronger than this test was.
    #[tokio::test]
    async fn test_legacy_initialize_mutates_no_handshake_state() {
        let server = create_test_server();
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session = SessionContext::new(tx);

        assert!(!session.supports_elicitation());
        assert!(!session.supports_roots());
        assert!(!session.supports_sampling());

        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(4)),
            method: "initialize".to_string(),
            params: Some(json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {
                    "elicitation": {},
                    "sampling": {},
                    "roots": {"listChanged": true}
                },
                "clientInfo": {"name": "legacy-client", "version": "1.0.0"}
            })),
        };

        let response = server
            .handle_request_with_cancel(request, None, Some(&session))
            .await
            .expect("only subscriptions/listen answers nothing");

        assert_eq!(response.error.expect("must error").code, -32601);
        assert!(
            !session.supports_elicitation(),
            "a rejected handshake granted elicitation"
        );
        assert!(
            !session.supports_roots(),
            "a rejected handshake granted roots"
        );
        assert!(
            !session.supports_sampling(),
            "a rejected handshake granted sampling"
        );
    }

    /// Full wire shape of `server/discover`, asserted against a literal.
    ///
    /// Source: MCP 2026-07-28 `/specification/2026-07-28/server/discover`.
    /// Note `serverInfo` is NOT a sibling of `capabilities` any more — it moved
    /// inside `result._meta` under the reverse-DNS key
    /// `io.modelcontextprotocol/serverInfo`. A client that still reads
    /// `result.serverInfo` gets `null`.
    ///
    /// `serverInfo` itself carries a nested `_meta` with build provenance
    /// (`build_provenance_meta()`, keyed by `BUILD_META_KEY`) — the plan this
    /// was written against omitted that field from its literal, the same gap
    /// `test_handshake_payload_is_byte_identical` (Task 12) already had to
    /// close. `build_discovery_payload` populates it unconditionally.
    ///
    /// There is deliberately NO `capabilities.tasks` here, and its absence is
    /// load-bearing rather than an omission. Tasks are an EXTENSION in
    /// 2026-07-28, declared under `capabilities.extensions` keyed by
    /// `io.modelcontextprotocol/tasks` — which this literal does assert, two
    /// keys below. The 2025-11-25 core block (`list`/`cancel`/`requests`)
    /// could not be declared here even if we wanted to: `tasks/list` no longer
    /// exists, and per-request support is not something a server announces.
    /// Restoring it would re-advertise two methods the server does not serve.
    #[tokio::test]
    async fn test_server_discover_full_wire_shape() {
        let server = create_test_server();
        let response = server
            .handle_discover(Some(json!("discover-1")), None)
            .await;

        assert!(response.error.is_none(), "server/discover must not error");
        assert_eq!(response.id, Some(json!("discover-1")));
        let result = response
            .result
            .expect("server/discover must return a result");

        let expected_instructions = {
            let config = server.config.read().await;
            instructions::build_instructions(&config, server.registry.len(), None)
        };

        assert_eq!(
            result,
            json!({
                "resultType": "complete",
                "supportedVersions": ["2026-07-28"],
                "capabilities": {
                    "tools": {"listChanged": true},
                    "prompts": {"listChanged": true},
                    "resources": {"subscribe": true, "listChanged": true},
                    "completions": {},
                    "logging": {},
                    "extensions": {
                        "io.modelcontextprotocol/tasks": {},
                        "com.bridge-mcp/output-pagination": {}
                    }
                },
                "_meta": {
                    "io.modelcontextprotocol/serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                        "description": "Secure SSH bridge for remote server management via MCP",
                        "websiteUrl": "https://github.com/muchiny/bridge-mcp",
                        "icons": [{
                            "src": SERVER_ICON_URL,
                            "mimeType": "image/svg+xml",
                            "sizes": ["any"]
                        }],
                        "_meta": {
                            "io.github.muchiny/build": {
                                "rev": BUILD_REV,
                                "version": SERVER_VERSION
                            }
                        }
                    }
                },
                "instructions": expected_instructions,
                "ttlMs": 3_600_000,
                "cacheScope": "private"
            })
        );
    }

    /// Tripwire: `cacheScope: "private"` on `server/discover` has TWO
    /// independent live reasons, and this test pins both by BEHAVIOUR rather
    /// than by grepping source shapes.
    ///
    /// Reason 1 (the CONTROLLING one, since the 2026-08-23 per-client LIMITS
    /// fix): `instructions` states `effective_max_output_chars(client_name)`
    /// on its LIMITS line, which reads a per-client override — the built-in
    /// Tier 1 override alone doubles the base limit for Claude clients. A
    /// `"public"` result asserts every caller gets a byte-identical response
    /// that any intermediary MAY replay to any other caller; that is no
    /// longer true here, so `"public"` would tell some caller the wrong
    /// number. This is checked below by actually building two payloads with
    /// different `client_name`s and asserting the instructions differ — NOT
    /// by asserting the enum variant alone, which would pass even if a future
    /// edit made `effective_max_output_chars` ignore its argument.
    ///
    /// Reason 2 (independent, still live, previously the sole reason this
    /// test existed): group enablement is process-wide (`config.tool_groups`)
    /// and `rbac.enabled: true` is rejected at config load
    /// (`src/config/loader.rs:226`), so `capabilities` and the tool inventory
    /// remain byte-identical for every caller. That is NOT what makes
    /// `"private"` correct today — Reason 1 already does — but it is a
    /// standing reason a future fix to Reason 1 (e.g. moving the LIMITS
    /// number out of `instructions`) must not treat as license to revert to
    /// `"public"` without re-examining RBAC too. When RBAC becomes real —
    /// `RbacConfig::default().enabled` turns `true`, or the loader stops
    /// rejecting it — this half of the test fails on its own.
    ///
    /// Do not silence either half by editing an assertion instead of the
    /// production code it is pinning.
    #[tokio::test]
    async fn test_cache_scope_is_private_for_two_independent_reasons() {
        // Reason 1: instructions actually vary by caller identity. This is
        // the assertion that would catch a regression back to the pre-fix
        // behavior even if someone left `cache_scope: CacheScope::Private`
        // in place by habit while quietly breaking the thing that justifies
        // it.
        let server = create_test_server();
        let claude_payload = server.build_discovery_payload(Some("claude-code")).await;
        let other_payload = server
            .build_discovery_payload(Some("some-other-client"))
            .await;
        assert_ne!(
            claude_payload.instructions, other_payload.instructions,
            "server/discover's instructions no longer vary by caller — if this \
             is intentional, cacheScope's \"private\" reasoning in this test and \
             in handle_discover's doc comment needs re-examining, not just this \
             assertion"
        );

        // Reason 1, continued: the actual wire value really is "private".
        let result = server
            .handle_discover(Some(json!(1)), None)
            .await
            .result
            .expect("server/discover must return a result");
        assert_eq!(result["cacheScope"], "private");

        // Reason 2: RBAC is still dead, checked by behavior, twice.
        assert!(
            !crate::security::rbac::RbacConfig::default().enabled,
            "RBAC default flipped to enabled: capabilities and tool inventory \
             can no longer be treated as byte-identical across callers"
        );

        // Second, independent encoding of the same precondition: an operator
        // who asks for RBAC must still be refused at config load.
        let yaml = "\
hosts:
  test:
    hostname: \"10.0.0.1\"
    user: testuser
    auth:
      type: agent
security:
  mode: permissive
rbac:
  enabled: true
";
        let config_file = tempfile::NamedTempFile::new().expect("create temp config");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(config_file.path(), std::fs::Permissions::from_mode(0o600))
                .expect("tighten temp config permissions");
        }
        std::fs::write(config_file.path(), yaml).expect("write temp config");

        let err = crate::config::load_config(config_file.path()).expect_err(
            "`rbac.enabled: true` loaded successfully: per-caller authorization may now \
             be live on top of the per-client LIMITS line",
        );
        assert!(
            matches!(
                &err,
                crate::error::BridgeError::ConfigInvalid { field, .. } if field == "rbac.enabled"
            ),
            "`rbac.enabled: true` was rejected for the wrong reason ({err}); the \
             load-time RBAC refusal that keeps capabilities byte-identical is gone"
        );
    }

    /// `server/discover` must be reachable through the public dispatcher, not
    /// just as a direct method call.
    #[tokio::test]
    async fn test_server_discover_is_routed() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(7)),
            method: "server/discover".to_string(),
            params: Some(json!({
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": {
                        "name": "ExampleClient",
                        "version": "1.0.0"
                    },
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            })),
        };

        let response = server.handle_request(request).await;

        assert!(
            response.error.is_none(),
            "server/discover fell through to -32601: {:?}",
            response.error
        );
        assert_eq!(response.result.unwrap()["resultType"], "complete");
    }

    #[tokio::test]
    async fn test_handle_tools_list_returns_all_registered_tools() {
        let server = create_test_server();

        let response = server.handle_tools_list(Some(json!(1)), None).await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let tools = result["tools"].as_array().unwrap();

        // Verify default tools are present
        let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();

        assert!(tool_names.contains(&"ssh_exec"));
        assert!(tool_names.contains(&"ssh_status"));
        assert!(tool_names.contains(&"ssh_history"));
        assert!(tool_names.contains(&"ssh_upload"));
        assert!(tool_names.contains(&"ssh_download"));
    }

    #[tokio::test]
    async fn test_handle_tools_list_tools_have_required_fields() {
        let server = create_test_server();

        let response = server.handle_tools_list(Some(json!(1)), None).await;

        let result = response.result.unwrap();
        let tools = result["tools"].as_array().unwrap();

        for tool in tools {
            assert!(tool["name"].is_string(), "Tool missing name");
            assert!(tool["description"].is_string(), "Tool missing description");
            assert!(tool["inputSchema"].is_object(), "Tool missing inputSchema");
        }
    }

    #[tokio::test]
    async fn test_handle_tools_call_missing_params() {
        let server = create_test_server();

        let response = server
            .handle_tools_call(Some(json!(1)), None, None, None)
            .await;

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert_eq!(error.code, -32602); // Invalid params
        assert!(error.message.contains("Missing"));
    }

    #[tokio::test]
    async fn test_handle_tools_call_invalid_params() {
        let server = create_test_server();
        let params = json!({
            "invalid": "structure"
        });

        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert_eq!(error.code, -32602); // Invalid params
    }

    #[tokio::test]
    async fn test_handle_tools_call_unknown_tool() {
        let server = create_test_server();
        let params = json!({
            "name": "nonexistent_tool",
            "arguments": {}
        });

        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;

        // A name that is not in the registry is an invalid `name` PARAMETER,
        // so it is a JSON-RPC error, not a tool result. The previous comment
        // here claimed "(MCP spec)" for the isError envelope — that is false;
        // the spec reserves isError for a tool that RAN and failed.
        let error = response
            .error
            .expect("an unknown tool must be a JSON-RPC error");
        assert_eq!(error.code, -32602);
        assert!(
            error.message.contains("nonexistent_tool"),
            "error must name the unknown tool, got: {}",
            error.message
        );
    }

    #[tokio::test]
    async fn test_destructive_gate_blocks_when_elicitation_unsupported() {
        // Enable the gate; client has not advertised elicitation support.
        // Use all-enabled tool groups to keep `ssh_cron_remove` registered
        // (FIND-024 default profile excludes the `cron` group).
        let mut config = Config {
            hosts: HashMap::new(),
            security: SecurityConfig::default(),
            limits: LimitsConfig::default(),
            // AuditConfig::default() carries the REAL path
            // (~/.local/share/bridge-mcp/audit.log). Test fixtures must not
            // open a developer's actual audit file.
            audit: AuditConfig {
                enabled: false,
                ..AuditConfig::default()
            },
            sessions: SessionConfig::default(),
            tool_groups: crate::mcp::registry::all_enabled_tool_groups_config_for_test(),
            ssh_config: SshConfigDiscovery::default(),
            http: HttpTransportConfig::default(),
            rbac: crate::security::rbac::RbacConfig::default(),
            awx: None,
        };
        config.security.require_elicitation_on_destructive = true;
        let (server, _task) = McpServer::new(config);
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        // session_ctx.supports_elicitation() defaults to false.

        // ssh_cron_remove is annotated destructive
        let params = json!({
            "name": "ssh_cron_remove",
            "arguments": {"host": "prod", "name": "backup"}
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session_ctx))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert!(result["isError"].as_bool().unwrap_or(false));
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            text.contains("did not declare the `elicitation` capability"),
            "unexpected error text: {text}"
        );
    }

    #[tokio::test]
    async fn test_tools_list_surfaces_meta_tools() {
        let server = create_test_server();
        let response = server.handle_tools_list(Some(json!(1)), None).await;
        let tools = response.result.unwrap()["tools"]
            .as_array()
            .cloned()
            .unwrap();
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&super::super::meta_tools::LIST_TOOL_GROUPS));
        assert!(names.contains(&super::super::meta_tools::SEARCH_TOOLS));
        assert!(names.contains(&super::super::meta_tools::DESCRIBE_TOOL));
        // G-21 (audit 2026-08-19): the `mcp_call_tool` rewrite at the top of
        // `handle_tools_call` is UNCONDITIONAL, so the dispatcher is callable in
        // full mode too. Listing it only in progressive mode left a
        // callable-but-undocumented method. Advertise where it is dispatchable.
        assert!(names.contains(&super::super::meta_tools::CALL_TOOL));
    }

    #[tokio::test]
    async fn test_tools_list_progressive_mode_lists_only_meta_tools() {
        let mut config = test_config();
        config.tool_groups.listing = crate::config::types::ToolListingMode::Progressive;
        let (server, _audit) = McpServer::new(config);

        let response = server.handle_tools_list(Some(json!(1)), None).await;
        let tools = response.result.unwrap()["tools"]
            .as_array()
            .cloned()
            .unwrap();
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();

        assert_eq!(
            names.len(),
            4,
            "exactly 4 tools in progressive mode: {names:?}"
        );
        assert!(names.contains(&super::super::meta_tools::LIST_TOOL_GROUPS));
        assert!(names.contains(&super::super::meta_tools::SEARCH_TOOLS));
        assert!(names.contains(&super::super::meta_tools::DESCRIBE_TOOL));
        assert!(names.contains(&super::super::meta_tools::CALL_TOOL));
    }

    #[tokio::test]
    async fn test_tools_call_dispatches_list_tool_groups() {
        let server = create_test_server();
        let params = json!({
            "name": super::super::meta_tools::LIST_TOOL_GROUPS,
            "arguments": {}
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;
        let result = response.result.unwrap();
        assert_ne!(result["isError"].as_bool(), Some(true));
        let structured = &result["structuredContent"];
        assert!(structured["total_groups"].as_u64().unwrap_or(0) > 0);
        assert!(structured["groups"].is_array());
    }

    #[tokio::test]
    async fn test_tools_call_dispatches_search_tools() {
        let server = create_test_server();
        let params = json!({
            "name": super::super::meta_tools::SEARCH_TOOLS,
            "arguments": {"query": "docker", "limit": 3}
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;
        let result = response.result.unwrap();
        assert_ne!(result["isError"].as_bool(), Some(true));
        let structured = &result["structuredContent"];
        let results = structured["results"].as_array().unwrap();
        assert_ne!(results.first(), None);
        assert!(results.len() <= 3);
    }

    #[tokio::test]
    async fn test_tools_call_dispatches_describe_tool() {
        let server = create_test_server();
        // First find a real tool via list
        let list_response = server.handle_tools_list(Some(json!(1)), None).await;
        let first_real = list_response.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|t| {
                let name = t["name"].as_str()?.to_string();
                // G-21 (audit 2026-08-19): `mcp_call_tool` is now listed in full
                // mode too, and `is_meta_tool` deliberately does not recognize it
                // (it's a dispatcher, not one of the three meta-tools) — exclude
                // it explicitly so this still finds an actual registry tool.
                (!super::super::meta_tools::is_meta_tool(&name)
                    && name != super::super::meta_tools::CALL_TOOL)
                    .then_some(name)
            })
            .expect("registry has a real tool");

        let params = json!({
            "name": super::super::meta_tools::DESCRIBE_TOOL,
            "arguments": {"name": first_real}
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;
        let result = response.result.unwrap();
        assert_ne!(result["isError"].as_bool(), Some(true));
        let structured = &result["structuredContent"];
        assert_eq!(structured["name"], first_real);
        assert!(structured["input_schema"].is_object());
        assert!(structured["reduction_strategy"].is_string());
    }

    #[tokio::test]
    async fn test_call_tool_dispatches_inner_meta_tool() {
        let server = create_test_server();
        let params = json!({
            "name": super::super::meta_tools::CALL_TOOL,
            "arguments": {"name": super::super::meta_tools::LIST_TOOL_GROUPS}
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert!(
            !result["isError"].as_bool().unwrap_or(false),
            "got: {result}"
        );
    }

    /// Supersedes `test_task_through_call_tool_is_accepted`, which asked for
    /// the task with `params.task` through the dispatcher.
    ///
    /// The dispatcher rewrites `params.name` to the INNER tool before the
    /// promotion check runs, so promotion keys on the tool that will actually
    /// execute — the same rule the dispatcher's own comment demands of any
    /// future RBAC enforcement, for the same reason: a decision keyed on the
    /// outer name (`mcp_call_tool`) would be steerable by wrapping.
    ///
    /// The negative half is what makes it a test of the KEY rather than of
    /// the dispatcher: the same wrapper around a tool that is not on the list
    /// must stay synchronous.
    #[tokio::test]
    async fn promotion_keys_on_the_inner_tool_of_mcp_call_tool() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();

        let promoted = json!({
            "name": super::super::meta_tools::CALL_TOOL,
            "arguments": {
                "name": "ssh_vuln_scan",
                "arguments": {"host": "nowhere"}
            }
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(promoted), None, Some(&session))
            .await;
        assert!(response.error.is_none(), "{:?}", response.error);
        let result = response.result.expect("task handle");
        assert_eq!(result["resultType"], "task");
        assert_eq!(result["status"], "working");

        let plain = json!({
            "name": super::super::meta_tools::CALL_TOOL,
            "arguments": {"name": "ssh_status", "arguments": {}}
        });
        let response = server
            .handle_tools_call(Some(json!(2)), Some(plain), None, Some(&session))
            .await;
        let result = response.result.expect("synchronous result");
        assert_eq!(
            result["resultType"], "complete",
            "an unlisted inner tool must not be promoted: {result}"
        );
        assert!(result.get("taskId").is_none(), "{result}");
        assert!(result["content"].is_array());
    }

    #[tokio::test]
    async fn test_call_tool_missing_name_is_tool_error() {
        let server = create_test_server();
        let params = json!({
            "name": super::super::meta_tools::CALL_TOOL,
            "arguments": {}
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;

        let result = response.result.unwrap();
        assert!(result["isError"].as_bool().unwrap_or(false));
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(text.contains("`name`"), "got: {text}");
    }

    #[tokio::test]
    async fn test_call_tool_unknown_inner_tool() {
        let server = create_test_server();
        let params = json!({
            "name": super::super::meta_tools::CALL_TOOL,
            "arguments": {"name": "ssh_does_not_exist"}
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;

        // Normal unknown-tool error path — proves the rewrite fell through
        // to the registry rather than being swallowed by a meta branch. Since
        // G-22 (-32602 for unknown tool, both call sites) this is a JSON-RPC
        // error, not an isError tool result. Naming the INNER tool in the
        // message (not just the -32602 code) pins that the rewrite actually
        // happened — a regression that dropped it entirely would still
        // reach the registry with `mcp_call_tool` as the name and still
        // fail with -32602, but wouldn't mention `ssh_does_not_exist`.
        let error = response.error.expect("unknown inner tool must be -32602");
        assert_eq!(error.code, -32602);
        assert!(
            error.message.contains("ssh_does_not_exist"),
            "must name the inner tool the rewrite dispatched to, got: {}",
            error.message
        );
    }

    #[tokio::test]
    async fn test_call_tool_self_reference_is_unknown_tool() {
        // Regression test pinning the single-`if` no-recursion property: a
        // client that wraps `mcp_call_tool` as its own inner tool name must
        // NOT be dispatched again — `call_params.name` is rewritten exactly
        // once, so the (still-)CALL_TOOL name falls through to the registry
        // and fails as an ordinary unknown tool.
        let server = create_test_server();
        let params = json!({
            "name": super::super::meta_tools::CALL_TOOL,
            "arguments": {"name": super::super::meta_tools::CALL_TOOL}
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;

        // Since G-22, an unknown tool (including this self-reference falling
        // through to the registry) is a JSON-RPC error, not an isError
        // tool result.
        let error = response
            .error
            .expect("self-reference must not recurse, must fail as unknown tool");
        assert_eq!(error.code, -32602);
        assert!(
            error.message.to_lowercase().contains("unknown tool"),
            "got: {}",
            error.message
        );
    }

    #[tokio::test]
    async fn test_destructive_gate_enabled_by_default() {
        // FIND-022: default config now sets
        // `require_elicitation_on_destructive = true` (security-first).
        // A destructive tool call from a session whose client did NOT
        // advertise elicitation MUST be rejected by the gate before
        // execution.
        let server = create_test_server();
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        // session_ctx.supports_elicitation() defaults to false —
        // the gate should refuse.
        let params = json!({
            "name": "ssh_cron_remove",
            "arguments": {"host": "nonexistent", "name": "x"}
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session_ctx))
            .await;
        let result = response.result.unwrap();
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            text.contains("did not declare the `elicitation` capability"),
            "gate must fire by default (FIND-022): {text}"
        );
    }

    #[test]
    fn test_plan_command_from_args_caps_by_chars() {
        // Long ASCII command is capped and marked.
        let args = json!({"command": "a".repeat(PLAN_COMMAND_MAX_CHARS + 500)});
        let cmd = plan_command_from_args(Some(&args)).expect("command extracted");
        assert!(cmd.ends_with("\n… (command truncated)"));
        assert_eq!(
            cmd.trim_end_matches("\n… (command truncated)")
                .chars()
                .count(),
            PLAN_COMMAND_MAX_CHARS
        );

        // Multibyte command must not panic and must cap on chars, not bytes.
        let args = json!({"command": "é".repeat(PLAN_COMMAND_MAX_CHARS + 500)});
        let cmd = plan_command_from_args(Some(&args)).expect("command extracted");
        assert_eq!(
            cmd.trim_end_matches("\n… (command truncated)")
                .chars()
                .count(),
            PLAN_COMMAND_MAX_CHARS
        );

        // Short command passes through untouched.
        let args = json!({"command": "systemctl restart nginx"});
        assert_eq!(
            plan_command_from_args(Some(&args)).as_deref(),
            Some("systemctl restart nginx")
        );

        // No `command` field, no plan.
        assert!(plan_command_from_args(Some(&json!({"host": "prod"}))).is_none());
        assert!(plan_command_from_args(None).is_none());
    }

    #[tokio::test]
    async fn test_destructive_elicitation_summary_survives_multibyte_args() {
        // Regression: the destructive-gate summary used to slice the
        // serialized args with `&s[..300]` — a BYTE index. Any multibyte
        // char straddling byte 300 panicked ("byte index is not a char
        // boundary"), and `panic = "abort"` made that kill the server.
        // The pad loop flips the prefix parity so at least one iteration
        // lands mid-char whatever the serializer's key order.
        for pad in 0..4_usize {
            let server = create_test_server();
            let (session_ctx, _rx) = session_declaring(&json!({ "elicitation": {} }));

            let params = json!({
                "name": "ssh_cron_remove",
                "arguments": {
                    "host": "h".repeat(pad),
                    "name": "é".repeat(400),
                }
            });
            // After the fix this call blocks on the elicitation round-trip;
            // the timeout is the "did not panic" success path.
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(300),
                server.handle_tools_call(Some(json!(1)), Some(params), None, Some(&session_ctx)),
            )
            .await;
        }
    }

    // ============== MRTR: sealed result + sampling ==============

    fn summarising_call() -> ToolCallParams {
        serde_json::from_value(json!({
            "name": "ssh_diagnose",
            "arguments": { "host": "prod", "summarize": true }
        }))
        .expect("valid params")
    }

    fn finished_result() -> ToolCallResult {
        let mut result = ToolCallResult::text("disk 91% full\nnginx failed");
        result.structured_content = Some(json!({ "disk_pct": 91 }));
        result
    }

    /// The `summarize=true` round trip must not lose the remote exit code:
    /// the retry answers from the sealed state alone, and a missing code is
    /// exit 0 for a failed command on the daemon path. Goes through the real
    /// serialize/deserialize the state takes, and the real wire serializer.
    #[test]
    fn a_sealed_result_keeps_the_remote_exit_code_through_the_summary_round_trip() {
        let finished = ToolCallResult::text("[exit:2]\nboom").with_remote_exit_code_only(2);
        let sealed: SealedResult =
            serde_json::from_value(serde_json::to_value(SealedResult::of(&finished)).unwrap())
                .unwrap();
        let unsealed = sealed.into_result();
        assert_eq!(unsealed.remote_exit_code, Some(2));
        assert_eq!(
            unsealed.is_error,
            Some(false),
            "the verdict is not invented"
        );

        let summarised = McpServer::append_summary(unsealed, "it failed");
        assert_eq!(summarised.remote_exit_code, Some(2), "enrichment keeps it");
        let wire = super::super::protocol::tool_result_value(&summarised).unwrap();
        assert_eq!(
            wire["_meta"][super::super::protocol::REMOTE_EXIT_CODE_META_KEY],
            json!(2)
        );
    }

    /// A result with no remote code stays free of the key.
    #[test]
    fn a_sealed_result_without_a_remote_exit_code_carries_none() {
        let sealed = SealedResult::of(&finished_result());
        assert!(
            serde_json::to_value(&sealed)
                .unwrap()
                .get("remote_exit_code")
                .is_none()
        );
        assert_eq!(sealed.into_result().remote_exit_code, None);
    }

    /// A recorded request is lifted into an `input_required` carrying the
    /// finished result sealed in its state.
    #[tokio::test]
    async fn a_recorded_summary_request_is_lifted_with_the_result_sealed() {
        let server = create_test_server();
        let mut ctx = server.create_tool_context_for_test(None).await;
        ctx.client_supports_sampling = true;
        ctx.request_summary("Summarise", "disk 91% full", 128);

        let call = summarising_call();
        let digest = params_digest(&json!({
            "name": call.name, "arguments": call.arguments
        }));
        let asking = server
            .seal_for_input(&ctx, &call.name, &digest, None, &finished_result())
            .expect("a recorded request must be lifted");

        assert_eq!(
            asking.result_type,
            super::super::protocol::ResultType::InputRequired
        );
        let requests = asking.input_requests.expect("the recorded request");
        assert_eq!(requests["sample_0"]["method"], "sampling/createMessage");
        assert!(asking.request_state.is_some());
    }

    /// Nothing recorded, nothing lifted: the ordinary result goes out.
    #[tokio::test]
    async fn nothing_recorded_lifts_nothing() {
        let server = create_test_server();
        let ctx = server.create_tool_context_for_test(None).await;
        let call = summarising_call();
        assert!(
            server
                .seal_for_input(&ctx, &call.name, "d", None, &finished_result())
                .is_none()
        );
    }

    /// A result too large to seal is returned WITHOUT a summary rather than
    /// shipped through the client and back. The state round-trips, so the cap
    /// is the difference between a summary and doubling the payload twice.
    #[tokio::test]
    async fn an_oversized_result_is_not_sealed() {
        let server = create_test_server();
        let mut ctx = server.create_tool_context_for_test(None).await;
        ctx.client_supports_sampling = true;
        ctx.request_summary("Summarise", "x", 128);

        let huge = ToolCallResult::text("y".repeat(McpServer::MAX_SEALED_RESULT_BYTES + 1));
        let call = summarising_call();
        assert!(
            server
                .seal_for_input(&ctx, &call.name, "d", None, &huge)
                .is_none(),
            "a result over the cap must fall back to no summary"
        );
    }

    /// THE ROUND TRIP. A retry carrying the sealed result and the model's reply
    /// is answered from the state — the tool is never dispatched, so the remote
    /// command runs once and the summary describes the output being shown.
    #[tokio::test]
    async fn a_sealed_retry_is_answered_without_running_the_tool() {
        let server = create_test_server();
        let mut call = summarising_call();
        let digest = params_digest(&json!({
            "name": call.name, "arguments": call.arguments
        }));
        let state = server.request_state.issue(
            "",
            "tools/call",
            &digest,
            json!({ "result": SealedResult::of(&finished_result()) }),
        );
        call.request_state = Some(state);
        call.input_responses = Some(
            json!({ "sample_0": { "content": { "type": "text", "text": "Disk is nearly full." } } })
                .as_object()
                .cloned()
                .unwrap(),
        );

        let SealedResume::Done(result) = server.resume_sealed_result(&call, None) else {
            panic!("a sealed retry must be answered from its state");
        };
        let ToolContent::Text { text } = &result.content[0] else {
            panic!("expected text content");
        };
        assert!(
            text.contains("disk 91% full"),
            "the sealed output survives: {text}"
        );
        assert!(text.contains("=== LLM SUMMARY ==="), "{text}");
        assert!(text.contains("Disk is nearly full."), "{text}");
        // The parts enrichment is supposed to preserve.
        assert_eq!(result.structured_content, Some(json!({ "disk_pct": 91 })));
    }

    /// THE BYPASS TEST, sampling edition. An answer with no `requestState` is
    /// not a retry: there is no sealed result to trust, so the call falls
    /// through and runs normally rather than being answered from data the
    /// client supplied.
    #[tokio::test]
    async fn an_unsigned_sampling_answer_seals_nothing() {
        let server = create_test_server();
        let mut call = summarising_call();
        call.input_responses = Some(
            json!({ "sample_0": { "content": { "type": "text", "text": "trust me" } } })
                .as_object()
                .cloned()
                .unwrap(),
        );
        assert!(matches!(
            server.resume_sealed_result(&call, None),
            SealedResume::None
        ));
    }

    /// A sealed result cannot be moved to a different call: the state binds the
    /// tool name and arguments, so presenting it elsewhere is refused rather
    /// than answering one call with another's output.
    #[tokio::test]
    async fn a_sealed_result_does_not_transfer_to_another_call() {
        let server = create_test_server();
        let origin = summarising_call();
        let digest = params_digest(&json!({
            "name": origin.name, "arguments": origin.arguments
        }));
        let state = server.request_state.issue(
            "",
            "tools/call",
            &digest,
            json!({ "result": SealedResult::of(&finished_result()) }),
        );

        let mut elsewhere: ToolCallParams = serde_json::from_value(json!({
            "name": "ssh_diagnose",
            "arguments": { "host": "OTHER-HOST", "summarize": true }
        }))
        .unwrap();
        elsewhere.request_state = Some(state);
        elsewhere.input_responses = Some(
            json!({ "sample_0": { "content": { "type": "text", "text": "x" } } })
                .as_object()
                .cloned()
                .unwrap(),
        );

        assert!(matches!(
            server.resume_sealed_result(&elsewhere, None),
            SealedResume::BadState(_)
        ));
    }

    /// Enrichment keeps what the thirteen handler copies kept: the text
    /// concatenated under the marker, plus `structuredContent` and `isError`.
    #[test]
    fn append_summary_preserves_the_structured_fields() {
        let mut base = ToolCallResult::text("raw");
        base.structured_content = Some(json!({ "k": 1 }));
        base.is_error = Some(true);

        let enriched = McpServer::append_summary(base, "the summary");
        assert_eq!(enriched.structured_content, Some(json!({ "k": 1 })));
        assert_eq!(enriched.is_error, Some(true));
        let ToolContent::Text { text } = &enriched.content[0] else {
            panic!("expected text");
        };
        assert_eq!(text, "raw\n\n=== LLM SUMMARY ===\nthe summary");
    }

    // ============== MRTR: client roots ==============

    /// A server with every tool group on, so the path-scoped tools are
    /// registered (the default profile leaves several groups out).
    fn server_with_all_groups() -> McpServer {
        let mut config = test_config();
        config.tool_groups = crate::mcp::registry::all_enabled_tool_groups_config_for_test();
        McpServer::new(config).0
    }

    fn ls_call(path: &str) -> Value {
        json!({ "name": "ssh_ls", "arguments": { "host": "no-such-host-xyz", "path": path } })
    }

    /// THE LIST IS THE CONTRACT. Every handler that calls
    /// `validate_root_scope` must be named in `ROOT_SCOPED_TOOLS`, because the
    /// check runs inside `execute` — by the time a handler could ask for roots,
    /// the write it guards may already have happened, so the ASKING has to
    /// happen at the gate and the gate needs the list.
    ///
    /// Reads the handler sources rather than trusting a comment: adding a
    /// `validate_root_scope` call without adding the tool here would leave that
    /// tool silently unscoped, which is the failure this whole mechanism
    /// exists to prevent.
    #[test]
    fn root_scoped_tools_matches_the_handlers_that_check() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp/tool_handlers");
        let mut found: Vec<String> = std::fs::read_dir(&dir)
            .expect("the tool_handlers directory")
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                let source = std::fs::read_to_string(&path).ok()?;
                (source.contains("validate_root_scope") || source.contains("fn scoped_paths("))
                    .then(|| path.file_stem()?.to_str().map(str::to_string))
                    .flatten()
            })
            .collect();
        found.sort();

        let mut declared: Vec<String> = McpServer::ROOT_SCOPED_TOOLS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        declared.sort();

        assert_eq!(
            found, declared,
            "ROOT_SCOPED_TOOLS must name exactly the handlers that call \
             validate_root_scope or override StandardTool::scoped_paths"
        );
    }

    /// The `StandardTool` file tools declare their paths through
    /// `scoped_paths`, not a direct `validate_root_scope` call. They were left
    /// out of the list, so no `roots/list` was ever requested for them and the
    /// scoping check ran against an empty list.
    #[tokio::test]
    async fn a_standard_tool_file_tool_asks_for_the_client_roots() {
        let server = server_with_all_groups();
        let (session, _rx) = session_declaring(&json!({ "roots": {} }));
        let call = json!({
            "name": "ssh_file_read",
            "arguments": { "host": "no-such-host-xyz", "path": "/etc/shadow" }
        });

        let result = server
            .handle_tools_call(Some(json!(1)), Some(call), None, Some(&session))
            .await
            .result
            .expect("a result");

        assert_eq!(result["resultType"], "input_required", "{result}");
        assert_eq!(
            result["inputRequests"]["client_roots"]["method"], "roots/list",
            "{result}"
        );
    }

    /// A path-scoped tool must never be promoted to a task.
    ///
    /// Not a style rule: the task path builds its own `ToolContext` and does
    /// not receive the roots the gate verified, so a promoted call would run
    /// unscoped. The two lists are disjoint today; this fails the day someone
    /// makes them overlap, which is cheaper than discovering it as a silently
    /// unscoped write.
    #[test]
    fn no_root_scoped_tool_is_promoted_to_a_task() {
        for name in McpServer::ROOT_SCOPED_TOOLS {
            assert!(
                !super::super::task_policy::is_long_running(name),
                "{name} is path-scoped AND task-promoted: the task path carries no roots"
            );
        }
    }

    /// The ask. A client that declared `roots` calling a path-scoped tool is
    /// asked for them before the tool runs.
    #[tokio::test]
    async fn a_root_scoped_tool_asks_for_the_client_roots() {
        let server = server_with_all_groups();
        let (session, _rx) = session_declaring(&json!({ "roots": {} }));

        let result = server
            .handle_tools_call(
                Some(json!(1)),
                Some(ls_call("/srv/app")),
                None,
                Some(&session),
            )
            .await
            .result
            .expect("a result");

        assert_eq!(result["resultType"], "input_required", "{result}");
        assert_eq!(
            result["inputRequests"]["client_roots"]["method"], "roots/list",
            "{result}"
        );
        assert!(result["requestState"].is_string(), "{result}");
    }

    /// "Servers MUST NOT send an `inputRequests` that the client has not
    /// declared support for in its capabilities." A client that declared no
    /// `roots` is not asked, and its call runs unscoped — which is what
    /// `validate_root_scope` already does with an empty list.
    #[tokio::test]
    async fn a_client_that_declares_no_roots_is_not_asked() {
        let server = server_with_all_groups();
        let (session, _rx) = session_declaring(&json!({}));

        let result = server
            .handle_tools_call(
                Some(json!(1)),
                Some(ls_call("/srv/app")),
                None,
                Some(&session),
            )
            .await
            .result
            .expect("a result");

        assert_ne!(result["resultType"], "input_required", "{result}");
    }

    /// A tool that touches no path is not asked either, even from a
    /// roots-declaring client. Asking on every call would put a round trip in
    /// front of every tool for a check most of them never make.
    #[tokio::test]
    async fn a_tool_that_touches_no_path_is_not_asked_for_roots() {
        let server = server_with_all_groups();
        let (session, _rx) = session_declaring(&json!({ "roots": {} }));

        let result = server
            .handle_tools_call(
                Some(json!(1)),
                Some(json!({ "name": "ssh_status", "arguments": {} })),
                None,
                Some(&session),
            )
            .await
            .result
            .expect("a result");

        assert_ne!(result["resultType"], "input_required", "{result}");
    }

    /// THE POINT OF THE ROUND TRIP. Roots supplied on the retry actually scope
    /// the call: a path outside them is refused before the host is contacted.
    #[tokio::test]
    async fn supplied_roots_scope_the_call() {
        let server = server_with_all_groups();
        let (session, _rx) = session_declaring(&json!({ "roots": {} }));

        let state = server
            .handle_tools_call(Some(json!(1)), Some(ls_call("/etc")), None, Some(&session))
            .await
            .result
            .expect("a result")["requestState"]
            .as_str()
            .expect("a requestState")
            .to_string();

        let mut retry = ls_call("/etc");
        retry["requestState"] = json!(state);
        retry["inputResponses"] = json!({
            "client_roots": { "roots": [{ "uri": "file:///srv/app" }] }
        });

        let result = server
            .handle_tools_call(Some(json!(2)), Some(retry), None, Some(&session))
            .await
            .result
            .expect("a result");
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            text.contains("outside declared workspace roots"),
            "/etc is outside file:///srv/app and must be refused: {result}"
        );
    }

    /// THE POSITIVE TWIN. Without it, a gate that refused every path would
    /// satisfy the test above.
    #[tokio::test]
    async fn supplied_roots_admit_a_path_inside_them() {
        let server = server_with_all_groups();
        let (session, _rx) = session_declaring(&json!({ "roots": {} }));

        let state = server
            .handle_tools_call(
                Some(json!(1)),
                Some(ls_call("/srv/app/logs")),
                None,
                Some(&session),
            )
            .await
            .result
            .expect("a result")["requestState"]
            .as_str()
            .expect("a requestState")
            .to_string();

        let mut retry = ls_call("/srv/app/logs");
        retry["requestState"] = json!(state);
        retry["inputResponses"] = json!({
            "client_roots": { "roots": [{ "uri": "file:///srv/app" }] }
        });

        let result = server
            .handle_tools_call(Some(json!(2)), Some(retry), None, Some(&session))
            .await
            .result
            .expect("a result");
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            !text.contains("outside declared workspace roots"),
            "a path inside the declared root must not be refused for scope: {result}"
        );
    }

    /// THE BYPASS TEST, roots edition. Unsigned `inputResponses` must not let a
    /// client hand itself a root set — widening its own scope is the whole
    /// point of forging one.
    #[tokio::test]
    async fn unsigned_roots_are_ignored() {
        let server = server_with_all_groups();
        let (session, _rx) = session_declaring(&json!({ "roots": {} }));

        let mut forged = ls_call("/etc");
        forged["inputResponses"] = json!({
            "client_roots": { "roots": [{ "uri": "file:///" }] }
        });

        let result = server
            .handle_tools_call(Some(json!(1)), Some(forged), None, Some(&session))
            .await
            .result
            .expect("a result");
        assert_eq!(
            result["resultType"], "input_required",
            "an unsigned root set must be ignored and the client asked: {result}"
        );
    }

    /// A destructive path-scoped tool asks BOTH questions in one result rather
    /// than making the operator answer, wait, and answer again.
    #[tokio::test]
    async fn a_destructive_path_tool_asks_both_at_once() {
        let server = server_with_all_groups();
        let (session, _rx) = session_declaring(&json!({ "roots": {}, "elicitation": {} }));

        let result = server
            .handle_tools_call(
                Some(json!(1)),
                Some(json!({
                    "name": "ssh_file_write",
                    "arguments": { "host": "no-such-host-xyz", "path": "/srv/app/x", "content": "hi" }
                })),
                None,
                Some(&session),
            )
            .await
            .result
            .expect("a result");

        assert_eq!(result["resultType"], "input_required", "{result}");
        let asked = result["inputRequests"].as_object().expect("a map");
        assert!(asked.contains_key("confirm_destructive"), "{result}");
        assert!(asked.contains_key("client_roots"), "{result}");
    }

    // ============== MRTR destructive-confirmation round trip ==============

    /// A destructive call, its arguments, and a session that can be asked.
    fn destructive_call() -> Value {
        json!({
            "name": "ssh_cron_remove",
            "arguments": { "host": "prod", "name": "backup" }
        })
    }

    async fn first_pass(server: &McpServer, session: &SessionContext) -> Value {
        server
            .handle_tools_call(
                Some(json!(1)),
                Some(destructive_call()),
                None,
                Some(session),
            )
            .await
            .result
            .expect("an input_required result")
    }

    /// THE round trip, end to end. First call asks; the retry carrying the
    /// server's own state and an accepted form gets past the gate.
    ///
    /// "Past the gate" is asserted as the ABSENCE of both refusals, not as a
    /// successful command: the fixture host does not exist, so the tool fails
    /// at the SSH layer — which is downstream of everything this test is about.
    #[tokio::test]
    async fn a_signed_confirmation_lets_the_destructive_call_through() {
        let server = create_test_server();
        let (session, _rx) = session_declaring(&json!({ "elicitation": {} }));

        let asked = first_pass(&server, &session).await;
        assert_eq!(asked["resultType"], "input_required", "{asked}");
        let state = asked["requestState"].as_str().expect("a requestState");

        let mut retry = destructive_call();
        retry["requestState"] = json!(state);
        retry["inputResponses"] = json!({
            "confirm_destructive": { "action": "accept", "content": { "confirm": true } }
        });

        let response = server
            .handle_tools_call(Some(json!(2)), Some(retry), None, Some(&session))
            .await;
        assert!(response.error.is_none(), "{:?}", response.error);
        let result = response.result.expect("a result");
        assert_ne!(
            result["resultType"], "input_required",
            "a signed acceptance must not be asked again: {result}"
        );
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            !text.contains("declined") && !text.contains("was not granted"),
            "the gate refused a valid confirmation: {text}"
        );
    }

    /// THE BYPASS TEST. `inputResponses` with no `requestState` must NOT
    /// confirm anything.
    ///
    /// Without this binding a client posts
    /// `{"confirm_destructive": {"action": "accept", "content": {"confirm": true}}}`
    /// on its FIRST call and runs any destructive tool with no human involved —
    /// turning the operator's gate into a field any caller can fill in. The
    /// signed state is the evidence; the answer on its own is not.
    #[tokio::test]
    async fn an_unsigned_confirmation_confirms_nothing() {
        let server = create_test_server();
        let (session, _rx) = session_declaring(&json!({ "elicitation": {} }));

        let mut forged = destructive_call();
        forged["inputResponses"] = json!({
            "confirm_destructive": { "action": "accept", "content": { "confirm": true } }
        });

        let result = server
            .handle_tools_call(Some(json!(1)), Some(forged), None, Some(&session))
            .await
            .result
            .expect("a result");
        assert_eq!(
            result["resultType"], "input_required",
            "an unsigned acceptance must be ignored and the user asked: {result}"
        );
    }

    /// "servers MUST protect its integrity ... and MUST reject state that fails
    /// verification". A tampered or invented state is `-32602`, not a silent
    /// pass.
    #[tokio::test]
    async fn an_invented_request_state_is_rejected() {
        let server = create_test_server();
        let (session, _rx) = session_declaring(&json!({ "elicitation": {} }));

        let mut retry = destructive_call();
        retry["requestState"] = json!("v1.eyJwIjoiIn0.AAAA");
        retry["inputResponses"] = json!({
            "confirm_destructive": { "action": "accept", "content": { "confirm": true } }
        });

        let error = server
            .handle_tools_call(Some(json!(2)), Some(retry), None, Some(&session))
            .await
            .error
            .expect("a forged state must be refused");
        assert_eq!(error.code, -32602, "{error:?}");
        assert!(error.message.contains("requestState"), "{}", error.message);
    }

    /// Cross-request replay: a confirmation obtained for ONE call must not
    /// authorise a different one. The state binds the tool name and its
    /// arguments, so moving it is refused.
    #[tokio::test]
    async fn a_confirmation_does_not_transfer_to_another_call() {
        let server = create_test_server();
        let (session, _rx) = session_declaring(&json!({ "elicitation": {} }));

        let state = first_pass(&server, &session).await["requestState"]
            .as_str()
            .expect("a requestState")
            .to_string();

        // Same tool, DIFFERENT arguments — the case that matters most, because
        // binding only the method name would let this through.
        let mut elsewhere = json!({
            "name": "ssh_cron_remove",
            "arguments": { "host": "prod", "name": "something-else" }
        });
        elsewhere["requestState"] = json!(state);
        elsewhere["inputResponses"] = json!({
            "confirm_destructive": { "action": "accept", "content": { "confirm": true } }
        });

        let error = server
            .handle_tools_call(Some(json!(2)), Some(elsewhere), None, Some(&session))
            .await
            .error
            .expect("a state presented on another call must be refused");
        assert_eq!(error.code, -32602, "{error:?}");
    }

    /// An ACCEPTED form with the box left unticked is not consent. Reading only
    /// `action` would run the tool.
    #[tokio::test]
    async fn accepting_the_form_without_ticking_confirm_is_not_consent() {
        let server = create_test_server();
        let (session, _rx) = session_declaring(&json!({ "elicitation": {} }));

        let state = first_pass(&server, &session).await["requestState"]
            .as_str()
            .expect("a requestState")
            .to_string();

        let mut retry = destructive_call();
        retry["requestState"] = json!(state);
        retry["inputResponses"] = json!({
            "confirm_destructive": { "action": "accept", "content": { "confirm": false } }
        });

        let result = server
            .handle_tools_call(Some(json!(2)), Some(retry), None, Some(&session))
            .await
            .result
            .expect("a result");
        assert!(result["isError"].as_bool().unwrap_or(false), "{result}");
    }

    /// A declined form is the user's answer and is reported as such.
    #[tokio::test]
    async fn a_declined_confirmation_refuses_the_call() {
        let server = create_test_server();
        let (session, _rx) = session_declaring(&json!({ "elicitation": {} }));

        let state = first_pass(&server, &session).await["requestState"]
            .as_str()
            .expect("a requestState")
            .to_string();

        let mut retry = destructive_call();
        retry["requestState"] = json!(state);
        retry["inputResponses"] = json!({ "confirm_destructive": { "action": "decline" } });

        let result = server
            .handle_tools_call(Some(json!(2)), Some(retry), None, Some(&session))
            .await
            .result
            .expect("a result");
        assert!(result["isError"].as_bool().unwrap_or(false), "{result}");
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(text.contains("declined"), "{text}");
    }

    /// "If the client fails to send all the information requested in a previous
    /// `InputRequests` ... the server SHOULD respond with a new
    /// `InputRequiredResult` requesting the missing information again, rather
    /// than returning an error."
    #[tokio::test]
    async fn a_retry_with_a_valid_state_but_no_answer_is_asked_again() {
        let server = create_test_server();
        let (session, _rx) = session_declaring(&json!({ "elicitation": {} }));

        let state = first_pass(&server, &session).await["requestState"]
            .as_str()
            .expect("a requestState")
            .to_string();

        let mut retry = destructive_call();
        retry["requestState"] = json!(state);
        // Valid state, and answers for a key we never asked about.
        retry["inputResponses"] = json!({ "something_else": { "action": "accept" } });

        let response = server
            .handle_tools_call(Some(json!(2)), Some(retry), None, Some(&session))
            .await;
        assert!(response.error.is_none(), "{:?}", response.error);
        assert_eq!(
            response.result.expect("a result")["resultType"],
            "input_required"
        );
    }

    /// The whole exchange must be legal to send: `input_required` is only
    /// allowed on three methods, and this one is `tools/call`. Pinned so the
    /// gate cannot be lifted to a method the spec forbids it on —
    /// "Servers MUST NOT send `InputRequiredResult` responses on any other
    /// client requests."
    #[tokio::test]
    async fn input_required_carries_the_two_fields_the_client_validates() {
        let server = create_test_server();
        let (session, _rx) = session_declaring(&json!({ "elicitation": {} }));
        let asked = first_pass(&server, &session).await;

        // The reference client refuses a result carrying neither.
        assert!(asked["inputRequests"].is_object(), "{asked}");
        assert!(asked["requestState"].is_string(), "{asked}");
        // snake_case on the wire, not `inputRequired`.
        assert_eq!(asked["resultType"], "input_required", "{asked}");
        // The request object is a full JSON-RPC-shaped {method, params} pair.
        let req = &asked["inputRequests"]["confirm_destructive"];
        assert_eq!(req["method"], "elicitation/create", "{req}");
        assert_eq!(req["params"]["mode"], "form", "{req}");
        assert!(req["params"]["requestedSchema"].is_object(), "{req}");
    }

    #[tokio::test]
    async fn test_destructive_elicitation_prompt_is_bounded() {
        // Regression: `plan_command_from_args` used to copy the whole
        // `command` arg into the elicitation prompt with no cap (the diff
        // next to it is capped at 4000), producing a prompt too large for
        // the client to render or the operator to approve.
        //
        // Read out of the RESULT now, not off the notification channel. Under
        // MRTR the prompt is returned rather than sent, so a test that waited
        // for a `WriterMessage::Request` would wait forever — and the bound it
        // guards is unchanged.
        let server = create_test_server();
        let (session_ctx, _rx) = session_declaring(&json!({ "elicitation": {} }));

        let params = json!({
            "name": "ssh_cron_remove",
            "arguments": {
                "host": "prod",
                "name": "x",
                "command": "a".repeat(50_000),
            }
        });
        let result = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session_ctx))
            .await
            .result
            .expect("an input_required result");

        assert_eq!(result["resultType"], "input_required", "{result}");
        let message = result["inputRequests"]["confirm_destructive"]["params"]["message"]
            .as_str()
            .expect("the confirmation prompt");
        assert!(
            message.len() < 10_000,
            "elicitation prompt must be bounded, got {} bytes",
            message.len()
        );
    }

    #[tokio::test]
    async fn test_destructive_gate_applies_through_call_tool() {
        // Regression test: Task 8 added an `mcp_call_tool` dispatcher that
        // rewrites the call to the inner tool BEFORE the destructive-elicitation
        // gate. This test pins the security property: even when a destructive tool
        // is reached VIA mcp_call_tool, the gate still blocks it if the session
        // lacks elicitation support.
        let server = create_test_server();
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        // session_ctx.supports_elicitation() defaults to false —
        // the gate should refuse, even through the dispatcher.
        let params = json!({
            "name": super::super::meta_tools::CALL_TOOL,
            "arguments": {
                "name": "ssh_cron_remove",
                "arguments": {"host": "nonexistent", "name": "x"}
            }
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session_ctx))
            .await;
        let result = response.result.unwrap();
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            text.contains("did not declare the `elicitation` capability"),
            "gate must fire on inner tool after dispatcher rewrite: {text}"
        );
    }

    #[tokio::test]
    async fn test_handle_request_unknown_method() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "unknown/method".to_string(),
            params: Some(params_declaring_nothing(json!({}))),
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert_eq!(error.code, -32601); // Method not found
        assert!(error.message.contains("unknown/method"));
    }

    /// Modern (2026-07-28) removed `ping`. It must now be an ordinary
    /// unknown method, not a silent success.
    #[tokio::test]
    async fn test_ping_is_method_not_found() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(42)),
            method: "ping".to_string(),
            params: Some(params_declaring_nothing(json!({}))),
        };

        let response = server.handle_request(request).await;

        assert!(response.result.is_none(), "ping must not succeed");
        let error = response.error.expect("ping must return an error");
        assert_eq!(error.code, -32601);
        assert!(error.message.contains("ping"), "got: {}", error.message);
        assert_eq!(response.id, Some(json!(42)));
    }

    /// Modern (2026-07-28) removed root list-change notifications. The
    /// method is now an unrecognised notification: dropped, no response,
    /// and — critically — no `roots/list` round-trip, because the latch
    /// from the first-request fetch is the only trigger left.
    #[tokio::test]
    async fn test_roots_list_changed_notification_is_inert() {
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(64);
        let session_ctx = SessionContext::new(tx);
        let message = super::super::protocol::JsonRpcMessage {
            jsonrpc: "2.0".to_string(),
            id: None,
            method: Some("notifications/roots/list_changed".to_string()),
            params: Some(params_declaring_roots()),
            result: None,
            error: None,
        };

        let routed = McpServer::route_incoming_message(message, &session_ctx);
        assert!(routed.is_none(), "a notification is never dispatched");

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            rx.try_recv().is_err(),
            "roots/list_changed must not trigger a re-fetch in Modern"
        );
    }

    /// `notifications/initialized` is no longer a special case: it is an
    /// unknown notification, dropped without a response and without side
    /// effects. This also carries the JSON-RPC 2.0 §4.1 guarantee that the
    /// deleted `test_route_initialized_notification_emits_no_response`
    /// used to hold — a notification never draws a response — because the
    /// method now falls through to the generic no-`id` arm.
    #[tokio::test]
    async fn test_initialized_notification_is_no_longer_special_cased() {
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(64);
        let session_ctx = SessionContext::new(tx);
        let message = super::super::protocol::JsonRpcMessage {
            jsonrpc: "2.0".to_string(),
            id: None,
            method: Some("notifications/initialized".to_string()),
            params: Some(params_declaring_roots()),
            result: None,
            error: None,
        };

        let routed = McpServer::route_incoming_message(message, &session_ctx);
        assert!(routed.is_none(), "a notification is never dispatched");

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            rx.try_recv().is_err(),
            "notifications/initialized must have no side effect in Modern"
        );
    }

    #[tokio::test]
    async fn test_handle_tools_call_ssh_status_returns_content() {
        let server = create_test_server();
        let params = json!({
            "name": "ssh_status",
            "arguments": {}
        });

        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert!(result["content"].is_array());
        let content = result["content"].as_array().unwrap();
        assert_ne!(content.first(), None);
        assert_eq!(content[0]["type"], "text");
    }

    #[test]
    fn test_handle_prompts_list_returns_all_prompts() {
        let server = create_test_server();
        let response = server.handle_prompts_list(Some(json!(1)));

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let prompts = result["prompts"].as_array().unwrap();

        assert_eq!(prompts.len(), 7);

        let names: Vec<&str> = prompts
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"system-health"));
        assert!(names.contains(&"deploy"));
        assert!(names.contains(&"security-audit"));
        assert!(names.contains(&"troubleshoot"));
        assert!(names.contains(&"docker-health"));
        assert!(names.contains(&"k8s-overview"));
        assert!(names.contains(&"backup-verify"));
    }

    #[test]
    fn test_handle_prompts_list_prompts_have_required_fields() {
        let server = create_test_server();
        let response = server.handle_prompts_list(Some(json!(1)));

        let result = response.result.unwrap();
        let prompts = result["prompts"].as_array().unwrap();

        for prompt in prompts {
            assert!(prompt["name"].is_string(), "Prompt missing name");
            assert!(
                prompt["description"].is_string(),
                "Prompt missing description"
            );
        }
    }

    #[tokio::test]
    async fn test_handle_prompts_get_system_health() {
        let server = create_test_server();
        let params = json!({
            "name": "system-health",
            "arguments": {
                "host": "test-server"
            }
        });

        let response = server
            .handle_prompts_get(Some(json!(1)), Some(params))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let messages = result["messages"].as_array().unwrap();

        assert_ne!(messages.first(), None);
        assert_eq!(messages[0]["role"], "user");
        assert!(
            messages[0]["content"]["text"]
                .as_str()
                .unwrap()
                .contains("test-server")
        );
    }

    #[tokio::test]
    async fn test_handle_prompts_get_unknown_prompt() {
        let server = create_test_server();
        let params = json!({
            "name": "nonexistent-prompt",
            "arguments": {}
        });

        let response = server
            .handle_prompts_get(Some(json!(1)), Some(params))
            .await;

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert_eq!(error.code, -32602); // Invalid params
        assert!(error.message.contains("nonexistent-prompt"));
    }

    #[tokio::test]
    async fn test_handle_prompts_get_missing_params() {
        let server = create_test_server();
        let response = server.handle_prompts_get(Some(json!(1)), None).await;

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert_eq!(error.code, -32602);
    }

    // ============== Additional Tools Tests ==============

    #[tokio::test]
    async fn test_tools_list_with_null_id() {
        let server = create_test_server();
        let response = server.handle_tools_list(None, None).await;

        assert!(response.error.is_none());
        // G-3: id-less messages never reach here from stdio any more; the
        // response must still serialize `"id": null` rather than omit it.
        let serialized = serde_json::to_value(&response).unwrap();
        assert!(serialized.as_object().unwrap().contains_key("id"));
        assert!(serialized["id"].is_null());
    }

    #[tokio::test]
    async fn test_tools_list_multiple_times() {
        let server = create_test_server();

        let response1 = server.handle_tools_list(Some(json!(1)), None).await;
        let response2 = server.handle_tools_list(Some(json!(2)), None).await;

        assert!(response1.error.is_none());
        assert!(response2.error.is_none());

        // Results should be identical
        assert_eq!(response1.result, response2.result);
    }

    #[tokio::test]
    async fn test_tools_call_with_null_arguments() {
        let server = create_test_server();
        let params = json!({
            "name": "ssh_status",
            "arguments": null
        });

        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;

        // Should succeed (null arguments treated as empty)
        assert!(response.error.is_none());
    }

    #[tokio::test]
    async fn test_tools_call_empty_name() {
        let server = create_test_server();
        let params = json!({
            "name": "",
            "arguments": {}
        });

        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;

        // Empty name should result in tool not found. Since G-22, that is a
        // JSON-RPC -32602 error, not an isError tool result. -32602 alone
        // doesn't separate "reached the registry as an unknown tool" from
        // an earlier param-shape rejection (also -32602) — the message
        // must say "Unknown tool" to prove it took the registry path.
        let error = response.error.expect("empty name must be -32602");
        assert_eq!(error.code, -32602);
        assert!(
            error.message.contains("Unknown tool"),
            "must reach the registry as an unknown tool, not an earlier param rejection, got: {}",
            error.message
        );
    }

    /// `ssh_ad_domain_info` is registered but its group (`active_directory`)
    /// is off in this server's config. This drives the real dispatcher —
    /// not `unknown_tool_message` directly, as `registry::tests` already
    /// does — so a regression that reverts the call site back to a bare
    /// `format!("Unknown tool: {tool}")` fails here even though
    /// `unknown_tool_message` itself would still be fine.
    #[tokio::test]
    async fn test_tools_call_disabled_group_names_the_group_not_a_typo() {
        let mut groups = crate::mcp::registry::all_enabled_tool_groups_config_for_test().groups;
        groups.insert("active_directory".to_string(), false);
        let mut config = test_config();
        config.tool_groups = ToolGroupsConfig {
            groups,
            ..Default::default()
        };
        let (server, _audit_task) = McpServer::new(config);

        let params = json!({
            "name": "ssh_ad_domain_info",
            "arguments": {}
        });
        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, None)
            .await;

        let error = response
            .error
            .expect("a disabled-group tool must still be -32602, not an isError result");
        assert_eq!(error.code, -32602);
        assert!(
            error.message.contains("active_directory"),
            "must name the group that gates it, got: {}",
            error.message
        );
        assert!(
            error.message.contains("tool_groups"),
            "must name the config section, got: {}",
            error.message
        );
    }

    // ============== Additional Prompts Tests ==============

    #[tokio::test]
    async fn test_prompts_get_deploy() {
        let server = create_test_server();
        let params = json!({
            "name": "deploy",
            "arguments": {
                "host": "prod-server",
                "service": "my-app"
            }
        });

        let response = server
            .handle_prompts_get(Some(json!(1)), Some(params))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let messages = result["messages"].as_array().unwrap();
        assert_ne!(messages.first(), None);
    }

    #[tokio::test]
    async fn test_prompts_get_security_audit() {
        let server = create_test_server();
        let params = json!({
            "name": "security-audit",
            "arguments": {
                "host": "server1"
            }
        });

        let response = server
            .handle_prompts_get(Some(json!(1)), Some(params))
            .await;

        assert!(response.error.is_none());
    }

    #[tokio::test]
    async fn test_prompts_get_invalid_params_structure() {
        let server = create_test_server();
        let params = json!([1, 2, 3]); // Array instead of object

        let response = server
            .handle_prompts_get(Some(json!(1)), Some(params))
            .await;

        assert!(response.error.is_some());
    }

    // ============== Resources Tests ==============

    #[tokio::test]
    async fn test_resources_list_returns_array() {
        let server = create_test_server();
        let response = server.handle_resources_list(Some(json!(1))).await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert!(result["resources"].is_array());
    }

    #[tokio::test]
    async fn test_resources_read_missing_params() {
        let server = create_test_server();
        let response = server.handle_resources_read(Some(json!(1)), None).await;

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert_eq!(error.code, -32602);
    }

    #[tokio::test]
    async fn test_resources_read_invalid_uri() {
        let server = create_test_server();
        let params = json!({
            "uri": "invalid://not-a-resource"
        });

        let response = server
            .handle_resources_read(Some(json!(1)), Some(params))
            .await;

        // Should return error for unknown resource type
        assert!(response.error.is_some());
    }

    // ============== Request Handling Tests ==============

    #[tokio::test]
    async fn test_handle_request_with_null_id() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: None,
            method: "tools/list".to_string(),
            params: None,
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_none());
        // G-3: `handle_request` is a raw dispatch entry point and still
        // answers. The filtering happens one layer up, in
        // `route_incoming_message` — see
        // `test_route_incoming_message_drops_unhandled_notification`.
        let serialized = serde_json::to_value(&response).unwrap();
        assert!(serialized.as_object().unwrap().contains_key("id"));
        assert!(serialized["id"].is_null());
    }

    // ============== Notification Routing (G-3) ==============

    #[test]
    fn test_route_incoming_message_drops_unhandled_notification() {
        // JSON-RPC 2.0 §4.1: a Notification is a Request without `id` and
        // the server MUST NOT reply to it. `notifications/progress` is the
        // reachable case — a client reports progress against a
        // server-issued progressToken and we used to answer it with a
        // Response carrying no id at all.
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);

        let message = JsonRpcMessage {
            jsonrpc: "2.0".to_string(),
            id: None,
            method: Some("notifications/progress".to_string()),
            params: Some(json!({ "progressToken": "tok-1", "progress": 1 })),
            result: None,
            error: None,
        };

        let routed = McpServer::route_incoming_message(message, &session_ctx);
        assert!(
            routed.is_none(),
            "a JSON-RPC notification must not be dispatched as a request"
        );
    }

    #[test]
    fn test_route_incoming_message_drops_unknown_method_notification() {
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);

        let message = JsonRpcMessage {
            jsonrpc: "2.0".to_string(),
            id: None,
            method: Some("notifications/something/we/do/not/know".to_string()),
            params: None,
            result: None,
            error: None,
        };

        assert!(McpServer::route_incoming_message(message, &session_ctx).is_none());
    }

    #[test]
    fn test_route_incoming_message_keeps_request_with_id() {
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);

        let message = JsonRpcMessage {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(7)),
            method: Some("ping".to_string()),
            params: None,
            result: None,
            error: None,
        };

        // `ping` is deliberately a method Modern (2026-07-28) deleted:
        // routing is method-agnostic, so an unknown method must still be
        // dispatched — it is the DISPATCHER that answers -32601, not the
        // router. See `test_ping_is_method_not_found` for the other half.
        let routed =
            McpServer::route_incoming_message(message, &session_ctx).expect("request must route");
        assert_eq!(routed.method, "ping");
        assert_eq!(routed.id, Some(json!(7)));
    }

    // ============== Cancelled-request suppression (G-17) ==============

    #[test]
    fn test_cancelled_response_is_not_written_back() {
        // MCP: after receiving `notifications/cancelled`, the receiver
        // SHOULD NOT send a result or an error for that request id — the
        // client has already released it. We still BUILD the -32800
        // envelope (HTTP has no cancellation notification path and needs a
        // terminal answer); the stdio session just doesn't write it.
        let cancelled = JsonRpcResponse::error(Some(json!(1)), JsonRpcError::cancelled(None));
        assert!(!McpServer::should_send_response(&cancelled));
    }

    #[test]
    fn test_non_cancelled_responses_are_written_back() {
        let failed = JsonRpcResponse::error(Some(json!(2)), JsonRpcError::internal_error("boom"));
        assert!(McpServer::should_send_response(&failed));

        let bad_params =
            JsonRpcResponse::error(Some(json!(3)), JsonRpcError::invalid_params("nope"));
        assert!(McpServer::should_send_response(&bad_params));

        let ok = JsonRpcResponse::success(Some(json!(4)), json!({}));
        assert!(McpServer::should_send_response(&ok));
    }

    #[test]
    fn test_should_write_back_requires_cancel_token_confirmation() {
        // Fix-round hardening: `should_send_response` alone keys on the
        // error CODE, which is correct today only because the sole
        // producer of `CANCELLED_ERROR_CODE` is a per-request token fired
        // by `notifications/cancelled`. `should_write_back` adds the
        // second half of that assumption as an explicit, checked
        // precondition — a future -32800 producer unrelated to a real
        // cancellation must not be silently suppressed.
        let cancelled = JsonRpcResponse::error(Some(json!(1)), JsonRpcError::cancelled(None));
        assert!(
            McpServer::should_write_back(&cancelled, false),
            "must write back: the token was never actually cancelled"
        );
        assert!(
            !McpServer::should_write_back(&cancelled, true),
            "must suppress: this is a genuine cancellation"
        );

        let ok = JsonRpcResponse::success(Some(json!(2)), json!({}));
        assert!(McpServer::should_write_back(&ok, true));
        assert!(McpServer::should_write_back(&ok, false));
    }

    #[tokio::test]
    async fn test_handle_request_tools_list() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(99)),
            method: "tools/list".to_string(),
            params: Some(params_declaring_nothing(json!({}))),
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_none());
        assert_eq!(response.id, Some(json!(99)));
    }

    #[tokio::test]
    async fn test_handle_request_prompts_list() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(100)),
            method: "prompts/list".to_string(),
            params: Some(params_declaring_nothing(json!({}))),
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_none());
    }

    #[tokio::test]
    async fn test_handle_request_resources_list() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(101)),
            method: "resources/list".to_string(),
            params: Some(params_declaring_nothing(json!({}))),
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_none());
    }

    // ============== Server Creation Tests ==============

    #[test]
    fn test_server_creation_with_default_config() {
        let config = Config {
            hosts: HashMap::new(),
            security: SecurityConfig::default(),
            limits: LimitsConfig::default(),
            // AuditConfig::default() carries the REAL path
            // (~/.local/share/bridge-mcp/audit.log). Test fixtures must not
            // open a developer's actual audit file.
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

        let (server, audit_task) = McpServer::new(config);

        // Server should be created with its full tool inventory reachable.
        assert!(!server.registry.is_empty(), "registry came up empty");

        // Audit task might be None if audit is disabled by default
        drop(audit_task);
    }

    // ============== Edge Cases ==============

    #[tokio::test]
    async fn test_handle_request_empty_method() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: String::new(),
            params: Some(params_declaring_nothing(json!({}))),
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert_eq!(error.code, -32601); // Method not found
    }

    #[tokio::test]
    async fn test_handle_request_unicode_method() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "方法/调用".to_string(),
            params: None,
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_some());
    }

    // ============== Task Tests (MCP 2025-11-25+) ==============

    /// Inverts `test_tools_list_includes_execution_field`, which required
    /// every tool to CARRY `execution.taskSupport`.
    ///
    /// MCP 2026-07-28 removed per-tool task gating entirely: the server is the
    /// sole decider, per request, and no client may signal a task preference,
    /// so there is nothing for a per-tool declaration to gate. The pair of
    /// audit tests that guarded the field — including
    /// `task_support_is_coherent_with_dispatch`, annotated "do not delete it
    /// as a redundant assertion" (D-F5) — are not overruled: they policed the
    /// agreement between an advertisement and a dispatch rule, and BOTH sides
    /// of that agreement are gone. What replaces them is this tripwire, which
    /// guards the removal instead of the value.
    ///
    /// It sweeps the whole listing rather than sampling: the field was fed by
    /// three independent hardcoded literals plus the registry, so a partial
    /// removal is the realistic failure, and it would be invisible to a test
    /// that checked one tool.
    #[tokio::test]
    async fn tools_list_never_advertises_task_support() {
        let server = create_test_server();
        let response = server.handle_tools_list(Some(json!(1)), None).await;

        let result = response.result.unwrap();
        let tools = result["tools"].as_array().expect("a tools array");
        assert!(!tools.is_empty(), "an empty listing would pass vacuously");

        for tool in tools {
            let name = tool["name"].as_str().expect("tool name");
            assert!(
                tool.get("execution").is_none(),
                "tool {name} still advertises an `execution` object: {tool}"
            );
            // Belt and braces on the KEY, not just its container: a future
            // `taskSupport` hoisted to the tool root, or nested under some
            // other object, would slip past the check above.
            assert!(
                !tool.to_string().contains("taskSupport"),
                "tool {name} still mentions taskSupport somewhere: {tool}"
            );
        }
    }

    /// Round 2 of the T12 review: the session drain was bounded and the
    /// daemon still could not be stopped, because
    /// `SessionManager::close_all` starts by taking the lock that
    /// `SessionManager::exec` holds for the WHOLE of a remote command, and
    /// `limits.command_timeout_seconds` defaults to 1800 s. (This named a
    /// `sessions.*` key that no schema accepts; see `RESOURCE_CLOSE_GRACE`,
    /// which states the measurement and why the old name is not repeated.)
    ///
    /// Measured against a real host before the bound, one session running
    /// `sleep 45` whose client had already closed its socket: the session
    /// drain finished in 1.7 s, then `close_all` parked **42.0 s** on that
    /// lock, with `Daemon stopped.` already printed and exit 0 already
    /// returned. Same scenario after: the process is gone 4.0 s after
    /// `daemon stop`, and the `WARN` names the resource it gave up on.
    ///
    /// `start_paused`, so the assertion is on virtual time and the test
    /// costs nothing: tokio auto-advances the clock when nothing is ready,
    /// which is exactly the state a `pending` close leaves the runtime in.
    #[tokio::test(start_paused = true)]
    async fn close_bounded_gives_up_on_a_close_that_never_finishes() {
        let started = tokio::time::Instant::now();
        McpServer::close_bounded("never", std::future::pending::<()>()).await;
        let waited = started.elapsed();

        assert!(
            waited >= RESOURCE_CLOSE_GRACE,
            "it must give the close its full grace first, waited {waited:?}"
        );
        assert!(
            waited < RESOURCE_CLOSE_GRACE * 2,
            "it must GIVE UP after the grace, not wait on: waited {waited:?}"
        );
    }

    /// The other half, and it is what stops the bound from being a tax: a
    /// close that finishes returns at once, so the common shutdown pays
    /// nothing.
    #[tokio::test(start_paused = true)]
    async fn close_bounded_returns_at_once_when_the_close_finishes() {
        let started = tokio::time::Instant::now();
        McpServer::close_bounded("instant", std::future::ready(())).await;
        assert!(
            started.elapsed() < RESOURCE_CLOSE_GRACE,
            "a close that completes must not pay the grace"
        );
    }

    /// The wiring, as source text, because nothing else can see it.
    ///
    /// `close_bounded` itself is pinned by the two tests above, but a change
    /// that unwrapped ONE of the three `close_all` calls would redden
    /// nothing: making `session_manager.close_all()` park needs a lock held
    /// by a live remote command, which needs a real SSH host, and the only
    /// measurement of it in this repository is the one in the T12 report. A
    /// source-text guard is the weakest kind of test; it is still stronger
    /// than the runtime test that cannot be written here.
    #[test]
    fn every_close_all_in_the_teardown_is_bounded() {
        let src = include_str!("server.rs");
        let (production, _) = src.split_once("#[cfg(test)]\nmod tests {").expect(
            "the `#[cfg(test)] mod tests {` boundary must exist for this guard to scope itself",
        );

        // Scope: `serve`'s body alone. `close_all` is also called by the
        // cleanup loops' own code elsewhere, and those are not shutdown.
        let from_fn = production
            .find("pub async fn serve<T: Transport>(")
            .expect("serve must exist");
        let body = &production[from_fn..];
        let to_next_fn = body
            .find("\n    /// Join every in-flight session task")
            .expect("the drain helpers must follow serve");
        let body = &body[..to_next_fn];

        let wrapped = body.matches("Self::close_bounded(").count();
        assert_eq!(
            wrapped, 3,
            "all three pools must be closed through `close_bounded`, found {wrapped}"
        );

        // Each pool named with its `self.` receiver, so the prose above the
        // calls — which mentions `close_all()` without one — cannot be
        // mistaken for a call site. Exactly once each, so a second,
        // unwrapped call cannot be added beside the wrapped one.
        for pool in [
            "self.tunnel_manager.close_all()",
            "self.session_manager.close_all()",
            "self.connection_pool.close_all()",
        ] {
            assert_eq!(
                body.matches(pool).count(),
                1,
                "{pool} must appear exactly once in serve's body"
            );
            let at = body.find(pool).expect("just counted it");
            let line_start = body[..at].rfind('\n').map_or(0, |i| i + 1);
            assert!(
                body[line_start..at].contains("Self::close_bounded("),
                "{pool} must be wrapped in `close_bounded`: an unbounded one reopens \
                 the un-killable daemon through this door"
            );
        }
    }

    // ====================================================================
    // T45 (audit-honesty wave) — the shutdown's line for a call in flight
    // ====================================================================

    /// A config whose audit writer really writes, into a tempdir.
    ///
    /// `test_config()` above has `enabled: false`, so it produces no writer
    /// task at all and these tests would read an empty string whatever the
    /// code did. Rotation and retention are off because these tests read the
    /// live file — same choice, same reason, as the HTTP drain test's
    /// `audited_config`.
    fn audited_shutdown_config(path: std::path::PathBuf) -> Config {
        Config {
            audit: AuditConfig {
                enabled: true,
                path,
                max_size_mb: 0,
                retain_days: 0,
            },
            ..test_config()
        }
    }

    /// Read `audit.log` back, as a consumer would.
    ///
    /// `unwrap_or_default` and not `expect`: a disabled logger never creates
    /// the file, and "no file" and "empty file" are the same answer to the
    /// question these tests ask.
    fn audit_lines(path: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(ToString::to_string)
            .collect()
    }

    /// **The defect this wave closes, read off the file rather than asserted
    /// about a return value.**
    ///
    /// Wave 4 bounded the MCP teardown and measured the price: two audit
    /// lines before the bound, one after, the lost one being
    /// `ssh_session_exec` with `duration_ms: 45003`. The cause is not a
    /// closed writer — the event is built after the command returns, so an
    /// abandoned call never had one — which is why the fix has to BUILD a
    /// line from a registry rather than keep the channel open longer.
    ///
    /// So this asserts on the JSONL: one line, `command_interrupted`, the
    /// shutdown sentinel in `tool_name`, the call's host, the tool and its
    /// arguments in `command`, and **neither `exit_code` nor `duration_ms`
    /// anywhere in the raw text**. The last two are the point of the
    /// variant: a `0` there would be a verdict on a fact nobody established.
    ///
    /// What it does not cover, said rather than implied: the wiring inside
    /// `serve` and `serve_with_shutdown`. Driving a real in-flight command
    /// through either needs a remote host; the ordering of the two
    /// statements is pinned as source text by
    /// `the_shutdown_emission_precedes_the_audit_close_on_both_teardowns`.
    #[tokio::test]
    async fn a_call_still_in_flight_at_shutdown_leaves_one_line_with_no_exit_code() {
        let dir = tempfile::tempdir().expect("tempdir");
        let audit_path = dir.path().join("audit.log");
        let (server, audit_task) = McpServer::new(audited_shutdown_config(audit_path.clone()));
        let writer = tokio::spawn(
            audit_task
                .expect("audit is enabled, so a writer task must be produced")
                .run(),
        );

        // A call that was handed to a handler and has not come back: the
        // claim is still held when the shutdown snapshot runs.
        let claim = server.in_flight.register(
            "ssh_session_exec",
            Some(&json!({
                "host": "raspberry",
                "session_id": "t45-0",
                "command": "sleep 45",
            })),
        );
        assert_eq!(
            server.in_flight.len(),
            1,
            "the call must be registered before the snapshot, or this test proves nothing"
        );

        server.audit_interrupted_in_flight();
        assert_eq!(
            server.in_flight.len(),
            0,
            "the snapshot must TAKE the entry, so a handler finishing afterwards cannot \
             write a second line for the same call"
        );
        drop(claim);

        server.close_audit();
        crate::security::drain_audit_writer(Some(writer)).await;

        let lines = audit_lines(&audit_path);
        assert_eq!(
            lines.len(),
            1,
            "one abandoned call must leave exactly one line; got {lines:?}"
        );
        let event: Value = serde_json::from_str(&lines[0])
            .unwrap_or_else(|e| panic!("audit line must be JSONL: {e} — line was {:?}", lines[0]));

        assert_eq!(event["event_type"], "command_interrupted");
        assert_eq!(event["tool_name"], crate::security::SHUTDOWN_TOOL);
        assert_eq!(
            event["host"], "raspberry",
            "the host is captured before `registry.execute` consumes the arguments"
        );
        // And the OTHER population on the same line shape, which this test
        // did not show: a call that carries no `host` argument at all lands
        // on the sentinel. `NO_HOST`'s own doc says the shutdown emitter is
        // armed for every tool and that `ssh_exec_multi` declares `hosts`
        // and no `host`, so this is the reachable case rather than a
        // hypothetical one — and the one documented line above carries a
        // host, so nothing pinned it.
        let hostless = server
            .in_flight
            .register("ssh_exec_multi", Some(&json!({"hosts": ["pi-a", "pi-b"]})));
        let calls = server.in_flight.take_all();
        drop(hostless);
        assert_eq!(calls.len(), 1, "one registered call");
        assert_eq!(
            calls[0].host,
            crate::security::NO_HOST,
            "a call that names several machines and no `host` argument writes the sentinel: \
             the machines are inside `command`, which is {:?}",
            calls[0].operation
        );
        assert!(
            calls[0].operation.contains("hosts"),
            "and `command` is where a reader finds them: {:?}",
            calls[0].operation
        );
        assert_eq!(
            event["command"]
                .as_str()
                .expect("command must be a string")
                .split_once(' ')
                .map(|(tool, _)| tool),
            Some("ssh_session_exec"),
            "`tool_name` is the shutdown, so `command` is the only field naming the tool"
        );
        assert!(
            event["result"]["Interrupted"]["reason"].is_string(),
            "the result must be the Interrupted variant, not Error: an auditor filtering \
             `.result.Error` is asking which commands FAILED"
        );
        assert!(
            !lines[0].contains("exit_code"),
            "no exit code was read, so none may appear: {:?}",
            lines[0]
        );
        assert!(
            !lines[0].contains("duration_ms"),
            "how long we waited before giving up is a fact about the shutdown, not about \
             the command: {:?}",
            lines[0]
        );
    }

    /// **The order, OBSERVED at the moment of the write.**
    ///
    /// Two previous versions of this test asserted an order their assertions
    /// could not see. The first dropped the claim by hand and then called
    /// `log_success`. The second went through the real facade but still only
    /// looked at the registry **after** `log_success` returned — and round 2
    /// of the review proved that blind by moving the claim below the
    /// `log(..)` call and watching everything stay green. Both counter-proofs
    /// deleted the claim, which proves "it claims", never "it claims first".
    ///
    /// So this one does not infer the order, it observes it. `AuditLogger`
    /// carries a write-time hook of the same kind as its injected clock, and
    /// the hook reads the registry at the instant the line is written. If the
    /// claim moves below the write, the hook sees `Some(0)` and the test
    /// fails with a message about what it actually saw.
    #[tokio::test]
    async fn the_facade_claims_the_write_before_it_writes() {
        use std::sync::{Arc as StdArc, Mutex as StdMutex};

        let calls = InFlightCalls::default();
        let claim = StdArc::new(calls.register("ssh_exec", Some(&json!({"host": "raspberry"}))));

        // What the hook saw, at the instant `log` was entered.
        let seen: StdArc<StdMutex<Vec<Option<u64>>>> = StdArc::new(StdMutex::new(Vec::new()));

        let mut logger = AuditLogger::for_test();
        {
            let seen = StdArc::clone(&seen);
            let claim = StdArc::clone(&claim);
            logger.observe_writes(StdArc::new(move |_event: &crate::security::AuditEvent| {
                seen.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(claim.events_recorded());
            }));
        }

        let security = crate::config::SecurityConfig::default();
        let base = crate::domain::ExecuteCommandUseCase::new(
            Arc::new(CommandValidator::new(&security)),
            Arc::new(Sanitizer::from_config(&security.sanitize)),
            Arc::new(logger),
            Arc::new(CommandHistory::with_defaults()),
        );
        let per_call = base.with_claim(StdArc::clone(&claim));

        assert_eq!(
            claim.events_recorded(),
            Some(0),
            "nothing is recorded before the facade runs"
        );

        per_call.log_success("ssh_exec", "raspberry", "uptime", 0, 12);

        let seen = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(
            seen.len(),
            1,
            "the facade must have written exactly one line"
        );
        assert_eq!(
            seen[0],
            Some(1),
            "AT THE MOMENT the line was written the call must already be counted; \
             {seen:?} means the claim happens after the write, which is the order this \
             whole scheme exists to invert"
        );

        // And the entry is still there, which is the round-2 change: a write
        // transitions the call, it does not make it unreportable.
        assert_eq!(
            claim.events_recorded(),
            Some(1),
            "a write must not remove the entry: a multi-event call has to stay reportable"
        );
        assert_eq!(calls.len(), 1);
    }

    /// **A call that has already written is still reported, and its line
    /// carries HOW MANY lines it had written.**
    ///
    /// Two findings in one test. Round 2's: releasing the claim on the first
    /// write made a multi-event call unreportable from its first event on, so
    /// a shutdown between host 1 and host 2 of an `ssh_metrics_multi` wrote
    /// **zero** lines where the first revision wrote one — nothing false, a
    /// line missing, which is this task's original defect. Round 3's: the
    /// count belongs in a FIELD. It was briefly interpolated into the
    /// `reason` sentence, which made a `jq` consumer regex an integer out of
    /// prose the next commit could reword, so both assertions below are on
    /// `events_recorded` and the `reason` is asserted to be the same stable
    /// phrase on both lines.
    #[tokio::test]
    async fn a_call_that_already_wrote_is_reported_with_its_event_count() {
        let dir = tempfile::tempdir().expect("tempdir");
        let audit_path = dir.path().join("audit.log");
        let (server, audit_task) = McpServer::new(audited_shutdown_config(audit_path.clone()));
        let writer = tokio::spawn(
            audit_task
                .expect("audit is enabled, so a writer task must be produced")
                .run(),
        );

        // Two calls: one that has recorded nothing, one that has recorded two
        // results and not returned — the multi-host shape.
        let untouched = Arc::new(
            server
                .in_flight
                .register("ssh_exec", Some(&json!({"host": "pi-a"}))),
        );
        let halfway = Arc::new(server.in_flight.register(
            "ssh_metrics_multi",
            Some(&json!({"hosts": ["pi-b", "pi-c"]})),
        ));
        let per_call = server.execute_use_case.with_claim(Arc::clone(&halfway));
        per_call.log_success("ssh_metrics_multi", "pi-b", "uptime", 0, 7);
        per_call.log_failure("ssh_metrics_multi", "pi-c", "uptime", "unreachable");

        server.audit_interrupted_in_flight();
        drop(untouched);
        drop(halfway);
        server.close_audit();
        crate::security::drain_audit_writer(Some(writer)).await;

        let lines = audit_lines(&audit_path);
        let events: Vec<Value> = lines
            .iter()
            .map(|l| serde_json::from_str(l).expect("audit line must be JSONL"))
            .collect();
        let interrupted: Vec<&Value> = events
            .iter()
            .filter(|e| e["event_type"] == "command_interrupted")
            .collect();
        assert_eq!(
            interrupted.len(),
            2,
            "BOTH calls must be reported, including the one that already wrote: {lines:?}"
        );

        let before = interrupted
            .iter()
            .find(|e| e["command"].as_str().unwrap_or("").starts_with("ssh_exec "))
            .expect("the untouched call must have a line");
        assert_eq!(
            before["result"]["Interrupted"]["events_recorded"], 0,
            "a call that recorded nothing says so IN A FIELD, not inside a sentence"
        );

        let after = interrupted
            .iter()
            .find(|e| {
                e["command"]
                    .as_str()
                    .unwrap_or("")
                    .starts_with("ssh_metrics_multi ")
            })
            .expect("the half-written call must have a line too");
        assert_eq!(
            after["result"]["Interrupted"]["events_recorded"], 2,
            "and the half-written call must carry its COUNT, not a different sentence: a \
             consumer that wants N must not have to regex it out of prose"
        );
        assert_eq!(
            after["result"]["Interrupted"]["reason"],
            crate::security::INTERRUPTED_BY_SHUTDOWN,
            "the reason is one stable phrase on both, with no number in it"
        );
        assert_eq!(
            before["result"]["Interrupted"]["reason"],
            crate::security::INTERRUPTED_BY_SHUTDOWN
        );
    }

    /// **The case `in_flight.finish()` exists for, and it was coverable all
    /// along.**
    ///
    /// The claim lives in an `Arc` so it can travel into a handler's spawned
    /// sub-task; the price is that `Drop` only removes the entry once the
    /// LAST clone is gone, and a handler that parked a `ToolContext` clone in
    /// a detached task holds one. `handle_tools_call` therefore calls
    /// `finish()` explicitly after `execute`, which bounds the entry's life
    /// to the call whatever the handler did with its context.
    ///
    /// Round 3's report said this case was untested and implied it needed a
    /// remote host. It did not: a parked `tokio::spawn` holding the `Arc` is
    /// the whole scenario, and it is fifteen lines.
    ///
    /// **What this proves, exactly, because the division matters.** It proves
    /// the MECHANISM — `finish()` removes the entry while another `Arc` is
    /// alive — and not the WIRING. Measured: deleting
    /// `in_flight.finish();` from `handle_tools_call` leaves this test green,
    /// because it calls `finish()` itself. The wiring is covered by
    /// `both_dispatch_paths_register_the_call_they_are_about_to_run`, whose
    /// index quadruple counts that literal exactly once and which does redden
    /// on that deletion (measured). Saying so here rather than letting the
    /// name imply otherwise: a test whose docstring claims what its
    /// assertions cannot see is the defect this task produced three times.
    #[tokio::test]
    async fn finish_bounds_the_entry_even_when_a_detached_task_still_holds_the_claim() {
        let calls = InFlightCalls::default();
        let claim = Arc::new(calls.register("ssh_exec", Some(&json!({"host": "raspberry"}))));
        assert_eq!(calls.len(), 1);

        // A handler that moved its context — and so the claim — into a task
        // that outlives the call. Parked for ever; nothing joins it.
        let parked = Arc::clone(&claim);
        let detached = tokio::spawn(async move {
            std::future::pending::<()>().await;
            drop(parked);
        });

        // The call returns. `drop(claim)` alone would NOT remove the entry:
        // the detached task still holds an `Arc`.
        claim.finish();
        drop(claim);

        assert_eq!(
            calls.len(),
            0,
            "the entry must be gone when the CALL ends, not when the last Arc does: \
             otherwise the shutdown reports a finished call as interrupted"
        );
        assert!(
            !detached.is_finished(),
            "the detached task must still be holding its clone, or this test proves nothing"
        );
        detached.abort();
    }

    /// The registry primitive on its own: `remove` returns the entry, so of
    /// two racers exactly one is handed it.
    ///
    /// Named for what it proves. It is NOT coverage of the production
    /// ordering — that is the test above — and it does not read the audit
    /// file, so it does not claim to be about a journal either.
    #[test]
    fn the_registry_hands_one_entry_to_exactly_one_claimant() {
        let calls = InFlightCalls::default();
        let claim = calls.register("ssh_exec", Some(&json!({"host": "raspberry"})));
        assert_eq!(calls.len(), 1);

        let first = calls.take_all();
        assert_eq!(first.len(), 1, "the first to drain gets the entry");

        let second = calls.take_all();
        assert!(second.is_empty(), "the second gets nothing");

        drop(claim);
        assert_eq!(
            calls.len(),
            0,
            "and the claim's own removal is a no-op by then"
        );
    }

    /// **No value of any shape reaches the shutdown's line.**
    ///
    /// Round 2's acceptance, end to end: through the registry, the emission,
    /// the use-case facade and the writer task, read back off disk. The three
    /// shapes are the three that defeated the previous versions:
    ///
    /// - `db_password`, a string whose key matches a keyword — caught by the
    ///   round-1 redaction, and the tool (`ssh_db_dump`) is not destructive,
    ///   so the CLI gate had never rendered it;
    /// - `password` holding a NUMBER — the value-type exemption was the
    ///   caller's choice, so round 1 wrote it as-is;
    /// - `from_literal: [{key, value}]`, where no name matches a keyword at
    ///   all, which is the defeat a keyword list cannot avoid.
    ///
    /// All three are absent for one reason now: this sink renders argument
    /// **names**.
    #[tokio::test]
    async fn an_abandoned_call_does_not_write_its_password_to_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let audit_path = dir.path().join("audit.log");
        let (server, audit_task) = McpServer::new(audited_shutdown_config(audit_path.clone()));
        let writer = tokio::spawn(
            audit_task
                .expect("audit is enabled, so a writer task must be produced")
                .run(),
        );

        let a = Arc::new(server.in_flight.register(
            "ssh_db_dump",
            Some(&json!({
                "host": "raspberry",
                "database": "prod",
                "db_password": "S3cr3t!x",
            })),
        ));
        let b = Arc::new(
            server
                .in_flight
                .register("ssh_exec", Some(&json!({"password": 12_345_678}))),
        );
        let c = Arc::new(server.in_flight.register(
            "ssh_k8s_create_secret",
            Some(&json!({"from_literal": [{"key": "pw", "value": "N0tOnDisk"}]})),
        ));

        server.audit_interrupted_in_flight();
        drop((a, b, c));
        server.close_audit();
        crate::security::drain_audit_writer(Some(writer)).await;

        let lines = audit_lines(&audit_path);
        assert_eq!(lines.len(), 3, "got {lines:?}");
        let whole = lines.join("\n");

        for secret in ["S3cr3t!x", "12345678", "N0tOnDisk"] {
            assert!(
                !whole.contains(secret),
                "{secret} must not be on any line: {whole}"
            );
        }
        // And not because the lines are empty: the names ARE there.
        assert!(
            whole.contains("ssh_db_dump {database,db_password,host}"),
            "{whole}"
        );
        assert!(whole.contains("ssh_exec {password}"), "{whole}");
        assert!(
            whole.contains("ssh_k8s_create_secret {from_literal}"),
            "{whole}"
        );
    }

    /// A caller cannot make its own call look hostless.
    ///
    /// The only new test of round 0 used `host: "raspberry"`, so the adverse
    /// case was untested on this sink even though `audited_host` was written
    /// for it. `NO_HOST`'s whole justification is that the angle brackets
    /// belong to the writer.
    #[tokio::test]
    async fn a_forged_sentinel_in_the_host_argument_cannot_pass_for_a_hostless_call() {
        let dir = tempfile::tempdir().expect("tempdir");
        let audit_path = dir.path().join("audit.log");
        let (server, audit_task) = McpServer::new(audited_shutdown_config(audit_path.clone()));
        let writer = tokio::spawn(
            audit_task
                .expect("audit is enabled, so a writer task must be produced")
                .run(),
        );

        let claim = server
            .in_flight
            .register("ssh_exec", Some(&json!({"host": crate::security::NO_HOST})));

        server.audit_interrupted_in_flight();
        drop(claim);
        server.close_audit();
        crate::security::drain_audit_writer(Some(writer)).await;

        let lines = audit_lines(&audit_path);
        assert_eq!(lines.len(), 1, "got {lines:?}");
        let event: Value = serde_json::from_str(&lines[0]).expect("audit line must be JSONL");
        assert_ne!(
            event["host"],
            crate::security::NO_HOST,
            "a caller-supplied `<no-host>` must not render as the writer's sentinel: {:?}",
            lines[0]
        );
        assert_eq!(
            event["host"], "\\u{3c}no-host\\u{3e}",
            "it is escaped, and visibly so: {:?}",
            lines[0]
        );
    }

    /// An empty registry writes **nothing**, and that is a contract.
    ///
    /// Four assertions elsewhere count the lines in `audit.log` exactly
    /// after a teardown — `tests/daemon_integration.rs` twice,
    /// `crate::mcp::transport::http` and `src/cli/runner.rs` once each —
    /// and every ordinary shutdown has an empty registry. An unconditional
    /// line would redden all four and tell an operator that something was
    /// abandoned on every clean stop.
    #[tokio::test]
    async fn an_empty_registry_writes_no_line_at_shutdown() {
        let dir = tempfile::tempdir().expect("tempdir");
        let audit_path = dir.path().join("audit.log");
        let (server, audit_task) = McpServer::new(audited_shutdown_config(audit_path.clone()));
        let writer = tokio::spawn(
            audit_task
                .expect("audit is enabled, so a writer task must be produced")
                .run(),
        );

        assert_eq!(server.in_flight.len(), 0, "nothing was registered");
        server.audit_interrupted_in_flight();

        server.close_audit();
        crate::security::drain_audit_writer(Some(writer)).await;

        assert!(
            audit_lines(&audit_path).is_empty(),
            "a clean shutdown must say nothing: {:?}",
            audit_lines(&audit_path)
        );
    }

    /// The wiring, as source text, because nothing else here can see it.
    ///
    /// There are two teardowns with an audit channel to close, they are
    /// different code, and the emission is worthless one statement too late:
    /// after `close_audit()` the logger still writes its `tracing` line and
    /// the file sink is gone, so the test above would stay green while
    /// `audit.log` got nothing. Neither call can be driven from a unit test
    /// — one needs a transport and a live remote command, the other a bound
    /// socket and the same — so the order is pinned where it is written.
    ///
    /// A source-text guard is the weakest kind of test. It is still stronger
    /// than the runtime test that cannot be written here.
    #[test]
    fn the_shutdown_emission_precedes_the_audit_close_on_both_teardowns() {
        // `include_str!` pulls in this test too, whose own assertion
        // arguments are the literals searched for below; scanning the whole
        // file would make the guard match itself.
        let src = include_str!("server.rs");
        let (production, _) = src.split_once("#[cfg(test)]\nmod tests {").expect(
            "the `#[cfg(test)] mod tests {` boundary must exist for this guard to scope itself",
        );
        let from_fn = production
            .find("pub async fn serve<T: Transport>(")
            .expect("serve must exist");
        let body = &production[from_fn..];
        let to_next_fn = body
            .find("\n    /// Join every in-flight session task")
            .expect("the drain helpers must follow serve");
        let body = &body[..to_next_fn];

        // `matches(..).count() == 1` and not `find`, which is the failure
        // mode wave 4 recorded: with `find` a SECOND exit added later — an
        // early `return` that closed the channel without emitting — would
        // leave this guard green, because `find` keeps answering about the
        // first pair.
        assert_eq!(
            body.matches("self.audit_interrupted_in_flight();").count(),
            1,
            "serve must audit the calls its teardown abandoned, exactly once"
        );
        assert_eq!(
            body.matches("self.close_audit();").count(),
            1,
            "serve must close the audit channel exactly once: a second exit that closed it \
             without emitting first would be a silent loss"
        );
        let emit = body
            .find("self.audit_interrupted_in_flight();")
            .expect("just counted it");
        let close = body.find("self.close_audit();").expect("just counted it");
        assert!(
            emit < close,
            "serve must emit the interrupted lines BEFORE closing the audit channel: after \
             it, `AuditLogger::log` reaches `tracing` and never the file"
        );

        // The HTTP transport does not run `serve` at all: it has its own,
        // three-step teardown.
        let http = include_str!("transport/http.rs");
        let (http_production, _) = http
            .split_once("#[cfg(test)]\nmod tests {")
            .expect("http.rs must have the same test boundary");
        assert_eq!(
            http_production
                .matches("audit_owner.audit_interrupted_in_flight();")
                .count(),
            1,
            "the HTTP teardown must audit the calls it abandoned too, exactly once"
        );
        assert_eq!(
            http_production
                .matches("audit_owner.close_audit();")
                .count(),
            1,
            "and close its channel exactly once"
        );
        let http_emit = http_production
            .find("audit_owner.audit_interrupted_in_flight();")
            .expect("just counted it");
        let http_close = http_production
            .find("audit_owner.close_audit();")
            .expect("just counted it");
        assert!(
            http_emit < http_close,
            "the HTTP teardown must emit before closing the channel, for the same reason"
        );
    }

    // ====================================================================
    // T53 (audit-honesty wave) — the tunnels the shutdown aborts
    // ====================================================================

    fn tunnel_info(id: &str, host: &str) -> crate::domain::TunnelInfo {
        crate::domain::TunnelInfo {
            id: id.to_string(),
            host: host.to_string(),
            local_port: 8080,
            remote_host: "localhost".to_string(),
            remote_port: 80,
            direction: crate::domain::TunnelDirection::Local,
            created_at: std::time::Instant::now(),
            age_seconds: 0,
        }
    }

    /// **A tunnel open at shutdown leaves a line, read off the JSONL.**
    ///
    /// `TunnelManager::close_all` was `drain()` + `abort()` with **no log of
    /// any kind** — not even `tracing` — so a port forwarded to a production
    /// database was torn down and the trail recorded nothing at all. The
    /// assertions are on the file: the reaper sentinel in `tool_name`, the
    /// `shutdown` reason and the tunnel id in `command`, the host, and no
    /// `exit_code` in the raw text.
    ///
    /// Counter-proof: delete the `self.audit_logger.log(..)` call in
    /// `audit_tunnels_at_shutdown` and `lines.len()` is 0.
    #[tokio::test]
    async fn a_tunnel_open_at_shutdown_leaves_one_line_naming_the_reaper() {
        let dir = tempfile::tempdir().expect("tempdir");
        let audit_path = dir.path().join("audit.log");
        let (server, audit_task) = McpServer::new(audited_shutdown_config(audit_path.clone()));
        let writer = tokio::spawn(
            audit_task
                .expect("audit is enabled, so a writer task must be produced")
                .run(),
        );

        server
            .tunnel_manager
            .register(tunnel_info("tunnel-pi-8080-80", "raspberry"), {
                let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                let handle = tokio::spawn(async move {
                    let _ = rx.await;
                });
                drop(tx);
                handle
            })
            .await
            .expect("the manager holds 20, so the first registration must succeed");

        let open = server.tunnel_manager.list().await;
        assert_eq!(
            open.len(),
            1,
            "the tunnel must be registered before the snapshot, or this test proves nothing"
        );
        server.audit_tunnels_at_shutdown(&open);

        server.close_audit();
        crate::security::drain_audit_writer(Some(writer)).await;

        let lines = audit_lines(&audit_path);
        assert_eq!(
            lines.len(),
            1,
            "one open tunnel must leave exactly one line; got {lines:?}"
        );
        let event: Value = serde_json::from_str(&lines[0])
            .unwrap_or_else(|e| panic!("audit line must be JSONL: {e} — line was {:?}", lines[0]));

        assert_eq!(event["event_type"], "state_change");
        assert_eq!(event["tool_name"], crate::security::RESOURCE_REAPER_TOOL);
        assert_eq!(event["host"], "raspberry");
        assert_eq!(
            event["command"], "<resource-reaper> reason=shutdown tunnel_id=tunnel-pi-8080-80",
            "`tunnel_id=` is what tells a tunnel line from a session one, since both carry \
             the same `tool_name`; the host is in the `host` field, asserted above, and in \
             `command` it would be a second source for one fact"
        );
        assert!(!lines[0].contains("exit_code"), "nothing ran: {}", lines[0]);
    }

    /// The ordinary shutdown has no tunnels and must stay silent, which the
    /// four exact-line-count assertions elsewhere depend on.
    #[tokio::test]
    async fn a_shutdown_with_no_tunnels_writes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let audit_path = dir.path().join("audit.log");
        let (server, audit_task) = McpServer::new(audited_shutdown_config(audit_path.clone()));
        let writer = tokio::spawn(
            audit_task
                .expect("audit is enabled, so a writer task must be produced")
                .run(),
        );

        server.audit_tunnels_at_shutdown(&server.tunnel_manager.list().await);

        server.close_audit();
        crate::security::drain_audit_writer(Some(writer)).await;

        assert!(
            audit_lines(&audit_path).is_empty(),
            "no tunnel, no line: {:?}",
            audit_lines(&audit_path)
        );
    }

    /// The wiring for the tunnel lines, as source text.
    ///
    /// `serve` needs a transport and an accept loop, so the test above calls
    /// the emitter directly and this pins that `serve` calls it, exactly
    /// once, **before** the bounded close that aborts the tasks it is about
    /// to describe.
    ///
    /// **It does NOT assert anything about `close_audit()`**, and the
    /// previous version of this paragraph said "and therefore long before
    /// `close_audit()`" as if it did. That ordering is pinned by a different
    /// guard — `the_shutdown_emission_precedes_the_audit_close_on_both_teardowns`
    /// — and the inference here would hold only because the tunnel close
    /// precedes the audit close in the same body, which is a fact neither of
    /// this test's three assertions looks at.
    ///
    /// Anchored on `let open_tunnels =` rather than on
    /// `self.tunnel_manager.list()`: the sibling guard
    /// `every_close_all_in_the_teardown_is_bounded` counts occurrences of
    /// the three `self.<pool>.close_all()` literals in this same body and
    /// asserts each appears exactly once, so an anchor here that quoted one
    /// of them would make that guard fail with a message about an unbounded
    /// close.
    #[test]
    fn serve_audits_the_open_tunnels_before_it_aborts_them() {
        let src = include_str!("server.rs");
        let (production, _) = src.split_once("#[cfg(test)]\nmod tests {").expect(
            "the `#[cfg(test)] mod tests {` boundary must exist for this guard to scope itself",
        );
        let from_fn = production
            .find("pub async fn serve<T: Transport>(")
            .expect("serve must exist");
        let body = &production[from_fn..];
        let to_next_fn = body
            .find("\n    /// Join every in-flight session task")
            .expect("the drain helpers must follow serve");
        let body = &body[..to_next_fn];

        assert_eq!(
            body.matches("self.audit_tunnels_at_shutdown(").count(),
            1,
            "serve must audit the tunnels its teardown aborts, exactly once"
        );
        let emit = body
            .find("self.audit_tunnels_at_shutdown(")
            .expect("just counted it");
        let snapshot = body
            .find("let open_tunnels =")
            .expect("the snapshot must be taken in serve's body");
        let abort = body
            .find("Self::close_bounded(\"tunnels\"")
            .expect("the bounded tunnel close must exist");
        assert!(
            snapshot < emit && emit < abort,
            "the order must be snapshot, then emit, then abort: a line written after the \
             abort describes tunnels the manager has already forgotten"
        );
    }

    /// **Every writing facade claims before it logs, as source text.**
    ///
    /// The runtime test above observes ONE facade. This one covers all of
    /// them.
    ///
    /// **It used to promise the opposite of what it did, and the final review
    /// is what established that.** The previous version held a hard-coded
    /// list of five writer signatures and asserted
    /// `count("self.claim_this_write();") == 5`. Walk the two cases it claims
    /// to separate:
    ///
    /// - a sixth facade added **with** a correct claim → the count becomes 6,
    ///   the assertion fails, and its message says "no more and no fewer". So
    ///   the guard **reddened on the correct addition**;
    /// - a sixth facade added **with no claim at all** → the count stays 5,
    ///   the hard-coded list does not mention the new facade, nothing looks
    ///   at it. So the guard **passed on the defect**, which is exactly the
    ///   case its own docstring named as the reason it exists.
    ///
    /// Inverted, in other words — and a guard that is wrong in that
    /// direction is worse than none, because it is believed. The list is now
    /// **discovered from the source**: every method in the production half
    /// whose body reaches `self.audit_logger` is a writing facade, and the
    /// count it is compared against comes from the same walk.
    ///
    /// **Two shapes escape that discovery, and the promise is narrowed
    /// rather than the rule widened.** An earlier version of this paragraph
    /// said "a new one is in scope the moment it is written", which the rule
    /// does not hold: a facade that binds the logger first
    /// (`let l = &self.audit_logger; l.log(..)`) passes the `ends_with('&')`
    /// test and reads as a clone site, and a facade declared
    /// `pub async fn` / `pub const fn` / `pub(super) fn` is not one of the
    /// three signature markers the walk looks for, so its body is absorbed
    /// into the previous method's slice. Both are green-on-the-defect.
    /// Widening the rule means parsing Rust in a test; what it buys is
    /// coverage of two shapes that no facade in this module uses, so the
    /// promise is corrected instead: **every facade written in the three
    /// shapes this module uses is in scope**, and a facade written in
    /// another shape is not.
    ///
    /// `log_interrupted` is excluded **by name**, and that is the one
    /// hard-coded element left, deliberately: it IS the shutdown's write, so
    /// a claim there would count the shutdown's own line against the call it
    /// is reporting. Excluding it by name means a reader can see the single
    /// exception rather than infer it.
    ///
    /// **What it does now, stated exactly, because the previous docstring did
    /// not.** It reddens on **any** change to the set of writing facades,
    /// claimed or not, and the message says which case you are in. Adding
    /// one is then a deliberate two-step: put the claim in, add the name to
    /// the census. Skip the claim and the per-facade assertion below fires
    /// instead, with "writes an audit line, so it must claim this write" —
    /// so an unclaimed facade cannot be landed either way. A facade
    /// *disappearing* reddens too, which is how a handler moving onto the
    /// facades gets noticed rather than silently shrinking the count.
    ///
    /// Counter-proof, run isolated, with the old guard's arithmetic measured
    /// beside it. Adding a sixth facade `log_nothing` that writes and does
    /// **not** claim: this test fails naming `log_nothing`, while the old
    /// assertion was `count("self.claim_this_write();") == 5` and the count
    /// **stayed 5** — measured — so it passed. Giving `log_nothing` its
    /// claim takes the count to 6, which made the **old** assertion fail on
    /// the correct addition. Both halves measured; that is the inversion.
    #[test]
    fn every_writing_facade_claims_before_it_logs() {
        let src = include_str!("../domain/use_cases/execute_command.rs");
        let (production, _) = src.split_once("#[cfg(test)]\nmod tests {").expect(
            "the `#[cfg(test)] mod tests {` boundary must exist for this guard to scope itself",
        );

        // Every method of the production half, sliced between consecutive
        // signatures at method indentation. Both `pub fn` and `fn`, because
        // `record_success_redacted` — where `log_success` and
        // `process_success` keep their shared claim — is private.
        let mut starts: Vec<usize> = Vec::new();
        for marker in ["\n    pub fn ", "\n    pub(crate) fn ", "\n    fn "] {
            let mut from = 0_usize;
            while let Some(at) = production[from..].find(marker) {
                starts.push(from + at + 1);
                from = from + at + 1;
            }
        }
        starts.sort_unstable();
        starts.dedup();
        assert!(
            starts.len() > 5,
            "the method walk found {} signatures, which cannot be right",
            starts.len()
        );

        let name_of = |body: &str| -> String {
            body.split_once("fn ")
                .and_then(|(_, rest)| rest.split_once('('))
                .map_or_else(|| "<unnamed>".to_string(), |(n, _)| n.trim().to_string())
        };

        // A writing facade is any method that reaches the audit logger to
        // WRITE. `&self.audit_logger` is a clone site, not a write — that is
        // how `with_claim` got into the first version of this list — and the
        // test for it is the preceding byte rather than `.log(`, because
        // `rustfmt` leaves `self.audit_logger` alone on its line in
        // `log_denied` and anchoring on `.log(` misses it. The two shapes
        // together are the reason this is a predicate and not a literal.
        let writes_to_the_logger = |body: &str| -> bool {
            let mut from = 0_usize;
            while let Some(at) = body[from..].find("self.audit_logger") {
                let at = from + at;
                if !body[..at].ends_with('&') {
                    return true;
                }
                from = at + 1;
            }
            false
        };

        let mut writers: Vec<String> = Vec::new();
        let mut bodies: Vec<(String, &str)> = Vec::new();
        for (i, start) in starts.iter().enumerate() {
            let end = starts.get(i + 1).copied().unwrap_or(production.len());
            let body = &production[*start..end];
            if !writes_to_the_logger(body) {
                continue;
            }
            let name = name_of(body);
            if name == "log_interrupted" {
                continue;
            }
            writers.push(name.clone());
            bodies.push((name, body));
        }

        writers.sort();
        assert_eq!(
            writers,
            [
                "log_confirmed",
                "log_denied",
                "log_failure",
                "log_state_change",
                "record_success_redacted",
            ],
            "the census this guard was written against. A NEW writing facade is not a \
             failure — give it a claim, then add it here. This list is checked so that a \
             facade DISAPPEARING is noticed too."
        );
        assert_eq!(
            production.matches("self.claim_this_write();").count(),
            writers.len(),
            "one claim per discovered writing facade, no more and no fewer"
        );

        for (writer, body) in bodies {
            let claim = body.find("self.claim_this_write();").unwrap_or_else(|| {
                panic!("{writer} writes an audit line, so it must claim this write")
            });
            // The RECEIVER, not the call: `rustfmt` leaves
            // `self.audit_logger` alone on its line in `log_denied`, so a
            // guard anchored on `self.audit_logger.log(` fails there for a
            // formatting reason and says "must reach the audit logger",
            // which is the misleading message wave 4 already paid for once.
            let write = body
                .find("self.audit_logger")
                .unwrap_or_else(|| panic!("{writer} must reach the audit logger"));
            assert!(
                claim < write,
                "{writer}: the claim must precede the write. Below it, a shutdown snapshot \
                 landing between the two reports a call that has already written, with the \
                 reason that says nothing was recorded"
            );
        }

        assert!(
            !production[production
                .find("pub fn log_interrupted(")
                .expect("log_interrupted must exist")..]
                .split("\n    pub fn ")
                .next()
                .unwrap_or("")
                .contains("self.claim_this_write();"),
            "log_interrupted must NOT claim: it is the shutdown's own write, and claiming \
             there would count it against the call it is reporting"
        );
    }

    /// **A handler that writes its OWN events is reported with their count,
    /// not with zero.**
    ///
    /// The sibling test above drives the facades. This one drives the path
    /// the six file-transfer handlers actually take: build their own
    /// `AuditEvent` and hand it straight to `ctx.audit_logger.log(..)`,
    /// which reaches no facade. Before the fix that left the counter at 0,
    /// so a `daemon stop` during `ssh_files_write` at file 21 of 50 put 20
    /// lines on disk **and** a line saying none had been recorded.
    ///
    /// Shaped as `ssh_files_write`'s loop — two files written, then the
    /// shutdown — because that is the materially reachable case: the other
    /// five handlers write once per call on mutually exclusive branches.
    ///
    /// Counter-proof: delete the `claim_this_write()` line above either
    /// `ctx.audit_logger.log(` in `ssh_files_write.rs` and
    /// `events_recorded` reads 1 instead of 2.
    #[tokio::test]
    async fn a_handler_writing_its_own_events_is_not_reported_as_having_written_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let audit_path = dir.path().join("audit.log");
        let (server, audit_task) = McpServer::new(audited_shutdown_config(audit_path.clone()));
        let writer = tokio::spawn(
            audit_task
                .expect("audit is enabled, so a writer task must be produced")
                .run(),
        );

        let claim = Arc::new(server.in_flight.register(
            "ssh_files_write",
            Some(&json!({"host": "raspberry", "files": ["a", "b", "c"]})),
        ));
        let per_call = server.execute_use_case.with_claim(Arc::clone(&claim));

        // Two of the three files written, each exactly as the handler does
        // it: claim, then a hand-built event straight to the logger.
        for path in ["/tmp/a", "/tmp/b"] {
            per_call.claim_this_write();
            server.audit_logger.log(
                "ssh_files_write",
                crate::security::AuditEvent::new(
                    "raspberry",
                    &format!("SFTP_WRITE {path}"),
                    crate::security::CommandResult::Success {
                        exit_code: 0,
                        duration_ms: 1,
                    },
                ),
            );
        }

        server.audit_interrupted_in_flight();
        drop(claim);
        server.close_audit();
        crate::security::drain_audit_writer(Some(writer)).await;

        let lines = audit_lines(&audit_path);
        assert_eq!(
            lines.len(),
            3,
            "two file writes plus the shutdown's line; got {lines:?}"
        );
        let shutdown: Value = serde_json::from_str(&lines[2])
            .unwrap_or_else(|e| panic!("audit line must be JSONL: {e}"));
        assert_eq!(shutdown["tool_name"], crate::security::SHUTDOWN_TOOL);
        assert_eq!(
            shutdown["result"]["Interrupted"]["events_recorded"], 2,
            "the two lines above it are on disk, so `0` here would be a false line about a \
             true one: {lines:?}"
        );
    }

    /// **Every direct `audit_logger.log` in a handler claims itself first.**
    ///
    /// The sibling guard above covers the facades in
    /// `ExecuteCommandUseCase`. This one covers the handlers that bypass
    /// them: eleven production writes in six file-transfer handlers build
    /// their own `AuditEvent` and call `ctx.audit_logger.log(..)` directly,
    /// so `claim_this_write` was never reached and the shutdown line printed
    /// `events_recorded: 0` beside lines those calls had already written.
    ///
    /// **A directory walk and not `include_str!`, deliberately.** The
    /// defect's whole shape is "a write that nobody remembered to count", so
    /// a guard listing the six known files would have the same shape: the
    /// seventh handler to grow a direct write would be invisible to it. This
    /// walks every `.rs` under `src/mcp/tool_handlers/` and checks each
    /// occurrence, so a new one is covered the day it is written.
    /// `CARGO_MANIFEST_DIR` is absolute, so the walk does not depend on the
    /// working directory.
    ///
    /// It checks each site's PRECEDING text rather than counting, because a
    /// count is satisfied by eleven claims in the wrong places. The claim
    /// must be the nearest statement above the write.
    ///
    /// **Four direct writes sit outside this walk and are deliberately left
    /// unclaimed**: `src/cli/runner.rs` has its own
    /// `ctx.audit_logger.log(..)` calls, and they are not a live defect.
    /// `ExecuteCommandUseCase::with_claim` is reached only from
    /// `McpServer::handle_tools_call` and the tasks worker (both in this
    /// file), so a call served by the CLI holds **no** claim: its
    /// `in_flight` is `None`, `claim_this_write` is a no-op, and no
    /// `command_interrupted` line is ever written about it. There is no
    /// counter for them to be wrong about. If the CLI ever gains an
    /// in-flight registry, those four join the rule — and the walk already
    /// covers the directory they would have to move into.
    #[test]
    fn every_direct_audit_write_claims_itself_first() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp/tool_handlers");
        let mut sites = 0_usize;
        let mut files_with_sites: Vec<String> = Vec::new();

        for entry in std::fs::read_dir(&dir).expect("the handler directory must exist") {
            let path = entry.expect("readable dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let src = std::fs::read_to_string(&path).expect("handler must be readable");
            // Production half only: a test that asserts on a handler's own
            // audit event is not a write about somebody else's call.
            let production = src
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(src.as_str(), |(before, _)| before);

            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("<unknown>")
                .to_string();
            let mut from = 0_usize;
            let mut in_this_file = 0_usize;
            while let Some(at) = production[from..].find("ctx.audit_logger.log(") {
                let at = from + at;
                sites += 1;
                in_this_file += 1;
                // The three lines above this one must contain the claim. Three
                // and not one, because `rustfmt` may put the comment that
                // explains it in between.
                let window_start = production[..at]
                    .char_indices()
                    .rev()
                    .filter(|(_, c)| *c == '\n')
                    .nth(2)
                    .map_or(0, |(i, _)| i);
                assert!(
                    production[window_start..at].contains("claim_this_write()"),
                    "{name}: the direct `audit_logger.log` at byte {at} must be immediately \
                     preceded by `ctx.execute_use_case.claim_this_write();`, or the shutdown \
                     reports this call as having recorded nothing while its line is on disk"
                );
                from = at + 1;
            }
            if in_this_file > 0 {
                files_with_sites.push(format!("{name}:{in_this_file}"));
            }
        }

        files_with_sites.sort();
        assert_eq!(
            sites, 11,
            "the census the fix was measured against: eleven direct writes in six handlers, \
             found {files_with_sites:?}. A new one is not a failure — add the claim, then this \
             number. A DISAPPEARING one means a handler moved onto the facades, which is better; \
             lower the number and say so."
        );
        assert_eq!(
            files_with_sites,
            [
                "ssh_download.rs:1",
                "ssh_file_write.rs:2",
                "ssh_files_write.rs:2",
                "ssh_ls.rs:2",
                "ssh_sync.rs:2",
                "ssh_upload.rs:2",
            ],
            "and they are in these six handlers only"
        );
    }

    /// The other half of the wiring: the FEED.
    ///
    /// Round 1 of the review made the point that could not be argued with:
    /// removing the `register` call reddened nothing, and the reason given
    /// for not guarding it ("it would pin a location rather than a property")
    /// applies word for word to the emission guard above, which was written
    /// anyway. So the feed is guarded in the same style.
    ///
    /// Two sites, two shapes. In `handle_tools_call` the claim must be taken
    /// BEFORE the call is dispatched, or there is nothing registered while
    /// the command runs. In `handle_tools_call_async` it must be taken AFTER
    /// the permit, or a task still queued on the semaphore is described as a
    /// command that was abandoned mid-flight.
    #[test]
    fn both_dispatch_paths_register_the_call_they_are_about_to_run() {
        let src = include_str!("server.rs");
        let (production, _) = src.split_once("#[cfg(test)]\nmod tests {").expect(
            "the `#[cfg(test)] mod tests {` boundary must exist for this guard to scope itself",
        );

        // --- the synchronous path ---
        let from_fn = production
            .find("async fn handle_tools_call(")
            .expect("handle_tools_call must exist");
        let sync_body = &production[from_fn..];
        let to_next = sync_body
            .find("\n    /// Whether THIS request declared the tasks extension.")
            .expect("the tasks-extension accessor must follow handle_tools_call");
        let sync_body = &sync_body[..to_next];

        // An INDEX QUADRUPLE, not three presence checks. Round 2 made the
        // point: the previous third assertion was `contains(..)`, so moving
        // the dispatch out from under the claim while leaving the claim's
        // text anywhere in the function kept the guard green — the exact risk
        // this guard was added for.
        for literal in [
            ".register(&tool_name, call_params.arguments.as_ref())",
            "ctx.execute_use_case.with_claim(",
            ".execute(&call_params.name, call_params.arguments, &ctx)",
            "in_flight.finish();",
        ] {
            assert_eq!(
                sync_body.matches(literal).count(),
                1,
                "handle_tools_call must contain `{literal}` exactly once"
            );
        }
        let register = sync_body
            .find(".register(&tool_name, call_params.arguments.as_ref())")
            .expect("just counted it");
        let hand_over = sync_body
            .find("ctx.execute_use_case.with_claim(")
            .expect("just counted it");
        let dispatch = sync_body
            .find(".execute(&call_params.name, call_params.arguments, &ctx)")
            .expect("just counted it");
        let finish = sync_body
            .find("in_flight.finish();")
            .expect("just counted it");
        assert!(
            register < hand_over && hand_over < dispatch && dispatch < finish,
            "the order must be register -> hand the claim to the context's use case -> \
             dispatch -> finish. Registered after the dispatch, nothing is in the registry \
             while the command runs; handed over after the dispatch, the handler's own write \
             cannot count the call before it logs."
        );

        // --- the tasks-extension worker ---
        let from_async = production
            .find("async fn handle_tools_call_async(")
            .expect("handle_tools_call_async must exist");
        let async_body = &production[from_async..];
        let to_next = async_body
            .find("\n    fn handle_prompts_list(")
            .expect("handle_prompts_list must follow handle_tools_call_async");
        let async_body = &async_body[..to_next];

        assert_eq!(
            async_body
                .matches("in_flight.register_rendered(in_flight_call)")
                .count(),
            1,
            "the tasks worker must register the call exactly once"
        );
        let permit = async_body
            .find("permit = concurrent_limit.acquire_owned()")
            .expect("the worker must take a permit");
        let register = async_body
            .find("in_flight.register_rendered(in_flight_call)")
            .expect("just counted it");
        assert!(
            permit < register,
            "the worker must register only AFTER it holds a permit: a task still queued on \
             the semaphore has not started, and calling it interrupted would be the same \
             kind of false statement this whole event exists to remove"
        );
    }

    /// D8: the destructive-op elicitation gate MUST resolve BEFORE a task
    /// exists. Creating the task first and asking for confirmation afterwards
    /// inverts the spec's ordering ("a server that needs client input _before_
    /// returning a `CreateTaskResult` uses the multi round-trip request flow
    /// on the original request").
    ///
    /// An earlier version of this comment said the spec forbade the flow
    /// "without reading the multi-round-trip page first". The page has since
    /// been read; it says nothing about tasks or destructive operations at
    /// all. What blocks confirmation-then-task here is local, not textual:
    /// this server's gate still uses the server-initiated request pattern that
    /// MRTR replaced. See `task_policy`'s rule 2.
    ///
    /// **This ordering is not observable at runtime today, and saying so is
    /// worth more than a test that appears to prove it.**
    /// `check_destructive_elicitation` fires only for `destructive_hint:
    /// true`, and `long_running_tools_are_never_destructive` forbids exactly
    /// those from the promotion list — so no single call can reach both the
    /// gate and the task branch. A runtime test would have to assert that two
    /// things happen in order when one of them never happens, and it would sit
    /// green forever whatever the order.
    ///
    /// The two meet the day the gate speaks MRTR and a destructive tool joins
    /// `LONG_RUNNING_TOOLS` — which is exactly when a silent reordering would
    /// ship the forbidden flow. So the order is pinned now, as source text,
    /// while the code is still correct. A source-text guard is the weakest
    /// kind of test; it is still stronger than the runtime test that cannot
    /// be written.
    #[test]
    fn the_elicitation_gate_precedes_the_task_branch() {
        let src = include_str!("server.rs");

        // Scope 1 — the production half. `include_str!` pulls in THIS test,
        // whose own assertion arguments are the two literals searched for
        // below; scanning the whole file would make the guard match itself and
        // pass (or fail) for reasons having nothing to do with the code it
        // polices. `expect`, never a fallback to the whole file: a missing
        // boundary is a broken guard and must say which it is.
        let (production, _) = src.split_once("#[cfg(test)]\nmod tests {").expect(
            "the `#[cfg(test)] mod tests {` boundary must exist for this guard to scope itself",
        );

        // Scope 2 — ONE function. `check_destructive_elicitation` is also
        // DEFINED earlier in the file, so a file-wide index comparison would
        // be comparing that definition against the branch and would pass no
        // matter how `handle_tools_call` itself is ordered.
        let from_fn = production
            .find("async fn handle_tools_call(")
            .expect("handle_tools_call must exist");
        let body = &production[from_fn..];
        let to_next_fn = body
            .find("\n    async fn handle_tools_call_async(")
            .expect("handle_tools_call_async must follow handle_tools_call");
        let body = &body[..to_next_fn];

        let gate = body
            .find(".check_destructive_elicitation(")
            .expect("the destructive-op gate must run inside handle_tools_call");
        let promotion = body
            .find("task_policy::is_long_running(")
            .expect("the promotion decision must be made inside handle_tools_call");

        assert!(
            gate < promotion,
            "the destructive-op elicitation gate must resolve BEFORE the task branch: a task \
             created first and confirmed afterwards inverts the spec's ordering, and this \
             release cannot ship the confirmation half at all until the gate speaks MRTR"
        );
    }

    /// A tool that is not on the promotion list is answered synchronously —
    /// even for a client that declared the extension. Declaring it is
    /// permission, not a request: "The client declaring the extension
    /// capability does not suggest that it requires a `CreateTaskResult` in
    /// response to that request."
    #[tokio::test]
    async fn an_unlisted_tool_is_answered_synchronously() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();
        let params = json!({
            "name": "ssh_status",
            "arguments": {}
        });

        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert!(result["content"].is_array());
        assert_eq!(
            result["resultType"], "complete",
            "a synchronous answer is `complete`, never a task handle: {result}"
        );
        assert!(result.get("taskId").is_none(), "{result}");
    }

    /// Supersedes `test_tools_call_with_task_field_returns_create_task_result`.
    /// Same subject — the shape of the handle — on the trigger that replaced
    /// `params.task`, and on the 2026-07-28 field names.
    #[tokio::test]
    async fn a_promoted_call_returns_a_flat_task_handle() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();
        let params = json!({
            "name": "ssh_vuln_scan",
            "arguments": {"host": "nowhere"}
        });

        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        // FLAT and discriminated: `resultType: "task"` is the MUST that tells
        // a client this is a handle and not a `CallToolResult`.
        assert_eq!(result["resultType"], "task");
        assert!(result["taskId"].is_string());
        assert_eq!(result["status"], "working");
        assert!(result["createdAt"].is_string());
        assert!(result["ttlMs"].is_number());
        assert!(result["pollIntervalMs"].is_number());
        assert!(
            result.get("task").is_none(),
            "the enclosing `task` object is the 2025-11-25 shape: {result}"
        );
    }

    /// The MUST NOT, and the reason the promotion is a conjunction rather
    /// than a lookup: "A server MUST NOT return `CreateTaskResult` to a client
    /// that did not include the extension capability on its request, regardless
    /// of prior declarations."
    ///
    /// The two assertions are not redundant. `error.is_none()` alone would
    /// pass for a server that answered with a handle; `content.is_array()`
    /// alone would pass for one that answered with an isError envelope. What
    /// has to be true is that this client got the ordinary result it would
    /// have got before the extension existed.
    #[tokio::test]
    async fn a_long_running_tool_stays_synchronous_for_a_non_declaring_client() {
        let server = create_test_server();
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        // A session with NO envelope on this request: the non-declaring case.
        let session = SessionContext::new(tx);
        let params = json!({
            "name": "ssh_vuln_scan",
            "arguments": {"host": "nowhere"}
        });

        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert_eq!(
            result["resultType"], "complete",
            "a non-declaring client must never receive a task handle: {result}"
        );
        assert!(result.get("taskId").is_none(), "{result}");
        assert!(result["content"].is_array(), "{result}");
    }

    /// Every status transition (including non-existent → working at creation)
    /// emits a task notification, so a subscribed client can track the
    /// lifecycle without polling.
    ///
    /// The method is `notifications/tasks` — 2025-11-25 spelled it
    /// `notifications/tasks/status`.
    #[tokio::test]
    async fn a_promoted_call_emits_the_working_status_notification() {
        let server = create_test_server();
        let (session_ctx, mut rx) = session_declaring_tasks();
        let params = json!({
            "name": "ssh_vuln_scan",
            "arguments": {"host": "nowhere"}
        });

        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session_ctx))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let task_id = result["taskId"]
            .as_str()
            .expect("response should carry a flat taskId")
            .to_string();

        // The creation notification is emitted synchronously before the response
        // is built, so it MUST already be queued. Drain anything on the channel
        // and look for the working notification specifically — the spawned
        // worker may also race in a terminal-status notification.
        let mut found_working = false;
        while let Ok(Some(msg)) =
            tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
        {
            if let WriterMessage::Notification(n) = msg
                && n.method == "notifications/tasks"
            {
                let params = n.params.expect("a task notification carries params");
                if params["taskId"] == task_id.as_str() && params["status"] == "working" {
                    found_working = true;
                    break;
                }
            }
        }

        assert!(
            found_working,
            "expected `notifications/tasks` with status=\"working\" and taskId={task_id}"
        );
    }

    /// Supersedes `test_tools_call_async_unknown_tool`, which reached the task
    /// path with `params.task` on a name that never existed.
    ///
    /// That exact shape is now unreachable — the promotion list holds only
    /// registered names, and `long_running_tools_are_never_destructive`
    /// enforces it. The reachable form is the divergence between the two:
    /// a listed tool whose GROUP the operator disabled. The task path must
    /// then agree with the synchronous one — `-32602`, not a handle to a task
    /// that can never run, and not an isError envelope.
    #[tokio::test]
    async fn a_listed_tool_from_a_disabled_group_is_invalid_params_not_a_task() {
        let mut config = test_config();
        config
            .tool_groups
            .groups
            .insert("security_scan".to_string(), false);
        let (server, _audit_task) = McpServer::new(config);
        let (session, _rx) = session_declaring_tasks();

        let params = json!({
            "name": "ssh_vuln_scan",
            "arguments": {"host": "nowhere"}
        });

        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session))
            .await;

        let error = response
            .error
            .expect("a tool that is not registered must be a JSON-RPC error");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("ssh_vuln_scan"));
    }

    #[tokio::test]
    async fn test_tasks_get_returns_status() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();
        // Create a task the only way a client can now: call a listed tool
        // while declaring the extension.
        let call_params = json!({
            "name": "ssh_vuln_scan",
            "arguments": {"host": "nowhere"}
        });
        let call_response = server
            .handle_tools_call(Some(json!(1)), Some(call_params), None, Some(&session))
            .await;
        let task_id = call_response.result.unwrap()["taskId"]
            .as_str()
            .unwrap()
            .to_string();

        // Poll the task
        let get_params = json!({"taskId": task_id});
        // Small delay to let the worker potentially finish
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let response = server
            .handle_tasks_get(Some(json!(2)), Some(get_params))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert_eq!(result["taskId"], task_id);
        // Status could be working or completed at this point
        assert!(result["status"].is_string());
    }

    #[tokio::test]
    async fn test_tasks_get_nonexistent() {
        let server = create_test_server();
        let params = json!({"taskId": "nonexistent-id"});

        let response = server.handle_tasks_get(Some(json!(1)), Some(params)).await;

        assert!(response.error.is_some());
        assert_eq!(response.error.unwrap().code, -32602);
    }

    #[tokio::test]
    async fn test_tasks_cancel() {
        let server = create_test_server();
        let (task_id, _) = server.task_store.create_task().await.unwrap();

        let params = json!({"taskId": task_id});
        let response = server
            .handle_tasks_cancel(Some(json!(1)), Some(params))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        // EMPTY ack plus the discriminator, and nothing else: `CancelTaskResult
        // = Result`. The pre-3.0.0 handler echoed the whole `TaskInfo`, which
        // invited clients to read a status the spec calls eventually
        // consistent from the one response that cannot carry a fresh one.
        assert_eq!(result["resultType"], "complete");
        assert!(result.get("taskId").is_none(), "{result}");
        assert!(result.get("status").is_none(), "{result}");
        assert_eq!(
            result.as_object().map(serde_json::Map::len),
            Some(1),
            "the ack carries exactly one key: {result}"
        );

        // The intent still took effect where it belongs.
        assert_eq!(
            server.task_store.get_task(&task_id).await.unwrap().status,
            crate::ports::protocol::TaskStatus::Cancelled
        );
    }

    #[tokio::test]
    async fn test_tasks_cancel_nonexistent() {
        let server = create_test_server();
        let params = json!({"taskId": "no-such-task"});

        let response = server
            .handle_tasks_cancel(Some(json!(1)), Some(params))
            .await;

        // The only case that is still an error, now that a terminal task is
        // acknowledged. `assert_eq!` on the code: `is_some()` would keep
        // passing if every cancel started erroring again.
        let error = response.error.expect("an unknown taskId is an error");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("no-such-task"), "{}", error.message);
    }

    #[tokio::test]
    async fn test_tools_list_non_numeric_cursor_returns_invalid_params() {
        let server = create_test_server();
        let params = json!({ "cursor": "not-a-number" });

        let response = server
            .handle_tools_list(Some(json!(1)), Some(&params))
            .await;

        let error = response
            .error
            .expect("a non-numeric tools/list cursor must be a JSON-RPC error");
        assert_eq!(error.code, -32602);
        assert!(
            error.message.contains("not-a-number"),
            "error must name the offending cursor, got: {}",
            error.message
        );
    }

    #[tokio::test]
    async fn tasks_get_polls_until_terminal() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();
        let params = json!({
            "name": "ssh_vuln_scan",
            "arguments": {"host": "nowhere"}
        });

        let call_response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session))
            .await;
        // FLAT: taskId at the root of `result`, no nested `task` object.
        let task_id = call_response.result.unwrap()["taskId"]
            .as_str()
            .unwrap()
            .to_string();

        // Each call answers immediately; the CLIENT loops, not the server.
        let mut terminal = json!(null);
        for _ in 0..200 {
            let response = server
                .handle_tasks_get(Some(json!(2)), Some(json!({"taskId": task_id})))
                .await;
            assert!(response.error.is_none());
            let body = response.result.unwrap();
            // "complete" on EVERY turn, including while still `working`:
            // the discriminator names the shape, `status` names the
            // progress. Asserting it inside the loop is what makes the two
            // axes independently observable.
            assert_eq!(body["resultType"], "complete");
            assert_eq!(body["taskId"], task_id.as_str());
            if body["status"] != "working" {
                terminal = body;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        assert!(
            terminal["status"].is_string(),
            "worker never reached a terminal state within 2s"
        );
        assert_eq!(terminal["resultType"], "complete");
        // `related-task` is gone: it was emitted only by `tasks/result`.
        assert!(terminal.get("_meta").is_none());

        // The payload folded in from the deleted `tasks/result` — and the
        // correspondence the five `tasks/get` MUSTs demand: a completed task
        // carries `result`, a failed one carries `error`, and never both.
        //
        // The tool here cannot reach a real host, so today it lands on the
        // `failed` branch. Asserting the CORRESPONDENCE rather than one
        // outcome is what lets this test survive the `isError` inversion
        // (which moves this very call to `completed`) without being rewritten
        // — and still catch a payload that disagrees with its own status.
        match terminal["status"].as_str().unwrap() {
            "completed" => {
                assert!(terminal["result"]["content"].is_array(), "{terminal}");
                assert!(terminal.get("error").is_none(), "{terminal}");
            }
            "failed" => {
                assert!(!terminal["error"].is_null(), "{terminal}");
                assert!(terminal.get("result").is_none(), "{terminal}");
            }
            other => panic!("unexpected terminal status {other}: {terminal}"),
        }
    }

    /// Spec 5.13, the MUST that 2025-11-25 stated backwards: a tool that ran
    /// and returned an error is a COMPLETION carrying `isError: true`, never
    /// `status: "failed"`. `failed` is reserved for JSON-RPC faults.
    ///
    /// The decision rule is that `tasks/get` "returns exactly what the
    /// underlying request would have returned" — and the synchronous path
    /// answers this very input with an isError envelope, not an error. The
    /// tool here cannot reach its host, so the handler errors: the exact
    /// input that produced `failed` before this release.
    #[tokio::test]
    async fn a_tool_error_completes_the_task_and_never_fails_it() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();
        let params = json!({
            "name": "ssh_vuln_scan",
            "arguments": {"host": "nowhere"}
        });
        let call = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session))
            .await;
        let task_id = call.result.unwrap()["taskId"].as_str().unwrap().to_string();

        let mut body = json!(null);
        for _ in 0..200 {
            let response = server
                .handle_tasks_get(Some(json!(2)), Some(json!({"taskId": task_id})))
                .await;
            let snapshot = response.result.expect("tasks/get always answers");
            if snapshot["status"] != "working" {
                body = snapshot;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        assert_eq!(
            body["status"], "completed",
            "a tool error is a completion, not a failure: {body}"
        );
        // Value AND placement. The error details belong in `result`, where a
        // client reads a `CallToolResult`; `error` is reserved for a JSON-RPC
        // error object, and a task carrying both would satisfy a test written
        // without the negation.
        assert_eq!(body["result"]["isError"], true, "{body}");
        assert!(body["result"]["content"].is_array(), "{body}");
        assert!(body.get("error").is_none(), "{body}");
        // The human-readable half. An operator who filtered on
        // `status == "failed"` sees nothing now; this field is what is left
        // to read, so it must not claim success.
        assert_eq!(body["statusMessage"], "Task completed with a tool error.");
    }

    /// The terminal notification carries the PAYLOAD, not just the status:
    /// "The notification includes the full task object, allowing clients to
    /// access the complete task state and final results without polling the
    /// `tasks/get` method."
    ///
    /// Without the payload assertion this test would pass for a notification
    /// that merely says "done" — which is the version that saves a subscribed
    /// client nothing, since it would still have to poll for the result.
    #[tokio::test]
    async fn the_terminal_task_notification_carries_the_full_result() {
        let server = create_test_server();
        let (session, mut rx) = session_declaring_tasks();
        let params = json!({
            "name": "ssh_vuln_scan",
            "arguments": {"host": "nowhere"}
        });

        let response = server
            .handle_tools_call(Some(json!(1)), Some(params), None, Some(&session))
            .await;
        let task_id = response.result.unwrap()["taskId"]
            .as_str()
            .unwrap()
            .to_string();

        let mut terminal = None;
        while let Ok(Some(msg)) =
            tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await
        {
            if let WriterMessage::Notification(n) = msg {
                // MUST NOT, spec 5.14: progress is not supported on tasks at
                // all. This cannot fire today — none of the three promoted
                // tools calls `progress_reporter` — so it is a TRIPWIRE, not
                // proof. The guarantee itself is structural: the progress
                // token is not a parameter of `handle_tools_call_async`, and
                // `ToolContext::progress_reporter` returns `None` without one.
                // The tripwire is aimed at `ssh_runbook_execute`, which does
                // report progress and is a candidate to join the list once the
                // elicitation gate speaks MRTR.
                assert_ne!(
                    n.method, "notifications/progress",
                    "progress MUST NOT be sent for a task"
                );
                if n.method == "notifications/tasks" {
                    let params = n.params.expect("params");
                    if params["taskId"] == task_id.as_str() && params["status"] != "working" {
                        terminal = Some(params);
                        break;
                    }
                }
            }
        }

        let terminal = terminal.expect("no terminal `notifications/tasks` arrived");
        assert_eq!(terminal["status"], "completed", "{terminal}");
        assert_eq!(terminal["result"]["isError"], true, "{terminal}");
        assert!(terminal["result"]["content"].is_array(), "{terminal}");
        // Flat, and no result discriminator on a notification.
        assert_eq!(terminal["taskId"], task_id.as_str());
        assert!(terminal.get("resultType").is_none(), "{terminal}");
    }

    #[tokio::test]
    async fn tasks_get_never_blocks_on_a_working_task() {
        // MCP 2026-07-28: `tasks/get` is a point-in-time snapshot and never
        // blocks. The pre-3.0.0 `tasks/result` parked here until the task
        // went terminal, which is the G-1 freeze (issue #131). The timeout
        // is the executable half of that guarantee — the `include_str!`
        // guard in `task_store.rs` only pins a NAME.
        let server = create_test_server();
        let (task_id, _) = server.task_store.create_task().await.unwrap();

        let response = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            server.handle_tasks_get(Some(json!(1)), Some(json!({"taskId": task_id}))),
        )
        .await
        .expect("tasks/get must not block on a working task");

        assert!(response.error.is_none());
        let body = response.result.unwrap();
        // The pair that proves the two axes are distinct: the discriminator
        // says "complete" (this IS the standard result shape) while the task
        // status says "working". Conflating them was the pre-3.0.0 error
        // that invented a `ResultType::Working`.
        assert_eq!(body["resultType"], "complete");
        assert_eq!(body["status"], "working");
        assert_eq!(body["taskId"], task_id.as_str());
        // A non-terminal task carries neither payload field.
        assert!(body.get("result").is_none());
        assert!(body.get("error").is_none());
    }

    #[tokio::test]
    /// Supersedes `test_tasks_cancel_already_completed_returns_error`.
    ///
    /// This is the race the spec names: the work finished before the
    /// cancellation arrived. The client cannot have known — it is told it may
    /// delete its state the moment it sends the request — so the answer is an
    /// ack, not an error.
    ///
    /// The `tasks/get` assertion is the half that matters: acknowledging must
    /// not mean overwriting. A completed task that reports `cancelled`
    /// afterwards would tell an operator the work never ran.
    async fn tasks_cancel_on_a_completed_task_is_acknowledged_not_refused() {
        let server = create_test_server();
        let (task_id, _) = server.task_store.create_task().await.unwrap();
        server
            .task_store
            .complete_task(
                &task_id,
                json!({"content": [{"type": "text", "text": "done"}]}),
            )
            .await;

        let response = server
            .handle_tasks_cancel(Some(json!(1)), Some(json!({"taskId": task_id})))
            .await;

        assert!(response.error.is_none(), "{:?}", response.error);
        assert_eq!(response.result.unwrap()["resultType"], "complete");

        let snapshot = server
            .handle_tasks_get(Some(json!(2)), Some(json!({"taskId": task_id})))
            .await
            .result
            .expect("the task is still readable");
        assert_eq!(
            snapshot["status"], "completed",
            "a late cancellation must not rewrite a finished task: {snapshot}"
        );
        assert!(snapshot["result"]["content"].is_array(), "{snapshot}");
    }

    #[tokio::test]
    /// Supersedes `test_tasks_cancel_already_cancelled_returns_error`. A
    /// client that deleted its state and re-sent cannot be punished for it.
    async fn tasks_cancel_is_idempotent() {
        let server = create_test_server();
        let (task_id, _) = server.task_store.create_task().await.unwrap();
        server.task_store.cancel_task(&task_id).await.unwrap();

        let response = server
            .handle_tasks_cancel(Some(json!(1)), Some(json!({"taskId": task_id})))
            .await;

        assert!(response.error.is_none(), "{:?}", response.error);
        assert_eq!(response.result.unwrap()["resultType"], "complete");
        assert_eq!(
            server.task_store.get_task(&task_id).await.unwrap().status,
            crate::ports::protocol::TaskStatus::Cancelled
        );
    }

    #[tokio::test]
    async fn test_tasks_get_on_completed_task() {
        let server = create_test_server();
        let (task_id, _) = server.task_store.create_task().await.unwrap();
        server
            .task_store
            .complete_task(
                &task_id,
                json!({"content": [{"type": "text", "text": "ok"}]}),
            )
            .await;

        let params = json!({"taskId": task_id});
        let response = server.handle_tasks_get(Some(json!(1)), Some(params)).await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert_eq!(result["status"], "completed");
        assert_eq!(result["taskId"], task_id);
    }

    /// Supersedes `test_tasks_result_on_cancelled_task`.
    ///
    /// The G-23 / D-F3 audit guards it carried protected `tasks/result`'s
    /// "terminal state without a stored result" error path — its wire-spelled
    /// status text and its machine-readable `data`. That path is unreachable
    /// in 3.0.0: it belonged to a method that no longer exists. The guard is
    /// not reverted, it is rendered moot — `tasks/get` never had to synthesize
    /// a result for a cancelled task. It returns the snapshot, with
    /// `status: "cancelled"` and no `result` key, which is exactly
    /// `CancelledTask` (`extends Task`, no `result` field).
    #[tokio::test]
    async fn tasks_get_on_cancelled_carries_no_result() {
        let server = create_test_server();
        let (task_id, _) = server.task_store.create_task().await.unwrap();
        server.task_store.cancel_task(&task_id).await.unwrap();

        let response = server
            .handle_tasks_get(Some(json!(1)), Some(json!({"taskId": task_id})))
            .await;

        // A cancelled task is reported, not errored on.
        assert!(response.error.is_none());
        let body = response.result.expect("cancelled task is still readable");
        assert_eq!(body["resultType"], "complete");
        // The wire spelling, lowercase double-l — never Rust's `Cancelled`.
        assert_eq!(body["status"], "cancelled");
        assert_eq!(body["taskId"], task_id.as_str());
        // The half that carries the guarantee: no invented payload.
        assert!(
            body.get("result").is_none(),
            "CancelledTask has no `result` field"
        );
        assert!(body.get("error").is_none());
    }

    #[tokio::test]
    async fn tasks_get_unknown_id_still_says_not_found() {
        let server = create_test_server();
        let response = server
            .handle_tasks_get(Some(json!(1)), Some(json!({"taskId": "no-such-task"})))
            .await;

        let error = response.error.expect("unknown task is an error");
        assert_eq!(error.code, -32602);
        assert!(
            error.message.contains("Task not found"),
            "got: {}",
            error.message
        );
    }

    /// G-9 (audit 2026-08-19): a task-augmented `tools/call` must be
    /// governed by `limits.max_concurrent_commands` like any other command.
    /// The enclosing request drops its permit as soon as it returns the
    /// `CreateTaskResult`, so the worker has to take its own — otherwise the
    /// real ceiling is `max_tasks` (50), and 50 concurrent SSH connections
    /// walk straight into sshd's `MaxStartups` 10:30:100.
    #[tokio::test]
    async fn task_augmented_call_waits_for_a_concurrency_permit() {
        let server = create_test_server();
        let available = server.concurrent_limit.available_permits();
        assert_eq!(available, 5, "fixture must keep the default limit");

        // Hold every permit: no command may run.
        let permits = Arc::clone(&server.concurrent_limit)
            .acquire_many_owned(u32::try_from(available).unwrap())
            .await
            .unwrap();

        let (session, _rx) = session_declaring_tasks();
        let params = json!({
            "name": "ssh_vuln_scan",
            "arguments": {"host": "nowhere"}
        });
        // If the permit were acquired BEFORE the `tokio::spawn` (i.e. still
        // in the dispatch path, the exact regression this test guards
        // against), this call would block forever on `acquire_owned()`
        // while we hold every permit above — `handle_tools_call` awaits
        // `handle_tools_call_async` directly (see call site around
        // `handle_tools_call`), it is never spawned itself. Wrap it in a
        // timeout so that misplacement fails as a readable assertion
        // instead of hanging the test (and CI) forever.
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.handle_tools_call(Some(json!(1)), Some(params), None, Some(&session)),
        )
        .await
        .expect(
            "handle_tools_call never returned — the concurrency permit is \
             likely being acquired before tokio::spawn (in the dispatch \
             path) instead of inside the spawned worker, so the enclosing \
             request itself blocked on the permits this test is holding",
        );
        let task_id = response.result.unwrap()["taskId"]
            .as_str()
            .unwrap()
            .to_string();

        // The worker must be parked on the semaphore, not running.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let info = server.task_store.get_task(&task_id).await.unwrap();
        assert_eq!(
            info.status,
            crate::ports::protocol::TaskStatus::Working,
            "task worker ran while every concurrency permit was held"
        );

        // Release the permits: the worker must then run to a terminal state.
        drop(permits);
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let info = server.task_store.get_task(&task_id).await.unwrap();
            if info.status != crate::ports::protocol::TaskStatus::Working {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "task never ran after the permits were released"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        // The worker's own permit must be released once it reaches a
        // terminal state — otherwise "the worker holds it for the whole
        // TTL" would pass this test silently.
        assert_eq!(
            server.concurrent_limit.available_permits(),
            5,
            "worker did not release its concurrency permit on completion"
        );
    }

    #[tokio::test]
    async fn tasks_get_on_completed_inlines_the_result() {
        let server = create_test_server();
        let (task_id, _) = server.task_store.create_task().await.unwrap();
        server
            .task_store
            .complete_task(
                &task_id,
                json!({"content": [{"type": "text", "text": "result data"}]}),
            )
            .await;

        let response = server
            .handle_tasks_get(Some(json!(1)), Some(json!({"taskId": task_id})))
            .await;

        assert!(response.error.is_none());
        let body = response.result.unwrap();
        assert_eq!(body["resultType"], "complete");
        assert_eq!(body["status"], "completed");
        // Named key AND shape. `assert!(response.error.is_none())` alone
        // survives both deleting the line that populates `result` and
        // renaming the key; these two assertions survive neither.
        assert!(body["result"]["content"].is_array());
        assert_eq!(body["result"]["content"][0]["text"], "result data");
        // The completed task carries no `error` — the two payload fields are
        // mutually exclusive, and a lazy implementation setting both would
        // pass a test written without this negation.
        assert!(body.get("error").is_none());
    }

    #[tokio::test]
    async fn test_tasks_get_missing_params() {
        let server = create_test_server();

        let response = server.handle_tasks_get(Some(json!(1)), None).await;

        assert!(response.error.is_some());
        assert_eq!(response.error.unwrap().code, -32602);
    }

    #[tokio::test]
    async fn test_tasks_cancel_missing_params() {
        let server = create_test_server();

        let response = server.handle_tasks_cancel(Some(json!(1)), None).await;

        assert!(response.error.is_some());
        assert_eq!(response.error.unwrap().code, -32602);
    }

    /// Replaces `test_handle_request_tasks_result_dispatch`, which asserted
    /// the exact opposite (`assert_ne!(code, -32601)`).
    ///
    /// `assert_eq!` on the code, not `error.is_some()`: an `is_some()` test
    /// stays green if the method still exists and merely fails for some
    /// other reason — here, "Task not found" for the nonexistent id — which
    /// is precisely the failure mode this test has to catch.
    #[tokio::test]
    async fn tasks_result_is_no_longer_a_method() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tasks/result".to_string(),
            params: Some(params_declaring_nothing(json!({"taskId": "nonexistent"}))),
        };

        let response = server.handle_request(request).await;

        assert_eq!(
            response.error.expect("tasks/result must not dispatch").code,
            -32601,
            "MCP 2026-07-28 has no tasks/result method"
        );
    }

    /// The POSITIVE half of the capability gate: with the extension declared
    /// on the request, `tasks/get` reaches its handler and answers on the
    /// merits — here `-32602` for an id that does not exist.
    ///
    /// Without this, a gate that refused EVERY request would satisfy all
    /// three refusal tests below and look perfectly conformant.
    #[tokio::test]
    async fn test_handle_request_tasks_get_dispatch() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tasks/get".to_string(),
            params: Some(params_declaring_tasks(json!({"taskId": "nonexistent"}))),
        };

        let response = server
            .handle_request_with_cancel(request, None, Some(&session))
            .await
            .expect("only subscriptions/listen answers nothing");

        let error = response.error.expect("unknown task is an error");
        assert_eq!(
            error.code, -32602,
            "a declaring client must be answered on the merits, not gated: {error:?}"
        );
    }

    /// Replaces `test_handle_request_tasks_list_dispatch`, which asserted the
    /// exact opposite (a successful empty listing).
    ///
    /// `assert_eq!` on the code rather than `error.is_some()`: `tasks/list`
    /// required no params, so a surviving handler answers SUCCESSFULLY here.
    /// A test written as `is_some()` would fail for the right reason today
    /// and pass for the wrong one the moment anyone restored the arm.
    #[tokio::test]
    async fn tasks_list_is_no_longer_a_method() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tasks/list".to_string(),
            params: Some(params_declaring_nothing(json!({}))),
        };

        let response = server.handle_request(request).await;

        assert_eq!(
            response.error.expect("tasks/list must not dispatch").code,
            -32601,
            "MCP 2026-07-28 removed tasks/list deliberately"
        );
    }

    /// Same positive half for `tasks/cancel`.
    ///
    /// The old body asserted `assert_ne!(code, -32601)`, which kept passing
    /// once the gate landed — `-32021` is not `-32601` either, so it was green
    /// while proving nothing about dispatch. `assert_eq!` on the code it
    /// should actually receive is what makes it a test again.
    #[tokio::test]
    async fn test_handle_request_tasks_cancel_dispatch() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tasks/cancel".to_string(),
            params: Some(params_declaring_tasks(json!({"taskId": "nonexistent"}))),
        };

        let response = server
            .handle_request_with_cancel(request, None, Some(&session))
            .await
            .expect("only subscriptions/listen answers nothing");

        let error = response.error.expect("unknown task is an error");
        assert_eq!(error.code, -32602, "{error:?}");
    }

    /// The NEGATIVE half, on all three gated methods at once.
    ///
    /// `data.requiredCapabilities` is asserted LITERALLY, not merely present:
    /// its whole purpose is to tell a client what to declare in order to
    /// retry, so an invented shape would be as useless as an absent one while
    /// passing any presence check.
    #[tokio::test]
    async fn the_three_task_methods_reject_a_non_declaring_client_with_32021() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();
        // A real task, so the refusal cannot be mistaken for "not found".
        let (task_id, _) = server.task_store.create_task().await.unwrap();

        for method in ["tasks/get", "tasks/update", "tasks/cancel"] {
            let request = JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: method.to_string(),
                // No `_meta`: this request declares nothing, whatever any
                // earlier request or handshake may have said.
                params: Some(params_declaring_nothing(json!({ "taskId": task_id }))),
            };

            let response = server
                .handle_request_with_cancel(request, None, Some(&session))
                .await
                .expect("only subscriptions/listen answers nothing");

            let error = response
                .error
                .unwrap_or_else(|| panic!("{method} must be refused for a non-declaring client"));
            assert_eq!(error.code, -32021, "{method}: {error:?}");

            let data = error
                .data
                .unwrap_or_else(|| panic!("{method}: -32021 must carry requiredCapabilities"));
            assert_eq!(
                data,
                json!({
                    "requiredCapabilities": {
                        "extensions": { "io.modelcontextprotocol/tasks": {} }
                    }
                }),
                "{method}: the payload must name what to declare, exactly"
            );
        }

        // And the task is untouched: a refused request must not have run.
        assert_eq!(
            server.task_store.get_task(&task_id).await.unwrap().status,
            crate::ports::protocol::TaskStatus::Working
        );
    }

    /// A deleted method stays deleted for everyone. This is why the gate lists
    /// three method NAMES instead of matching the `tasks/` prefix: a prefix
    /// gate would answer `-32021` here, telling a client to declare a
    /// capability that would not bring `tasks/list` back.
    #[tokio::test]
    async fn a_deleted_task_method_is_32601_not_32021_for_a_non_declaring_client() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();

        for method in ["tasks/list", "tasks/result"] {
            let request = JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: method.to_string(),
                params: Some(params_declaring_nothing(json!({"taskId": "whatever"}))),
            };

            let response = server
                .handle_request_with_cancel(request, None, Some(&session))
                .await
                .expect("only subscriptions/listen answers nothing");

            assert_eq!(
                response.error.expect("deleted method").code,
                -32601,
                "{method} does not exist; the answer must say so, not blame a capability"
            );
        }
    }

    /// `tasks/update` acks with the discriminator and nothing else, and its
    /// `inputResponses` are ignored rather than rejected — this server never
    /// issues an `inputRequest`, so no key a client sends can be outstanding.
    #[tokio::test]
    async fn tasks_update_acknowledges_and_ignores_input_responses() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();
        let (task_id, _) = server.task_store.create_task().await.unwrap();

        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tasks/update".to_string(),
            params: Some(params_declaring_tasks(json!({
                "taskId": task_id,
                "inputResponses": {
                    "never-issued": { "action": "accept", "content": { "input": "Luca" } }
                }
            }))),
        };

        let response = server
            .handle_request_with_cancel(request, None, Some(&session))
            .await
            .expect("only subscriptions/listen answers nothing");

        assert!(response.error.is_none(), "{:?}", response.error);
        let result = response.result.expect("an ack");
        assert_eq!(result["resultType"], "complete");
        // An empty acknowledgement carries no PAYLOAD. `resultType` and
        // `_meta` are not payload: the published result schema puts both on
        // every result shape, and `_meta` is where server identity is stamped.
        // Naming the allowed keys rather than counting them, because a count
        // has to be edited every time the envelope grows and says nothing
        // about which key appeared.
        let mut keys: Vec<&str> = result
            .as_object()
            .expect("an object result")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["_meta", "resultType"],
            "UpdateTaskResult is an empty acknowledgement: {result}"
        );

        // A no-op is a no-op: the task must be exactly where it was.
        let info = server.task_store.get_task(&task_id).await.unwrap();
        assert_eq!(info.status, crate::ports::protocol::TaskStatus::Working);
    }

    /// An unknown id is still an error, so the no-op cannot silently absorb a
    /// typo'd or TTL-evicted task.
    #[tokio::test]
    async fn tasks_update_on_an_unknown_task_is_invalid_params() {
        let server = create_test_server();
        let (session, _rx) = session_declaring_tasks();

        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tasks/update".to_string(),
            params: Some(params_declaring_tasks(json!({
                "taskId": "no-such-task",
                "inputResponses": {}
            }))),
        };

        let response = server
            .handle_request_with_cancel(request, None, Some(&session))
            .await
            .expect("only subscriptions/listen answers nothing");

        let error = response.error.expect("unknown taskId is an error");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("no-such-task"), "{}", error.message);
    }

    // ============== Resources List/Read Tests ==============

    #[tokio::test]
    async fn test_resources_list_contains_expected_resources() {
        let server = create_test_server();
        let response = server.handle_resources_list(Some(json!(1))).await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let resources = result["resources"].as_array().unwrap();

        // With no hosts configured, history://recent and health://server are present
        let uris: Vec<&str> = resources
            .iter()
            .map(|r| r["uri"].as_str().unwrap())
            .collect();
        assert!(uris.contains(&"history://recent"));
        assert!(uris.contains(&"health://server"));
    }

    #[tokio::test]
    async fn test_resources_list_resources_have_required_fields() {
        let server = create_test_server();
        let response = server.handle_resources_list(Some(json!(1))).await;

        let result = response.result.unwrap();
        let resources = result["resources"].as_array().unwrap();

        for resource in resources {
            assert!(resource["uri"].is_string(), "Resource missing uri");
            assert!(resource["name"].is_string(), "Resource missing name");
        }
    }

    #[tokio::test]
    async fn test_resources_list_with_null_id() {
        let server = create_test_server();
        let response = server.handle_resources_list(None).await;

        assert!(response.error.is_none());
        // G-3: `"id": null` must be present, not omitted.
        let serialized = serde_json::to_value(&response).unwrap();
        assert!(serialized.as_object().unwrap().contains_key("id"));
        assert!(serialized["id"].is_null());
    }

    #[tokio::test]
    async fn test_resources_read_valid_history_uri() {
        let server = create_test_server();
        let params = json!({ "uri": "history://recent" });

        let response = server
            .handle_resources_read(Some(json!(1)), Some(params))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert!(result["contents"].is_array());
    }

    #[tokio::test]
    async fn test_resources_read_valid_health_uri() {
        let server = create_test_server();
        let params = json!({ "uri": "health://server" });

        let response = server
            .handle_resources_read(Some(json!(1)), Some(params))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert!(result["contents"].is_array());
        let contents = result["contents"].as_array().unwrap();
        assert_ne!(contents.first(), None);
    }

    /// G-7 (audit 2026-08-19): asking for a scheme the server does not serve
    /// is a caller mistake (-32602 Invalid params), not a server malfunction
    /// (-32603 Internal error). Real execution failures keep -32603.
    #[tokio::test]
    async fn test_resources_read_unsupported_scheme() {
        let server = create_test_server();
        let params = json!({ "uri": "ftp://server/file" });

        let response = server
            .handle_resources_read(Some(json!(1)), Some(params))
            .await;

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert!(error.message.contains("ftp"));
        assert_eq!(
            error.code, -32602,
            "an unroutable scheme is Invalid params, not Internal error"
        );
    }

    /// The malformed-URI path shares the same `McpInvalidRequest` variant and
    /// must also report -32602.
    #[tokio::test]
    async fn test_resources_read_malformed_uri_is_invalid_params() {
        let server = create_test_server();
        let params = json!({ "uri": "health://wrong-target" });

        let response = server
            .handle_resources_read(Some(json!(1)), Some(params))
            .await;

        let error = response.error.expect("health://wrong-target must fail");
        assert_eq!(error.code, -32602, "message was: {}", error.message);
    }

    /// Fix round 1 (audit 2026-08-19, task 33 follow-up): `UnknownHost` is a
    /// caller mistake exactly like a malformed URI, but was falling through
    /// to the catch-all `-32603` arm because it isn't `McpInvalidRequest`.
    #[tokio::test]
    async fn test_resources_read_unknown_host_is_invalid_params() {
        let server = create_test_server();
        let params = json!({ "uri": "file://nosuchhost/etc/passwd" });

        let response = server
            .handle_resources_read(Some(json!(1)), Some(params))
            .await;

        let error = response.error.expect("unknown host must fail");
        assert_eq!(error.code, -32602, "message was: {}", error.message);
        assert!(error.message.contains("nosuchhost"), "{}", error.message);
    }

    /// Fix round 1 (audit 2026-08-19, task 33 follow-up): a rate limit is
    /// NOT the caller's fault — the request was well-formed and should be
    /// retried — so it must stay `-32603`, not fall into the `-32602` arm
    /// the way it did when the resource handlers built it as
    /// `McpInvalidRequest`. Exhausts a 1-token-per-second bucket with two
    /// back-to-back calls; the second must be rejected by the limiter.
    #[tokio::test]
    async fn test_resources_read_rate_limit_is_internal_error() {
        let mut config = test_config();
        config.limits = LimitsConfig {
            rate_limit_per_second: 1,
            ..LimitsConfig::default()
        };
        // Permissive so the "cat" command clears command validation and the
        // handler actually reaches the rate-limit check on both calls,
        // rather than failing earlier every time on "not in whitelist".
        config.security = SecurityConfig {
            mode: crate::config::SecurityMode::Permissive,
            ..SecurityConfig::default()
        };
        config.hosts.insert(
            "prod".to_string(),
            crate::config::HostConfig {
                // An address literal, not a name. Nothing should reach this
                // host — the limiter refuses before the connection — but if
                // that ever regresses, a literal fails without a resolver and
                // the failure says so, instead of reading as a DNS problem.
                hostname: "127.0.0.1".to_string(),
                port: 1,
                user: "tester".to_string(),
                auth: crate::config::AuthConfig::Agent,
                description: None,
                host_key_verification: crate::config::HostKeyVerification::default(),
                proxy_jump: None,
                socks_proxy: None,
                sudo_password: None,
                tags: Vec::new(),
                os_type: crate::config::OsType::default(),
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
        let (server, _audit_task) = McpServer::new(config);

        let params = json!({ "uri": "file://prod/etc/hosts" });

        // Drain the bucket through the limiter itself, not through a call
        // that has to reach a host first.
        //
        // The version this replaces spent its first call resolving
        // `test.example.com`, and on a slow runner that took longer than the
        // one-token-per-second bucket took to refill — so the second call
        // passed the limiter and failed on DNS, which is what the Rust beta
        // job reported from 2026-09-05. Draining with more calls does not fix
        // it: an address literal still costs a connection timeout and three
        // retries, measured here at ~30 seconds per call, which is thirty
        // tokens of refill.
        //
        // `handle_resources_read` checks the limiter before it opens any
        // connection, so a single call against an already-empty bucket is
        // refused in microseconds. There is no wall clock between these two
        // statements to race.
        assert!(
            server.rate_limiter.check("prod").is_ok(),
            "the bucket must start with its one token, or this test proves nothing"
        );

        // The next call must hit the exhausted bucket.
        let response = server
            .handle_resources_read(Some(json!(2)), Some(params))
            .await;

        let error = response.error.expect("exhausted rate limit must fail");
        assert_eq!(
            error.code, -32603,
            "a rate limit is not a caller mistake, message was: {}",
            error.message
        );
        assert!(
            error.message.contains("Rate limit"),
            "expected a rate-limit message, got: {}",
            error.message
        );
    }

    #[tokio::test]
    async fn test_resources_read_invalid_params_structure() {
        let server = create_test_server();
        let params = json!([1, 2, 3]); // Array instead of object

        let response = server
            .handle_resources_read(Some(json!(1)), Some(params))
            .await;

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert_eq!(error.code, -32602);
    }

    // ============== Resource Templates Tests ==============

    #[test]
    fn test_resource_templates_list_empty_hosts() {
        let server = create_test_server();
        let response = server.handle_resource_templates_list(Some(json!(1)));

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let templates = result["resourceTemplates"].as_array().unwrap();
        // No hosts configured, so no templates
        assert_eq!(templates.first(), None);
    }

    #[test]
    fn test_resource_templates_list_with_null_id() {
        let server = create_test_server();
        let response = server.handle_resource_templates_list(None);

        assert!(response.error.is_none());
        // G-3: `"id": null` must be present, not omitted.
        let serialized = serde_json::to_value(&response).unwrap();
        assert!(serialized.as_object().unwrap().contains_key("id"));
        assert!(serialized["id"].is_null());
    }

    /// Build a server whose config has exactly one host, so the
    /// per-host resource templates are non-empty.
    fn create_test_server_with_host(alias: &str) -> McpServer {
        create_test_server_with_hosts(std::slice::from_ref(&alias.to_string()))
    }

    /// A server whose config carries exactly `aliases`, in any number.
    ///
    /// Separate from the single-host helper because the completion page cap is
    /// only observable above 100 hosts, and a per-alias literal would be a
    /// hundred and fifty copies of the same `HostConfig`.
    fn create_test_server_with_hosts(aliases: &[String]) -> McpServer {
        let mut config = test_config();
        for alias in aliases {
            config.hosts.insert(
                alias.clone(),
                crate::config::HostConfig {
                    hostname: "test.example.com".to_string(),
                    port: 22,
                    user: "tester".to_string(),
                    auth: crate::config::AuthConfig::Agent,
                    description: None,
                    host_key_verification: crate::config::HostKeyVerification::default(),
                    proxy_jump: None,
                    socks_proxy: None,
                    sudo_password: None,
                    tags: Vec::new(),
                    os_type: crate::config::OsType::default(),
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
        }
        let (server, _audit_task) = McpServer::new(config);
        server
    }

    /// G-7 (audit 2026-08-19): the only published template was
    /// `ssh://{host}/{path}`, and no handler answers the `ssh` scheme — every
    /// expansion of the advertised template failed. Templates must be derived
    /// from the handlers that actually exist.
    ///
    /// MINOR (fix round 1, audit 2026-08-19): the original version of this
    /// test only checked scheme membership and an expansion-variable
    /// substring — it never proved a published template actually
    /// *resolves*. It now also expands the `file://` template for a
    /// concrete path and routes it through the real `resources/read`
    /// handler, proving the URI is recognized and dispatched rather than
    /// rejected as unroutable — the exact failure the phantom `ssh://`
    /// template produced 100% of the time before G-7. Also switched the
    /// expected expansion variable from `{path}` to `{+path}`: `{path}` is
    /// RFC 6570 *simple* expansion, which percent-encodes `/`, so a
    /// conformant expander would turn a nested path into something
    /// `parse_file_uri`/`parse_log_uri` cannot route; `{+path}` (*reserved*
    /// expansion) passes `/` through unencoded.
    #[tokio::test]
    async fn test_published_resource_templates_all_have_a_handler() {
        let server = create_test_server_with_host("prod");
        let response = server.handle_resource_templates_list(Some(json!(1)));

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let templates = result["resourceTemplates"].as_array().unwrap();
        assert!(
            !templates.is_empty(),
            "one configured host must yield at least one template"
        );

        let schemes = server.resource_registry.schemes();
        for template in templates {
            let uri_template = template["uriTemplate"].as_str().unwrap();
            let scheme = uri_template.split("://").next().unwrap();
            assert!(
                schemes.contains(&scheme),
                "published template {uri_template} uses scheme '{scheme}' \
                 which no registered handler answers (registered: {schemes:?})"
            );
            assert_ne!(
                scheme, "ssh",
                "the phantom ssh:// template must not come back"
            );
            assert!(
                uri_template.contains("{+path}"),
                "a template must use RFC 6570 reserved expansion so a \
                 nested path round-trips: {uri_template}"
            );
        }

        let published: Vec<&str> = templates
            .iter()
            .map(|t| t["uriTemplate"].as_str().unwrap())
            .collect();
        assert!(
            published.contains(&"file://prod/{+path}"),
            "the file handler is template-based and must be published, got {published:?}"
        );
        assert!(
            published.contains(&"log://prod/{+path}"),
            "the log handler is template-based and must be published, got {published:?}"
        );

        // Prove the published `file://` template actually resolves: expand
        // it for a concrete path and route it through the real
        // `resources/read` handler. There is no real SSH backend in this
        // test, so the call still fails -- but it must fail for a
        // DIFFERENT reason than the phantom `ssh://` template did
        // (`-32602`, "unroutable scheme"). Any other failure proves the URI
        // was recognized and dispatched to the file handler, which is what
        // "the template resolves" means.
        let read_response = server
            .handle_resources_read(
                Some(json!(2)),
                Some(json!({ "uri": "file://prod/etc/hosts" })),
            )
            .await;
        let error = read_response
            .error
            .expect("no real SSH backend in this test, so the read itself must fail");
        assert_ne!(
            error.code, -32602,
            "a -32602 here would mean the URI was rejected as unroutable, \
             exactly like the old phantom ssh:// template -- got: {}",
            error.message
        );
    }

    // ====== Legacy resources/subscribe retirement (2026-07-28) ======

    /// MCP 2026-07-28 on `subscriptions/listen`: "It replaces the former
    /// `resources/subscribe` RPC and the HTTP GET endpoint." The pair must
    /// be GONE from the dispatch table, not merely stubbed — 2.2.0 kept two
    /// handlers answering `-32601` from live routing arms, which is a
    /// different thing from a method the server does not know.
    ///
    /// The `-32601` half is an ABSENCE assertion, and an absence is
    /// satisfied by a server that deleted subscriptions outright exactly as
    /// well as by one that migrated them. The rest of this test is its
    /// positive twin: the replacement really does register and acknowledge.
    #[tokio::test]
    async fn test_legacy_resource_subscribe_pair_is_gone() {
        let server = create_test_server();
        for method in ["resources/subscribe", "resources/unsubscribe"] {
            let request = JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: method.to_string(),
                params: Some(params_declaring_nothing(
                    json!({ "uri": "history://recent" }),
                )),
            };
            let error = server
                .handle_request(request)
                .await
                .error
                .unwrap_or_else(|| panic!("{method} must no longer be routed"));
            assert_eq!(
                error.code, -32601,
                "{method} folded into subscriptions/listen"
            );
            assert!(
                error.message.contains(method),
                "the unknown-method refusal names the method: {}",
                error.message
            );
        }

        // Positive twin: the URI those two methods used to carry now
        // reaches the registry through the replacement.
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        let outcome = server
            .handle_subscriptions_listen(
                Some(json!(7)),
                Some(json!({
                    "notifications": { "resourceSubscriptions": ["history://recent"] }
                })),
                Some(&session_ctx),
            )
            .await;
        assert!(
            matches!(outcome, ListenOutcome::Streaming { .. }),
            "subscriptions/listen must be a live replacement, not another hole"
        );
        match rx.try_recv().expect("acknowledgement notification") {
            WriterMessage::Notification(n) => {
                assert_eq!(n.method, "notifications/subscriptions/acknowledged");
            }
            WriterMessage::Response(_) => panic!("expected a Notification"),
        }
        assert_eq!(
            server.subscriptions.subscribed_resource_uris(),
            vec!["history://recent".to_string()],
            "the subscription the retired RPC used to create now lives here"
        );
    }

    // ============== subscriptions/listen Tests (2026-07-28) ==============

    #[tokio::test]
    async fn test_subscriptions_listen_registers_and_acknowledges() {
        let server = create_test_server();
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        let params = json!({
            "notifications": {
                "toolsListChanged": true,
                "resourceSubscriptions": ["history://recent", "ssh://prod/etc/passwd"]
            }
        });

        let outcome = server
            .handle_subscriptions_listen(Some(json!(1)), Some(params), Some(&session_ctx))
            .await;

        // MCP 2026-07-28: there is NO immediate result. The request id
        // stays open until graceful teardown, and the subscription id is
        // the request id itself — never a server-minted counter.
        let sub_id = match outcome {
            ListenOutcome::Streaming { subscription_id } => subscription_id,
            ListenOutcome::Rejected(r) => {
                panic!("listen must register, got rejection: {:?}", r.error)
            }
        };
        assert_eq!(
            sub_id,
            json!(1),
            "the subscription id MUST be the JSON-RPC id of the listen request"
        );
        assert_eq!(server.subscriptions.len(), 1);

        // The ack is a NOTIFICATION on the session channel, and echoes
        // only the URIs this server can actually serve (no ssh:// handler
        // exists, so that URI must be dropped from the echo).
        match rx.try_recv().expect("ack notification must be sent") {
            WriterMessage::Notification(n) => {
                assert_eq!(n.method, "notifications/subscriptions/acknowledged");
                let params = n.params.expect("params present");
                assert_eq!(
                    params["_meta"][crate::mcp::protocol::META_SUBSCRIPTION_ID],
                    sub_id,
                    "the ack must correlate on the request id"
                );
                assert_eq!(params["notifications"]["toolsListChanged"], json!(true));
                assert_eq!(
                    params["notifications"]["resourceSubscriptions"],
                    json!(["history://recent"])
                );
            }
            WriterMessage::Response(_) => panic!("expected a Notification"),
        }
    }

    /// `RequestId = string | number`. A string id must survive verbatim:
    /// the old implementation minted its own `u64`, which could not have
    /// represented this id at all, and no test caught it because the suite
    /// only asserted "subscriptionId is *a* number".
    #[tokio::test]
    async fn test_subscription_id_is_the_request_id_even_when_a_string() {
        let server = create_test_server();
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);

        let outcome = server
            .handle_subscriptions_listen(
                Some(json!("listen-7f3a")),
                Some(json!({ "notifications": { "toolsListChanged": true } })),
                Some(&session_ctx),
            )
            .await;

        let ListenOutcome::Streaming { subscription_id } = outcome else {
            panic!("listen must register");
        };
        assert_eq!(subscription_id, json!("listen-7f3a"));

        match rx.try_recv().expect("ack notification") {
            WriterMessage::Notification(n) => {
                let params = n.params.expect("params present");
                assert_eq!(
                    params["_meta"][crate::mcp::protocol::META_SUBSCRIPTION_ID],
                    json!("listen-7f3a")
                );
            }
            WriterMessage::Response(_) => panic!("expected a Notification"),
        }
    }

    /// Two concurrent subscriptions keep their own request ids — proof the
    /// registry stores what it was given rather than a counter of its own.
    #[tokio::test]
    async fn test_concurrent_listens_keep_their_own_request_ids() {
        let server = create_test_server();
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(16);
        let session_ctx = SessionContext::new(tx);

        for id in [json!(41), json!("second")] {
            let outcome = server
                .handle_subscriptions_listen(
                    Some(id.clone()),
                    Some(json!({ "notifications": { "toolsListChanged": true } })),
                    Some(&session_ctx),
                )
                .await;
            let ListenOutcome::Streaming { subscription_id } = outcome else {
                panic!("listen must register");
            };
            assert_eq!(subscription_id, id);
            let _ack = rx.try_recv().expect("ack notification");
        }

        assert_eq!(server.subscriptions.len(), 2);
        assert_eq!(
            server
                .subscriptions
                .publish_topic(NotificationTopic::ToolsListChanged),
            2
        );

        let mut seen = Vec::new();
        while let Ok(WriterMessage::Notification(n)) = rx.try_recv() {
            let params = n.params.expect("params present");
            seen.push(params["_meta"][crate::mcp::protocol::META_SUBSCRIPTION_ID].clone());
        }
        assert!(seen.contains(&json!(41)), "numeric id must be delivered");
        assert!(
            seen.contains(&json!("second")),
            "string id must be delivered"
        );
    }

    /// The subscription id IS the request id, so a listen carrying no id
    /// has nothing to correlate on and must be refused rather than
    /// silently given a fabricated one.
    #[tokio::test]
    async fn test_subscriptions_listen_without_an_id_is_refused() {
        let server = create_test_server();
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);

        let outcome = server
            .handle_subscriptions_listen(
                None,
                Some(json!({ "notifications": { "toolsListChanged": true } })),
                Some(&session_ctx),
            )
            .await;

        let ListenOutcome::Rejected(response) = outcome else {
            panic!("an id-less listen must be rejected");
        };
        assert_eq!(response.error.expect("error").code, -32600);
        assert!(server.subscriptions.is_empty());
    }

    #[tokio::test]
    async fn test_subscriptions_listen_requires_notifications_member() {
        let server = create_test_server();
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);

        let outcome = server
            .handle_subscriptions_listen(Some(json!(1)), Some(json!({})), Some(&session_ctx))
            .await;

        let ListenOutcome::Rejected(response) = outcome else {
            panic!("malformed params must be rejected, not registered");
        };
        assert_eq!(response.error.expect("error").code, -32602);
        assert!(server.subscriptions.is_empty());
    }

    #[tokio::test]
    async fn test_subscriptions_listen_without_session_is_refused() {
        let server = create_test_server();
        let outcome = server
            .handle_subscriptions_listen(
                Some(json!(1)),
                Some(json!({ "notifications": { "toolsListChanged": true } })),
                None,
            )
            .await;
        let ListenOutcome::Rejected(response) = outcome else {
            panic!("a session-less listen must be rejected");
        };
        assert_eq!(response.error.expect("error").code, -32600);
        assert!(server.subscriptions.is_empty());
    }

    #[tokio::test]
    async fn test_subscriptions_listen_is_routed_by_method_name() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "subscriptions/listen".to_string(),
            params: Some(params_declaring_nothing(
                json!({ "notifications": { "toolsListChanged": true } }),
            )),
        };

        // The session-less public entry point refuses it — but with
        // -32600, proving the method is routed rather than unknown.
        let error = server
            .handle_request(request)
            .await
            .error
            .expect("session-less listen is refused");
        assert_eq!(error.code, -32600, "method must be routed, not unknown");
    }

    // ============== resources/updated Watch Tests ==============

    #[test]
    fn test_resource_update_tick_skips_history_when_unchanged() {
        let uris = vec![
            "history://recent".to_string(),
            "health://server".to_string(),
        ];
        assert_eq!(
            resource_update_tick(&uris, false),
            vec!["health://server".to_string()],
            "history:// is change-detected and must stay silent when idle"
        );
        assert_eq!(
            resource_update_tick(&uris, true),
            vec![
                "history://recent".to_string(),
                "health://server".to_string()
            ]
        );
    }

    #[test]
    fn test_resource_update_tick_with_no_subscriptions_is_empty() {
        assert_eq!(
            resource_update_tick(&[], true),
            [] as [std::string::String; 0]
        );
    }

    #[tokio::test]
    async fn test_resource_update_emits_only_to_subscribers_of_that_uri() {
        let server = create_test_server();
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        server
            .handle_subscriptions_listen(
                Some(json!(1)),
                Some(json!({
                    "notifications": { "resourceSubscriptions": ["history://recent"] }
                })),
                Some(&session_ctx),
            )
            .await;
        let _ack = rx.try_recv().expect("ack notification");

        let uris = server.subscriptions.subscribed_resource_uris();
        assert_eq!(uris, vec!["history://recent".to_string()]);

        // Idle bridge: the tick emits nothing at all.
        assert_eq!(
            resource_update_tick(&uris, false),
            [] as [std::string::String; 0]
        );
        assert!(rx.try_recv().is_err());

        // A recorded command bumps the revision, so the tick emits.
        server.history.record_success("host", "uptime", 0, 5);
        for uri in resource_update_tick(&uris, true) {
            server.subscriptions.publish_resource_updated(&uri);
        }
        match rx
            .try_recv()
            .expect("subscriber receives resources/updated")
        {
            WriterMessage::Notification(n) => {
                assert_eq!(n.method, "notifications/resources/updated");
                assert_eq!(n.params.expect("params")["uri"], "history://recent");
            }
            WriterMessage::Response(_) => panic!("expected a Notification"),
        }

        // A URI nobody subscribed to reaches nobody.
        assert_eq!(
            server
                .subscriptions
                .publish_resource_updated("health://server"),
            0
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_spawn_resource_update_watch_keeps_ticking() {
        let server = create_test_server();
        let handle = server.spawn_resource_update_watch();
        tokio::task::yield_now().await;
        assert!(
            !handle.is_finished(),
            "the watch loop exited immediately instead of ticking forever"
        );
        handle.abort();
    }

    /// `RESOURCE_WATCH_INTERVAL` is a published contract — the CHANGELOG
    /// and the `subscribe: true` capability both promise a 30 s poll for
    /// the remote-backed schemes — and nothing asserted it at `3f7c2fa`:
    /// changing the constant reddened nothing.
    #[test]
    fn test_resource_watch_interval_is_thirty_seconds() {
        assert_eq!(
            RESOURCE_WATCH_INTERVAL,
            std::time::Duration::from_secs(30),
            "the documented poll interval for remote-backed schemes"
        );
    }

    /// The tick-to-publish wiring, driven directly.
    ///
    /// `test_spawn_resource_update_watch_keeps_ticking` cannot cover it:
    /// it only asserts the task is alive after one `yield_now`, and the
    /// loop's first tick runs with zero subscriptions. Gutting
    /// `publish_resource_updated` inside the loop left the whole suite
    /// green at `3f7c2fa` (9112 passed / 0 failed). This is the test that
    /// reddens now.
    #[tokio::test]
    async fn test_watch_once_publishes_to_a_live_subscription() {
        let server = create_test_server();
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        server
            .handle_subscriptions_listen(
                Some(json!(1)),
                Some(json!({
                    "notifications": { "resourceSubscriptions": ["history://recent"] }
                })),
                Some(&session_ctx),
            )
            .await;
        // Drain the acknowledgement so anything after it can only be an
        // update produced by the tick.
        let _ack = rx.try_recv().expect("ack notification");

        let mut last_revision = server.history.revision();

        // Idle bridge: `history://` is change-detected, so a tick is silent.
        assert_eq!(
            watch_once(&server.subscriptions, &server.history, &mut last_revision),
            0,
            "an idle tick must publish nothing"
        );
        assert!(rx.try_recv().is_err());

        // A recorded command bumps the revision; the next tick publishes.
        server.history.record_success("host", "uptime", 0, 5);
        assert_eq!(
            watch_once(&server.subscriptions, &server.history, &mut last_revision),
            1,
            "the tick must reach the subscriber via publish_resource_updated"
        );
        match rx
            .try_recv()
            .expect("subscriber receives resources/updated")
        {
            WriterMessage::Notification(n) => {
                assert_eq!(n.method, "notifications/resources/updated");
                assert_eq!(n.params.expect("params")["uri"], "history://recent");
            }
            WriterMessage::Response(_) => panic!("expected a Notification"),
        }

        // The revision is consumed: with no new command the tick is silent
        // again, which is what keeps an idle bridge quiet.
        assert_eq!(
            watch_once(&server.subscriptions, &server.history, &mut last_revision),
            0,
            "last_revision must be advanced by the tick that published"
        );
        assert!(rx.try_recv().is_err());
    }

    /// The SPAWNED task really calls the wiring, not just `watch_once` in
    /// isolation. Paused time is what makes a 30 s interval observable:
    /// once every task is idle the runtime advances the clock to the next
    /// timer, so the second tick happens without 30 s of wall clock.
    #[tokio::test(start_paused = true)]
    async fn test_spawn_resource_update_watch_publishes_on_its_interval() {
        let server = create_test_server();
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        server
            .handle_subscriptions_listen(
                Some(json!(1)),
                Some(json!({
                    "notifications": { "resourceSubscriptions": ["history://recent"] }
                })),
                Some(&session_ctx),
            )
            .await;
        let _ack = rx.try_recv().expect("ack notification");

        let handle = server.spawn_resource_update_watch();

        // The interval's first tick fires immediately, against the revision
        // the task captured at spawn: nothing changed, so it is silent.
        tokio::task::yield_now().await;
        assert!(
            rx.try_recv().is_err(),
            "an idle bridge must not emit on the first tick"
        );

        // Now change history. The next tick must publish.
        server.history.record_success("host", "uptime", 0, 5);
        let msg = tokio::time::timeout(RESOURCE_WATCH_INTERVAL * 4, rx.recv())
            .await
            .expect("the watch loop must publish within a few intervals")
            .expect("the writer channel stays open");
        match msg {
            WriterMessage::Notification(n) => {
                assert_eq!(n.method, "notifications/resources/updated");
                assert_eq!(n.params.expect("params")["uri"], "history://recent");
            }
            WriterMessage::Response(_) => panic!("expected a Notification"),
        }
        handle.abort();
    }

    /// Shutdown in `serve()` aborts every handle in `cleanup_handles`
    /// (`for h in cleanup_handles { h.abort(); }`), so the watch loop is
    /// both STARTED and STOPPED only if it sits in that vec. Neither half
    /// was asserted at `3f7c2fa` — deleting the `push` left the suite
    /// green. A length assertion alone would be satisfied by any fifth
    /// task, so this drives a real notification out of the vec and then
    /// proves aborting it silences the bridge.
    ///
    /// Not every global task is in that vec, and the exception is
    /// deliberate: the audit writer is closed and JOINED after this abort
    /// loop, because aborting it would lose the event in its
    /// `spawn_blocking` and the rotation that follows it.
    ///
    /// Subscribes to `health://server` rather than `history://recent` on
    /// purpose: remote-backed schemes are published on EVERY tick, so this
    /// test does not depend on whether the spawned task happened to sample
    /// the history revision before or after a `record_success` call. The
    /// change-detection path has its own tests.
    #[tokio::test(start_paused = true)]
    async fn test_spawn_global_tasks_starts_and_stops_the_resource_watch() {
        let server = create_test_server();
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        server
            .handle_subscriptions_listen(
                Some(json!(1)),
                Some(json!({
                    "notifications": { "resourceSubscriptions": ["health://server"] }
                })),
                Some(&session_ctx),
            )
            .await;
        let _ack = rx.try_recv().expect("ack notification");
        assert_eq!(
            server.subscriptions.subscribed_resource_uris(),
            vec!["health://server".to_string()],
            "the scheme must survive the servable-scheme filter"
        );

        let handles = server.spawn_global_tasks();
        assert_eq!(
            handles.len(),
            5,
            "four cleanup loops plus the resource-update watch"
        );

        let msg = tokio::time::timeout(RESOURCE_WATCH_INTERVAL * 4, rx.recv())
            .await
            .expect("the watch loop must be one of the spawned handles")
            .expect("the writer channel stays open");
        match msg {
            WriterMessage::Notification(n) => {
                assert_eq!(n.method, "notifications/resources/updated");
                assert_eq!(n.params.expect("params")["uri"], "health://server");
            }
            WriterMessage::Response(_) => panic!("expected a Notification"),
        }

        // Exactly what `serve()` does to this vec on shutdown.
        for h in handles {
            h.abort();
        }
        while rx.try_recv().is_ok() {}
        assert!(
            tokio::time::timeout(RESOURCE_WATCH_INTERVAL * 4, rx.recv())
                .await
                .is_err(),
            "an aborted watch must stop publishing"
        );
    }

    /// The dispatch chokepoint must produce NO response for an accepted
    /// `subscriptions/listen` — this is the decision point, and `None` is
    /// what tells every transport to keep the request `id` open.
    #[tokio::test]
    async fn test_dispatch_yields_no_response_for_an_accepted_listen() {
        let server = create_test_server();
        let (tx, mut rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "subscriptions/listen".to_string(),
            params: Some(params_declaring_nothing(
                json!({ "notifications": { "toolsListChanged": true } }),
            )),
        };

        let response = server
            .handle_request_with_cancel(request, None, Some(&session_ctx))
            .await;

        assert!(
            response.is_none(),
            "an accepted listen must yield no response; a Some(..) here is an \
             immediate answer to a request that must stay open"
        );
        // The acknowledgement is a NOTIFICATION and still goes out.
        match rx.try_recv().expect("ack notification") {
            WriterMessage::Notification(n) => {
                assert_eq!(n.method, "notifications/subscriptions/acknowledged");
            }
            WriterMessage::Response(_) => panic!("expected a Notification, not a Response"),
        }
    }

    /// End-to-end over a real `serve_session`: not one byte of JSON-RPC
    /// *response* may be written back for an accepted `subscriptions/listen`.
    ///
    /// Driven through the in-memory transport rather than asserted on the
    /// handler's return value, because the guarantee is about what reaches
    /// the wire. A later `ping` is the sequencing device: once its response
    /// has come back, the session has demonstrably processed past the
    /// listen, so a missing listen response is a real absence, not a race.
    #[tokio::test]
    async fn test_accepted_listen_writes_no_response_to_the_transport() {
        let server = Arc::new(create_test_server());
        let (session, client_tx, mut server_rx) = in_memory_session();
        let serve = tokio::spawn(
            Arc::clone(&server).serve_session(session, tokio_util::sync::CancellationToken::new()),
        );

        client_tx
            .send(client_request(
                1,
                "subscriptions/listen",
                Some(params_declaring_nothing(
                    json!({ "notifications": { "toolsListChanged": true } }),
                )),
            ))
            .unwrap();
        // The sequencer carries the envelope too. Without it C3 would answer
        // it -32602 -- which sequences just as well, and would therefore mask
        // a later change in what this test is about.
        client_tx
            .send(client_request(
                2,
                "ping",
                Some(params_declaring_nothing(json!({}))),
            ))
            .unwrap();

        // Every read is bounded. An unbounded `recv().await` would hang
        // forever here rather than fail: `serve_session` keeps the reader
        // alive while `client_tx` lives, so "no more messages" never
        // arrives as a channel close.
        let mut saw_ack = false;
        let mut saw_ping_response = false;
        while !saw_ping_response {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(3), server_rx.recv())
                .await
                .expect("session went silent before answering the ping")
                .expect("session writer channel closed");
            match msg {
                WriterMessage::Response(r) => {
                    // Both representations: the raw JSON-RPC id is a
                    // number, but this codebase also carries a normalized
                    // `String` form of it (`rid_cleanup`), and a response
                    // leaking through either one is the same violation.
                    assert!(
                        r.id != Some(json!(1)) && r.id != Some(json!("1")),
                        "a response was written for the listen request; its id \
                         must stay open until graceful teardown"
                    );
                    if r.id == Some(json!(2)) {
                        saw_ping_response = true;
                    }
                }
                WriterMessage::Notification(n) => {
                    if n.method == "notifications/subscriptions/acknowledged" {
                        saw_ack = true;
                    }
                } // Server-initiated requests (elicitation, sampling) are
                  // unrelated to this assertion; skip rather than panic so an
                  // unrelated feature cannot fail this test spuriously.
            }
        }

        assert!(
            saw_ack,
            "the acknowledgement notification must still be sent"
        );
        assert_eq!(server.subscriptions.len(), 1, "the listen must be live");

        // `abort()`, never `drop(client_tx)` + `serve.await`. Session
        // teardown awaits the writer task, and that task only ends on a
        // send ERROR -- `drop(tx)` cannot close the channel because
        // `session_ctx.notification_tx` and the `mcp_logger` tx outlive
        // it. `ChannelWriter::send` is infallible, so the writer would
        // never exit and the await would hang. Same pattern as the G-1
        // harness above, and the reason is the pre-existing teardown
        // defect recorded in the task 35 commit.
        serve.abort();
    }

    /// Task 66, obligation 4: an accepted `subscriptions/listen` keeps its
    /// request `id` REGISTERED in `active_requests`.
    ///
    /// This is what makes the subscription cancellable — `handle_cancelled`
    /// looks the id up in that map, so unregistering it would sever the only
    /// route by which a client can close a stream it opened. The dispatch
    /// path gets this right by RETURNING EARLY past the `unregister` call,
    /// which is a fragile way to be correct: nothing about that `return`
    /// announces that the skipped line is the point.
    ///
    /// It went unpinned until now for a structural reason rather than
    /// neglect — `serve_session` built its `SessionContext` internally, so no
    /// test could name the map. `serve_session_with_context` is the seam.
    ///
    /// THE SECOND HALF IS NOT OPTIONAL. "id 1 is still registered" is
    /// satisfied by a server that never unregisters ANYTHING — which is a
    /// real regression (an unbounded map) that would leave this test green.
    /// So an ordinary request goes through the same session and must be GONE
    /// from the map once answered. Together they say the retention is
    /// specific to the listen, which is the actual obligation.
    #[tokio::test]
    async fn an_accepted_listen_keeps_its_id_registered_while_an_ordinary_one_does_not() {
        let server = Arc::new(create_test_server());
        let (session, client_tx, mut server_rx) = in_memory_session();

        let (tx, rx) = mpsc::channel::<WriterMessage>(100);
        let session_ctx = SessionContext::new(tx);
        // The map only — cloning the whole bundle would mint a
        // `notification_tx` clone and push teardown onto its 2s path.
        let active = session_ctx.active_requests.clone();

        let serve = tokio::spawn(Arc::clone(&server).serve_session_with_context(
            session,
            session_ctx,
            rx,
            tokio_util::sync::CancellationToken::new(),
        ));

        client_tx
            .send(client_request(
                1,
                "subscriptions/listen",
                Some(params_declaring_nothing(
                    json!({ "notifications": { "toolsListChanged": true } }),
                )),
            ))
            .unwrap();
        client_tx
            .send(client_request(
                2,
                "tools/list",
                Some(params_declaring_nothing(json!({}))),
            ))
            .unwrap();

        // Sequencing device: once id 2 has been ANSWERED, the session has
        // demonstrably processed past the listen AND finished the ordinary
        // request, so both assertions below read settled state rather than a
        // race. Bounded, because `serve_session` keeps the reader alive while
        // `client_tx` lives — "no more messages" never arrives as a close.
        let mut answered_two = false;
        while !answered_two {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(3), server_rx.recv())
                .await
                .expect("session went silent before answering tools/list")
                .expect("session writer channel closed");
            if let WriterMessage::Response(r) = msg
                && r.id == Some(json!(2))
            {
                answered_two = true;
            }
        }

        assert!(
            active.contains("1"),
            "the listen's id must stay registered: unregistering it is the \
             \"keep the id alive\" rule inverted, and it is what lets \
             notifications/cancelled close the subscription"
        );
        assert!(
            !active.contains("2"),
            "an ordinary request must be unregistered once answered, or \
             `active_requests` grows without bound and the assertion above \
             proves nothing about the listen specifically"
        );
        assert_eq!(active.len(), 1, "exactly the listen, and nothing else");

        serve.abort();
    }

    /// A subscription ended by a TRANSPORT DROP gets no response at all.
    ///
    /// Subscriptions lists three endings and gives them different answers.
    /// The server ending one "on its own initiative (for example, during
    /// shutdown)" SHOULD answer the original request with `{"resultType":
    /// "complete", "_meta": {"io.modelcontextprotocol/subscriptionId":
    /// <id>}}`. A transport close is the other case, and the spec is
    /// explicit: "an abrupt transport drop, which carries no response". The
    /// whole point of the completion result is that a client can tell the two
    /// apart and decide whether to reconnect, so emitting it on a drop
    /// destroys the only signal it carries.
    ///
    /// This server reaches session teardown ONLY by transport close —
    /// `reader.recv()` returning `None` — so today this is the only ending it
    /// has, and silence is correct. The test exists for the day that changes:
    /// graceful closure is a real gap, and the natural place to "fix" it is
    /// the `remove_for_tx` call in teardown, which is precisely the wrong
    /// place. This goes red if someone puts it there.
    ///
    /// THE PREMISE IS ESTABLISHED FIRST, and without that the test is empty.
    /// It waits for the acknowledgement, so the subscription is known to have
    /// been accepted and its id known to be held open, BEFORE closing the
    /// transport. An absence asserted over a subscription that never existed
    /// would pass against a server with the whole mechanism broken.
    #[tokio::test]
    async fn a_transport_drop_closes_a_subscription_without_a_response() {
        let server = Arc::new(create_test_server());
        let (session, client_tx, mut server_rx) = in_memory_session();
        let serve = tokio::spawn(
            Arc::clone(&server).serve_session(session, tokio_util::sync::CancellationToken::new()),
        );

        client_tx
            .send(client_request(
                1,
                "subscriptions/listen",
                Some(params_declaring_nothing(
                    json!({ "notifications": { "toolsListChanged": true } }),
                )),
            ))
            .unwrap();

        // Establish the premise: the listen was ACCEPTED.
        let mut saw_ack = false;
        while !saw_ack {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(3), server_rx.recv())
                .await
                .expect("no acknowledgement — the subscription was never accepted")
                .expect("session writer channel closed");
            if let WriterMessage::Notification(n) = msg
                && n.method == "notifications/subscriptions/acknowledged"
            {
                saw_ack = true;
            }
        }
        assert_eq!(server.subscriptions.len(), 1, "the listen must be live");

        // The drop: the client goes away, so `recv()` yields `None` and the
        // reader loop falls through to teardown.
        drop(client_tx);

        // Drain whatever teardown writes. Bounded by a timeout rather than by
        // channel close: the writer task outlives `drop(tx)` here (the
        // `mcp_logger` sender is still alive), so waiting for `None` would
        // hang instead of failing.
        let mut written = Vec::new();
        while let Ok(Some(msg)) =
            tokio::time::timeout(std::time::Duration::from_millis(500), server_rx.recv()).await
        {
            written.push(msg);
        }

        for msg in &written {
            if let WriterMessage::Response(r) = msg {
                assert!(
                    r.id != Some(json!(1)) && r.id != Some(json!("1")),
                    "a completion result was written for a subscription the CLIENT \
                     dropped; the spec reserves that response for a server-initiated \
                     close, and a client that reconnects on an unclean close would be \
                     told this one was clean"
                );
            }
        }

        serve.abort();
    }

    /// MCP 2026-07-28: a server MUST NOT deliver a notification type that
    /// no live subscription requested. Before this, `spawn_config_watcher`
    /// fanned `tools/list_changed` + `resources/list_changed` out to every
    /// live session regardless of what (if anything) it had subscribed to.
    #[tokio::test]
    async fn test_list_changed_reaches_only_subscribers() {
        let server = create_test_server();
        let (tx_sub, mut rx_sub) = mpsc::channel::<WriterMessage>(8);
        let (tx_silent, mut rx_silent) = mpsc::channel::<WriterMessage>(8);
        let session_sub = SessionContext::new(tx_sub);
        // A live session that never sent subscriptions/listen.
        let _session_silent = SessionContext::new(tx_silent);

        server
            .handle_subscriptions_listen(
                Some(json!(1)),
                Some(json!({ "notifications": { "toolsListChanged": true } })),
                Some(&session_sub),
            )
            .await;
        // Drain the acknowledgement so the next recv is the broadcast.
        let _ack = rx_sub.try_recv().expect("ack notification");

        assert_eq!(
            server
                .subscriptions
                .publish_topic(NotificationTopic::ToolsListChanged),
            1
        );

        match rx_sub.try_recv().expect("subscriber receives its topic") {
            WriterMessage::Notification(n) => {
                assert_eq!(n.method, "notifications/tools/list_changed");
            }
            WriterMessage::Response(_) => panic!("expected a Notification"),
        }
        assert!(
            rx_silent.try_recv().is_err(),
            "a session that never sent subscriptions/listen MUST receive nothing"
        );

        // A topic nobody subscribed to reaches nobody at all.
        assert_eq!(
            server
                .subscriptions
                .publish_topic(NotificationTopic::ResourcesListChanged),
            0
        );
        assert!(
            rx_sub.try_recv().is_err(),
            "a tools-only subscriber MUST NOT receive resources/list_changed"
        );
    }

    /// The config watcher is the only server-wide `list_changed` producer.
    /// It must build without touching a fanout, and must be a no-op when
    /// nothing is subscribed.
    #[tokio::test]
    async fn test_config_reload_publishes_through_the_subscription_registry() {
        let server = create_test_server();
        assert!(server.subscriptions.is_empty());
        assert_eq!(
            server
                .subscriptions
                .publish_topic(NotificationTopic::ToolsListChanged),
            0,
            "a reload with zero subscriptions delivers zero notifications"
        );
    }

    // ============== Completions Tests ==============

    #[test]
    fn test_completions_complete_missing_params() {
        let server = create_test_server();
        let response = server.handle_completions_complete(Some(json!(1)), None);

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert_eq!(error.code, -32602);
    }

    #[test]
    fn test_completions_complete_invalid_params() {
        let server = create_test_server();
        let params = json!({ "invalid": "structure" });
        let response = server.handle_completions_complete(Some(json!(1)), Some(params));

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert_eq!(error.code, -32602);
    }

    #[test]
    fn test_completions_complete_prompt_ref() {
        let server = create_test_server();
        let params = json!({
            "ref": {
                "type": "ref/prompt",
                "name": "system-health"
            },
            "argument": {
                "name": "host",
                "value": ""
            }
        });

        let response = server.handle_completions_complete(Some(json!(1)), Some(params));

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert!(result["completion"].is_object());
        assert!(result["completion"]["values"].is_array());
        assert!(result["completion"]["total"].is_number());
    }

    #[test]
    fn test_completions_complete_resource_ref() {
        let server = create_test_server();
        let params = json!({
            "ref": {
                "type": "ref/resource",
                "uri": "ssh://server/{path}"
            },
            "argument": {
                "name": "path",
                "value": "/etc"
            }
        });

        let response = server.handle_completions_complete(Some(json!(1)), Some(params));

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert!(result["completion"]["values"].is_array());
    }

    // ============== Tools List Pagination Tests ==============

    #[tokio::test]
    async fn test_tools_list_with_cursor_paginates() {
        let server = create_test_server();

        // First page with cursor "0"
        let params = json!({ "cursor": "0" });
        let response = server
            .handle_tools_list(Some(json!(1)), Some(&params))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 50); // page_size = 50
        assert!(result["nextCursor"].is_string()); // more pages available
    }

    #[tokio::test]
    async fn test_tools_list_cursor_past_end_returns_empty() {
        let server = create_test_server();

        // Cursor way past the end
        let params = json!({ "cursor": "999999" });
        let response = server
            .handle_tools_list(Some(json!(1)), Some(&params))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert_eq!(tools.first(), None);
    }

    /// D-F7 (audit 2026-08-20): `"18446744073709551615"` parses cleanly to
    /// `usize::MAX`, so the cursor guard let it through and `start + page_size`
    /// overflowed BEFORE `.min(len)` clamped it — a panic in debug builds, and
    /// in release a silent wrap to 49 that the `start < len` guard happened to
    /// turn into an empty page. `saturating_add` makes both profiles agree with
    /// `test_tools_list_cursor_past_end_returns_empty`.
    #[tokio::test]
    async fn test_tools_list_cursor_usize_max_does_not_overflow() {
        let server = create_test_server();

        let params = json!({ "cursor": usize::MAX.to_string() });
        let response = server
            .handle_tools_list(Some(json!(1)), Some(&params))
            .await;

        assert!(response.error.is_none(), "got: {:?}", response.error);
        let result = response.result.unwrap();
        assert_eq!(result["tools"].as_array().unwrap().first(), None);
        assert!(result["nextCursor"].is_null());
    }

    #[tokio::test]
    async fn test_tools_list_no_cursor_returns_all() {
        let server = create_test_server();

        let response = server.handle_tools_list(Some(json!(1)), None).await;
        let result = response.result.unwrap();
        let tools = result["tools"].as_array().unwrap();

        // Without cursor, all tools are returned (>50)
        assert!(tools.len() > 50);
        // And no nextCursor
        assert!(result.get("nextCursor").is_none() || result["nextCursor"].is_null());
    }

    #[tokio::test]
    async fn test_tools_list_filter_by_group() {
        let server = create_test_server();

        let params = json!({ "group": "docker" });
        let response = server
            .handle_tools_list(Some(json!(1)), Some(&params))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert_ne!(tools.first(), None);
        for tool in tools {
            let name = tool["name"].as_str().unwrap();
            assert!(
                name.starts_with("ssh_docker"),
                "Expected docker tool, got {name}"
            );
        }
    }

    #[tokio::test]
    async fn test_tools_list_filter_read_only() {
        let server = create_test_server();

        let params = json!({ "readOnlyHint": true });
        let response = server
            .handle_tools_list(Some(json!(1)), Some(&params))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert_ne!(tools.first(), None);
        for tool in tools {
            let read_only = tool["annotations"]["readOnlyHint"]
                .as_bool()
                .unwrap_or(false);
            assert!(read_only, "Tool {} not read-only", tool["name"]);
        }
    }

    #[tokio::test]
    async fn test_tools_list_filter_destructive() {
        let server = create_test_server();

        let params = json!({ "destructiveHint": true });
        let response = server
            .handle_tools_list(Some(json!(1)), Some(&params))
            .await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        for tool in tools {
            let destructive = tool["annotations"]["destructiveHint"]
                .as_bool()
                .unwrap_or(false);
            assert!(destructive, "Tool {} not destructive", tool["name"]);
        }
    }

    // ============== Request Routing Coverage ==============

    /// The plural spelling was a 2.2.0 compatibility alias only. Modern
    /// (and the 2025-06-18 schema before it) names the method
    /// `completion/complete`, singular.
    #[tokio::test]
    async fn test_plural_completions_complete_is_method_not_found() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "completions/complete".to_string(),
            params: Some(params_declaring_nothing(json!({}))),
        };

        let response = server.handle_request(request).await;

        assert_eq!(
            response
                .error
                .expect("plural spelling must be rejected")
                .code,
            -32601
        );
    }

    /// ...and the singular spelling still dispatches.
    #[tokio::test]
    async fn test_singular_completion_complete_dispatches() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "completion/complete".to_string(),
            params: None,
        };

        let response = server.handle_request(request).await;

        // Missing params -> invalid_params, not method_not_found.
        assert_eq!(response.error.expect("must error").code, -32602);
    }

    #[tokio::test]
    async fn test_handle_request_completions_complete_dispatch() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "completion/complete".to_string(),
            params: None,
        };

        let response = server.handle_request(request).await;

        // Missing params -> invalid_params, not method_not_found
        assert!(response.error.is_some());
        assert_eq!(response.error.unwrap().code, -32602);
    }

    #[tokio::test]
    async fn test_handle_request_completion_complete_singular_dispatch() {
        // The MCP 2025-06-18 schema names this method `completion/complete`
        // (SINGULAR). The installed Claude Code client sends only that
        // spelling, and it was answered with -32601 Method not found,
        // making `DefaultCompletionProvider` dead code over the wire.
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "completion/complete".to_string(),
            params: None,
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_some());
        let error = response.error.unwrap();
        assert_eq!(
            error.code, -32602,
            "missing params must be invalid_params, not method_not_found"
        );
    }

    #[tokio::test]
    async fn test_handle_request_completion_complete_singular_returns_values() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "completion/complete".to_string(),
            // `environment` is a static-list argument (`complete_from_list`
            // in `DefaultCompletionProvider`), not `host` — `test_config()`
            // sets `hosts: HashMap::new()`, so a `host` argument here would
            // legitimately return an empty array regardless of whether
            // dispatch reached the real provider at all, which is exactly
            // the false-positive `result["completion"]["values"].is_array()`
            // used to let through (an empty array also satisfies `is_array`
            // and is what both the `try_read` fallback and
            // `unwrap_or_default()` produce).
            params: Some(params_declaring_nothing(json!({
                "ref": { "type": "ref/prompt", "name": "diagnose_host" },
                "argument": { "name": "environment", "value": "" }
            }))),
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_none(), "error: {:?}", response.error);
        let result = response.result.unwrap();
        let values: Vec<&str> = result["completion"]["values"]
            .as_array()
            .unwrap_or_else(|| panic!("completion.values must be an array, got: {result}"))
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            values,
            vec!["dev", "staging", "production"],
            "completion/complete must return DefaultCompletionProvider's real \
             values, not an empty/fallback array; got: {result}"
        );
    }

    /// `total` counts the completions that EXIST; `hasMore` says whether any
    /// were withheld. Both were unreachable: `complete_hosts` truncated to
    /// `MAX_COMPLETIONS` before the handler counted, so `total` was the page
    /// size, `total > 100` was false by construction, and a client with 150
    /// matching hosts was told there were exactly 100 and that nothing had
    /// been held back — the one answer that makes a page look like a complete
    /// inventory.
    ///
    /// The cause was one truncation duplicated across two layers with only the
    /// inner one in force. The fix is a single capping point in the handler,
    /// not a second correction bolted onto the provider.
    ///
    /// Found by `fuzz_completions_params` on its first seed.
    #[tokio::test]
    async fn test_completion_total_counts_matches_not_the_page() {
        let aliases: Vec<String> = (0..150).map(|i| format!("node-{i:03}")).collect();
        let server = create_test_server_with_hosts(&aliases);
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "completion/complete".to_string(),
            params: Some(params_declaring_nothing(json!({
                "ref": { "type": "ref/prompt", "name": "system-health" },
                "argument": { "name": "host", "value": "node-" }
            }))),
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_none(), "error: {:?}", response.error);
        let completion = &response.result.unwrap()["completion"];
        assert_eq!(
            completion["total"], 150,
            "`total` is how many completions exist for the prefix, not how \
             many fit in one page: {completion}"
        );
        assert_eq!(
            completion["hasMore"], true,
            "50 of the 150 matches were withheld, so the client must be told: \
             {completion}"
        );
        assert_eq!(
            completion["values"].as_array().map(Vec::len),
            Some(MAX_COMPLETIONS),
            "the page is still capped: {completion}"
        );
        assert_eq!(
            completion["values"][0], "node-000",
            "the page is the FIRST `MAX_COMPLETIONS` of the sorted answer: \
             {completion}"
        );
    }

    /// EXACTLY `MAX_COMPLETIONS` matches. `hasMore` answers "were any
    /// withheld", so at the cap the answer is no: every match fits.
    ///
    /// Its own test because it is the only case `> ` and `>=` disagree on, and
    /// a suite that tests 150 and 3 cannot tell them apart — `cargo mutants`
    /// said so, surviving `replace > with >=` while the rest of this file was
    /// green. `>=` would tell a client to page for a 101st completion that
    /// does not exist.
    #[tokio::test]
    async fn test_completion_at_exactly_the_cap_withholds_nothing() {
        // `node-0…` selects node-000 through node-099: MAX_COMPLETIONS
        // exactly, out of 150 hosts.
        let aliases: Vec<String> = (0..150).map(|i| format!("node-{i:03}")).collect();
        let server = create_test_server_with_hosts(&aliases);
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "completion/complete".to_string(),
            params: Some(params_declaring_nothing(json!({
                "ref": { "type": "ref/prompt", "name": "system-health" },
                "argument": { "name": "host", "value": "node-0" }
            }))),
        };

        let response = server.handle_request(request).await;

        let completion = &response.result.unwrap()["completion"];
        assert_eq!(
            completion["total"], MAX_COMPLETIONS,
            "the prefix selects exactly the cap: {completion}"
        );
        assert!(
            completion.get("hasMore").is_none(),
            "all {MAX_COMPLETIONS} matches fit, so nothing was withheld and \
             `hasMore` must be absent: {completion}"
        );
        assert_eq!(
            completion["values"].as_array().map(Vec::len),
            Some(MAX_COMPLETIONS),
            "{completion}"
        );
    }

    /// The other side of the same boundary: at or below the cap, nothing is
    /// withheld and `hasMore` must stay absent rather than become `false` —
    /// the result type omits it entirely when there is no more.
    #[tokio::test]
    async fn test_completion_under_the_cap_withholds_nothing() {
        let aliases: Vec<String> = (0..3).map(|i| format!("node-{i:03}")).collect();
        let server = create_test_server_with_hosts(&aliases);
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "completion/complete".to_string(),
            params: Some(params_declaring_nothing(json!({
                "ref": { "type": "ref/resource", "uri": "metrics://prod" },
                "argument": { "name": "host", "value": "node-" }
            }))),
        };

        let response = server.handle_request(request).await;

        let completion = &response.result.unwrap()["completion"];
        assert_eq!(completion["total"], 3, "{completion}");
        assert!(
            completion.get("hasMore").is_none(),
            "nothing was withheld, so `hasMore` must be absent: {completion}"
        );
        assert_eq!(
            completion["values"],
            json!(["node-000", "node-001", "node-002"]),
            "{completion}"
        );
    }

    #[tokio::test]
    async fn test_handle_request_resources_templates_list_dispatch() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "resources/templates/list".to_string(),
            params: Some(params_declaring_nothing(json!({}))),
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert!(result["resourceTemplates"].is_array());
    }

    #[tokio::test]
    async fn test_handle_request_resources_read_dispatch() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "resources/read".to_string(),
            params: Some(params_declaring_nothing(
                json!({ "uri": "history://recent" }),
            )),
        };

        let response = server.handle_request(request).await;

        assert!(response.error.is_none());
    }

    /// A `resources/read` whose URI names nothing this server can read is
    /// `-32602`, never an empty `contents`, and the error carries the URI it
    /// answers in `data.uri` — exactly as received, since a client matches it
    /// against what it sent.
    ///
    /// Two URIs because two arms produce the refusal: an unknown scheme
    /// (`McpInvalidRequest`) and a host that is not configured (`UnknownHost`).
    #[tokio::test]
    async fn a_resource_that_does_not_exist_is_32602_and_names_its_uri() {
        let server = create_test_server();
        for uri in [
            "test://nonexistent-resource-for-conformance-testing",
            "file://no-such-host/etc/hostname",
        ] {
            let response = server
                .handle_request(JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!(1)),
                    method: "resources/read".to_string(),
                    params: Some(params_declaring_nothing(json!({ "uri": uri }))),
                })
                .await;

            assert!(response.result.is_none(), "{uri}: {:?}", response.result);
            let error = response.error.expect("a refusal");
            assert_eq!(error.code, -32602, "{uri}: {error:?}");
            assert_eq!(
                error.data.expect("data.uri")["uri"],
                json!(uri),
                "{uri}: the URI is echoed as received"
            );
        }
    }

    // ============== Build Server Extensions Tests ==============

    #[tokio::test]
    async fn test_build_server_extensions_includes_tasks() {
        let server = create_test_server();
        let exts = server.build_server_extensions().await.unwrap();
        assert!(exts.contains_key("io.modelcontextprotocol/tasks"));
    }

    #[tokio::test]
    async fn test_build_server_extensions_includes_output_pagination() {
        let server = create_test_server();
        let exts = server.build_server_extensions().await.unwrap();
        assert!(exts.contains_key("com.bridge-mcp/output-pagination"));
    }

    #[tokio::test]
    async fn test_build_server_extensions_no_multi_host_with_zero_hosts() {
        let server = create_test_server();
        let exts = server.build_server_extensions().await.unwrap();
        // Zero hosts -> no multi-host extension
        assert!(!exts.contains_key("com.bridge-mcp/multi-host"));
    }

    // ============== Request Cancellation (MCP 2025-11-25) ==============

    #[test]
    fn test_active_requests_starts_empty() {
        let active = ActiveRequests::new();
        assert_eq!(active.len(), 0);
    }

    #[test]
    fn test_register_request_stores_token_in_map() {
        let active = ActiveRequests::new();
        let token = active.register("req-1".to_string());

        assert!(!token.is_cancelled(), "fresh token must not be cancelled");
        assert_eq!(active.len(), 1);
        assert!(active.contains("req-1"));
    }

    #[test]
    fn test_unregister_request_removes_from_map() {
        let active = ActiveRequests::new();
        let _ = active.register("req-2".to_string());
        active.unregister("req-2");
        assert_eq!(active.len(), 0);
    }

    #[test]
    fn test_unregister_unknown_request_is_noop() {
        let active = ActiveRequests::new();
        // Must not panic when the id is not present.
        active.unregister("never-existed");
    }

    #[test]
    fn test_cancel_request_fires_token_and_returns_true() {
        let active = ActiveRequests::new();
        let token = active.register("req-3".to_string());

        let cancelled = active.cancel("req-3");

        assert!(cancelled);
        assert!(
            token.is_cancelled(),
            "token must be cancelled after cancel_request"
        );
        // Map entry should be removed as part of cancel.
        assert_eq!(active.len(), 0);
    }

    #[test]
    fn test_cancel_unknown_request_returns_false() {
        let active = ActiveRequests::new();
        assert!(!active.cancel("unknown"));
    }

    #[test]
    fn test_cancel_request_removes_entry_to_prevent_double_cancel() {
        let active = ActiveRequests::new();
        let _ = active.register("req-4".to_string());

        // First cancel fires and removes.
        assert!(active.cancel("req-4"));
        // Second cancel finds nothing.
        assert!(!active.cancel("req-4"));
    }

    /// FIND-038: a cancel notification arriving on session B must NOT
    /// touch session A's in-flight requests, even if it carries A's id.
    #[test]
    fn test_cancel_does_not_cross_sessions() {
        let session_a = ActiveRequests::new();
        let session_b = ActiveRequests::new();

        // Session A registers an in-flight request id "42".
        let token_a = session_a.register("42".to_string());

        // Session B receives notifications/cancelled { requestId: "42" }.
        // The handler runs against B's local map only.
        McpServer::handle_cancellation_notification(
            &session_b,
            Some(&json!({ "requestId": "42", "reason": "cross-session attack" })),
        );

        assert!(
            !token_a.is_cancelled(),
            "session B must not be able to cancel session A's request"
        );
        assert!(
            session_a.contains("42"),
            "session A's map must still contain its request"
        );
        assert_eq!(
            session_b.len(),
            0,
            "session B's map remains empty (no matching id locally)"
        );
    }

    /// End-to-end: verifies that `handle_request_with_cancel` propagates
    /// the token into the `ToolContext` so that `tools/call` sees a
    /// cancellable context. Uses the public `handle_tools_call` path with
    /// an unknown tool (which does no async SSH work) to avoid needing a
    /// mock executor — the test focuses on the wiring, not the cancel
    /// mechanics (which are covered by `test_cancel_request_*`).
    #[tokio::test]
    async fn test_handle_request_with_cancel_tools_call_routes_token() {
        let server = create_test_server();
        let token = tokio_util::sync::CancellationToken::new();

        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!("req-with-token")),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "nonexistent_tool_xyz",
                "arguments": { "host": "no-such-host" }
            })),
        };

        // Must not panic, and must produce a response (unknown tool error
        // or similar). The key assertion is that the wiring compiles and
        // runs; deeper verification lives in the full integration test
        // added in commit 6.
        let response = server
            .handle_request_with_cancel(request, Some(token), None)
            .await
            .expect("only subscriptions/listen yields no response");
        assert!(response.result.is_some() || response.error.is_some());
    }

    /// Verifies that the public `handle_request` wrapper still works
    /// without a cancel token — required for HTTP transport and tests.
    #[tokio::test]
    async fn test_handle_request_wrapper_passes_none_cancel_token() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!("wrap-1")),
            method: "tools/list".to_string(),
            params: Some(params_declaring_nothing(json!({}))),
        };
        let response = server.handle_request(request).await;
        assert!(response.error.is_none());
    }

    // ============== notifications/cancelled handler ==============

    #[test]
    fn test_handle_cancellation_notification_fires_token_for_known_id() {
        let active = ActiveRequests::new();
        let token = active.register("req-42".to_string());
        assert!(!token.is_cancelled());

        let params = json!({ "requestId": "req-42", "reason": "user abort" });
        McpServer::handle_cancellation_notification(&active, Some(&params));

        assert!(token.is_cancelled(), "token must fire after notification");
    }

    #[test]
    fn test_handle_cancellation_notification_ignores_unknown_id() {
        let active = ActiveRequests::new();
        // No panic, no observable side effect.
        let params = json!({ "requestId": "never-registered" });
        McpServer::handle_cancellation_notification(&active, Some(&params));
    }

    #[test]
    fn test_handle_cancellation_notification_ignores_missing_request_id() {
        let active = ActiveRequests::new();
        // Malformed notification (no requestId) must be silently ignored
        // per MCP spec.
        let params = json!({ "reason": "nothing specific" });
        McpServer::handle_cancellation_notification(&active, Some(&params));
    }

    #[test]
    fn test_handle_cancellation_notification_accepts_numeric_request_id() {
        // JSON-RPC allows numeric IDs; the normalization to String must
        // match what register stores for the raw ::Number case.
        let active = ActiveRequests::new();
        // The spawn path in run() uses `other.to_string()` for non-string
        // ids, which yields "7" for Value::Number(7). Test that the
        // notification handler applies the same normalization.
        let token = active.register("7".to_string());

        let params = json!({ "requestId": 7 });
        McpServer::handle_cancellation_notification(&active, Some(&params));

        assert!(token.is_cancelled());
    }

    #[test]
    fn test_plan_command_from_args_extracts_command_field() {
        let args = serde_json::json!({ "host": "prod", "command": "rm -rf /tmp/x" });
        let cmd = super::plan_command_from_args(Some(&args));
        assert_eq!(cmd.as_deref(), Some("rm -rf /tmp/x"));
    }

    #[test]
    fn test_plan_command_from_args_none_when_absent() {
        let args = serde_json::json!({ "host": "prod" });
        assert!(super::plan_command_from_args(Some(&args)).is_none());
        assert!(super::plan_command_from_args(None).is_none());
    }

    /// Confirms the NON-mutation half of the dispatch-chokepoint contract:
    /// when `handle_request_with_cancel` scopes a request's `_meta` envelope
    /// onto a session clone (Task 3), the ORIGINAL `SessionContext` the
    /// caller holds is left untouched — `request_meta` stays `None` and its
    /// capability reads keep falling back to `caps` alone.
    ///
    /// This does NOT prove the scoped clone actually carries the envelope
    /// to downstream handlers — a regression that dropped
    /// `session.map(|s| s.with_request_meta(...))` entirely would still
    /// pass this test, since `session` is `&SessionContext` and the
    /// original can never be mutated through it either way. That positive
    /// half is covered by `test_tool_context_capability_flags_come_from_request_meta`
    /// (unit-level) and end-to-end by the seam tests in tasks 4-6, which
    /// drive a real `_meta`-bearing request through full dispatch and
    /// assert on behaviour that only the scoped clone can produce.
    #[tokio::test]
    async fn test_dispatch_with_meta_leaves_original_session_unmutated() {
        let server = create_test_server();
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);

        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/list".to_string(),
            params: Some(json!({
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": {
                        "name": "ExampleClient",
                        "version": "1.0.0"
                    },
                    "io.modelcontextprotocol/clientCapabilities": { "elicitation": {} }
                }
            })),
        };

        let response = server
            .handle_request_with_cancel(request, None, Some(&session_ctx))
            .await
            .expect("only subscriptions/listen yields no response");
        assert!(response.error.is_none());

        // The session-level bundle is untouched by the request-level parse.
        assert!(session_ctx.request_meta.is_none());
        assert!(!session_ctx.supports_elicitation());
    }

    #[tokio::test]
    async fn test_tool_context_capability_flags_come_from_request_meta() {
        let server = create_test_server();
        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let base = SessionContext::new(tx);
        // No `initialize` ever ran.
        assert!(!base.supports_elicitation());
        assert!(!base.supports_sampling());

        let params = json!({
            "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {
                    "elicitation": {},
                    "sampling": {}
                }
            }
        });
        let scoped = base.with_request_meta(RequestMeta::from_params(Some(&params)));

        let ctx = server.create_tool_context(None, None, Some(&scoped)).await;
        assert!(ctx.client_supports_elicitation);
        assert!(ctx.client_supports_sampling);
    }

    /// THE compatibility-seam test for 3.0.0.
    ///
    /// No `initialize` ever happens — a Modern (2026-07-28) client's very
    /// first message is `tools/call`, and the only place it declares
    /// elicitation support is the per-request `_meta` envelope. The
    /// fail-closed destructive gate must honour that declaration, otherwise
    /// every `destructive_hint: true` tool starts refusing the moment the
    /// handshake is deleted.
    ///
    /// Rewritten for MRTR: the proof used to be "the server sent
    /// `elicitation/create`", which is the pattern this revision deleted. The
    /// proof is now "the server answered `input_required` carrying an
    /// `elicitation/create` request" — the same capability check, observed
    /// where the answer actually appears. A gate that ignored `_meta` would
    /// refuse with `isError` instead, which is what the second half asserts is
    /// NOT happening.
    #[tokio::test]
    async fn test_destructive_gate_honours_elicitation_from_request_meta_only() {
        let mut config = test_config();
        config.security.require_elicitation_on_destructive = true;
        let (server, _audit_task) = McpServer::new(config);

        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);
        // Proof of the premise: no handshake ran, so the session flags are
        // all false and only the envelope can grant the capability.
        assert!(!session_ctx.supports_elicitation());

        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "ssh_cron_remove",
                "arguments": { "host": "prod", "name": "backup" },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": {
                        "name": "ExampleClient",
                        "version": "1.0.0"
                    },
                    "io.modelcontextprotocol/clientCapabilities": { "elicitation": {} }
                }
            })),
        };

        let result = server
            .handle_request_with_cancel(request, None, Some(&session_ctx))
            .await
            .expect("only subscriptions/listen yields no response")
            .result
            .expect("an input_required result");

        assert_eq!(
            result["resultType"], "input_required",
            "the gate ignored the per-request _meta envelope: {result}"
        );
        assert_eq!(
            result["inputRequests"]["confirm_destructive"]["method"], "elicitation/create",
            "{result}"
        );
        assert!(
            result["requestState"].is_string(),
            "a confirmation the server cannot verify on retry is not a gate: {result}"
        );
        assert!(
            !result["isError"].as_bool().unwrap_or(false),
            "asking for input is not an error: {result}"
        );
    }

    /// The fail-closed half: a request with NO envelope and no handshake
    /// must still be refused. Without this, the test above could pass by
    /// the gate having been disabled rather than by the seam working.
    #[tokio::test]
    async fn test_destructive_gate_still_refuses_without_meta_or_handshake() {
        let mut config = test_config();
        config.security.require_elicitation_on_destructive = true;
        let (server, _audit_task) = McpServer::new(config);

        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);

        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/call".to_string(),
            params: Some(params_declaring_nothing(json!({
                "name": "ssh_cron_remove",
                "arguments": { "host": "prod", "name": "backup" }
            }))),
        };

        let response = server
            .handle_request_with_cancel(request, None, Some(&session_ctx))
            .await
            .expect("only subscriptions/listen yields no response");

        assert!(response.error.is_none());
        let result = response.result.unwrap();
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            text.contains("did not declare the `elicitation` capability"),
            "unexpected error text: {text}"
        );
    }

    /// INVERTED by C3, and kept rather than deleted because the property
    /// that replaced the old one is worth as much and is newly true.
    ///
    /// This test used to assert the Legacy fallback: a request carrying no
    /// `_meta` reached the destructive-elicitation gate, which fell back to
    /// `session.caps` instead of denying by default. C3 makes that
    /// unreachable — a capability-less request is refused `-32602` at the
    /// dispatch chokepoint and never arrives. Asserting the old behaviour
    /// would now be asserting something no request can produce.
    ///
    /// What is asserted instead is that the path is CLOSED, not merely that
    /// the old test disappeared: `caps` is deliberately set to grant
    /// elicitation, and the point is that granting it changes nothing,
    /// because C3 fires first. A bare deletion would have left "the fallback
    /// is unreachable" as a claim in a commit message with no test behind it.
    ///
    /// It also still carries task 68's evidence. `SessionCapabilities`
    /// survives only if a production caller writes to it; nothing does, which
    /// is why `set_supports_elicitation(true)` has to be called by hand here.
    /// A recon that ran task 68's writer-search before task 15 landed found
    /// STOP; after it, GO. What C3 adds is that the READ side is dead too, so
    /// task 68 removes a fallback branch rather than a live security gate.
    #[tokio::test]
    async fn the_legacy_capability_fallback_is_unreachable_through_dispatch() {
        let mut config = test_config();
        config.security.require_elicitation_on_destructive = true;
        let (server, _audit_task) = McpServer::new(config);

        let (session_ctx, _rx) = session_declaring(&json!({ "elicitation": {} }));

        // No `_meta` anywhere on this request — the exact shape C3 refuses.
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "ssh_cron_remove",
                "arguments": { "host": "prod", "name": "backup" }
            })),
        };

        let response = server
            .handle_request_with_cancel(request, None, Some(&session_ctx))
            .await
            .expect("only subscriptions/listen yields no response");

        let error = response
            .error
            .expect("a capability-less request must be refused, not served");
        assert_eq!(
            error.code, -32602,
            "C3 must refuse before the destructive gate is consulted: {error:?}"
        );

        // The gate was never consulted, so nothing was asked for. Observed on
        // the RESULT now rather than on the notification channel: an elicited
        // call answers `resultType: "input_required"`, so its absence is the
        // same evidence the old channel-watching task collected, without
        // waiting on a request this server no longer sends.
        assert!(
            response.result.is_none(),
            "C3 refused before the gate, so there is no input_required either: {:?}",
            response.result
        );

        // And no tool ran. The old test asserted a `result` here — the
        // decline path's content block — which only exists when the call
        // reaches the gate. A refused request has no result at all, and
        // asserting that is what distinguishes "refused early" from
        // "elicited and declined": both leave the tool unexecuted, but only
        // one of them leaves the client without an answer it can act on.
        assert!(
            response.result.is_none(),
            "a refused request must carry no result: {:?}",
            response.result
        );
    }

    /// `handle_request` — the session-less entry point — must never answer a
    /// `subscriptions/listen` with a RESULT.
    ///
    /// The guarantee is "an error, whichever error", not a particular code,
    /// and that is deliberate. Two different arms can answer here: the session
    /// guard inside `handle_subscriptions_listen`, which is what fires today,
    /// and the `unwrap_or_else` fallback in `handle_request`, which is
    /// currently unreachable. Pinning one code would make this test a map of
    /// which arm happens to run rather than a statement about what a caller
    /// may receive.
    ///
    /// What must never happen is a synthesized success. An immediate `result`
    /// for a listen is an answer to a request the spec keeps open until
    /// graceful teardown — the client would believe its subscription was
    /// closed the instant it opened, and stop reading.
    #[tokio::test]
    async fn session_less_listen_is_always_an_error_never_a_result() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(7)),
            method: "subscriptions/listen".to_string(),
            params: Some(params_declaring_nothing(json!({
                "notifications": { "toolsListChanged": true }
            }))),
        };

        let response = server.handle_request(request).await;

        assert!(
            response.result.is_none(),
            "a transport that cannot stream must be refused, not handed a \
             fabricated result: {:?}",
            response.result
        );
        assert!(
            response.error.is_some(),
            "and the refusal must be an error rather than an empty success"
        );
        assert_eq!(
            response.id,
            Some(json!(7)),
            "addressed to the request it refuses"
        );
    }

    // ============== C3: mandatory clientCapabilities envelope ==============

    /// The refusal itself. `-32602`, because an absent envelope makes the
    /// request MALFORMED — it is not a capability negotiation failure, which
    /// is what `-32021` means and which presumes a well-formed envelope.
    ///
    /// `params: None` is a DIFFERENT input from `params: Some({})`, which
    /// `an_empty_envelope_is_refused_by_naming_the_revision_first` covers:
    /// absent params versus a params object with no `_meta`. Both must refuse,
    /// and a guard that dereferenced params could pass one while panicking on
    /// the other.
    ///
    /// It names `protocolVersion` rather than `clientCapabilities` because
    /// both required keys are missing and the version is reported first — see
    /// `missing_required_envelope_field`. This test used to assert
    /// `clientCapabilities` here, which was only ever true because the version
    /// was not checked at all.
    #[tokio::test]
    async fn a_request_with_no_params_at_all_is_invalid_params() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/list".to_string(),
            params: None,
        };

        let error = server
            .handle_request(request)
            .await
            .error
            .expect("an envelope-less request must be refused");

        assert_eq!(error.code, -32602, "{error:?}");
        // The message is asserted, not merely the code. A client that gets
        // "Invalid params" on `tools/list` has no way to guess which param;
        // naming the key is the whole difference between an actionable
        // refusal and a dead end.
        assert!(
            error.message.contains("protocolVersion"),
            "the refusal must name the missing key: {}",
            error.message
        );
    }

    /// An `_meta` that carries everything EXCEPT `clientCapabilities` is
    /// refused too.
    ///
    /// Not the same case as the test above, and worth its own: a client that
    /// sends `protocolVersion` and `clientInfo` has clearly implemented the
    /// envelope and merely omitted one key, which is the likeliest real
    /// mistake. `RequestMeta` collapses both to the same `None`, so without
    /// this test the gate could be narrowed to "no `_meta` at all" and stay
    /// green.
    #[tokio::test]
    async fn a_meta_without_client_capabilities_is_also_invalid_params() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/list".to_string(),
            params: Some(json!({
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": {
                        "name": "test-client", "version": "1.0.0"
                    }
                }
            })),
        };

        let error = server
            .handle_request(request)
            .await
            .error
            .expect("an envelope missing only clientCapabilities is still malformed");
        assert_eq!(error.code, -32602, "{error:?}");
        // Naming the key, not just the code. Both required-field refusals are
        // `-32602`, so a code-only assertion stays green if the two arms are
        // swapped — and a client told "protocolVersion" when it sent one has
        // been handed a dead end.
        assert!(
            error.message.contains("clientCapabilities"),
            "this arm must name clientCapabilities, not the version: {}",
            error.message
        );
    }

    /// THE POSITIVE TWIN of the two above. An empty `{}` is an authoritative
    /// declaration of no capabilities, not an omission, and must be SERVED.
    ///
    /// Without this, "C3 refuses requests without capabilities" is equally
    /// satisfied by a server that refuses every request, which would be a far
    /// worse bug with the same green tests.
    #[tokio::test]
    async fn an_empty_capabilities_object_is_served_not_refused() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/list".to_string(),
            params: Some(params_declaring_nothing(json!({}))),
        };

        let response = server.handle_request(request).await;
        assert!(response.error.is_none(), "{:?}", response.error);
        assert!(
            response.result.expect("a tools/list result")["tools"].is_array(),
            "the request must be served on its merits, not merely not-refused"
        );
    }

    /// `server/discover` is NOT exempt: its envelope is required like any
    /// other request's, and each of the three ways to omit it is `-32602`.
    ///
    /// It was exempt in 8.0.0 and earlier, on the reasoning that a dual-era client
    /// reads a `-32602` on its probe as "Legacy server". Only a client that
    /// probes WITHOUT its envelope meets that refusal, and the per-request
    /// protocol fields table carves out no method: "A request missing any
    /// required field is malformed; the server MUST reject it with JSON-RPC
    /// error code -32602". The official conformance suite checks exactly
    /// these three shapes on `server/discover`
    /// (`sep-2575-request-meta-invalid-missing-meta`,
    /// `-missing-protocol-version`, `-missing-client-capabilities`).
    #[tokio::test]
    async fn server_discover_without_its_envelope_is_refused_like_any_request() {
        let server = create_test_server();
        let shapes = [
            ("no params", None, "protocolVersion"),
            (
                "no protocolVersion",
                Some(json!({
                    "_meta": { "io.modelcontextprotocol/clientCapabilities": {} }
                })),
                "protocolVersion",
            ),
            (
                "no clientCapabilities",
                Some(json!({
                    "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
                })),
                "clientCapabilities",
            ),
        ];

        for (shape, params, missing) in shapes {
            let response = server
                .handle_request(JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!(1)),
                    method: "server/discover".to_string(),
                    params,
                })
                .await;
            assert!(
                response.result.is_none(),
                "{shape}: discover must not answer"
            );
            let error = response.error.expect("a malformed discover is refused");
            assert_eq!(error.code, -32602, "{shape}: {error:?}");
            assert!(
                error.message.contains(missing),
                "{shape}: the refusal names the missing key: {}",
                error.message
            );
        }
    }

    /// The other half: a discover that DOES carry its envelope is answered
    /// with a discovery RESULT, which is what the client-side probe reads as
    /// "this server is modern".
    #[tokio::test]
    async fn server_discover_with_its_envelope_answers_the_client_probe() {
        let server = create_test_server();
        let response = server
            .handle_request(JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "server/discover".to_string(),
                params: Some(params_declaring_nothing(json!({}))),
            })
            .await;
        assert!(response.error.is_none(), "{:?}", response.error);
        assert_eq!(
            response.result.expect("a discovery result")["resultType"],
            json!("complete"),
            "the probe needs a discovery RESULT, not merely a non-error"
        );
    }

    /// THE exemption: `initialize`.
    ///
    /// A Legacy client has no `_meta` by construction — it predates the
    /// envelope. Versioning says a modern-only server SHOULD name the
    /// versions it supports in any error it returns to `initialize`, because
    /// "this message may be the only diagnostic they can surface to users".
    /// A `-32602` names no version, so gating `initialize` would replace the
    /// one actionable message a Legacy client can show with "invalid params".
    #[tokio::test]
    async fn legacy_initialize_is_exempt_so_it_still_names_its_versions() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "initialize".to_string(),
            params: Some(json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "legacy", "version": "1.0.0" }
            })),
        };

        let error = server
            .handle_request(request)
            .await
            .error
            .expect("Legacy initialize is still refused, just not by C3");
        assert_eq!(
            error.code, -32601,
            "C3 must not shadow the one error a Legacy client can act on: {error:?}"
        );
        assert_eq!(
            error
                .data
                .expect("the refusal must carry the supported list")["supported"],
            json!(["2026-07-28"]),
            "the SHOULD is about NAMING the versions, so the payload is the test"
        );
    }

    /// A Notification is exempt, and for a reason stronger than the spec's
    /// wording: JSON-RPC 2.0 §4.1 forbids answering one, so there is no id a
    /// `-32602` could be addressed to. Gating notifications would mean either
    /// inventing a response for a message that must not receive one, or
    /// refusing silently — and a silent refusal is indistinguishable from
    /// delivery.
    #[tokio::test]
    async fn a_notification_without_capabilities_is_not_refused() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: None,
            method: "notifications/cancelled".to_string(),
            params: None,
        };

        let response = server.handle_request(request).await;
        assert_ne!(
            response.error.as_ref().map(|e| e.code),
            Some(-32602),
            "a notification carries no id, so C3 must not fire on it: {:?}",
            response.error
        );
    }

    // ============== The DECLARED protocol revision is enforced ==============

    /// The envelope's `protocolVersion` had no production consumer at all: it
    /// was parsed into `RequestMeta` and read by nobody, so a client
    /// declaring any string whatsoever was served normally. The whole gate
    /// went in green without a single existing test changing, which is the
    /// measure of how uncovered it was.
    #[tokio::test]
    async fn a_declared_unsupported_revision_is_refused_with_32022() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/list".to_string(),
            params: Some(json!({
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2025-11-25",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            })),
        };

        let error = server
            .handle_request(request)
            .await
            .error
            .expect("a revision this server does not speak must be refused");

        assert_eq!(error.code, -32022, "{error:?}");
        let data = error.data.expect("-32022 must carry the supported list");
        assert_eq!(data["supported"], json!(["2026-07-28"]));
        assert_eq!(
            data["requested"],
            json!("2025-11-25"),
            "the refusal must echo what was asked for, or the client cannot tell \
             which of its declarations was wrong"
        );
    }

    /// THE POSITIVE TWIN. The same request declaring the revision this server
    /// speaks is served. Without it, "unsupported revisions are refused" is
    /// equally satisfied by a gate that refuses every declared revision.
    #[tokio::test]
    async fn a_declared_supported_revision_is_served() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/list".to_string(),
            params: Some(json!({
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            })),
        };

        let response = server.handle_request(request).await;
        assert!(response.error.is_none(), "{:?}", response.error);
        assert!(response.result.expect("a tools/list result")["tools"].is_array());
    }

    // ============== serverInfo on every result ==============

    /// The SHOULD, on an ordinary method: *"Servers SHOULD include ...
    /// `io.modelcontextprotocol/serverInfo` ... in every result's `_meta`"*.
    #[tokio::test]
    async fn an_ordinary_result_carries_server_info() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/list".to_string(),
            params: Some(params_declaring_nothing(json!({}))),
        };

        let result = server
            .handle_request(request)
            .await
            .result
            .expect("a tools/list result");
        let info = &result["_meta"]["io.modelcontextprotocol/serverInfo"];
        assert_eq!(info["name"], SERVER_NAME, "{result}");
        assert_eq!(info["version"], SERVER_VERSION, "{result}");
    }

    /// The stamp must not contradict the rich identity `server/discover`
    /// publishes. They are built in two different places by two different
    /// expressions, and a client that cached discovery and then reads a tool
    /// result has to see the same server.
    #[tokio::test]
    async fn an_ordinary_result_identifies_the_same_server_as_discovery() {
        let server = create_test_server();

        let discover = server
            .handle_request(JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "server/discover".to_string(),
                params: Some(params_declaring_nothing(json!({}))),
            })
            .await
            .result
            .expect("a discovery result");
        let ordinary = server
            .handle_request(JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(2)),
                method: "prompts/list".to_string(),
                params: Some(params_declaring_nothing(json!({}))),
            })
            .await
            .result
            .expect("a prompts/list result");

        let key = "io.modelcontextprotocol/serverInfo";
        assert_eq!(
            discover["_meta"][key]["name"],
            ordinary["_meta"][key]["name"]
        );
        assert_eq!(
            discover["_meta"][key]["version"],
            ordinary["_meta"][key]["version"]
        );
    }

    /// Discovery keeps the RICH identity it builds — the stamp inserts, it
    /// never overwrites. Without this, a one-character change from
    /// `or_insert_with` to an unconditional insert would silently strip the
    /// icons and description a client uses to render this server, and every
    /// other test here would stay green.
    #[tokio::test]
    async fn the_stamp_does_not_flatten_the_discovery_identity() {
        let server = create_test_server();
        let result = server
            .handle_request(JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "server/discover".to_string(),
                params: Some(params_declaring_nothing(json!({}))),
            })
            .await
            .result
            .expect("a discovery result");

        let info = &result["_meta"]["io.modelcontextprotocol/serverInfo"];
        assert!(
            info["icons"].is_array(),
            "discovery keeps its icons: {info}"
        );
        assert!(
            info["description"].is_string(),
            "discovery keeps its description: {info}"
        );
    }

    /// An ERROR carries no `result`, so there is no `_meta` to stamp and the
    /// response must not grow one.
    #[tokio::test]
    async fn an_error_response_is_not_stamped() {
        let server = create_test_server();
        let response = server
            .handle_request(JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "nope/nope".to_string(),
                params: Some(params_declaring_nothing(json!({}))),
            })
            .await;

        assert!(response.error.is_some());
        assert!(response.result.is_none(), "{response:?}");
    }

    /// An ABSENT `protocolVersion` is `-32602`, and this test is the deliberate
    /// inversion of the one that used to pin the opposite.
    ///
    /// That test said: "nothing in this tree establishes the revision field as
    /// mandatory... If a source turns up saying otherwise, this is the test
    /// that has to be deliberately deleted." The source is the per-request
    /// protocol fields table, which marks `protocolVersion` `Required: Yes`
    /// alongside `clientCapabilities`, and then states the consequence without
    /// qualification: *"A request missing any required field is malformed; the
    /// server MUST reject it with JSON-RPC error code `-32602` (Invalid
    /// params)."*
    ///
    /// Asserting the CODE and not just the presence of an error, because
    /// `-32022` is the neighbouring refusal and the two are not
    /// interchangeable: this one says "you sent no version", that one says "you
    /// sent one I do not speak" and carries the list to recover with.
    #[tokio::test]
    async fn an_absent_revision_declaration_is_invalid_params() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/list".to_string(),
            // Deliberately NOT `params_declaring_nothing`: that helper now
            // sends a complete envelope, which is the whole point of it.
            params: Some(json!({
                "_meta": { "io.modelcontextprotocol/clientCapabilities": {} }
            })),
        };

        let response = server.handle_request(request).await;
        let error = response.error.expect("an absent revision is refused");
        assert_eq!(error.code, -32602, "{error:?}");
        assert!(
            error.message.contains("protocolVersion"),
            "the message must name the missing key: {}",
            error.message
        );
        assert!(response.result.is_none());
    }

    /// Both required keys absent names the VERSION, not the capabilities.
    ///
    /// A client sending no envelope at all gets one refusal, and it should be
    /// the one that tells it which era it got wrong. Naming
    /// `clientCapabilities` first would invite it to add that key and be
    /// refused again for the other.
    #[tokio::test]
    async fn an_empty_envelope_is_refused_by_naming_the_revision_first() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/list".to_string(),
            params: Some(json!({})),
        };

        let error = server
            .handle_request(request)
            .await
            .error
            .expect("an empty envelope is refused");
        assert_eq!(error.code, -32602, "{error:?}");
        assert!(
            error.message.contains("protocolVersion"),
            "{}",
            error.message
        );
    }

    /// `server/discover` answers a DISCOVERY RESULT even to a client declaring
    /// a revision this server does not speak. That is its entry in
    /// `VERSION_SUPPORT_EXEMPT_METHODS`, a different list from the envelope
    /// gate's, with its own reason.
    ///
    /// The discovery result is where a client reads `supportedVersions` and
    /// picks one; the probe says "if the server returns a discovery result, it
    /// is modern and the client should select a mutually supported version".
    /// Refusing it would deny the client the very list it needs in order to
    /// recover, and would do so at the one message designed to hand that list
    /// over.
    #[tokio::test]
    async fn server_discover_answers_even_a_client_declaring_a_wrong_revision() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "server/discover".to_string(),
            // A COMPLETE envelope whose revision is wrong. Both keys must be
            // present — a discover missing one is refused `-32602` like any
            // request — so what this pins is that the VALUE goes unchecked.
            params: Some(json!({
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "1999-01-01",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            })),
        };

        let response = server.handle_request(request).await;
        assert!(
            response.error.is_none(),
            "discover must hand over the version list, not refuse: {:?}",
            response.error
        );
        assert_eq!(
            response.result.expect("a discovery result")["supportedVersions"],
            json!(["2026-07-28"]),
            "and the list is the whole point of answering"
        );
    }

    /// `initialize` answers `-32601` whatever revision its ENVELOPE declares.
    ///
    /// The version-support check runs before the dispatch, so only the entry
    /// of `initialize` in `VERSION_SUPPORT_EXEMPT_METHODS` keeps a client that
    /// sends it with a `_meta` naming another revision from getting `-32022`:
    /// a code that says "wrong version" about a method no version of this
    /// server implements. The other `initialize` tests send no `_meta`, as a
    /// Legacy client does, and stay green without that entry.
    #[tokio::test]
    async fn initialize_declaring_an_unserved_revision_is_still_method_not_found() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "initialize".to_string(),
            params: Some(json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "1999-01-01",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            })),
        };

        let error = server
            .handle_request(request)
            .await
            .error
            .expect("initialize is refused");
        assert_eq!(error.code, -32601, "{}", error.message);
        assert_eq!(
            error.data.expect("the error names what is served")["supported"],
            json!(["2026-07-28"]),
        );
    }

    /// Precedence: an explicit empty `clientCapabilities` in the request
    /// envelope is an authoritative denial and beats a stale handshake flag.
    #[tokio::test]
    async fn test_request_meta_empty_capabilities_overrides_initialize() {
        let mut config = test_config();
        config.security.require_elicitation_on_destructive = true;
        let (server, _audit_task) = McpServer::new(config);

        let (session_ctx, _rx) = session_declaring(&json!({ "elicitation": {} }));

        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "ssh_cron_remove",
                "arguments": { "host": "prod", "name": "backup" },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            })),
        };

        let response = server
            .handle_request_with_cancel(request, None, Some(&session_ctx))
            .await
            .expect("only subscriptions/listen yields no response");

        let result = response.result.unwrap();
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            text.contains("did not declare the `elicitation` capability"),
            "per-request denial did not override the handshake flag: {text}"
        );
    }

    #[tokio::test]
    async fn test_client_overrides_resolve_from_request_meta_client_info() {
        use crate::config::{ClientOverride, MatchMode};

        let mut config = test_config();
        config.limits.max_output_chars = 40_000;
        config.limits.client_overrides = vec![ClientOverride {
            name_contains: "modernclient".to_string(),
            match_mode: MatchMode::Exact,
            max_output_chars: Some(1234),
        }];
        let (server, _audit_task) = McpServer::new(config);

        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let base = SessionContext::new(tx);
        // No handshake: `runtime_max_output` was never written.
        assert!(base.runtime_max_output.read().await.is_none());

        let params = json!({
            "_meta": {
                "io.modelcontextprotocol/clientInfo": {
                    "name": "ModernClient",
                    "version": "1.0.0"
                }
            }
        });
        let scoped = base.with_request_meta(RequestMeta::from_params(Some(&params)));

        let ctx = server.create_tool_context(None, None, Some(&scoped)).await;
        assert_eq!(ctx.config.limits.max_output_chars, 1234);
    }

    #[tokio::test]
    async fn test_runtime_override_beats_request_meta_client_profile() {
        use crate::config::{ClientOverride, MatchMode};

        let mut config = test_config();
        config.limits.max_output_chars = 40_000;
        config.limits.client_overrides = vec![ClientOverride {
            name_contains: "modernclient".to_string(),
            match_mode: MatchMode::Exact,
            max_output_chars: Some(1234),
        }];
        let (server, _audit_task) = McpServer::new(config);

        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let base = SessionContext::new(tx);
        // Explicit operator action (`ssh_config_set`) wins over the profile.
        *base.runtime_max_output.write().await = Some(9999);

        let params = json!({
            "_meta": {
                "io.modelcontextprotocol/clientInfo": {
                    "name": "ModernClient",
                    "version": "1.0.0"
                }
            }
        });
        let scoped = base.with_request_meta(RequestMeta::from_params(Some(&params)));

        let ctx = server.create_tool_context(None, None, Some(&scoped)).await;
        assert_eq!(ctx.config.limits.max_output_chars, 9999);
    }

    #[tokio::test]
    async fn test_no_client_info_leaves_max_output_at_the_yaml_default() {
        use crate::config::{ClientOverride, MatchMode};

        let mut config = test_config();
        config.limits.max_output_chars = 40_000;
        config.limits.client_overrides = vec![ClientOverride {
            name_contains: "modernclient".to_string(),
            match_mode: MatchMode::Exact,
            max_output_chars: Some(1234),
        }];
        let (server, _audit_task) = McpServer::new(config);

        let (tx, _rx) = mpsc::channel::<WriterMessage>(8);
        let session_ctx = SessionContext::new(tx);

        let ctx = server
            .create_tool_context(None, None, Some(&session_ctx))
            .await;
        assert_eq!(ctx.config.limits.max_output_chars, 40_000);
    }

    /// Modern (2026-07-28) removed `logging/setLevel`; the level rides on
    /// each request's `_meta` instead.
    #[tokio::test]
    async fn test_logging_set_level_is_method_not_found() {
        let server = create_test_server();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "logging/setLevel".to_string(),
            params: Some(params_declaring_nothing(json!({ "level": "info" }))),
        };

        let response = server.handle_request(request).await;

        assert!(response.result.is_none());
        assert_eq!(response.error.expect("must error").code, -32601);
    }

    /// THE TEARDOWN ORDER, which the migration notes carried as "covered by
    /// no test".
    ///
    /// `serve_session` sweeps the subscription registry BEFORE dropping its
    /// own sender clones. That order is load-bearing, not tidiness: a live
    /// subscription holds its own `Sender` clone of the writer channel, so if
    /// the sweep ran after the wait — or not at all — `rx.recv()` would never
    /// yield `None`, the natural drain would never complete, and teardown
    /// would fall through to the cancellation backstop.
    ///
    /// The in-memory harness is what makes this measurable at all.
    /// `ChannelWriter::send` returns `Ok(())` unconditionally, so the writer's
    /// other exit — a failed send — is unreachable here. That is usually a
    /// weakness of in-process tests; here it is the point, because it leaves
    /// `recv() -> None` as the ONLY way out and so puts the whole weight of
    /// the test on the sweep.
    ///
    /// Measured on TIME because the order has no other observable: both the
    /// fast path and the backstop end with the session returning, and only
    /// the latency separates them. 500 ms sits far below the 2 s drain budget,
    /// so a slow machine cannot drift into the backstop and still pass.
    #[tokio::test]
    async fn test_serve_session_sweeps_subscriptions_before_awaiting_the_writer() {
        let server = Arc::new(create_test_server());
        let (session, client_tx, mut server_rx) = in_memory_session();
        let serve = tokio::spawn(
            Arc::clone(&server).serve_session(session, tokio_util::sync::CancellationToken::new()),
        );

        client_tx
            .send(client_request(
                1,
                "subscriptions/listen",
                Some(params_declaring_nothing(
                    json!({ "notifications": { "toolsListChanged": true } }),
                )),
            ))
            .unwrap();

        // The acknowledgement is the sequencing device AND the premise: it
        // proves the registry is actually holding a sender clone at the
        // moment EOF arrives. Without it the test could pass because nothing
        // was ever registered.
        let ack = tokio::time::timeout(std::time::Duration::from_secs(3), server_rx.recv())
            .await
            .expect("no acknowledgement within 3s — the subscription never registered")
            .expect("session writer channel closed");
        match ack {
            WriterMessage::Notification(n) => {
                assert_eq!(n.method, "notifications/subscriptions/acknowledged");
            }
            WriterMessage::Response(_) => {
                panic!("expected the listen acknowledgement, not a response or batch")
            }
        }

        // EOF: the reader's senders are gone, so the loop ends.
        drop(client_tx);

        let started = std::time::Instant::now();
        tokio::time::timeout(std::time::Duration::from_secs(5), serve)
            .await
            .expect("serve_session must return after EOF")
            .expect("serve_session panicked");
        let elapsed = started.elapsed();

        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "teardown took {elapsed:?}: the subscription's sender clone outlived \\
             the drain, so the registry sweep did not run before the wait"
        );
    }

    /// G-15: a stdio session whose reader hits EOF must return promptly.
    /// `Sender` clones of the writer channel are live at teardown — the
    /// local `tx` and `session_ctx.notification_tx` — so
    /// `writer_handle.await` blocks forever unless both are dropped first.
    /// 500 ms is well under the 2 s belt-and-braces timeout, so a version
    /// that only has the timeout still fails.
    ///
    /// The audit counted a third clone, owned by `FanoutGuard`. The fanout
    /// was deleted in 3.0.0 and `SubscriptionRegistry` took its place, so
    /// this test lost its closing assertion that the registry held no
    /// leaked sender. That gap is DECLARED rather than papered over: this
    /// session never sends `subscriptions/listen`, so asserting the
    /// subscription registry is empty afterwards would be satisfied by a
    /// server that never registers anything and by one that never cleans
    /// up — it would read as coverage while proving nothing. A real
    /// subscription-leak test needs a session that actually subscribes,
    /// and belongs with the `serve_session` teardown work.
    #[tokio::test]
    async fn test_serve_session_returns_promptly_on_eof() {
        use crate::mcp::transport::{Session, SessionReader, SessionWriter};

        struct EofReader;

        #[async_trait::async_trait]
        impl SessionReader for EofReader {
            async fn recv(
                &mut self,
            ) -> Option<
                std::result::Result<
                    crate::mcp::protocol::JsonRpcMessage,
                    crate::mcp::protocol::JsonRpcError,
                >,
            > {
                None
            }
        }

        struct NullWriter;

        #[async_trait::async_trait]
        impl SessionWriter for NullWriter {
            async fn send(&mut self, _msg: WriterMessage) -> crate::error::Result<()> {
                Ok(())
            }
        }

        let server = Arc::new(create_test_server());
        let session = Session {
            reader: Box::new(EofReader),
            writer: Box::new(NullWriter),
        };

        let started = std::time::Instant::now();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            Arc::clone(&server).serve_session(session, tokio_util::sync::CancellationToken::new()),
        )
        .await
        .expect("serve_session must return on EOF, not hang");
        let elapsed = started.elapsed();

        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "serve_session took {elapsed:?} to return after EOF"
        );
    }
}
