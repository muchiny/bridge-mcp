//! Binding of `McpServer` to the official Rust SDK for MCP (`rmcp`).
//!
//! The SDK owns the wire: JSON-RPC framing, the per-request `_meta` envelope
//! and its validation, the protocol revision check, the transports. This
//! module is the only one that implements a trait of the SDK or reads what a
//! client sent through it. One other drives the SDK: `transport/http.rs`,
//! which mounts its Streamable HTTP service around the handler built here.
//! The SDK's model of the protocol (`rmcp::model`: data, which runs nothing)
//! is named by a closed list of files besides, and
//! `tests/architecture_rules.rs` holds the crate to both. This module
//! implements the SDK's `ServerHandler` by handing each request to the
//! application handler `McpServer` has for it (`handle_tools_call`,
//! `handle_discover`, …). What comes back is already the SDK's: the result
//! of the method in its model, or its `ErrorData` (see `answer.rs`, where a
//! result enters that model). Nothing is translated here.
//!
//! It is a child module of `server` because those handlers are private to it.
//!
//! What the SDK does not do, and this module therefore does:
//!
//! - **Notifications of a call.** A tool reports progress and log lines
//!   through the `mpsc` sender of its `ToolContext`. Each request gets a
//!   channel of its own, forwarded to the SDK peer of that request, so a
//!   notification can only reach the client that made the call.
//! - **Subscriptions.** The SDK acknowledges `subscriptions/listen` and scopes
//!   the stream; it keeps no registry across requests. Publication stays with
//!   `SubscriptionRegistry`, and [`BridgeHandler::listen`] forwards what the
//!   registry delivers.
//! - **The concurrency bound** (`limits.max_concurrent_commands`), taken here
//!   for every request except `tasks/*`.
//! - **Reading a connection no faster than it is served, and ending its
//!   subscriptions with its input.** The SDK starts a task for every request
//!   it reads and queues every answer it writes, with no bound on either.
//!   See [`ServedLines`].
//! - **Telling a request from another that reuses its id.** The SDK knows a
//!   request by the id its client chose and forgets it when it is cancelled,
//!   while its handler still runs. See [`ServedLines`].
//! - **The envelope of every request on a byte stream.** See [`OnAStream`].
//! - **Telling malformed params from an unknown method.** See
//!   [`BridgeHandler::on_custom_request`].

use std::borrow::Cow;
use std::sync::{Arc, Mutex, PoisonError};

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CancelTaskParams, CancelledNotification,
    CancelledNotificationParam, ClientNotification, ClientRequest, CompleteRequestParams,
    CompleteResult, CustomRequest, CustomResult, DiscoverResult, ErrorCode, Extensions,
    GetExtensions, GetMeta, GetPromptRequestParams, GetPromptResponse, GetTaskParams,
    GetTaskResult, Implementation, InitializeRequestParams, InitializeResult, JsonRpcMessage,
    ListPromptsResult, ListResourceTemplatesResult, ListResourcesResult, ListToolsResult,
    PaginatedRequestParams, ProtocolVersion, ReadResourceRequestParams, ReadResourceResponse,
    RequestId, ServerCapabilities, ServerConfig, ServerNotification, ServerResult,
    SubscriptionFilter, UpdateTaskParams,
};
use rmcp::service::{
    MaybeSendFuture, NotificationContext, Peer, RequestContext, RoleServer, RxJsonRpcMessage,
    SubscriptionContext, SubscriptionSink, TxJsonRpcMessage, serve_directly_with_ct,
};
use rmcp::transport::Transport;
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::{ErrorData, ServerHandler, Service};
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore, SemaphorePermit, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::level_filters::LevelFilter;
use tracing::{Instrument, Span, debug, error, warn};

use super::McpServer;
use super::answer;
use crate::domain::Principal;
use crate::mcp::notifications::{Inbox, Outbox};
use crate::mcp::protocol::{SERVER_NAME, SERVER_VERSION};
use crate::mcp::refusals;
use crate::mcp::request_meta::{RequestMeta, keys};
use crate::mcp::session_context::SessionContext;
use crate::mcp::subscriptions::{SubscriptionFilter as RegistryFilter, SubscriptionRegistry};

/// The revisions the SDK may serve. One entry, by the owner's rule: this
/// server speaks MCP 2026-07-28 and nothing older. The SDK refuses a request
/// that names another revision (`-32022`) and can agree to no `initialize`.
const SUPPORTED_VERSIONS: &[ProtocolVersion] = &[ProtocolVersion::V_2026_07_28];

/// Capacity of the notification channel of one request or one subscription.
const NOTIFICATION_BUFFER: usize = 100;

/// Longest text of a request id written to the log.
const LOGGED_ID_CHARS: usize = 64;

/// Subscriptions one connection may hold open at once.
///
/// A subscription is the one request that lasts for as long as its client
/// wants. Its bound is below the window of its connection ([`ServedLines`]),
/// so that a connection can never fill that window with requests that only
/// a line the server has stopped reading could end.
///
/// Over HTTP, where a subscription is a request of its own, it is how many
/// one caller may hold open.
pub(crate) const SUBSCRIPTIONS_PER_CONNECTION: usize = 16;

/// Resources one `subscriptions/listen` may name, in no more than
/// [`RESOURCE_BYTES_ON_A_SUBSCRIPTION`] bytes of URIs.
///
/// The SDK narrows what a listen asks to what is accepted, then to what the
/// capabilities advertise, by looking every URI of one list up in the
/// other: the square of the list, each comparison as long as the URIs it
/// compares, on the thread that serves the request and before any
/// acknowledgement, where nothing interrupts it. Timed on that loop, on one
/// core: 8 s for the 58 000 short URIs a body of 1 MiB holds, a quarter of
/// a second for 1024 URIs that fill a line of 16 MiB, and 4 ms for 1024
/// URIs of 256 bytes, the most the two figures let through. A listen that
/// names more is refused, and a client that watches more opens a second
/// subscription.
pub(crate) const RESOURCES_ON_A_SUBSCRIPTION: usize = 1024;

/// Bytes the URIs of one `subscriptions/listen` may come to, all together:
/// 256 KiB, a quarter of a kibibyte for each of the resources it may name.
pub(crate) const RESOURCE_BYTES_ON_A_SUBSCRIPTION: usize = 262_144;

/// Requests of one connection that may be in flight beyond the commands
/// `limits.max_concurrent_commands` lets run and the subscriptions it may
/// hold: those waiting for a slot, and `tasks/*`, which take none.
const WAITING_REQUESTS_PER_CONNECTION: usize = 16;

/// How the ids [`ServedLines`] mints begin. What follows is a number.
///
/// The SDK alone reads them. A client that named one could reach no request
/// by it: its requests are known by the ids it chose itself.
const OWN_ID_PREFIX: &str = "bridge-mcp/request/";

/// The handshake of the older revisions, which this server refuses.
const INITIALIZE_METHOD: &str = "initialize";

/// The methods this server serves whose params can fail to fit them.
/// `server/discover` and the four lists are not here: the SDK reads them
/// whatever their params hold. Pinned by a test that sends each of these with
/// params that do not fit it.
const METHODS_WITH_PARAMS: &[&str] = &[
    "tools/call",
    "prompts/get",
    "resources/read",
    "completion/complete",
    "tasks/get",
    "tasks/update",
    "tasks/cancel",
    "subscriptions/listen",
];

/// The most the SDK may log: the prefix of the targets of its events, and
/// their ceiling.
///
/// The SDK logs what it reads and what it writes: each notification whole at
/// INFO, with the id and the reason of a cancellation; each error it answers
/// at WARN; each request and each result whole at DEBUG; every message at
/// TRACE. The arguments of a tool call are command lines, paths and
/// passwords. Of a request this server logs what its own lines choose to
/// (the tool, the host, the command), and the SDK must add nothing to it. So
/// the SDK logs its faults and nothing else: at ERROR it writes the text of
/// an I/O or serialization error, a size limit, a task that panicked, never
/// a message.
///
/// [`crate::telemetry`] applies it to every layer, and no `RUST_LOG` lifts
/// it. The wire tests of this file send a marked message for each way of
/// `SAID` and read the log: an SDK that moves its events is noticed there.
pub(crate) const LOG_CEILING: (&str, LevelFilter) = ("rmcp", LevelFilter::ERROR);

/// What a request may do besides being answered, and who it comes from. A
/// property of the transport, fixed when its handler is built.
#[derive(Clone)]
enum Exchange {
    /// The request's `_meta` is honoured in full. Its notifications (progress,
    /// the logs it asked for, the status of a task it started) go back to its
    /// caller, and a tool may ask the client for input and be called again
    /// with the answer: the confirmation of a destructive tool, roots,
    /// sampling.
    Full {
        /// The one caller of the connection: every request on it is theirs.
        caller: Principal,
    },
    /// The request gets its answer and nothing else. A tool sees no client
    /// capability: a destructive tool is refused while
    /// `security.require_elicitation_on_destructive` is on, a call is never
    /// turned into a task, and no notification is sent.
    AnswerOnly {
        /// Each request has a caller of its own.
        caller: CallerOf,
    },
}

/// How a transport that serves each request on its own tells the caller of
/// one, from what it attached to the request before the SDK took it. `None`
/// when it could identify nobody.
pub type CallerOf = fn(&Extensions) -> Option<Principal>;

/// The server, as the SDK sees it: one value per connection (stdio, daemon
/// socket) or per request (stateless Streamable HTTP).
#[derive(Clone)]
pub struct BridgeHandler {
    server: Arc<McpServer>,
    exchange: Exchange,
    /// Output limit set at run time by a tool (`ssh_config_set`), for the
    /// connection this handler serves. The protocol is stateless; this is a
    /// setting of the connection, not something read back from a request.
    runtime_max_output: Arc<RwLock<Option<usize>>>,
}

impl BridgeHandler {
    /// Bind `server` to one connection whose client is a program the
    /// operator started on this machine (stdio, the daemon socket): a request
    /// may notify its caller, and a tool may ask that client for input.
    ///
    /// `caller` is who that client is, as the transport established it.
    #[must_use]
    pub fn new(server: Arc<McpServer>, caller: Principal) -> Self {
        Self {
            server,
            exchange: Exchange::Full { caller },
            runtime_max_output: Arc::new(RwLock::new(None)),
        }
    }

    /// Bind `server` to a transport whose requests get their answer and
    /// nothing else: Streamable HTTP.
    ///
    /// This is what the HTTP transport has done in every release, where a
    /// tool was given no session at all. The consequence that matters is a
    /// security one: over HTTP a destructive tool cannot be confirmed, so it
    /// is refused outright while `security.require_elicitation_on_destructive`
    /// is on. The SDK's transport could carry the confirmation round trip,
    /// and progress, and tasks. Who may confirm a destructive tool from the
    /// network is a decision about the security policy, not about the
    /// transport, and serving this transport from the SDK does not take it.
    /// Knowing the caller does not take it either: `caller` says who asks,
    /// which is what `tasks/*` needs to answer, and not what they may do.
    #[must_use]
    pub fn answer_only(server: Arc<McpServer>, caller: CallerOf) -> Self {
        Self {
            server,
            exchange: Exchange::AnswerOnly { caller },
            runtime_max_output: Arc::new(RwLock::new(None)),
        }
    }

    /// Who `context` is the request of, if its transport could tell.
    fn caller(&self, context: &RequestContext<RoleServer>) -> Option<Principal> {
        match &self.exchange {
            Exchange::Full { caller } => Some(caller.clone()),
            Exchange::AnswerOnly { caller } => caller(&context.extensions),
        }
    }

    /// Serve one byte-stream connection (stdio, a connection of the daemon
    /// socket), one JSON-RPC message per line, until its input ends or
    /// `shutdown` is cancelled.
    ///
    /// The SDK reads, frames and dispatches. When the input ends it lets the
    /// calls in flight answer for a few seconds, then cancels what is left.
    ///
    /// `shutdown` may be shared by every connection of a listener: this
    /// connection ending does not cancel it.
    pub async fn serve_stream<R, W>(self, reader: R, writer: W, shutdown: &CancellationToken)
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let commands = self
            .server
            .config
            .read()
            .await
            .limits
            .max_concurrent_commands;
        let window = commands
            .saturating_add(SUBSCRIPTIONS_PER_CONNECTION)
            .saturating_add(WAITING_REQUESTS_PER_CONNECTION);
        let transport = ServedLines::new(AsyncRwTransport::new_server(reader, writer), window);
        // A child, because the SDK cancels the token it is given when the
        // connection it serves ends.
        let running = serve_directly_with_ct::<RoleServer, _, _, _, _>(
            OnAStream {
                handler: self,
                subscriptions: Mutex::default(),
            },
            transport,
            None,
            shutdown.child_token(),
        );
        match running.waiting().await {
            Ok(reason) => debug!(?reason, "connection ended"),
            Err(error) => error!(%error, "the task serving a connection failed"),
        }
    }

    /// The per-request bundle the application handlers read: the caller of
    /// this request, its `_meta` envelope and where its notifications go.
    fn session(
        &self,
        caller: &Principal,
        context: &RequestContext<RoleServer>,
        notification_tx: Outbox,
    ) -> SessionContext {
        let mut params = Map::new();
        if let Ok(meta) = serde_json::to_value(&context.meta) {
            params.insert("_meta".to_owned(), meta);
        }
        let request_meta = RequestMeta::from_params(Some(&Value::Object(params)));
        SessionContext {
            principal: caller.clone(),
            notification_tx,
            runtime_max_output: Arc::clone(&self.runtime_max_output),
            request_meta: Some(Arc::new(request_meta)),
        }
    }

    /// A session for a request that sends no notification of its own: what a
    /// handler would send on it goes nowhere, as nobody reads the channel.
    fn quiet_session(
        &self,
        caller: &Principal,
        context: &RequestContext<RoleServer>,
    ) -> SessionContext {
        let (notification_tx, _unread) = mpsc::channel(1);
        self.session(caller, context, notification_tx)
    }

    /// One slot of `limits.max_concurrent_commands`, held for the request.
    ///
    /// A request waits here while every slot is taken. If it is cancelled
    /// while it waits (by its client, or because its connection ended) it
    /// gives up its place and never starts.
    async fn permit(
        &self,
        context: &RequestContext<RoleServer>,
    ) -> Result<SemaphorePermit<'_>, ErrorData> {
        tokio::select! {
            biased;
            () = context.ct.cancelled() => Err(refusals::cancelled()),
            permit = self.server.concurrent_limit.acquire() => permit
                .map_err(|_| ErrorData::internal_error("the server is shutting down", None)),
        }
    }
}

/// The SDK service of a byte-stream connection: [`BridgeHandler`], with the
/// rule that every request carries its envelope.
///
/// Why this is not left to the SDK. Over HTTP its transport refuses a request
/// without the envelope. On a byte stream the SDK knows two ways to open a
/// connection, and neither fits a server that speaks 2026-07-28 only:
///
/// - `serve`, whose opening loop is written for clients that may begin with
///   `initialize`: until a first valid request arrives it answers a `ping`
///   with a result, ends the connection on an `initialize` it refuses, and
///   ends it on a first message that is a notification;
/// - `serve_directly`, which has no opening loop, and takes a request whose
///   `_meta` names no revision for a request of a session opened by
///   `initialize`: it serves it, without the envelope.
///
/// So the connection is served directly, and the one check the SDK then
/// leaves out is made here: a request missing a required key of the envelope
/// is malformed, `-32602`, in the SDK's own wording. With it, every request
/// reaches the SDK naming its revision, and the SDK applies the rules of
/// 2026-07-28 to it: `ping` does not exist, another revision is `-32022`.
/// `initialize` is exempt, as it has no envelope by construction; it reaches
/// [`BridgeHandler::initialize`], which refuses it, and the connection goes
/// on.
///
/// One result is completed here as well. The SDK builds the acknowledgement
/// of `tasks/update` and `tasks/cancel` itself, from a handler that returns
/// nothing, and leaves out the identity every other result of this server
/// carries in its `_meta`. Tasks exist on a byte stream only (an answer-only
/// exchange never starts one), so this is where the acknowledgement gets it.
///
/// And one bound is kept here: a connection holds at most
/// [`SUBSCRIPTIONS_PER_CONNECTION`] subscriptions open. One more is refused,
/// `-32600`, before the SDK acknowledges it.
struct OnAStream {
    handler: BridgeHandler,
    /// The subscriptions this connection holds open.
    subscriptions: Mutex<OpenSubscriptions>,
}

/// The subscriptions a connection holds open, each with the token that
/// cancels its request.
///
/// A subscription counts from the moment it is taken in until the SDK
/// returns from serving it, or until its request is cancelled, whichever
/// comes first. The SDK cancels the token as it reads the cancellation,
/// before it reads the next line, and the cancelled handler leaves only
/// when it is next polled: counted until then, the subscription a client
/// has just ended would have its next one refused for holding one too many.
///
/// So the bound is on the subscriptions whose request is not cancelled. A
/// cancelled one that has not returned yet is a request in flight like any
/// other, bounded with them by the window of the connection: the SDK
/// narrows its filter and writes its acknowledgement without watching the
/// token, and the second waits for a client that does not read.
#[derive(Default)]
struct OpenSubscriptions {
    /// What the next subscription is known by here.
    next: u64,
    open: Vec<(u64, CancellationToken)>,
}

/// The place of one subscription among those of its connection. Dropped, it
/// gives the place back.
struct SubscriptionSlot<'a> {
    among: &'a Mutex<OpenSubscriptions>,
    known_by: u64,
}

impl Drop for SubscriptionSlot<'_> {
    fn drop(&mut self) {
        self.among
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .open
            .retain(|(known_by, _)| *known_by != self.known_by);
    }
}

impl OpenSubscriptions {
    /// The place of one more subscription among those of a connection: that
    /// of the request `cancelled` cancels.
    ///
    /// # Errors
    ///
    /// `-32600` when the connection already holds
    /// [`SUBSCRIPTIONS_PER_CONNECTION`] subscriptions whose request is not
    /// cancelled.
    fn slot<'a>(
        among: &'a Mutex<Self>,
        cancelled: &CancellationToken,
    ) -> Result<SubscriptionSlot<'a>, ErrorData> {
        let mut held = among.lock().unwrap_or_else(PoisonError::into_inner);
        held.open.retain(|(_, request)| !request.is_cancelled());
        if held.open.len() >= SUBSCRIPTIONS_PER_CONNECTION {
            return Err(ErrorData::invalid_request(
                format!(
                    "this connection already holds {SUBSCRIPTIONS_PER_CONNECTION} \
                     subscriptions: end one before opening another"
                ),
                None,
            ));
        }
        let known_by = held.next;
        held.next = held.next.wrapping_add(1);
        held.open.push((known_by, cancelled.clone()));
        Ok(SubscriptionSlot { among, known_by })
    }
}

/// Whether `request` is an `initialize`, read by the SDK as such or not: one
/// whose params the older revisions themselves would refuse is a custom
/// request to the SDK.
fn is_initialize(request: &ClientRequest) -> bool {
    match request {
        ClientRequest::InitializeRequest(_) => true,
        ClientRequest::CustomRequest(custom) => custom.method == INITIALIZE_METHOD,
        _ => false,
    }
}

impl Service<RoleServer> for OnAStream {
    async fn handle_request(
        &self,
        request: ClientRequest,
        context: RequestContext<RoleServer>,
    ) -> Result<ServerResult, ErrorData> {
        if !is_initialize(&request) {
            let missing = context
                .meta
                .missing_required_keys(&ProtocolVersion::V_2026_07_28);
            if !missing.is_empty() {
                return Err(ErrorData::invalid_params(
                    format!(
                        "request _meta is missing or has malformed required fields: {}",
                        missing.join(", ")
                    ),
                    None,
                ));
            }
        }
        // Held until the SDK returns from serving the subscription. Its
        // request cancelled, it no longer counts: see `OpenSubscriptions`.
        let _subscription = if matches!(request, ClientRequest::SubscriptionsListenRequest(_)) {
            Some(OpenSubscriptions::slot(&self.subscriptions, &context.ct)?)
        } else {
            None
        };
        let mut result = Service::handle_request(&self.handler, request, context).await?;
        if let ServerResult::TaskAckResult(acknowledgement) = &mut result {
            acknowledgement
                .meta
                .get_or_insert_default()
                .0
                .entry(keys::SERVER_INFO)
                .or_insert_with(answer::server_info);
        }
        Ok(result)
    }

    async fn handle_notification(
        &self,
        notification: ClientNotification,
        context: NotificationContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        Service::handle_notification(&self.handler, notification, context).await
    }

    fn get_info(&self) -> ServerConfig {
        ServerHandler::get_info(&self.handler)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        ServerHandler::supported_protocol_versions(&self.handler)
    }
}

/// The SDK's line transport, as this server serves a connection: with three
/// rules about the requests read from it.
///
/// # It is read no faster than it is served
///
/// The SDK starts a task for each request it reads, and queues each answer
/// it writes until the client has read it, with no bound on either. A client
/// that writes requests faster than they are served, or that does not read
/// its answers, would have the server hold every one of them. What has to
/// stop is the reading: at most `window` requests are in flight, and one read
/// while the window is full waits in `waiting`, with nothing read behind it.
///
/// A request holds its place ([`Place`]) from the line that carries it until
/// both ends of it are over: its handler has returned, and its answer is
/// written, or its client has cancelled it. Anything that is not a request
/// is passed on as it is read, so a client that stays within the window can
/// always cancel what it asked. Past the window it cannot: its cancellation
/// is behind the request that waits, and is read when a place is free.
///
/// # The SDK knows each request by an id minted here
///
/// The SDK keeps what it knows of a request under the id its client chose,
/// and forgets a request the moment its client cancels it, while its handler
/// still runs. What that handler writes afterwards is then taken for the
/// business of whatever request the client sent next under the same id: its
/// answer would answer the newer request, and cancel it; a notification of
/// the subscription it was would be delivered as one of the newer
/// subscription. The SDK cannot tell the two requests apart, and offers no
/// way to learn when it is done with one.
///
/// So the id a client chose never reaches the SDK as the id of a request.
/// Each request is handed to it under an id minted here and never used twice
/// on the connection ([`OWN_ID_PREFIX`]), and what the SDK writes is given
/// the id of the client back on its way out ([`ServedLines::outgoing`]).
/// What names a request that is no longer in flight is not written. Nothing
/// a request still writes after its end can then be taken for the business
/// of another, whatever the order the SDK takes its events in: no other
/// request ever has its id.
///
/// A request is in flight from the line that carries it until its answer is
/// handed to this transport, or the line that cancels it is read. Its id is
/// free from that moment, though its place may not be yet. A request that
/// reuses the id of a request in flight is ignored: its client could not
/// tell the two answers apart.
///
/// The SDK still cancels. This transport gives it a cancellation under the
/// id it knows the request by, and keeps back one that names no request in
/// flight, which the SDK would look up among its own. A response from the
/// client and a cancellation that names nothing are passed as they are read:
/// they could only name a request this server sent, and it sends none.
///
/// # Its subscriptions end with its input
///
/// The revision says a subscription ends when its transport closes, and that
/// such an end "carries no response": the completion result is for a
/// subscription the SERVER ends. The SDK, when the input ends, keeps the
/// connection open for the calls in flight, up to a few seconds, so that a
/// client which wrote its requests and closed its end still reads their
/// answers. A `subscriptions/listen` is in flight for as long as its client
/// wants it, so an idle connection with one subscription open would take
/// those seconds to end, and a stdio server would outlive its client by as
/// much. So when the input ends, the subscriptions open on it are cancelled,
/// as `notifications/cancelled` from their client would cancel them: that is
/// what the SDK already knows how to do without answering.
struct ServedLines<T> {
    lines: T,
    /// One permit for each place in the window.
    window: Arc<Semaphore>,
    /// The requests read from this connection and neither cancelled by its
    /// client nor answered since, in the order they were read.
    in_flight: Vec<InFlight>,
    /// How many ids this connection has minted.
    minted: u64,
    /// A request read while the window was full.
    waiting: Option<RxJsonRpcMessage<RoleServer>>,
    input_ended: bool,
}

struct InFlight {
    /// The id its client chose.
    client: RequestId,
    /// The id the SDK knows it by.
    own: RequestId,
    /// Whether it is a `subscriptions/listen`.
    subscription: bool,
    /// The transport's copy of its place.
    place: Place,
}

/// The place a request holds in the window of its connection, free again
/// once every copy of it is dropped.
///
/// One copy stays with the transport, until the answer is written or the
/// request cancelled. The other travels with the request ([`Admission`]).
#[derive(Clone)]
struct Place {
    _permit: Arc<OwnedSemaphorePermit>,
}

/// What a request carries from its transport to its handler: the SDK moves
/// what a request carries into the context of its handler, and drops that
/// context when the handler returns.
#[derive(Clone)]
struct Admission {
    /// The id its client chose. The context names the one minted for it.
    client: RequestId,
    _place: Place,
}

/// Whether `id` is one [`ServedLines`] minted.
fn is_own(id: &RequestId) -> bool {
    matches!(id, RequestId::String(text) if text.starts_with(OWN_ID_PREFIX))
}

impl<T> ServedLines<T> {
    /// `lines`, with at most `window` requests in flight.
    fn new(lines: T, window: usize) -> Self {
        Self {
            lines,
            window: Arc::new(Semaphore::new(window.min(Semaphore::MAX_PERMITS))),
            in_flight: Vec::new(),
            minted: 0,
            waiting: None,
            input_ended: false,
        }
    }

    /// An id no request of this connection was given, or `None` once there
    /// is none left.
    fn mint(&mut self) -> Option<RequestId> {
        let own = RequestId::String(format!("{OWN_ID_PREFIX}{}", self.minted).into());
        self.minted = self.minted.checked_add(1)?;
        Some(own)
    }

    /// The request the SDK answers under `own`, no longer in flight from
    /// here on.
    fn answered(&mut self, own: &RequestId) -> Option<InFlight> {
        let at = self.in_flight.iter().position(|known| known.own == *own)?;
        Some(self.in_flight.remove(at))
    }

    /// The id its client chose for the subscription the SDK knows as `own`,
    /// while it is open.
    fn subscriber(&self, own: &RequestId) -> Option<RequestId> {
        self.in_flight
            .iter()
            .find(|known| known.subscription && known.own == *own)
            .map(|known| known.client.clone())
    }

    /// The request `client` names is cancelled by its client: the id the SDK
    /// knows it by, or `None` when no request in flight has that id.
    ///
    /// Its id is free at once. Its place is not: the transport gives up its
    /// copy here, and the handler holds the other until it returns.
    fn cancelled(&mut self, client: &RequestId) -> Option<RequestId> {
        let at = self
            .in_flight
            .iter()
            .position(|known| known.client == *client)?;
        Some(self.in_flight.remove(at).own)
    }

    /// The cancellation of one subscription still open, or `None` once there
    /// is none left: the end of the input, as the SDK reads it.
    fn cancel_next_subscription(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        let last = self
            .in_flight
            .iter()
            .rposition(|known| known.subscription)?;
        let own = self.in_flight.remove(last).own;
        Some(JsonRpcMessage::notification(
            ClientNotification::CancelledNotification(CancelledNotification::new(
                CancelledNotificationParam::new(Some(own), Some("the connection ended".to_owned())),
            )),
        ))
    }

    /// `item` as its client is to read it, with the place of the request it
    /// answers. `None` when it names a request that is no longer in flight:
    /// it is not to be written.
    ///
    /// These are all the places where the SDK's model holds the id of a
    /// request a client made: the id of a response and of an error, the
    /// subscription a notification belongs to (in its `_meta`, and in the
    /// result that ends it), and the request a cancellation names. An SDK
    /// that wrote one anywhere else would send a client an id minted here:
    /// the tests of this module look for one in every line the server writes
    /// (`Wire::read`).
    fn outgoing(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> Option<(TxJsonRpcMessage<RoleServer>, Option<Place>)> {
        match item {
            JsonRpcMessage::Response(mut response) => {
                let request = self.answered(&response.id)?;
                if let ServerResult::SubscriptionsListenResult(ended) = &mut response.result {
                    ended.meta.set_subscription_id(request.client.clone());
                }
                response.id = request.client;
                Some((JsonRpcMessage::Response(response), Some(request.place)))
            }
            JsonRpcMessage::Error(mut error) => {
                // An error that names no request answers a line in which
                // none could be read.
                let Some(own) = &error.id else {
                    return Some((JsonRpcMessage::Error(error), None));
                };
                let request = self.answered(own)?;
                error.id = Some(request.client);
                Some((JsonRpcMessage::Error(error), Some(request.place)))
            }
            JsonRpcMessage::Notification(mut notification) => {
                let stamped = notification.notification.get_meta().subscription_id();
                if let Some(own) = stamped {
                    let client = self.subscriber(&own)?;
                    notification
                        .notification
                        .get_meta_mut()
                        .set_subscription_id(client);
                }
                // A server of this revision cancels a subscription of its
                // client. Any other id names a request the server sent.
                if let ServerNotification::CancelledNotification(cancelled) =
                    &mut notification.notification
                    && let Some(named) = &mut cancelled.params.request_id
                    && is_own(named)
                {
                    *named = self.subscriber(named)?;
                }
                Some((JsonRpcMessage::Notification(notification), None))
            }
            request @ JsonRpcMessage::Request(_) => Some((request, None)),
        }
    }
}

impl<T: Transport<RoleServer>> Transport<RoleServer> for ServedLines<T> {
    type Error = T::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        let outgoing = self.outgoing(item);
        if outgoing.is_none() {
            debug!("the SDK wrote for a request that is no longer in flight; not written");
        }
        // The place of an answered request is kept until its answer is
        // written: an answer its client has not read is still held here.
        let write = outgoing.map(|(item, place)| (self.lines.send(item), place));
        async move {
            let Some((write, place)) = write else {
                return Ok(());
            };
            let outcome = write.await;
            drop(place);
            outcome
        }
    }

    /// The SDK polls this in a `select!` and drops it when another branch is
    /// ready first. Nothing is lost then: a request waiting for its place
    /// waits in `self`.
    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        if self.input_ended {
            return self.cancel_next_subscription();
        }
        while self.waiting.is_none() {
            let Some(mut message) = self.lines.receive().await else {
                self.input_ended = true;
                return self.cancel_next_subscription();
            };
            match &mut message {
                JsonRpcMessage::Request(request) => {
                    if self
                        .in_flight
                        .iter()
                        .any(|known| known.client == request.id)
                    {
                        warn!(
                            id = ?LoggedId(&request.id),
                            "a request reuses the id of a request still in flight; ignored"
                        );
                        continue;
                    }
                    self.waiting = Some(message);
                }
                JsonRpcMessage::Notification(notification) => {
                    if let ClientNotification::CancelledNotification(cancelled) =
                        &mut notification.notification
                        && let Some(named) = &mut cancelled.params.request_id
                    {
                        let Some(own) = self.cancelled(named) else {
                            debug!("a cancellation names no request in flight; ignored");
                            continue;
                        };
                        *named = own;
                    }
                    return Some(message);
                }
                JsonRpcMessage::Response(_) | JsonRpcMessage::Error(_) => return Some(message),
            }
        }
        // The window is never closed. Were it, nothing more could be served:
        // the end of the input, as the SDK reads it. So is a connection that
        // has no id left to give.
        let permit = Arc::clone(&self.window).acquire_owned().await.ok()?;
        let own = self.mint()?;
        let mut message = self.waiting.take()?;
        if let JsonRpcMessage::Request(request) = &mut message {
            let place = Place {
                _permit: Arc::new(permit),
            };
            let client = std::mem::replace(&mut request.id, own.clone());
            request.request.extensions_mut().insert(Admission {
                client: client.clone(),
                _place: place.clone(),
            });
            self.in_flight.push(InFlight {
                client,
                own,
                subscription: matches!(
                    request.request,
                    ClientRequest::SubscriptionsListenRequest(_)
                ),
                place,
            });
        }
        Some(message)
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.lines.close()
    }
}

/// The id its client chose for the request. On a byte stream the context
/// names the id [`ServedLines`] minted for it; over HTTP, where each request
/// is served on its own, the context names the client's.
fn client_id(context: &RequestContext<RoleServer>) -> &RequestId {
    context
        .extensions
        .get::<Admission>()
        .map_or(&context.id, |admission| &admission.client)
}

fn request_span(context: &RequestContext<RoleServer>, method: &'static str) -> Span {
    tracing::info_span!("mcp.request", id = ?LoggedId(client_id(context)), method)
}

/// The id of a request, as a log field. A client chooses its ids: a text one
/// is written quoted and escaped, so that it reads as one value whatever it
/// holds, and cut short.
struct LoggedId<'id>(&'id RequestId);

impl std::fmt::Debug for LoggedId<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            RequestId::Number(number) => write!(f, "{number}"),
            RequestId::String(text) => {
                let mut rest = text.chars();
                let shown: String = rest.by_ref().take(LOGGED_ID_CHARS).collect();
                write!(f, "{shown:?}")?;
                if rest.next().is_some() {
                    f.write_str("…")?;
                }
                Ok(())
            }
        }
    }
}

/// The `params` object an application handler expects, rebuilt from the
/// SDK's typed params. `_meta` is taken from the request context: that is
/// where the SDK keeps the envelope it validated.
fn params_of<T: Serialize>(
    request: &T,
    context: &RequestContext<RoleServer>,
) -> Result<Value, ErrorData> {
    let mut params = serde_json::to_value(request).map_err(|error| {
        ErrorData::internal_error(
            format!("request params could not be re-encoded: {error}"),
            None,
        )
    })?;
    if let Value::Object(map) = &mut params
        && let Ok(meta) = serde_json::to_value(&context.meta)
    {
        map.insert("_meta".to_owned(), meta);
    }
    Ok(params)
}

/// Hand one notification of a request's channel to the SDK peer. A peer
/// that no longer takes notifications loses it: its client is gone.
async fn forward(peer: &Peer<RoleServer>, notification: ServerNotification) {
    let _ = peer.send_notification(notification).await;
}

/// Forward to its caller what a request queues for it, until `answered` is
/// cancelled and the queue is empty: what a call queued before it answered
/// goes out before its answer.
///
/// Returns the queue, for what a task may still send after the answer. Or
/// `None` when `cancelled` is first, by the client or because its connection
/// ended: the answer will not be written, and a client that does not read
/// must not keep the request open.
async fn forward_until(
    peer: &Peer<RoleServer>,
    mut notifications: Inbox,
    answered: &CancellationToken,
    cancelled: &CancellationToken,
) -> Option<Inbox> {
    let forwarding = async move {
        loop {
            tokio::select! {
                biased;
                Some(message) = notifications.recv() => {
                    forward(peer, message).await;
                }
                () = answered.cancelled() => break,
            }
        }
        notifications
    };
    tokio::select! {
        biased;
        () = cancelled.cancelled() => None,
        notifications = forwarding => Some(notifications),
    }
}

/// What of `requested` this server serves: every topic, and the resources
/// whose scheme has a reader.
///
/// The three topics are named one by one: a topic the SDK's model comes to
/// hold and this server does not publish is not acknowledged.
///
/// Of a listen that names more than a subscription holds
/// (`more_than_a_subscription_holds`) no resource is accepted, and this
/// function copies none: the SDK looks what is accepted up in the whole of
/// what was asked, so its work follows the length of the request, which
/// keeping the first of them would not shorten. [`BridgeHandler::listen`]
/// then refuses that listen.
fn served_filter(requested: &SubscriptionFilter, schemes: &[&str]) -> SubscriptionFilter {
    let mut served = SubscriptionFilter::default();
    served.tools_list_changed = requested.tools_list_changed;
    served.prompts_list_changed = requested.prompts_list_changed;
    served.resources_list_changed = requested.resources_list_changed;
    served.resource_subscriptions = requested
        .resource_subscriptions
        .as_ref()
        .filter(|_| more_than_a_subscription_holds(requested).is_none())
        .map(|uris| {
            RegistryFilter {
                resource_subscriptions: uris.clone(),
                ..RegistryFilter::default()
            }
            .restricted_to_schemes(schemes)
            .resource_subscriptions
        });
    served
}

/// What `requested` names when that is more than a subscription holds: its
/// resources, and the bytes of their URIs. `None` when it fits
/// [`RESOURCES_ON_A_SUBSCRIPTION`] and [`RESOURCE_BYTES_ON_A_SUBSCRIPTION`].
fn more_than_a_subscription_holds(requested: &SubscriptionFilter) -> Option<(usize, usize)> {
    let uris = requested.resource_subscriptions.as_deref()?;
    let bytes = uris
        .iter()
        .fold(0_usize, |bytes, uri| bytes.saturating_add(uri.len()));
    (uris.len() > RESOURCES_ON_A_SUBSCRIPTION || bytes > RESOURCE_BYTES_ON_A_SUBSCRIPTION)
        .then_some((uris.len(), bytes))
}

/// The filter `SubscriptionRegistry` matches publications against.
fn registry_filter(accepted: &SubscriptionFilter) -> RegistryFilter {
    RegistryFilter {
        tools_list_changed: accepted.tools_list_changed.unwrap_or(false),
        prompts_list_changed: accepted.prompts_list_changed.unwrap_or(false),
        resources_list_changed: accepted.resources_list_changed.unwrap_or(false),
        resource_subscriptions: accepted.resource_subscriptions.clone().unwrap_or_default(),
    }
}

/// Hand one publication of the registry to the subscription stream, which
/// names the subscription in it. Returns `false` once the stream no longer
/// takes it.
///
/// The registry publishes for a subscription only what its filter accepted,
/// and the sink refuses anything else: a refusal ends the stream like a
/// closed one, since what the registry holds for it is no longer what the
/// client was acknowledged.
async fn deliver(sink: &SubscriptionSink, notification: ServerNotification) -> bool {
    match sink.send(notification).await {
        Ok(()) => true,
        Err(error) => {
            debug!(%error, "subscription stream no longer takes notifications");
            false
        }
    }
}

/// An entry of `SubscriptionRegistry`, removed when the stream ends, however
/// it ends: the SDK drops the `listen` future of a client that went away.
struct Registration<'a> {
    registry: &'a SubscriptionRegistry,
    notification_tx: Outbox,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let _ = self.registry.remove_for_tx(&self.notification_tx);
    }
}

impl ServerHandler for BridgeHandler {
    /// What the SDK reads synchronously: the capabilities it gates `tasks/*`
    /// and subscription filters on. `server/discover` does not come through
    /// here, it has its own handler below.
    fn get_info(&self) -> ServerConfig {
        // The host count only decides whether the `multi-host` extension is
        // listed, and nothing the SDK gates on depends on it. The lock is
        // only ever taken for writing by a configuration reload.
        let host_count = self
            .server
            .config
            .try_read()
            .map_or(0, |config| config.hosts.len());
        let declared = McpServer::capabilities(Some(McpServer::server_extensions(host_count)));
        let capabilities =
            answer::recode::<_, ServerCapabilities>(&declared).unwrap_or_else(|error| {
                warn!(%error, "declared capabilities do not fit the protocol model");
                ServerCapabilities::default()
            });
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new(SERVER_NAME, SERVER_VERSION))
            .with_protocol_version(ProtocolVersion::V_2026_07_28)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(SUPPORTED_VERSIONS)
    }

    /// The Legacy handshake, refused: `-32601`, naming the revision this
    /// server speaks (see `McpServer::handle_initialize`).
    fn initialize(
        &self,
        request: InitializeRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<InitializeResult, ErrorData>> + MaybeSendFuture + '_ {
        let params = json!({ "protocolVersion": request.protocol_version.as_str() });
        std::future::ready(Err(McpServer::handle_initialize(Some(&params))))
    }

    /// A request the SDK could not read as one of the methods it knows. Its
    /// model reads a request by trying each method in turn, so this is one of
    /// three things:
    ///
    /// - a method this server serves, with params that do not fit it (a
    ///   `tools/call` without a `name`): a malformed request, `-32602`. The
    ///   SDK's own answer here is `-32601`, which tells a client that a
    ///   method it has just used does not exist;
    /// - an `initialize` whose params the older revisions themselves would
    ///   refuse: the same refusal as any `initialize`, naming the revision
    ///   to use;
    /// - a method this server does not have: `-32601`, as the SDK answers it.
    fn on_custom_request(
        &self,
        request: CustomRequest,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<CustomResult, ErrorData>> + MaybeSendFuture + '_ {
        let CustomRequest { method, params, .. } = request;
        let refusal = if method == INITIALIZE_METHOD {
            McpServer::handle_initialize(params.as_ref())
        } else if METHODS_WITH_PARAMS.contains(&method.as_str()) {
            ErrorData::invalid_params(
                format!("the params of this request do not fit {method}"),
                None,
            )
        } else {
            ErrorData::new(ErrorCode::METHOD_NOT_FOUND, method, None)
        };
        std::future::ready(Err(refusal))
    }

    async fn discover(
        &self,
        context: RequestContext<RoleServer>,
    ) -> Result<DiscoverResult, ErrorData> {
        let span = request_span(&context, "server/discover");
        async {
            let _permit = self.permit(&context).await?;
            let session = match &self.exchange {
                Exchange::Full { caller } => Some(self.quiet_session(caller, &context)),
                Exchange::AnswerOnly { .. } => None,
            };
            self.server.handle_discover(session.as_ref()).await
        }
        .instrument(span)
        .await
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let span = request_span(&context, "tools/list");
        async {
            let _permit = self.permit(&context).await?;
            let params = request
                .and_then(|params| params.cursor)
                .map(|cursor| json!({ "cursor": cursor }));
            self.server.handle_tools_list(params.as_ref()).await
        }
        .instrument(span)
        .await
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let span = request_span(&context, "tools/call");
        async {
            let permit = self.permit(&context).await?;
            let params = params_of(&request, &context)?;
            let caller = match &self.exchange {
                Exchange::Full { caller } => caller,
                Exchange::AnswerOnly { .. } => {
                    // No session: the tool is given no client capability and
                    // no way to notify. The token still ends the call when
                    // its caller goes away, which over Streamable HTTP is how
                    // a request is cancelled.
                    return self
                        .server
                        .handle_tools_call(Some(params), Some(context.ct.clone()), None)
                        .await;
                }
            };
            let (notification_tx, notifications) = mpsc::channel(NOTIFICATION_BUFFER);
            let session = self.session(caller, &context, notification_tx);

            // The call and the forwarding of what it queues advance together:
            // a client slow to read its notifications delays neither the
            // tool, nor its timeout, nor its cancellation.
            let answered = CancellationToken::new();
            let call = async {
                let response = self
                    .server
                    .handle_tools_call(Some(params), Some(context.ct.clone()), Some(&session))
                    .await;
                // The command is over, and its slot goes back now: what is
                // left is waiting for the client to read, and no other
                // request may wait on that.
                drop(permit);
                drop(session);
                answered.cancel();
                response
            };
            let (response, notifications) = tokio::join!(
                call,
                forward_until(&context.peer, notifications, &answered, &context.ct),
            );

            // A call turned into a task leaves a worker holding a sender: the
            // state of the task follows the answer, until the worker ends
            // and drops it.
            if let Some(mut notifications) = notifications
                && !notifications.is_closed()
            {
                let peer = context.peer.clone();
                tokio::spawn(async move {
                    while let Some(message) = notifications.recv().await {
                        forward(&peer, message).await;
                    }
                });
            }

            response
        }
        .instrument(span)
        .await
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, ErrorData> {
        let span = request_span(&context, "prompts/list");
        async {
            let _permit = self.permit(&context).await?;
            self.server.handle_prompts_list()
        }
        .instrument(span)
        .await
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, ErrorData> {
        let span = request_span(&context, "prompts/get");
        async {
            let _permit = self.permit(&context).await?;
            let params = params_of(&request, &context)?;
            self.server
                .handle_prompts_get(Some(params))
                .await
                .map(GetPromptResponse::from)
        }
        .instrument(span)
        .await
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        let span = request_span(&context, "resources/list");
        async {
            let _permit = self.permit(&context).await?;
            self.server.handle_resources_list().await
        }
        .instrument(span)
        .await
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, ErrorData> {
        let span = request_span(&context, "resources/templates/list");
        async {
            let _permit = self.permit(&context).await?;
            self.server.handle_resource_templates_list()
        }
        .instrument(span)
        .await
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        let span = request_span(&context, "resources/read");
        async {
            let _permit = self.permit(&context).await?;
            let params = params_of(&request, &context)?;
            self.server
                .handle_resources_read(Some(params))
                .await
                .map(ReadResourceResponse::from)
        }
        .instrument(span)
        .await
    }

    async fn complete(
        &self,
        request: CompleteRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CompleteResult, ErrorData> {
        let span = request_span(&context, "completion/complete");
        async {
            let _permit = self.permit(&context).await?;
            let params = params_of(&request, &context)?;
            self.server.handle_completions_complete(Some(params))
        }
        .instrument(span)
        .await
    }

    // `tasks/*` take no slot of the concurrency bound: a client must be able
    // to poll and cancel its tasks while every slot is held by the tools
    // those tasks run. The SDK has already checked that the request declares
    // the tasks extension (`-32021` otherwise).

    async fn get_task(
        &self,
        request: GetTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetTaskResult, ErrorData> {
        let span = request_span(&context, "tasks/get");
        async {
            let params = params_of(&request, &context)?;
            self.server
                .handle_tasks_get(self.caller(&context).as_ref(), Some(params))
                .await
        }
        .instrument(span)
        .await
    }

    async fn update_task(
        &self,
        request: UpdateTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        let span = request_span(&context, "tasks/update");
        async {
            let params = params_of(&request, &context)?;
            self.server
                .handle_tasks_update(self.caller(&context).as_ref(), Some(params))
                .await
        }
        .instrument(span)
        .await
    }

    async fn cancel_task(
        &self,
        request: CancelTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        let span = request_span(&context, "tasks/cancel");
        async {
            let params = params_of(&request, &context)?;
            self.server
                .handle_tasks_cancel(self.caller(&context).as_ref(), Some(params))
                .await
        }
        .instrument(span)
        .await
    }

    /// Every topic is served; a watched resource must be of a scheme this
    /// server has a reader for, and a listen names a bounded number of them
    /// (`served_filter`). The SDK then narrows the answer to what was
    /// asked and to what the capabilities advertise, and acknowledges it,
    /// before [`Self::listen`] is given the subscription.
    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        Some(served_filter(
            requested,
            &self.server.resource_registry.schemes(),
        ))
    }

    /// Hold one `subscriptions/listen` stream open: register it, forward
    /// what the registry publishes for it, until the client ends it.
    ///
    /// # Errors
    ///
    /// `-32602` for a listen that names more than a subscription holds:
    /// more than `RESOURCES_ON_A_SUBSCRIPTION` resources, or more than
    /// `RESOURCE_BYTES_ON_A_SUBSCRIPTION` bytes of URIs. The SDK has
    /// acknowledged it by then, for its topics and no resource: the refusal
    /// ends it, and with it goes the list the SDK would otherwise keep for
    /// as long as the stream stayed open.
    async fn listen(&self, context: SubscriptionContext) -> Result<(), ErrorData> {
        if let Some((resources, bytes)) = more_than_a_subscription_holds(context.requested()) {
            warn!(
                resources,
                bytes, "Refused a subscriptions/listen that names more than a subscription holds"
            );
            return Err(ErrorData::invalid_params(
                format!(
                    "a subscription names at most {RESOURCES_ON_A_SUBSCRIPTION} resources in at \
                     most {RESOURCE_BYTES_ON_A_SUBSCRIPTION} bytes of URIs, and this one names \
                     {resources} in {bytes}"
                ),
                None,
            ));
        }
        let (notification_tx, mut publications) = mpsc::channel(NOTIFICATION_BUFFER);
        self.server
            .subscriptions
            .register(registry_filter(context.accepted()), notification_tx.clone());
        let registration = Registration {
            registry: &self.server.subscriptions,
            notification_tx,
        };

        loop {
            tokio::select! {
                () = context.cancelled() => break,
                message = publications.recv() => {
                    let Some(message) = message else { break };
                    // The client may be slow to read. Its cancellation, or
                    // the end of its connection, does not wait for it.
                    let delivered = tokio::select! {
                        () = context.cancelled() => false,
                        delivered = deliver(context.sink(), message) => delivered,
                    };
                    if !delivered {
                        break;
                    }
                }
            }
        }
        drop(registration);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{
        AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, ReadHalf, WriteHalf,
    };

    use super::super::answer::{Answer, first_difference};
    use super::super::tests::{create_test_server, test_config};
    use super::*;
    use crate::mcp::notifications;
    use crate::mcp::protocol::{SUPPORTED_PROTOCOL_VERSIONS, TaskNotificationParams};
    use crate::mcp::request_meta::keys;
    use crate::mcp::subscriptions::NotificationTopic;

    const WIRE_TIMEOUT: Duration = Duration::from_secs(20);

    /// How long a test waits before it concludes that nothing is coming.
    const SILENCE: Duration = Duration::from_millis(300);

    /// A pipe too small for one message: the server writes only as fast as
    /// the test reads, as it would to a client that is slow to read.
    const NARROW_PIPE: usize = 64;

    /// A client on an in-memory pipe, speaking raw JSON-RPC lines to a
    /// [`BridgeHandler`] served the way production serves a connection
    /// ([`BridgeHandler::serve_stream`]): what goes through it is what a
    /// real client reads on stdio, with no process and no network.
    struct Wire {
        lines: Lines<BufReader<ReadHalf<DuplexStream>>>,
        writer: WriteHalf<DuplexStream>,
        /// The task serving the connection: it ends when the connection does.
        served: tokio::task::JoinHandle<()>,
        next_id: u64,
    }

    impl Wire {
        fn open(server: Arc<McpServer>) -> Self {
            Self::open_as(server, Principal::Stdio)
        }

        /// A connection whose client is `caller`.
        fn open_as(server: Arc<McpServer>, caller: Principal) -> Self {
            Self::serve(BridgeHandler::new(server, caller))
        }

        fn serve(handler: BridgeHandler) -> Self {
            Self::serve_until(handler, CancellationToken::new())
        }

        /// A connection of a listener whose shutdown token is `shutdown`.
        fn serve_until(handler: BridgeHandler, shutdown: CancellationToken) -> Self {
            Self::serve_on(handler, shutdown, 1 << 20)
        }

        /// The same, on a pipe that holds `pipe` bytes in each direction.
        fn serve_on(handler: BridgeHandler, shutdown: CancellationToken, pipe: usize) -> Self {
            let (client_io, server_io) = tokio::io::duplex(pipe);
            let (server_reader, server_writer) = tokio::io::split(server_io);
            let served = tokio::spawn(async move {
                handler
                    .serve_stream(server_reader, server_writer, &shutdown)
                    .await;
            });
            Self::over(client_io, served)
        }

        /// A connection `server` accepts from a transport that names its
        /// client `caller`: served by [`McpServer::serve`], as stdio and the
        /// daemon socket are, where the other constructors build the
        /// handler themselves.
        fn accepted_as(server: Arc<McpServer>, caller: Principal) -> Self {
            use crate::mcp::transport::{Session, Transport};

            /// A transport with one client. A transport is shared between
            /// threads and the streams of a session are not: hence the lock.
            struct OneClient(std::sync::Mutex<Option<Session>>);

            #[async_trait::async_trait]
            impl Transport for OneClient {
                async fn accept(&mut self) -> Option<Session> {
                    self.0.get_mut().ok()?.take()
                }

                async fn shutdown(&self) {}
            }

            let (client_io, server_io) = tokio::io::duplex(1 << 20);
            let (reader, writer) = tokio::io::split(server_io);
            let transport = OneClient(std::sync::Mutex::new(Some(Session::new(
                Box::new(reader),
                Box::new(writer),
                caller,
            ))));
            let accept_loop = tokio::spawn(async move {
                server
                    .serve(transport, None, None)
                    .await
                    .expect("the transport reports no error");
            });
            Self::over(client_io, accept_loop)
        }

        /// The client's end of a connection that `served` serves.
        fn over(client_io: DuplexStream, served: tokio::task::JoinHandle<()>) -> Self {
            let (reader, writer) = tokio::io::split(client_io);
            Self {
                lines: BufReader::new(reader).lines(),
                writer,
                served,
                next_id: 0,
            }
        }

        async fn send(&mut self, message: &Value) {
            let mut line = message.to_string();
            line.push('\n');
            self.writer
                .write_all(line.as_bytes())
                .await
                .expect("the server should still be reading");
        }

        /// Send a request without waiting for its answer; return its id.
        async fn ask(&mut self, method: &str, params: Value) -> Value {
            self.next_id += 1;
            let id = json!(self.next_id);
            self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
                .await;
            id
        }

        async fn notify(&mut self, method: &str, params: Value) {
            self.send(&json!({ "jsonrpc": "2.0", "method": method, "params": params }))
                .await;
        }

        /// One line the server wrote. None may hold an id [`ServedLines`]
        /// minted: those are for the SDK alone.
        fn read(line: &str) -> Value {
            assert!(
                !line.contains(OWN_ID_PREFIX),
                "the server wrote an id of its own minting: {line}"
            );
            serde_json::from_str(line).expect("the server should write one JSON value per line")
        }

        async fn next(&mut self) -> Value {
            let line = tokio::time::timeout(WIRE_TIMEOUT, self.lines.next_line())
                .await
                .expect("the server should write within the timeout")
                .expect("the server output should be readable")
                .expect("the server should not have closed its output");
            Self::read(&line)
        }

        /// What the server writes within [`SILENCE`], if anything.
        async fn next_if_any(&mut self) -> Option<Value> {
            let line = tokio::time::timeout(SILENCE, self.lines.next_line())
                .await
                .ok()?
                .expect("the server output should be readable")?;
            Some(Self::read(&line))
        }

        /// The answer to request `id`, skipping the notifications before it.
        async fn answer_to(&mut self, id: &Value) -> Value {
            loop {
                let message = self.next().await;
                if message.get("id") == Some(id) && message.get("method").is_none() {
                    return message;
                }
            }
        }

        /// End the client's side of the connection, as a client that exits
        /// does. Returns how long the server took to end the connection, and
        /// everything it wrote in the meantime.
        async fn end(mut self) -> (Duration, Vec<Value>) {
            let started = std::time::Instant::now();
            self.writer
                .shutdown()
                .await
                .expect("the client should be able to close its side");
            // Read while waiting: an answer larger than the pipe would
            // otherwise never finish being written.
            let mut written = Vec::new();
            tokio::time::timeout(WIRE_TIMEOUT, async {
                while let Some(line) = self
                    .lines
                    .next_line()
                    .await
                    .expect("the server output should be readable")
                {
                    written.push(Self::read(&line));
                }
                (&mut self.served)
                    .await
                    .expect("the task serving the connection should not panic");
            })
            .await
            .expect("the connection should end once its input has");
            (started.elapsed(), written)
        }

        /// Send a request; return the notifications written before its
        /// response, then the response.
        async fn exchange(&mut self, method: &str, params: Value) -> (Vec<Value>, Value) {
            let id = self.ask(method, params).await;
            let mut notifications = Vec::new();
            loop {
                let message = self.next().await;
                if message.get("id") == Some(&id) && message.get("method").is_none() {
                    return (notifications, message);
                }
                notifications.push(message);
            }
        }

        async fn request(&mut self, method: &str, params: Value) -> Value {
            self.exchange(method, params).await.1
        }
    }

    /// The envelope every request of the revision carries.
    fn envelope() -> Value {
        json!({
            keys::PROTOCOL_VERSION: "2026-07-28",
            keys::CLIENT_CAPABILITIES: {},
        })
    }

    fn with_envelope(mut params: Value) -> Value {
        params["_meta"] = envelope();
        params
    }

    /// The session an application handler is given for `params`.
    fn direct_session(params: &Value) -> SessionContext {
        let (notification_tx, _unread) = mpsc::channel(NOTIFICATION_BUFFER);
        SessionContext::new(Principal::Stdio, notification_tx)
            .with_request_meta(RequestMeta::from_params(Some(params)))
    }

    /// The result on the wire must be the one the application handler
    /// answered: the SDK may neither drop nor alter a member on its way out.
    /// That the SDK's model holds all of what the handler computed is checked
    /// where the result enters it (`answer::answer`, in every build the
    /// tests run). A whole `tools/list` page printed twice by `assert_eq!`
    /// says nothing readable, hence the path of the first difference.
    #[track_caller]
    fn assert_unchanged(wire: &Value, direct: &Value) {
        if let Some(difference) = first_difference("result", wire, direct) {
            panic!("the SDK changed the result at {difference}");
        }
    }

    /// The JSON of what an application handler answered.
    fn direct_result<T: Serialize>(answer: Answer<T>) -> Value {
        match answer {
            Ok(result) => serde_json::to_value(result).expect("a result is JSON"),
            Err(error) => panic!("a result was expected: {error:?}"),
        }
    }

    /// The caller of a transport that identifies nobody: Streamable HTTP
    /// without OAuth.
    fn nobody(_extensions: &Extensions) -> Option<Principal> {
        None
    }

    fn shared_server() -> Arc<McpServer> {
        Arc::new(create_test_server())
    }

    #[test]
    fn the_sdk_serves_exactly_the_revisions_the_server_declares() {
        let served: Vec<&str> = SUPPORTED_VERSIONS
            .iter()
            .map(ProtocolVersion::as_str)
            .collect();
        assert_eq!(served, SUPPORTED_PROTOCOL_VERSIONS);
    }

    #[tokio::test]
    async fn get_info_declares_what_discovery_declares() {
        let server = shared_server();
        let handler = BridgeHandler::new(Arc::clone(&server), Principal::Stdio);
        let declared = serde_json::to_value(McpServer::capabilities(
            server.build_server_extensions().await,
        ))
        .unwrap();
        let info = ServerHandler::get_info(&handler);
        assert_eq!(serde_json::to_value(&info.capabilities).unwrap(), declared);
        assert!(info.capabilities.supports_tasks());
        assert_eq!(info.protocol_version, ProtocolVersion::V_2026_07_28);
    }

    #[tokio::test]
    async fn discover_crosses_the_sdk_model_unchanged() {
        let server = shared_server();
        let params = with_envelope(json!({}));
        let session = direct_session(&params);
        let expected = direct_result(server.handle_discover(Some(&session)).await);

        let mut wire = Wire::open(server);
        let reply = wire.request("server/discover", params).await;
        assert_unchanged(&reply["result"], &expected);
        assert_eq!(
            reply["result"]["supportedVersions"],
            json!(SUPPORTED_PROTOCOL_VERSIONS)
        );
    }

    #[tokio::test]
    async fn every_tool_definition_crosses_the_sdk_model_unchanged() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        let mut cursor: Option<String> = None;
        let mut tools = 0_usize;
        loop {
            let direct_params = cursor.as_ref().map(|cursor| json!({ "cursor": cursor }));
            let expected = direct_result(server.handle_tools_list(direct_params.as_ref()).await);

            let mut params = with_envelope(json!({}));
            if let Some(cursor) = &cursor {
                params["cursor"] = json!(cursor);
            }
            let reply = wire.request("tools/list", params).await;
            assert_unchanged(&reply["result"], &expected);

            tools += expected["tools"].as_array().map_or(0, Vec::len);
            cursor = expected["nextCursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        assert!(
            tools > 400,
            "the whole inventory should have been listed, got {tools}"
        );
    }

    #[tokio::test]
    async fn the_other_lists_cross_the_sdk_model_unchanged() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));

        let expected = direct_result(server.handle_prompts_list());
        let reply = wire.request("prompts/list", with_envelope(json!({}))).await;
        assert_unchanged(&reply["result"], &expected);

        let expected = direct_result(server.handle_resources_list().await);
        let reply = wire
            .request("resources/list", with_envelope(json!({})))
            .await;
        assert_unchanged(&reply["result"], &expected);

        let expected = direct_result(server.handle_resource_templates_list());
        let reply = wire
            .request("resources/templates/list", with_envelope(json!({})))
            .await;
        assert_unchanged(&reply["result"], &expected);
    }

    #[tokio::test]
    async fn a_tool_result_crosses_the_sdk_model_unchanged() {
        let server = shared_server();
        let params = with_envelope(json!({
            "name": "mcp_list_tool_groups",
            "arguments": {},
        }));
        let session = direct_session(&params);
        let expected = direct_result(
            server
                .handle_tools_call(Some(params.clone()), None, Some(&session))
                .await
                .map(ServerResult::from),
        );

        let mut wire = Wire::open(server);
        let reply = wire.request("tools/call", params).await;
        assert_unchanged(&reply["result"], &expected);
    }

    #[tokio::test]
    async fn a_prompt_and_a_completion_cross_the_sdk_model_unchanged() {
        let server = shared_server();
        let listed = direct_result(server.handle_prompts_list());
        let name = listed["prompts"][0]["name"]
            .as_str()
            .expect("the server ships prompts")
            .to_owned();

        let params = with_envelope(json!({ "name": name, "arguments": { "host": "web1" } }));
        let direct = server.handle_prompts_get(Some(params.clone())).await;
        let mut wire = Wire::open(Arc::clone(&server));
        let reply = wire.request("prompts/get", params).await;
        match direct {
            Ok(result) => assert_unchanged(&reply["result"], &direct_result(Ok(result))),
            Err(error) => {
                assert_eq!(reply["error"]["code"], json!(error.code));
                assert_eq!(reply["error"]["message"], json!(error.message));
            }
        }

        let params = with_envelope(json!({
            "ref": { "type": "ref/prompt", "name": name },
            "argument": { "name": "host", "value": "" },
        }));
        let expected = direct_result(server.handle_completions_complete(Some(params.clone())));
        let reply = wire.request("completion/complete", params).await;
        assert_unchanged(&reply["result"], &expected);
    }

    #[tokio::test]
    async fn an_application_error_keeps_its_code_message_and_data() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));

        let params = with_envelope(json!({ "name": "no_such_tool", "arguments": {} }));
        let session = direct_session(&params);
        let direct = server
            .handle_tools_call(Some(params.clone()), None, Some(&session))
            .await
            .expect_err("an unknown tool is a protocol error");
        let reply = wire.request("tools/call", params).await;
        assert_eq!(reply["error"]["code"], json!(-32602));
        assert_eq!(reply["error"]["message"], json!(direct.message));

        let params = with_envelope(json!({ "uri": "test://nothing" }));
        let direct = server
            .handle_resources_read(Some(params.clone()))
            .await
            .expect_err("an unserved scheme is a protocol error");
        let reply = wire.request("resources/read", params).await;
        assert_eq!(reply["error"]["code"], json!(direct.code));
        assert_eq!(reply["error"]["message"], json!(direct.message));
        assert_eq!(reply["error"]["data"]["uri"], json!("test://nothing"));
    }

    /// Every way to leave a required key of the envelope out makes the same
    /// malformed request, `-32602`, and the refusal names what is missing: a
    /// client told "invalid params" on `tools/list` cannot guess which.
    /// `server/discover` is no exception (the official conformance suite
    /// checks these shapes on it, `sep-2575-request-meta-invalid-*`).
    ///
    /// Nothing of such a request runs. A destructive call without its
    /// envelope is refused here, before the gate that would ask to confirm
    /// it: no capability can be read from a request that declares none.
    #[tokio::test]
    async fn a_request_without_its_envelope_is_malformed() {
        let mut wire = Wire::open(shared_server());
        let shapes = [
            ("no _meta", json!({}), "protocolVersion"),
            (
                "no protocolVersion",
                json!({ "_meta": { keys::CLIENT_CAPABILITIES: {} } }),
                "protocolVersion",
            ),
            (
                "no clientCapabilities",
                json!({ "_meta": {
                    keys::PROTOCOL_VERSION: "2026-07-28",
                    keys::CLIENT_INFO: { "name": "client", "version": "1" },
                } }),
                "clientCapabilities",
            ),
            // A key that is there with a value of the wrong kind declares
            // nothing either.
            (
                "a protocolVersion that is a number",
                json!({ "_meta": {
                    keys::PROTOCOL_VERSION: 7,
                    keys::CLIENT_CAPABILITIES: {},
                } }),
                "protocolVersion",
            ),
            (
                "a protocolVersion that is null",
                json!({ "_meta": {
                    keys::PROTOCOL_VERSION: null,
                    keys::CLIENT_CAPABILITIES: {},
                } }),
                "protocolVersion",
            ),
            (
                "clientCapabilities that are a list",
                json!({ "_meta": {
                    keys::PROTOCOL_VERSION: "2026-07-28",
                    keys::CLIENT_CAPABILITIES: [],
                } }),
                "clientCapabilities",
            ),
            (
                "clientCapabilities that are text",
                json!({ "_meta": {
                    keys::PROTOCOL_VERSION: "2026-07-28",
                    keys::CLIENT_CAPABILITIES: "elicitation",
                } }),
                "clientCapabilities",
            ),
            (
                "a _meta that is null",
                json!({ "_meta": null }),
                "protocolVersion",
            ),
        ];
        for method in ["tools/list", "server/discover"] {
            for (shape, params, missing) in &shapes {
                let reply = wire.request(method, params.clone()).await;
                assert_eq!(
                    reply["error"]["code"],
                    json!(-32602),
                    "{method}, {shape}: {reply}"
                );
                assert!(reply.get("result").is_none(), "{method}, {shape}: {reply}");
                let message = reply["error"]["message"].as_str().unwrap_or_default();
                assert!(message.contains(missing), "{method}, {shape}: {message}");
            }

            // No `params` member at all, which is not the same input as an
            // empty `params`.
            wire.send(&json!({ "jsonrpc": "2.0", "id": "bare", "method": method }))
                .await;
            let reply = wire.answer_to(&json!("bare")).await;
            assert_eq!(reply["error"]["code"], json!(-32602), "{method}: {reply}");
        }

        // The key that was sent is not the one reported missing.
        let reply = wire.request("tools/list", shapes[2].1.clone()).await;
        let message = reply["error"]["message"].as_str().unwrap_or_default();
        assert!(!message.contains("protocolVersion"), "{message}");

        let reply = wire
            .request(
                "tools/call",
                json!({
                    "name": "ssh_exec",
                    "arguments": { "host": "no-such-host", "command": "id" },
                }),
            )
            .await;
        assert_eq!(reply["error"]["code"], json!(-32602), "{reply}");
        assert!(reply.get("result").is_none(), "{reply}");

        // The control: an empty `clientCapabilities` is a declaration, not an
        // omission, and the request is served.
        let reply = wire.request("tools/list", with_envelope(json!({}))).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");
    }

    /// A `_meta` that is not an object is not a request the SDK reads at
    /// all: `-32600`, under no id, like any line that is not a message.
    /// Nothing of it runs.
    #[tokio::test]
    async fn a_meta_that_is_not_an_object_makes_a_line_that_is_not_a_message() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        for meta in [json!("2026-07-28"), json!([])] {
            wire.ask(
                "tools/call",
                json!({ "name": "ssh_status", "arguments": {}, "_meta": meta }),
            )
            .await;
            let reply = wire.next().await;
            assert_eq!(reply["error"]["code"], json!(-32600), "{reply}");
            assert!(reply.get("id").is_none(), "{reply}");
            assert!(reply.get("result").is_none(), "{reply}");
        }
        assert_eq!(wire.next_if_any().await, None);
        assert_eq!(
            server
                .metrics
                .tool_calls_total
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }

    /// The methods the revision does not have, and the ones this server does
    /// not serve, are unknown methods: `-32601`, whose message is the name of
    /// the method. That holds for the `tasks/*` methods the revision deleted,
    /// whether or not the request declares the tasks extension: `-32021`
    /// would tell a client to declare a capability that does not bring the
    /// method back.
    #[tokio::test]
    async fn a_method_the_server_does_not_have_is_32601() {
        let mut wire = Wire::open(shared_server());
        // Enough for any of them to be well formed, had it existed.
        let params = json!({ "taskId": "task", "uri": "history://recent", "level": "info" });
        for method in [
            "unknown/method",
            "",
            "方法/调用",
            "ping",
            "tasks/list",
            "tasks/result",
            "resources/subscribe",
            "resources/unsubscribe",
            "completions/complete",
            "logging/setLevel",
            "skills/list",
        ] {
            for params in [
                with_envelope(params.clone()),
                with_tasks_envelope(params.clone()),
            ] {
                let reply = wire.request(method, params).await;
                assert_eq!(reply["error"]["code"], json!(-32601), "{method}: {reply}");
                assert_eq!(reply["error"]["message"], json!(method), "{reply}");
                assert!(reply.get("result").is_none(), "{method}: {reply}");
            }
        }
    }

    #[tokio::test]
    async fn a_revision_the_server_does_not_speak_is_refused_with_the_supported_list() {
        let mut wire = Wire::open(shared_server());
        // Open the connection first: the refusal below must be that of an
        // established connection, not of a failed opening.
        let opened = wire
            .request("server/discover", with_envelope(json!({})))
            .await;
        assert!(opened["result"].is_object(), "{opened}");

        let mut params = with_envelope(json!({}));
        params["_meta"][keys::PROTOCOL_VERSION] = json!("2025-11-25");
        let reply = wire.request("tools/list", params.clone()).await;
        assert_eq!(reply["error"]["code"], json!(-32022), "{reply}");
        assert_eq!(
            reply["error"]["data"]["supported"],
            json!(SUPPORTED_PROTOCOL_VERSIONS)
        );

        // Discovery is no exception: the refusal is where such a client
        // reads the revisions it may use.
        let reply = wire.request("server/discover", params).await;
        assert_eq!(reply["error"]["code"], json!(-32022), "{reply}");
        assert_eq!(
            reply["error"]["data"]["supported"],
            json!(SUPPORTED_PROTOCOL_VERSIONS)
        );
    }

    #[tokio::test]
    async fn initialize_is_refused_as_a_removed_method_naming_the_revision() {
        let mut wire = Wire::open(shared_server());
        let reply = wire
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "legacy", "version": "1" },
                }),
            )
            .await;
        assert_eq!(reply["error"]["code"], json!(-32601), "{reply}");
        assert_eq!(
            reply["error"]["data"]["supported"],
            json!(SUPPORTED_PROTOCOL_VERSIONS)
        );
        assert_eq!(reply["error"]["data"]["requested"], json!("2025-11-25"));

        // Whatever an `initialize` carries, the answer is the same one: it
        // may be the only diagnostic a client of an older revision can show.
        // An envelope naming a revision this server does not speak changes
        // nothing, and neither do params the older revisions would refuse.
        let shapes = [
            (
                json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "legacy", "version": "1" },
                    "_meta": {
                        keys::PROTOCOL_VERSION: "2025-11-25",
                        keys::CLIENT_CAPABILITIES: {},
                    },
                }),
                "2025-11-25",
            ),
            (json!({ "protocolVersion": "2024-11-05" }), "2024-11-05"),
            (json!({}), ""),
        ];
        for (params, requested) in shapes {
            let reply = wire.request("initialize", params.clone()).await;
            assert_eq!(reply["error"]["code"], json!(-32601), "{params}: {reply}");
            assert_eq!(
                reply["error"]["data"],
                json!({ "supported": SUPPORTED_PROTOCOL_VERSIONS, "requested": requested }),
                "{params}: {reply}"
            );
            let message = reply["error"]["message"].as_str().unwrap_or_default();
            assert!(
                message.contains("2026-07-28") && message.contains("server/discover"),
                "{message}"
            );
        }
        wire.send(&json!({ "jsonrpc": "2.0", "id": "bare", "method": "initialize" }))
            .await;
        let reply = wire.answer_to(&json!("bare")).await;
        assert_eq!(reply["error"]["code"], json!(-32601), "{reply}");
        assert_eq!(reply["error"]["data"]["requested"], json!(""), "{reply}");

        // And the connection goes on.
        let reply = wire.request("tools/list", with_envelope(json!({}))).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");
    }

    /// Params that do not fit a method this server serves make a malformed
    /// request, `-32602`, not an unknown method: `-32601` would tell a client
    /// that a method it has just used does not exist. Every entry of
    /// [`METHODS_WITH_PARAMS`] is sent once with params that cannot fit it.
    #[tokio::test]
    async fn params_that_do_not_fit_a_served_method_are_32602() {
        let mut wire = Wire::open(shared_server());
        for method in METHODS_WITH_PARAMS {
            // No method takes a `name`, a `uri`, a `ref`, a `taskId` or a
            // `notifications` of these types.
            let params = with_tasks_envelope(json!({
                "name": 7,
                "uri": 7,
                "ref": 7,
                "taskId": 7,
                "notifications": 7,
            }));
            let reply = wire.request(method, params).await;
            assert_eq!(reply["error"]["code"], json!(-32602), "{method}: {reply}");
            assert!(reply.get("result").is_none(), "{method}: {reply}");
        }

        // The likeliest mistake: a call that does not name its tool.
        let reply = wire
            .request("tools/call", with_envelope(json!({ "arguments": {} })))
            .await;
        assert_eq!(reply["error"]["code"], json!(-32602), "{reply}");
        let message = reply["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("tools/call"), "{message}");
    }

    #[tokio::test]
    async fn tasks_are_refused_to_a_request_that_does_not_declare_the_extension() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        // A task that exists, so the refusal cannot be "not found".
        let (task_id, _) = server
            .task_store
            .create_task(&Principal::Stdio)
            .await
            .unwrap();
        for method in ["tasks/get", "tasks/update", "tasks/cancel"] {
            let reply = wire
                .request(
                    method,
                    with_envelope(json!({ "taskId": task_id, "inputResponses": {} })),
                )
                .await;
            assert_eq!(reply["error"]["code"], json!(-32021), "{method}: {reply}");
            // What to declare in order to retry, exactly.
            assert_eq!(
                reply["error"]["data"],
                json!({ "requiredCapabilities": {
                    "extensions": { crate::mcp::protocol::extensions::TASKS: {} },
                } }),
                "{method}: {reply}"
            );
        }
        // A refused request has not run: the task is where it was.
        assert_eq!(
            server
                .task_store
                .get_task(&Principal::Stdio, &task_id)
                .await
                .unwrap()
                .status,
            crate::ports::protocol::TaskStatus::Working
        );

        // Declared, the request reaches the application handler, whose
        // answer for an unknown task comes back as it is.
        let mut params = with_envelope(json!({ "taskId": "nope" }));
        params["_meta"][keys::CLIENT_CAPABILITIES] =
            json!({ "extensions": { crate::mcp::protocol::extensions::TASKS: {} } });
        let direct = server
            .handle_tasks_get(Some(&Principal::Stdio), Some(params.clone()))
            .await
            .expect_err("an unknown task is an error");
        let reply = wire.request("tasks/get", params).await;
        assert_eq!(reply["error"]["code"], json!(direct.code), "{reply}");
        assert_eq!(reply["error"]["message"], json!(direct.message));
    }

    #[tokio::test]
    async fn progress_of_a_call_reaches_its_caller_before_the_result() {
        let mut wire = Wire::open(shared_server());
        let mut params = with_envelope(json!({
            // Read-only, so the destructive gate does not answer first; the
            // host is unknown, so the call fails without touching a network.
            "name": "ssh_docker_ps",
            "arguments": { "host": "no-such-host" },
        }));
        params["_meta"]["progressToken"] = json!("p-1");
        let (notifications, reply) = wire.exchange("tools/call", params).await;

        assert_eq!(reply["result"]["isError"], json!(true), "{reply}");
        let progress: Vec<&Value> = notifications
            .iter()
            .filter(|n| n["method"] == json!("notifications/progress"))
            .collect();
        assert_eq!(progress.len(), 3, "{notifications:?} then {reply}");
        // The SDK's model holds `progress` as a float: `1` is written `1.0`,
        // the same JSON number.
        for (step, notification) in (1_u32..).zip(progress) {
            assert_eq!(notification["params"]["progressToken"], json!("p-1"));
            assert_eq!(
                notification["params"]["progress"].as_f64(),
                Some(f64::from(step))
            );
        }
    }

    /// A `tools/call` for a destructive tool, from a client that says it can
    /// show a confirmation.
    fn destructive_call_from_a_confirming_client() -> Value {
        json!({
            "name": "ssh_exec",
            "arguments": { "host": "no-such-host", "command": "id" },
            "_meta": {
                keys::PROTOCOL_VERSION: "2026-07-28",
                keys::CLIENT_CAPABILITIES: { "elicitation": {} },
            },
        })
    }

    /// What a tool scoped to the roots of its client asks for, whole: the
    /// request for them carries no `params`, having none to give.
    #[tokio::test]
    async fn a_tool_scoped_to_roots_asks_for_them_in_this_message() {
        let mut wire = Wire::open(shared_server());
        let mut reply = wire
            .request(
                "tools/call",
                json!({
                    "name": "ssh_file_read",
                    "arguments": { "host": "no-such-host", "path": "/etc/hostname" },
                    "_meta": {
                        keys::PROTOCOL_VERSION: "2026-07-28",
                        keys::CLIENT_CAPABILITIES: { "roots": {} },
                    },
                }),
            )
            .await;
        let state = reply["result"]["requestState"].take();
        assert!(
            state.as_str().is_some_and(|state| !state.is_empty()),
            "{state}"
        );
        assert_eq!(
            reply["result"],
            json!({
                "_meta": names_the_server(),
                "resultType": "input_required",
                "requestState": null,
                "inputRequests": { "client_roots": { "method": "roots/list" } },
            })
        );
    }

    /// The security property of [`BridgeHandler::answer_only`], next to its
    /// control: the same request, from the same client, is asked to confirm
    /// on a full exchange and refused on an answer-only one. Without the
    /// control, a refusal could be this fixture's doing.
    #[tokio::test]
    async fn a_destructive_tool_is_confirmed_on_a_full_exchange_and_refused_on_an_answer_only_one()
    {
        let mut wire = Wire::open(shared_server());
        let reply = wire
            .request("tools/call", destructive_call_from_a_confirming_client())
            .await;
        assert_eq!(
            reply["result"]["resultType"],
            json!("input_required"),
            "a full exchange asks the client to confirm: {reply}"
        );

        let mut wire = Wire::serve(BridgeHandler::answer_only(shared_server(), nobody));
        let reply = wire
            .request("tools/call", destructive_call_from_a_confirming_client())
            .await;
        assert_eq!(reply["result"]["isError"], json!(true), "{reply}");
        assert_ne!(reply["result"]["resultType"], json!("input_required"));
        assert!(
            reply["result"].get("inputRequests").is_none(),
            "nothing may be asked of the client: {reply}"
        );
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(text.contains("cannot be confirmed"), "{reply}");
    }

    /// The other half of [`BridgeHandler::answer_only`]: a request with no
    /// session names no file of the machine that runs the bridge. The same
    /// call, from the same client, reaches its tool on a full exchange (which
    /// fails on a host this server does not know) and is refused on an
    /// answer-only one, where no tool is called and nothing is written.
    #[tokio::test]
    async fn a_call_that_names_a_local_file_reaches_its_tool_on_a_full_exchange_only() {
        let dir = tempfile::tempdir().unwrap();
        let saved = dir.path().join("saved");
        let call = |name: &str, arguments: Value| {
            json!({
                "name": name,
                "arguments": arguments,
                "_meta": {
                    keys::PROTOCOL_VERSION: "2026-07-28",
                    keys::CLIENT_CAPABILITIES: {},
                },
            })
        };
        let text_of = |reply: &Value| {
            reply["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        };

        let upload =
            json!({ "host": "no-such-host", "local_path": saved, "remote_path": "/tmp/s" });
        // The last one is destructive: on a full exchange its confirmation is
        // asked first, of a client that declared it can show one. What it
        // shows is that the rule on local files is not what refuses it.
        for (call, reaches_the_host) in [
            (
                call(
                    "ssh_tail",
                    json!({ "host": "no-such-host", "file": "/var/log/messages",
                            "save_output": saved }),
                ),
                true,
            ),
            (call("ssh_upload", upload.clone()), true),
            (
                call(
                    crate::mcp::meta_tools::CALL_TOOL,
                    json!({ "name": "ssh_upload", "arguments": upload }),
                ),
                true,
            ),
            (
                call(
                    "ssh_files_write",
                    json!({ "host": "no-such-host", "files": [
                        { "remote_path": "/tmp/a", "content": "a" },
                        { "remote_path": "/tmp/s", "local_path": saved },
                    ]}),
                ),
                false,
            ),
        ] {
            let server = shared_server();
            let mut wire = Wire::open(Arc::clone(&server));
            let reply = wire.request("tools/call", call.clone()).await;
            let text = text_of(&reply);
            assert!(
                !text.contains("names a file of the machine that runs the bridge"),
                "a full exchange does not refuse a local file: {reply}"
            );
            if reaches_the_host {
                assert!(
                    text.contains("no-such-host"),
                    "a full exchange hands the call to its tool: {reply}"
                );
            }
            let reached = tool_calls(&server);

            let mut wire = Wire::serve(BridgeHandler::answer_only(Arc::clone(&server), nobody));
            let reply = wire.request("tools/call", call.clone()).await;
            assert_eq!(reply["result"]["isError"], json!(true), "{reply}");
            let text = text_of(&reply);
            assert!(
                text.contains("was not run")
                    && text.contains("names a file of the machine that runs the bridge"),
                "{reply}"
            );
            assert_eq!(
                tool_calls(&server),
                reached,
                "a refused call reaches no tool"
            );
        }
        assert!(!saved.exists(), "a refused call writes nothing");
    }

    /// On a full exchange too, the confirmation is asked only of a client
    /// that says it can show one. An empty `clientCapabilities` is a
    /// declaration of none: the destructive tool is refused, and the refusal
    /// says which capability was not declared.
    #[tokio::test]
    async fn a_destructive_tool_is_refused_to_a_client_that_cannot_confirm() {
        let mut wire = Wire::open(shared_server());
        let mut call = destructive_call_from_a_confirming_client();
        call["_meta"][keys::CLIENT_CAPABILITIES] = json!({});
        let reply = wire.request("tools/call", call).await;
        assert_eq!(reply["result"]["isError"], json!(true), "{reply}");
        assert!(reply["result"].get("inputRequests").is_none(), "{reply}");
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(
            text.contains("did not declare the `elicitation` capability"),
            "{reply}"
        );
    }

    /// The revision asks a server to name itself in the `_meta` of every
    /// result: the protocol is stateless, and nothing else on the wire says
    /// which server answered. Every method this server serves is asked once.
    /// Discovery keeps the fuller identity it builds, and an error, which
    /// has no result, carries none.
    #[tokio::test]
    async fn every_result_names_the_server() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        let (task_id, _) = server
            .task_store
            .create_task(&Principal::Stdio)
            .await
            .unwrap();
        let calls = [
            ("server/discover", json!({})),
            ("tools/list", json!({})),
            (
                "tools/call",
                json!({ "name": "ssh_status", "arguments": {} }),
            ),
            ("prompts/list", json!({})),
            (
                "prompts/get",
                json!({ "name": "system-health", "arguments": { "host": "no-such-host" } }),
            ),
            ("resources/list", json!({})),
            ("resources/templates/list", json!({})),
            ("resources/read", json!({ "uri": "history://recent" })),
            (
                "completion/complete",
                json!({
                    "ref": { "type": "ref/prompt", "name": "diagnose_host" },
                    "argument": { "name": "environment", "value": "" },
                }),
            ),
            ("tasks/get", json!({ "taskId": task_id })),
            (
                "tasks/update",
                json!({ "taskId": task_id, "inputResponses": {} }),
            ),
            ("tasks/cancel", json!({ "taskId": task_id })),
        ];
        for (method, params) in calls {
            let reply = wire.request(method, with_tasks_envelope(params)).await;
            let info = &reply["result"]["_meta"][keys::SERVER_INFO];
            assert_eq!(info["name"], json!(SERVER_NAME), "{method}: {reply}");
            assert_eq!(info["version"], json!(SERVER_VERSION), "{method}: {reply}");
            if method == "server/discover" {
                assert!(info["icons"].is_array(), "{reply}");
                assert!(info["description"].is_string(), "{reply}");
            }
        }

        let reply = wire.request("nope/nope", with_envelope(json!({}))).await;
        assert!(reply["error"].is_object(), "{reply}");
        assert!(reply.get("result").is_none(), "{reply}");
    }

    /// An answer-only exchange sends nothing but the answer, to a request
    /// that asks for progress and for logs as well.
    #[tokio::test]
    async fn an_answer_only_exchange_sends_no_notification() {
        let mut wire = Wire::serve(BridgeHandler::answer_only(shared_server(), nobody));
        let mut params = with_envelope(json!({
            "name": "ssh_docker_ps",
            "arguments": { "host": "no-such-host" },
        }));
        params["_meta"]["progressToken"] = json!("p-1");
        params["_meta"][keys::LOG_LEVEL] = json!("debug");
        let (notifications, reply) = wire.exchange("tools/call", params).await;

        assert_eq!(reply["result"]["isError"], json!(true), "{reply}");
        assert!(notifications.is_empty(), "{notifications:?}");
    }

    #[tokio::test]
    async fn a_call_logs_to_its_caller_only_when_the_request_names_a_level() {
        let mut wire = Wire::open(shared_server());
        // A read-only tool on an unknown host: the call fails, which the
        // server logs at `error`.
        let call = json!({
            "name": "ssh_docker_ps",
            "arguments": { "host": "no-such-host" },
        });
        let is_log = |message: &&Value| message["method"] == json!("notifications/message");

        let (notifications, reply) = wire
            .exchange("tools/call", with_envelope(call.clone()))
            .await;
        assert_eq!(reply["result"]["isError"], json!(true), "{reply}");
        assert_eq!(
            notifications.iter().filter(is_log).count(),
            0,
            "no level was asked for: {notifications:?}"
        );

        let mut params = with_envelope(call);
        params["_meta"][keys::LOG_LEVEL] = json!("debug");
        let (notifications, reply) = wire.exchange("tools/call", params).await;
        assert_eq!(reply["result"]["isError"], json!(true), "{reply}");
        let logs: Vec<&Value> = notifications.iter().filter(is_log).collect();
        assert!(!logs.is_empty(), "a level was asked for: {notifications:?}");
        assert!(
            logs.iter()
                .any(|log| log["params"]["level"] == json!("error")),
            "{logs:?}"
        );
    }

    #[tokio::test]
    async fn a_subscription_receives_what_the_registry_publishes_and_ends_with_its_stream() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        wire.send(&json!({
            "jsonrpc": "2.0",
            "id": "sub-1",
            "method": "subscriptions/listen",
            "params": with_envelope(json!({
                "notifications": { "toolsListChanged": true },
            })),
        }))
        .await;

        let acknowledged = wire.next().await;
        assert_eq!(
            acknowledged["method"],
            json!("notifications/subscriptions/acknowledged"),
            "{acknowledged}"
        );
        assert_eq!(server.subscriptions.len(), 1);

        // A topic the stream did not ask for is not delivered to it.
        assert_eq!(
            server
                .subscriptions
                .publish_topic(NotificationTopic::PromptsListChanged),
            0
        );
        assert_eq!(
            server
                .subscriptions
                .publish_topic(NotificationTopic::ToolsListChanged),
            1
        );
        let published = wire.next().await;
        assert_eq!(
            published["method"],
            json!("notifications/tools/list_changed"),
            "{published}"
        );
        assert_eq!(
            published["params"]["_meta"][keys::SUBSCRIPTION_ID],
            json!("sub-1")
        );

        drop(wire);
        tokio::time::timeout(WIRE_TIMEOUT, async {
            while !server.subscriptions.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the registration should end with the connection");
    }

    fn with_tasks_envelope(mut params: Value) -> Value {
        params["_meta"] = envelope();
        params["_meta"][keys::CLIENT_CAPABILITIES] =
            json!({ "extensions": { crate::mcp::protocol::extensions::TASKS: {} } });
        params
    }

    fn listening_to_tools() -> Value {
        with_envelope(json!({ "notifications": { "toolsListChanged": true } }))
    }

    /// A `subscriptions/listen` numbered `id` that asks for the tool list
    /// and watches `uris`.
    fn listen_watching(id: u64, uris: &[String]) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "subscriptions/listen",
            "params": with_envelope(json!({ "notifications": {
                "toolsListChanged": true,
                "resourceSubscriptions": uris,
            } })),
        })
    }

    /// `count` resources of a scheme the server reads, short and distinct.
    fn short_uris(count: usize) -> Vec<String> {
        (0..count).map(|n| format!("history://{n}")).collect()
    }

    /// The acknowledgement and the refusal of a listen that names more than
    /// a subscription holds: the first names no resource, the second is the
    /// `-32602` of request `id`. Returns the message of the refusal.
    async fn acknowledged_then_refused(wire: &mut Wire, id: u64) -> String {
        let acknowledged = wire.next().await;
        assert_eq!(
            acknowledged["method"],
            json!("notifications/subscriptions/acknowledged"),
            "{acknowledged}"
        );
        assert_eq!(
            acknowledged["params"]["notifications"],
            json!({ "toolsListChanged": true }),
            "no resource of a listen past the bound is looked at"
        );
        let refused = wire.next().await;
        assert_eq!(refused["id"], json!(id), "{refused}");
        assert_eq!(refused["error"]["code"], json!(-32602), "{refused}");
        refused["error"]["message"]
            .as_str()
            .expect("the message of a refusal")
            .to_owned()
    }

    /// Every slot of `limits.max_concurrent_commands`, held until dropped.
    async fn every_slot(server: &Arc<McpServer>) -> tokio::sync::OwnedSemaphorePermit {
        let slots = u32::try_from(server.concurrent_limit.available_permits())
            .expect("the bound of the test configuration is small");
        assert!(slots > 0, "the fixture must leave slots to take");
        Arc::clone(&server.concurrent_limit)
            .acquire_many_owned(slots)
            .await
            .expect("the semaphore is never closed")
    }

    /// Each way the text of a client reaches a line the SDK logs, and the
    /// text sent that way.
    const SAID: [(&str, &str); 7] = [
        ("a line that is not a message", "CANARY-line-51d0"),
        ("the arguments of a call", "CANARY-arguments-8e3b"),
        ("a result that quotes its request", "CANARY-quoted-c410"),
        ("an error that quotes its request", "CANARY-refused-2a77"),
        (
            "a notification the server has no use for",
            "CANARY-notification-6f09",
        ),
        ("the reason of a cancellation", "CANARY-reason-d5e2"),
        ("an error that answers no request", "CANARY-answer-9b1c"),
    ];

    /// A connection on which a client says each of [`SAID`], served to its
    /// end.
    async fn say_it_all(server: Arc<McpServer>) {
        let [
            line,
            arguments,
            quoted,
            refused,
            notification,
            reason,
            answer,
        ] = SAID.map(|(_, said)| said);
        let mut wire = Wire::open(server);

        wire.writer
            .write_all(format!("{line} is not a message\n").as_bytes())
            .await
            .expect("the server should still be reading");

        let reply = wire
            .request(
                "tools/call",
                with_envelope(json!({
                    "name": "mcp_search_tools",
                    "arguments": { "query": arguments },
                })),
            )
            .await;
        assert!(reply.get("result").is_some(), "{reply}");

        let reply = wire
            .request(
                "tools/call",
                with_envelope(json!({
                    "name": "mcp_describe_tool",
                    "arguments": { "name": quoted },
                })),
            )
            .await;
        assert!(reply["result"].to_string().contains(quoted), "{reply}");

        let reply = wire
            .request(
                "tasks/get",
                with_tasks_envelope(json!({ "taskId": refused })),
            )
            .await;
        assert!(reply["error"].to_string().contains(refused), "{reply}");

        wire.notify("notifications/unheard-of", json!({ "note": notification }))
            .await;

        let listening = wire.ask("subscriptions/listen", listening_to_tools()).await;
        let acknowledged = wire.next().await;
        assert_eq!(
            acknowledged["method"],
            json!("notifications/subscriptions/acknowledged"),
            "{acknowledged}"
        );
        wire.notify(
            "notifications/cancelled",
            json!({ "requestId": listening, "reason": reason }),
        )
        .await;

        // This server sends no request: an error from its client answers
        // none, and the SDK logs it before dropping it.
        let unasked = json!({ "jsonrpc": "2.0", "error": { "code": -32000, "message": answer } });
        wire.writer
            .write_all(format!("{unasked}\n").as_bytes())
            .await
            .expect("the server should still be reading");

        // Lines are taken in the order they are written: once this one is
        // answered, every line before it has been.
        let reply = wire.request("tools/list", with_envelope(json!({}))).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");
        wire.end().await;
    }

    /// The SDK writes what it reads and what it answers to its log, whole,
    /// below ERROR. None of it is written by this server, whatever
    /// `RUST_LOG` asks, a directive that names the SDK included. What this
    /// server logs of a request is written as before, under the id its
    /// client chose.
    #[tokio::test]
    async fn the_sdk_logs_nothing_a_client_sends_whatever_the_filter_asks() {
        use crate::telemetry::Ceiling;
        use crate::telemetry::testing::log_as;

        let server = shared_server();
        for (directives, this_server_logs) in [
            ("trace", true),
            ("debug", true),
            ("info", true),
            ("rmcp=trace", false),
            ("info,rmcp::service=trace,rmcp::transport=trace", true),
        ] {
            let (logging, log) = log_as(directives, Ceiling::of_this_server());
            say_it_all(Arc::clone(&server)).await;
            drop(logging);
            let log = log.text();
            for (way, said) in SAID {
                assert!(!log.contains(said), "{directives}, {way}: {log}");
            }
            assert!(!log.contains(OWN_ID_PREFIX), "{directives}: {log}");
            assert_eq!(
                log.contains(r#"mcp.request{id=1 method="tools/call"}: Tool call"#),
                this_server_logs,
                "{directives}: {log}"
            );
        }

        // The control: without the ceiling, the SDK logs each of them.
        let (logging, log) = log_as("trace", Ceiling::of(&[]));
        say_it_all(Arc::clone(&server)).await;
        drop(logging);
        let log = log.text();
        for (way, said) in SAID {
            assert!(
                log.contains(said),
                "the SDK no longer logs {way}: this test says nothing of it"
            );
        }
        assert!(log.contains(OWN_ID_PREFIX), "{log}");
    }

    /// The ceiling leaves the faults of the SDK in the log. A line longer
    /// than the SDK reads is dropped, the connection goes on, and the log
    /// says so.
    #[tokio::test]
    async fn a_fault_of_the_sdk_is_still_logged() {
        use crate::telemetry::Ceiling;
        use crate::telemetry::testing::log_as;

        let (logging, log) = log_as("error", Ceiling::of_this_server());
        let mut wire = Wire::open(shared_server());
        let mut oversized = vec![b'x'; rmcp::transport::async_rw::DEFAULT_MAX_LINE_LENGTH + 1];
        oversized.push(b'\n');
        wire.writer
            .write_all(&oversized)
            .await
            .expect("the server should still be reading");
        let reply = wire.request("tools/list", with_envelope(json!({}))).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");
        wire.end().await;
        drop(logging);

        let log = log.text();
        assert!(log.contains("exceeded the maximum line length"), "{log}");
        assert_eq!(log.lines().count(), 1, "{log}");
    }

    /// What the opening of a connection must not be: the SDK's own opening
    /// loop, written for clients that may start with `initialize`. Whatever
    /// comes first, the connection is that of a 2026-07-28 server, and it
    /// stays open.
    #[tokio::test]
    async fn a_connection_has_no_opening_handshake() {
        let mut wire = Wire::open(shared_server());

        // A notification first is ignored; the SDK's opening loop would end
        // the connection on it.
        wire.notify("notifications/initialized", json!({})).await;
        // `ping` does not exist in this revision, first request or not. The
        // message of the refusal is the SDK's: the name of the method.
        let reply = wire.request("ping", with_envelope(json!({}))).await;
        assert_eq!(reply["error"]["code"], json!(-32601), "{reply}");
        assert_eq!(reply["error"]["message"], json!("ping"), "{reply}");
        // A refused `initialize` does not end the connection.
        let reply = wire
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "legacy", "version": "1" },
                }),
            )
            .await;
        assert_eq!(reply["error"]["code"], json!(-32601), "{reply}");
        // Discovery carries its envelope like any other request.
        let reply = wire.request("server/discover", json!({})).await;
        assert_eq!(reply["error"]["code"], json!(-32602), "{reply}");
        let reply = wire
            .request("server/discover", with_envelope(json!({})))
            .await;
        assert_eq!(
            reply["result"]["supportedVersions"],
            json!(SUPPORTED_PROTOCOL_VERSIONS),
            "{reply}"
        );
    }

    /// What a line that is not a message gets. It is the SDK's doing, and it
    /// is what the CHANGELOG tells clients: a line that is not JSON draws no
    /// answer; JSON that is not one message (an array, since the revision has
    /// no batching, an object that is none of the three kinds of message, an
    /// object with a member given twice) is an invalid request, answered once
    /// and without an `id`. None of them ends the connection, and nothing
    /// they name is run.
    #[tokio::test]
    async fn a_line_that_is_not_a_message_runs_nothing() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        wire.writer
            .write_all(b"not json{{{\n")
            .await
            .expect("the server should still be reading");
        assert_eq!(wire.next_if_any().await, None);

        wire.send(&json!([{
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": with_envelope(json!({ "name": "ssh_status", "arguments": {} })),
        }]))
        .await;
        let refusal = wire.next().await;
        assert_eq!(refusal["error"]["code"], json!(-32600), "{refusal}");
        assert!(refusal.get("id").is_none(), "{refusal}");
        assert_eq!(wire.next_if_any().await, None);
        assert_eq!(
            server
                .metrics
                .tool_calls_total
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "the call inside the array must not have run"
        );

        // The members of a request given by position. A reader that filled
        // its fields in order would run the call.
        wire.send(&json!([
            "2.0",
            3,
            "tools/call",
            with_envelope(json!({ "name": "ssh_status", "arguments": {} })),
        ]))
        .await;
        let refusal = wire.next().await;
        assert_eq!(refusal["error"]["code"], json!(-32600), "{refusal}");
        assert!(refusal.get("id").is_none(), "{refusal}");
        assert_eq!(wire.next_if_any().await, None);

        // An id is a string or an integer. Anything else, `null` included,
        // names no request: the line is refused and nothing runs.
        for id in [
            json!(1.5),
            json!({ "nested": 1 }),
            json!([1]),
            json!(true),
            Value::Null,
        ] {
            wire.send(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": with_envelope(json!({ "name": "ssh_status", "arguments": {} })),
            }))
            .await;
            let refusal = wire.next().await;
            assert_eq!(refusal["error"]["code"], json!(-32600), "{id}: {refusal}");
            assert!(refusal.get("id").is_none(), "{id}: {refusal}");
        }
        assert_eq!(wire.next_if_any().await, None);

        // An object that is no message at all.
        wire.send(&json!({ "jsonrpc": "2.0", "nothing": true }))
            .await;
        let refusal = wire.next().await;
        assert_eq!(refusal["error"]["code"], json!(-32600), "{refusal}");
        assert!(refusal.get("id").is_none(), "{refusal}");

        // A member given twice: the line names two methods. A reader that
        // kept the last one would run a call that a proxy or an audit log
        // reading the first one took for a listing.
        let twice = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","method":"tools/call","params":{}}}"#,
            with_envelope(json!({ "name": "ssh_status", "arguments": {} }))
        );
        wire.writer
            .write_all(format!("{twice}\n").as_bytes())
            .await
            .expect("the server should still be reading");
        let refusal = wire.next().await;
        assert_eq!(refusal["error"]["code"], json!(-32600), "{refusal}");
        assert!(refusal.get("id").is_none(), "{refusal}");
        assert_eq!(wire.next_if_any().await, None);
        assert_eq!(
            server
                .metrics
                .tool_calls_total
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "neither of the two methods must have run"
        );

        let reply = wire.request("tools/list", with_envelope(json!({}))).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");
    }

    /// A notification is never answered, whatever it is: one the revision
    /// removed, one this server has no use for, a cancellation that names
    /// nothing or a request that is not in flight. The connection goes on.
    ///
    /// A `subscriptions/listen` without an id is one of them: a subscription
    /// is named by the id of its request, so there is none to open.
    ///
    /// So is a response. This server sends no request (what it needs from a
    /// client travels inside the result of the client's own call), so a
    /// response answers nothing: it cannot confirm a destructive tool, for
    /// this connection or for another.
    #[tokio::test]
    async fn a_notification_or_a_response_changes_nothing() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        wire.notify("subscriptions/listen", listening_to_tools())
            .await;
        wire.send(&json!({
            "jsonrpc": "2.0",
            "id": "srv-whatever",
            "result": { "action": "accept", "content": { "confirm": true } },
        }))
        .await;
        wire.notify("notifications/initialized", json!({})).await;
        wire.notify("notifications/roots/list_changed", json!({}))
            .await;
        wire.notify(
            "notifications/progress",
            json!({ "progressToken": "token", "progress": 1 }),
        )
        .await;
        wire.notify("notifications/cancelled", json!({})).await;
        wire.notify(
            "notifications/cancelled",
            json!({ "requestId": "not-in-flight" }),
        )
        .await;
        assert_eq!(wire.next_if_any().await, None);
        assert!(server.subscriptions.is_empty());

        let reply = wire.request("tools/list", with_envelope(json!({}))).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");
    }

    /// A subscription is named by the id of its request, a number or a
    /// string, never by a counter of the server's: two of them open on one
    /// connection each get their notifications under their own id. And the
    /// acknowledgement says what will be delivered, not what was asked: a
    /// resource of a scheme this server has no reader for is left out of it,
    /// so the client learns that nothing will ever arrive for it.
    #[tokio::test]
    async fn each_subscription_is_named_by_its_request_and_keeps_what_the_server_serves() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        let asked = [
            (
                json!(41),
                json!({
                    "toolsListChanged": true,
                    "resourceSubscriptions": ["history://recent", "ssh://prod/etc/passwd"],
                }),
            ),
            (json!("second"), json!({ "toolsListChanged": true })),
        ];
        for (id, notifications) in &asked {
            wire.send(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "subscriptions/listen",
                "params": with_envelope(json!({ "notifications": notifications })),
            }))
            .await;
            let acknowledged = wire.next().await;
            assert_eq!(
                acknowledged["method"],
                json!("notifications/subscriptions/acknowledged"),
                "{acknowledged}"
            );
            assert_eq!(
                acknowledged["params"]["_meta"][keys::SUBSCRIPTION_ID],
                *id,
                "{acknowledged}"
            );
            if acknowledged["params"]["notifications"]
                .get("resourceSubscriptions")
                .is_some()
            {
                assert_eq!(
                    acknowledged["params"]["notifications"]["resourceSubscriptions"],
                    json!(["history://recent"]),
                    "{acknowledged}"
                );
            }
        }
        assert_eq!(server.subscriptions.len(), 2);
        assert_eq!(
            server.subscriptions.subscribed_resource_uris(),
            vec!["history://recent".to_owned()]
        );

        assert_eq!(
            server
                .subscriptions
                .publish_topic(NotificationTopic::ToolsListChanged),
            2
        );
        let mut named = vec![
            wire.next().await["params"]["_meta"][keys::SUBSCRIPTION_ID].clone(),
            wire.next().await["params"]["_meta"][keys::SUBSCRIPTION_ID].clone(),
        ];
        named.sort_by_key(Value::to_string);
        assert_eq!(named, vec![json!("second"), json!(41)]);

        // A notification type of a later revision is ignored, not refused.
        wire.send(&json!({
            "jsonrpc": "2.0",
            "id": "later",
            "method": "subscriptions/listen",
            "params": with_envelope(json!({
                "notifications": { "somethingFromTheFuture": true, "promptsListChanged": true },
            })),
        }))
        .await;
        let acknowledged = wire.next().await;
        assert_eq!(
            acknowledged["params"]["notifications"],
            json!({ "promptsListChanged": true }),
            "{acknowledged}"
        );
        assert_eq!(server.subscriptions.len(), 3);

        // A listen that does not say what it listens to is malformed, and
        // opens nothing.
        let reply = wire
            .request("subscriptions/listen", with_envelope(json!({})))
            .await;
        assert_eq!(reply["error"]["code"], json!(-32602), "{reply}");
        assert_eq!(server.subscriptions.len(), 3);
    }

    /// The cost of a listen is the square of the resources it names, in the
    /// SDK and before the acknowledgement. One more than a subscription
    /// holds and none of them is looked at: the acknowledgement the SDK
    /// writes names none, and the listen is then refused, so that nothing
    /// of it stays.
    #[tokio::test]
    async fn a_listen_that_names_too_many_resources_is_refused() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));

        wire.send(&listen_watching(
            1,
            &short_uris(RESOURCES_ON_A_SUBSCRIPTION),
        ))
        .await;
        let acknowledged = wire.next().await;
        assert_eq!(
            acknowledged["params"]["notifications"]["resourceSubscriptions"]
                .as_array()
                .map(Vec::len),
            Some(RESOURCES_ON_A_SUBSCRIPTION),
            "as many as a subscription holds are all watched"
        );

        let too_many = short_uris(RESOURCES_ON_A_SUBSCRIPTION + 1);
        let bytes: usize = too_many.iter().map(String::len).sum();
        wire.send(&listen_watching(2, &too_many)).await;
        let refusal = acknowledged_then_refused(&mut wire, 2).await;
        assert!(
            refusal.contains(&format!("at most {RESOURCES_ON_A_SUBSCRIPTION} resources"))
                && refusal.contains(&format!("names {} in {bytes}", too_many.len())),
            "the refusal says what a subscription holds and what was asked: {refusal}"
        );
        assert_eq!(
            server.subscriptions.len(),
            1,
            "the refused listen is no subscription"
        );
        assert_eq!(
            server.subscriptions.subscribed_resource_uris().len(),
            RESOURCES_ON_A_SUBSCRIPTION,
            "the registry holds the resources of the first listen only"
        );
    }

    /// A refused listen keeps no place among the subscriptions of its
    /// connection: after as many of them as a connection holds, as many
    /// subscriptions are still opened.
    #[tokio::test]
    async fn a_refused_listen_keeps_no_place_on_its_connection() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        let too_many = short_uris(RESOURCES_ON_A_SUBSCRIPTION + 1);
        for id in (1_u64..).take(SUBSCRIPTIONS_PER_CONNECTION) {
            wire.send(&listen_watching(id, &too_many)).await;
            acknowledged_then_refused(&mut wire, id).await;
        }
        for _ in 0..SUBSCRIPTIONS_PER_CONNECTION {
            wire.ask("subscriptions/listen", listening_to_tools()).await;
            let acknowledged = wire.next().await;
            assert_eq!(
                acknowledged["method"],
                json!("notifications/subscriptions/acknowledged"),
                "{acknowledged}"
            );
        }
        assert_eq!(server.subscriptions.len(), SUBSCRIPTIONS_PER_CONNECTION);
    }

    /// Each of the two bounds is the last figure a subscription holds, and
    /// what is past either is told with both figures. The second counts
    /// bytes, not characters.
    #[test]
    fn a_subscription_holds_its_two_bounds_and_nothing_past_either() {
        let naming = |uris: Vec<String>| {
            let mut filter = SubscriptionFilter::default();
            filter.resource_subscriptions = Some(uris);
            filter
        };
        assert_eq!(
            more_than_a_subscription_holds(&SubscriptionFilter::default()),
            None
        );
        assert_eq!(more_than_a_subscription_holds(&naming(Vec::new())), None);

        let short = |count: usize| naming(vec!["a:".to_owned(); count]);
        assert_eq!(
            more_than_a_subscription_holds(&short(RESOURCES_ON_A_SUBSCRIPTION)),
            None
        );
        assert_eq!(
            more_than_a_subscription_holds(&short(RESOURCES_ON_A_SUBSCRIPTION + 1)),
            Some((
                RESOURCES_ON_A_SUBSCRIPTION + 1,
                2 * (RESOURCES_ON_A_SUBSCRIPTION + 1)
            ))
        );

        let long = |bytes: usize| naming(vec!["a".repeat(bytes - 1), "b".to_owned()]);
        assert_eq!(
            more_than_a_subscription_holds(&long(RESOURCE_BYTES_ON_A_SUBSCRIPTION)),
            None
        );
        assert_eq!(
            more_than_a_subscription_holds(&long(RESOURCE_BYTES_ON_A_SUBSCRIPTION + 1)),
            Some((2, RESOURCE_BYTES_ON_A_SUBSCRIPTION + 1))
        );

        // Two bytes to a character: half as many characters as the bound
        // has bytes fill it, and one more is past it.
        let accented = |characters: usize| naming(vec!["é".repeat(characters)]);
        assert_eq!(
            more_than_a_subscription_holds(&accented(RESOURCE_BYTES_ON_A_SUBSCRIPTION / 2)),
            None
        );
        assert_eq!(
            more_than_a_subscription_holds(&accented(RESOURCE_BYTES_ON_A_SUBSCRIPTION / 2 + 1)),
            Some((1, RESOURCE_BYTES_ON_A_SUBSCRIPTION + 2))
        );
    }

    /// What a listen costs the SDK follows the length of the URIs it
    /// compares as well as their number, and a line of a byte stream holds
    /// megabytes of them. As many bytes as a subscription holds are all
    /// watched; one more, in fewer resources than the bound on their number,
    /// and the listen is refused like one that names too many.
    #[tokio::test]
    async fn a_listen_whose_resources_are_too_long_is_refused() {
        const URI: usize = 1024;
        let named = |n: usize, length: usize| {
            let uri = format!(
                "history://{n:0>width$}",
                width = length - "history://".len()
            );
            assert_eq!(uri.len(), length);
            uri
        };
        let resources = RESOURCE_BYTES_ON_A_SUBSCRIPTION / URI;
        assert!(resources < RESOURCES_ON_A_SUBSCRIPTION);
        assert_eq!(resources * URI, RESOURCE_BYTES_ON_A_SUBSCRIPTION);

        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        let filling: Vec<String> = (0..resources).map(|n| named(n, URI)).collect();
        wire.send(&listen_watching(1, &filling)).await;
        let acknowledged = wire.next().await;
        assert_eq!(
            acknowledged["params"]["notifications"]["resourceSubscriptions"]
                .as_array()
                .map(Vec::len),
            Some(resources),
            "as many bytes as a subscription holds are all watched"
        );

        let mut too_long: Vec<String> = (1..resources).map(|n| named(n, URI)).collect();
        too_long.push(named(0, URI + 1));
        wire.send(&listen_watching(2, &too_long)).await;
        let refusal = acknowledged_then_refused(&mut wire, 2).await;
        let bytes = RESOURCE_BYTES_ON_A_SUBSCRIPTION + 1;
        assert!(
            refusal.contains(&format!("at most {RESOURCE_BYTES_ON_A_SUBSCRIPTION} bytes"))
                && refusal.contains(&format!("names {resources} in {bytes}")),
            "the refusal says what a subscription holds and what was asked: {refusal}"
        );
        assert_eq!(server.subscriptions.len(), 1);
        assert_eq!(
            server.subscriptions.subscribed_resource_uris().len(),
            resources
        );
    }

    /// The count of a connection, apart from any connection: a place is
    /// refused past the bound, the place of a request comes back when the
    /// request is cancelled and when its slot is dropped, and each gives
    /// back one place, its own.
    #[test]
    fn a_connection_counts_the_subscriptions_whose_request_is_not_cancelled() {
        let among = Mutex::<OpenSubscriptions>::default();
        let place = |request: &CancellationToken| OpenSubscriptions::slot(&among, request);
        let requests: Vec<CancellationToken> = (0..SUBSCRIPTIONS_PER_CONNECTION)
            .map(|_| CancellationToken::new())
            .collect();
        let mut slots: Vec<SubscriptionSlot<'_>> = requests
            .iter()
            .map(|request| place(request).expect("a place under the bound"))
            .collect();
        let refused = place(&CancellationToken::new())
            .err()
            .expect("no place past the bound");
        assert_eq!(refused.code, ErrorCode::INVALID_REQUEST);
        assert!(
            refused
                .message
                .contains(&SUBSCRIPTIONS_PER_CONNECTION.to_string()),
            "{}",
            refused.message
        );

        // Cancelled, a request gives its place back although its slot is
        // still held: one place, not two.
        requests.first().expect("a request").cancel();
        let after_a_cancellation =
            place(&CancellationToken::new()).expect("the place of a cancelled request");
        assert!(place(&CancellationToken::new()).is_err());
        // The slot of that request, dropped later, takes nobody's place back.
        drop(slots.remove(0));
        assert!(place(&CancellationToken::new()).is_err());

        // Returned, a request gives its place back although nothing
        // cancelled it: one place again.
        drop(slots.pop());
        let after_a_return =
            place(&CancellationToken::new()).expect("the place of a request that returned");
        assert!(place(&CancellationToken::new()).is_err());

        drop((slots, after_a_cancellation, after_a_return));
        let held = among.lock().expect("a count nothing poisoned");
        assert_eq!(held.open.len(), 0, "every slot dropped gave its place back");
    }

    /// What a connection on a byte stream tells the SDK of itself is what
    /// its handler tells: the name and the capabilities of this server, and
    /// the one revision it speaks, where the SDK's own answer is every
    /// revision it knows.
    #[tokio::test]
    async fn a_connection_describes_itself_as_its_handler_does() {
        let on_a_stream = OnAStream {
            handler: BridgeHandler::new(shared_server(), Principal::Stdio),
            subscriptions: Mutex::default(),
        };
        let told = Service::get_info(&on_a_stream);
        assert_eq!(told, ServerHandler::get_info(&on_a_stream.handler));
        assert_eq!(told.server_info.name, SERVER_NAME);
        assert_eq!(told.protocol_version, ProtocolVersion::V_2026_07_28);
        assert_ne!(
            told.capabilities,
            ServerCapabilities::default(),
            "it declares what it serves"
        );

        let spoken = [ProtocolVersion::V_2026_07_28];
        assert_eq!(
            Service::supported_protocol_versions(&on_a_stream).as_ref(),
            spoken
        );
        assert_eq!(
            ServerHandler::supported_protocol_versions(&on_a_stream.handler).as_ref(),
            spoken
        );
        // `.cargo/mutants.toml` leaves out the mutants that answer
        // `[ProtocolVersion::default()]`: they answer this very list for as
        // long as this holds.
        assert_eq!(ProtocolVersion::default(), ProtocolVersion::V_2026_07_28);
    }

    /// A count poisoned by a panic still counts: a place is taken and given
    /// back as before.
    #[test]
    fn a_poisoned_count_of_subscriptions_still_counts() {
        let among = Arc::new(Mutex::<OpenSubscriptions>::default());
        let poisoned = std::thread::spawn({
            let among = Arc::clone(&among);
            move || {
                let _held = among.lock().expect("a count nothing poisoned yet");
                panic!("poison the count");
            }
        })
        .join();
        assert!(poisoned.is_err() && among.is_poisoned());

        let request = CancellationToken::new();
        let slot = OpenSubscriptions::slot(&among, &request).expect("a place, poisoned or not");
        let count = || {
            among
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .open
                .len()
        };
        assert_eq!(count(), 1);
        drop(slot);
        assert_eq!(count(), 0);
    }

    /// A client that reads nothing opens listens and cancels each of them.
    /// A listen cancelled before its acknowledgement reached the transport
    /// writes nothing and returns; the others wait, each in its place, for
    /// their client to read. Every place comes back: once the client reads,
    /// all it wrote is taken, though that is several times what the window
    /// holds, the connection serves, and no subscription is left.
    #[tokio::test]
    async fn listens_opened_and_cancelled_unread_all_give_their_place_back() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        const ASKED: usize = 200;
        let server = shared_server();
        let window = server.config.read().await.limits.max_concurrent_commands
            + SUBSCRIPTIONS_PER_CONNECTION
            + WAITING_REQUESTS_PER_CONNECTION;
        assert!(4 * window < ASKED);
        let Wire {
            mut lines,
            mut writer,
            served: _served,
            ..
        } = Wire::serve_on(
            BridgeHandler::new(Arc::clone(&server), Principal::Stdio),
            CancellationToken::new(),
            NARROW_PIPE,
        );

        let opened = Arc::new(AtomicUsize::new(0));
        let writing = tokio::spawn({
            let opened = Arc::clone(&opened);
            async move {
                for id in 1..=ASKED {
                    let listen = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": "subscriptions/listen",
                        "params": listening_to_tools(),
                    });
                    let cancelled = json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": { "requestId": id },
                    });
                    writer
                        .write_all(format!("{listen}\n{cancelled}\n").as_bytes())
                        .await
                        .expect("the connection should stay open");
                    opened.fetch_add(1, Ordering::Relaxed);
                }
                let last = json!({
                    "jsonrpc": "2.0",
                    "id": "last",
                    "method": "unknown/method",
                    "params": with_envelope(json!({})),
                });
                writer
                    .write_all(format!("{last}\n").as_bytes())
                    .await
                    .expect("the connection should stay open");
                // The input stays open until the answers are read.
                writer
            }
        });

        // Nothing is read until the client has written all it can.
        tokio::time::timeout(WIRE_TIMEOUT, async {
            loop {
                let before = opened.load(Ordering::Relaxed);
                tokio::time::sleep(SILENCE).await;
                if opened.load(Ordering::Relaxed) == before {
                    break;
                }
            }
        })
        .await
        .expect("the client should come to write nothing more");

        loop {
            let line = tokio::time::timeout(WIRE_TIMEOUT, lines.next_line())
                .await
                .expect("the server should write as the client reads")
                .expect("the server output should be readable")
                .expect("the server should not have closed its output");
            let reply = Wire::read(&line);
            if reply["id"] == json!("last") {
                assert_eq!(reply["error"]["code"], json!(-32601), "{reply}");
                break;
            }
            assert_eq!(
                reply["method"],
                json!("notifications/subscriptions/acknowledged"),
                "a cancelled listen is acknowledged or not, and never answered: {reply}"
            );
        }
        assert_eq!(opened.load(Ordering::Relaxed), ASKED);
        let _writer = writing.await.expect("the writer should not panic");
        tokio::time::timeout(WIRE_TIMEOUT, async {
            while !server.subscriptions.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("every cancelled subscription should have left");
    }

    /// The place of a subscription is free from the moment its request is
    /// cancelled, not from the moment its handler is next polled: a client
    /// that ends one and opens another in the same breath, at the bound, is
    /// served. Both lines are written at once.
    ///
    /// The order this test needs is the scheduler's: on a multi-thread
    /// runtime of one worker, a task spawned from a task is polled next,
    /// ahead of one woken earlier, so the new handler runs before the
    /// cancelled one. Under another order the cancelled handler leaves
    /// first and the test passes whatever the count does: the rule itself
    /// is pinned by
    /// `a_connection_counts_the_subscriptions_whose_request_is_not_cancelled`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_subscription_ended_and_another_opened_in_one_breath_is_served_at_the_bound() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        let mut open = Vec::new();
        for _ in 0..SUBSCRIPTIONS_PER_CONNECTION {
            let id = wire.ask("subscriptions/listen", listening_to_tools()).await;
            let acknowledged = wire.next().await;
            assert_eq!(
                acknowledged["method"],
                json!("notifications/subscriptions/acknowledged"),
                "{acknowledged}"
            );
            open.push(id);
        }

        for (round, ended_id) in open.iter().enumerate() {
            let ended = json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": { "requestId": ended_id },
            });
            let opened = json!({
                "jsonrpc": "2.0",
                "id": format!("again-{round}"),
                "method": "subscriptions/listen",
                "params": listening_to_tools(),
            });
            wire.writer
                .write_all(format!("{ended}\n{opened}\n").as_bytes())
                .await
                .expect("the connection should stay open");
            let answered = wire.next().await;
            assert_eq!(
                answered["method"],
                json!("notifications/subscriptions/acknowledged"),
                "round {round}: {answered}"
            );
        }
    }

    /// With every slot of the concurrency bound taken (the normal busy
    /// state: the workers of running tasks hold them) a client must still be
    /// able to poll and cancel its tasks, or nothing could ever release a
    /// slot. Any other request waits for one.
    #[tokio::test]
    async fn tasks_are_polled_and_cancelled_while_every_slot_is_taken() {
        let server = shared_server();
        let slots = every_slot(&server).await;
        let mut wire = Wire::open(Arc::clone(&server));

        let mut asked = Vec::new();
        let mut first_task = None;
        for _ in 0..6 {
            let (task_id, _cancel) = server
                .task_store
                .create_task(&Principal::Stdio)
                .await
                .expect("the task store has room");
            asked.push(
                wire.ask(
                    "tasks/get",
                    with_tasks_envelope(json!({ "taskId": task_id })),
                )
                .await,
            );
            first_task.get_or_insert(task_id);
        }
        asked.push(
            wire.ask(
                "tasks/cancel",
                with_tasks_envelope(json!({ "taskId": first_task })),
            )
            .await,
        );
        let mut answered = Vec::new();
        while answered.len() < asked.len() {
            let reply = wire.next().await;
            assert!(reply["result"].is_object(), "{reply}");
            answered.push(reply["id"].clone());
        }
        for id in &asked {
            assert!(answered.contains(id), "{id} was not answered: {answered:?}");
        }

        // The control: a request that is not about a task does wait, and is
        // served as soon as a slot is free.
        let listed = wire.ask("tools/list", with_envelope(json!({}))).await;
        assert_eq!(wire.next_if_any().await, None, "tools/list must wait");
        drop(slots);
        let reply = wire.answer_to(&listed).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");
    }

    /// A call cancelled while it waits for a slot gives up its place: the
    /// tool never runs. And a request its client cancelled is not answered.
    #[tokio::test]
    async fn a_call_cancelled_while_it_waits_for_a_slot_never_runs() {
        let server = shared_server();
        // A tool of the registry: its calls are counted when they run.
        let call = || {
            with_envelope(json!({
                "name": "ssh_status",
                "arguments": {},
            }))
        };
        let slots = every_slot(&server).await;
        let mut wire = Wire::open(Arc::clone(&server));

        let cancelled = wire.ask("tools/call", call()).await;
        let kept = wire.ask("tools/call", call()).await;
        wire.notify(
            "notifications/cancelled",
            json!({ "requestId": cancelled, "reason": "no longer needed" }),
        )
        .await;
        // Both calls wait: the cancellation is read while they do.
        assert_eq!(wire.next_if_any().await, None);
        drop(slots);

        let reply = wire.next().await;
        assert_eq!(reply["id"], kept, "{reply}");
        assert!(reply["result"].is_object(), "{reply}");
        assert_eq!(
            wire.next_if_any().await,
            None,
            "nothing for the cancelled call"
        );
        assert_eq!(
            server
                .metrics
                .tool_calls_total
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the call that was kept ran, and only that one"
        );
    }

    /// A request id is chosen by its client, so two connections may use the
    /// same one. A cancellation names a request of the connection it
    /// arrives on, never one of another connection.
    #[tokio::test]
    async fn a_cancellation_reaches_only_the_connection_it_arrives_on() {
        let server = shared_server();
        let slots = every_slot(&server).await;
        let mut ours = Wire::open(Arc::clone(&server));
        let mut theirs = Wire::open(Arc::clone(&server));
        let our_id = ours.ask("tools/list", with_envelope(json!({}))).await;
        let their_id = theirs.ask("tools/list", with_envelope(json!({}))).await;
        assert_eq!(our_id, their_id, "both connections use the same id");

        theirs
            .notify("notifications/cancelled", json!({ "requestId": their_id }))
            .await;
        assert_eq!(theirs.next_if_any().await, None);
        drop(slots);

        let reply = ours.answer_to(&our_id).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");
        assert_eq!(theirs.next_if_any().await, None, "theirs was cancelled");
    }

    /// A client ends a subscription by cancelling its request. The stream is
    /// not answered while it is open, nor when it is cancelled, and the
    /// connection serves other requests throughout.
    #[tokio::test]
    async fn a_cancelled_subscription_is_dropped_without_an_answer() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        let listening = wire.ask("subscriptions/listen", listening_to_tools()).await;
        let acknowledged = wire.next().await;
        assert_eq!(
            acknowledged["method"],
            json!("notifications/subscriptions/acknowledged"),
            "{acknowledged}"
        );

        let (before, reply) = wire.exchange("tools/list", with_envelope(json!({}))).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");
        assert!(before.is_empty(), "{before:?}");
        assert_eq!(server.subscriptions.len(), 1);

        wire.notify("notifications/cancelled", json!({ "requestId": listening }))
            .await;
        assert_eq!(wire.next_if_any().await, None);
        assert!(server.subscriptions.is_empty());
        let reply = wire.request("tools/list", with_envelope(json!({}))).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");
    }

    /// A client that exits closes its side, and the connection ends at once:
    /// on stdio the server does not outlive its client.
    #[tokio::test]
    async fn a_connection_ends_with_its_input() {
        let mut wire = Wire::open(shared_server());
        let reply = wire.request("tools/list", with_envelope(json!({}))).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");

        let (elapsed, written) = wire.end().await;
        assert!(elapsed < Duration::from_secs(1), "it took {elapsed:?}");
        assert!(written.is_empty(), "{written:?}");
    }

    /// The transport closing is its client ending the subscriptions open on
    /// it. They end at once, and none is answered: the completion result is
    /// for a subscription the SERVER ends, and a client that reconnects after
    /// an unclean close must not be told this one was clean.
    #[tokio::test]
    async fn the_end_of_a_connection_ends_its_subscriptions_without_answering_them() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        wire.ask("subscriptions/listen", listening_to_tools()).await;
        wire.ask(
            "subscriptions/listen",
            with_envelope(json!({ "notifications": { "promptsListChanged": true } })),
        )
        .await;
        for _ in 0..2 {
            let acknowledged = wire.next().await;
            assert_eq!(
                acknowledged["method"],
                json!("notifications/subscriptions/acknowledged"),
                "{acknowledged}"
            );
        }
        assert_eq!(server.subscriptions.len(), 2);

        let (elapsed, written) = wire.end().await;
        assert!(elapsed < Duration::from_secs(1), "it took {elapsed:?}");
        assert!(written.is_empty(), "{written:?}");
        assert!(server.subscriptions.is_empty());
    }

    /// A client may write its requests and close its side straight away, as
    /// a script piping one request in does. What it asked is still answered.
    #[tokio::test]
    async fn a_request_is_answered_after_the_input_has_ended() {
        let server = shared_server();
        let slots = every_slot(&server).await;
        let mut wire = Wire::open(Arc::clone(&server));
        let asked = wire.ask("tools/list", with_envelope(json!({}))).await;
        // The request waits for a slot, and the input ends while it does.
        tokio::spawn(async move {
            tokio::time::sleep(SILENCE).await;
            drop(slots);
        });

        let (_elapsed, written) = wire.end().await;
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0]["id"], asked);
        assert!(written[0]["result"]["tools"].is_array(), "{written:?}");
    }

    /// Every connection of a listener is handed the listener's shutdown
    /// token, and the SDK cancels the token it is given when its connection
    /// ends. One client leaving must not end the others.
    #[tokio::test]
    async fn a_connection_that_ends_leaves_the_others_open() {
        let server = shared_server();
        let shutdown = CancellationToken::new();
        let first = Wire::serve_until(
            BridgeHandler::new(Arc::clone(&server), Principal::Stdio),
            shutdown.clone(),
        );
        let mut second = Wire::serve_until(
            BridgeHandler::new(Arc::clone(&server), Principal::Stdio),
            shutdown.clone(),
        );

        first.end().await;
        assert!(!shutdown.is_cancelled());
        let reply = second.request("tools/list", with_envelope(json!({}))).await;
        assert!(reply["result"]["tools"].is_array(), "{reply}");

        // Cancelled by the listener, the token does end what is left.
        shutdown.cancel();
        tokio::time::timeout(WIRE_TIMEOUT, &mut second.served)
            .await
            .expect("a cancelled listener should end its connections")
            .expect("the task serving the connection should not panic");
    }

    fn tool_calls(server: &McpServer) -> u64 {
        server
            .metrics
            .tool_calls_total
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The answer of a confirming client to the question `asked` put, with
    /// the state that question was signed under.
    fn confirmation_of(asked: &Value) -> Value {
        let state = asked["result"]["requestState"]
            .as_str()
            .expect("a full exchange signs the state of its question")
            .to_owned();
        let mut confirmed = destructive_call_from_a_confirming_client();
        confirmed["requestState"] = json!(state);
        confirmed["inputResponses"] = json!({
            McpServer::CONFIRM_KEY: { "action": "accept", "content": { "confirm": true } },
        });
        confirmed
    }

    /// The refusal of a state that is not its presenter's: a malformed
    /// parameter, with the wording every refused state gets.
    fn assert_state_refused(reply: &Value) {
        assert_eq!(reply["error"]["code"], json!(-32602), "{reply}");
        assert!(
            reply["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("`requestState` is not valid")),
            "{reply}"
        );
        assert!(reply.get("result").is_none(), "{reply}");
    }

    /// A confirmation counts on the exchange that asked for it, and on no
    /// other. The signed state of a confirmation is issued to the caller of
    /// a session, so the one a full exchange obtained, replayed with its
    /// answer on an answer-only exchange of the same server, runs nothing:
    /// an answer-only exchange has no session, and refuses the state before
    /// it reads any answer.
    #[tokio::test]
    async fn a_confirmation_obtained_on_a_full_exchange_is_refused_on_an_answer_only_one() {
        // A transport that names its caller, and names the very principal
        // the state was issued to.
        let the_same_caller: CallerOf = |_| Some(Principal::Stdio);

        let server = shared_server();
        let mut full = Wire::open(Arc::clone(&server));
        let asked = full
            .request("tools/call", destructive_call_from_a_confirming_client())
            .await;
        let confirmed = confirmation_of(&asked);

        // Knowing who asks does not make an answer-only exchange one that
        // may confirm.
        for caller in [nobody, the_same_caller] {
            let mut answer_only =
                Wire::serve(BridgeHandler::answer_only(Arc::clone(&server), caller));
            let reply = answer_only.request("tools/call", confirmed.clone()).await;
            assert_state_refused(&reply);
            assert_eq!(tool_calls(&server), 0, "the tool must not have run");
        }

        // The control: that state and that answer are what the full exchange
        // waits for. There the tool runs, and fails on its unknown host.
        let reply = full.request("tools/call", confirmed).await;
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(!text.contains("confirm"), "{reply}");
        assert_eq!(tool_calls(&server), 1, "{reply}");
    }

    /// A confirmation is its caller's. Another caller of the same server who
    /// replays it, state and answer, runs nothing; the caller it was given
    /// to is served from any of their connections, as the state is bound to
    /// who they are and not to the connection they asked on.
    #[tokio::test]
    async fn a_confirmation_counts_for_the_caller_it_was_given_to() {
        let server = shared_server();
        let owner = Principal::Peer { uid: 1000 };
        let mut asking = Wire::open_as(Arc::clone(&server), owner.clone());
        let asked = asking
            .request("tools/call", destructive_call_from_a_confirming_client())
            .await;
        let confirmed = confirmation_of(&asked);

        for other in [
            Principal::Peer { uid: 1001 },
            Principal::Peer { uid: 0 },
            Principal::Stdio,
        ] {
            let mut wire = Wire::open_as(Arc::clone(&server), other.clone());
            let reply = wire.request("tools/call", confirmed.clone()).await;
            assert_state_refused(&reply);
            assert_eq!(tool_calls(&server), 0, "{other:?} must run nothing");
        }

        let mut again = Wire::open_as(Arc::clone(&server), owner);
        let reply = again.request("tools/call", confirmed).await;
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(!text.contains("confirm"), "{reply}");
        assert_eq!(tool_calls(&server), 1, "{reply}");
    }

    /// What a caller is answered about a task that is not theirs: for each
    /// of `tasks/get`, `tasks/update` and `tasks/cancel`, the error of an id
    /// no task has, to the letter.
    async fn assert_no_such_task(wire: &mut Wire, task_id: &str) {
        for method in ["tasks/get", "tasks/update", "tasks/cancel"] {
            let params = |id: &str| {
                let mut params = json!({ "taskId": id });
                if method == "tasks/update" {
                    params["inputResponses"] = json!({});
                }
                with_tasks_envelope(params)
            };
            let refused = wire.request(method, params(task_id)).await;
            let unknown = wire.request(method, params("no-such-task")).await;
            assert_eq!(
                refused["error"]["code"],
                json!(-32602),
                "{method}: {refused}"
            );
            assert!(refused.get("result").is_none(), "{method}: {refused}");
            assert_eq!(
                refused["error"]["message"]
                    .as_str()
                    .map(|message| message.replace(task_id, "no-such-task")),
                unknown["error"]["message"].as_str().map(str::to_owned),
                "{method}: a task of somebody else must read as an unknown id"
            );
            assert_eq!(
                refused["error"].get("data"),
                unknown["error"].get("data"),
                "{method}"
            );
        }
    }

    /// A task, on the wire, is its caller's. Its caller polls it from any of
    /// their connections, as a task outlives the connection that started
    /// it. Anybody else who has its id is answered that there is no such
    /// task, cannot cancel it, and learns nothing by asking.
    #[tokio::test]
    async fn a_task_is_answered_to_its_caller_only() {
        let server = shared_server();
        let owner = Principal::Peer { uid: 1000 };
        let mut starting = Wire::open_as(Arc::clone(&server), owner.clone());
        let (_told, reply) = starting
            .exchange(
                "tools/call",
                with_tasks_envelope(json!({
                    "name": "ssh_vuln_scan",
                    "arguments": { "host": "no-such-host" },
                })),
            )
            .await;
        let task_id = reply["result"]["taskId"]
            .as_str()
            .expect("the handle of the task")
            .to_owned();
        starting.end().await;

        for other in [
            Principal::Peer { uid: 1001 },
            Principal::Peer { uid: 0 },
            Principal::Stdio,
        ] {
            let mut wire = Wire::open_as(Arc::clone(&server), other);
            assert_no_such_task(&mut wire, &task_id).await;
        }
        // A transport that could not tell who asks owns no task either.
        let mut unidentified = Wire::serve(BridgeHandler::answer_only(Arc::clone(&server), nobody));
        assert_no_such_task(&mut unidentified, &task_id).await;

        // Its owner still has it, on a connection that is not the one that
        // started it.
        let mut later = Wire::open_as(Arc::clone(&server), owner);
        let polled = later
            .request(
                "tasks/get",
                with_tasks_envelope(json!({ "taskId": task_id })),
            )
            .await;
        assert_eq!(polled["result"]["taskId"], json!(task_id), "{polled}");
    }

    /// The work of a task goes on whoever else asks for it to be cancelled:
    /// the worker's token is cancelled by the request of its owner, and by
    /// that one only.
    #[tokio::test]
    async fn a_task_is_cancelled_on_the_wire_by_its_caller_only() {
        let server = shared_server();
        let owner = Principal::Peer { uid: 1000 };
        let (task_id, work) = server
            .task_store
            .create_task(&owner)
            .await
            .expect("the task store has room");
        let cancel = with_tasks_envelope(json!({ "taskId": task_id }));

        let mut other = Wire::open_as(Arc::clone(&server), Principal::Peer { uid: 1001 });
        let reply = other.request("tasks/cancel", cancel.clone()).await;
        assert_eq!(reply["error"]["code"], json!(-32602), "{reply}");
        assert!(!work.is_cancelled(), "the work must go on");
        let status = server
            .task_store
            .get_task(&owner, &task_id)
            .await
            .expect("the task of its owner")
            .status;
        assert_eq!(status, crate::ports::protocol::TaskStatus::Working);

        let mut own = Wire::open_as(Arc::clone(&server), owner);
        let reply = own.request("tasks/cancel", cancel).await;
        assert!(reply.get("error").is_none(), "{reply}");
        assert!(work.is_cancelled());
    }

    /// The caller of a connection is the one its transport named: the
    /// accept loop hands the principal of each session to what serves it.
    /// Served as one user, a connection is answered about that user's task
    /// and about no other's.
    #[tokio::test]
    async fn a_connection_is_served_as_the_client_its_transport_named() {
        let server = shared_server();
        let named = Principal::Peer { uid: 1001 };
        let task_of = async |owner: &Principal| {
            server
                .task_store
                .create_task(owner)
                .await
                .expect("the task store has room")
                .0
        };
        let own = task_of(&named).await;
        let of_the_owner = task_of(&Principal::Peer { uid: 1000 }).await;
        let of_stdio = task_of(&Principal::Stdio).await;

        let mut wire = Wire::accepted_as(Arc::clone(&server), named);
        let polled = wire
            .request("tasks/get", with_tasks_envelope(json!({ "taskId": own })))
            .await;
        assert_eq!(polled["result"]["taskId"], json!(own), "{polled}");
        assert_no_such_task(&mut wire, &of_the_owner).await;
        assert_no_such_task(&mut wire, &of_stdio).await;
        wire.end().await;
    }

    /// What a task tells of itself goes to the connection that started it
    /// and to no other, another connection of the same caller included: a
    /// task is polled from anywhere by its owner, and notified where it was
    /// asked for.
    #[tokio::test]
    async fn a_task_notifies_the_connection_that_started_it_and_no_other() {
        let server = shared_server();
        let owner = Principal::Peer { uid: 1000 };
        let mut starting = Wire::open_as(Arc::clone(&server), owner.clone());
        let mut same_caller = Wire::open_as(Arc::clone(&server), owner);
        let mut another_caller = Wire::open_as(Arc::clone(&server), Principal::Peer { uid: 1001 });
        // Both are being served, and listen to what the server publishes.
        for wire in [&mut same_caller, &mut another_caller] {
            let reply = wire.request("tools/list", with_envelope(json!({}))).await;
            assert!(reply["result"]["tools"].is_array(), "{reply}");
        }

        let (mut told, reply) = starting
            .exchange(
                "tools/call",
                with_tasks_envelope(json!({
                    "name": "ssh_vuln_scan",
                    "arguments": { "host": "no-such-host" },
                })),
            )
            .await;
        assert_eq!(reply["result"]["resultType"], json!("task"), "{reply}");
        while told.len() < 2 {
            told.push(starting.next().await);
        }
        assert_eq!(told[1]["params"]["status"], json!("completed"), "{told:?}");

        assert_eq!(same_caller.next_if_any().await, None);
        assert_eq!(another_caller.next_if_any().await, None);
    }

    /// An answer-only exchange starts no task, whoever its caller is and
    /// whatever its request declares: the call that would be a task on a
    /// full exchange is answered when it has run.
    #[tokio::test]
    async fn an_answer_only_exchange_starts_no_task_for_a_caller_it_knows() {
        fn alice(_extensions: &Extensions) -> Option<Principal> {
            Principal::bearer("https://issuer.example", "alice")
        }

        let server = shared_server();
        let call = with_tasks_envelope(json!({
            "name": "ssh_vuln_scan",
            "arguments": { "host": "no-such-host" },
        }));
        let mut answer_only = Wire::serve(BridgeHandler::answer_only(Arc::clone(&server), alice));
        let reply = answer_only.request("tools/call", call.clone()).await;
        assert_eq!(reply["result"]["resultType"], json!("complete"), "{reply}");
        assert_eq!(reply["result"]["isError"], json!(true), "{reply}");
        assert!(reply["result"].get("taskId").is_none(), "{reply}");
        assert!(server.task_store.is_empty().await);

        // The control: on a full exchange that call is a task.
        let mut full = Wire::open(Arc::clone(&server));
        let (_told, reply) = full.exchange("tools/call", call).await;
        assert_eq!(reply["result"]["resultType"], json!("task"), "{reply}");
    }

    /// A transport that serves each request on its own names the caller of
    /// each: a task is answered to the request its owner makes, and to no
    /// other request of the same transport.
    #[tokio::test]
    async fn a_request_of_an_answer_only_exchange_is_its_own_callers() {
        fn alice(_extensions: &Extensions) -> Option<Principal> {
            Principal::bearer("https://issuer.example", "alice")
        }
        fn bob(_extensions: &Extensions) -> Option<Principal> {
            Principal::bearer("https://issuer.example", "bob")
        }

        let server = shared_server();
        let owner = Principal::bearer("https://issuer.example", "alice").expect("a subject");
        let (task_id, _cancel) = server
            .task_store
            .create_task(&owner)
            .await
            .expect("the task store has room");

        let mut as_bob = Wire::serve(BridgeHandler::answer_only(Arc::clone(&server), bob));
        assert_no_such_task(&mut as_bob, &task_id).await;

        let mut as_alice = Wire::serve(BridgeHandler::answer_only(Arc::clone(&server), alice));
        let polled = as_alice
            .request(
                "tasks/get",
                with_tasks_envelope(json!({ "taskId": task_id })),
            )
            .await;
        assert_eq!(polled["result"]["taskId"], json!(task_id), "{polled}");
        assert_eq!(polled["result"]["status"], json!("working"), "{polled}");
    }

    /// A call does not wait for its client to read. With a client that reads
    /// nothing, the tool runs to its end and its slot of the concurrency
    /// bound goes back; what it queued is written as the client reads, before
    /// its answer.
    #[tokio::test]
    async fn a_call_gives_its_slot_back_while_its_client_reads_nothing() {
        let server = shared_server();
        let free = server.concurrent_limit.available_permits();
        let mut wire = Wire::serve_on(
            BridgeHandler::new(Arc::clone(&server), Principal::Stdio),
            CancellationToken::new(),
            NARROW_PIPE,
        );
        let mut params = with_envelope(json!({
            "name": "ssh_docker_ps",
            "arguments": { "host": "no-such-host" },
        }));
        params["_meta"]["progressToken"] = json!("p-1");
        let id = wire.ask("tools/call", params).await;

        tokio::time::timeout(WIRE_TIMEOUT, async {
            while tool_calls(&server) == 0 || server.concurrent_limit.available_permits() != free {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the call should end and free its slot although nothing is read");

        let mut progress = 0;
        let reply = loop {
            let message = wire.next().await;
            if message.get("id") == Some(&id) {
                break message;
            }
            if message["method"] == json!("notifications/progress") {
                progress += 1;
            }
        };
        assert_eq!(progress, 3, "the progress comes before the answer");
        assert_eq!(reply["result"]["isError"], json!(true), "{reply}");
    }

    /// A connection holds a bounded number of subscriptions. One more is
    /// refused before anything is acknowledged; the place of a subscription
    /// that ended is free again; another connection has its own.
    #[tokio::test]
    async fn a_connection_holds_a_bounded_number_of_subscriptions() {
        async fn listen(wire: &mut Wire) -> Value {
            let id = wire.ask("subscriptions/listen", listening_to_tools()).await;
            let acknowledged = wire.next().await;
            assert_eq!(
                acknowledged["method"],
                json!("notifications/subscriptions/acknowledged"),
                "{acknowledged}"
            );
            id
        }

        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        let mut open = Vec::new();
        for _ in 0..SUBSCRIPTIONS_PER_CONNECTION {
            open.push(listen(&mut wire).await);
        }
        assert_eq!(server.subscriptions.len(), SUBSCRIPTIONS_PER_CONNECTION);

        let reply = wire
            .request("subscriptions/listen", listening_to_tools())
            .await;
        assert_eq!(reply["error"]["code"], json!(-32600), "{reply}");
        assert!(reply.get("result").is_none(), "{reply}");
        assert_eq!(server.subscriptions.len(), SUBSCRIPTIONS_PER_CONNECTION);

        wire.notify("notifications/cancelled", json!({ "requestId": open[0] }))
            .await;
        tokio::time::timeout(WIRE_TIMEOUT, async {
            while server.subscriptions.len() == SUBSCRIPTIONS_PER_CONNECTION {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the cancelled subscription should end");
        listen(&mut wire).await;

        let mut other = Wire::open(Arc::clone(&server));
        listen(&mut other).await;
        assert_eq!(server.subscriptions.len(), SUBSCRIPTIONS_PER_CONNECTION + 1);
    }

    /// A client that does not read its answers is not read from: the server
    /// holds the requests of its window, and no more. Once the client reads,
    /// every request it wrote is answered.
    #[tokio::test]
    async fn a_client_that_does_not_read_its_answers_is_not_read_from() {
        const ASKED: usize = 400;
        let server = shared_server();
        let window = server.config.read().await.limits.max_concurrent_commands
            + SUBSCRIPTIONS_PER_CONNECTION
            + WAITING_REQUESTS_PER_CONNECTION;
        let Wire {
            mut lines,
            mut writer,
            served: _served,
            ..
        } = Wire::serve_on(
            BridgeHandler::new(server, Principal::Stdio),
            CancellationToken::new(),
            NARROW_PIPE,
        );

        let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let writing = tokio::spawn({
            let written = Arc::clone(&written);
            async move {
                for id in 1..=ASKED {
                    let mut line = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": "unknown/method",
                        "params": with_envelope(json!({})),
                    })
                    .to_string();
                    line.push('\n');
                    writer
                        .write_all(line.as_bytes())
                        .await
                        .expect("the connection should stay open");
                    written.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                // The input stays open until the answers are read.
                writer
            }
        });

        // The server reads as far as its window...
        tokio::time::timeout(WIRE_TIMEOUT, async {
            while written.load(std::sync::atomic::Ordering::Relaxed) < window {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the server should take as many requests as its window holds");
        // ... and stops there: the client can write no further.
        let held = tokio::time::timeout(WIRE_TIMEOUT, async {
            loop {
                let before = written.load(std::sync::atomic::Ordering::Relaxed);
                tokio::time::sleep(SILENCE).await;
                if written.load(std::sync::atomic::Ordering::Relaxed) == before {
                    break before;
                }
            }
        })
        .await
        .expect("the client should be stopped before it has written everything");
        // The window, the request waiting for a place in it, and one whose
        // last bytes are still in the pipe.
        assert!(
            held <= window + 2,
            "{held} requests were taken from a client that reads nothing (window: {window})"
        );

        let mut answered = std::collections::BTreeSet::new();
        while answered.len() < ASKED {
            let line = tokio::time::timeout(WIRE_TIMEOUT, lines.next_line())
                .await
                .expect("the server should answer as the client reads")
                .expect("the server output should be readable")
                .expect("the server should not have closed its output");
            let reply = Wire::read(&line);
            assert_eq!(reply["error"]["code"], json!(-32601), "{reply}");
            answered.insert(reply["id"].as_u64().expect("the id of a request"));
        }
        assert_eq!(answered.len(), ASKED);
        let _writer = writing.await.expect("the writer should not panic");
    }

    /// A request cannot be put out of its client's reach by a second one
    /// under the same id. The SDK would run both and keep the means to
    /// cancel the second only; here the second is ignored, and a
    /// cancellation still stops the first.
    #[tokio::test]
    async fn a_request_reusing_an_id_in_flight_is_ignored() {
        let server = shared_server();
        let slots = every_slot(&server).await;
        let mut wire = Wire::open(Arc::clone(&server));
        let call = json!({
            "jsonrpc": "2.0",
            "id": "same",
            "method": "tools/call",
            "params": with_envelope(json!({ "name": "ssh_status", "arguments": {} })),
        });
        wire.send(&call).await;
        wire.send(&call).await;
        wire.notify("notifications/cancelled", json!({ "requestId": "same" }))
            .await;
        // The control of the cancellation: a request that is kept.
        let kept = wire.ask("tools/list", with_envelope(json!({}))).await;
        assert_eq!(
            wire.next_if_any().await,
            None,
            "everything waits for a slot"
        );
        drop(slots);

        let reply = wire.next().await;
        assert_eq!(reply["id"], kept, "{reply}");
        assert_eq!(
            wire.next_if_any().await,
            None,
            "nothing under the reused id"
        );
        assert_eq!(tool_calls(&server), 0, "neither call may have run");

        // The id is free again once its request is over.
        wire.send(&call).await;
        let reply = wire.answer_to(&json!("same")).await;
        assert!(reply["result"].is_object(), "{reply}");
        assert_eq!(tool_calls(&server), 1);
    }

    /// The id of a cancelled request is free at once, while its handler
    /// still runs: a request made under it is served, and answered for
    /// itself. The revision forbids a client to reuse an id; one that does
    /// is not left without an answer, nor given the answer of the request
    /// it cancelled.
    #[tokio::test]
    async fn a_request_reusing_the_id_of_a_cancelled_request_is_served_for_itself() {
        let server = shared_server();
        let slots = every_slot(&server).await;
        let mut wire = Wire::open(Arc::clone(&server));
        // A call that waits for a slot, then cancelled by its client.
        wire.send(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": with_envelope(json!({ "name": "ssh_status", "arguments": {} })),
        }))
        .await;
        wire.notify("notifications/cancelled", json!({ "requestId": 7 }))
            .await;
        // The same id, for a request that takes no slot.
        wire.send(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tasks/get",
            "params": with_tasks_envelope(json!({ "taskId": "no-such-task" })),
        }))
        .await;

        let reply = wire.next().await;
        assert_eq!(reply["id"], json!(7), "{reply}");
        assert_eq!(reply["error"]["code"], json!(-32602), "{reply}");
        assert_eq!(
            reply["error"]["message"],
            json!("Task not found: no-such-task"),
            "the answer of the request asked last"
        );
        assert_eq!(wire.next_if_any().await, None);
        drop(slots);
        assert_eq!(
            wire.next_if_any().await,
            None,
            "nothing of the cancelled call"
        );
        assert_eq!(tool_calls(&server), 0);
    }

    /// A subscription whose client is slow to read still ends when that
    /// client cancels it: the cancellation does not wait for the publication
    /// being written.
    #[tokio::test]
    async fn a_subscription_ends_when_cancelled_although_its_client_reads_nothing() {
        let server = shared_server();
        let mut wire = Wire::serve_on(
            BridgeHandler::new(Arc::clone(&server), Principal::Stdio),
            CancellationToken::new(),
            NARROW_PIPE,
        );
        let listening = wire.ask("subscriptions/listen", listening_to_tools()).await;
        let acknowledged = wire.next().await;
        assert_eq!(
            acknowledged["method"],
            json!("notifications/subscriptions/acknowledged"),
            "{acknowledged}"
        );
        tokio::time::timeout(WIRE_TIMEOUT, async {
            while server.subscriptions.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the subscription should be registered");

        // A publication the client does not read: the pipe is too small for
        // it, so the stream is writing it for as long as nothing is read.
        assert_eq!(
            server
                .subscriptions
                .publish_topic(NotificationTopic::ToolsListChanged),
            1
        );
        tokio::time::sleep(SILENCE).await;
        wire.notify("notifications/cancelled", json!({ "requestId": listening }))
            .await;
        tokio::time::timeout(WIRE_TIMEOUT, async {
            while !server.subscriptions.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the subscription should end although its client reads nothing");
    }

    /// A call the server elects to run as a task, on the wire. Its caller is
    /// told the task is working, is answered with the handle, and is told
    /// how the task ended, with its result. The end is told before the
    /// answer or after it, as the worker is quick or not; either way it
    /// reaches the caller, once.
    #[tokio::test]
    async fn a_call_run_as_a_task_tells_its_caller_how_the_task_goes() {
        let mut wire = Wire::open(shared_server());
        let (mut told, reply) = wire
            .exchange(
                "tools/call",
                with_tasks_envelope(json!({
                    "name": "ssh_vuln_scan",
                    "arguments": { "host": "no-such-host" },
                })),
            )
            .await;
        assert_eq!(reply["result"]["resultType"], json!("task"), "{reply}");
        assert_eq!(reply["result"]["status"], json!("working"), "{reply}");
        let task = reply["result"]["taskId"].clone();
        assert!(task.is_string(), "{reply}");

        while told.len() < 2 {
            told.push(wire.next().await);
        }
        assert_eq!(wire.next_if_any().await, None, "{told:?}");
        for notification in &told {
            assert_eq!(notification["method"], json!("notifications/tasks"));
            assert_eq!(notification["params"]["taskId"], task, "{notification}");
        }
        assert_eq!(told[0]["params"]["status"], json!("working"), "{told:?}");
        assert!(told[0]["params"].get("result").is_none(), "{told:?}");
        assert_eq!(told[1]["params"]["status"], json!("completed"), "{told:?}");
        assert_eq!(
            told[1]["params"]["result"]["isError"],
            json!(true),
            "the notification carries the result of the task: {told:?}"
        );
    }

    /// A task that ends after its call was answered still tells its caller
    /// how it ended: what a call notifies outlives its answer for as long as
    /// a task holds the channel.
    #[tokio::test]
    async fn a_task_that_ends_after_its_answer_still_tells_its_caller() {
        // A host that takes a connection and says nothing: the scan waits on
        // it for as long as the connection is held.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let port = listener.local_addr().expect("its address").port();
        let hang_up = Arc::new(tokio::sync::Notify::new());
        let host = tokio::spawn({
            let hang_up = Arc::clone(&hang_up);
            async move {
                let mut connections = Vec::new();
                loop {
                    tokio::select! {
                        () = hang_up.notified() => break,
                        accepted = listener.accept() => connections.extend(accepted),
                    }
                }
            }
        });
        let mut config = test_config();
        config.hosts.insert(
            "silent".to_owned(),
            serde_json::from_value(json!({
                "hostname": "127.0.0.1",
                "port": port,
                "user": "tester",
                "auth": { "type": "agent" },
            }))
            .expect("a host"),
        );
        let (server, _audit_task) = McpServer::new(config);
        let mut wire = Wire::open(Arc::new(server));

        let (mut told, reply) = wire
            .exchange(
                "tools/call",
                with_tasks_envelope(json!({
                    "name": "ssh_vuln_scan",
                    "arguments": { "host": "silent" },
                })),
            )
            .await;
        assert_eq!(reply["result"]["resultType"], json!("task"), "{reply}");
        let task = reply["result"]["taskId"].clone();
        if told.is_empty() {
            told.push(wire.next().await);
        }
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(told[0]["params"]["status"], json!("working"), "{told:?}");
        assert_eq!(
            wire.next_if_any().await,
            None,
            "the scan is still waiting on its host"
        );

        // The host hangs up and is gone: the scan fails, and the task ends.
        hang_up.notify_one();
        host.await.expect("the host should not panic");
        let ended = wire.next().await;
        assert_eq!(ended["method"], json!("notifications/tasks"), "{ended}");
        assert_eq!(ended["params"]["taskId"], task, "{ended}");
        assert_eq!(ended["params"]["status"], json!("completed"), "{ended}");
        assert_eq!(ended["params"]["result"]["isError"], json!(true), "{ended}");
    }

    /// The id of a request goes to the log as one value, and a bounded one.
    #[test]
    fn a_request_id_is_logged_as_one_bounded_value() {
        let logged = |id: RequestId| format!("{:?}", LoggedId(&id));
        assert_eq!(logged(RequestId::Number(7)), "7");
        assert_eq!(logged(RequestId::String("abc".into())), "\"abc\"");
        // A text that would read as other fields of its line, and end it.
        assert_eq!(
            logged(RequestId::String("7 method=tools/call}\n".into())),
            "\"7 method=tools/call}\\n\""
        );
        let long = "é".repeat(LOGGED_ID_CHARS + 1);
        assert_eq!(
            logged(RequestId::String(long.as_str().into())),
            format!("\"{}\"…", "é".repeat(LOGGED_ID_CHARS))
        );
    }

    /// A scripted line transport: hands out `incoming`, then reports the end
    /// of its input for good. What it is sent is written when its client
    /// reads: `read` holds one permit for each message that client reads.
    struct Scripted {
        incoming: std::collections::VecDeque<RxJsonRpcMessage<RoleServer>>,
        read: Arc<Semaphore>,
        /// What it was given to write, in order.
        sent: Arc<std::sync::Mutex<Vec<Value>>>,
    }

    impl Scripted {
        /// A script whose client reads whatever it is sent.
        fn of(incoming: impl IntoIterator<Item = RxJsonRpcMessage<RoleServer>>) -> Self {
            Self {
                incoming: incoming.into_iter().collect(),
                read: Arc::new(Semaphore::new(Semaphore::MAX_PERMITS)),
                sent: Arc::default(),
            }
        }

        /// The same script, whose client reads nothing until `read` is
        /// given permits.
        fn of_a_client_that_does_not_read(
            incoming: impl IntoIterator<Item = RxJsonRpcMessage<RoleServer>>,
        ) -> Self {
            Self {
                read: Arc::new(Semaphore::new(0)),
                ..Self::of(incoming)
            }
        }
    }

    impl Transport<RoleServer> for Scripted {
        type Error = std::io::Error;

        fn send(
            &mut self,
            item: TxJsonRpcMessage<RoleServer>,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
            self.sent
                .lock()
                .expect("no test panics while it holds this lock")
                .push(serde_json::to_value(&item).expect("a message"));
            let read = Arc::clone(&self.read);
            async move {
                if let Ok(permit) = read.acquire_owned().await {
                    permit.forget();
                }
                Ok(())
            }
        }

        fn receive(&mut self) -> impl Future<Output = Option<RxJsonRpcMessage<RoleServer>>> + Send {
            std::future::ready(self.incoming.pop_front())
        }

        fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
            std::future::ready(Ok(()))
        }
    }

    fn incoming(message: Value) -> RxJsonRpcMessage<RoleServer> {
        serde_json::from_value(message).expect("a message a client may send")
    }

    fn scripted_request(id: u32, method: &str, params: &Value) -> RxJsonRpcMessage<RoleServer> {
        incoming(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
    }

    /// A request under an id of any form a client may choose.
    fn scripted_request_as(
        id: &Value,
        method: &str,
        params: &Value,
    ) -> RxJsonRpcMessage<RoleServer> {
        incoming(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
    }

    fn scripted_cancellation(id: u32) -> RxJsonRpcMessage<RoleServer> {
        scripted_cancellation_of(&json!(id))
    }

    fn scripted_cancellation_of(id: &Value) -> RxJsonRpcMessage<RoleServer> {
        incoming(json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": id },
        }))
    }

    /// The answer of the SDK to the request it knows as `own`.
    fn scripted_answer(own: &RequestId) -> TxJsonRpcMessage<RoleServer> {
        JsonRpcMessage::error(
            ErrorData::internal_error("answered", None),
            Some(own.clone()),
        )
    }

    /// The id under which the SDK is handed `message`, a request.
    fn own_id(message: &RxJsonRpcMessage<RoleServer>) -> RequestId {
        match message {
            JsonRpcMessage::Request(request) => request.id.clone(),
            other => panic!("not a request: {other:?}"),
        }
    }

    /// The id its client chose for `message`, a request the transport handed
    /// out: what its handler will read in its context.
    fn client_of(message: &RxJsonRpcMessage<RoleServer>) -> RequestId {
        match message {
            JsonRpcMessage::Request(request) => request
                .request
                .extensions()
                .get::<Admission>()
                .expect("a request the transport handed out carries its admission")
                .client
                .clone(),
            other => panic!("not a request: {other:?}"),
        }
    }

    /// The request a cancellation handed to the SDK names.
    fn cancelled_id(message: &RxJsonRpcMessage<RoleServer>) -> Value {
        serde_json::to_value(message).expect("a message")["params"]["requestId"].clone()
    }

    fn as_json(id: &RequestId) -> Value {
        serde_json::to_value(id).expect("an id")
    }

    /// What the line transport under `transport` was given to write so far.
    fn written(sent: &std::sync::Mutex<Vec<Value>>) -> Vec<Value> {
        sent.lock()
            .expect("no test panics while it holds this lock")
            .clone()
    }

    /// The ids their client chose for the requests `transport` counts in
    /// flight, and for those that are subscriptions.
    fn in_flight<T>(transport: &ServedLines<T>) -> (Vec<RequestId>, Vec<RequestId>) {
        let ids = |subscriptions_only: bool| {
            transport
                .in_flight
                .iter()
                .filter(|known| known.subscription || !subscriptions_only)
                .map(|known| known.client.clone())
                .collect()
        };
        (ids(false), ids(true))
    }

    /// Whether `transport` hands out nothing for now.
    async fn reads_nothing<T: Transport<RoleServer>>(transport: &mut ServedLines<T>) -> bool {
        tokio::time::timeout(SILENCE, transport.receive())
            .await
            .is_err()
    }

    /// At the end of the input, exactly the subscriptions still open are
    /// cancelled: not one its client cancelled, not one that was answered,
    /// not an ordinary request. And a subscription that ended is forgotten,
    /// so a long connection does not accumulate them.
    #[tokio::test]
    async fn only_the_subscriptions_still_open_are_cancelled_at_the_end_of_the_input() {
        let listen = |id: u32| scripted_request(id, "subscriptions/listen", &listening_to_tools());
        let lines = Scripted::of([
            listen(1),
            listen(2),
            scripted_cancellation(1),
            scripted_request(3, "tools/list", &with_envelope(json!({}))),
            listen(4),
        ]);
        let sent = Arc::clone(&lines.sent);
        let mut transport = ServedLines::new(lines, 8);

        let mut handed = Vec::new();
        for _ in 0..5 {
            handed.push(
                transport
                    .receive()
                    .await
                    .expect("the script has five messages"),
            );
        }
        let (second, ordinary, fourth) =
            (own_id(&handed[1]), own_id(&handed[3]), own_id(&handed[4]));
        let (all, subscriptions) = in_flight(&transport);
        assert_eq!(
            all,
            [
                RequestId::Number(2),
                RequestId::Number(3),
                RequestId::Number(4)
            ]
        );
        assert_eq!(subscriptions, [RequestId::Number(2), RequestId::Number(4)]);

        // The server ends subscription 2 itself: it is answered.
        transport
            .send(scripted_answer(&second))
            .await
            .expect("the script accepts everything");
        assert_eq!(in_flight(&transport).1, [RequestId::Number(4)]);

        let cancellation = transport
            .receive()
            .await
            .expect("subscription 4 is still open");
        assert_eq!(
            cancelled_id(&cancellation),
            as_json(&fourth),
            "the SDK is told under the id it knows the subscription by"
        );
        assert!(transport.receive().await.is_none());
        assert!(transport.receive().await.is_none());
        // The ordinary request is left to be answered, and is.
        assert_eq!(in_flight(&transport).0, [RequestId::Number(3)]);
        transport
            .send(scripted_answer(&ordinary))
            .await
            .expect("the script accepts everything");
        let ids: Vec<Value> = written(&sent)
            .iter()
            .map(|answer| answer["id"].clone())
            .collect();
        assert_eq!(ids, [json!(2), json!(3)]);
    }

    /// The window of a connection, one event at a time. A request holds its
    /// place until its handler has returned (here: until the message the
    /// transport handed out is dropped) AND its answer is written or its
    /// client has cancelled it. While the window is full the next request
    /// waits, and nothing is read behind it.
    #[tokio::test(start_paused = true)]
    async fn a_request_holds_its_place_until_it_is_served_and_its_answer_is_read() {
        let request = |id: u32| scripted_request(id, "tools/list", &with_envelope(json!({})));
        let lines = Scripted::of_a_client_that_does_not_read([
            request(1),
            request(2),
            request(3),
            scripted_cancellation(3),
            request(4),
            request(5),
        ]);
        let read = Arc::clone(&lines.read);
        let mut transport = ServedLines::new(lines, 2);

        let first = transport.receive().await.expect("request 1");
        let second = transport.receive().await.expect("request 2");
        let (first_own, second_own) = (own_id(&first), own_id(&second));
        assert!(
            reads_nothing(&mut transport).await,
            "the window is full: request 3 waits"
        );

        // Request 1 is served and answered, but its client has not read the
        // answer: the server still holds it.
        drop(first);
        let writing = tokio::spawn(transport.send(scripted_answer(&first_own)));
        assert!(reads_nothing(&mut transport).await);
        read.add_permits(1);
        writing
            .await
            .expect("the write should not panic")
            .expect("the script accepts everything");
        let third = transport.receive().await.expect("request 3");
        assert_eq!(client_of(&third), RequestId::Number(3));

        // What is not a request is read with the window full: this is the
        // cancellation of request 3. Its handler has not returned yet.
        let cancellation = transport.receive().await.expect("the cancellation");
        assert_eq!(cancelled_id(&cancellation), as_json(&own_id(&third)));
        assert!(reads_nothing(&mut transport).await, "request 4 waits");
        drop(third);
        let fourth = transport.receive().await.expect("request 4");
        assert_eq!(client_of(&fourth), RequestId::Number(4));

        // Request 2: its handler returns first, and its answer is written
        // after.
        drop(second);
        assert!(reads_nothing(&mut transport).await, "request 5 waits");
        read.add_permits(1);
        transport
            .send(scripted_answer(&second_own))
            .await
            .expect("the script accepts everything");
        let fifth = transport.receive().await.expect("request 5");
        assert_eq!(client_of(&fifth), RequestId::Number(5));

        assert!(transport.receive().await.is_none(), "the end of the input");
    }

    /// A request under the id of a request still in flight is not handed to
    /// the SDK. The id is free again once its request is answered.
    #[tokio::test]
    async fn a_request_under_an_id_in_flight_is_not_handed_out() {
        let request = |id: u32| scripted_request(id, "tools/list", &with_envelope(json!({})));
        let mut transport = ServedLines::new(
            Scripted::of([request(1), request(1), request(2), request(1)]),
            8,
        );

        let first = transport.receive().await.expect("request 1");
        let _second = transport.receive().await.expect("request 2");
        assert_eq!(
            in_flight(&transport).0,
            [RequestId::Number(1), RequestId::Number(2)]
        );

        transport
            .send(scripted_answer(&own_id(&first)))
            .await
            .expect("the script accepts everything");
        let _again = transport.receive().await.expect("request 1, asked again");
        assert_eq!(
            in_flight(&transport).0,
            [RequestId::Number(2), RequestId::Number(1)]
        );
        assert!(transport.receive().await.is_none());
    }

    /// The SDK is handed each request under an id minted for it: never the
    /// one its client chose, never the same twice, whatever ids the client
    /// uses and reuses. Its handler still reads the id the client chose.
    #[tokio::test]
    async fn a_request_reaches_the_sdk_under_an_id_never_used_before() {
        let request = |id: Value| scripted_request_as(&id, "tools/list", &with_envelope(json!({})));
        // The last id is one this transport mints: a client gains nothing by
        // naming it.
        let minted_first = format!("{OWN_ID_PREFIX}0");
        let mut transport = ServedLines::new(
            Scripted::of([
                request(json!(7)),
                request(json!("a")),
                scripted_cancellation(7),
                request(json!(7)),
                request(json!(minted_first)),
            ]),
            8,
        );

        let mut requests = Vec::new();
        for _ in 0..5 {
            let message = transport.receive().await.expect("five messages");
            if matches!(message, JsonRpcMessage::Request(_)) {
                requests.push(message);
            }
        }
        let own: Vec<RequestId> = requests.iter().map(own_id).collect();
        assert_eq!(own.len(), 4);
        for (at, id) in own.iter().enumerate() {
            assert!(is_own(id), "{id:?}");
            assert!(!own[..at].contains(id), "{id:?} was given twice");
        }
        let chosen: Vec<RequestId> = requests.iter().map(client_of).collect();
        assert_eq!(
            chosen,
            [
                RequestId::Number(7),
                RequestId::String("a".into()),
                RequestId::Number(7),
                RequestId::String(minted_first.as_str().into()),
            ]
        );
    }

    /// What the SDK answers under the id it knows a request by is written
    /// under the id its client chose, a number or a text, and the request is
    /// no longer in flight.
    #[tokio::test]
    async fn an_answer_is_written_under_the_id_its_client_chose() {
        let request = |id: Value| scripted_request_as(&id, "tools/list", &with_envelope(json!({})));
        let lines = Scripted::of([request(json!(5)), request(json!("five"))]);
        let sent = Arc::clone(&lines.sent);
        let mut transport = ServedLines::new(lines, 8);
        let by_number = transport.receive().await.expect("request 5");
        let by_text = transport.receive().await.expect("request five");

        transport
            .send(JsonRpcMessage::response(
                ServerResult::empty(()),
                own_id(&by_number),
            ))
            .await
            .expect("the script accepts everything");
        transport
            .send(scripted_answer(&own_id(&by_text)))
            .await
            .expect("the script accepts everything");

        let written = written(&sent);
        assert_eq!(written.len(), 2, "{written:?}");
        assert_eq!(written[0]["id"], json!(5));
        assert!(written[0]["result"].is_object(), "{}", written[0]);
        assert_eq!(written[1]["id"], json!("five"));
        assert_eq!(written[1]["error"]["message"], json!("answered"));
        assert_eq!(in_flight(&transport).0, Vec::<RequestId>::new());

        // An error that names no request is written as it is.
        transport
            .send(JsonRpcMessage::error(
                ErrorData::invalid_request("no id could be read", None),
                None,
            ))
            .await
            .expect("the script accepts everything");
        let last = &self::written(&sent)[2];
        assert_eq!(last.get("id"), None, "{last}");
    }

    /// What a cancelled request still writes is not taken for the business
    /// of a request made under its id since. The SDK forgets a cancelled
    /// request at once and takes its events in no fixed order: the answer of
    /// the cancelled handler may reach the transport before the newer
    /// request is read, or after. In either order it is not written, and it
    /// leaves the newer request in flight, with its place.
    #[tokio::test]
    async fn the_answer_of_a_cancelled_request_reaches_no_request_under_its_id() {
        for newer_is_read_first in [false, true] {
            let request = || scripted_request(7, "tools/list", &with_envelope(json!({})));
            let lines = Scripted::of([request(), scripted_cancellation(7), request()]);
            let sent = Arc::clone(&lines.sent);
            let mut transport = ServedLines::new(lines, 2);

            let cancelled = transport.receive().await.expect("request 7");
            let late = own_id(&cancelled);
            transport.receive().await.expect("its cancellation");
            // The cancelled handler returns: its answer is on its way.
            drop(cancelled);

            let mut asked_again = None;
            if newer_is_read_first {
                asked_again = Some(transport.receive().await.expect("request 7, again"));
            }
            transport
                .send(scripted_answer(&late))
                .await
                .expect("the script accepts everything");
            assert_eq!(written(&sent), Vec::<Value>::new(), "the late answer");
            let asked_again = match asked_again {
                Some(request) => request,
                None => transport.receive().await.expect("request 7, again"),
            };
            let newer = own_id(&asked_again);
            assert_ne!(late, newer, "the SDK must be able to tell them apart");
            assert_eq!(in_flight(&transport).0, [RequestId::Number(7)]);
            assert_eq!(
                transport.window.available_permits(),
                1,
                "the newer request holds its place"
            );

            // The late answer once more, now that the newer request is in
            // flight: this is the order in which the SDK, knowing both under
            // one id, gave the answer of the first to the second.
            transport
                .send(scripted_answer(&late))
                .await
                .expect("the script accepts everything");
            assert_eq!(written(&sent), Vec::<Value>::new(), "the late answer");
            assert_eq!(in_flight(&transport).0, [RequestId::Number(7)]);

            transport
                .send(JsonRpcMessage::response(ServerResult::empty(()), newer))
                .await
                .expect("the script accepts everything");
            let written = written(&sent);
            assert_eq!(written.len(), 1, "{written:?}");
            assert_eq!(written[0]["id"], json!(7));
            assert!(written[0]["result"].is_object(), "its own answer");
            assert_eq!(in_flight(&transport).0, Vec::<RequestId>::new());
            drop(asked_again);
            assert_eq!(transport.window.available_permits(), 2);
        }
    }

    /// A cancellation reaches the SDK under the id the SDK knows the request
    /// by, and one that names no request in flight does not reach it: the
    /// SDK would look it up among the ids minted here.
    #[tokio::test]
    async fn a_cancellation_reaches_the_sdk_under_the_id_it_knows_or_not_at_all() {
        let request = |id: u32| scripted_request(id, "tools/list", &with_envelope(json!({})));
        let mut transport = ServedLines::new(
            Scripted::of([
                request(5),
                request(6),
                // The ids minted for the two requests, and an id nobody has.
                scripted_cancellation_of(&json!(format!("{OWN_ID_PREFIX}0"))),
                scripted_cancellation_of(&json!(format!("{OWN_ID_PREFIX}1"))),
                scripted_cancellation(9),
                scripted_cancellation(5),
                incoming(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": { "reason": "names nothing" },
                })),
                // The same again: request 5 is no longer in flight.
                scripted_cancellation(5),
            ]),
            8,
        );
        let fifth = transport.receive().await.expect("request 5");
        let sixth = transport.receive().await.expect("request 6");
        assert_eq!(
            [own_id(&fifth), own_id(&sixth)].map(|own| as_json(&own)),
            [
                json!(format!("{OWN_ID_PREFIX}0")),
                json!(format!("{OWN_ID_PREFIX}1"))
            ],
            "the control: the first two cancellations name ids the SDK knows"
        );

        let cancellation = transport.receive().await.expect("the cancellation of 5");
        assert_eq!(cancelled_id(&cancellation), as_json(&own_id(&fifth)));
        assert_eq!(in_flight(&transport).0, [RequestId::Number(6)]);

        let naming_nothing = transport
            .receive()
            .await
            .expect("the one that names nothing");
        assert_eq!(cancelled_id(&naming_nothing), Value::Null);
        assert!(transport.receive().await.is_none(), "the end of the input");
        assert_eq!(in_flight(&transport).0, [RequestId::Number(6)]);
    }

    /// A notification the SDK stamps for a subscription is written while
    /// that subscription is open, under the id its client chose, and not
    /// otherwise: not for a subscription that ended, although its client
    /// opened another under the same id, and not for an ordinary request.
    /// One that belongs to no subscription is written as it is.
    #[tokio::test]
    async fn a_notification_is_written_for_the_subscription_it_belongs_to_while_it_is_open() {
        let listen =
            || scripted_request_as(&json!("s"), "subscriptions/listen", &listening_to_tools());
        let lines = Scripted::of([
            listen(),
            scripted_cancellation_of(&json!("s")),
            listen(),
            scripted_request(2, "tools/list", &with_envelope(json!({}))),
        ]);
        let sent = Arc::clone(&lines.sent);
        let mut transport = ServedLines::new(lines, 8);
        let ended = own_id(&transport.receive().await.expect("the first subscription"));
        transport.receive().await.expect("its cancellation");
        let open = own_id(&transport.receive().await.expect("the second subscription"));
        let ordinary = own_id(&transport.receive().await.expect("request 2"));

        let stamped = |own: Option<&RequestId>| {
            let mut notification = ServerNotification::ToolListChangedNotification(
                rmcp::model::ToolListChangedNotification::default(),
            );
            if let Some(own) = own {
                notification.get_meta_mut().set_subscription_id(own.clone());
            }
            JsonRpcMessage::notification(notification)
        };
        for stale in [&ended, &ordinary] {
            transport
                .send(stamped(Some(stale)))
                .await
                .expect("the script accepts everything");
        }
        assert_eq!(written(&sent), Vec::<Value>::new());

        transport
            .send(stamped(Some(&open)))
            .await
            .expect("the script accepts everything");
        transport
            .send(stamped(None))
            .await
            .expect("the script accepts everything");
        let written = written(&sent);
        assert_eq!(written.len(), 2, "{written:?}");
        assert_eq!(
            written[0]["params"]["_meta"][keys::SUBSCRIPTION_ID],
            json!("s"),
            "{}",
            written[0]
        );
        assert_eq!(
            written[1],
            json!({ "jsonrpc": "2.0", "method": "notifications/tools/list_changed" })
        );
        assert_eq!(
            in_flight(&transport).0,
            [RequestId::String("s".into()), RequestId::Number(2)],
            "a notification ends nothing"
        );
    }

    /// The result with which the server ends a subscription names it twice,
    /// in its id and in its `_meta`: both are the id its client chose.
    #[tokio::test]
    async fn the_end_of_a_subscription_names_the_id_its_client_chose() {
        let lines = Scripted::of([scripted_request_as(
            &json!("s"),
            "subscriptions/listen",
            &listening_to_tools(),
        )]);
        let sent = Arc::clone(&lines.sent);
        let mut transport = ServedLines::new(lines, 8);
        let open = own_id(&transport.receive().await.expect("the subscription"));

        transport
            .send(JsonRpcMessage::response(
                ServerResult::SubscriptionsListenResult(
                    rmcp::model::SubscriptionsListenResult::complete(open.clone()),
                ),
                open,
            ))
            .await
            .expect("the script accepts everything");
        let written = written(&sent);
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0]["id"], json!("s"));
        assert_eq!(
            written[0]["result"]["_meta"][keys::SUBSCRIPTION_ID],
            json!("s"),
            "{}",
            written[0]
        );
    }

    /// A server of this revision ends a subscription of its client by a
    /// cancellation that names it. Should the SDK write one, it names the id
    /// the client chose; one for a subscription that is not open is not
    /// written; one that names a request the server itself sent is.
    #[tokio::test]
    async fn a_cancellation_the_server_writes_names_the_id_its_client_chose() {
        let lines = Scripted::of([scripted_request_as(
            &json!("s"),
            "subscriptions/listen",
            &listening_to_tools(),
        )]);
        let sent = Arc::clone(&lines.sent);
        let mut transport = ServedLines::new(lines, 8);
        let open = own_id(&transport.receive().await.expect("the subscription"));

        let cancelling = |named: RequestId| {
            JsonRpcMessage::notification(ServerNotification::CancelledNotification(
                CancelledNotification::new(CancelledNotificationParam::new(Some(named), None)),
            ))
        };
        let not_open = RequestId::String(format!("{OWN_ID_PREFIX}99").into());
        for named in [not_open, open, RequestId::Number(3)] {
            transport
                .send(cancelling(named))
                .await
                .expect("the script accepts everything");
        }
        let named: Vec<Value> = written(&sent)
            .iter()
            .map(|cancellation| cancellation["params"]["requestId"].clone())
            .collect();
        assert_eq!(named, [json!("s"), json!(3)]);
    }

    /// The id of a cancelled request is free at once: its client may ask
    /// again under it while the cancelled handler still runs. Its place is
    /// not: it is given back when that handler returns.
    #[tokio::test(start_paused = true)]
    async fn a_cancelled_request_frees_its_id_at_once_and_its_place_when_its_handler_returns() {
        let request = || scripted_request(1, "tools/list", &with_envelope(json!({})));
        let script = || [request(), scripted_cancellation(1), request()];

        // A window of one: the request asked again waits for the place.
        let mut transport = ServedLines::new(Scripted::of(script()), 1);
        let cancelled = transport.receive().await.expect("request 1");
        transport.receive().await.expect("its cancellation");
        assert_eq!(
            in_flight(&transport).0,
            Vec::<RequestId>::new(),
            "the id is free"
        );
        assert!(
            reads_nothing(&mut transport).await,
            "the cancelled handler has not returned: it holds the only place"
        );
        drop(cancelled);
        let again = tokio::time::timeout(WIRE_TIMEOUT, transport.receive())
            .await
            .expect("the cancelled handler returned: its place is free")
            .expect("request 1, asked again");
        assert_eq!(client_of(&again), RequestId::Number(1));

        // A window of two: it is handed out while the cancelled handler runs.
        let mut transport = ServedLines::new(Scripted::of(script()), 2);
        let cancelled = transport.receive().await.expect("request 1");
        transport.receive().await.expect("its cancellation");
        let again = transport.receive().await.expect("request 1, asked again");
        assert_eq!(client_of(&again), RequestId::Number(1));
        assert_ne!(own_id(&cancelled), own_id(&again));
        assert_eq!(transport.window.available_permits(), 0);
    }

    /// A cancelled subscription whose handler has not returned holds its
    /// place like any other cancelled request. A connection counts sixteen
    /// subscriptions whose request is not cancelled, so a client may have
    /// more cancelled ones than that still in flight, and no more of them
    /// than its window holds.
    #[tokio::test(start_paused = true)]
    async fn cancelled_subscriptions_that_have_not_returned_are_held_to_the_window() {
        const WINDOW: u32 = 20;
        assert!(usize::try_from(WINDOW).is_ok_and(|window| window > SUBSCRIPTIONS_PER_CONNECTION));
        let script = (1..=WINDOW + 1).flat_map(|id| {
            [
                scripted_request(id, "subscriptions/listen", &listening_to_tools()),
                scripted_cancellation(id),
            ]
        });
        let mut transport = ServedLines::new(
            Scripted::of(script),
            usize::try_from(WINDOW).expect("a window a `usize` holds"),
        );

        let mut not_returned = Vec::new();
        for _ in 0..WINDOW {
            not_returned.push(transport.receive().await.expect("a listen"));
            transport.receive().await.expect("its cancellation");
        }
        assert_eq!(
            in_flight(&transport).0,
            Vec::<RequestId>::new(),
            "every id is free"
        );
        assert_eq!(transport.window.available_permits(), 0);
        assert!(
            reads_nothing(&mut transport).await,
            "no cancelled handler has returned: they hold every place"
        );

        drop(not_returned.pop());
        let next = tokio::time::timeout(WIRE_TIMEOUT, transport.receive())
            .await
            .expect("a handler returned: its place is free")
            .expect("one more listen");
        assert_eq!(client_of(&next), RequestId::Number(i64::from(WINDOW) + 1));
        assert_eq!(transport.window.available_permits(), 0);
    }

    /// A connection that has given every id it could reads no more: an id is
    /// never given twice.
    #[tokio::test]
    async fn a_connection_out_of_ids_reads_no_more() {
        let request = |id: u32| scripted_request(id, "tools/list", &with_envelope(json!({})));
        let mut transport = ServedLines::new(Scripted::of([request(1), request(2)]), 8);
        transport.minted = u64::MAX;

        assert!(transport.receive().await.is_none());
        assert_eq!(in_flight(&transport).0, Vec::<RequestId>::new());
        assert_eq!(transport.minted, u64::MAX);
    }

    // ─── Whole messages ──────────────────────────────────────────────
    //
    // The tests above read one member of a message. These read all of it:
    // whatever model builds a message, a client must be written the same
    // members, under the same names, with the same values.

    /// The `_meta` of a result: the server's name, as every result but
    /// discovery carries it.
    fn names_the_server() -> Value {
        json!({
            keys::SERVER_INFO: {
                "name": SERVER_NAME,
                "version": SERVER_VERSION,
                "_meta": {
                    crate::mcp::protocol::BUILD_META_KEY: {
                        "rev": crate::mcp::protocol::BUILD_REV,
                        "version": SERVER_VERSION,
                    },
                },
            },
        })
    }

    /// `message` without what changes from one run to the next: the two
    /// dates of a task, which must be there and be text.
    fn without_its_dates(mut message: Value, task: &str) -> Value {
        let at = if message.get("result").is_some() {
            "result"
        } else {
            "params"
        };
        for date in ["createdAt", "lastUpdatedAt"] {
            let removed = message[at]
                .as_object_mut()
                .and_then(|members| members.remove(date));
            assert!(
                removed.as_ref().is_some_and(Value::is_string),
                "{task}: {date} is {removed:?}"
            );
        }
        message
    }

    /// The call every test below makes when it wants a tool to fail without
    /// a network: read-only, on a host the configuration does not have.
    fn failing_call() -> Value {
        with_envelope(json!({
            "name": "ssh_docker_ps",
            "arguments": { "host": "no-such-host" },
        }))
    }

    #[tokio::test]
    async fn a_call_tells_its_caller_of_its_progress_and_its_log_in_these_messages() {
        let mut wire = Wire::open(shared_server());
        let mut params = failing_call();
        params["_meta"]["progressToken"] = json!("p-1");
        params["_meta"][keys::LOG_LEVEL] = json!("debug");
        let (mut notifications, reply) = wire.exchange("tools/call", params).await;

        // How long the call took is the one member that varies.
        let log = notifications
            .iter_mut()
            .find(|message| message["method"] == json!("notifications/message"))
            .expect("a log line");
        let took = log["params"]["data"]["duration_ms"].take();
        assert!(took.is_u64(), "{took}");

        let progress = |step: f64, message: &str| {
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": "p-1",
                    "progress": step,
                    "total": 3.0,
                    "message": message,
                },
            })
        };
        assert_eq!(
            notifications,
            [
                progress(1.0, "Preparing execution..."),
                progress(2.0, "Executing ssh_docker_ps..."),
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/message",
                    "params": {
                        "level": "error",
                        "logger": "bridge-mcp",
                        "data": {
                            "event": "tool_failed",
                            "tool": "ssh_docker_ps",
                            "error": "Unknown host: no-such-host",
                            "duration_ms": null,
                        },
                    },
                }),
                progress(3.0, "Failed: Unknown host: no-such-host"),
            ]
        );
        assert_eq!(
            reply,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "_meta": names_the_server(),
                    "resultType": "complete",
                    "isError": true,
                    "content": [{ "type": "text", "text": "Unknown host: no-such-host" }],
                },
            })
        );

        // A token that is a number stays one.
        let mut params = failing_call();
        params["_meta"]["progressToken"] = json!(7);
        let (notifications, _) = wire.exchange("tools/call", params).await;
        assert_eq!(notifications.len(), 3, "{notifications:?}");
        assert_eq!(
            notifications[0],
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": 7,
                    "progress": 1.0,
                    "total": 3.0,
                    "message": "Preparing execution...",
                },
            })
        );
    }

    #[tokio::test]
    async fn a_task_is_answered_in_these_messages_whatever_its_state() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        let owner = Principal::Stdio;
        let tasks = &server.task_store;
        let (working, _) = tasks.create_task(&owner).await.expect("a task");
        let (completed, _) = tasks.create_task(&owner).await.expect("a task");
        let (failed, _) = tasks.create_task(&owner).await.expect("a task");
        let done = json!({ "content": [{ "type": "text", "text": "done" }], "isError": false });
        let cancelled = json!({ "code": -32800, "message": "Request cancelled by client" });
        tasks.complete_task(&completed, done.clone()).await;
        tasks
            .fail_task(
                &failed,
                "Task was cancelled during execution.",
                cancelled.clone(),
            )
            .await;

        let task = |id: &str, status: &str, says: &str| {
            json!({
                "_meta": names_the_server(),
                "resultType": "complete",
                "taskId": id,
                "status": status,
                "statusMessage": says,
                "pollIntervalMs": 2000,
                "ttlMs": 3_600_000,
            })
        };
        let mut expected_completed = task(&completed, "completed", "Task completed successfully.");
        expected_completed["result"] = done;
        let mut expected_failed = task(&failed, "failed", "Task was cancelled during execution.");
        expected_failed["error"] = cancelled;
        let asked = [
            (
                &working,
                task(&working, "working", "Task is being processed."),
            ),
            (&completed, expected_completed),
            (&failed, expected_failed),
        ];
        for (id, expected) in asked {
            let reply = wire
                .request("tasks/get", with_tasks_envelope(json!({ "taskId": id })))
                .await;
            let reply = without_its_dates(reply, id);
            assert_eq!(reply["result"], expected, "{reply}");
            assert!(reply.get("error").is_none(), "{reply}");
        }

        // The two methods that answer nothing answer the server's name, and
        // that the result is whole.
        let acknowledged = json!({ "_meta": names_the_server(), "resultType": "complete" });
        let reply = wire
            .request(
                "tasks/update",
                with_tasks_envelope(json!({ "taskId": working, "inputResponses": {} })),
            )
            .await;
        assert_eq!(reply["result"], acknowledged, "{reply}");
        let reply = wire
            .request(
                "tasks/cancel",
                with_tasks_envelope(json!({ "taskId": working })),
            )
            .await;
        assert_eq!(reply["result"], acknowledged, "{reply}");

        let reply = wire
            .request(
                "tasks/get",
                with_tasks_envelope(json!({ "taskId": working })),
            )
            .await;
        assert_eq!(
            without_its_dates(reply, &working)["result"],
            task(&working, "cancelled", "Task was cancelled by request.")
        );

        let id = wire
            .ask(
                "tasks/get",
                with_tasks_envelope(json!({ "taskId": "no-such-task" })),
            )
            .await;
        assert_eq!(
            wire.answer_to(&id).await,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32602, "message": "Task not found: no-such-task" },
            })
        );
    }

    #[tokio::test]
    async fn every_served_method_answers_a_whole_result_under_these_members() {
        const LIST: &str = "_meta cacheScope resultType ttlMs";
        let mut wire = Wire::open(shared_server());
        // Each method, what it is asked, and the members of its result
        // beside those of `LIST`, or beside `_meta` and `resultType`.
        let calls = [
            (
                "server/discover",
                json!({}),
                Some("capabilities instructions supportedVersions"),
            ),
            ("tools/list", json!({}), Some("tools")),
            ("prompts/list", json!({}), Some("prompts")),
            ("resources/list", json!({}), Some("resources")),
            (
                "resources/templates/list",
                json!({}),
                Some("resourceTemplates"),
            ),
            (
                "resources/read",
                json!({ "uri": "history://recent" }),
                Some("contents"),
            ),
            (
                "tools/call",
                json!({ "name": "ssh_status", "arguments": {} }),
                None,
            ),
            (
                "prompts/get",
                json!({ "name": "system-health", "arguments": { "host": "no-such-host" } }),
                None,
            ),
            (
                "completion/complete",
                json!({
                    "ref": { "type": "ref/prompt", "name": "diagnose_host" },
                    "argument": { "name": "environment", "value": "" },
                }),
                None,
            ),
        ];
        let own = [
            ("tools/call", "content"),
            ("prompts/get", "messages"),
            ("completion/complete", "completion"),
        ];
        for (method, params, listed) in calls {
            let reply = wire.request(method, with_envelope(params)).await;
            let result = reply["result"]
                .as_object()
                .unwrap_or_else(|| panic!("{method}: {reply}"));
            let mut expected: Vec<&str> = match listed {
                Some(members) => LIST.split(' ').chain(members.split(' ')).collect(),
                None => own
                    .iter()
                    .filter(|(of, _)| *of == method)
                    .map(|(_, member)| *member)
                    .chain(["_meta", "resultType"])
                    .collect(),
            };
            expected.sort_unstable();
            let mut written: Vec<&str> = result.keys().map(String::as_str).collect();
            written.sort_unstable();
            assert_eq!(written, expected, "{method}");
            assert_eq!(result["resultType"], json!("complete"), "{method}");
            if method == "server/discover" {
                let mut identity: Vec<&str> = result["_meta"][keys::SERVER_INFO]
                    .as_object()
                    .expect("the identity of discovery")
                    .keys()
                    .map(String::as_str)
                    .collect();
                identity.sort_unstable();
                assert_eq!(
                    identity,
                    [
                        "_meta",
                        "description",
                        "icons",
                        "name",
                        "version",
                        "websiteUrl"
                    ]
                );
                assert_eq!(
                    result["_meta"].as_object().map(serde_json::Map::len),
                    Some(1)
                );
            } else {
                assert_eq!(result["_meta"], names_the_server(), "{method}");
            }
        }
    }

    #[tokio::test]
    async fn a_call_that_asks_or_runs_as_a_task_answers_in_these_messages() {
        let mut wire = Wire::open(shared_server());
        let mut reply = wire
            .request("tools/call", destructive_call_from_a_confirming_client())
            .await;
        let state = reply["result"]["requestState"].take();
        assert!(
            state.as_str().is_some_and(|state| !state.is_empty()),
            "{state}"
        );
        assert_eq!(
            reply["result"],
            json!({
                "_meta": names_the_server(),
                "resultType": "input_required",
                "requestState": null,
                "inputRequests": {
                    "confirm_destructive": {
                        "method": "elicitation/create",
                        "params": {
                            "mode": "form",
                            "message": "Confirm destructive operation: `ssh_exec`\n\n**Arguments:**\n```json\n{\"command\":\"id\",\"host\":\"no-such-host\"}\n```\n\n**Command:**\n```sh\nid\n```\n\nProceed?",
                            "requestedSchema": {
                                "type": "object",
                                "required": ["confirm"],
                                "properties": {
                                    "confirm": {
                                        "type": "boolean",
                                        "default": false,
                                        "description": "Set to true to execute the destructive operation",
                                    },
                                },
                            },
                        },
                    },
                },
            })
        );

        let mut wire = Wire::open(shared_server());
        let (mut told, reply) = wire
            .exchange(
                "tools/call",
                with_tasks_envelope(json!({
                    "name": "ssh_vuln_scan",
                    "arguments": { "host": "no-such-host" },
                })),
            )
            .await;
        while told.len() < 2 {
            told.push(wire.next().await);
        }
        let task = reply["result"]["taskId"]
            .as_str()
            .expect("the id of the task")
            .to_owned();
        let handle = |status: &str, says: &str| {
            json!({
                "taskId": task,
                "status": status,
                "statusMessage": says,
                "pollIntervalMs": 2000,
                "ttlMs": 3_600_000,
            })
        };
        let mut answered = handle("working", "Task is being processed.");
        answered["_meta"] = names_the_server();
        answered["resultType"] = json!("task");
        assert_eq!(without_its_dates(reply, &task)["result"], answered);

        let mut ended = handle("completed", "Task completed with a tool error.");
        ended["result"] = json!({
            "isError": true,
            "content": [{ "type": "text", "text": "Unknown host: no-such-host" }],
        });
        let expected = [handle("working", "Task is being processed."), ended];
        for (notification, params) in told.into_iter().zip(expected) {
            assert_eq!(
                without_its_dates(notification, &task),
                json!({ "jsonrpc": "2.0", "method": "notifications/tasks", "params": params })
            );
        }
    }

    #[tokio::test]
    async fn each_refusal_of_the_application_keeps_its_code_its_message_and_its_data() {
        let mut wire = Wire::open(shared_server());
        let mut answered_with_a_bad_state = destructive_call_from_a_confirming_client();
        answered_with_a_bad_state["requestState"] = json!("not-a-state");
        answered_with_a_bad_state["inputResponses"] = json!({});
        let unknown_tool = json!({
            "code": -32602,
            "message": "Unknown tool: no_such_tool. Use mcp_search_tools to discover valid names.",
        });
        let refusals = [
            (
                "resources/read",
                with_envelope(json!({ "uri": "nope://x" })),
                json!({
                    "code": -32602,
                    "message": "Unsupported resource scheme: nope",
                    "data": { "uri": "nope://x" },
                }),
            ),
            (
                "initialize",
                json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "legacy", "version": "1" },
                }),
                json!({
                    "code": -32601,
                    "message": "Method not found: initialize was removed in MCP 2026-07-28, the only revision this server speaks; open with server/discover",
                    "data": { "supported": ["2026-07-28"], "requested": "2025-06-18" },
                }),
            ),
            (
                "tools/call",
                with_envelope(json!({ "name": "no_such_tool", "arguments": {} })),
                unknown_tool.clone(),
            ),
            (
                "tools/call",
                with_tasks_envelope(json!({ "name": "no_such_tool", "arguments": {} })),
                unknown_tool,
            ),
            (
                "tools/call",
                answered_with_a_bad_state,
                json!({
                    "code": -32602,
                    "message": "`requestState` is not valid for this request. Re-send the original request with no `requestState` and no `inputResponses` to start a fresh round trip.",
                }),
            ),
            (
                "prompts/get",
                with_envelope(json!({ "name": "no-such-prompt" })),
                json!({
                    "code": -32602,
                    "message": "MCP invalid request: Unknown prompt: no-such-prompt",
                }),
            ),
        ];
        for (method, params, error) in refusals {
            let id = wire.ask(method, params).await;
            assert_eq!(
                wire.answer_to(&id).await,
                json!({ "jsonrpc": "2.0", "id": id, "error": error }),
                "{method}"
            );
        }
    }

    #[tokio::test]
    async fn a_subscription_is_told_in_these_messages() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        let asked = json!({
            "toolsListChanged": true,
            "promptsListChanged": true,
            "resourcesListChanged": true,
            "resourceSubscriptions": ["history://recent"],
        });
        wire.send(&json!({
            "jsonrpc": "2.0",
            "id": "sub-1",
            "method": "subscriptions/listen",
            "params": with_envelope(json!({ "notifications": asked })),
        }))
        .await;
        let told = |method: &str, mut params: Value| {
            params["_meta"] = json!({ keys::SUBSCRIPTION_ID: "sub-1" });
            json!({ "jsonrpc": "2.0", "method": method, "params": params })
        };
        assert_eq!(
            wire.next().await,
            told(
                "notifications/subscriptions/acknowledged",
                json!({ "notifications": asked })
            )
        );

        for (topic, method) in [
            (
                NotificationTopic::ToolsListChanged,
                "notifications/tools/list_changed",
            ),
            (
                NotificationTopic::PromptsListChanged,
                "notifications/prompts/list_changed",
            ),
            (
                NotificationTopic::ResourcesListChanged,
                "notifications/resources/list_changed",
            ),
        ] {
            assert_eq!(server.subscriptions.publish_topic(topic), 1);
            assert_eq!(wire.next().await, told(method, json!({})));
        }
        assert_eq!(
            server
                .subscriptions
                .publish_resource_updated("history://recent"),
            1
        );
        assert_eq!(
            wire.next().await,
            told(
                "notifications/resources/updated",
                json!({ "uri": "history://recent" })
            )
        );
    }

    /// What a client reads of the notification of `params`: the message the
    /// server builds for it, as the SDK writes it.
    fn task_notification_as_written(params: &TaskNotificationParams) -> Value {
        notifications::wire(
            &notifications::task_status(params)
                .expect("the state of the task should fit the model of the SDK"),
        )
    }

    /// A task fails only when its call is cancelled while it runs, which no
    /// test can time on a wire. Its notification is therefore read where it
    /// is built: it carries the error the call would have answered, as
    /// `tasks/get` does, and no result.
    #[tokio::test]
    async fn a_task_that_failed_is_told_with_the_error_of_its_call() {
        let server = shared_server();
        let (task, _) = server
            .task_store
            .create_task(&Principal::Stdio)
            .await
            .expect("a task");
        let cancelled = json!({ "code": -32800, "message": "Request cancelled by client" });
        let info = server
            .task_store
            .fail_task(
                &task,
                "Task was cancelled during execution.",
                cancelled.clone(),
            )
            .await
            .expect("the task that failed");

        let written = task_notification_as_written(&TaskNotificationParams::new(
            info,
            Some(cancelled.clone()),
        ));
        assert_eq!(
            without_its_dates(written, &task),
            json!({
                "method": "notifications/tasks",
                "params": {
                    "taskId": task,
                    "status": "failed",
                    "statusMessage": "Task was cancelled during execution.",
                    "pollIntervalMs": 2000,
                    "ttlMs": 3_600_000,
                    "error": cancelled,
                },
            })
        );
    }
}
