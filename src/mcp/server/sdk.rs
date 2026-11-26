//! Binding of `McpServer` to the official Rust SDK for MCP (`rmcp`).
//!
//! The SDK owns the wire: JSON-RPC framing, the per-request `_meta` envelope
//! and its validation, the protocol revision check, the transports. This
//! module is the only one that names an `rmcp` type. It implements the SDK's
//! `ServerHandler` by handing each request to the application handler
//! `McpServer` already has for it (`handle_tools_call`, `handle_discover`, …)
//! and translating what comes back into the SDK's model.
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

use std::borrow::Cow;
use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, CancelTaskParams,
    CompleteRequestParams, CompleteResult, CreateTaskResult, DiscoverResult, ErrorCode,
    GetPromptRequestParams, GetPromptResponse, GetPromptResult, GetTaskParams, GetTaskResult,
    Implementation, InitializeRequestParams, InitializeResult, InputRequiredResult,
    ListPromptsResult, ListResourceTemplatesResult, ListResourcesResult, ListToolsResult,
    PaginatedRequestParams, ProtocolVersion, ReadResourceRequestParams, ReadResourceResponse,
    ReadResourceResult, ServerCapabilities, ServerConfig, ServerNotification, SubscriptionFilter,
    UpdateTaskParams,
};
use rmcp::service::{
    MaybeSendFuture, Peer, RequestContext, RoleServer, SubscriptionContext, SubscriptionSink,
};
use rmcp::{ErrorData, ServerHandler};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::sync::{RwLock, SemaphorePermit, mpsc};
use tracing::{Instrument, Span, debug, warn};

use super::{ActiveRequests, McpServer};
use crate::mcp::protocol::{
    JsonRpcError, JsonRpcResponse, SERVER_NAME, SERVER_VERSION, WriterMessage,
};
use crate::mcp::request_meta::RequestMeta;
use crate::mcp::session_context::SessionContext;
use crate::mcp::subscriptions::{
    NotificationTopic, SubscriptionFilter as RegistryFilter, SubscriptionRegistry,
};

/// The revisions the SDK may serve. One entry, by the owner's rule: this
/// server speaks MCP 2026-07-28 and nothing older. The SDK refuses a request
/// that names another revision (`-32022`) and can agree to no `initialize`.
const SUPPORTED_VERSIONS: &[ProtocolVersion] = &[ProtocolVersion::V_2026_07_28];

/// Capacity of the notification channel of one request or one subscription.
const NOTIFICATION_BUFFER: usize = 100;

/// Method of the notification `SubscriptionRegistry` publishes for a watched
/// resource. Pinned against the registry's own constructor by a test.
const RESOURCE_UPDATED_METHOD: &str = "notifications/resources/updated";

/// What a request may do besides being answered. A property of the transport,
/// fixed when its handler is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Exchange {
    /// The request's `_meta` is honoured in full. Its notifications (progress,
    /// the logs it asked for, the status of a task it started) go back to its
    /// caller, and a tool may ask the client for input and be called again
    /// with the answer: the confirmation of a destructive tool, roots,
    /// sampling.
    Full,
    /// The request gets its answer and nothing else. A tool sees no client
    /// capability: a destructive tool is refused while
    /// `security.require_elicitation_on_destructive` is on, a call is never
    /// turned into a task, and no notification is sent.
    AnswerOnly,
}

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
    #[must_use]
    pub fn new(server: Arc<McpServer>) -> Self {
        Self {
            server,
            exchange: Exchange::Full,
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
    /// transport, and serving this transport from the SDK does not take it:
    /// the signed state a confirmation rests on is not bound to the caller's
    /// identity (`request_principal`), which a single local client does not
    /// need and several HTTP callers would.
    #[must_use]
    pub fn answer_only(server: Arc<McpServer>) -> Self {
        Self {
            exchange: Exchange::AnswerOnly,
            ..Self::new(server)
        }
    }

    /// The per-request bundle the application handlers read: the `_meta`
    /// envelope of this request and where its notifications go.
    fn session(
        &self,
        context: &RequestContext<RoleServer>,
        notification_tx: mpsc::Sender<WriterMessage>,
    ) -> SessionContext {
        let mut params = Map::new();
        if let Ok(meta) = serde_json::to_value(&context.meta) {
            params.insert("_meta".to_owned(), meta);
        }
        let request_meta = RequestMeta::from_params(Some(&Value::Object(params)));
        SessionContext {
            active_requests: ActiveRequests::new(),
            notification_tx,
            runtime_max_output: Arc::clone(&self.runtime_max_output),
            request_meta: Some(Arc::new(request_meta)),
        }
    }

    /// A session for a request that sends no notification of its own.
    fn quiet_session(&self, context: &RequestContext<RoleServer>) -> SessionContext {
        let (notification_tx, _unread) = mpsc::channel(1);
        self.session(context, notification_tx)
    }

    /// One slot of `limits.max_concurrent_commands`, held for the request.
    async fn permit(&self) -> Result<SemaphorePermit<'_>, ErrorData> {
        self.server
            .concurrent_limit
            .acquire()
            .await
            .map_err(|_| ErrorData::internal_error("the server is shutting down", None))
    }
}

/// The JSON-RPC id of the request, in the form the application handlers take.
fn request_id(context: &RequestContext<RoleServer>) -> Option<Value> {
    serde_json::to_value(&context.id).ok()
}

fn request_span(context: &RequestContext<RoleServer>, method: &'static str) -> Span {
    tracing::info_span!("mcp.request", id = %context.id, method)
}

/// Re-encode a value of one model as a value of the other. Both models
/// describe the same wire format, so the JSON form is the common ground.
fn recode<T: Serialize, U: DeserializeOwned>(value: &T) -> Result<U, serde_json::Error> {
    serde_json::from_value(serde_json::to_value(value)?)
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

fn error_data(error: JsonRpcError) -> ErrorData {
    ErrorData::new(ErrorCode(error.code), error.message, error.data)
}

fn invalid_result(error: &serde_json::Error) -> ErrorData {
    ErrorData::internal_error(
        format!("the result does not fit the protocol model: {error}"),
        None,
    )
}

/// The outcome of an application handler, split into the JSON of its result
/// or its error. Server identity is stamped on the result first, as it is on
/// every result this server returns.
fn outcome(response: JsonRpcResponse) -> Result<Value, ErrorData> {
    let response = McpServer::stamp_server_info(response);
    match response.error {
        Some(error) => Err(error_data(error)),
        None => Ok(response.result.unwrap_or(Value::Null)),
    }
}

/// The result of an application handler, in the SDK's model.
fn into_result<T: DeserializeOwned>(response: JsonRpcResponse) -> Result<T, ErrorData> {
    serde_json::from_value(outcome(response)?).map_err(|error| invalid_result(&error))
}

/// For the methods whose result is empty in the SDK's model.
fn into_empty(response: JsonRpcResponse) -> Result<(), ErrorData> {
    outcome(response).map(|_| ())
}

/// A `tools/call` answers one of three results, told apart by `resultType`.
fn into_call_tool_response(response: JsonRpcResponse) -> Result<CallToolResponse, ErrorData> {
    let result = outcome(response)?;
    let decoded = match result.get("resultType").and_then(Value::as_str) {
        Some("input_required") => {
            serde_json::from_value::<InputRequiredResult>(result).map(CallToolResponse::from)
        }
        Some("task") => {
            serde_json::from_value::<CreateTaskResult>(result).map(CallToolResponse::from)
        }
        _ => serde_json::from_value::<CallToolResult>(result).map(CallToolResponse::from),
    };
    decoded.map_err(|error| invalid_result(&error))
}

/// Hand one message of a request's notification channel to the SDK peer.
/// Returns `false` once the peer no longer takes notifications.
async fn forward(peer: &Peer<RoleServer>, message: WriterMessage) -> bool {
    let WriterMessage::Notification(notification) = message else {
        // The application handlers return their response; they never queue it.
        return true;
    };
    let mut encoded = Map::new();
    encoded.insert("method".to_owned(), Value::String(notification.method));
    if let Some(params) = notification.params {
        encoded.insert("params".to_owned(), params);
    }
    match serde_json::from_value::<ServerNotification>(Value::Object(encoded)) {
        Ok(notification) => peer.send_notification(notification).await.is_ok(),
        Err(error) => {
            warn!(%error, "a notification does not fit the protocol model; dropped");
            true
        }
    }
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

/// Hand one publication of the registry to the subscription stream. Returns
/// `false` once the stream is closed.
async fn deliver(sink: &SubscriptionSink, message: WriterMessage) -> bool {
    let WriterMessage::Notification(notification) = message else {
        return true;
    };
    let method = notification.method.as_str();
    let sent = if method == NotificationTopic::ToolsListChanged.method() {
        sink.notify_tool_list_changed().await
    } else if method == NotificationTopic::PromptsListChanged.method() {
        sink.notify_prompt_list_changed().await
    } else if method == NotificationTopic::ResourcesListChanged.method() {
        sink.notify_resource_list_changed().await
    } else if method == RESOURCE_UPDATED_METHOD {
        let uri = notification
            .params
            .as_ref()
            .and_then(|params| params.get("uri"))
            .and_then(Value::as_str);
        let Some(uri) = uri else {
            return true;
        };
        sink.notify_resource_updated(uri).await
    } else {
        debug!(method, "not a subscription notification; dropped");
        return true;
    };
    match sent {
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
    notification_tx: mpsc::Sender<WriterMessage>,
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
        let capabilities = recode::<_, ServerCapabilities>(&declared).unwrap_or_else(|error| {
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
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<InitializeResult, ErrorData>> + MaybeSendFuture + '_ {
        let params = json!({ "protocolVersion": request.protocol_version.as_str() });
        std::future::ready(into_result(McpServer::handle_initialize(
            request_id(&context),
            Some(&params),
        )))
    }

    async fn discover(
        &self,
        context: RequestContext<RoleServer>,
    ) -> Result<DiscoverResult, ErrorData> {
        let span = request_span(&context, "server/discover");
        async {
            let _permit = self.permit().await?;
            let session = (self.exchange == Exchange::Full).then(|| self.quiet_session(&context));
            let response = self
                .server
                .handle_discover(request_id(&context), session.as_ref())
                .await;
            into_result(response)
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
            let _permit = self.permit().await?;
            let params = request
                .and_then(|params| params.cursor)
                .map(|cursor| json!({ "cursor": cursor }));
            let response = self
                .server
                .handle_tools_list(request_id(&context), params.as_ref())
                .await;
            into_result(response)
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
            let _permit = self.permit().await?;
            let params = params_of(&request, &context)?;
            if self.exchange == Exchange::AnswerOnly {
                // No session: the tool is given no client capability and no
                // way to notify. The token still ends the call when its
                // caller goes away, which over Streamable HTTP is how a
                // request is cancelled.
                let response = self
                    .server
                    .handle_tools_call(
                        request_id(&context),
                        Some(params),
                        Some(context.ct.clone()),
                        None,
                    )
                    .await;
                return into_call_tool_response(response);
            }
            let (notification_tx, mut notifications) = mpsc::channel(NOTIFICATION_BUFFER);
            let session = self.session(&context, notification_tx);

            let response = {
                let call = self.server.handle_tools_call(
                    request_id(&context),
                    Some(params),
                    Some(context.ct.clone()),
                    Some(&session),
                );
                tokio::pin!(call);
                loop {
                    tokio::select! {
                        biased;
                        Some(message) = notifications.recv() => {
                            forward(&context.peer, message).await;
                        }
                        response = &mut call => break response,
                    }
                }
            };
            drop(session);

            // What the call queued before it answered goes out before its answer.
            while let Ok(message) = notifications.try_recv() {
                forward(&context.peer, message).await;
            }
            // A call turned into a task leaves a worker holding a sender: its
            // status notifications follow for as long as the peer takes them.
            if !notifications.is_closed() {
                let peer = context.peer.clone();
                tokio::spawn(async move {
                    while let Some(message) = notifications.recv().await {
                        if !forward(&peer, message).await {
                            break;
                        }
                    }
                });
            }

            into_call_tool_response(response)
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
            let _permit = self.permit().await?;
            into_result(self.server.handle_prompts_list(request_id(&context)))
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
            let _permit = self.permit().await?;
            let params = params_of(&request, &context)?;
            let response = self
                .server
                .handle_prompts_get(request_id(&context), Some(params))
                .await;
            into_result::<GetPromptResult>(response).map(GetPromptResponse::from)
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
            let _permit = self.permit().await?;
            into_result(
                self.server
                    .handle_resources_list(request_id(&context))
                    .await,
            )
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
            let _permit = self.permit().await?;
            into_result(
                self.server
                    .handle_resource_templates_list(request_id(&context)),
            )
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
            let _permit = self.permit().await?;
            let params = params_of(&request, &context)?;
            let response = self
                .server
                .handle_resources_read(request_id(&context), Some(params))
                .await;
            into_result::<ReadResourceResult>(response).map(ReadResourceResponse::from)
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
            let _permit = self.permit().await?;
            let params = params_of(&request, &context)?;
            into_result(
                self.server
                    .handle_completions_complete(request_id(&context), Some(params)),
            )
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
            let response = self
                .server
                .handle_tasks_get(request_id(&context), Some(params))
                .await;
            into_result(response)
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
            let response = self
                .server
                .handle_tasks_update(request_id(&context), Some(params))
                .await;
            into_empty(response)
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
            let response = self
                .server
                .handle_tasks_cancel(request_id(&context), Some(params))
                .await;
            into_empty(response)
        }
        .instrument(span)
        .await
    }

    /// Every topic is served; a watched resource must be of a scheme this
    /// server has a reader for. The SDK then narrows the answer to what was
    /// asked and to what the capabilities advertise, and acknowledges it.
    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        let mut accepted = requested.clone();
        if let Some(uris) = accepted.resource_subscriptions.take() {
            let schemes = self.server.resource_registry.schemes();
            let served = RegistryFilter {
                resource_subscriptions: uris,
                ..RegistryFilter::default()
            }
            .restricted_to_schemes(&schemes);
            accepted.resource_subscriptions = Some(served.resource_subscriptions);
        }
        Some(accepted)
    }

    /// Hold one `subscriptions/listen` stream open: register it, forward
    /// what the registry publishes for it, until the client ends it.
    async fn listen(&self, context: SubscriptionContext) -> Result<(), ErrorData> {
        let (notification_tx, mut publications) = mpsc::channel(NOTIFICATION_BUFFER);
        let subscription_id =
            serde_json::to_value(&context.request_context().id).unwrap_or(Value::Null);
        self.server.subscriptions.register(
            subscription_id,
            registry_filter(context.accepted()),
            notification_tx.clone(),
        );
        let registration = Registration {
            registry: &self.server.subscriptions,
            notification_tx,
        };

        loop {
            tokio::select! {
                () = context.cancelled() => break,
                message = publications.recv() => {
                    let Some(message) = message else { break };
                    if !deliver(context.sink(), message).await {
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

    use rmcp::ServiceExt;
    use tokio::io::{
        AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, ReadHalf, WriteHalf,
    };

    use super::super::tests::create_test_server;
    use super::*;
    use crate::mcp::protocol::{JsonRpcNotification, SUPPORTED_PROTOCOL_VERSIONS};
    use crate::mcp::request_meta::keys;

    const WIRE_TIMEOUT: Duration = Duration::from_secs(20);

    /// A client on an in-memory pipe, speaking raw JSON-RPC lines to a
    /// [`BridgeHandler`] served by the SDK: what goes through it is what a
    /// real client reads on stdio, with no process and no network.
    struct Wire {
        lines: Lines<BufReader<ReadHalf<DuplexStream>>>,
        writer: WriteHalf<DuplexStream>,
        next_id: u64,
    }

    impl Wire {
        fn open(server: Arc<McpServer>) -> Self {
            Self::serve(BridgeHandler::new(server))
        }

        fn serve(handler: BridgeHandler) -> Self {
            let (client_io, server_io) = tokio::io::duplex(1 << 20);
            tokio::spawn(async move {
                if let Ok(running) = handler.serve(server_io).await {
                    let _ = running.waiting().await;
                }
            });
            let (reader, writer) = tokio::io::split(client_io);
            Self {
                lines: BufReader::new(reader).lines(),
                writer,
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

        async fn next(&mut self) -> Value {
            let line = tokio::time::timeout(WIRE_TIMEOUT, self.lines.next_line())
                .await
                .expect("the server should write within the timeout")
                .expect("the server output should be readable")
                .expect("the server should not have closed its output");
            serde_json::from_str(&line).expect("the server should write one JSON value per line")
        }

        /// Send a request; return the notifications written before its
        /// response, then the response.
        async fn exchange(&mut self, method: &str, params: Value) -> (Vec<Value>, Value) {
            self.next_id += 1;
            let id = json!(self.next_id);
            self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
                .await;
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

    /// The session an application handler is given for `params`, built the
    /// way the dispatch built it before the SDK.
    fn direct_session(params: &Value) -> SessionContext {
        let (notification_tx, _unread) = mpsc::channel(NOTIFICATION_BUFFER);
        SessionContext::new(notification_tx)
            .with_request_meta(RequestMeta::from_params(Some(params)))
    }

    /// Where two JSON values first differ, as a path and the two values
    /// there; `None` when they are equal. A whole `tools/list` page printed
    /// twice by `assert_eq!` says nothing readable.
    fn first_difference(path: &str, wire: &Value, direct: &Value) -> Option<String> {
        match (wire, direct) {
            (Value::Object(wire), Value::Object(direct)) => {
                for (key, expected) in direct {
                    let here = format!("{path}/{key}");
                    match wire.get(key) {
                        Some(actual) => {
                            if let Some(found) = first_difference(&here, actual, expected) {
                                return Some(found);
                            }
                        }
                        None => return Some(format!("{here}: dropped, was {expected}")),
                    }
                }
                wire.iter()
                    .find(|(key, _)| !direct.contains_key(*key))
                    .map(|(key, added)| format!("{path}/{key}: added, is {added}"))
            }
            (Value::Array(wire), Value::Array(direct)) => {
                if wire.len() != direct.len() {
                    return Some(format!(
                        "{path}: {} items, were {}",
                        wire.len(),
                        direct.len()
                    ));
                }
                wire.iter()
                    .zip(direct)
                    .enumerate()
                    .find_map(|(index, (actual, expected))| {
                        first_difference(&format!("{path}/{index}"), actual, expected)
                    })
            }
            _ if wire == direct => None,
            _ => Some(format!("{path}: is {wire}, was {direct}")),
        }
    }

    /// The result on the wire must be the one the application handler built:
    /// the SDK's typed model in between may neither drop nor alter a field.
    #[track_caller]
    fn assert_unchanged(wire: &Value, direct: &Value) {
        if let Some(difference) = first_difference("result", wire, direct) {
            panic!("the SDK model changed the result at {difference}");
        }
    }

    /// The JSON an application handler's result has on the wire.
    fn direct_result(response: JsonRpcResponse) -> Value {
        let response = McpServer::stamp_server_info(response);
        assert!(response.error.is_none(), "{:?}", response.error);
        response.result.expect("a result")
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

    #[test]
    fn the_resource_update_method_is_the_one_the_registry_publishes() {
        let published = JsonRpcNotification::resources_updated("metrics://host", &json!(1));
        assert_eq!(published.method, RESOURCE_UPDATED_METHOD);
    }

    #[tokio::test]
    async fn get_info_declares_what_discovery_declares() {
        let server = shared_server();
        let handler = BridgeHandler::new(Arc::clone(&server));
        let declared = serde_json::to_value(McpServer::capabilities(
            server.build_server_extensions().await,
        ))
        .unwrap();
        let info = handler.get_info();
        assert_eq!(serde_json::to_value(&info.capabilities).unwrap(), declared);
        assert!(info.capabilities.supports_tasks());
        assert_eq!(info.protocol_version, ProtocolVersion::V_2026_07_28);
    }

    #[tokio::test]
    async fn discover_crosses_the_sdk_model_unchanged() {
        let server = shared_server();
        let params = with_envelope(json!({}));
        let session = direct_session(&params);
        let expected = direct_result(server.handle_discover(None, Some(&session)).await);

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
            let expected =
                direct_result(server.handle_tools_list(None, direct_params.as_ref()).await);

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

        let expected = direct_result(server.handle_prompts_list(None));
        let reply = wire.request("prompts/list", with_envelope(json!({}))).await;
        assert_unchanged(&reply["result"], &expected);

        let expected = direct_result(server.handle_resources_list(None).await);
        let reply = wire
            .request("resources/list", with_envelope(json!({})))
            .await;
        assert_unchanged(&reply["result"], &expected);

        let expected = direct_result(server.handle_resource_templates_list(None));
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
                .handle_tools_call(None, Some(params.clone()), None, Some(&session))
                .await,
        );

        let mut wire = Wire::open(server);
        let reply = wire.request("tools/call", params).await;
        assert_unchanged(&reply["result"], &expected);
    }

    #[tokio::test]
    async fn a_prompt_and_a_completion_cross_the_sdk_model_unchanged() {
        let server = shared_server();
        let listed = direct_result(server.handle_prompts_list(None));
        let name = listed["prompts"][0]["name"]
            .as_str()
            .expect("the server ships prompts")
            .to_owned();

        let params = with_envelope(json!({ "name": name, "arguments": { "host": "web1" } }));
        let direct = server.handle_prompts_get(None, Some(params.clone())).await;
        let mut wire = Wire::open(Arc::clone(&server));
        let reply = wire.request("prompts/get", params).await;
        match direct.error {
            None => assert_unchanged(&reply["result"], &direct_result(direct)),
            Some(error) => {
                assert_eq!(reply["error"]["code"], json!(error.code));
                assert_eq!(reply["error"]["message"], json!(error.message));
            }
        }

        let params = with_envelope(json!({
            "ref": { "type": "ref/prompt", "name": name },
            "argument": { "name": "host", "value": "" },
        }));
        let expected =
            direct_result(server.handle_completions_complete(None, Some(params.clone())));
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
            .handle_tools_call(None, Some(params.clone()), None, Some(&session))
            .await
            .error
            .expect("an unknown tool is a protocol error");
        let reply = wire.request("tools/call", params).await;
        assert_eq!(reply["error"]["code"], json!(-32602));
        assert_eq!(reply["error"]["message"], json!(direct.message));

        let params = with_envelope(json!({ "uri": "test://nothing" }));
        let direct = server
            .handle_resources_read(None, Some(params.clone()))
            .await
            .error
            .expect("an unserved scheme is a protocol error");
        let reply = wire.request("resources/read", params).await;
        assert_eq!(reply["error"]["code"], json!(direct.code));
        assert_eq!(reply["error"]["message"], json!(direct.message));
        assert_eq!(reply["error"]["data"]["uri"], json!("test://nothing"));
    }

    #[tokio::test]
    async fn a_request_without_its_envelope_is_malformed() {
        let mut wire = Wire::open(shared_server());
        let reply = wire.request("tools/list", json!({})).await;
        assert_eq!(reply["error"]["code"], json!(-32602), "{reply}");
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
        let reply = wire.request("tools/list", params).await;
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
    }

    #[tokio::test]
    async fn tasks_are_refused_to_a_request_that_does_not_declare_the_extension() {
        let server = shared_server();
        let mut wire = Wire::open(Arc::clone(&server));
        let reply = wire
            .request("tasks/get", with_envelope(json!({ "taskId": "nope" })))
            .await;
        assert_eq!(reply["error"]["code"], json!(-32021), "{reply}");

        // Declared, the request reaches the application handler, whose
        // answer for an unknown task comes back as it is.
        let mut params = with_envelope(json!({ "taskId": "nope" }));
        params["_meta"][keys::CLIENT_CAPABILITIES] =
            json!({ "extensions": { crate::mcp::protocol::extensions::TASKS: {} } });
        let direct = server
            .handle_tasks_get(None, Some(params.clone()))
            .await
            .error
            .expect("an unknown task is an error");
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

        let mut wire = Wire::serve(BridgeHandler::answer_only(shared_server()));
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

    /// An answer-only exchange sends nothing but the answer, to a request
    /// that asks for progress and for logs as well.
    #[tokio::test]
    async fn an_answer_only_exchange_sends_no_notification() {
        let mut wire = Wire::serve(BridgeHandler::answer_only(shared_server()));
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
            json!(NotificationTopic::ToolsListChanged.method()),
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
}
