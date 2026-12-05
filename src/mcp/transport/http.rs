//! Streamable HTTP Transport (MCP 2026-07-28)
//!
//! `POST /mcp` is the whole transport, and the official SDK (`rmcp`) serves
//! it: body and header validation, the per-request `_meta` envelope, the
//! status of each error, and the form of the answer. A request is answered
//! with `application/json`; `subscriptions/listen` is answered with a
//! `text/event-stream` that stays open.
//!
//! A REQUEST GETS ITS ANSWER AND NOTHING ELSE (`BridgeHandler::answer_only`):
//! no progress, no log notification, no task, and no round trip that asks
//! the client for input. So a destructive tool, which needs a confirmation,
//! is refused outright over HTTP while
//! `security.require_elicitation_on_destructive` is on. This is what the
//! transport did before the SDK served it; the SDK could carry more, and
//! what to allow from the network is a decision of its own. With the
//! setting off, nothing asks and nothing refuses: `serve` does not start
//! that way unless OAuth is enabled (`refuse_unconfirmed_destructive`).
//!
//! THERE IS NO SESSION. 2026-07-28 made MCP stateless: every request carries
//! its protocol version, client identity and client capabilities in `_meta`,
//! and the spec forbids inferring them from earlier requests. So there is
//! nothing for an `Mcp-Session-Id` to key, and `GET`/`DELETE` on `/mcp`
//! answer `405`.
//!
//! What this module keeps, in front of the SDK or beside it:
//!
//! - `origin_guard`, the one `Origin`/`Host` policy, on every route (the
//!   SDK's own check would cover `/mcp` only);
//! - OAuth, when enabled, on `/mcp`;
//! - the refusal of `initialize` as a method this server does not have
//!   (`refuse_initialize`);
//! - the bound on how many `subscriptions/listen` are open at once
//!   (`bound_listens`): the SDK acknowledges a subscription before any
//!   handler could refuse it;
//! - the discovery and health routes, which are not MCP.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde::Deserialize;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::sensitive_headers::{
    SetSensitiveRequestHeadersLayer, SetSensitiveResponseHeadersLayer,
};
use tower_http::timeout::TimeoutLayer;
use tracing::{info, warn};

/// Hard cap on request handler latency. Prevents slow-loris-style requests
/// from holding connections open indefinitely. Returns HTTP 408 on expiry.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

use super::listen_bound::{ListenBound, Refusal};
use super::oauth::{OAuthConfig, OAuthMetadata, OAuthValidator, ProtectedResourceMetadata};

use crate::domain::Principal;
use crate::mcp::protocol::PROTOCOL_VERSION;
use crate::mcp::server::{BridgeHandler, McpServer};

/// Default allowlist of origins — localhost variants only.
///
/// 2026-07-28, Streamable HTTP "Security & Endpoint": *"Servers **MUST**
/// validate the `Origin` header on all incoming connections to prevent DNS
/// rebinding attacks. If the `Origin` header is present and invalid, servers
/// **MUST** respond with HTTP 403 Forbidden."* Production deployments should
/// override this list to include their public origin.
///
/// The same list answers for a request that carries no `Origin`: the `Host`
/// it was addressed to must be the authority of one of these entries (see
/// [`origin_guard`]).
///
/// The requirement was previously cited here as "MCP 2025-11-25". It is
/// current, not inherited: the text above is on the 2026-07-28 transport page.
/// A correct rule under a stale citation reads like leftover Legacy support,
/// which is the one thing this branch must not look like.
fn default_allowed_origins() -> Vec<String> {
    vec![
        "http://localhost".to_string(),
        "https://localhost".to_string(),
        "http://127.0.0.1".to_string(),
        "https://127.0.0.1".to_string(),
        "http://[::1]".to_string(),
        "https://[::1]".to_string(),
    ]
}

/// Returns true if `origin` is one of `allowed`, or one of them that names
/// no port followed by `:<port>`. An entry that names a port admits that
/// port alone. Path components or other suffixes are rejected so that
/// lookalike hosts (`http://localhost.evil.com`) do not slip through.
fn is_allowed_origin(origin: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|entry| {
        origin == entry
            || (!names_a_port(entry)
                && origin
                    .strip_prefix(entry.as_str())
                    .and_then(|rest| rest.strip_prefix(':'))
                    .is_some_and(is_a_port))
    })
}

/// Whether `text` is a port as an origin or a `Host` writes one: digits,
/// one at least.
fn is_a_port(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether `origin` ends with a port. The colons of its scheme and of an
/// IPv6 host are followed by something else than digits to the end.
fn names_a_port(origin: &str) -> bool {
    origin
        .rsplit_once(':')
        .is_some_and(|(_, port)| is_a_port(port))
}

/// Splits an authority into its host and its port, if it names one:
/// `localhost:3000` is (`localhost`, `Some("3000")`), `[::1]` is (`[::1]`,
/// `None`).
///
/// `None` for an empty host, an empty or non-numeric port, an unclosed IPv6
/// bracket, or anything after a closing bracket that is not `:digits`. What
/// does not parse is refused by [`is_allowed_host`].
///
/// This splits, it does not validate a host name: a string with no colon is
/// returned whole (`localhost@attacker.example`, `localhost/`). Refusing those
/// is the job of the comparison in [`is_allowed_host`], which is an equality
/// with an allowlisted host and never a prefix match.
fn split_authority(authority: &str) -> Option<(&str, Option<&str>)> {
    let host_len = if authority.starts_with('[') {
        authority.find(']')?.checked_add(1)?
    } else {
        authority.find(':').unwrap_or(authority.len())
    };
    let (host, rest) = authority.split_at_checked(host_len)?;
    if host.is_empty() {
        return None;
    }
    if rest.is_empty() {
        return Some((host, None));
    }
    let port = rest.strip_prefix(':')?;
    is_a_port(port).then_some((host, Some(port)))
}

/// Returns true if `host` — the authority a request was addressed to — is the
/// authority of one of the `allowed` origins.
///
/// The scheme of the entry is ignored: a `Host` header carries none. The host
/// name is compared ASCII case-insensitively, as DNS names are. An entry
/// without a port admits any port, as [`is_allowed_origin`] does; an entry
/// with one admits that port only.
fn is_allowed_host(host: &str, allowed: &[String]) -> bool {
    let Some((name, port)) = split_authority(host) else {
        return false;
    };
    allowed
        .iter()
        .filter_map(|origin| origin.split_once("://"))
        .filter_map(|(_scheme, authority)| split_authority(authority))
        .any(|(allowed_name, allowed_port)| {
            name.eq_ignore_ascii_case(allowed_name)
                && allowed_port.is_none_or(|wanted| port == Some(wanted))
        })
}

/// Configuration for the HTTP transport.
#[derive(Debug, Clone)]
pub struct HttpTransportConfig {
    /// Bind address (e.g., `"127.0.0.1:3000"`).
    pub bind: String,
    /// Maximum request body size in bytes (default: 1MB).
    pub max_body_size: usize,
    /// OAuth configuration (disabled by default).
    pub oauth: OAuthConfig,
    /// Allowlist of origins (anti-DNS-rebinding): the values accepted in an
    /// `Origin` header and, for a request that carries none, the authorities
    /// accepted in `Host` (see `origin_guard`). An empty list refuses every
    /// request, which is rarely what you want — see `default_allowed_origins`.
    pub allowed_origins: Vec<String>,
    /// SECURITY: bypass the loopback-or-OAuth check in `serve`. Required only
    /// when intentionally exposing the bridge on a public interface without
    /// OAuth (e.g. behind a separate auth proxy). Defaults to `false`.
    pub allow_unsafe_bind: bool,
}

impl Default for HttpTransportConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:3000".to_string(),
            max_body_size: 1_048_576,
            oauth: OAuthConfig::default(),
            allowed_origins: default_allowed_origins(),
            allow_unsafe_bind: false,
        }
    }
}

/// Shared state for the HTTP transport.
pub struct HttpTransportState {
    config: HttpTransportConfig,
    /// The MCP server processes requests from any session.
    server: Arc<McpServer>,
    /// OAuth configuration.
    oauth: Arc<OAuthConfig>,
    /// The subscriptions this transport holds open, counted.
    listens: ListenBound,
}

/// Anti-DNS-rebinding gate (2026-07-28 §"Streamable HTTP / Security & Endpoint").
///
/// **An `Origin` that is present must be allowlisted**, or the request gets
/// HTTP 403 with a JSON-RPC error body (no `id`): *"If the `Origin` header is
/// present and invalid, servers **MUST** respond with HTTP 403 Forbidden."*
///
/// **A request with no `Origin` is served**, provided the `Host` it was
/// addressed to is the authority of an allowlisted origin. In 8.0.0 and
/// earlier it was refused outright, and that broke every client that is not a
/// browser: the spec asks nothing of an absent `Origin`, MCP clients outside a
/// browser send none, and neither does the official conformance suite.
///
/// The `Host` condition is what keeps the gate closed for the browser request
/// that carries no `Origin` and whose answer a page can READ: a same-origin
/// `GET`. That is exactly what a DNS-rebinding page sends — it has rebound
/// its own name to `127.0.0.1`, so the browser considers the request
/// same-origin — and its `Host` is the attacker's name, not `localhost`. A
/// `POST` needs no such help, a browser attaches `Origin` to every one of
/// them; the `GET` routes (`/health`, `/.well-known/*`) do. The official SDKs
/// make the same split: absent `Origin` passes, `Host` is validated.
///
/// Two limits of that condition:
///
/// - A page can still make a browser SEND an `Origin`-less `GET` under an
///   allowlisted `Host`: a navigation, an `<img>`, a `no-cors` fetch to
///   `http://127.0.0.1:<port>/health`. It is served, and the answer stays
///   opaque to the page; at most the page may learn that something answers
///   on the port. No `GET` route has a side effect.
/// - The check sees the `Host` the server RECEIVES. Behind a reverse proxy
///   that replaces it with the upstream address (nginx does by default),
///   every request arrives as `127.0.0.1:<port>` and a rebound name cannot be
///   told from a legitimate one. Such a deployment must forward the original
///   `Host` and allowlist its public origin, or filter `Host` at the proxy.
///
/// Neither header is a credential. A client that is not a browser sets both
/// freely, so this gate stops a hostile PAGE and nothing else: who may reach
/// the port is decided by the loopback bind and by OAuth (`refuse_unsafe_bind`).
async fn origin_guard(
    State(state): State<Arc<HttpTransportState>>,
    request: Request,
    next: Next,
) -> Response {
    let allowed = &state.config.allowed_origins;

    // Every `Origin` value, not the first: one header is all a browser sends,
    // so a second one is not a browser's, and it must not be the value that
    // escapes the check. A value that is not text is refused as well — read
    // as "absent" it would take the `Host` path below.
    let mut has_origin = false;
    for value in request.headers().get_all(axum::http::header::ORIGIN) {
        has_origin = true;
        let Ok(origin) = value.to_str() else {
            warn!("Rejected request with an unreadable Origin header");
            return forbidden("Origin header is not valid");
        };
        if !is_allowed_origin(origin, allowed) {
            warn!(origin = %origin, "Rejected request with invalid Origin header");
            return forbidden(&format!("Origin '{origin}' is not allowed"));
        }
    }
    if has_origin {
        return next.run(request).await;
    }

    // No `Origin`: the request is same-origin with the authority it was
    // addressed to, so that authority is what must be allowlisted. HTTP/1.1
    // carries it in `Host`, HTTP/2 in `:authority`, which hyper exposes on the
    // URI; whichever are present must ALL be allowed, and at least one must be.
    let mut has_authority = false;
    let hosts = request
        .headers()
        .get_all(axum::http::header::HOST)
        .iter()
        .map(|value| value.to_str().ok())
        .chain(
            request
                .uri()
                .authority()
                .map(|authority| Some(authority.as_str())),
        );
    for host in hosts {
        has_authority = true;
        if !host.is_some_and(|h| is_allowed_host(h, allowed)) {
            warn!(
                host = host.unwrap_or("<unreadable>"),
                "Rejected request with no Origin header and a Host that is not allowed"
            );
            return forbidden(
                "Host is not allowed for a request without an Origin header \
                 (anti-DNS-rebinding); add its origin to http.allowed_origins",
            );
        }
    }
    if !has_authority {
        warn!("Rejected request with neither an Origin nor a Host header");
        return forbidden("Missing Host header (anti-DNS-rebinding)");
    }
    next.run(request).await
}

fn forbidden(message: &str) -> Response {
    let error = rmcp::model::ErrorData::invalid_request(message.to_owned(), None);
    (
        StatusCode::FORBIDDEN,
        Json(rmcp::model::JsonRpcError::new(None, error)),
    )
        .into_response()
}

/// Build the axum Router for the MCP HTTP transport.
///
/// When OAuth is enabled, callers must use
/// [`build_router_with_validator`] (or the wrapping [`serve`] function)
/// to install a boot-time [`OAuthValidator`]. This entry point omits the
/// validator extension; if OAuth is enabled the middleware will respond
/// with HTTP 503 to every protected request, surfacing the
/// misconfiguration loudly instead of silently rejecting tokens with
/// "Unknown JWT signing key" (FIND-006).
///
/// It applies neither `refuse_unsafe_bind` nor
/// `refuse_unconfirmed_destructive`: [`serve`] checks the config before it
/// serves, and is the entry point of the binary.
pub fn build_router(server: Arc<McpServer>, config: HttpTransportConfig) -> Router {
    build_router_inner(
        server,
        config,
        None,
        CancellationToken::new(),
        ListenBound::default(),
    )
}

/// Build the axum Router with a pre-built [`OAuthValidator`] installed
/// as a request extension. Used by [`serve`] after the validator has
/// been constructed at boot via [`super::oauth::build_validator_from_runtime`].
/// Like [`build_router`], it checks neither the bind nor the confirmation
/// policy: [`serve`] does.
pub fn build_router_with_validator(
    server: Arc<McpServer>,
    config: HttpTransportConfig,
    validator: &Arc<OAuthValidator>,
) -> Router {
    build_router_inner(
        server,
        config,
        Some(validator),
        CancellationToken::new(),
        ListenBound::default(),
    )
}

/// RETIRES `build_router_with_store`, whose whole reason for existing was a
/// caller-provided session store.
///
/// Its doc comment said it was there "for future shared-store deployments
/// (Redis, Valkey, …) once the stateless-transport spec lands". That spec has
/// landed, and it did the opposite of what the comment anticipated: it removed
/// sessions rather than distributing them, so the abstraction has nothing left
/// to abstract.
fn build_router_inner(
    server: Arc<McpServer>,
    config: HttpTransportConfig,
    validator: Option<&Arc<OAuthValidator>>,
    shutdown: CancellationToken,
    listens: ListenBound,
) -> Router {
    // The 401 challenge has to name an absolute URL, and only this function
    // knows the address this process is bound to. Runtime-populated rather
    // than a YAML key, for the same reason `static_keys` is.
    let mut oauth_runtime = config.oauth.clone();
    if oauth_runtime.resource_metadata_url.is_empty() {
        oauth_runtime.resource_metadata_url = format!(
            "http://{}/.well-known/oauth-protected-resource",
            config.bind
        );
    }
    let oauth_config = Arc::new(oauth_runtime);

    let mcp = mcp_service(Arc::clone(&server), &config, shutdown);
    let state = Arc::new(HttpTransportState {
        config,
        server,
        oauth: Arc::clone(&oauth_config),
        listens,
    });

    // Layers added later run earlier: OAuth, when enabled below, is in front
    // of all of these, so that `bound_listens` knows the caller it named.
    let mut router = Router::new()
        .route_service("/mcp", mcp)
        .layer(axum::middleware::from_fn(unbuffered_streams))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            bound_listens,
        ))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            refuse_initialize,
        ));

    // Add OAuth middleware if enabled
    if oauth_config.enabled {
        router = router.layer(axum::middleware::from_fn(super::oauth::oauth_middleware));
        router = router.layer(axum::Extension(Arc::clone(&oauth_config)));
        if let Some(v) = validator {
            router = router.layer(axum::Extension(Arc::clone(v)));
        }
    }

    // Discovery and health endpoints (not behind OAuth, but still behind
    // `origin_guard`, so a malicious page cannot read them: a cross-origin
    // read carries a foreign `Origin`, and a DNS-rebinding one a foreign
    // `Host`).
    let discovery_router = Router::new()
        .route("/.well-known/mcp.json", get(handle_mcp_discovery))
        .route(
            "/.well-known/oauth-protected-resource",
            get(handle_protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(handle_oauth_discovery),
        )
        .route("/health", get(handle_health))
        .with_state(Arc::clone(&state));

    // CORS admits the origins `origin_guard` admits, by the same comparison
    // (`is_allowed_origin`: an entry without a port admits any port). A
    // browser reads an answer only when `Access-Control-Allow-Origin` repeats
    // its own origin, so the header mirrors the origin of the request when
    // it is allowed, and is absent otherwise. The `origin_guard` middleware
    // is the actual MUST-comply spec hook; CORS is an in-browser convenience
    // layered on top.
    let cors_origins = state.config.allowed_origins.clone();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _request| {
            origin
                .to_str()
                .is_ok_and(|origin| is_allowed_origin(origin, &cors_origins))
        }))
        .allow_methods([
            axum::http::Method::POST,
            axum::http::Method::GET,
            axum::http::Method::DELETE,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::ACCEPT,
            axum::http::header::AUTHORIZATION,
            // KEPT although this revision has no sessions, and kept
            // deliberately. The spec's instruction for a header from an older
            // client is *"An `Mcp-Session-Id` header on a request: ignore it,
            // and do not mint or echo session IDs"* — ignore, not refuse. CORS
            // `allow_headers` gates whether a browser may SEND a header at
            // all, so dropping it here would turn "ignore it" into "block the
            // whole request at preflight" for exactly the legacy browser
            // clients the instruction is about.
            axum::http::HeaderName::from_static("mcp-session-id"),
            axum::http::HeaderName::from_static("mcp-protocol-version"),
            // Required by Server Validation, so they must survive
            // preflight — a header the browser strips is a header the
            // server then refuses the request for.
            axum::http::HeaderName::from_static("mcp-method"),
            axum::http::HeaderName::from_static("mcp-name"),
        ]);

    // Headers carrying secrets must be marked sensitive so any
    // tracing layer that logs HeaderMap will mask them. We share the
    // list as `Arc<[HeaderName]>` so the request- and response-side
    // layers don't each clone the slice.
    let sensitive_headers: Arc<[axum::http::HeaderName]> = Arc::from(
        [
            axum::http::header::AUTHORIZATION,
            axum::http::header::COOKIE,
            axum::http::HeaderName::from_static("mcp-session-id"),
        ]
        .as_slice(),
    );

    router
        .merge(discovery_router)
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            origin_guard,
        ))
        // Sensitive-header marking wraps everything below it so any
        // logging middleware sees the masked headers.
        .layer(SetSensitiveRequestHeadersLayer::from_shared(Arc::clone(
            &sensitive_headers,
        )))
        .layer(SetSensitiveResponseHeadersLayer::from_shared(
            sensitive_headers,
        ))
        // Request ID propagation: echo client-supplied x-request-id
        // and stamp our own UUID when the client didn't send one. The
        // propagate layer must be *outside* the set layer so the value
        // generated by `SetRequestIdLayer` makes it back onto the
        // response on the way out.
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        // Hard request timeout — tower-http returns 408 by default.
        // `with_status_code` is the non-deprecated constructor in 0.6.7+.
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        // Body-size cap (anti-DoS). Trips with HTTP 413 and never
        // reaches the handler.
        .layer(RequestBodyLimitLayer::new(state.config.max_body_size))
        .layer(cors)
        .with_state(state)
}

/// Start the HTTP transport server.
///
/// This binds to the configured address and serves MCP over HTTP.
/// Refuses to start when binding to a non-loopback address without OAuth
/// enabled, unless `allow_unsafe_bind` is explicitly set, and with
/// `security.require_elicitation_on_destructive` off and OAuth disabled,
/// whatever the bind (`refuse_unconfirmed_destructive`).
///
/// When OAuth is enabled, builds a single [`OAuthValidator`] from the
/// supplied config and installs it as an Axum extension so the middleware
/// reads the boot-time key map instead of constructing an empty validator
/// per request (FIND-006). Fails closed at boot when OAuth is enabled but
/// no static keys are configured.
///
/// `audit_task` is the writer half returned by [`McpServer::new`] and is
/// spawned here, mirroring [`McpServer::serve`]. It is a parameter rather
/// than something the caller is trusted to spawn because the caller used to
/// bind it to `_audit_task` and drop it on the spot: the channel then closed
/// and every event was discarded by `let _ = send(...)`, leaving `audit.log`
/// created-but-empty on the one transport whose selling point is the audit
/// trail. Pass `None` only when auditing is genuinely disabled.
///
/// **Spawning it was only half the fix, and the other half arrived with the
/// audit-integrity wave.** Until then this function had no shutdown block at
/// all — `axum::serve(..).await` with no `with_graceful_shutdown` and no
/// signal handler — so it only ever ended by the process dying, and whatever
/// was still queued in the writer died with it. It now stops on SIGINT or
/// SIGTERM, and once axum has returned (which is also when the router, and
/// with it the `Arc<McpServer>` it holds, is gone) it closes the audit
/// channel and joins the writer.
///
/// # Errors
///
/// Propagates a refused bind (see `refuse_unsafe_bind`), a confirmation
/// policy refused without OAuth (see `refuse_unconfirmed_destructive`), an
/// OAuth validator that cannot be built, an I/O error from the TCP bind, and
/// any error axum reports while serving. The audit writer is drained on every
/// one of those paths that got far enough to spawn it.
pub async fn serve(
    server: Arc<McpServer>,
    config: HttpTransportConfig,
    audit_task: Option<crate::security::AuditWriterTask>,
) -> crate::error::Result<()> {
    serve_with_shutdown(server, config, audit_task, super::shutdown_signal(), None).await
}

/// [`serve`], with the shutdown trigger and the bound-address notification
/// injected.
///
/// Split out for the test that drives the whole function to completion: the
/// production trigger is a process signal, which a test cannot raise without
/// hitting every other test in the binary, and the production bind is
/// whatever `config.bind` says, which cannot be `:0` if the test has to send
/// a request to it. `on_bind` is how the test learns the port the OS picked;
/// [`serve`] passes `None`.
async fn serve_with_shutdown<F>(
    server: Arc<McpServer>,
    config: HttpTransportConfig,
    audit_task: Option<crate::security::AuditWriterTask>,
    shutdown: F,
    on_bind: Option<tokio::sync::oneshot::Sender<std::net::SocketAddr>>,
) -> crate::error::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    // Before the writer is spawned, so a refused start leaves nothing to
    // drain — `audit_task` is dropped here and the channel closes with it.
    refuse_unsafe_bind(&config)?;
    refuse_unconfirmed_destructive(&config, server.destructive_confirmation_required().await)?;

    let audit_writer = audit_task.map(|task| tokio::spawn(task.run()));
    // A clone kept on purpose: `server` is moved into the router below, and
    // the shutdown step needs the logger back. With `close()` the clone count
    // does not matter; what matters is having *a* handle.
    let audit_owner = Arc::clone(&server);

    let outcome: crate::error::Result<()> = async move {
        let bind = config.bind.clone();

        let validator = if config.oauth.enabled {
            let v = super::oauth::build_validator_from_runtime(&config.oauth)
                .await
                .map_err(crate::error::BridgeError::McpInvalidRequest)?;
            Some(Arc::new(v))
        } else {
            None
        };

        // Graceful shutdown waits for open connections, and a
        // `subscriptions/listen` stream never ends by itself: the same
        // signal that stops the accept loop ends the streams.
        let streams = CancellationToken::new();
        let router = build_router_inner(
            server,
            config,
            validator.as_ref(),
            streams.clone(),
            ListenBound::default(),
        );
        let shutdown = async move {
            shutdown.await;
            streams.cancel();
        };

        info!(bind = %bind, "Starting MCP HTTP transport");

        let listener = tokio::net::TcpListener::bind(&bind).await?;
        if let Some(tx) = on_bind {
            let _ = tx.send(listener.local_addr()?);
        }
        // `router` is moved in here, so it — and the `Arc<McpServer>` inside
        // its state — is dropped when this future completes. That is the
        // ordering the drain below depends on.
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown)
            .await
            .map_err(|e| {
                crate::error::BridgeError::McpProtocol(format!("HTTP server error: {e}"))
            })?;

        info!("HTTP transport stopped accepting; draining the audit writer");
        Ok(())
    }
    .await;

    // Three steps now, and the new one is first: one audit line per tool
    // call still in flight. Before `close_audit()`, because after it
    // `AuditLogger::log` reaches `tracing` and not the file.
    //
    // **The HTTP teardown is NOT `McpServer::serve`'s**, and the difference
    // is wider than this line: nothing in this file closes a resource pool
    // or starts the per-server cleanup loops, so an SSH session opened over
    // HTTP is destroyed only by process exit, with no line at all.
    // This emission covers the commands that were running; it does not
    // cover that.
    //
    // **The fact is stated without a grep on purpose.** An earlier version
    // of this comment cited a bare `grep -n` over this very file as
    // "returning nothing", and its own text then made that grep return
    // matches. A citation that counts literals in the file containing it is
    // fragile by construction, however the path is narrowed — and the
    // replacement for it said "made that grep return 3" while the count was
    // 2, so the correction inherited the disease. **No count of this file's
    // own text appears here any more.** The re-derivable probe strips
    // comments first, which makes it immune to its own presence:
    // `sed -E 's@^[[:space:]]*//.*@@' <this file> | grep -cE
    // "close_all|spawn_global_tasks"` → 0. That is the single place in the
    // repository where this fact is backed by a command.
    audit_owner.audit_interrupted_in_flight();
    // Both steps run whatever `outcome` says: an error after the writer was
    // spawned is exactly when the queued events matter most.
    audit_owner.close_audit();
    drop(audit_owner);
    crate::security::drain_audit_writer(audit_writer).await;

    outcome
}

/// Refuse to bind to a non-loopback address when OAuth is disabled.
///
/// This prevents the default deployment from exposing an unauthenticated
/// MCP server on a public interface. The check is bypassed when:
/// - `config.allow_unsafe_bind` is `true` (explicit operator override), or
/// - `config.oauth.enabled` is `true`, or
/// - the bind host is a recognised loopback (`127.0.0.1`, `::1`, `localhost`).
fn refuse_unsafe_bind(config: &HttpTransportConfig) -> crate::error::Result<()> {
    if config.allow_unsafe_bind {
        return Ok(());
    }
    let host_part = config
        .bind
        .rsplit_once(':')
        .map_or(config.bind.as_str(), |x| x.0)
        .trim_start_matches('[')
        .trim_end_matches(']');
    let is_loopback = host_part == "127.0.0.1" || host_part == "::1" || host_part == "localhost";
    if !is_loopback && !config.oauth.enabled {
        return Err(crate::error::BridgeError::McpInvalidRequest(format!(
            "Refusing to bind '{}' without OAuth. \
             Set oauth.enabled = true, or bind to 127.0.0.1, \
             or set allow_unsafe_bind = true to override.",
            config.bind
        )));
    }
    Ok(())
}

/// Refuse to serve while a destructive tool would run unconfirmed for a
/// caller nobody authenticated: `security.require_elicitation_on_destructive`
/// off (`confirmation_required` false) and OAuth disabled.
///
/// With the setting on, a destructive tool is refused over HTTP, which
/// cannot ask; with it off, the tool runs, so only an authenticated caller
/// may reach it. `allow_unsafe_bind` does not lift the refusal: a proxy that
/// authenticates in front of the bridge is no caller the bridge can see.
/// Checked once, at start: `serve` watches no config file, so the setting it
/// read is the one it serves with.
fn refuse_unconfirmed_destructive(
    config: &HttpTransportConfig,
    confirmation_required: bool,
) -> crate::error::Result<()> {
    if confirmation_required || config.oauth.enabled {
        return Ok(());
    }
    Err(crate::error::BridgeError::ConfigInvalid {
        field: "security.require_elicitation_on_destructive".to_string(),
        reason: "false is refused while the bridge serves HTTP without OAuth: every caller \
                 that reaches the bind address would run destructive tools such as ssh_exec \
                 with no confirmation. Enable OAuth (http.oauth.enabled: true), or set \
                 security.require_elicitation_on_destructive: true (destructive tools are \
                 then refused over HTTP)."
            .to_string(),
    })
}

/// The MCP endpoint, served by the SDK.
///
/// `shutdown` ends the open streams (`subscriptions/listen`, a call still
/// notifying) when the server stops accepting connections.
fn mcp_service(
    server: Arc<McpServer>,
    config: &HttpTransportConfig,
    shutdown: CancellationToken,
) -> StreamableHttpService<BridgeHandler, NeverSessionManager> {
    let sdk_config = StreamableHttpServerConfig::default()
        // 2026-07-28 only. No session is ever created, and a request that
        // does not carry its revision (the `MCP-Protocol-Version` header and
        // the `_meta` key) is refused: without this the SDK would serve it
        // as the oldest revision it knows.
        .with_legacy_session_mode(false)
        .with_stateless_protocol_metadata_required(true)
        // JSON for a request and its response. The one event stream is the
        // answer of `subscriptions/listen`: a request here gets its answer
        // and nothing else (`BridgeHandler::answer_only`).
        .with_json_response(true)
        // `origin_guard` is the `Origin`/`Host` policy, and it is in front of
        // this service like it is in front of every other route. A second
        // allowlist here, with rules of its own for ports, would be a second
        // policy to keep in step with `http.allowed_origins`.
        .disable_allowed_hosts()
        .disable_allowed_origins()
        .with_max_request_body_bytes(config.max_body_size)
        .with_cancellation_token(shutdown);
    StreamableHttpService::new(
        move || Ok(BridgeHandler::answer_only(Arc::clone(&server), caller_of)),
        Arc::new(NeverSessionManager::default()),
        sdk_config,
    )
}

/// Who a request the SDK serves comes from: the principal the OAuth
/// middleware attached to the HTTP request, when it validated a token that
/// names a subject. Nobody otherwise: without OAuth nothing tells one caller
/// of this transport from another.
///
/// The SDK keeps the head of the HTTP request with the JSON-RPC request it
/// read from it, which is where a handler finds what a middleware left.
fn caller_of(extensions: &rmcp::model::Extensions) -> Option<Principal> {
    extensions
        .get::<axum::http::request::Parts>()?
        .extensions
        .get::<Principal>()
        .cloned()
}

/// Just enough of a JSON-RPC message to tell which method it calls.
#[derive(Deserialize)]
struct MethodProbe<'a> {
    #[serde(borrow, default)]
    method: Option<Cow<'a, str>>,
    #[serde(default)]
    params: Option<Value>,
}

/// Answer `initialize` as the method this server does not have: `404` with
/// `-32601`, naming the revision to use.
///
/// 2026-07-28, Streamable HTTP: *"If the server does not implement the
/// requested RPC method, it **MUST** respond with `404 Not Found` and a
/// JSON-RPC error with code `-32601` (`Method not found`)."* The official
/// conformance suite checks it for `initialize`
/// (`sep-2575-http-server-method-not-found-404-initialize`).
///
/// The SDK does not: it routes an `initialize` on the path of the revisions
/// that have a handshake, whatever revisions the server serves, and that
/// path answers every JSON-RPC error with `200` (rmcp 3.11.0,
/// `streamable_http_server/tower.rs`). Hence this filter in front of it, for
/// that one method. It goes away when the SDK applies the status rule to a
/// server that serves no revision with a handshake.
///
/// The body is read here and handed on unchanged; `RequestBodyLimitLayer`
/// and the SDK both bound it to `max_body_size`. Only a well-formed object
/// whose `method` is `initialize` is answered here: anything else, a body
/// that is not JSON included, is the SDK's to judge.
async fn refuse_initialize(
    State(state): State<Arc<HttpTransportState>>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() != axum::http::Method::POST {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, state.config.max_body_size).await else {
        // Over the limit, or the client stopped sending.
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    // An object, by its first byte: a derived reader also takes an array,
    // position by position, and `["initialize"]` is no message.
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{')
        && let Ok(probe) = serde_json::from_slice::<MethodProbe<'_>>(&bytes)
        && probe.method.as_deref() == Some("initialize")
    {
        let refusal = McpServer::handle_initialize(probe.params.as_ref());
        let refusal = rmcp::model::JsonRpcError::new(id_of(&bytes), refusal);
        return (StatusCode::NOT_FOUND, Json(refusal)).into_response();
    }
    next.run(Request::from_parts(parts, axum::body::Body::from(bytes)))
        .await
}

/// The method a subscription is asked with, and the header that names the
/// method of a request.
const LISTEN_METHOD: &str = "subscriptions/listen";
const MCP_METHOD_HEADER: &str = "mcp-method";

/// Hold only so many subscriptions open: refuse a `subscriptions/listen`
/// beyond what the transport may hold, or its caller ([`ListenBound`]).
///
/// On a byte stream the bound is kept where the request is dispatched, and
/// the one more subscription is refused `-32600` before anything is
/// acknowledged. Over HTTP the SDK leaves no such place: it serves a
/// `ServerHandler`, acknowledges the subscription itself, and only then
/// calls the handler (rmcp 3.11.0, `handler/server.rs`). By then the answer
/// is an event stream that has started. Hence this filter in front of it.
///
/// **A listen is told by its `Mcp-Method` header**, and no body is read to
/// find one. The SDK serves a `subscriptions/listen` only to a request of
/// 2026-07-28, and refuses such a request unless its one `Mcp-Method` header
/// is the method of its body. So every listen the SDK serves carries the
/// header, and what carries it without being one is refused by the SDK a
/// moment later, its place given back.
///
/// **The place goes with the request.** It is left in the extensions of the
/// request, which the SDK keeps with what it read from it until the handler
/// has returned: the place is given back when `BridgeHandler::listen` ends,
/// which is after the subscription has left the registry. Kept here it
/// would be given back when the response starts, with the stream still
/// open.
///
/// **The refusal is `200` with `-32600`**: the error the same refusal is on
/// a byte stream, with the status the SDK gives an error a handler raises.
/// It is JSON and not a stream, and nothing is acknowledged. Nothing that
/// names a listen reaches the SDK past the bound, whatever its body is; its
/// `id` is given back when the body has one.
async fn bound_listens(
    State(state): State<Arc<HttpTransportState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let names_a_listen = request.method() == axum::http::Method::POST
        && request
            .headers()
            .get_all(MCP_METHOD_HEADER)
            .iter()
            .any(|method| method.as_bytes() == LISTEN_METHOD.as_bytes());
    if !names_a_listen {
        return next.run(request).await;
    }
    let caller = request.extensions().get::<Principal>().cloned();
    match state.listens.open(caller) {
        Ok(place) => {
            request.extensions_mut().insert(Arc::new(place));
            next.run(request).await
        }
        Err(refusal) => refused_listen(request, refusal, state.config.max_body_size).await,
    }
}

/// The answer to a listen beyond the bound: `refusal`, for the request the
/// body names when it names one.
async fn refused_listen(request: Request, refusal: Refusal, max_body_size: usize) -> Response {
    let id = axum::body::to_bytes(request.into_body(), max_body_size)
        .await
        .ok()
        .and_then(|bytes| id_of(&bytes));
    let error = rmcp::model::ErrorData::invalid_request(refusal.to_string(), None);
    (
        StatusCode::OK,
        Json(rmcp::model::JsonRpcError::new(id, error)),
    )
        .into_response()
}

/// The id of the request `body` is, when it is one: the `id` of a JSON
/// object, read as the SDK reads an id. An array is no request, whatever it
/// holds: read through a derived struct, `[7]` would give the id 7.
fn id_of(body: &[u8]) -> Option<rmcp::model::RequestId> {
    let message: serde_json::Map<String, Value> = serde_json::from_slice(body).ok()?;
    serde_json::from_value(message.get("id")?.clone()).ok()
}

/// Mark an event stream as not to be buffered by a reverse proxy.
///
/// nginx buffers a proxied response by default, which holds back every
/// notification of a `subscriptions/listen` stream until the buffer fills;
/// `X-Accel-Buffering: no` is how a response opts out. The SDK sends the
/// periodic keep-alive comment that stops an idle timeout from closing a
/// quiet stream; it does not send this header.
async fn unbuffered_streams(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let is_stream = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"));
    if is_stream {
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-accel-buffering"),
            axum::http::HeaderValue::from_static("no"),
        );
    }
    response
}

/// GET /.well-known/mcp.json — MCP server discovery metadata.
///
/// The revision is read from [`PROTOCOL_VERSION`], not written out. It was a
/// hardcoded `"2025-11-25"` — so a conformance client probing discovery over
/// HTTP was told this server speaks a revision it refuses on every other
/// surface, by the one endpoint whose entire job is to say which revision it
/// speaks. The release notes claimed this endpoint already read the constant
/// and that `tests/discovery_metadata.rs` guarded it; neither was true, and
/// the guard is now `test_well_known_mcp_json_reports_the_real_revision`
/// below.
///
/// `roots` USED TO BE ADVERTISED HERE and has been removed. It is a CLIENT
/// capability, declared per request in `_meta`, so a server claiming it is
/// stating something that cannot be true — and this endpoint's whole job is to
/// tell a client what this server is. It was left in place once as "a separate
/// decision" because correcting it changes a payload third parties may parse;
/// 3.0.0 is where that decision is taken, alongside every other breaking wire
/// change, rather than deferred into a release that promises stability.
///
/// The three that remain are all real server capabilities and all genuinely
/// unconditional: this server registers tools, resources and prompts in every
/// build. They are still HARDCODED, which is a smaller version of the same
/// problem — nothing recomputes them from the registry, so a build that
/// dropped one would keep advertising it here.
async fn handle_mcp_discovery(State(state): State<Arc<HttpTransportState>>) -> Response {
    let bind = &state.config.bind;
    let base_url = format!("http://{bind}");

    // The SERVER's own capabilities, not a hand-written summary of them.
    //
    // This block used to be three hardcoded booleans (`"tools": true`, ...).
    // A capability is an OBJECT in this revision — `{"listChanged": true}`,
    // `{"subscribe": true, "listChanged": true}` — so the shape here did not
    // match `server/discover`, and a client that read this endpoint learned
    // something the server never said. It is the same drift the hardcoded
    // protocol version on this endpoint already caused once; the fix was not
    // extended to the field next to it.
    // No per-request `_meta` exists on this plain GET, so there is no client
    // identity to resolve — `None` is the honest argument, not a placeholder.
    // This endpoint only reads `.capabilities` below, which does not vary by
    // caller (see `handle_discover`'s doc comment), so the omission has no
    // behavioral effect today regardless.
    let capabilities = state
        .server
        .build_discovery_payload(None)
        .await
        .capabilities;

    Json(serde_json::json!({
        "mcp": {
            "version": PROTOCOL_VERSION,
            "transport": {
                "type": "streamable-http",
                "url": format!("{base_url}/mcp"),
            },
            "capabilities": capabilities,
            "oauth": if state.oauth.enabled {
                serde_json::json!({
                    "authorization_server": format!("{base_url}/.well-known/oauth-authorization-server"),
                })
            } else {
                serde_json::json!(null)
            },
        }
    }))
    .into_response()
}

/// GET /.well-known/oauth-protected-resource — Protected Resource Metadata
/// (RFC 9728).
///
/// "MCP servers MUST implement OAuth 2.0 Protected Resource Metadata
/// (RFC9728)." Served unconditionally rather than 404-ing when OAuth is off:
/// the document describes what this resource IS and which authorization
/// servers (possibly none) can issue tokens for it, and a client probing an
/// unprotected server learns more from an empty `authorization_servers` list
/// than from a 404 it cannot distinguish from a wrong URL.
async fn handle_protected_resource_metadata(
    State(state): State<Arc<HttpTransportState>>,
) -> Response {
    let base_url = format!("http://{}", state.config.bind);
    Json(ProtectedResourceMetadata::from_config(
        &state.oauth,
        &base_url,
    ))
    .into_response()
}

/// GET /.well-known/oauth-authorization-server — OAuth metadata (RFC 8414).
async fn handle_oauth_discovery(State(state): State<Arc<HttpTransportState>>) -> Response {
    if !state.oauth.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }

    let base_url = format!("http://{}", state.config.bind);
    let metadata = OAuthMetadata::from_config(&state.oauth, &base_url);
    Json(metadata).into_response()
}

/// GET /health — Simple health check endpoint.
///
/// It used to report a live session count and the configured maximum. A
/// stateless transport has neither, and reporting a hardcoded zero would be
/// worse than reporting nothing: an operator watching that gauge would read
/// "no clients" rather than "this number no longer means anything".
async fn handle_health(State(state): State<Arc<HttpTransportState>>) -> Response {
    let _ = &state;
    Json(serde_json::json!({ "status": "ok" })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = HttpTransportConfig::default();
        assert_eq!(config.bind, "127.0.0.1:3000");
        assert_eq!(config.max_body_size, 1_048_576);
        assert!(!config.allow_unsafe_bind);
    }

    #[test]
    fn test_default_config_oauth_disabled() {
        let config = HttpTransportConfig::default();
        assert!(!config.oauth.enabled);
    }

    #[test]
    fn test_custom_config() {
        let config = HttpTransportConfig {
            bind: "127.0.0.1:8080".to_string(),
            max_body_size: 2_097_152,
            oauth: OAuthConfig::default(),
            allowed_origins: Vec::new(),
            allow_unsafe_bind: false,
        };
        assert_eq!(config.bind, "127.0.0.1:8080");
        assert_eq!(config.max_body_size, 2_097_152);
    }

    // ========================================================================
    // Origin validation (2026-07-28 §Security & Endpoint: anti-DNS-rebinding)
    // ========================================================================

    #[test]
    fn test_origin_exact_match() {
        let allowed = vec!["http://localhost".to_string()];
        assert!(is_allowed_origin("http://localhost", &allowed));
    }

    #[test]
    fn test_origin_match_with_port() {
        let allowed = vec!["http://localhost".to_string()];
        assert!(is_allowed_origin("http://localhost:3000", &allowed));
        assert!(is_allowed_origin("http://localhost:8080", &allowed));
    }

    /// What the CHANGELOG tells an operator: an entry that names a port
    /// admits that port and no other.
    #[test]
    fn an_origin_entry_that_names_a_port_admits_that_port_alone() {
        let allowed = vec!["http://localhost:5173".to_string()];
        assert!(is_allowed_origin("http://localhost:5173", &allowed));
        for refused in [
            "http://localhost:5174",
            "http://localhost:51730",
            "http://localhost",
            "http://localhost:5173:80",
            "http://localhost:5173:",
        ] {
            assert!(!is_allowed_origin(refused, &allowed), "{refused}");
        }

        // The colons of an IPv6 host are not taken for its port, and its
        // port is.
        let allowed = vec!["http://[::1]:3000".to_string()];
        assert!(is_allowed_origin("http://[::1]:3000", &allowed));
        for refused in [
            "http://[::1]:3001",
            "http://[::1]:30000",
            "http://[::1]",
            "http://[::1]:3000:1",
        ] {
            assert!(!is_allowed_origin(refused, &allowed), "{refused}");
        }
    }

    /// A port is one digit at least, and an entry of the list is told from
    /// a port by its end alone: the colons of an IPv6 host are not one.
    #[test]
    fn a_port_is_made_of_digits_and_of_one_at_least() {
        let allowed = vec!["http://localhost".to_string(), "http://[::1]".to_string()];
        for admitted in ["http://localhost:80", "http://[::1]", "http://[::1]:3000"] {
            assert!(is_allowed_origin(admitted, &allowed), "{admitted}");
        }
        for refused in [
            "http://localhost:",
            "http://localhost:80:80",
            "http://localhost:8o",
            "http://[::1]:",
        ] {
            assert!(!is_allowed_origin(refused, &allowed), "{refused}");
        }
    }

    #[test]
    fn test_origin_rejects_lookalike_host() {
        let allowed = vec!["http://localhost".to_string()];
        assert!(!is_allowed_origin("http://localhost.evil.com", &allowed));
        assert!(!is_allowed_origin("http://localhostevil", &allowed));
    }

    #[test]
    fn test_origin_rejects_different_scheme() {
        let allowed = vec!["http://localhost".to_string()];
        assert!(!is_allowed_origin("https://localhost", &allowed));
        assert!(!is_allowed_origin("ws://localhost", &allowed));
    }

    #[test]
    fn test_origin_rejects_path_after_host() {
        let allowed = vec!["http://localhost".to_string()];
        assert!(!is_allowed_origin("http://localhost/evil", &allowed));
    }

    #[test]
    fn test_origin_default_localhost_variants() {
        let allowed = default_allowed_origins();
        assert!(is_allowed_origin("http://localhost:3000", &allowed));
        assert!(is_allowed_origin("https://localhost", &allowed));
        assert!(is_allowed_origin("http://127.0.0.1:8080", &allowed));
        assert!(is_allowed_origin("http://[::1]:9000", &allowed));
        assert!(!is_allowed_origin("http://attacker.com", &allowed));
    }

    #[test]
    fn test_origin_empty_allowlist_rejects_all() {
        let allowed: Vec<String> = Vec::new();
        assert!(!is_allowed_origin("http://localhost", &allowed));
        assert!(!is_allowed_origin("http://attacker.com", &allowed));
    }

    #[test]
    fn test_origin_production_exact_match() {
        // A production server with an explicit allowlist should NOT
        // accept arbitrary ports on its own domain.
        let allowed = vec!["https://app.example.com".to_string()];
        assert!(is_allowed_origin("https://app.example.com", &allowed));
        // The prefix+port rule still applies for explicit hosts; this
        // is fine for IPv4/IPv6/localhost. For HTTPS production this
        // is rarely an issue since browsers strip the default 443.
        assert!(is_allowed_origin("https://app.example.com:443", &allowed));
        assert!(!is_allowed_origin("https://evil.com", &allowed));
        assert!(!is_allowed_origin("https://app.example.com.evil", &allowed));
    }

    #[test]
    fn test_config_clone() {
        let config = HttpTransportConfig::default();
        let cloned = config.clone();
        assert_eq!(config.bind, cloned.bind);
        assert_eq!(config.max_body_size, cloned.max_body_size);
        assert_eq!(config.allowed_origins, cloned.allowed_origins);
    }

    #[test]
    fn test_config_debug() {
        let config = HttpTransportConfig::default();
        let debug_str = format!("{config:?}");
        assert!(debug_str.contains("HttpTransportConfig"));
        assert!(debug_str.contains("3000"));
    }

    // ========================================================================
    // End-to-end Origin guard (full router) — 2026-07-28 §Security & Endpoint
    // ========================================================================

    fn build_test_router() -> Router {
        let mcp_config = crate::config::Config {
            hosts: std::collections::HashMap::new(),
            security: crate::config::SecurityConfig::default(),
            limits: crate::config::LimitsConfig::default(),
            // AuditConfig::default() carries the REAL path
            // (~/.local/share/bridge-mcp/audit.log). Test fixtures must not
            // open a developer's actual audit file.
            audit: crate::config::AuditConfig {
                enabled: false,
                ..crate::config::AuditConfig::default()
            },
            sessions: crate::config::SessionConfig::default(),
            tool_groups: crate::config::ToolGroupsConfig::default(),
            ssh_config: crate::config::SshConfigDiscovery::default(),
            http: crate::config::HttpTransportConfig::default(),
            rbac: crate::security::rbac::RbacConfig::default(),
            awx: None,
        };
        let (server, _audit_task) = McpServer::new(mcp_config);
        build_router(Arc::new(server), HttpTransportConfig::default())
    }

    /// The same fixture, but handing back the `McpServer` too.
    ///
    /// `build_test_router` swallows it inside an `Arc`, which is fine until a
    /// test needs to observe server state — the subscription count, for
    /// instance — from outside the router.
    fn test_server_and_router() -> (Arc<McpServer>, Router) {
        let mcp_config = crate::config::Config {
            hosts: std::collections::HashMap::new(),
            security: crate::config::SecurityConfig::default(),
            limits: crate::config::LimitsConfig::default(),
            // AuditConfig::default() carries the REAL path
            // (~/.local/share/bridge-mcp/audit.log). Test fixtures must not
            // open a developer's actual audit file.
            audit: crate::config::AuditConfig {
                enabled: false,
                ..crate::config::AuditConfig::default()
            },
            sessions: crate::config::SessionConfig::default(),
            tool_groups: crate::config::ToolGroupsConfig::default(),
            ssh_config: crate::config::SshConfigDiscovery::default(),
            http: crate::config::HttpTransportConfig::default(),
            rbac: crate::security::rbac::RbacConfig::default(),
            awx: None,
        };
        let (server, _audit_task) = McpServer::new(mcp_config);
        let server = Arc::new(server);
        let router = build_router(Arc::clone(&server), HttpTransportConfig::default());
        (server, router)
    }

    /// Over HTTP the caller of a request is the bearer of its token: the
    /// principal the OAuth middleware attached reaches the handler through
    /// the SDK. A task is answered to the bearer it belongs to; another
    /// bearer, a token that names nobody, and any caller of a server without
    /// OAuth are answered that there is no such task.
    #[tokio::test]
    async fn a_task_is_answered_to_the_bearer_it_belongs_to() {
        use super::super::oauth::test_tokens;
        use tower::ServiceExt;

        let (server, without_oauth) = test_server_and_router();
        let validator = Arc::new(test_tokens::make_validator());
        let with_oauth = build_router_with_validator(
            Arc::clone(&server),
            HttpTransportConfig {
                oauth: test_tokens::config(),
                ..HttpTransportConfig::default()
            },
            &validator,
        );
        let alice = Principal::bearer("iss", "alice").expect("a subject");
        let (task_id, _work) = server
            .task_store_for_test()
            .create_task(&alice)
            .await
            .expect("the task store has room");

        let body = request_body("tasks/get", serde_json::json!({ "taskId": task_id }));
        let ask = async |router: &Router, token: Option<String>| {
            let mut request = modern_post(&body);
            if let Some(token) = token {
                request.headers_mut().insert(
                    "authorization",
                    format!("Bearer {token}").parse().expect("a header value"),
                );
            }
            let response = router.clone().oneshot(request).await.unwrap();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            serde_json::from_slice::<Value>(&bytes)
                .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&bytes)))
        };

        let own = ask(&with_oauth, Some(test_tokens::token_of("alice"))).await;
        assert_eq!(
            own["result"]["taskId"],
            Value::from(task_id.clone()),
            "{own}"
        );
        assert_eq!(own["result"]["status"], "working", "{own}");

        let not_found = format!("Task not found: {task_id}");
        for (who, reply) in [
            (
                "another bearer",
                ask(&with_oauth, Some(test_tokens::token_of("bob"))).await,
            ),
            (
                "a token that names nobody",
                ask(&with_oauth, Some(test_tokens::token_of(""))).await,
            ),
            ("a server without OAuth", ask(&without_oauth, None).await),
        ] {
            assert_eq!(reply["error"]["code"], -32602, "{who}: {reply}");
            assert_eq!(
                reply["error"]["message"],
                not_found.as_str(),
                "{who}: {reply}"
            );
            assert!(reply.get("result").is_none(), "{who}: {reply}");
        }
    }

    /// A body with two members of the same name is refused, not served.
    ///
    /// `serde_json::Value` keeps the LAST of two members with the same name,
    /// so a server that read this body as a `Value` ran a `tools/call` where
    /// anything that read the first member saw a `tools/list`. The SDK reads
    /// the body into its typed message, which refuses a duplicate member, and
    /// nothing is run. The property is the SDK's: it is asserted here so that
    /// an upgrade cannot lose it silently.
    ///
    /// The SDK's refusal does not name its reason, so the test is a pair: the
    /// same request without the first `method` is read, and gets past the
    /// body check. The duplicate is then the only thing the refusal can be
    /// about.
    #[tokio::test]
    async fn a_duplicate_member_is_refused() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        const TAIL: &str = r#""method":"tools/call","params":{"name":"ssh_docker_ps","arguments":{"host":"h"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;

        async fn post(body: String) -> (StatusCode, String) {
            let response = build_test_router()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header("host", "localhost")
                        .header("origin", "http://localhost")
                        .header("content-type", "application/json")
                        .header("accept", "application/json, text/event-stream")
                        .header("MCP-Protocol-Version", "2026-07-28")
                        .header("Mcp-Method", "tools/call")
                        .header("Mcp-Name", "ssh_docker_ps")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, String::from_utf8_lossy(&bytes).into_owned())
        }

        let (status, text) = post(format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list",{TAIL}"#
        ))
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{text}");
        assert!(
            !text.contains("\"result\""),
            "neither method may have run: {text}"
        );

        let (status, text) = post(format!(r#"{{"jsonrpc":"2.0","id":1,{TAIL}"#)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "without the duplicate the same request is served: {text}"
        );
    }

    /// The body of a POST is JSON, and said to be: anything else is `415`.
    #[tokio::test]
    async fn a_post_without_a_json_content_type_is_refused() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost")
                    .header("content-type", "text/plain")
                    .header("accept", "application/json, text/event-stream")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    /// Over HTTP a destructive tool is refused outright while
    /// `security.require_elicitation_on_destructive` is on (the default),
    /// to a client that says it can show a confirmation as well. The
    /// confirmation round trip exists on stdio and the daemon socket; who may
    /// confirm from the network is not something this transport decides.
    #[tokio::test]
    async fn a_destructive_tool_is_refused_over_http_to_a_client_that_could_confirm() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(modern_post(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ssh_exec","arguments":{"host":"h","command":"id"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{}}}}}"#,
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["result"]["isError"], serde_json::json!(true), "{json}");
        assert_ne!(
            json["result"]["resultType"],
            serde_json::json!("input_required"),
            "the client must not be asked to confirm: {json}"
        );
        assert!(json["result"].get("inputRequests").is_none(), "{json}");
        assert!(
            json["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .contains("cannot be confirmed"),
            "{json}"
        );
    }

    /// The tools that run a command or a statement the caller writes are
    /// refused over HTTP as `ssh_exec` is: each is annotated destructive
    /// (TM-201), and the gate refuses before the tool is looked up, whatever
    /// its group or its arguments.
    #[tokio::test]
    async fn the_tools_that_run_a_given_command_are_refused_over_http() {
        use tower::ServiceExt;

        for tool in [
            "ssh_exec_multi",
            "ssh_session_exec",
            "ssh_pty_exec",
            "ssh_canary_exec",
            "ssh_rolling_exec",
            "ssh_fleet_diff",
            "ssh_docker_exec",
            "ssh_podman_exec",
            "ssh_crictl_exec",
            "ssh_k8s_exec",
            "ssh_cron_add",
            "ssh_db_query",
            "ssh_postgresql_query",
            "ssh_mysql_query",
            "ssh_redis_cli",
            "ssh_ldap_add",
        ] {
            let request = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": { "host": "h", "command": "id" },
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": { "elicitation": {} },
                    },
                },
            });
            let response = build_test_router()
                .oneshot(modern_post(&request.to_string()))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{tool}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let json: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                json["result"]["isError"],
                serde_json::json!(true),
                "{tool}: {json}"
            );
            assert!(
                json["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("cannot be confirmed"),
                "{tool}: {json}"
            );
        }
    }

    /// Over HTTP a call names no file of the machine that runs the bridge:
    /// `save_output` on any tool, and the tools made for a local file. The
    /// refusal is a tool result, and the control is the same tool without the
    /// argument, which is run and fails on a host this server does not know.
    #[tokio::test]
    async fn a_call_that_names_a_local_file_is_refused_over_http() {
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let saved = dir.path().join("saved");
        let call = |name: &str, arguments: Value| {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": arguments,
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                },
            })
            .to_string()
        };
        let text_of = |json: &Value| {
            json["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        };

        for (name, arguments, argument) in [
            (
                "ssh_tail",
                serde_json::json!({ "host": "h", "file": "/var/log/messages", "save_output": saved }),
                "`save_output`",
            ),
            (
                "ssh_download",
                serde_json::json!({ "host": "h", "remote_path": "/etc/hostname", "local_path": saved }),
                "`local_path`",
            ),
        ] {
            let response = build_test_router()
                .oneshot(modern_post(&call(name, arguments)))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let json = json_body(response).await;
            assert_eq!(json["result"]["isError"], serde_json::json!(true), "{json}");
            let text = text_of(&json);
            assert!(
                text.starts_with(&format!("`{name}` was not run: {argument} names a file")),
                "{json}"
            );
        }
        assert!(!saved.exists(), "a refused call writes nothing");

        let response = build_test_router()
            .oneshot(modern_post(&call(
                "ssh_tail",
                serde_json::json!({ "host": "no-such-host", "file": "/var/log/messages" }),
            )))
            .await
            .unwrap();
        let json = json_body(response).await;
        let text = text_of(&json);
        assert!(
            !text.contains("was not run") && text.contains("no-such-host"),
            "without the argument the tool is run: {json}"
        );
    }

    /// Over HTTP a call opens no port: the tunnel and the two
    /// `kubectl port-forward` tools are refused whatever their arguments, with
    /// a tool error that names the argument.
    #[tokio::test]
    async fn a_call_that_opens_a_port_is_refused_over_http() {
        use tower::ServiceExt;

        let call = |name: &str, arguments: Value| {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": arguments,
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                },
            })
            .to_string()
        };
        for (name, arguments, argument) in [
            (
                "ssh_tunnel_create",
                serde_json::json!({ "host": "h", "local_port": 18022, "remote_port": 22 }),
                "`local_port`",
            ),
            (
                "ssh_k8s_port_forward",
                serde_json::json!({ "host": "h", "target": "svc/x", "ports": "18080:80" }),
                "`ports`",
            ),
            (
                "ssh_traefik_introspect",
                serde_json::json!({ "host": "h" }),
                "`api_port`",
            ),
        ] {
            let response = build_test_router()
                .oneshot(modern_post(&call(name, arguments)))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let json = json_body(response).await;
            assert_eq!(json["result"]["isError"], serde_json::json!(true), "{json}");
            let text = json["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default();
            assert!(
                text.starts_with(&format!("`{name}` was not run: {argument} opens a port")),
                "{json}"
            );
        }
    }

    /// 2026-07-28, Streamable HTTP: *"The client **MUST** include an `Accept`
    /// header, listing both `application/json` and `text/event-stream` as
    /// supported content types."* The server answers with either, so a client
    /// that accepts only one is refused `406` before anything runs.
    #[tokio::test]
    async fn a_post_that_does_not_accept_both_answer_types_is_refused() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        for accept in [None, Some("application/json"), Some("text/event-stream")] {
            let mut request = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .header("content-type", "application/json")
                .header("mcp-protocol-version", PROTOCOL_VERSION)
                .header("mcp-method", "tools/list");
            if let Some(accept) = accept {
                request = request.header("accept", accept);
            }
            let response = build_test_router()
                .oneshot(
                    request
                        .body(Body::from(
                            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::NOT_ACCEPTABLE,
                "Accept: {accept:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_origin_guard_returns_403_on_invalid_origin() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://attacker.example.com")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_origin_guard_allows_localhost() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(modern_post(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
            .await
            .unwrap();

        // Anything other than 403 is fine — we just need to confirm the
        // gate let the request through.
        assert_ne!(response.status(), StatusCode::FORBIDDEN);
    }

    /// A `GET /health` with the given headers and no `Origin`, sent to `uri`.
    fn health_get(uri: &str, hosts: &[&str]) -> axum::http::Request<axum::body::Body> {
        let mut builder = axum::http::Request::builder().method("GET").uri(uri);
        for host in hosts {
            builder = builder.header("host", *host);
        }
        builder.body(axum::body::Body::empty()).unwrap()
    }

    /// The `error.message` of a JSON-RPC error body, empty if there is none.
    async fn error_message(response: Response) -> String {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap_or_default();
        value["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    /// `build_test_router` with `http.allowed_origins` set, as a deployment
    /// reached under its own name sets it.
    fn build_test_router_allowing(origins: &[&str]) -> Router {
        let (server, _default_router) = test_server_and_router();
        build_router(
            server,
            HttpTransportConfig {
                allowed_origins: origins.iter().map(|origin| (*origin).to_string()).collect(),
                ..HttpTransportConfig::default()
            },
        )
    }

    /// The preflight a browser sends before a `POST /mcp` from `origin`.
    fn preflight(origin: &str) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("OPTIONS")
            .uri("/mcp")
            .header("host", "localhost")
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "content-type")
            .body(axum::body::Body::empty())
            .expect("a request")
    }

    /// CORS admits every allowlisted origin, by the comparison the origin
    /// guard makes. The list used to be read one entry at a time into a
    /// setting that keeps the last one: with the default list a page served
    /// from `http://localhost:5173` was told that only `https://[::1]` may
    /// read the answer.
    #[tokio::test]
    async fn test_cors_admits_every_allowlisted_origin() {
        use tower::ServiceExt;

        let allow_origin = axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN;
        let router = build_test_router_allowing(&["https://app.example.com", "http://localhost"]);
        for origin in [
            "https://app.example.com",
            "http://localhost",
            // An entry without a port admits any port, as the guard does.
            "http://localhost:5173",
        ] {
            let response = router.clone().oneshot(preflight(origin)).await.unwrap();
            assert_eq!(
                response
                    .headers()
                    .get(&allow_origin)
                    .and_then(|value| value.to_str().ok()),
                Some(origin),
                "the preflight from {origin} must be told it may read the answer"
            );
        }

        for origin in [
            "https://evil.example",
            "http://localhost.evil.example",
            "https://app.example.com.evil.example",
        ] {
            let response = router.clone().oneshot(preflight(origin)).await.unwrap();
            assert_eq!(
                response.headers().get(&allow_origin),
                None,
                "{origin} is not allowlisted"
            );
        }

        // An entry that names a port answers for that port alone.
        let pinned = build_test_router_allowing(&["http://localhost:5173"]);
        let response = pinned
            .clone()
            .oneshot(preflight("http://localhost:5173"))
            .await
            .unwrap();
        assert_eq!(
            response
                .headers()
                .get(&allow_origin)
                .and_then(|value| value.to_str().ok()),
            Some("http://localhost:5173"),
        );
        for origin in ["http://localhost:5174", "http://localhost:5173:80"] {
            let response = pinned.clone().oneshot(preflight(origin)).await.unwrap();
            assert_eq!(response.headers().get(&allow_origin), None, "{origin}");
        }

        // Every entry of the default list, not the last one only.
        let router = build_test_router();
        for origin in default_allowed_origins() {
            let response = router.clone().oneshot(preflight(&origin)).await.unwrap();
            assert_eq!(
                response
                    .headers()
                    .get(&allow_origin)
                    .and_then(|value| value.to_str().ok()),
                Some(origin.as_str()),
            );
        }
    }

    /// The answer to the request itself carries the header too: a preflight
    /// that passes is not enough for a page to read what follows.
    #[tokio::test]
    async fn test_cors_marks_the_answer_of_an_allowlisted_origin() {
        use tower::ServiceExt;

        let router = build_test_router();
        let response = router
            .oneshot(modern_post(
                r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|value| value.to_str().ok()),
            Some("http://localhost:5173"),
            "`modern_post` sends this origin, which the default list admits"
        );
    }

    /// A request with no `Origin` is SERVED when the `Host` it was addressed
    /// to is allowlisted: this is every MCP client that is not a browser, and
    /// the official conformance suite.
    ///
    /// In 8.0.0 and earlier it was refused `403 Missing Origin header`. The spec
    /// asks for a 403 only when the header is "present and invalid".
    ///
    /// Asserted on a served `server/discover`, not on "anything but 403": a
    /// request the guard let through and the handler then refused would pass
    /// the weaker assertion without proving the client can work.
    #[tokio::test]
    async fn test_origin_guard_serves_a_request_without_origin_on_an_allowed_host() {
        use tower::ServiceExt;

        for host in [
            "127.0.0.1:3000",
            "localhost:3000",
            "[::1]:3000",
            "LOCALHOST",
        ] {
            let mut request = modern_post(
                r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            );
            request.headers_mut().remove("origin");
            request.headers_mut().insert("host", host.parse().unwrap());

            let response = build_test_router().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "Host: {host}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                value["result"]["supportedVersions"],
                serde_json::json!(["2026-07-28"]),
                "Host: {host}: {value}"
            );
        }
    }

    /// The DNS-rebinding request the `Host` condition exists for: a
    /// same-origin browser `GET`, which carries no `Origin`, addressed to the
    /// attacker's own name rebound to this machine. Every `GET` route is
    /// covered, since these are the routes a browser reaches without `Origin`.
    #[tokio::test]
    async fn test_origin_guard_refuses_a_rebinding_get_on_every_get_route() {
        use tower::ServiceExt;

        for route in [
            "/health",
            "/.well-known/mcp.json",
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-authorization-server",
            "/mcp",
        ] {
            let response = build_test_router()
                .oneshot(health_get(route, &["attacker.example.com:3000"]))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "GET {route}");
            // The wording is the one README's troubleshooting entry quotes,
            // and it names the key an operator has to edit.
            let message = error_message(response).await;
            assert!(
                message.starts_with("Host is not allowed for a request without an Origin header")
                    && message.contains("http.allowed_origins"),
                "GET {route}: {message}"
            );
        }
    }

    /// The same `GET`, addressed to this server under its own name, is served.
    /// Without this, the previous test is equally satisfied by a guard that
    /// refuses every request.
    #[tokio::test]
    async fn test_origin_guard_serves_a_get_without_origin_on_an_allowed_host() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(health_get("/health", &["127.0.0.1:3000"]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// Lookalike and malformed `Host` values are refused. Each of these would
    /// be accepted by a prefix or substring comparison.
    #[tokio::test]
    async fn test_origin_guard_refuses_lookalike_hosts() {
        use tower::ServiceExt;

        for host in [
            "localhost.attacker.example.com",
            "localhost.attacker.example.com:3000",
            "attacker.example.com.localhost.evil",
            "127.0.0.1.attacker.example.com",
            "localhost:3000.attacker.example.com",
            "localhost@attacker.example.com",
            "attacker.example.com@localhost",
            "localhost:",
            "localhost:3000:1",
            "[::1",
            "[::1]x",
            "[::2]:3000",
            "",
        ] {
            let response = build_test_router()
                .oneshot(health_get("/health", &[host]))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "Host: {host:?}");
        }
    }

    /// No `Origin` and nothing naming the authority either: refused. There is
    /// nothing to check, and a request that cannot be checked is not served.
    #[tokio::test]
    async fn test_origin_guard_refuses_a_request_with_neither_origin_nor_host() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(health_get("/health", &[]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let message = error_message(response).await;
        assert!(message.starts_with("Missing Host header"), "{message}");
    }

    /// `http.allowed_origins` is the list for BOTH halves of the guard, and
    /// setting it replaces the default instead of adding to it.
    ///
    /// Every other guard test runs on the default list. A deployment reached
    /// under a name sets its own, and what it relies on is pinned here: an
    /// entry with a port admits that port only, an entry without one admits
    /// any, the loopback names of the default stop being accepted, and an
    /// empty list refuses every request.
    #[tokio::test]
    async fn test_origin_guard_follows_a_configured_allowlist() {
        use tower::ServiceExt;

        const ALLOWED: &[&str] = &["https://bridge.example.com:8443", "http://internal.example"];
        let with_origin = |host: &str, origin: &'static str| {
            let mut request = health_get("/health", &[host]);
            request
                .headers_mut()
                .insert("origin", axum::http::HeaderValue::from_static(origin));
            request
        };

        let served = [
            health_get("/health", &["bridge.example.com:8443"]),
            health_get("/health", &["internal.example"]),
            health_get("/health", &["internal.example:9000"]),
            // A present Origin decides alone, whatever the Host.
            with_origin("attacker.example.com", "https://bridge.example.com:8443"),
            with_origin("attacker.example.com", "http://internal.example:9000"),
        ];
        for request in served {
            let shape = format!("{:?}", request.headers());
            let response = build_test_router_allowing(ALLOWED)
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{shape}");
        }

        let refused = [
            // The port of the entry is part of it.
            health_get("/health", &["bridge.example.com"]),
            health_get("/health", &["bridge.example.com:443"]),
            with_origin("bridge.example.com:8443", "https://bridge.example.com"),
            // The default list is gone, not extended.
            health_get("/health", &["127.0.0.1:3000"]),
            health_get("/health", &["localhost"]),
            with_origin("bridge.example.com:8443", "http://localhost"),
        ];
        for request in refused {
            let shape = format!("{:?}", request.headers());
            let response = build_test_router_allowing(ALLOWED)
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{shape}");
        }

        for request in [
            health_get("/health", &["127.0.0.1:3000"]),
            with_origin("127.0.0.1:3000", "http://localhost"),
        ] {
            let shape = format!("{:?}", request.headers());
            let response = build_test_router_allowing(&[])
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "an empty list admits nothing: {shape}"
            );
        }
    }

    /// Every authority the request names must be allowed, not just one of
    /// them: a second `Host` header, or an HTTP/2 `:authority` (which hyper
    /// exposes on the URI) that disagrees with `Host`.
    #[tokio::test]
    async fn test_origin_guard_checks_every_authority_the_request_names() {
        use tower::ServiceExt;

        let refused = [
            health_get("/health", &["127.0.0.1:3000", "attacker.example.com"]),
            health_get("/health", &["attacker.example.com", "127.0.0.1:3000"]),
            health_get("http://attacker.example.com/health", &[]),
            health_get("http://attacker.example.com/health", &["127.0.0.1:3000"]),
            health_get("http://127.0.0.1:3000/health", &["attacker.example.com"]),
        ];
        for request in refused {
            let shape = format!("{} {:?}", request.uri(), request.headers());
            let response = build_test_router().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{shape}");
        }

        let served = [
            health_get("http://127.0.0.1:3000/health", &[]),
            health_get("http://localhost:3000/health", &["127.0.0.1:3000"]),
        ];
        for request in served {
            let shape = format!("{} {:?}", request.uri(), request.headers());
            let response = build_test_router().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{shape}");
        }
    }

    /// An `Origin` that is present decides alone. An allowed `Host` does not
    /// rescue a foreign `Origin`, and a foreign `Host` does not sink an
    /// allowed one: a page of an allowlisted origin may address this server
    /// under any name, and every deployment that works on 8.0.0 keeps working.
    #[tokio::test]
    async fn test_origin_guard_lets_a_present_origin_decide_alone() {
        use tower::ServiceExt;

        let mut foreign_origin = health_get("/health", &["127.0.0.1:3000"]);
        foreign_origin
            .headers_mut()
            .insert("origin", "http://attacker.example.com".parse().unwrap());
        let response = build_test_router().oneshot(foreign_origin).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let mut allowed_origin = health_get("/health", &["bridge.internal.example:3000"]);
        allowed_origin
            .headers_mut()
            .insert("origin", "http://localhost:5173".parse().unwrap());
        let response = build_test_router().oneshot(allowed_origin).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// An `Origin` that cannot be read is refused, not treated as absent: read
    /// as absent it would be served on the strength of its `Host`.
    #[tokio::test]
    async fn test_origin_guard_refuses_an_unreadable_origin() {
        use tower::ServiceExt;

        let mut request = health_get("/health", &["127.0.0.1:3000"]);
        request.headers_mut().insert(
            "origin",
            axum::http::HeaderValue::from_bytes(b"http://localhost\xff").unwrap(),
        );
        let response = build_test_router().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// A second `Origin` header cannot ride on an allowed first one, in
    /// either order.
    #[tokio::test]
    async fn test_origin_guard_checks_every_origin_header() {
        use tower::ServiceExt;

        for origins in [
            ["http://localhost:5173", "http://attacker.example.com"],
            ["http://attacker.example.com", "http://localhost:5173"],
        ] {
            let mut request = health_get("/health", &["127.0.0.1:3000"]);
            for origin in origins {
                request
                    .headers_mut()
                    .append("origin", origin.parse().unwrap());
            }
            let response = build_test_router().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origins:?}");
        }
    }

    /// An allowlist entry that names a port admits that port only; one that
    /// names none admits any, as it does for `Origin`.
    #[test]
    fn test_is_allowed_host_honours_the_port_of_the_entry() {
        let allowed = vec![
            "https://app.example.com:8443".to_string(),
            "http://localhost".to_string(),
        ];
        assert!(is_allowed_host("app.example.com:8443", &allowed));
        assert!(is_allowed_host("APP.Example.com:8443", &allowed));
        assert!(!is_allowed_host("app.example.com", &allowed));
        assert!(!is_allowed_host("app.example.com:443", &allowed));
        assert!(is_allowed_host("localhost", &allowed));
        assert!(is_allowed_host("localhost:1", &allowed));
        assert!(!is_allowed_host("example.com:8443", &allowed));
    }

    /// An empty allowlist admits nothing, and an entry with no scheme is not
    /// an origin: it names no host to accept.
    #[test]
    fn test_is_allowed_host_admits_nothing_it_was_not_given() {
        assert!(!is_allowed_host("localhost:3000", &[]));
        assert!(!is_allowed_host("localhost", &["localhost".to_string()]));
        assert!(!is_allowed_host("", &["http://".to_string()]));
    }

    #[test]
    fn test_split_authority() {
        assert_eq!(split_authority("localhost"), Some(("localhost", None)));
        assert_eq!(
            split_authority("localhost:3000"),
            Some(("localhost", Some("3000")))
        );
        assert_eq!(split_authority("[::1]"), Some(("[::1]", None)));
        assert_eq!(split_authority("[::1]:3000"), Some(("[::1]", Some("3000"))));
        for malformed in [
            "",
            ":3000",
            "localhost:",
            "localhost:x",
            "a:1:2",
            "[::1",
            "[::1]x",
        ] {
            assert_eq!(split_authority(malformed), None, "{malformed:?}");
        }
    }

    /// What `is_allowed_host` admits on the default list, restated without
    /// `split_authority`: one of the three loopback names, in any case, alone
    /// or followed by `:` and digits. Nothing before, nothing after.
    fn is_default_loopback_authority(host: &str) -> bool {
        ["localhost", "127.0.0.1", "[::1]"].iter().any(|name| {
            host.get(..name.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(name))
                && host.get(name.len()..).is_some_and(|rest| {
                    rest.is_empty()
                        || rest.strip_prefix(':').is_some_and(|port| {
                            !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
                        })
                })
        })
    }

    proptest::proptest! {
        /// The `Host` gate admits exactly the loopback authorities, for ANY
        /// input: no panic on a string that is not a header value, and no
        /// string outside the set gets in by prefix, suffix or lookalike.
        ///
        /// Two generators, because an arbitrary string almost never comes
        /// near an accepted shape: the second starts from a real loopback
        /// name and damages it at both ends.
        #[test]
        fn is_allowed_host_admits_exactly_the_loopback_authorities(
            host in proptest::prop_oneof![
                "\\PC*",
                "[.@x\\[]{0,2}([lL][oO][cC][aA][lL][hH][oO][sS][tT]|127\\.0\\.0\\.1|\\[::1\\]|\\[::1)(:[0-9]{0,5})?[.@:x/\\]]{0,2}",
            ],
        ) {
            proptest::prop_assert_eq!(
                is_allowed_host(&host, &default_allowed_origins()),
                is_default_loopback_authority(&host),
                "{:?}",
                host
            );
        }

        /// An entry that names a port admits that port and no other; the same
        /// host without a port, or a longer name ending the same way, is
        /// refused.
        #[test]
        fn is_allowed_host_matches_the_port_of_a_ported_entry(
            wanted in 0u32..=65_535,
            got in 0u32..=65_535,
        ) {
            let allowed = [format!("https://bridge.example.com:{wanted}")];
            proptest::prop_assert_eq!(
                is_allowed_host(&format!("bridge.example.com:{got}"), &allowed),
                wanted == got
            );
            proptest::prop_assert!(!is_allowed_host("bridge.example.com", &allowed));
            // Built outside the macro: `prop_assert!` turns its condition into
            // a format string, and the braces of an inner `format!` with it.
            let longer_name = format!("bridge.example.com.attacker.example:{wanted}");
            proptest::prop_assert!(!is_allowed_host(&longer_name, &allowed));
        }
    }

    #[tokio::test]
    async fn test_origin_guard_protects_health_endpoint() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        // Discovery and health endpoints must also reject cross-origin
        // probes — otherwise an attacker could fingerprint the server.
        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/health")
                    .header("origin", "http://attacker.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    // ============== MCP-Protocol-Version header (G-5) ==============

    #[tokio::test]
    async fn test_post_rejects_unsupported_protocol_version_header() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-protocol-version", "1999-01-01")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    /// THE POSITIVE TWIN for both refusals above: a POST carrying all three
    /// required headers, correctly mirroring its body, is served.
    ///
    /// Without it, "header validation refuses X" is equally satisfied by a
    /// transport that refuses everything — and with three independent
    /// required headers there are three ways to build exactly that.
    async fn test_post_with_complete_modern_headers_is_served() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(modern_post(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    /// INVERTED. This asserted HTTP 200 for a POST with no
    /// `MCP-Protocol-Version`, on the 2025-11-25 rule that an absent header
    /// means "assume 2025-03-26 for backwards compatibility".
    ///
    /// 2026-07-28 replaces that rule: *"Every POST request to the MCP endpoint
    /// **MUST** include an `MCP-Protocol-Version` header"*, and a missing
    /// required standard header is a Server Validation failure — *"A required
    /// standard header (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`) is
    /// missing"* — which **MUST** be answered `400` plus `-32020`.
    ///
    /// The old behaviour was not merely obsolete, it was the door a Legacy
    /// client walked through: assuming a Legacy revision for a header-less
    /// POST is precisely how a pre-Modern client got served by a Modern-only
    /// server.
    async fn test_post_without_a_protocol_version_header_is_400_and_32020() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-method", "tools/list")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).expect(
            "the 400 must carry a JSON-RPC body, not the bare string the \
                     2025-11-25 check returned",
        );
        assert_eq!(json["error"]["code"], serde_json::json!(-32020));
    }

    #[tokio::test]
    /// INVERTED, and it is the other half of the same rule change. This
    /// asserted that an explicit `2025-03-26` — the version 2025-11-25 told
    /// servers to assume — was treated exactly like an absent header, i.e.
    /// accepted.
    ///
    /// A Modern-only server speaks one revision. A client naming any other
    /// gets `-32022`, and over HTTP the spec pins the status too: *"If the
    /// server does not implement the requested protocol version ... it
    /// **MUST** respond with `400 Bad Request` and an
    /// `UnsupportedProtocolVersionError` listing its supported versions."*
    ///
    /// Note which code fires. The headers here are complete, so Server
    /// Validation passes and the request reaches the version check — this is
    /// the ordering (`-32020` before `-32022`) observed from the outside.
    async fn test_post_naming_a_legacy_protocol_version_is_400_and_32022() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-protocol-version", "2025-03-26")
                    .header("mcp-method", "tools/list")
                    // Header and body name the SAME Legacy revision on purpose.
                    // They are a validated pair: disagreeing would be a header
                    // mismatch (`-32020`) and would never reach the
                    // version-support check this test is about.
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-03-26","io.modelcontextprotocol/clientCapabilities":{}}}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["code"], serde_json::json!(-32022));
        assert_eq!(
            json["error"]["data"]["supported"],
            serde_json::json!(["2026-07-28"]),
            "the refusal must list what the server does speak, or the client \
             cannot recover"
        );
    }

    /// The guard the release notes said already existed.
    ///
    /// `/.well-known/mcp.json` is the endpoint a conformance client reads to
    /// learn which revision this server speaks. It answered a hardcoded
    /// `"2025-11-25"` — a revision this server refuses on every other surface
    /// — while the notes claimed it read `PROTOCOL_VERSION` and that
    /// `tests/discovery_metadata.rs` guarded it. That file only checks the
    /// JSON manifests on disk and never touches this endpoint.
    ///
    /// Asserted against the CONSTANT rather than the literal `"2026-07-28"`,
    /// so the next revision bump cannot leave this endpoint behind again —
    /// a literal here would have to be found and changed by hand, which is
    /// exactly how the previous value survived a whole migration.
    #[tokio::test]
    async fn test_well_known_mcp_json_reports_the_real_revision() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/.well-known/mcp.json")
                    .header("origin", "http://localhost:5173")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["mcp"]["version"], PROTOCOL_VERSION,
            "the discovery endpoint must name the revision this server actually \
             speaks: {json}"
        );
    }

    /// A POST carrying the three headers 2026-07-28 requires, DERIVED from the
    /// body rather than hardcoded.
    ///
    /// Deriving them is the point. A helper that stamped fixed header values
    /// would make every test that uses it silently exercise a MISMATCH the
    /// moment its body changed method — and a mismatch is a refusal, so the
    /// test would fail for a reason unrelated to what it asserts. Deriving
    /// keeps the request conformant by construction; a test that wants a
    /// mismatch builds it by hand, which is what makes that intent visible.
    fn modern_post(body: &str) -> axum::http::Request<axum::body::Body> {
        // The revision's table: `Mcp-Name` mirrors `params.name`,
        // `params.uri` or `params.taskId`, for these six methods.
        const NAMED: &[(&str, &str)] = &[
            ("tools/call", "name"),
            ("resources/read", "uri"),
            ("prompts/get", "name"),
            ("tasks/get", "taskId"),
            ("tasks/update", "taskId"),
            ("tasks/cancel", "taskId"),
        ];

        let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        let mut builder = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "localhost")
            .header("origin", "http://localhost:5173")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", PROTOCOL_VERSION);

        if let Some(method) = parsed.get("method").and_then(Value::as_str) {
            builder = builder.header("mcp-method", method);
            if let Some((_, field)) = NAMED.iter().find(|(m, _)| *m == method)
                && let Some(name) = parsed
                    .get("params")
                    .and_then(|params| params.get(field))
                    .and_then(Value::as_str)
            {
                builder = builder.header("mcp-name", name);
            }
        }

        builder
            .body(axum::body::Body::from(body.to_string()))
            .unwrap()
    }

    /// The body of a request of the revision: `params` and the envelope,
    /// which declares the tasks extension so that no method refuses it.
    fn request_body(method: &str, mut params: Value) -> String {
        use crate::mcp::request_meta::keys;

        params["_meta"] = serde_json::json!({
            keys::PROTOCOL_VERSION: PROTOCOL_VERSION,
            keys::CLIENT_CAPABILITIES: {
                "extensions": { crate::mcp::protocol::extensions::TASKS: {} },
            },
        });
        serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
            .to_string()
    }

    /// Over HTTP the SDK serves each request as it serves a connection, and
    /// logs it the same way: whole, below ERROR. None of it is written by
    /// this server, whatever `RUST_LOG` asks. What this server logs of a
    /// request is written as before.
    #[tokio::test]
    async fn the_sdk_logs_nothing_an_http_client_sends_whatever_the_filter_asks() {
        use tower::ServiceExt;

        use crate::telemetry::Ceiling;
        use crate::telemetry::testing::log_as;

        /// Each way the text of a client reaches a line the SDK logs on
        /// this transport, and the text sent that way.
        const SAID: [(&str, &str); 2] = [
            ("the arguments of a call", "CANARY-http-arguments-3b1e"),
            (
                "an error that quotes its request",
                "CANARY-http-refused-9d24",
            ),
        ];

        async fn say_it_all() {
            let [arguments, refused] = SAID.map(|(_, said)| said);
            let router = build_test_router();
            let post = async |body: String| {
                let response = router.clone().oneshot(modern_post(&body)).await.unwrap();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                String::from_utf8_lossy(&bytes).into_owned()
            };

            let answer = post(request_body(
                "tools/call",
                serde_json::json!({
                    "name": "mcp_search_tools",
                    "arguments": { "query": arguments },
                }),
            ))
            .await;
            assert!(answer.contains(arguments), "{answer}");

            let answer = post(request_body(
                "tasks/get",
                serde_json::json!({ "taskId": refused }),
            ))
            .await;
            assert!(answer.contains(refused), "{answer}");
        }

        for (directives, this_server_logs) in [
            ("trace", true),
            ("debug", true),
            ("info", true),
            ("rmcp=trace", false),
            ("info,rmcp::service=trace,rmcp::transport=trace", true),
        ] {
            let (logging, log) = log_as(directives, Ceiling::of_this_server());
            say_it_all().await;
            drop(logging);
            let log = log.text();
            for (way, said) in SAID {
                assert!(!log.contains(said), "{directives}, {way}: {log}");
            }
            assert_eq!(
                log.contains(r#"mcp.request{id=1 method="tools/call"}: Tool call"#),
                this_server_logs,
                "{directives}: {log}"
            );
        }

        // The control: without the ceiling, the SDK logs each of them.
        let (logging, log) = log_as("trace", Ceiling::of(&[]));
        say_it_all().await;
        drop(logging);
        let log = log.text();
        for (way, said) in SAID {
            assert!(
                log.contains(said),
                "the SDK no longer logs {way}: this test says nothing of it"
            );
        }
    }

    /// The header and the envelope must AGREE about the revision.
    ///
    /// They are a header/body pair, so a disagreement is a mismatch under the
    /// same rule as `Mcp-Method` — and the answer is `-32020`, not `-32022`.
    /// The distinction matters to a client: "your two copies disagree" is
    /// actionable, while "I do not speak 2026-07-28" would be nonsense when
    /// the header said exactly that.
    ///
    /// Both values here are ones the server DOES support, which is what makes
    /// the test about disagreement rather than about support.
    #[tokio::test]
    async fn test_header_and_envelope_revisions_must_agree() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-protocol-version", "2026-07-28")
                    .header("mcp-method", "tools/list")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["error"]["code"],
            serde_json::json!(-32020),
            "a header/body disagreement is a MISMATCH, not an unsupported \
             version: {json}"
        );
    }

    /// THE POSITIVE TWIN: agreeing copies are served.
    ///
    /// Without it, "the two must agree" is satisfied by a gate that refuses
    /// every request carrying a revision in its envelope at all — which is
    /// every conformant Modern client.
    #[tokio::test]
    async fn test_agreeing_header_and_envelope_revisions_are_served() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(modern_post(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    // ============== Stateless transport: no session, no GET, no DELETE ==============

    /// `GET /mcp` is gone, and answers `405` rather than `404`.
    ///
    /// The path exists and the METHOD does not. A `404` would tell a client
    /// the endpoint is absent and send it looking for another one; a `405`
    /// with `Allow` tells it exactly what to do instead.
    #[tokio::test]
    async fn test_get_on_mcp_is_405_with_allow_post() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            response
                .headers()
                .get("allow")
                .and_then(|v| v.to_str().ok()),
            Some("POST"),
            "a 405 without `Allow` leaves the client guessing"
        );
    }

    /// `DELETE /mcp` closed a session. There is no session.
    #[tokio::test]
    async fn test_delete_on_mcp_is_405() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    /// No response carries `Mcp-Session-Id` any more.
    ///
    /// Asserted on a SERVED request rather than a refused one: a refusal
    /// might plausibly skip the header for unrelated reasons, so proving its
    /// absence on the happy path is what shows the lifecycle is gone rather
    /// than merely bypassed.
    #[tokio::test]
    async fn test_no_response_carries_a_session_id_header() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(modern_post(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response.headers().get("mcp-session-id").is_none(),
            "the session lifecycle is gone; handing out an id for a session \
             that does not exist is what the old code did"
        );
    }

    // ============== subscriptions/listen as the POST response body ==============

    /// The replacement for the GET endpoint: an accepted `subscriptions/listen`
    /// answers on ITS OWN POST body, as a stream that stays open.
    ///
    /// Two things are asserted and both are needed. The content type shows the
    /// server chose the streaming half of the spec's disjunction; the first
    /// frame shows the stream is LIVE and carries the acknowledgement, which a
    /// content-type check alone would not — a handler returning an
    /// `text/event-stream` header over an empty, immediately-closed body would
    /// pass the first assertion and fail every client.
    #[tokio::test]
    async fn test_subscriptions_listen_answers_with_a_live_sse_stream() {
        use tokio_stream::StreamExt as _;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(modern_post(
                r#"{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(
            content_type.starts_with("text/event-stream"),
            "listen must answer with the streaming half of the disjunction, \
             got {content_type}"
        );

        let mut body = response.into_body().into_data_stream();
        let frame = tokio::time::timeout(std::time::Duration::from_secs(3), body.next())
            .await
            .expect("no SSE frame within 3s — the stream is open but silent")
            .expect("the stream ended without a frame")
            .expect("body error");
        let text = String::from_utf8_lossy(&frame);
        assert!(
            text.contains("notifications/subscriptions/acknowledged"),
            "the first message on the stream must be the acknowledgement: {text}"
        );
    }

    /// A REFUSED listen answers as JSON, not as a stream.
    ///
    /// It has no stream to hold open, and answering `text/event-stream`
    /// anyway would leave the client waiting on a body that will never carry
    /// anything — a hang instead of an error.
    ///
    /// The refusal here is C3's: the request declares no capabilities.
    #[tokio::test]
    async fn test_a_refused_listen_answers_json_not_a_stream() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-protocol-version", "2026-07-28")
                    .header("mcp-method", "subscriptions/listen")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true}}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(
            !content_type.starts_with("text/event-stream"),
            "a refusal must not be dressed as a stream: {content_type}"
        );
    }

    /// Dropping the response body drops the subscription: the SDK cancels
    /// the request whose stream its client left, and the handler holding the
    /// subscription returns. It has no observable other than the registry
    /// count.
    ///
    /// Three measurement points, because fewer would not separate the
    /// failure modes: zero before (the fixture is clean), one while the
    /// stream is live (registration happened at all), zero after the drop.
    /// Asserting only the last is satisfied by a server that never
    /// registered anything.
    #[tokio::test]
    async fn test_dropping_the_listen_stream_drops_the_subscription() {
        use tokio_stream::StreamExt as _;
        use tower::ServiceExt;

        let (server, router) = test_server_and_router();
        assert_eq!(server.live_subscription_count(), 0);

        let response = router
            .oneshot(modern_post(
                r#"{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            ))
            .await
            .unwrap();

        let mut body = response.into_body().into_data_stream();
        let _ack = tokio::time::timeout(std::time::Duration::from_secs(3), body.next())
            .await
            .expect("no acknowledgement within 3s")
            .expect("stream ended")
            .expect("body error");
        assert_eq!(
            server.live_subscription_count(),
            1,
            "the subscription must be live while the stream is"
        );

        drop(body);
        // The cancellation crosses the SDK and the handler before the
        // registration is dropped: wait for it, up to a deadline.
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while server.live_subscription_count() != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect(
            "dropping the stream must drop the subscription, or a disconnected \
             client's filter keeps matching forever",
        );
    }

    // ============== The bound on open subscriptions ==============

    /// A server and its router, under `listens` in place of the bound of
    /// production. With `oauth`, a request names its caller by its token.
    fn router_under(listens: &ListenBound, oauth: bool) -> (Arc<McpServer>, Router) {
        use super::super::oauth::test_tokens;

        let (server, _unbounded) = test_server_and_router();
        let validator = oauth.then(|| Arc::new(test_tokens::make_validator()));
        let config = HttpTransportConfig {
            oauth: if oauth {
                test_tokens::config()
            } else {
                OAuthConfig::default()
            },
            ..HttpTransportConfig::default()
        };
        let router = build_router_inner(
            Arc::clone(&server),
            config,
            validator.as_ref(),
            CancellationToken::new(),
            listens.clone(),
        );
        (server, router)
    }

    /// The body of `response`, as JSON.
    async fn json_body(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        serde_json::from_slice(&body).expect("a JSON body")
    }

    /// `/health` answers what a probe reads: `200` and a status.
    #[tokio::test]
    async fn health_says_the_server_is_up() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(health_get("/health", &["localhost"]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            json_body(response).await,
            serde_json::json!({ "status": "ok" })
        );
    }

    /// The metadata of the authorization server is served where OAuth is
    /// on, as the configuration gives it, and is not found where it is off.
    #[tokio::test]
    async fn the_authorization_server_metadata_is_served_with_oauth_alone() {
        use tower::ServiceExt;

        use super::super::oauth::test_tokens;

        const PATH: &str = "/.well-known/oauth-authorization-server";
        let listens = ListenBound::new(1, 1);

        let (_server, without) = router_under(&listens, false);
        let response = without
            .oneshot(health_get(PATH, &["localhost"]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let (_server, with) = router_under(&listens, true);
        let response = with
            .oneshot(health_get(PATH, &["localhost"]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let served = json_body(response).await;
        let base_url = format!("http://{}", HttpTransportConfig::default().bind);
        assert_eq!(
            served,
            serde_json::to_value(OAuthMetadata::from_config(
                &test_tokens::config(),
                &base_url
            ))
            .expect("metadata that serialize")
        );
        assert!(
            served["issuer"]
                .as_str()
                .is_some_and(|issuer| !issuer.is_empty()),
            "{served}"
        );
    }

    /// A `subscriptions/listen` numbered `id`, from the bearer of `token`
    /// when there is one.
    fn listen_request(id: u64, token: Option<&str>) -> axum::http::Request<axum::body::Body> {
        let mut body: Value = serde_json::from_str(&request_body(
            LISTEN_METHOD,
            serde_json::json!({ "notifications": { "toolsListChanged": true } }),
        ))
        .unwrap();
        body["id"] = id.into();
        let mut request = modern_post(&body.to_string());
        if let Some(token) = token {
            request.headers_mut().insert(
                "authorization",
                format!("Bearer {token}").parse().expect("a header value"),
            );
        }
        request
    }

    fn content_type(response: &Response) -> String {
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    /// The stream of a subscription the server opened, its acknowledgement
    /// read. The subscription lasts until the stream is dropped.
    async fn opened(response: Response) -> axum::body::BodyDataStream {
        use tokio_stream::StreamExt as _;

        assert_eq!(response.status(), StatusCode::OK);
        let kind = content_type(&response);
        assert!(
            kind.starts_with("text/event-stream"),
            "not a stream: {kind}"
        );
        let mut stream = response.into_body().into_data_stream();
        let frame = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("an acknowledgement within 5s")
            .expect("the stream ended without a frame")
            .expect("body error");
        let text = String::from_utf8_lossy(&frame);
        assert!(
            text.contains("notifications/subscriptions/acknowledged"),
            "{text}"
        );
        stream
    }

    /// The error of a listen the bound refused: JSON, `200`, and nothing of
    /// a stream.
    async fn refused(response: Response) -> Value {
        assert_eq!(response.status(), StatusCode::OK);
        let kind = content_type(&response);
        assert!(kind.starts_with("application/json"), "not JSON: {kind}");
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let answer: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&bytes)));
        assert_eq!(answer["error"]["code"], -32600, "{answer}");
        assert!(answer.get("result").is_none(), "{answer}");
        assert!(!answer.to_string().contains("acknowledged"), "{answer}");
        answer
    }

    /// Wait for what crosses the SDK and the handler before it shows: the
    /// end of a stream reaches the handler, which gives its place back.
    async fn eventually(what: &str, mut holds: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !holds() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
    }

    /// The bound holds: a listen beyond it is refused before anything is
    /// acknowledged, it counts for nothing, and the place a client gives
    /// back by leaving is given again.
    ///
    /// The place is held for as long as the subscription is: were it given
    /// back when the response starts, the third listen would be accepted.
    /// And it comes back after the subscription has left the registry: the
    /// places held are never fewer than the subscriptions open.
    #[tokio::test]
    async fn a_listen_beyond_the_bound_is_refused_and_a_place_given_back_is_given_again() {
        use tower::ServiceExt;

        let listens = ListenBound::new(2, 2);
        let (server, router) = router_under(&listens, false);
        let listen = async |id: u64| {
            router
                .clone()
                .oneshot(listen_request(id, None))
                .await
                .unwrap()
        };

        let first = opened(listen(1).await).await;
        let _second = opened(listen(2).await).await;
        assert_eq!((listens.held(), server.live_subscription_count()), (2, 2));

        let answer = refused(listen(3).await).await;
        assert_eq!(answer["id"], 3, "{answer}");
        assert_eq!(
            answer["error"]["message"],
            Refusal::Transport { limit: 2 }.to_string().as_str(),
            "{answer}"
        );
        assert_eq!((listens.held(), server.live_subscription_count()), (2, 2));

        drop(first);
        eventually("a stream its client left gives its place back", || {
            assert!(server.live_subscription_count() <= listens.held());
            listens.held() == 1
        })
        .await;
        assert_eq!(server.live_subscription_count(), 1);

        let _fourth = opened(listen(4).await).await;
        assert_eq!((listens.held(), server.live_subscription_count()), (2, 2));
        refused(listen(5).await).await;
    }

    /// A refusal leaves nothing behind, however many there are: one place
    /// given back is one place, and no more.
    #[tokio::test]
    async fn refused_listens_leave_no_trace() {
        use tower::ServiceExt;

        let listens = ListenBound::new(1, 1);
        let (server, router) = router_under(&listens, false);
        let listen = async |id: u64| {
            router
                .clone()
                .oneshot(listen_request(id, None))
                .await
                .unwrap()
        };

        let only = opened(listen(1).await).await;
        for id in 2..52 {
            refused(listen(id).await).await;
        }
        assert_eq!((listens.held(), server.live_subscription_count()), (1, 1));

        drop(only);
        eventually("the one place comes back", || listens.held() == 0).await;
        assert_eq!(server.live_subscription_count(), 0);
        let _again = opened(listen(52).await).await;
        refused(listen(53).await).await;
    }

    /// A listen that names more than a subscription holds, in resources or
    /// in bytes of URIs, is refused over HTTP as on a byte stream: the SDK
    /// has opened the stream and acknowledged the topics by then, so the
    /// refusal is the next event, the stream ends with it, and the place is
    /// given back.
    #[tokio::test]
    async fn a_listen_that_names_too_many_resources_is_refused_on_its_stream() {
        use tokio_stream::StreamExt as _;
        use tower::ServiceExt;

        use crate::mcp::server::{RESOURCE_BYTES_ON_A_SUBSCRIPTION, RESOURCES_ON_A_SUBSCRIPTION};

        let too_many: Vec<String> = (0..=RESOURCES_ON_A_SUBSCRIPTION)
            .map(|n| format!("history://{n}"))
            .collect();
        // 256 URIs of 1024 bytes fill the bound; the last is one byte longer.
        let too_long: Vec<String> = (0..256_usize)
            .map(|n| {
                format!(
                    "history://{n:0>width$}",
                    width = if n == 0 { 1015 } else { 1014 }
                )
            })
            .collect();
        assert_eq!(
            too_long.iter().map(String::len).sum::<usize>(),
            RESOURCE_BYTES_ON_A_SUBSCRIPTION + 1
        );

        let listens = ListenBound::new(1, 1);
        let (server, router) = router_under(&listens, false);
        for uris in [too_many, too_long] {
            let bytes: usize = uris.iter().map(String::len).sum();
            let named = format!("names {} in {bytes}", uris.len());
            let body = request_body(
                LISTEN_METHOD,
                serde_json::json!({ "notifications": {
                    "toolsListChanged": true,
                    "resourceSubscriptions": uris,
                } }),
            );

            let mut stream =
                opened(router.clone().oneshot(modern_post(&body)).await.unwrap()).await;
            let mut rest = String::new();
            while let Some(frame) = tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .expect("the stream of a refused listen ends")
            {
                rest.push_str(&String::from_utf8_lossy(&frame.expect("body error")));
            }
            assert!(rest.contains("-32602"), "{rest}");
            assert!(rest.contains(&named), "{named}: {rest}");
            drop(stream);

            eventually("a refused listen holds no place", || listens.held() == 0).await;
            assert_eq!(server.live_subscription_count(), 0);
        }
    }

    /// A request that takes a place and is no subscription after all gives
    /// it back: one the SDK refuses, for its envelope or because its header
    /// names a method its body does not.
    #[tokio::test]
    async fn a_listen_the_sdk_refuses_gives_its_place_back() {
        use tower::ServiceExt;

        let listens = ListenBound::new(1, 1);
        let (server, router) = router_under(&listens, false);

        let without_envelope = r#"{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true}}}"#;
        let mut named_as_a_listen = modern_post(&request_body("tools/list", serde_json::json!({})));
        named_as_a_listen
            .headers_mut()
            .insert(MCP_METHOD_HEADER, LISTEN_METHOD.parse().unwrap());
        for request in [modern_post(without_envelope), named_as_a_listen] {
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            drop(response);
            eventually("a request the SDK refused holds no place", || {
                listens.held() == 0
            })
            .await;
            assert_eq!(server.live_subscription_count(), 0);
        }

        let _open = opened(
            router
                .clone()
                .oneshot(listen_request(1, None))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(listens.held(), 1);
    }

    /// The premise of a bound keyed on the header: the SDK serves a
    /// subscription to no request whose one `Mcp-Method` header is not
    /// `subscriptions/listen`. Asserted here so that an upgrade of the SDK
    /// cannot lose it silently: a listen that reached the handler without
    /// the header would be a subscription nobody counted.
    #[tokio::test]
    async fn the_sdk_opens_no_subscription_that_its_header_does_not_name() {
        use tower::ServiceExt;

        use crate::mcp::request_meta::keys;

        const OLDER: &str = "2025-11-25";
        const VERSION_HEADER: &str = "mcp-protocol-version";

        let listens = ListenBound::new(4, 4);
        let (server, router) = router_under(&listens, false);
        // A listen without the header that names its method, of the
        // revision `declared` in its header and in its envelope alike: the
        // SDK refuses a request whose two declarations differ before it
        // looks at anything else, which would prove nothing here.
        let unnamed = |declared: Option<&str>, with_envelope: bool| {
            let mut body: Value = serde_json::from_str(&request_body(
                LISTEN_METHOD,
                serde_json::json!({ "notifications": { "toolsListChanged": true } }),
            ))
            .unwrap();
            let params = body["params"].as_object_mut().unwrap();
            if with_envelope {
                let envelope = params["_meta"].as_object_mut().unwrap();
                match declared {
                    Some(revision) => {
                        envelope.insert(keys::PROTOCOL_VERSION.into(), revision.into())
                    }
                    None => envelope.remove(keys::PROTOCOL_VERSION),
                };
            } else {
                params.remove("_meta");
            }
            let mut request = modern_post(&body.to_string());
            request.headers_mut().remove(MCP_METHOD_HEADER);
            match declared {
                Some(revision) => request
                    .headers_mut()
                    .insert(VERSION_HEADER, revision.parse().unwrap()),
                None => request.headers_mut().remove(VERSION_HEADER),
            };
            request
        };
        let mut named_otherwise = listen_request(1, None);
        named_otherwise
            .headers_mut()
            .insert(MCP_METHOD_HEADER, "tools/list".parse().unwrap());

        for (what, request) in [
            ("a header that names another method", named_otherwise),
            ("no header", unnamed(Some(PROTOCOL_VERSION), true)),
            ("no header, an older revision", unnamed(Some(OLDER), true)),
            (
                "no header, an older revision and no envelope",
                unnamed(Some(OLDER), false),
            ),
            ("no header, no revision", unnamed(None, true)),
            (
                "no header, no revision and no envelope",
                unnamed(None, false),
            ),
        ] {
            let response = router.clone().oneshot(request).await.unwrap();
            let (status, kind) = (response.status(), content_type(&response));
            assert!(!kind.starts_with("text/event-stream"), "{what}: {kind}");
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body = String::from_utf8_lossy(&bytes);
            assert!(
                status.is_client_error() || body.contains(r#""error""#),
                "{what}: {status} {body}"
            );
            assert!(!body.contains("acknowledged"), "{what}: {body}");
            assert_eq!(server.live_subscription_count(), 0, "{what}");
            assert_eq!(listens.held(), 0, "{what}");
        }
    }

    /// The bound of the real server is the documented one: the router the
    /// server is built with refuses the listen after its 128th.
    #[tokio::test]
    async fn the_router_of_the_server_holds_the_documented_bound() {
        use tower::ServiceExt;

        use super::super::listen_bound::SUBSCRIPTIONS_ON_HTTP;

        let (server, router) = test_server_and_router();
        let mut held = Vec::new();
        for id in 0..SUBSCRIPTIONS_ON_HTTP {
            let id = u64::try_from(id).unwrap();
            let response = router
                .clone()
                .oneshot(listen_request(id, None))
                .await
                .unwrap();
            held.push(opened(response).await);
        }
        assert_eq!(server.live_subscription_count(), SUBSCRIPTIONS_ON_HTTP);

        let answer = refused(
            router
                .clone()
                .oneshot(listen_request(999, None))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            answer["error"]["message"],
            Refusal::Transport { limit: 128 }.to_string().as_str(),
            "{answer}"
        );
    }

    /// Who a request comes from is settled before its place is: a listen
    /// without a token, or with one that is no token, is `401` whether the
    /// bound has room or not. It takes no place, and is told nothing of the
    /// bound.
    #[tokio::test]
    async fn a_listen_nobody_vouches_for_is_401_before_the_bound_is_looked_at() {
        use super::super::oauth::test_tokens;
        use tower::ServiceExt;

        let listens = ListenBound::new(1, 1);
        let (server, router) = router_under(&listens, true);
        let unvouched = async |token: Option<&str>| {
            let response = router
                .clone()
                .oneshot(listen_request(7, token))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert!(response.headers().contains_key("www-authenticate"));
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body = String::from_utf8_lossy(&bytes).into_owned();
            assert!(!body.contains("subscriptions"), "{body}");
        };

        unvouched(None).await;
        unvouched(Some("not-a-token")).await;
        assert_eq!((listens.held(), server.live_subscription_count()), (0, 0));

        let _only = opened(
            router
                .clone()
                .oneshot(listen_request(1, Some(&test_tokens::token_of("alice"))))
                .await
                .unwrap(),
        )
        .await;
        unvouched(None).await;
        unvouched(Some("not-a-token")).await;
        assert_eq!((listens.held(), server.live_subscription_count()), (1, 1));
    }

    /// A server that stops ends the subscriptions it holds, and each gives
    /// its place back: nothing is left counted for a client that stayed.
    #[tokio::test]
    async fn a_server_that_stops_ends_its_subscriptions_and_takes_their_places_back() {
        use tokio_stream::StreamExt as _;
        use tower::ServiceExt;

        let listens = ListenBound::new(2, 2);
        let (server, _unbounded) = test_server_and_router();
        let stopping = CancellationToken::new();
        let router = build_router_inner(
            Arc::clone(&server),
            HttpTransportConfig::default(),
            None,
            stopping.clone(),
            listens.clone(),
        );
        let first = opened(
            router
                .clone()
                .oneshot(listen_request(1, None))
                .await
                .unwrap(),
        )
        .await;
        let second = opened(
            router
                .clone()
                .oneshot(listen_request(2, None))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!((listens.held(), server.live_subscription_count()), (2, 2));

        stopping.cancel();
        for mut stream in [first, second] {
            let ended = tokio::time::timeout(Duration::from_secs(10), async {
                while let Some(frame) = stream.next().await {
                    if frame.is_err() {
                        break;
                    }
                }
            })
            .await;
            assert!(ended.is_ok(), "a stream outlives the server that held it");
            // A response that has ended is let go of, as the HTTP server
            // lets go of it: the place is held by what the stream holds.
        }
        eventually("a stopped server holds no place", || listens.held() == 0).await;
        assert_eq!(server.live_subscription_count(), 0);
    }

    /// Only a listen is counted, and only a listen is refused: with no
    /// place at all, every other request is served, and so is a request
    /// that is not a POST.
    #[tokio::test]
    async fn nothing_but_a_listen_is_counted_or_refused() {
        use tower::ServiceExt;

        let listens = ListenBound::new(0, 0);
        let (_server, router) = router_under(&listens, false);

        for method in ["server/discover", "tools/list"] {
            let response = router
                .clone()
                .oneshot(modern_post(&request_body(method, serde_json::json!({}))))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{method}");
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let answer: Value = serde_json::from_slice(&bytes).unwrap();
            assert!(answer.get("result").is_some(), "{method}: {answer}");
        }

        let mut not_a_post = listen_request(1, None);
        *not_a_post.method_mut() = axum::http::Method::GET;
        let response = router.clone().oneshot(not_a_post).await.unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

        refused(
            router
                .clone()
                .oneshot(listen_request(1, None))
                .await
                .unwrap(),
        )
        .await;
    }

    /// Past the bound, nothing that names a listen reaches the SDK,
    /// whatever its body is and however many headers name its method. The
    /// refusal names the request when the body gives an id, and no request
    /// otherwise.
    #[tokio::test]
    async fn past_the_bound_nothing_that_names_a_listen_reaches_the_sdk() {
        use tower::ServiceExt;

        let listens = ListenBound::new(0, 0);
        let (server, router) = router_under(&listens, false);
        let named = |body: &str| {
            let mut request = modern_post(body);
            request
                .headers_mut()
                .insert(MCP_METHOD_HEADER, LISTEN_METHOD.parse().unwrap());
            request
        };

        for (what, body) in [
            ("a body that is not JSON", "not json".to_owned()),
            (
                "an id that is not one",
                r#"{"jsonrpc":"2.0","id":1.5,"method":"subscriptions/listen"}"#.to_owned(),
            ),
            (
                "no id",
                r#"{"jsonrpc":"2.0","method":"subscriptions/listen"}"#.to_owned(),
            ),
            (
                "another method in the body",
                r#"{"jsonrpc":"2.0","method":"tools/list"}"#.to_owned(),
            ),
            ("an array, which is no request", "[7]".to_owned()),
            (
                "an id in an array",
                r#"[{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen"}]"#.to_owned(),
            ),
        ] {
            let answer = refused(router.clone().oneshot(named(&body)).await.unwrap()).await;
            assert!(answer.get("id").is_none(), "{what}: {answer}");
        }

        let text = refused(
            router
                .clone()
                .oneshot(named(
                    r#"{"jsonrpc":"2.0","id":"seven","method":"subscriptions/listen"}"#,
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(text["id"], "seven", "{text}");

        // Two headers, of which one names a listen: the SDK would refuse
        // the request for having two, and the bound does not wait for it.
        let mut twice = listen_request(9, None);
        twice
            .headers_mut()
            .insert(MCP_METHOD_HEADER, "tools/list".parse().unwrap());
        twice
            .headers_mut()
            .append(MCP_METHOD_HEADER, LISTEN_METHOD.parse().unwrap());
        let answer = refused(router.clone().oneshot(twice).await.unwrap()).await;
        assert_eq!(answer["id"], 9, "{answer}");

        assert_eq!((listens.held(), server.live_subscription_count()), (0, 0));
    }

    /// With OAuth a caller is the subject of its token, and each caller
    /// has its own bound: the caller at its bound is told so, another
    /// caller is served, and the place a caller gives back is its own to
    /// take again.
    #[tokio::test]
    async fn each_caller_is_bound_on_its_own() {
        use super::super::oauth::test_tokens;
        use tower::ServiceExt;

        let listens = ListenBound::new(8, 2);
        let (_server, router) = router_under(&listens, true);
        let listen = async |id: u64, subject: &str| {
            router
                .clone()
                .oneshot(listen_request(id, Some(&test_tokens::token_of(subject))))
                .await
                .unwrap()
        };

        let first = opened(listen(1, "alice").await).await;
        let second = opened(listen(2, "alice").await).await;
        let answer = refused(listen(3, "alice").await).await;
        assert_eq!(
            answer["error"]["message"],
            Refusal::Caller { limit: 2 }.to_string().as_str(),
            "{answer}"
        );
        let of_bob = opened(listen(4, "bob").await).await;
        assert_eq!((listens.held(), listens.callers()), (3, 2));

        drop(first);
        eventually("alice has a place again", || listens.held() == 2).await;
        let third = opened(listen(5, "alice").await).await;
        refused(listen(6, "alice").await).await;

        drop((second, third, of_bob));
        eventually("every place comes back", || listens.held() == 0).await;
        assert_eq!(listens.callers(), 0);
    }

    /// The bound of the transport holds whatever the callers: callers
    /// under their own bound are refused once it is reached, and told that
    /// it is the server's.
    #[tokio::test]
    async fn the_bound_of_the_transport_holds_whatever_the_callers() {
        use super::super::oauth::test_tokens;
        use tower::ServiceExt;

        let listens = ListenBound::new(3, 2);
        let (_server, router) = router_under(&listens, true);
        let listen = async |id: u64, subject: &str| {
            router
                .clone()
                .oneshot(listen_request(id, Some(&test_tokens::token_of(subject))))
                .await
                .unwrap()
        };

        let _held = [
            opened(listen(1, "alice").await).await,
            opened(listen(2, "alice").await).await,
            opened(listen(3, "bob").await).await,
        ];
        let answer = refused(listen(4, "carol").await).await;
        assert_eq!(
            answer["error"]["message"],
            Refusal::Transport { limit: 3 }.to_string().as_str(),
            "{answer}"
        );
    }

    /// A caller nobody names has no bound of its own: without OAuth, and
    /// with a token whose subject is empty, the bound of the transport is
    /// the only one.
    #[tokio::test]
    async fn a_caller_nobody_names_is_bound_by_the_transport_alone() {
        use super::super::oauth::test_tokens;
        use tower::ServiceExt;

        for oauth in [false, true] {
            let listens = ListenBound::new(3, 1);
            let (_server, router) = router_under(&listens, oauth);
            let token = oauth.then(|| test_tokens::token_of(""));
            let listen = async |id: u64| {
                router
                    .clone()
                    .oneshot(listen_request(id, token.as_deref()))
                    .await
                    .unwrap()
            };

            let _held = [
                opened(listen(1).await).await,
                opened(listen(2).await).await,
                opened(listen(3).await).await,
            ];
            let answer = refused(listen(4).await).await;
            assert_eq!(
                answer["error"]["message"],
                Refusal::Transport { limit: 3 }.to_string().as_str(),
                "oauth {oauth}: {answer}"
            );
            assert_eq!((listens.held(), listens.callers()), (3, 0));
        }
    }

    // ============== Server Validation: the three required headers ==============

    /// A Legacy client opens with `initialize` and sends none of the headers
    /// of 2026-07-28. It is answered like any `initialize`: `404`, `-32601`,
    /// and the revision to use.
    ///
    /// Before the SDK served this endpoint, header validation ran first and
    /// this request was `400` with `-32020`. The filter that answers
    /// `initialize` (`refuse_initialize`) reads the method only: the method
    /// does not exist on this server whatever the request says about itself,
    /// and *"If the server does not implement the requested RPC method, it
    /// **MUST** respond with `404 Not Found`"* needs no header to apply. The
    /// answer is also the more useful one to a Legacy client, which has no
    /// way to fall forward: it names the revision, where `-32020` named a
    /// header the client has never heard of.
    #[tokio::test]
    async fn test_legacy_initialize_over_http_is_404_whatever_its_headers() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    // A Legacy client sends this, and nothing else.
                    .header("mcp-protocol-version", "2025-11-25")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"legacy","version":"1"}}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["code"], serde_json::json!(-32601), "{json}");
        assert_eq!(json["id"], serde_json::json!(1), "{json}");
        assert_eq!(
            json["error"]["data"]["supported"],
            serde_json::json!([PROTOCOL_VERSION]),
            "{json}"
        );
        assert_eq!(
            json["error"]["data"]["requested"],
            serde_json::json!("2025-11-25"),
            "{json}"
        );
    }

    /// The other `initialize`: one whose headers ARE the modern ones, so
    /// header validation has nothing to refuse and the request reaches
    /// dispatch. `initialize` does not exist in 2026-07-28, and Streamable
    /// HTTP leaves no choice for a method the server does not implement:
    /// `404 Not Found` and `-32601`.
    ///
    /// In 8.0.0 and earlier this answered `200` and `-32022`, i.e. as a server that
    /// implements `initialize` and merely dislikes the version. The official
    /// conformance suite fails that
    /// (`sep-2575-http-server-method-not-found-404-initialize`).
    ///
    /// The revision is still named, in the message and in `data.supported`:
    /// that half is what a Legacy client can show its user.
    #[tokio::test]
    async fn test_initialize_with_modern_headers_is_404_and_names_the_revision() {
        use tower::ServiceExt;

        let bodies = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"legacy","version":"1.0.0"}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
        ];
        for body in bodies {
            let response = build_test_router()
                .oneshot(modern_post(body))
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{body}");
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["error"]["code"], serde_json::json!(-32601), "{json}");
            assert_eq!(
                json["error"]["data"]["supported"],
                serde_json::json!(["2026-07-28"]),
                "{json}"
            );
            assert!(
                json["error"]["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("2026-07-28") && m.contains("server/discover")),
                "{json}"
            );
        }
    }

    /// `server/discover` without its envelope is malformed like any other
    /// request: `400 Bad Request` and `-32602`, for each of the three ways to
    /// omit it. The headers are the modern ones, so the refusal is the
    /// envelope's and not header validation's.
    ///
    /// In 8.0.0 and earlier a bare discover was answered `200` with a result. The
    /// official conformance suite checks these three shapes on this very
    /// method (`sep-2575-request-meta-invalid-*`,
    /// `sep-2575-http-server-meta-invalid-400`).
    #[tokio::test]
    async fn test_discover_without_its_envelope_is_400_and_32602() {
        use tower::ServiceExt;

        let bodies = [
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"server/discover"}"#,
                "protocolVersion",
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{}}}}"#,
                "protocolVersion",
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#,
                "clientCapabilities",
            ),
        ];
        for (body, missing) in bodies {
            let response = build_test_router()
                .oneshot(modern_post(body))
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["error"]["code"], serde_json::json!(-32602), "{json}");
            assert_eq!(json["id"], serde_json::json!(1), "{json}");
            assert!(
                json["error"]["message"]
                    .as_str()
                    .is_some_and(|m| m.contains(missing)),
                "the refusal names the missing key `{missing}`: {json}"
            );
        }
    }

    /// A missing `Mcp-Method` on an otherwise well-formed Modern request.
    ///
    /// Separate from the `initialize` test above even though both refuse for
    /// the same reason: that one is a Legacy client and could pass for the
    /// wrong reason if the server refused `initialize` by name rather than by
    /// header. This one uses a method the server serves happily.
    #[tokio::test]
    async fn test_post_without_mcp_method_header_is_400_and_32020() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-protocol-version", "2026-07-28")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["code"], serde_json::json!(-32020));
    }

    /// A PRESENT but CONTRADICTING `Mcp-Method`.
    ///
    /// The other half of the code's definition, and the half the spec's
    /// opening sentence is actually about: *"reject requests where the values
    /// specified in the headers do not match the corresponding values in the
    /// request body"*. Absence and mismatch are different failures behind one
    /// code, so each needs its own test — a gate that only checked presence
    /// would pass the test above and let a gateway route on a header that
    /// lies about the body, which is the attack the header exists to prevent.
    #[tokio::test]
    async fn test_post_with_a_lying_mcp_method_header_is_400_and_32020() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-protocol-version", "2026-07-28")
                    // Says `tools/list`; the body says `tools/call`.
                    .header("mcp-method", "tools/list")
                    .header("mcp-name", "ssh_exec")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ssh_exec","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["code"], serde_json::json!(-32020));
    }

    /// `Mcp-Name` is required for exactly six methods, and `tools/call` is
    /// one of them. Its absence is a validation failure even when
    /// `Mcp-Method` is present and correct.
    #[tokio::test]
    async fn test_tools_call_without_mcp_name_header_is_400_and_32020() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-protocol-version", "2026-07-28")
                    .header("mcp-method", "tools/call")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ssh_status","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["code"], serde_json::json!(-32020));
    }

    /// The `tasks/*` methods are three of the six: `Mcp-Name` mirrors
    /// `params.taskId`, and a request without it is refused before any
    /// handler is asked about the task.
    #[tokio::test]
    async fn a_task_request_without_its_mcp_name_header_is_400_and_32020() {
        use tower::ServiceExt;

        for method in ["tasks/get", "tasks/update", "tasks/cancel"] {
            let body = request_body(method, serde_json::json!({ "taskId": "no-such-task" }));
            let mut request = modern_post(&body);
            assert!(request.headers_mut().remove("mcp-name").is_some());
            let response = build_test_router().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{method}");
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["error"]["code"], -32020, "{method}: {json}");

            // The control: with the header, the request reaches the handler,
            // which has no such task.
            let response = build_test_router()
                .oneshot(modern_post(&body))
                .await
                .unwrap();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["error"]["code"], -32602, "{method}: {json}");
        }
    }

    /// `Mcp-Name` is NOT required for a method outside the table of six, and
    /// this is the boundary rather than a formality.
    ///
    /// The table says which methods REQUIRE the header, not which may carry
    /// it. A gate that demanded `Mcp-Name` everywhere would refuse every
    /// `tools/list` in existence while passing all four tests above.
    #[tokio::test]
    async fn test_a_method_outside_the_table_needs_no_mcp_name() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(modern_post(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    /// RFC 9728 is a MUST for an MCP server: "MCP servers MUST implement OAuth
    /// 2.0 Protected Resource Metadata (RFC9728). MCP clients MUST use OAuth
    /// 2.0 Protected Resource Metadata for authorization server discovery."
    /// The route did not exist at all.
    ///
    /// Served even with OAuth disabled: a client probing an unprotected server
    /// learns more from an empty `authorization_servers` list than from a 404
    /// it cannot distinguish from a wrong URL.
    #[tokio::test]
    async fn the_protected_resource_metadata_endpoint_exists() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/.well-known/oauth-protected-resource")
                    .header("origin", "http://localhost:5173")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert!(
            json["resource"].is_string(),
            "`resource` is the one REQUIRED field: {json}"
        );
        // snake_case, not camelCase: RFC 9728 field names are snake_case like
        // every other OAuth metadata document, and unlike the MCP wire types in
        // this crate. Getting it wrong makes the document unreadable to an
        // RFC-9728 client while still looking plausible in a test.
        assert_eq!(
            json["bearer_methods_supported"],
            serde_json::json!(["header"])
        );
    }

    // ============== Mcp-Name Base64 sentinel ==============

    // ============== `Mcp-Name` and its base64 sentinel ==============
    //
    // A header value is ASCII, so the revision wraps a name or a URI that is
    // not as `=?base64?…?=`. The SDK decodes and compares it; these two
    // tests observe that through the router.

    /// `file:///srv/données.txt`, sent encoded, matches the body's URI: the
    /// request is not a header mismatch, and reaches the resource reader.
    #[tokio::test]
    async fn an_encoded_mcp_name_matches_a_non_ascii_body_uri() {
        use tower::ServiceExt;

        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/read",
            "params": {
                "uri": "file:///srv/données.txt",
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
            },
        });
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "localhost")
            .header("origin", "http://localhost:5173")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", PROTOCOL_VERSION)
            .header("mcp-method", "resources/read")
            .header("mcp-name", "=?base64?ZmlsZTovLy9zcnYvZG9ubsOpZXMudHh0?=")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();

        let response = build_test_router().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_ne!(json["error"]["code"], -32020, "{status}: {json}");
        assert_eq!(
            json["error"]["data"]["uri"], "file:///srv/données.txt",
            "the request must have reached the resource reader: {status}: {json}"
        );
    }

    /// An encoded name that decodes to another tool than the body calls is a
    /// mismatch like any other: `400`, `-32020`.
    #[tokio::test]
    async fn an_encoded_mcp_name_that_decodes_to_a_different_value_is_a_mismatch() {
        use tower::ServiceExt;

        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "ssh_reboot",
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
            },
        });
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "localhost")
            .header("origin", "http://localhost:5173")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", PROTOCOL_VERSION)
            .header("mcp-method", "tools/call")
            // `ssh_exec`, encoded.
            .header("mcp-name", "=?base64?c3NoX2V4ZWM=?=")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();

        let response = build_test_router().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["error"]["code"], -32020, "{json}");
    }

    /// A request without `clientCapabilities` is malformed: `-32602`, and
    /// over HTTP the status `400`. The BODY is asserted too: a bare `400`
    /// with a string a JSON-RPC client cannot parse leaves it with nothing
    /// to act on.
    #[tokio::test]
    async fn test_post_without_client_capabilities_is_400_with_a_jsonrpc_body() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(modern_post(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body)
            .expect("the 400 must carry a parseable JSON-RPC body, not a bare string");
        assert_eq!(json["error"]["code"], serde_json::json!(-32602));
        assert_eq!(
            json["id"],
            serde_json::json!(1),
            "the refusal must be addressed to the request it refuses"
        );
    }

    /// THE POSITIVE TWIN. The same request with an empty `{}` envelope is
    /// served at 200. Without it, "capability-less POSTs get 400" is equally
    /// satisfied by a transport that 400s everything.
    #[tokio::test]
    async fn test_post_with_empty_client_capabilities_is_200() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                modern_post(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    // ============== Notification suppression (G-18) ==============
    //
    // JSON-RPC 2.0 §4.1/§5: a Notification is a Request with no `id`, and
    // "the receiver must not send a response to a notification". This path
    // once built and returned a full response regardless: what makes a
    // message a notification is the absence of `id`, not its method name.
    //
    // Status code: the Streamable HTTP transport spec MUST-requires 202
    // Accepted with no body when the POST body is solely a notification (or a
    // response).
    //
    // A `///` block stood above this one until 3.0.0, describing a batch test
    // that had already been deleted. Having nothing left to document, it
    // re-attached itself to the FIRST TEST BELOW, which is about something
    // else entirely — the same failure as the orphaned `#[cfg]` and the
    // orphaned `SessionCapabilities` doc comment. Removing an item is never
    // one edit.

    #[tokio::test]
    async fn test_post_single_notification_gets_no_response_body() {
        use tower::ServiceExt;

        // "ping" is an ordinary request method with no "notifications/"
        // prefix — omitting `id` is what makes this a notification, not the
        // method name. Proves the gate is id-based, not prefix-based.
        let response = build_test_router()
            .oneshot(modern_post(r#"{"jsonrpc":"2.0","method":"ping"}"#))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(
            body.is_empty(),
            "a notification must get no JSON-RPC response body, got: {body:?}"
        );
    }

    #[tokio::test]
    async fn test_post_request_named_like_notification_still_answered() {
        use tower::ServiceExt;

        // Method name suggests a notification, but `id` is present — this
        // IS a request per JSON-RPC 2.0 and MUST still be answered. Proves
        // the gate does not special-case by method name in either direction.
        let response = build_test_router()
            .oneshot(
                modern_post(r#"{"jsonrpc":"2.0","id":7,"method":"notifications/initialized","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#),
            )
            .await
            .unwrap();

        // The SUBJECT is that it was answered at all rather than swallowed as
        // a notification, so that is what is asserted: not `202`, and a body
        // carrying the id.
        //
        // The status is `404` rather than `200` because `notifications/
        // initialized` is one of the methods 3.0.0 removed, so this reaches
        // the `-32601` path — a separate MUST, pinned separately by
        // `an_unimplemented_method_is_404_with_method_not_found`. Asserting
        // `OK` here made this test fail for a reason having nothing to do with
        // the id gate it exists to guard.
        assert_ne!(
            response.status(),
            StatusCode::ACCEPTED,
            "a message with an `id` is a request and must be answered"
        );
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["id"], serde_json::json!(7), "status was {status}");
    }

    /// "If the server does not implement the requested RPC method, it MUST
    /// respond with `404 Not Found` and a JSON-RPC error with code `-32601`
    /// (`Method not found`)."
    ///
    /// The body was already correct and the status was `200`. The two are a
    /// pair, and the spec says so in the same paragraph: "The JSON-RPC error
    /// body distinguishes this case from a `404` returned by a legacy HTTP+SSE
    /// server that does not host the modern MCP endpoint." `404` says "not
    /// here"; the body says "this IS the endpoint, that method is not".
    ///
    /// `200` broke the client half of that: a dual-era client falls back to
    /// `initialize` on `400`/`404`/`405` unless the body is a recognised
    /// modern error, and `200` is not a status it inspects at all.
    #[tokio::test]
    async fn an_unimplemented_method_is_404_with_method_not_found() {
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(modern_post(
                r#"{"jsonrpc":"2.0","id":3,"method":"nope/definitely_not_a_method","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["error"]["code"],
            serde_json::json!(-32601),
            "the 404 must carry the JSON-RPC body that distinguishes it from a \
             legacy server's 404: {json}"
        );
        assert_eq!(json["id"], serde_json::json!(3), "{json}");
    }

    /// The counterweight, and without it the test above is a licence to answer
    /// `404` for everything.
    ///
    /// Only `-32601` is remapped. Every other JSON-RPC error comes from a
    /// method this server DOES implement, and remapping those would tell a
    /// client the endpoint is missing whenever a tool rejected its arguments —
    /// which is exactly the fallback-to-`initialize` trigger this change
    /// exists to get right.
    #[tokio::test]
    async fn an_implemented_method_that_errors_is_still_200() {
        use tower::ServiceExt;

        // A real method, given arguments it must refuse: `-32602`, not
        // `-32601`.
        let response = build_test_router()
            .oneshot(modern_post(
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"definitely_not_a_tool","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            ))
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a fault inside an implemented method is not a missing endpoint"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_ne!(
            json["error"]["code"],
            serde_json::json!(-32601),
            "this test only means something while the error is NOT method-not-found: {json}"
        );
    }

    /// JSON-RPC batching was removed in revision 2025-06-18 ("Remove support
    /// for JSON-RPC batching", Major changes #1) and 2026-07-28 does not
    /// bring it back: `JSONRPCMessage` is `JSONRPCRequest | JSONRPCNotification
    /// | JSONRPCResponse`. Streamable HTTP states it directly: *"The body of
    /// the HTTP POST **MUST** be a single JSON-RPC _request_ or
    /// _notification_."*
    ///
    /// The spec enumerates no server-side procedure for an array body. The
    /// SDK refuses whatever is not one JSON-RPC message with `415` and a
    /// plain-text reason; what matters, and is asserted, is that neither
    /// member of the array is run.
    #[tokio::test]
    async fn test_post_refuses_a_json_array_body() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("origin", "http://localhost:5173")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-protocol-version", "2026-07-28")
                    .body(Body::from(r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("\"result\""),
            "no member of the array may be answered: {text}"
        );
    }

    // ========================================================================
    // Vuln 1 (audit 2026-05-09) — loopback default + refuse anonymous public bind
    // ========================================================================

    #[test]
    fn default_bind_is_loopback() {
        let cfg = HttpTransportConfig::default();
        assert_eq!(cfg.bind, "127.0.0.1:3000");
    }

    #[tokio::test]
    async fn serve_refuses_public_bind_without_oauth() {
        let cfg = HttpTransportConfig {
            bind: "0.0.0.0:0".to_string(),
            ..Default::default()
        };
        let mut cfg_main = crate::config::Config::default();
        // Config::default() audits to the REAL path
        // (~/.local/share/bridge-mcp/audit.log).
        cfg_main.audit.enabled = false;
        let (server, _audit_task) = crate::mcp::McpServer::new(cfg_main);
        let server = std::sync::Arc::new(server);
        // A refused bind returns at once. Were it served, the wait ends and
        // the listener closes with the future.
        let r = tokio::time::timeout(Duration::from_secs(5), serve(server, cfg, None))
            .await
            .expect("a refused bind is not served");
        assert!(r.is_err(), "must refuse 0.0.0.0 bind without OAuth");
        let msg = format!("{}", r.err().unwrap());
        assert!(msg.contains("loopback") || msg.contains("OAuth") || msg.contains("oauth"));
    }

    #[tokio::test]
    async fn serve_allows_loopback_bind_without_oauth() {
        let cfg = HttpTransportConfig {
            bind: "127.0.0.1:0".to_string(), // port 0 = OS picks
            ..Default::default()
        };
        // Spawn the server in a task and immediately drop after a tick — the
        // initial bind succeeded if no error was reported synchronously.
        let mut cfg_main = crate::config::Config::default();
        // Config::default() audits to the REAL path
        // (~/.local/share/bridge-mcp/audit.log).
        cfg_main.audit.enabled = false;
        let (server, _audit_task) = crate::mcp::McpServer::new(cfg_main);
        let server = std::sync::Arc::new(server);
        let handle = tokio::spawn(async move { serve(server, cfg, None).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        handle.abort();
        // If serve returned an Err synchronously the abort wouldn't have helped — and
        // the test would have observed it via JoinHandle. We just confirm we did not
        // get an immediate refuse_unsafe_bind error.
    }

    /// Without OAuth and without the override, a bind is accepted only when
    /// its host is written `127.0.0.1`, `::1` or `localhost`, and the
    /// refusal names the bind.
    #[test]
    fn a_bind_that_is_not_loopback_is_refused_without_oauth() {
        for bind in [
            "0.0.0.0:3000",
            "[::]:3000",
            "192.0.2.1:3000",
            "bridge.example.com:3000",
            "127.0.0.2:3000",
        ] {
            let cfg = HttpTransportConfig {
                bind: bind.to_string(),
                ..Default::default()
            };
            let refused = refuse_unsafe_bind(&cfg).expect_err(bind).to_string();
            assert!(refused.contains(bind), "{refused}");
        }
    }

    #[test]
    fn refuse_unsafe_bind_allows_oauth_enabled_public() {
        let mut cfg = HttpTransportConfig {
            bind: "0.0.0.0:3000".to_string(),
            ..Default::default()
        };
        cfg.oauth.enabled = true;
        assert!(refuse_unsafe_bind(&cfg).is_ok());
    }

    #[test]
    fn refuse_unsafe_bind_allows_explicit_override() {
        let cfg = HttpTransportConfig {
            bind: "0.0.0.0:3000".to_string(),
            allow_unsafe_bind: true,
            ..Default::default()
        };
        assert!(refuse_unsafe_bind(&cfg).is_ok());
    }

    #[test]
    fn refuse_unsafe_bind_allows_ipv6_loopback() {
        let cfg = HttpTransportConfig {
            bind: "[::1]:3000".to_string(),
            ..Default::default()
        };
        assert!(refuse_unsafe_bind(&cfg).is_ok());
    }

    /// With the setting off and OAuth disabled, a start is refused whatever
    /// the bind, the override included, and the refusal names the setting
    /// and the two ways out.
    #[test]
    fn a_policy_that_confirms_nothing_is_refused_without_oauth() {
        for (bind, allow_unsafe_bind) in [
            ("127.0.0.1:3000", false),
            ("[::1]:3000", false),
            ("0.0.0.0:3000", true),
        ] {
            let cfg = HttpTransportConfig {
                bind: bind.to_string(),
                allow_unsafe_bind,
                ..Default::default()
            };
            let refused = refuse_unconfirmed_destructive(&cfg, false)
                .expect_err(bind)
                .to_string();
            for named in [
                "security.require_elicitation_on_destructive",
                "http.oauth.enabled: true",
                "require_elicitation_on_destructive: true",
            ] {
                assert!(refused.contains(named), "{named}: {refused}");
            }
        }
    }

    /// A policy that asks is served, with OAuth or without, and so is a
    /// policy that asks nothing once OAuth is enabled.
    #[test]
    fn a_policy_that_confirms_or_an_authenticated_caller_is_served() {
        let mut cfg = HttpTransportConfig::default();
        assert!(refuse_unconfirmed_destructive(&cfg, true).is_ok());
        cfg.oauth.enabled = true;
        assert!(refuse_unconfirmed_destructive(&cfg, false).is_ok());
        assert!(refuse_unconfirmed_destructive(&cfg, true).is_ok());
    }

    /// `serve` reads the setting from the server and refuses before it
    /// binds, on a loopback address too: the port it is given is held
    /// here, so a refusal that came after the bind would be an
    /// `AddrInUse`, not the setting.
    #[tokio::test]
    async fn serve_refuses_a_policy_that_confirms_nothing_without_oauth() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let cfg = HttpTransportConfig {
            bind: held.local_addr().unwrap().to_string(),
            ..Default::default()
        };
        let mut cfg_main = crate::config::Config::default();
        // Config::default() audits to the REAL path
        // (~/.local/share/bridge-mcp/audit.log).
        cfg_main.audit.enabled = false;
        cfg_main.security.require_elicitation_on_destructive = false;
        let (server, _audit_task) = crate::mcp::McpServer::new(cfg_main);
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            serve(std::sync::Arc::new(server), cfg, None),
        )
        .await
        .expect("a refused start is not served");
        let refused = r.expect_err("a policy that confirms nothing").to_string();
        assert!(
            refused.contains("security.require_elicitation_on_destructive"),
            "{refused}"
        );
    }

    /// With OAuth enabled, `serve` goes past the refusal with the setting
    /// off: it fails next, on the validator, which has no key here.
    #[tokio::test]
    async fn serve_lets_a_policy_that_confirms_nothing_through_with_oauth() {
        use super::super::oauth::test_tokens;

        let cfg = HttpTransportConfig {
            bind: "127.0.0.1:0".to_string(),
            oauth: test_tokens::config(),
            ..Default::default()
        };
        let mut cfg_main = crate::config::Config::default();
        cfg_main.audit.enabled = false;
        cfg_main.security.require_elicitation_on_destructive = false;
        let (server, _audit_task) = crate::mcp::McpServer::new(cfg_main);
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            serve(std::sync::Arc::new(server), cfg, None),
        )
        .await
        .expect("a validator with no key is not served");
        let refused = r.expect_err("a validator with no key").to_string();
        assert!(refused.contains("static_keys"), "{refused}");
        assert!(
            !refused.contains("require_elicitation_on_destructive"),
            "{refused}"
        );
    }

    #[test]
    fn refuse_unsafe_bind_allows_localhost_alias() {
        let cfg = HttpTransportConfig {
            bind: "localhost:3000".to_string(),
            ..Default::default()
        };
        assert!(refuse_unsafe_bind(&cfg).is_ok());
    }

    // ====================================================================
    // T12 (audit-integrity wave) — graceful shutdown + the audit drain
    // ====================================================================

    /// How many pipelined POSTs the shutdown test issues.
    ///
    /// Five, same as the daemon twin and for the same measured reason:
    /// volume does not make this kind of test a detector (see
    /// `DRAIN_TEST_CALLS` in `tests/daemon_integration.rs`). Small enough
    /// that the whole client exchange finishes well inside
    /// [`BLOCKING_HOLD`], which is what does.
    const DRAIN_TEST_CALLS: usize = 5;

    /// How long the test holds the runtime's ONLY blocking thread.
    ///
    /// Round 0 of this test waited for every response before signalling the
    /// shutdown, and by then the audit writer had caught up on its own — so
    /// removing the drain left the test GREEN and it pinned only the
    /// graceful-shutdown half. Round 1 of the review called that out, and
    /// this is the fix: `AuditWriterTask` writes from a `spawn_blocking`, the
    /// runtime here has `max_blocking_threads(1)`, and the test takes that
    /// thread before the first POST. The writer then cannot write at all
    /// until this sleep ends, whatever the scheduler does.
    ///
    /// Measured, with the `close_audit()` + `drain_audit_writer(..)` pair
    /// removed: `0 of 5` lines, ten runs out of ten.
    const BLOCKING_HOLD: std::time::Duration = std::time::Duration::from_millis(400);

    fn audited_config(path: std::path::PathBuf) -> crate::config::Config {
        crate::config::Config {
            audit: crate::config::AuditConfig {
                enabled: true,
                path,
                // No rotation, no retention sweep: this test reads the live
                // file.
                max_size_mb: 0,
                retain_days: 0,
            },
            ..crate::config::Config::default()
        }
    }

    /// One raw HTTP/1.1 `tools/call` for `ssh_session_close` on an unknown
    /// session id — a call that audits without a network and without the
    /// confirmation gate (`mutating`, not `destructive`).
    ///
    /// Hand-rolled rather than sent with a client crate: the repository has
    /// no HTTP client in `dev-dependencies`, and adding one to reach a
    /// loopback port for one test is a poor trade.
    fn raw_post(addr: std::net::SocketAddr, i: usize, last: bool) -> String {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": {
                "name": "ssh_session_close",
                "arguments": {"session_id": format!("t12-{i}")},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        })
        .to_string();
        // `Mcp-Protocol-Version`, `Mcp-Method` and `Mcp-Name` are REQUIRED by
        // Server Validation; without them the POST is refused 400 before the
        // tool runs and nothing is audited. `Origin` satisfies `origin_guard`.
        let connection = if last { "close" } else { "keep-alive" };
        format!(
            "POST /mcp HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Content-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\n\
             Origin: http://localhost:5173\r\n\
             Mcp-Protocol-Version: 2026-07-28\r\n\
             Mcp-Method: tools/call\r\n\
             Mcp-Name: ssh_session_close\r\n\
             Connection: {connection}\r\n\
             Content-Length: {len}\r\n\
             \r\n\
             {body}",
            len = body.len()
        )
    }

    /// The HTTP transport had **no shutdown block at all**: `axum::serve`
    /// with no `with_graceful_shutdown` and no signal handler, so this
    /// function only ever ended by the process dying — taking whatever the
    /// audit writer still had queued with it. On that code this test could
    /// not even be written: there was no point at which `serve` returned.
    ///
    /// Two halves, and they are not equally decisive — say so rather than
    /// let a reader assume:
    ///
    /// 1. **`serve` RETURNS when the shutdown future resolves.** Decisive,
    ///    measured: with `.with_graceful_shutdown(shutdown)` dropped and the
    ///    future held alive, this test fails on its 20 s timeout
    ///    (`Elapsed(())`), because `serve` never comes back.
    /// 2. **When it has returned, the audit lines are on disk** — read
    ///    synchronously, no sleep and no retry loop, which is the guarantee
    ///    `tests/http_audit_trail.rs` has to poll for (up to 5 s). Decisive
    ///    too, since round 1: `0 of 5` lines with the drain removed, ten runs
    ///    of ten. What makes it decisive is [`BLOCKING_HOLD`], not the call
    ///    count — see there for what round 0 got wrong.
    ///
    /// Every response is still read before the shutdown is signalled, and
    /// that part is deliberate: signalling earlier made the test race axum's
    /// accept (measured, green alone and `0 of 200` inside the full `--lib`
    /// run, because the shutdown landed before the connection was accepted
    /// at all). With the blocking thread held, waiting costs nothing.
    #[test]
    fn http_serve_stops_on_shutdown_with_its_audit_lines_on_disk() {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            // ONE blocking thread, and the test takes it. See `BLOCKING_HOLD`.
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .expect("build the drain-test runtime")
            .block_on(http_shutdown_leaves_its_audit_lines_on_disk());
    }

    async fn http_shutdown_leaves_its_audit_lines_on_disk() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.log");

        let (server, audit_task) = crate::mcp::McpServer::new(audited_config(audit_path.clone()));
        let audit_task = audit_task.expect("audit is enabled, so a writer task must be produced");
        let server = Arc::new(server);

        let cfg = HttpTransportConfig {
            bind: "127.0.0.1:0".to_string(),
            ..Default::default()
        };

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
        let serving = tokio::spawn(serve_with_shutdown(
            server,
            cfg,
            Some(audit_task),
            async {
                let _ = stop_rx.await;
            },
            Some(bound_tx),
        ));

        let addr = bound_rx.await.expect("serve must report the bound address");

        // Take the runtime's only blocking thread BEFORE the first POST, so
        // the writer's first `spawn_blocking` queues behind this sleep.
        // Nothing else here uses the blocking pool: hyper does not for plain
        // HTTP/1, and this server has no cleanup loops on the HTTP path.
        let hold = tokio::task::spawn_blocking(|| std::thread::sleep(BLOCKING_HOLD));

        let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (mut read_half, mut write_half) = stream.into_split();

        // Drain the responses in the background: without a reader the server
        // blocks writing them, the connection never completes, and the
        // graceful shutdown waits for it — a hang that would look like a
        // drain bug.
        let answered = tokio::spawn(async move {
            let mut raw = Vec::new();
            let _ = read_half.read_to_end(&mut raw).await;
            String::from_utf8_lossy(&raw).matches("\"jsonrpc\"").count()
        });

        let mut wire = String::new();
        for i in 0..DRAIN_TEST_CALLS {
            wire.push_str(&raw_post(addr, i, i + 1 == DRAIN_TEST_CALLS));
        }
        write_half
            .write_all(wire.as_bytes())
            .await
            .expect("write the pipelined POSTs");
        write_half.flush().await.expect("flush");

        // Every response first: see the doc comment. Signalling before this
        // point made the test race axum's accept.
        let answered = tokio::time::timeout(std::time::Duration::from_secs(20), answered)
            .await
            .expect("the server must answer every POST within 20s")
            .expect("the response drain must not panic");
        assert_eq!(
            answered, DRAIN_TEST_CALLS,
            "the server must have answered every POST it audited"
        );

        // The premise, asserted instead of assumed — see `BLOCKING_HOLD`.
        // Without these two lines a slower run-up makes this test
        // tautologically green and the drain could be deleted unnoticed.
        assert!(
            !hold.is_finished(),
            "the blocking thread must still be held when the shutdown is signalled, \
             or this test proves nothing about the drain"
        );
        assert_eq!(
            std::fs::read_to_string(&audit_path)
                .unwrap_or_default()
                .lines()
                .count(),
            0,
            "the audit file must still be EMPTY here: the writer cannot have written \
             anything while its only blocking thread is held"
        );

        stop_tx
            .send(())
            .expect("the shutdown future must still be live");

        tokio::time::timeout(std::time::Duration::from_secs(20), serving)
            .await
            .expect("serve must return once the shutdown future resolves")
            .expect("the serve task must not panic")
            .expect("serve must not error");

        // Next statement after the return. No retry loop.
        let contents = std::fs::read_to_string(&audit_path).expect("the audit file must exist");
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(
            lines.len(),
            DRAIN_TEST_CALLS,
            "every served POST must have left its line on disk by the time serve() returned; \
             got {} of {}",
            lines.len(),
            DRAIN_TEST_CALLS
        );

        // Looked up by its id, not taken at index 0: nothing orders the
        // events, and the daemon-side twin of this test measured them
        // arriving out of order.
        let first = lines
            .iter()
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line)
                    .unwrap_or_else(|e| panic!("audit line must be JSONL: {e} — line was {line:?}"))
            })
            .find(|e| e["command"] == "ssh_session_close session_id=t12-0")
            .expect("the line for call 0 must be on disk");
        assert_eq!(first["tool_name"], "ssh_session_close");
        assert_eq!(first["host"], crate::security::NO_HOST);

        hold.await.expect("the blocking hold must not panic");
    }

    /// Only a JSON object whose `method` is `initialize` is refused here.
    /// An array is no message, whatever it holds in the place a derived
    /// reader would take for the method, and an object that gives `method`
    /// twice is not well formed: both are the SDK's to judge, which answers
    /// what is not one JSON-RPC message `415`.
    #[tokio::test]
    async fn a_body_that_is_not_one_object_is_not_taken_for_an_initialize() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        for body in [
            r#"["initialize"]"#,
            r#"["initialize",{"protocolVersion":"2025-11-25"}]"#,
            r#" ["initialize",{}]"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"initialize"}"#,
        ] {
            let response = build_test_router()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header("host", "localhost")
                        .header("content-type", "application/json")
                        .header("accept", "application/json, text/event-stream")
                        .header("mcp-protocol-version", "2026-07-28")
                        .body(Body::from(body))
                        .expect("a request"),
                )
                .await
                .expect("an answer");
            assert_eq!(
                response.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{body}"
            );
        }
    }

    /// The whitespace JSON allows before a value does not hide an
    /// `initialize` from its refusal: the body is an object all the same,
    /// and the SDK would answer it `200`.
    #[tokio::test]
    async fn an_initialize_behind_whitespace_is_refused_like_any_other() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        for before in [" ", "\n", "\t", "\r\n", " \n\t "] {
            let body = format!(
                r#"{before}{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-11-25"}}}}"#
            );
            let response = build_test_router()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header("host", "localhost")
                        .header("content-type", "application/json")
                        .header("accept", "application/json, text/event-stream")
                        .body(Body::from(body))
                        .expect("a request"),
                )
                .await
                .expect("an answer");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{before:?}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("a body");
            let json: Value = serde_json::from_slice(&body).expect("a JSON body");
            assert_eq!(json["error"]["code"], serde_json::json!(-32601), "{json}");
            assert_eq!(json["id"], serde_json::json!(1), "{json}");
        }
    }

    /// The refusal of an `initialize` names the id of the request as the
    /// SDK reads one: a string, an integer, or a number written with a
    /// fraction or an exponent when it is whole and below 2^53.
    #[tokio::test]
    async fn the_refusal_of_an_initialize_names_the_id_the_sdk_reads() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        for (id, named) in [
            ("7", Some(serde_json::json!(7))),
            ("7.0", Some(serde_json::json!(7))),
            (r#""first""#, Some(serde_json::json!("first"))),
            ("9223372036854775807", Some(serde_json::json!(i64::MAX))),
            // 2^53 - 1 and 2^53, each written as the float it is exactly.
            (
                "9.007199254740991e15",
                Some(serde_json::json!(9_007_199_254_740_991_i64)),
            ),
            ("9.007199254740992e15", None),
            ("1e18", None),
            ("9223372036854775808", None),
        ] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"initialize","params":{{"protocolVersion":"2025-11-25"}}}}"#
            );
            let response = build_test_router()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header("host", "localhost")
                        .header("content-type", "application/json")
                        .header("accept", "application/json, text/event-stream")
                        .body(Body::from(body))
                        .expect("a request"),
                )
                .await
                .expect("an answer");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "id {id}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("a body");
            let json: Value = serde_json::from_slice(&body).expect("a JSON body");
            assert_eq!(json.get("id"), named.as_ref(), "id {id}: {json}");
            assert_eq!(json["error"]["code"], serde_json::json!(-32601), "{json}");
        }
    }

    /// An `initialize` whose id is none the protocol has (a request id is a
    /// string or an integer) is refused like any other, and the refusal
    /// names no id: the envelope is the SDK's, which writes the id of an
    /// error only when there is one to answer. `"id": null` is not a member
    /// of an MCP error response.
    #[tokio::test]
    async fn an_initialize_without_an_id_of_the_protocol_is_refused_without_one() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let params = serde_json::json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "legacy", "version": "1" },
        });
        let mut calls = vec![serde_json::json!({
            "jsonrpc": "2.0",
            "method": "initialize",
            "params": params,
        })];
        for id in [
            serde_json::json!(null),
            serde_json::json!(1.5),
            serde_json::json!(true),
            serde_json::json!({ "n": 1 }),
            serde_json::json!([7]),
        ] {
            calls.push(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "initialize",
                "params": params,
            }));
        }

        for call in calls {
            let response = build_test_router()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header("host", "localhost")
                        .header("content-type", "application/json")
                        .header("accept", "application/json, text/event-stream")
                        .body(Body::from(call.to_string()))
                        .expect("a request"),
                )
                .await
                .expect("an answer");

            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{call}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("a body");
            let json: Value = serde_json::from_slice(&body).expect("a JSON body");
            assert_eq!(
                json,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": {
                        "code": -32601,
                        "message": "Method not found: initialize was removed in MCP 2026-07-28, the only revision this server speaks; open with server/discover",
                        "data": { "supported": ["2026-07-28"], "requested": "2025-11-25" },
                    },
                }),
                "{call}"
            );
        }
    }

    /// The refusals this transport writes itself, in front of the SDK, as
    /// whole bodies: a client must read the same members, under the same
    /// names, whatever model builds them.
    #[tokio::test]
    async fn the_refusals_written_in_front_of_the_sdk_are_these_bodies() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        async fn read(response: Response) -> (StatusCode, Option<String>, Value) {
            let status = response.status();
            let content_type = response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("a body");
            let json = serde_json::from_slice(&body).expect("a JSON body");
            (status, content_type, json)
        }

        let response = build_test_router()
            .oneshot(health_get("/health", &[]))
            .await
            .expect("an answer");
        assert_eq!(
            read(response).await,
            (
                StatusCode::FORBIDDEN,
                Some("application/json".to_owned()),
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": {
                        "code": -32600,
                        "message": "Missing Host header (anti-DNS-rebinding)",
                    },
                }),
            )
        );

        for id in [serde_json::json!(1), serde_json::json!("first")] {
            let call = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "legacy", "version": "1" },
                },
            });
            let response = build_test_router()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header("host", "localhost")
                        .header("content-type", "application/json")
                        .header("accept", "application/json, text/event-stream")
                        .body(Body::from(call.to_string()))
                        .expect("a request"),
                )
                .await
                .expect("an answer");
            assert_eq!(
                read(response).await,
                (
                    StatusCode::NOT_FOUND,
                    Some("application/json".to_owned()),
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32601,
                            "message": "Method not found: initialize was removed in MCP 2026-07-28, the only revision this server speaks; open with server/discover",
                            "data": { "supported": ["2026-07-28"], "requested": "2025-11-25" },
                        },
                    }),
                )
            );
        }
    }
}
