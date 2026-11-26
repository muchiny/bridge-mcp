//! What one request brings to the handler that serves it.
//!
//! A [`SessionContext`] is built for each request by the SDK binding
//! (`server::sdk`), from the request itself and from the connection it
//! arrived on: who its caller is, the `_meta` envelope of the request, the
//! channel its notifications go back through, and the output limit set on
//! its connection. `handle_tools_call` hands it to `create_tool_context`.
//!
//! Nothing a request declares outlives it. Capabilities are declared per
//! REQUEST, in `_meta`, and each request gets a bundle of its own: a
//! declaration cannot reach another connection, nor a sibling request of the
//! same connection. (Until 3.0.0 a per-session `SessionCapabilities`, written
//! by the `initialize` handshake, lived here; audit 2026-05-09, Vuln 9, was
//! about one session's flags granting rights to another.)
//!
//! What a connection does share between its requests is
//! `runtime_max_output`, a setting a tool changes on purpose
//! (`ssh_config_set`).

use std::sync::Arc;

use tokio::sync::{RwLock, mpsc};

use super::protocol::JsonRpcNotification;
use super::request_meta::RequestMeta;
use crate::domain::Principal;

/// The bundle of one request. Every field is a handle, so `Clone` is cheap.
#[derive(Clone)]
pub struct SessionContext {
    /// Who the request comes from, as its transport established it. What
    /// belongs to a caller is held under it: the task this request starts,
    /// and the signed state of the input it asks its client for.
    pub principal: Principal,
    /// Where the notifications of this request go (progress, the logs it
    /// asked for, the status of a task it started): a channel of its own,
    /// forwarded to the client that made the request and to no other
    /// (FIND-034, audit 2026-05-09).
    pub notification_tx: mpsc::Sender<JsonRpcNotification>,
    /// Runtime override for `max_output_chars`, shared by the requests of
    /// one connection and read by `create_tool_context` (FIND-033).
    pub runtime_max_output: Arc<RwLock<Option<usize>>>,
    /// The `_meta` envelope of this request (MCP 2026-07-28). `None` on a
    /// bundle built without one, which declares nothing.
    ///
    /// Deliberately NOT shared: [`Self::with_request_meta`] clones the bundle
    /// and replaces only this slot, so an envelope can never reach the bundle
    /// it was derived from or a sibling derived from the same one.
    pub request_meta: Option<Arc<RequestMeta>>,
}

impl SessionContext {
    /// A bundle for a request of `principal`, with no envelope and an output
    /// limit of its own, whose notifications go to `notification_tx`.
    #[must_use]
    pub fn new(principal: Principal, notification_tx: mpsc::Sender<JsonRpcNotification>) -> Self {
        Self {
            principal,
            notification_tx,
            runtime_max_output: Arc::new(RwLock::new(None)),
            request_meta: None,
        }
    }

    /// Clone this bundle and attach ONE request's `_meta` envelope.
    ///
    /// Every other field is shared with the original; only `request_meta`
    /// diverges.
    #[must_use]
    pub fn with_request_meta(&self, meta: RequestMeta) -> Self {
        let mut scoped = self.clone();
        scoped.request_meta = Some(Arc::new(meta));
        scoped
    }

    /// Whether the client supports `elicitation/create` for THIS request.
    ///
    /// The ONLY source is the request's own `_meta` envelope. There used to
    /// be a second: `SessionCapabilities`, written by the `initialize`
    /// handshake, consulted whenever the envelope declared nothing. Both are
    /// gone — the handshake in 3.0.0, and the flags with this accessor's
    /// fallback arm.
    ///
    /// `None` — the request declared no capabilities at all — answers
    /// `false`, and the fail-closed direction is deliberate. A request
    /// without its envelope is refused before any handler runs, so on the
    /// ordinary path this arm is unreachable; it is what a bundle built
    /// without an envelope gets, and answering `true` there would hand a
    /// capability to a caller that never claimed one.
    ///
    /// An explicit `{}` is a different case and always was: it is an
    /// authoritative declaration of no capabilities, `Some(false)`, not an
    /// absence. Both now answer `false`, but through different branches, and
    /// `session_context::tests` pins each separately so a future change that
    /// collapses them has to do so on purpose.
    #[must_use]
    pub fn supports_elicitation(&self) -> bool {
        self.request_meta
            .as_ref()
            .and_then(|m| m.declares_elicitation())
            .unwrap_or(false)
    }

    /// Whether the client supports `sampling/createMessage` for THIS request.
    /// See [`Self::supports_elicitation`] for why an absent envelope is
    /// `false` rather than a fallback.
    #[must_use]
    pub fn supports_sampling(&self) -> bool {
        self.request_meta
            .as_ref()
            .and_then(|m| m.declares_sampling())
            .unwrap_or(false)
    }

    /// Whether the client supports `roots/list` for THIS request.
    /// See [`Self::supports_elicitation`] for why an absent envelope is
    /// `false` rather than a fallback.
    ///
    /// This one has a live caller that depends on the `false`: the
    /// `tools/call` gate (`check_destructive_elicitation` in `server.rs`)
    /// asks it before answering a root-scoped tool with an `input_required`
    /// for `roots/list`. A `true` for a request that declared nothing would
    /// ask a client for roots it never offered.
    #[must_use]
    pub fn supports_roots(&self) -> bool {
        self.request_meta
            .as_ref()
            .and_then(|m| m.declares_roots())
            .unwrap_or(false)
    }

    /// The client name declared in THIS request's `_meta` envelope.
    ///
    /// Modern clients never send `initialize`, so this is the only place a
    /// client name is available once the handshake is gone.
    #[must_use]
    pub fn request_client_name(&self) -> Option<&str> {
        self.request_meta.as_ref().and_then(|m| m.client_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_writer_tx() -> mpsc::Sender<JsonRpcNotification> {
        let (tx, _rx) = mpsc::channel::<JsonRpcNotification>(8);
        tx
    }

    #[tokio::test]
    async fn session_context_new_initializes_default_state() {
        let tx = dummy_writer_tx();
        let ctx = SessionContext::new(Principal::Stdio, tx);

        // All map/list state empty on construction.
        assert!(ctx.runtime_max_output.read().await.is_none());
    }

    #[tokio::test]
    async fn session_context_clone_shares_inner_state() {
        let tx = dummy_writer_tx();
        let a = SessionContext::new(Principal::Stdio, tx);
        let b = a.clone();

        // Mutating Arc-wrapped state through clone B is visible from A.
        *b.runtime_max_output.write().await = Some(4096);
        assert_eq!(*a.runtime_max_output.read().await, Some(4096));
    }

    #[test]
    fn request_meta_defaults_to_absent() {
        let ctx = SessionContext::new(Principal::Stdio, dummy_writer_tx());
        assert!(ctx.request_meta.is_none());
        assert!(ctx.request_client_name().is_none());
        // With no envelope, everything is false.
        assert!(!ctx.supports_elicitation());
        assert!(!ctx.supports_sampling());
        assert!(!ctx.supports_roots());
    }

    #[test]
    fn per_request_meta_grants_capability_without_any_handshake() {
        // This is the compatibility seam: nothing outside the request can
        // grant anything any more, yet the request's own `_meta` envelope
        // declares elicitation and that is honoured.
        let base = SessionContext::new(Principal::Stdio, dummy_writer_tx());
        assert!(!base.supports_elicitation());

        let params = serde_json::json!({
            "_meta": {
                "io.modelcontextprotocol/clientCapabilities": { "elicitation": {} },
                "io.modelcontextprotocol/clientInfo": {
                    "name": "ExampleClient",
                    "version": "1.0.0"
                }
            }
        });
        let scoped = base.with_request_meta(RequestMeta::from_params(Some(&params)));

        assert!(scoped.supports_elicitation());
        assert!(!scoped.supports_sampling());
        assert!(!scoped.supports_roots());
        assert_eq!(scoped.request_client_name(), Some("ExampleClient"));
    }

    /// INVERTS `absent_envelope_falls_back_to_handshake_flags`, which
    /// asserted that a request with no `_meta` inherited the handshake's
    /// flags. There is no handshake and no flags; an absent envelope now
    /// grants nothing.
    ///
    /// Not a formality. A request without its envelope is refused before any
    /// handler runs, but a bundle can be built without one. This is the test
    /// that says what it gets.
    #[test]
    fn an_absent_envelope_grants_nothing() {
        let base = SessionContext::new(Principal::Stdio, dummy_writer_tx());

        let params = serde_json::json!({ "name": "ssh_exec" });
        let scoped = base.with_request_meta(RequestMeta::from_params(Some(&params)));

        assert!(!scoped.supports_elicitation());
        assert!(!scoped.supports_sampling());
        assert!(!scoped.supports_roots());
    }

    /// The OTHER branch to the same answer, kept separate on purpose.
    ///
    /// An explicit `{}` is `Some(false)` — an authoritative declaration of no
    /// capabilities — while an absent envelope is `None` unwrapped to
    /// `false`. Both say no today. Pinning them separately means a future
    /// change that collapses the two, or that makes `None` permissive again,
    /// has to break a test rather than slip through under one shared
    /// assertion.
    #[test]
    fn an_explicit_empty_declaration_grants_nothing() {
        let base = SessionContext::new(Principal::Stdio, dummy_writer_tx());

        let params = serde_json::json!({
            "_meta": { "io.modelcontextprotocol/clientCapabilities": {} }
        });
        let scoped = base.with_request_meta(RequestMeta::from_params(Some(&params)));

        assert!(!scoped.supports_elicitation());
        assert!(!scoped.supports_sampling());
    }

    #[tokio::test]
    async fn with_request_meta_does_not_mutate_the_session() {
        let base = SessionContext::new(Principal::Stdio, dummy_writer_tx());
        let params = serde_json::json!({
            "_meta": {
                "io.modelcontextprotocol/clientCapabilities": { "elicitation": {} }
            }
        });
        let scoped = base.with_request_meta(RequestMeta::from_params(Some(&params)));

        // The per-request slot is NOT shared: the session and any sibling
        // request clone still see no envelope.
        assert!(scoped.request_meta.is_some());
        assert!(base.request_meta.is_none());
        assert!(!base.supports_elicitation());

        // The Arc-wrapped state IS still shared, as before.
        *scoped.runtime_max_output.write().await = Some(4096);
        assert_eq!(*base.runtime_max_output.read().await, Some(4096));
    }
}
