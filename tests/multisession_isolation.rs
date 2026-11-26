//! Isolation of what a request declares.
//!
//! The other isolation properties of a connection are tested on the wire, in
//! `src/mcp/server/sdk.rs`: a cancellation reaches only the connection it
//! arrives on, and a response from a client answers nothing (audit
//! 2026-05-09, FIND-038 and Vuln 8).

/// Vuln 9, re-expressed for a server with no handshake.
///
/// The original leak was between SESSIONS: `initialize` wrote capability
/// flags into a per-session `SessionCapabilities`, and sharing one handle
/// across sessions would have let client A's declaration grant rights to
/// client B. 3.0.0 deleted the type — capabilities are declared per REQUEST,
/// in `_meta` — so the old test has no handle left to compare.
///
/// The guarantee did not shrink with the type, it GREW, and this asserts the
/// larger one. The unit of isolation went from the session to the request, so
/// there are now three ways a declaration could leak instead of one: into
/// another session, into the declaring session itself, and into a sibling
/// request of that same session. All three are checked. The middle one is the
/// case that did not exist before `with_request_meta`, and it is the one a
/// naive implementation (mutating the bundle in place instead of cloning it)
/// would get wrong.
#[tokio::test]
async fn a_declared_capability_does_not_leak_beyond_its_own_request() {
    use bridge_mcp::mcp::protocol::JsonRpcNotification;
    use bridge_mcp::mcp::request_meta::RequestMeta;
    use bridge_mcp::mcp::session_context::SessionContext;

    fn session() -> SessionContext {
        let (tx, _rx) = tokio::sync::mpsc::channel::<JsonRpcNotification>(8);
        SessionContext::new(bridge_mcp::domain::Principal::Stdio, tx)
    }

    let declaring = serde_json::json!({
        "_meta": {
            "io.modelcontextprotocol/clientCapabilities": {
                "elicitation": {}, "sampling": {}, "roots": {}
            }
        }
    });

    let session_a = session();
    let session_b = session();

    let request_a = session_a.with_request_meta(RequestMeta::from_params(Some(&declaring)));
    assert!(
        request_a.supports_elicitation(),
        "the declaring request must get what it declared"
    );

    // 1. Not into another session.
    assert!(
        !session_b.supports_elicitation(),
        "session B must not inherit session A's request-level declaration"
    );

    // 2. Not into its OWN session. `with_request_meta` clones; if it mutated,
    //    every later request of this session would inherit the grant.
    assert!(
        !session_a.supports_elicitation(),
        "the declaration must not persist into the session it came from"
    );
    assert!(!session_a.supports_sampling());
    assert!(!session_a.supports_roots());

    // 3. Not into a sibling request of the same session. This is the case
    //    Vuln 9 could not have had: two requests, one bundle, concurrent.
    let sibling = session_a.with_request_meta(RequestMeta::from_params(Some(
        &serde_json::json!({ "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {} } }),
    )));
    assert!(
        !sibling.supports_elicitation(),
        "a sibling request declaring `{{}}` must not inherit its neighbour's grant"
    );
    // And the original is unchanged by the sibling existing.
    assert!(request_a.supports_elicitation());
}
