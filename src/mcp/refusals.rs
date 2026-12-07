//! The refusals of this server that say more than a code and a sentence.
//!
//! An error a handler answers with is the SDK's `ErrorData`. Most are a
//! JSON-RPC code and a message, and are written where they are decided
//! (`ErrorData::invalid_params`, `ErrorData::internal_error`). The three
//! built here carry what a client reads besides the message, or a code
//! JSON-RPC does not define, so that each is decided in one place.
//!
//! The SDK writes `-32021`, `-32022`, the `-32600` of a line that is JSON
//! and no message of the protocol, and the `-32601` of a method it has a
//! type for and this server does not serve. The `-32601` of a method it
//! has no type for is built in `server::sdk` (`on_custom_request`), the
//! `-32600` of a subscription over a bound in `server::sdk` and
//! `transport::http`, and the `-32600` of the `403` that refuses an
//! `Origin` or a `Host` in `transport::http`. On stdio, a line that is not
//! JSON is ignored; over HTTP, the SDK answers an unparsable or malformed
//! JSON-RPC body with `400` (`-32700` or `-32600`), and a non-JSON
//! `Content-Type` with `415`.

use rmcp::ErrorData;
use rmcp::model::ErrorCode;
use serde_json::json;

use super::protocol::{CANCELLED_ERROR_CODE, PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS};

/// `-32601` for the Legacy `initialize` handshake, which 2026-07-28
/// removed.
///
/// The code is the one every unimplemented method gets, so the HTTP
/// transport answers it `404` like the others. What sets it apart is the
/// payload: versioning says a modern-only server *"**SHOULD** name the
/// protocol versions it supports in any error it returns to an
/// `initialize` request"*, because a Legacy client cannot fall forward and
/// this may be the only diagnostic it can show. The message names the
/// revision for a human; `data.supported` carries the same list for a
/// machine, in the shape of the `-32022` refusal of an unsupported
/// revision, and `data.requested` echoes what the client asked for.
///
/// Spec: `/specification/2026-07-28/basic/versioning` and
/// `/specification/2026-07-28/basic/transports/streamable-http`.
#[must_use]
pub fn initialize_removed(requested: &str) -> ErrorData {
    ErrorData::new(
        ErrorCode::METHOD_NOT_FOUND,
        format!(
            "Method not found: initialize was removed in MCP {PROTOCOL_VERSION}, the only \
             revision this server speaks; open with server/discover"
        ),
        Some(json!({
            "supported": SUPPORTED_PROTOCOL_VERSIONS,
            "requested": requested,
        })),
    )
}

/// `-32602` for a `resources/read` refused for its URI: an unknown scheme,
/// a malformed URI, a host that is not configured, and every other reason
/// a resource handler refuses the URI it was given (a path that is too
/// long or not allowed, a parameter that does not parse).
///
/// The spec's case, the one that makes the code a MUST, is the resource
/// that does not exist: *"If the requested resource does not exist, servers
/// **MUST** return a JSON-RPC error with code `-32602` (Invalid Params)."*
/// The code is written here, not left to the SDK: its own
/// `ErrorData::resource_not_found` is `-32002`, which it rewrites to
/// `-32602` only for a peer it knows to speak this revision. What this adds
/// to the code is `data.uri`, the shape of the spec's own example, so a
/// client that sent several reads can tell which one the refusal answers.
/// The URI is echoed exactly as received: a client matches it against what
/// it sent.
///
/// Spec: `/specification/2026-07-28/server/resources`, "Error Handling".
#[must_use]
pub fn resource_refused(message: impl Into<String>, uri: &str) -> ErrorData {
    ErrorData::invalid_params(message.into(), Some(json!({ "uri": uri })))
}

/// The answer to a request its client cancelled while it was in flight.
///
/// `-32800` is neither inside the JSON-RPC implementation-defined
/// server-error range (-32000 to -32099) nor an MCP convention: MCP defines
/// no cancellation error code. The value is borrowed from the Language
/// Server Protocol, whose `RequestCancelled` is -32800, because clients that
/// speak both protocols already recognise it.
///
/// On a connection the SDK drops the answer of a request it was told is
/// cancelled, so this is read by a client only where a request ends without
/// such a notice (its HTTP exchange closes), and as the stored `error` of a
/// task that was cancelled while it ran.
#[must_use]
pub fn cancelled() -> ErrorData {
    ErrorData::new(
        ErrorCode(CANCELLED_ERROR_CODE),
        "Request cancelled by client",
        None,
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The refusal of `initialize` is an ordinary `-32601` by its code (the
    /// HTTP transport keys its `404` on that) and still names the revision
    /// to use, for a human in the message and for a machine in `data`.
    #[test]
    fn the_refusal_of_initialize_names_the_revision_to_use() {
        let error = initialize_removed("2025-11-25");

        assert_eq!(error.code.0, -32601);
        assert!(
            error.message.starts_with("Method not found: initialize"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains(PROTOCOL_VERSION),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("server/discover"),
            "{}",
            error.message
        );
        assert_eq!(
            error.data,
            Some(json!({
                "supported": SUPPORTED_PROTOCOL_VERSIONS,
                "requested": "2025-11-25",
            }))
        );
    }

    /// As for `-32022`: an empty `requested` is still a string.
    #[test]
    fn the_refusal_of_initialize_echoes_an_empty_revision_as_a_string() {
        let data = initialize_removed("").data.expect("data payload");
        assert_eq!(data["requested"], json!(""));
    }

    /// The URI goes back exactly as it came, whatever it holds: a client
    /// matches it against the one it sent.
    #[test]
    fn a_refused_resource_is_invalid_params_and_echoes_its_uri() {
        let uri = "file://h\u{f4}te/a b?x=\"1\"";
        let error = resource_refused("no such resource", uri);

        assert_eq!(error.code.0, -32602);
        assert_eq!(error.message, "no such resource");
        assert_eq!(error.data, Some(json!({ "uri": uri })));
    }

    #[test]
    fn a_cancelled_request_is_answered_with_the_code_of_lsp() {
        let error = cancelled();

        assert_eq!(error.code.0, -32800);
        assert_eq!(error.code.0, CANCELLED_ERROR_CODE);
        assert_eq!(error.message, "Request cancelled by client");
        assert_eq!(error.data, None);
        // As a task stores it, and as a client reads it.
        assert_eq!(
            serde_json::to_value(&error).expect("an error is JSON"),
            json!({ "code": -32800, "message": "Request cancelled by client" })
        );
    }
}
