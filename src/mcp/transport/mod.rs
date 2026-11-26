//! MCP Transport Layer
//!
//! Abstracts the transport mechanism behind a common session-based trait.
//!
//! The [`Transport`] trait is a **listener abstraction**: each call to
//! [`Transport::accept`] returns the next client session. Implementations
//! can be:
//!
//! - **Single-session** (e.g. [`stdio::StdioTransport`]): the first
//!   `accept()` returns a `Session` bound to stdin/stdout; subsequent
//!   calls return `None`, ending the accept loop.
//! - **Multi-session** (e.g. [`unix_socket::UnixSocketTransport`]): each
//!   `accept()` returns a fresh session corresponding to one client
//!   connection on the Unix socket.
//!
//! Each [`Session`] is the two byte streams of one client connection, and
//! who that client is. The transport opens the connection, decides who may
//! open one and names them; it reads and writes no message. Framing (one JSON-RPC message per line), parsing and
//! dispatch are the official SDK's, behind
//! [`crate::mcp::server::BridgeHandler::serve_stream`].
//!
//! See [`crate::mcp::server::McpServer::serve`] for the generic accept
//! loop that consumes any `Transport` implementation.

pub mod stdio;
pub mod unix_socket;

#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "http")]
mod listen_bound;

#[cfg(feature = "http")]
pub mod oauth;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::domain::Principal;

/// Resolve once the process is asked to stop: on `SIGINT` **or** `SIGTERM`.
///
/// Both, and `SIGTERM` is the one that was missing. `bridge-mcp daemon stop`
/// sends `SIGTERM` (`crate::daemon::PidFile::stop`), and only `SIGINT` was
/// listened for, so the documented way of stopping a daemon killed it by the
/// signal's default disposition: no drain of the audit writer, no
/// `close_all` on the pools, no socket cleanup. A shutdown path that the
/// documented stop command never takes is worse than no shutdown path,
/// because it documents itself.
///
/// Used by the daemon (to cancel [`unix_socket::UnixSocketTransport`]'s
/// token) and, behind the `http` feature, as axum's graceful-shutdown
/// future. The **stdio** transport deliberately installs no handler: its
/// session ends on EOF of stdin, which is what a parent closing the pipe
/// already gives it.
///
/// If the `SIGTERM` handler cannot be registered the arm parks forever
/// instead of resolving, so a registration failure cannot be mistaken for a
/// shutdown request.
///
/// **What is NOT covered, and it is this function's own gap to declare:** no
/// test raises a signal at this process. Raising one from a test reaches every
/// other test in the same binary, and tokio's registration is process-wide,
/// so a lost race would kill the whole test binary. What IS measured is one
/// step further out — `bridge-mcp daemon start` plus `bridge-mcp daemon stop`
/// against the real binary, which reaches here through `SIGTERM` and must end
/// with the audit lines on disk and the process gone. That measurement lives
/// in the T12 report, not in the suite; `SigCgt` on `/proc/<pid>/status` is
/// what proves the handler is installed at all.
///
/// Gated on the two features that own the callers — `cli` for
/// `crate::daemon::run_daemon`, `http` for the axum graceful-shutdown future.
/// Without either, nothing calls this and `dead_code` fires on a
/// `--no-default-features` build, which no CI job covers.
#[cfg(any(feature = "cli", feature = "http"))]
pub(crate) async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    let terminate = async {
        match signal(SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "could not install a SIGTERM handler; `daemon stop` will kill \
                     this process without draining the audit writer"
                );
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        () = interrupt => tracing::info!("SIGINT received, shutting down"),
        () = terminate => tracing::info!("SIGTERM received, shutting down"),
    }
}

/// Transport abstraction for MCP JSON-RPC communication.
///
/// A transport is a **session listener**: each `accept()` call yields the
/// next client session, and `None` signals the end of the accept loop
/// (client disconnected for single-session transports, shutdown
/// requested for multi-session transports).
///
/// This trait is intentionally **not** `dyn`-compatible (async functions
/// via `async_trait` are dyn-compatible, but we keep the accept/shutdown
/// methods on the concrete type for zero-cost generics in the serve
/// loop). Callers use [`crate::mcp::server::McpServer::serve`] which is
/// generic over `T: Transport`.
#[async_trait]
pub trait Transport: Send + Sync + 'static {
    /// Accept the next client session.
    ///
    /// Returns `None` when the transport is permanently closed (EOF on
    /// stdio, or shutdown token fired on unix socket). Returns
    /// `Some(Session)` for each new client connection.
    async fn accept(&mut self) -> Option<Session>;

    /// Gracefully shut down the transport.
    ///
    /// Called after `accept()` has returned `None` to let the transport
    /// flush in-flight work, remove socket files, etc. Implementations
    /// should be idempotent.
    async fn shutdown(&self);

    /// Whether [`Transport::accept`] returned `None` because the transport
    /// was **asked to stop**, rather than because it has no further sessions
    /// to hand out.
    ///
    /// The two readings of that `None` are genuinely different, and
    /// [`crate::mcp::server::McpServer::serve`] has to tell them apart:
    ///
    /// - A **single-session** transport such as [`stdio::StdioTransport`]
    ///   yields its one session and then `None` immediately. The session is
    ///   the entire conversation and may run for hours; `serve` must wait for
    ///   it without a bound. `false`.
    /// - A **multi-session** transport such as
    ///   [`unix_socket::UnixSocketTransport`] yields `None` only when its
    ///   shutdown token fires. Every live session is then being torn down,
    ///   and `serve` must bound the wait — a client that is connected and
    ///   silent parks its session's reader for ever, which is how
    ///   `bridge-mcp daemon stop` left a daemon alive that no signal could
    ///   kill. `true`.
    ///
    /// Defaulted to `false` — the conservative reading, "wait for them" —
    /// so an existing implementation keeps compiling and keeps its current
    /// behaviour. Override it in any transport whose accept loop ends on a
    /// shutdown request.
    fn shutdown_requested(&self) -> bool {
        false
    }
}

/// One client connection: who is at the other end, the bytes it sends and
/// the bytes it is sent.
///
/// The two halves are handed to the SDK, which reads one JSON-RPC message
/// per line from `reader` and writes one per line to `writer`.
#[non_exhaustive]
pub struct Session {
    /// Bytes from the client.
    pub reader: Box<dyn AsyncRead + Send + Unpin>,
    /// Bytes to the client.
    pub writer: Box<dyn AsyncWrite + Send + Unpin>,
    /// Who the client is. Only the transport can tell: it is the one that
    /// opened the connection and decided who may open one.
    pub principal: Principal,
}

impl Session {
    /// The connection of `principal`, read from `reader` and written to
    /// `writer`.
    #[must_use]
    pub fn new(
        reader: Box<dyn AsyncRead + Send + Unpin>,
        writer: Box<dyn AsyncWrite + Send + Unpin>,
        principal: Principal,
    ) -> Self {
        Self {
            reader,
            writer,
            principal,
        }
    }
}
