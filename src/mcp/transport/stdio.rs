//! Stdio Transport
//!
//! The process's own stdin and stdout, as one client connection. This is the
//! default transport, for a client that starts the server as a subprocess,
//! and it is a **single-session** transport: the first `accept()` call
//! returns the stdin/stdout session; subsequent calls return `None`.

use async_trait::async_trait;

use super::{Session, Transport};
use crate::domain::Principal;

/// Single-session stdio transport built on `tokio::io::{stdin,stdout}`.
pub struct StdioTransport {
    /// Tracks whether `accept()` has already handed out the stdin/stdout
    /// session. After the first call we must return `None` so the
    /// generic serve loop exits cleanly instead of spinning.
    accepted: bool,
}

impl StdioTransport {
    /// Create a new stdio transport.
    #[must_use]
    pub fn new() -> Self {
        Self { accepted: false }
    }
}

impl Default for StdioTransport {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Transport for StdioTransport {
    async fn accept(&mut self) -> Option<Session> {
        if self.accepted {
            return None;
        }
        self.accepted = true;

        // The one client of a stdio server is the process that started it.
        Some(Session::new(
            Box::new(tokio::io::stdin()),
            Box::new(tokio::io::stdout()),
            Principal::Stdio,
        ))
    }

    async fn shutdown(&self) {
        // Stdio does not need explicit cleanup — the OS closes the
        // handles when the process exits. The method exists for trait
        // symmetry with socket-backed transports.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stdio_transport_default() {
        let _transport = StdioTransport::default();
    }

    #[test]
    fn test_stdio_transport_new() {
        let _transport = StdioTransport::new();
    }

    #[tokio::test]
    async fn test_stdio_accept_returns_none_after_first_call() {
        let mut t = StdioTransport::new();

        // First accept must return Some
        let session = t.accept().await.expect("the one session");
        assert_eq!(session.principal, Principal::Stdio);

        // Second accept must return None (single-session contract)
        let second = t.accept().await;
        assert!(second.is_none());
    }
}
