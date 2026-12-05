//! MCP Progress Reporter
//!
//! Sends `notifications/progress` to the client during tool execution.
//! Only active when the client provides a `progressToken` in `_meta`, a
//! string or an integer.

use rmcp::model::ProgressToken;

use super::notifications::{self, Outbox};

/// Reports progress to the MCP client via `notifications/progress`.
///
/// Fire-and-forget: if the channel is full or closed, notifications are silently dropped.
pub struct ProgressReporter {
    token: ProgressToken,
    tx: Outbox,
    total: Option<u64>,
}

impl ProgressReporter {
    /// Create a new progress reporter.
    ///
    /// - `token`: the `progressToken` from the client's `_meta`, as
    ///   [`notifications::progress_token`] reads it
    /// - `tx`: the channel of the request's notifications
    /// - `total`: optional total number of steps (enables percentage display)
    #[must_use]
    pub fn new(token: ProgressToken, tx: Outbox, total: Option<u64>) -> Self {
        Self { token, tx, total }
    }

    /// Send a progress notification.
    ///
    /// - `progress`: current step (0-based or 1-based, must be <= total if set)
    /// - `message`: optional human-readable status message
    pub fn report(&self, progress: u64, message: Option<&str>) {
        let notification = notifications::progress(&self.token, progress, self.total, message);
        let _ = self.tx.try_send(notification);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use tokio::sync::mpsc;

    use super::*;

    fn token(value: &Value) -> ProgressToken {
        notifications::progress_token(value).expect("a token")
    }

    #[test]
    fn test_report_sends_notification() {
        let (tx, mut rx) = mpsc::channel(10);
        let reporter = ProgressReporter::new(token(&json!("tok-1")), tx, Some(3));

        reporter.report(1, Some("Connecting..."));

        let n = notifications::wire(&rx.try_recv().unwrap());
        assert_eq!(n["method"], "notifications/progress");
        let params = &n["params"];
        assert_eq!(params["progressToken"], "tok-1");
        assert_eq!(params["progress"], json!(1.0));
        assert_eq!(params["total"], json!(3.0));
        assert_eq!(params["message"], "Connecting...");
    }

    #[test]
    fn test_report_without_total() {
        let (tx, mut rx) = mpsc::channel(10);
        let reporter = ProgressReporter::new(token(&json!("tok-2")), tx, None);

        reporter.report(5, None);

        let n = notifications::wire(&rx.try_recv().unwrap());
        let params = &n["params"];
        assert_eq!(params["progress"], json!(5.0));
        assert!(params.get("total").is_none());
        assert!(params.get("message").is_none());
    }

    #[test]
    fn test_noop_when_channel_closed() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let reporter = ProgressReporter::new(token(&json!("tok-3")), tx, Some(2));
        // Should not panic
        reporter.report(1, Some("test"));
    }

    #[test]
    fn test_integer_token() {
        let (tx, mut rx) = mpsc::channel(10);
        let reporter = ProgressReporter::new(token(&json!(42)), tx, Some(10));

        reporter.report(7, Some("Almost done"));

        let n = notifications::wire(&rx.try_recv().unwrap());
        assert_eq!(n["params"]["progressToken"], 42);
        assert_eq!(n["params"]["progress"], json!(7.0));
    }
}
