//! The notifications this server sends a client, in the SDK's model.
//!
//! A notification is the only thing a handler may send a client besides the
//! result it returns, and the channels that carry one (an [`Outbox`]: that of
//! a request in `SessionContext::notification_tx`, that of a subscription in
//! the registry) carry nothing else. A request never travels that way:
//! 2026-07-28 says *"Servers MUST send server-to-client requests ... using
//! the MRTR pattern. The previous pattern of server-initiated requests is no
//! longer supported."*, so what a tool needs from a client is returned as
//! `inputRequests` inside an `InputRequiredResult`. The type holds it: the
//! SDK's `ServerNotification` has no variant for a request.
//!
//! Every notification of the server is built by a function of this module
//! and by nothing else, so that what a client is written is decided in one
//! place. The rest of the crate carries what these functions return without
//! looking inside.

use rmcp::model::{
    ProgressNotification, ProgressNotificationParam, ProgressToken, PromptListChangedNotification,
    ResourceListChangedNotification, ResourceUpdatedNotification, ResourceUpdatedNotificationParam,
    ServerNotification, TaskStatusNotification, TaskStatusNotificationParams,
    ToolListChangedNotification,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::mpsc;
use tracing::warn;

use super::protocol::{LogLevel, TaskNotificationParams};
use crate::kernel::convert::u64_to_f64;

/// Where the notifications of one request, or of one subscription, are
/// queued for its client.
pub type Outbox = mpsc::Sender<ServerNotification>;

/// The end of an [`Outbox`] its notifications are read from.
pub type Inbox = mpsc::Receiver<ServerNotification>;

/// The progress token a request carries in `_meta.progressToken`.
///
/// The revision makes it a string or a number, and the SDK's model holds a
/// string or a signed integer of 64 bits: anything else (`1.5`, `true`,
/// 2^63) is no token, as the SDK itself reads the `_meta` of a request, and
/// its request gets no progress. A whole number written as a float (`7.0`)
/// is that integer.
#[must_use]
pub fn progress_token(token: &Value) -> Option<ProgressToken> {
    match ProgressToken::deserialize(token) {
        Ok(token) => Some(token),
        Err(error) => {
            warn!(
                %error,
                "a progress token is neither a string nor a 64-bit integer; no progress is sent \
                 for its request"
            );
            None
        }
    }
}

/// `notifications/progress`: step `progress` of the request that carried
/// `token`, out of `total` when the number of steps is known.
#[must_use]
pub fn progress(
    token: &ProgressToken,
    progress: u64,
    total: Option<u64>,
    message: Option<&str>,
) -> ServerNotification {
    let mut params = ProgressNotificationParam::new(token.clone(), u64_to_f64(progress));
    if let Some(total) = total {
        params = params.with_total(u64_to_f64(total));
    }
    if let Some(message) = message {
        params = params.with_message(message);
    }
    ServerNotification::ProgressNotification(ProgressNotification::new(params))
}

/// `notifications/message`: a log line of `logger` at `level`.
#[must_use]
#[expect(
    deprecated,
    reason = "SEP-2577 deprecates logging and the SDK marks its types; 2026-07-28 still defines it and a request still asks for it with `logLevel`"
)]
pub fn log_message(level: LogLevel, logger: &str, data: Value) -> ServerNotification {
    use rmcp::model::{LoggingLevel, LoggingMessageNotification, LoggingMessageNotificationParam};

    let level = match level {
        LogLevel::Debug => LoggingLevel::Debug,
        LogLevel::Info => LoggingLevel::Info,
        LogLevel::Notice => LoggingLevel::Notice,
        LogLevel::Warning => LoggingLevel::Warning,
        LogLevel::Error => LoggingLevel::Error,
        LogLevel::Critical => LoggingLevel::Critical,
        LogLevel::Alert => LoggingLevel::Alert,
        LogLevel::Emergency => LoggingLevel::Emergency,
    };
    ServerNotification::LoggingMessageNotification(LoggingMessageNotification::new(
        LoggingMessageNotificationParam::new(level, data).with_logger(logger),
    ))
}

/// `notifications/tasks`: the state of a task, whole, as `tasks/get` would
/// answer it at that moment.
///
/// # Errors
///
/// When `params` is not a task of the revision: a completed task whose
/// result is not an object, a failed one whose error is not an object, or
/// either without its payload.
pub fn task_status(
    params: &TaskNotificationParams,
) -> Result<ServerNotification, serde_json::Error> {
    // Read as the params of this notification and of no other: read as a
    // `ServerNotification`, a task that does not fit would be taken for a
    // notification the SDK does not know, and sent.
    let params: TaskStatusNotificationParams =
        serde_json::from_value(serde_json::to_value(params)?)?;
    Ok(ServerNotification::TaskStatusNotification(
        TaskStatusNotification::new(params),
    ))
}

/// `notifications/tools/list_changed`.
#[must_use]
pub fn tools_list_changed() -> ServerNotification {
    ServerNotification::ToolListChangedNotification(ToolListChangedNotification::default())
}

/// `notifications/prompts/list_changed`.
#[must_use]
pub fn prompts_list_changed() -> ServerNotification {
    ServerNotification::PromptListChangedNotification(PromptListChangedNotification::default())
}

/// `notifications/resources/list_changed`.
#[must_use]
pub fn resources_list_changed() -> ServerNotification {
    ServerNotification::ResourceListChangedNotification(ResourceListChangedNotification::default())
}

/// `notifications/resources/updated` for the resource at `uri`.
#[must_use]
pub fn resource_updated(uri: &str) -> ServerNotification {
    ServerNotification::ResourceUpdatedNotification(ResourceUpdatedNotification::new(
        ResourceUpdatedNotificationParam::new(uri),
    ))
}

/// What a client reads of `notification`, the `jsonrpc` member aside.
#[cfg(test)]
pub(crate) fn wire(notification: &ServerNotification) -> Value {
    serde_json::to_value(notification).expect("a notification is JSON")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::mcp::protocol::{TaskInfo, TaskStatus};

    fn token(value: &Value) -> ProgressToken {
        progress_token(value).expect("a token")
    }

    fn task(status: TaskStatus) -> TaskInfo {
        TaskInfo {
            task_id: "task-99".to_string(),
            status,
            status_message: Some("Done".to_string()),
            created_at: "2025-01-01T00:00:00Z".to_string(),
            last_updated_at: "2025-01-01T00:01:00Z".to_string(),
            ttl_ms: Some(60000),
            poll_interval_ms: Some(5000),
        }
    }

    #[test]
    fn a_progress_token_is_a_string_or_an_integer_and_nothing_else() {
        for value in [json!("p-1"), json!(""), json!(7), json!(-3), json!(0)] {
            assert_eq!(
                serde_json::to_value(token(&value)).expect("a token is JSON"),
                value
            );
        }
        // A number that is an integer is that integer, however it is written.
        assert_eq!(
            serde_json::to_value(token(&json!(7.0))).expect("a token is JSON"),
            json!(7)
        );
        for value in [
            json!(1.5),
            json!(u64::MAX),
            json!(9_223_372_036_854_775_808_u64),
            json!(1e20),
            json!(true),
            json!(null),
            json!({}),
            json!(["p-1"]),
        ] {
            assert_eq!(progress_token(&value), None, "{value}");
        }
    }

    #[test]
    fn progress_is_written_with_its_token_and_only_what_it_was_given() {
        assert_eq!(
            wire(&progress(
                &token(&json!("tok-1")),
                1,
                Some(3),
                Some("Connecting...")
            )),
            json!({
                "method": "notifications/progress",
                "params": {
                    "progressToken": "tok-1",
                    "progress": 1.0,
                    "total": 3.0,
                    "message": "Connecting...",
                },
            })
        );
        assert_eq!(
            wire(&progress(&token(&json!(42)), 5, None, None)),
            json!({
                "method": "notifications/progress",
                "params": { "progressToken": 42, "progress": 5.0 },
            })
        );
    }

    #[test]
    fn a_log_line_carries_its_level_its_logger_and_its_data() {
        assert_eq!(
            wire(&log_message(
                LogLevel::Info,
                "ssh",
                json!({ "host": "web1", "action": "connect" })
            )),
            json!({
                "method": "notifications/message",
                "params": {
                    "level": "info",
                    "logger": "ssh",
                    "data": { "host": "web1", "action": "connect" },
                },
            })
        );
        // Each level of the server is the level of the same name on the wire.
        for level in [
            LogLevel::Debug,
            LogLevel::Info,
            LogLevel::Notice,
            LogLevel::Warning,
            LogLevel::Error,
            LogLevel::Critical,
            LogLevel::Alert,
            LogLevel::Emergency,
        ] {
            assert_eq!(
                wire(&log_message(level, "ssh", json!("line")))["params"]["level"],
                serde_json::to_value(level).expect("a level is JSON"),
                "{level:?}"
            );
        }
    }

    #[test]
    fn a_task_is_told_flat_with_the_payload_of_its_status() {
        let result = json!({ "content": [{ "type": "text", "text": "hi" }], "isError": false });
        let completed = task_status(&TaskNotificationParams::new(
            task(TaskStatus::Completed),
            Some(result.clone()),
        ))
        .expect("a completed task with its result");
        // The 2025-11-25 name was `notifications/tasks/status`. The whole
        // message is compared, not a prefix: both names live under the
        // reserved `notifications/tasks` prefix, and a client subscribed to
        // one hears nothing from a server sending the other. Flat, like
        // every other carrier of a task in this revision, and without a
        // `resultType`: that discriminates a result, not a notification.
        assert_eq!(
            wire(&completed),
            json!({
                "method": "notifications/tasks",
                "params": {
                    "taskId": "task-99",
                    "status": "completed",
                    "statusMessage": "Done",
                    "createdAt": "2025-01-01T00:00:00Z",
                    "lastUpdatedAt": "2025-01-01T00:01:00Z",
                    "ttlMs": 60000,
                    "pollIntervalMs": 5000,
                    "result": result,
                },
            })
        );

        let error = json!({ "code": -32800, "message": "Request cancelled by client" });
        let failed = wire(
            &task_status(&TaskNotificationParams::new(
                task(TaskStatus::Failed),
                Some(error.clone()),
            ))
            .expect("a failed task with its error"),
        );
        assert_eq!(failed["params"]["error"], error);
        assert!(failed["params"].get("result").is_none(), "{failed}");

        for status in [TaskStatus::Working, TaskStatus::Cancelled] {
            let told = wire(
                &task_status(&TaskNotificationParams::new(task(status), None))
                    .expect("a task without a payload"),
            );
            assert_eq!(
                told["params"]["status"],
                serde_json::to_value(status).expect("a status is JSON")
            );
            assert!(told["params"].get("result").is_none(), "{told}");
            assert!(told["params"].get("error").is_none(), "{told}");
        }
    }

    #[test]
    fn a_task_that_is_not_one_of_the_revision_is_not_a_notification() {
        for (status, payload) in [
            (TaskStatus::Completed, None),
            (TaskStatus::Completed, Some(json!("done"))),
            (TaskStatus::Failed, None),
            (TaskStatus::Failed, Some(json!(["cancelled"]))),
            (TaskStatus::InputRequired, None),
        ] {
            let params = TaskNotificationParams::new(task(status), payload.clone());
            assert!(task_status(&params).is_err(), "{status:?} with {payload:?}");
        }
    }

    #[test]
    fn a_list_change_is_its_method_and_nothing_else() {
        for (notification, method) in [
            (tools_list_changed(), "notifications/tools/list_changed"),
            (prompts_list_changed(), "notifications/prompts/list_changed"),
            (
                resources_list_changed(),
                "notifications/resources/list_changed",
            ),
        ] {
            assert_eq!(wire(&notification), json!({ "method": method }));
        }
    }

    #[test]
    fn a_resource_update_names_its_resource() {
        assert_eq!(
            wire(&resource_updated("history://recent")),
            json!({
                "method": "notifications/resources/updated",
                "params": { "uri": "history://recent" },
            })
        );
    }
}
