//! The answers of the application, in the SDK's model.
//!
//! A handler of `McpServer` computes its result in the types of
//! `protocol.rs` and returns it as the result the SDK writes for its method:
//! [`answer`] is the one place a result passes from one model to the other.
//! On the way the result is marked as every result of this server is
//! ([`stamp`]): with the `resultType` the revision requires, and with the
//! name of the server that produced it.
//!
//! Both models describe the same wire format, so the JSON form is their
//! common ground, and the SDK's must hold all of what the application
//! answered: a build with debug assertions, which is what the tests run,
//! fails on a result the SDK's model would write differently.

use rmcp::ErrorData;
use rmcp::model::{CallToolResponse, CallToolResult, CreateTaskResult};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tracing::error;

use super::build_provenance_meta;
use crate::mcp::protocol::{
    DetailedTask, InputRequiredResult, SERVER_NAME, SERVER_VERSION, ToolCallResult,
    tool_result_value,
};
use crate::mcp::request_meta::keys;

/// What a handler answers: the result the SDK writes for its method, or the
/// error it refuses the request with.
pub(super) type Answer<T> = Result<T, ErrorData>;

/// The member that discriminates a result shape.
///
/// 2026-07-28 makes it a MUST on every result: *"Result responses must
/// include a `result` field and a `resultType` field to indicate the nature
/// of the outcome"*, and the changelog states it without qualification:
/// *"All results must now include a `resultType` field"*.
///
/// The companion sentence, *"Clients MUST treat an absent `resultType` as
/// `complete` for backward compatibility"*, is a CLIENT-side bridge for
/// PRE-2026-07-28 servers. A server that declares `2026-07-28` and then
/// leans on it is asking to be handled by the compatibility path for a
/// revision it claims not to speak. The reference client refuses exactly
/// that, and names the reasoning in its own error text: *"missing required
/// resultType — servers implementing protocol revision 2026-07-28 MUST
/// include it (the absent-means-complete bridge applies only to
/// earlier-revision servers)"*.
const RESULT_TYPE_KEY: &str = "resultType";

/// The `resultType` of a result that does not set its own.
///
/// A literal, so that stamping cannot fail;
/// `the_stamped_result_type_is_the_one_the_server_names` pins it to
/// `ResultType::Complete`.
const RESULT_TYPE_COMPLETE: &str = "complete";

/// The identity stamped on an ordinary result.
///
/// Deliberately the MINIMAL `Implementation`: name, version, and the build
/// provenance that distinguishes two binaries of the same version. The
/// description, `websiteUrl` and icons that `server/discover` carries are
/// display material for a client deciding whether to connect at all:
/// repeating them on every `tools/call` result would add a few hundred
/// bytes per response to say nothing new.
///
/// Built with `json!` rather than by serialising a `ServerInfo` so it
/// cannot fail and needs no fallback arm. Both take the name and the
/// version from the same two constants, which
/// `sdk::tests::every_result_names_the_server` reads back from the wire.
pub(super) fn server_info() -> Value {
    json!({
        "name": SERVER_NAME,
        "version": SERVER_VERSION,
        "_meta": build_provenance_meta(),
    })
}

/// Mark a result as every result of this server is.
///
/// - `resultType: "complete"`, unless the result discriminates itself. The
///   MUST is universal, so it is met here and not at each handler, where the
///   one that forgot would stay invisible until a conforming client refused
///   it. The shapes that set their own discriminator (a task handle, an
///   `input_required` result, the `server/discover` result) already carry
///   the key and are left as they are.
/// - `_meta["io.modelcontextprotocol/serverInfo"]`. 2026-07-28: *"Servers
///   **SHOULD** include the following `io.modelcontextprotocol/*` field in
///   every result's `_meta`, unless specifically configured not to do so,
///   to identify themselves without relying on any prior connection
///   state"*. "Every result" is the point: the protocol is stateless, a
///   client may interleave unrelated requests on one transport, and nothing
///   else on the wire says which server answered. A result that names a
///   server already is left as it is, so `server/discover` keeps the rich
///   identity it builds (description, icons, website).
///
/// An error is never stamped: it carries no `result` to hold a `_meta`,
/// and does not come through here. A result that is not an object, or a
/// `_meta` that is not one, passes unchanged rather than reshaped: neither
/// can carry a member, and no handler answers one.
pub(super) fn stamp(result: &mut Value) {
    let Value::Object(result) = result else {
        return;
    };
    result
        .entry(RESULT_TYPE_KEY)
        .or_insert_with(|| Value::String(RESULT_TYPE_COMPLETE.to_owned()));
    let meta = result
        .entry("_meta")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(meta) = meta {
        meta.entry(keys::SERVER_INFO).or_insert_with(server_info);
    }
}

/// Re-encode a value of one model as a value of the other.
pub(super) fn recode<T: Serialize, U: DeserializeOwned>(value: &T) -> Result<U, serde_json::Error> {
    serde_json::from_value(serde_json::to_value(value)?)
}

/// The result of a handler, stamped, as the result the SDK writes for its
/// method.
///
/// # Errors
///
/// `-32603` when the result cannot be written as JSON, or is not a result
/// of its method in the SDK's model. Neither is the fault of the request.
pub(super) fn answer<T>(result: &impl Serialize) -> Answer<T>
where
    T: Serialize + DeserializeOwned,
{
    read_as_the_model(serde_json::to_value(result).map_err(|error| unwritable(&error))?)
}

/// `written`, stamped, as the result the SDK writes for its method. It is
/// read by value: what it holds, the output of a tool for one, is moved into
/// the answer and not copied.
fn read_as_the_model<T>(mut written: Value) -> Answer<T>
where
    T: Serialize + DeserializeOwned,
{
    stamp(&mut written);
    // Kept for the comparison below, in a build that makes it.
    let as_answered = cfg!(debug_assertions).then(|| written.clone());
    let answer = T::deserialize(written).map_err(|error| {
        error!(%error, "a result does not fit the protocol model");
        ErrorData::internal_error(
            format!("the result does not fit the protocol model: {error}"),
            None,
        )
    })?;
    if let Some(as_answered) = as_answered {
        assert_eq!(
            changed_by_the_model(&answer, &as_answered),
            None,
            "the SDK's model must write a result as the application answered it"
        );
    }
    Ok(answer)
}

/// A finished tool result, as the answer to its `tools/call`. The exit code
/// of its remote command goes with it, in `_meta` (see `tool_result_value`).
///
/// # Errors
///
/// As [`answer`].
pub(super) fn tool_result(result: &ToolCallResult) -> Answer<CallToolResponse> {
    let written = tool_result_value(result).map_err(|error| unwritable(&error))?;
    read_as_the_model::<CallToolResult>(written).map(CallToolResponse::from)
}

/// What a `tools/call` needs of its client before it can be answered, as
/// the answer that asks for it.
///
/// # Errors
///
/// As [`answer`].
pub(super) fn input_required(asking: &InputRequiredResult) -> Answer<CallToolResponse> {
    answer::<rmcp::model::InputRequiredResult>(asking).map(CallToolResponse::from)
}

/// The handle of the task a `tools/call` was turned into, as its answer.
///
/// # Errors
///
/// As [`answer`].
pub(super) fn task_handle(handle: &DetailedTask) -> Answer<CallToolResponse> {
    answer::<CreateTaskResult>(handle).map(CallToolResponse::from)
}

fn unwritable(error: &serde_json::Error) -> ErrorData {
    error!(%error, "Failed to serialize response");
    ErrorData::internal_error(format!("Serialization error: {error}"), None)
}

/// Where `answer`, written by the SDK's model, is not `written`: `None` when
/// the model holds all of it.
fn changed_by_the_model(answer: &impl Serialize, written: &Value) -> Option<String> {
    match serde_json::to_value(answer) {
        Ok(read_back) => first_difference("result", &read_back, written),
        Err(error) => Some(format!("result: not written, {error}")),
    }
}

/// The first place `wire` differs from `direct`, as a path and what is
/// there: a member dropped, added or altered, an array of another length.
pub(super) fn first_difference(path: &str, wire: &Value, direct: &Value) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use rmcp::model::{ListPromptsResult, ServerResult};
    use serde::Deserialize;

    use super::*;
    use crate::mcp::protocol::{
        BUILD_META_KEY, BUILD_REV, REMOTE_EXIT_CODE_META_KEY, ResultType, TaskInfo, TaskStatus,
    };

    fn names_the_server() -> Value {
        json!({
            keys::SERVER_INFO: {
                "name": SERVER_NAME,
                "version": SERVER_VERSION,
                "_meta": { BUILD_META_KEY: { "rev": BUILD_REV, "version": SERVER_VERSION } },
            },
        })
    }

    /// What a `tools/call` answered, as its client reads it.
    fn read(answered: Answer<CallToolResponse>) -> Value {
        let answered = answered.expect("an answer");
        serde_json::to_value(ServerResult::from(answered)).expect("a result is JSON")
    }

    /// The literal stamped and the enum the rest of the server names must be
    /// the same string. They are declared apart, so nothing but this test
    /// stops them drifting.
    #[test]
    fn the_stamped_result_type_is_the_one_the_server_names() {
        assert_eq!(
            json!(RESULT_TYPE_COMPLETE),
            serde_json::to_value(ResultType::Complete).expect("a result type is JSON")
        );
    }

    #[test]
    fn a_result_is_stamped_complete_and_with_the_name_of_the_server() {
        let mut result = json!({ "prompts": [] });
        stamp(&mut result);
        assert_eq!(
            result,
            json!({ "prompts": [], "resultType": "complete", "_meta": names_the_server() })
        );
    }

    #[test]
    fn a_stamp_overwrites_nothing_a_result_says_of_itself() {
        let mut meta = names_the_server();
        meta["progressToken"] = json!("kept");
        meta[keys::SERVER_INFO] = json!({ "name": "another", "version": "0" });
        let said = json!({ "resultType": "task", "taskId": "t-1", "_meta": meta });

        let mut result = said.clone();
        stamp(&mut result);
        assert_eq!(result, said);

        // The other members of `_meta` stay beside the name of the server.
        let mut result = json!({ "_meta": { "progressToken": "kept" } });
        stamp(&mut result);
        let mut expected = names_the_server();
        expected["progressToken"] = json!("kept");
        assert_eq!(
            result,
            json!({ "resultType": "complete", "_meta": expected })
        );
    }

    #[test]
    fn what_cannot_carry_a_member_is_left_as_it_is() {
        for unmarked in [json!(null), json!("text"), json!([1, 2]), json!(7)] {
            let mut result = unmarked.clone();
            stamp(&mut result);
            assert_eq!(result, unmarked);
        }
        // A `_meta` that is not an object is not replaced either.
        let mut result = json!({ "_meta": "odd" });
        stamp(&mut result);
        assert_eq!(result, json!({ "_meta": "odd", "resultType": "complete" }));
    }

    #[test]
    fn an_answer_is_the_result_stamped_in_the_model_of_the_sdk() {
        let answered: ListPromptsResult =
            answer(&json!({ "prompts": [{ "name": "deploy" }], "ttlMs": 1000 }))
                .expect("a list of prompts");
        assert_eq!(
            serde_json::to_value(&answered).expect("a result is JSON"),
            json!({
                "prompts": [{ "name": "deploy" }],
                "ttlMs": 1000,
                "resultType": "complete",
                "_meta": names_the_server(),
            })
        );
    }

    #[test]
    fn a_result_that_is_not_one_of_its_method_is_an_internal_error() {
        let error = answer::<ListPromptsResult>(&json!({ "prompts": "none" }))
            .expect_err("`prompts` is a list");
        assert_eq!(error.code.0, -32603);
        assert!(
            error
                .message
                .starts_with("the result does not fit the protocol model: "),
            "{}",
            error.message
        );
        assert_eq!(error.data, None);
    }

    #[test]
    fn a_result_that_cannot_be_written_is_an_internal_error() {
        /// A map whose keys are not strings is not JSON.
        #[derive(Serialize)]
        struct Unwritable {
            by_pair: std::collections::HashMap<(u8, u8), u8>,
        }
        let unwritable = Unwritable {
            by_pair: std::iter::once(((1, 2), 3)).collect(),
        };

        let error = answer::<ListPromptsResult>(&unwritable).expect_err("not JSON");
        assert_eq!(error.code.0, -32603);
        assert!(
            error.message.starts_with("Serialization error: "),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_tool_result_answers_its_call_complete_with_its_remote_exit_code() {
        let result = ToolCallResult::text("[exit:7]\n").with_remote_exit_code_only(7);
        let mut meta = names_the_server();
        meta[REMOTE_EXIT_CODE_META_KEY] = json!(7);
        assert_eq!(
            read(tool_result(&result)),
            json!({
                "content": [{ "type": "text", "text": "[exit:7]\n" }],
                "resultType": "complete",
                "_meta": meta,
            })
        );

        let refused = read(tool_result(&ToolCallResult::error("no such host")));
        assert_eq!(refused["isError"], json!(true));
        assert_eq!(refused["resultType"], json!("complete"));
        assert_eq!(refused["_meta"], names_the_server());
    }

    #[test]
    fn a_task_handle_answers_its_call_as_a_task() {
        let handle = DetailedTask::handle(TaskInfo {
            task_id: "task-1".to_owned(),
            status: TaskStatus::Working,
            status_message: None,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            last_updated_at: "2026-01-01T00:00:00Z".to_owned(),
            ttl_ms: Some(60_000),
            poll_interval_ms: Some(1_000),
        });
        let answered = task_handle(&handle);
        assert!(
            matches!(answered, Ok(CallToolResponse::Task(_))),
            "{answered:?}"
        );
        assert_eq!(
            read(answered),
            json!({
                "resultType": "task",
                "taskId": "task-1",
                "status": "working",
                "createdAt": "2026-01-01T00:00:00Z",
                "lastUpdatedAt": "2026-01-01T00:00:00Z",
                "ttlMs": 60_000,
                "pollIntervalMs": 1_000,
                "_meta": names_the_server(),
            })
        );
    }

    /// The check every test that answers with a result relies on: a model
    /// that does not hold a member the application answered with fails the
    /// answer, in a build with debug assertions, which a test build is.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "the SDK's model must write a result as the application answered it")]
    fn a_model_that_drops_a_member_fails_the_answer_where_tests_run() {
        #[derive(Debug, Serialize, Deserialize)]
        struct Narrow {
            kept: u8,
        }

        let _ = answer::<Narrow>(&json!({ "kept": 1, "dropped": 2 }));
    }

    /// The check `answer` makes in a build with debug assertions.
    #[test]
    fn a_model_that_holds_a_result_whole_changes_nothing() {
        #[derive(Serialize, Deserialize)]
        struct Whole {
            name: String,
            sizes: Vec<u64>,
        }
        #[derive(Serialize, Deserialize)]
        struct Narrow {
            name: String,
        }
        let written = json!({ "name": "a", "sizes": [1, 2] });

        let whole: Whole = recode(&written).expect("it fits");
        assert_eq!(changed_by_the_model(&whole, &written), None);

        let narrow: Narrow = recode(&written).expect("it fits, less a member");
        assert_eq!(
            changed_by_the_model(&narrow, &written),
            Some("result/sizes: dropped, was [1,2]".to_owned())
        );
    }

    #[test]
    fn a_difference_is_told_by_its_path_and_its_kind() {
        let direct = json!({ "a": { "b": [1, { "c": true }] }, "d": 1 });
        assert_eq!(first_difference("r", &direct, &direct), None);

        for (wire, difference) in [
            (
                json!({ "a": { "b": [1, { "c": false }] }, "d": 1 }),
                "r/a/b/1/c: is false, was true",
            ),
            (
                json!({ "a": { "b": [1] }, "d": 1 }),
                "r/a/b: 1 items, were 2",
            ),
            (
                json!({ "a": { "b": [1, { "c": true }] } }),
                "r/d: dropped, was 1",
            ),
            (
                json!({ "a": { "b": [1, { "c": true }] }, "d": 1, "e": null }),
                "r/e: added, is null",
            ),
            (
                json!({ "a": { "b": [1, { "c": true }] }, "d": 1.0 }),
                "r/d: is 1.0, was 1",
            ),
            (
                json!([]),
                "r: is [], was {\"a\":{\"b\":[1,{\"c\":true}]},\"d\":1}",
            ),
        ] {
            assert_eq!(
                first_difference("r", &wire, &direct).as_deref(),
                Some(difference)
            );
        }
    }
}
