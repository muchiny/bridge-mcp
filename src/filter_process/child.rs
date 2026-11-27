//! `bridge-mcp filter-child`: one filter, in a process of its own.

use std::io::{Read, Write};

use super::limits::{Confinement, FILTER_STACK_BYTES};
use super::protocol::{Engine, Reply, Request};
use crate::domain::jq_filter::{OutputBudget, filter_json};
use crate::domain::yq_filter::filter_yaml;
use crate::error::BridgeError;

/// The request on standard input did not read.
pub(crate) const EXIT_BAD_REQUEST: i32 = 65;
/// The system refused the limits or the thread of the filter.
pub(crate) const EXIT_SYSTEM: i32 = 71;
/// The reply could not be written.
pub(crate) const EXIT_WRITE: i32 = 74;
/// The filter panicked (a build that unwinds; a release build aborts).
pub(crate) const EXIT_PANIC: i32 = 101;
/// The longest message of the engine a reply carries.
const MESSAGE_CAP_BYTES: usize = 4096;

/// Serve one filter: limit this process with `confinement`, read the request
/// on standard input, run it, write the reply on standard output. Returns the
/// exit code of the process.
///
/// Nothing runs unconfined: when a limit cannot be set, no byte of the
/// request is read.
pub fn serve(confinement: Confinement) -> i32 {
    if let Err(e) = crate::os::confine_process(
        confinement.cpu_seconds,
        confinement.data_bytes,
        confinement.address_space_bytes,
    ) {
        // The bridge reads the exit code; this line is for whoever runs the
        // command by hand.
        let _ = writeln!(
            std::io::stderr(),
            "filter-child: the limits were not set: {e}"
        );
        return EXIT_SYSTEM;
    }
    let mut body = Vec::new();
    if std::io::stdin().read_to_end(&mut body).is_err() {
        return EXIT_BAD_REQUEST;
    }
    let Ok(request) = serde_json::from_slice::<Request>(&body) else {
        return EXIT_BAD_REQUEST;
    };
    drop(body);
    let filter = std::thread::Builder::new()
        .name("filter".to_string())
        .stack_size(FILTER_STACK_BYTES)
        .spawn(move || answer(&request));
    let reply = match filter.map(std::thread::JoinHandle::join) {
        Ok(Ok(reply)) => reply,
        Ok(Err(_panic)) => return EXIT_PANIC,
        Err(_refused) => return EXIT_SYSTEM,
    };
    let mut stdout = std::io::stdout().lock();
    if serde_json::to_writer(&mut stdout, &reply).is_err() || stdout.flush().is_err() {
        return EXIT_WRITE;
    }
    0
}

/// Run the engine the request names.
fn answer(request: &Request) -> Reply {
    let budget = &mut OutputBudget::new(request.max_output_bytes);
    let ran = match request.engine {
        Engine::Jq => filter_json(&request.input, &request.filter, request.format, budget),
        Engine::Yq => filter_yaml(&request.input, &request.filter, request.format, budget),
    };
    match ran {
        Ok(output) => Reply::Output(output),
        Err(BridgeError::McpInvalidRequest(message)) => Reply::Invalid(capped(message)),
        Err(other) => Reply::Invalid(capped(other.to_string())),
    }
}

/// `message`, cut at [`MESSAGE_CAP_BYTES`] on a character boundary: a parse
/// error quotes the whole filter.
fn capped(mut message: String) -> String {
    if message.len() > MESSAGE_CAP_BYTES {
        message.truncate(message.floor_char_boundary(MESSAGE_CAP_BYTES));
        message.push('…');
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::jq_filter::Format;

    fn request(engine: Engine, format: Format, filter: &str, input: &str) -> Request {
        Request {
            engine,
            format,
            filter: filter.to_string(),
            input: input.to_string(),
            max_output_bytes: 64,
        }
    }

    /// The engine the request names runs, in the format it names; a wrong
    /// filter or input is the engine's message, and the budget holds.
    #[test]
    fn the_answer_is_what_the_engine_gives() {
        assert_eq!(
            answer(&request(Engine::Jq, Format::Json, ".a", r#"{"a":[1]}"#)),
            Reply::Output("[1]".into())
        );
        assert_eq!(
            answer(&request(Engine::Yq, Format::Tsv, ".a", "a: x\n---\na: z\n")),
            Reply::Output("x\nz".into())
        );
        let Reply::Invalid(message) = answer(&request(Engine::Jq, Format::Json, ".", "nope"))
        else {
            panic!("plain text is not JSON");
        };
        assert!(message.contains("requires JSON"), "{message}");
        let Reply::Invalid(message) = answer(&request(Engine::Jq, Format::Json, "repeat(.)", "1"))
        else {
            panic!("the budget holds");
        };
        assert!(message.contains("exceeds 64 bytes"), "{message}");
        let Reply::Invalid(message) = answer(&request(Engine::Yq, Format::Json, ".", "a: ["))
        else {
            panic!("not YAML");
        };
        assert!(message.contains("requires YAML"), "{message}");
    }

    /// A message past the cap is cut on a character boundary and says so;
    /// one at the cap is kept whole.
    #[test]
    fn a_long_message_is_cut_on_a_character() {
        let whole = "a".repeat(MESSAGE_CAP_BYTES);
        assert_eq!(capped(whole.clone()), whole);
        let cut = capped(format!("{}é", "a".repeat(MESSAGE_CAP_BYTES - 1)));
        assert_eq!(cut, format!("{}…", "a".repeat(MESSAGE_CAP_BYTES - 1)));
        let message = answer(&request(
            Engine::Jq,
            Format::Json,
            &format!(".[{}", "x".repeat(10 * MESSAGE_CAP_BYTES)),
            "1",
        ));
        let Reply::Invalid(message) = message else {
            panic!("a filter that does not parse");
        };
        assert!(
            message.len() <= MESSAGE_CAP_BYTES + '…'.len_utf8(),
            "{}",
            message.len()
        );
    }
}
