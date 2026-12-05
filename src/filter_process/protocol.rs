//! What the bridge and a filter child say to each other: one JSON document
//! each way, the request on the child's standard input and the reply on its
//! standard output.

use serde::{Deserialize, Serialize};

use crate::domain::jq_filter::Format;

/// The engine that reads the input: jq reads JSON, yq reads YAML (a stream
/// of documents) and runs the same filter on each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Engine {
    Jq,
    Yq,
}

impl Engine {
    /// The tool argument that carries a filter for this engine.
    pub(crate) fn argument(self) -> &'static str {
        match self {
            Self::Jq => "jq_filter",
            Self::Yq => "yq_filter",
        }
    }
}

/// A request as the bridge writes it, borrowing the input rather than
/// copying it.
#[derive(Debug, Serialize)]
pub(crate) struct RequestRef<'a> {
    pub engine: Engine,
    pub format: Format,
    pub filter: &'a str,
    pub input: &'a str,
    /// The output budget of the filter (`limits.max_output_bytes`).
    pub max_output_bytes: usize,
}

/// A request as the child reads it: the fields of [`RequestRef`], owned.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub engine: Engine,
    pub format: Format,
    pub filter: String,
    pub input: String,
    pub max_output_bytes: usize,
}

/// What the child answers when the engine ran: an object of one key, the
/// variant (serde's external tagging, which refuses any other key).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Reply {
    /// The outputs, one per line; a runtime error of the filter is a line.
    Output(String),
    /// The input or the filter is wrong, or the outputs exceed the budget:
    /// the engine's message.
    Invalid(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The child reads every field the bridge writes, as written, and refuses
    /// a field it does not know.
    #[test]
    fn a_request_reads_back_as_it_was_written() {
        let input = "{\"a\":\"\u{e9}\\u0000\\n\"}";
        for (engine, format) in [(Engine::Jq, Format::Tsv), (Engine::Yq, Format::Json)] {
            let written = serde_json::to_vec(&RequestRef {
                engine,
                format,
                filter: ".a | \"\t\"",
                input,
                max_output_bytes: 7,
            })
            .unwrap();
            let read: Request = serde_json::from_slice(&written).unwrap();
            assert_eq!(
                read,
                Request {
                    engine,
                    format,
                    filter: ".a | \"\t\"".to_string(),
                    input: input.to_string(),
                    max_output_bytes: 7,
                }
            );
        }
        let extra = r#"{"engine":"jq","format":"json","filter":".","input":"1","max_output_bytes":1,"env":{}}"#;
        assert!(serde_json::from_str::<Request>(extra).is_err());
        assert_eq!(Engine::Jq.argument(), "jq_filter");
        assert_eq!(Engine::Yq.argument(), "yq_filter");
    }

    /// A reply is one variant and nothing else.
    #[test]
    fn a_reply_is_one_variant_and_nothing_else() {
        assert_eq!(
            serde_json::from_str::<Reply>(r#"{"Output":"a"}"#).unwrap(),
            Reply::Output("a".into())
        );
        for other in [
            r#"{"Output":"a","Invalid":"b"}"#,
            r#"{"Output":"a","x":1}"#,
            r#"{"Other":"a"}"#,
            r#"{"Output":1}"#,
            r#""Output""#,
            "{}",
        ] {
            assert!(serde_json::from_str::<Reply>(other).is_err(), "{other}");
        }
    }
}
