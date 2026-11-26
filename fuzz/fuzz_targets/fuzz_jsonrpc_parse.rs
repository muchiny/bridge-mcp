#![no_main]

use std::sync::{Arc, OnceLock};

use bridge_mcp::Config;
use bridge_mcp::config::MINIMAL_DEFAULT_GROUPS;
use bridge_mcp::mcp::McpServer;
use bridge_mcp::mcp::protocol::PROTOCOL_VERSION;
use bridge_mcp_fuzz::stream::Connection;
use libfuzzer_sys::fuzz_target;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::{Value, json};

// One line, as a client writes it on stdin or on the daemon socket, given to
// a connection served the way production serves one.
//
// The line is read by the official SDK now, not by a parser of this project.
// What this target holds the server to did not change with the reader:
//
// - Whatever the line is, the connection goes on. The request that follows it
//   is answered.
// - A line is answered with a result only when it is one JSON-RPC request, as
//   a strict reader sees it: a JSON object in which `jsonrpc`, `id` and
//   `method` each appear exactly once.
//
// The second is where two readers of the same bytes used to disagree. On
// `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call",…}` a
// reader that keeps the last of two members runs a call, while anything that
// reads the first one (a proxy, an audit log, a policy layer) saw a listing.
// And `["2.0",1,"tools/call",{…}]` fills a derived struct by position: a
// complete, dispatchable call that names no member at all. Both are in the
// seeds.
//
// The oracle reads the line on its own, through `serde_json`'s map access,
// which hands over every member in turn: a `Value` would already have dropped
// the first of two members with the same name.

struct Fixture {
    runtime: tokio::runtime::Runtime,
    server: Arc<McpServer>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        // No tool: this target is about how a line is read, and a line that
        // is a well-formed `tools/call` must find nothing to run on the
        // machine that fuzzes. Audit off: it is on by default, its default
        // path is the operator's real `audit.log`, and `retain_days` deletes
        // archives.
        let mut config = Config::default();
        config.audit.enabled = false;
        for group in MINIMAL_DEFAULT_GROUPS {
            config.tool_groups.groups.insert((*group).to_owned(), false);
        }
        let (server, _audit_task) = McpServer::new(config);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("current-thread runtime");
        Fixture {
            runtime,
            server: Arc::new(server),
        }
    })
}

/// The names of the members of `line`, in order and with their repetitions,
/// when `line` is one JSON object and nothing else.
fn members_of(line: &[u8]) -> Option<Vec<String>> {
    struct Members;

    impl<'de> Visitor<'de> for Members {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Vec<String>, A::Error> {
            let mut names = Vec::new();
            while let Some(name) = map.next_key::<String>()? {
                map.next_value::<IgnoredAny>()?;
                names.push(name);
            }
            Ok(names)
        }
    }

    let mut reader = serde_json::Deserializer::from_slice(line);
    let names = reader.deserialize_map(Members).ok()?;
    reader.end().ok()?;
    Some(names)
}

/// An id the line cannot have given to a request of its own: a number whose
/// digits are nowhere in it. (An id is an integer or a string, and JSON has
/// one spelling for an integer.)
fn probe_id(line: &[u8]) -> u64 {
    let mut id = 4_000_000_000_u64;
    loop {
        let digits = id.to_string();
        if !line
            .windows(digits.len())
            .any(|window| window == digits.as_bytes())
        {
            return id;
        }
        id += 1;
    }
}

fuzz_target!(|data: &[u8]| {
    // One line: a newline would end it and begin another message.
    if data.iter().any(|byte| matches!(byte, b'\n' | b'\r')) {
        return;
    }
    let fixture = fixture();
    fixture.runtime.block_on(async {
        let mut connection = Connection::open(Arc::clone(&fixture.server));
        connection.write_line(data).await;

        let envelope = json!({ "_meta": {
            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
        } });
        let (mut written, probe) = connection
            .request(&json!(probe_id(data)), "server/discover", Some(&envelope))
            .await;
        assert!(
            probe["result"].is_object(),
            "the connection stopped serving after the line: {probe}"
        );
        // The answer to the line may come after the probe's: read on until
        // the server has ended the connection.
        written.extend(connection.close().await);

        let results: Vec<&Value> = written
            .iter()
            .filter(|message| message.get("result").is_some())
            .collect();
        assert!(
            results.len() <= 1,
            "one line was given {} results: {results:?}",
            results.len()
        );
        if let Some(result) = results.first() {
            let members = members_of(data).unwrap_or_else(|| {
                panic!("a result was given to a line that is not one JSON object: {result}")
            });
            for name in ["jsonrpc", "id", "method"] {
                let given = members.iter().filter(|member| *member == name).count();
                assert_eq!(
                    given, 1,
                    "a result was given to a line with {given} `{name}` members: {result}"
                );
            }
            let params = members.iter().filter(|member| *member == "params").count();
            assert!(
                params <= 1,
                "a result was given to a line with {params} `params` members: {result}"
            );
        }
    });
});
