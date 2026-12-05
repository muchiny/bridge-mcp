//! The files of the machine that runs the bridge, and who may name one.
//!
//! A tool call names a file of this machine in two ways. `save_output`, an
//! argument of most tools, writes the output of the call to a path. And a few
//! tools exist for a local file: an upload reads one, a download writes one,
//! the replay of a recording reads one.
//!
//! Over stdio, on the daemon socket and in the CLI, the caller is the user the
//! bridge runs as, or a program of theirs: the path is theirs to name. A
//! request with no session is the Streamable HTTP transport. Its caller is a
//! client on the network, held to the hosts of the configuration, and it names
//! no file of this machine. [`refused`] is that rule, and
//! `McpServer::handle_tools_call` applies it before anything of the call runs.
//!
//! A tool call also opens a port. `ssh_tunnel_create` listens on this
//! machine; `ssh_k8s_port_forward` and `ssh_traefik_introspect` run a
//! `kubectl port-forward` that listens on the host for at most 30 seconds,
//! and the host is this machine when a host entry names it. A request with
//! no session runs none of them, under the same rule.
//!
//! The rule is a list. The tests of this module read the handlers and the
//! schemas for a local file or a port the list does not account for: they
//! catch a tool added under the names and the calls they know, and nothing
//! else.

use serde_json::Value;

/// The argument that writes the output of a call to a file of this machine.
const SAVE_OUTPUT: &str = "save_output";

/// The tools that exist to read or write a file of this machine, each with
/// the argument that names it.
const LOCAL_FILE_TOOLS: &[(&str, &str)] = &[
    ("ssh_download", "`local_path`"),
    ("ssh_recording_replay", "`file_path`"),
    ("ssh_recording_verify", "`file_path`"),
    ("ssh_sync", "`source` or `destination`"),
    ("ssh_upload", "`local_path`"),
];

/// The tools that open a port, each with the argument that names it.
pub(crate) const LOCAL_PORT_TOOLS: &[(&str, &str)] = &[
    ("ssh_k8s_port_forward", "`ports`"),
    ("ssh_traefik_introspect", "`api_port`"),
    ("ssh_tunnel_create", "`local_port`"),
];

/// The tool whose entries each give their content or the local file to send.
const FILES_WRITE: &str = "ssh_files_write";

/// Why a call is refused to a request with no session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The argument that names a file of this machine.
    Names(&'static str),
    /// Arguments given by position. A handler reads an array as its
    /// arguments in order, `save_output` among them, where this module reads
    /// them by name.
    ByPosition,
    /// The argument that names the port the tool opens.
    Binds(&'static str),
}

impl Refused {
    /// What the caller of `tool` is answered.
    pub(crate) fn message(self, tool: &str) -> String {
        let why = match self {
            Self::Binds(argument) => {
                return format!(
                    "`{tool}` was not run: {argument} opens a port, and a request with no \
                     session (the Streamable HTTP transport) opens none. Call it over \
                     stdio, the daemon socket or the CLI."
                );
            }
            Self::Names(argument) => {
                format!("{argument} names a file of the machine that runs the bridge")
            }
            Self::ByPosition => "its arguments are not a JSON object, so what they name on the \
                                 machine that runs the bridge cannot be told"
                .to_string(),
        };
        format!(
            "`{tool}` was not run: {why}, and a request with no session (the Streamable HTTP \
             transport) names no file of that machine. Call it over stdio, the daemon socket \
             or the CLI. To shorten an output rather than save it, use `jq_filter`, `columns`, \
             `limit` or `ssh_output_fetch`."
        )
    }
}

/// Whether the call of `tool` with `arguments` names a file of the machine
/// that runs the bridge or opens a port, and by what.
///
/// `tool` is the name the registry is asked for and `arguments` the value the
/// handler parses: what this function reads is what the handler reads.
pub(crate) fn refused(tool: &str, arguments: Option<&Value>) -> Option<Refused> {
    if let Some((_, argument)) = LOCAL_FILE_TOOLS.iter().find(|(name, _)| *name == tool) {
        return Some(Refused::Names(argument));
    }
    if let Some((_, argument)) = LOCAL_PORT_TOOLS.iter().find(|(name, _)| *name == tool) {
        return Some(Refused::Binds(argument));
    }
    let arguments = match arguments {
        None | Some(Value::Null) => return None,
        Some(Value::Object(arguments)) => arguments,
        Some(_) => return Some(Refused::ByPosition),
    };
    if arguments
        .get(SAVE_OUTPUT)
        .is_some_and(|path| !path.is_null())
    {
        return Some(Refused::Names("`save_output`"));
    }
    if tool == FILES_WRITE {
        return sends_a_local_file(arguments.get("files")?);
    }
    None
}

/// Whether an entry of the `files` of `ssh_files_write` sends a local file.
///
/// An entry that is not an object is read by position, like arguments.
fn sends_a_local_file(files: &Value) -> Option<Refused> {
    files.as_array()?.iter().find_map(|entry| match entry {
        Value::Object(entry) => entry
            .get("local_path")
            .is_some_and(|path| !path.is_null())
            .then_some(Refused::Names("`files[].local_path`")),
        _ => Some(Refused::ByPosition),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use serde_json::json;

    use super::*;

    #[test]
    fn save_output_is_refused_on_any_tool_unless_it_is_null() {
        for tool in ["ssh_tail", "ssh_exec_multi", "a_tool_added_next_month"] {
            for path in [json!("/home/u/.bashrc"), json!(""), json!(7), json!({})] {
                assert_eq!(
                    refused(tool, Some(&json!({ "host": "h", "save_output": path }))),
                    Some(Refused::Names("`save_output`")),
                    "{tool} {path}"
                );
            }
            assert_eq!(
                refused(tool, Some(&json!({ "host": "h", "save_output": null }))),
                None
            );
            assert_eq!(refused(tool, Some(&json!({ "host": "h" }))), None);
            assert_eq!(refused(tool, Some(&Value::Null)), None);
            assert_eq!(refused(tool, None), None);
        }
    }

    /// A handler reads an array as its arguments in order: `["h", "/x"]` would
    /// reach `save_output` with no key to find it by.
    #[test]
    fn arguments_given_by_position_are_refused() {
        for arguments in [
            json!(["h", "/var/log/x", "/home/u/.bashrc"]),
            json!("h"),
            json!(1),
        ] {
            assert_eq!(
                refused("ssh_tail", Some(&arguments)),
                Some(Refused::ByPosition),
                "{arguments}"
            );
        }
    }

    #[test]
    fn a_tool_made_for_a_local_file_is_refused_whatever_its_arguments() {
        for (tool, argument) in LOCAL_FILE_TOOLS {
            for arguments in [None, Some(json!({})), Some(json!({ "host": "h" }))] {
                assert_eq!(
                    refused(tool, arguments.as_ref()),
                    Some(Refused::Names(argument)),
                    "{tool}"
                );
            }
        }
        // The name is the one the registry is asked for, to the letter.
        assert_eq!(refused("SSH_UPLOAD", Some(&json!({}))), None);
    }

    #[test]
    fn a_tool_that_opens_a_port_is_refused_whatever_its_arguments() {
        for (tool, argument) in LOCAL_PORT_TOOLS {
            for arguments in [
                None,
                Some(json!({})),
                Some(json!(["h", 8080])),
                Some(json!({ "host": "h", "save_output": "/tmp/x" })),
            ] {
                assert_eq!(
                    refused(tool, arguments.as_ref()),
                    Some(Refused::Binds(argument)),
                    "{tool}"
                );
            }
        }
        // Listing and closing the tunnels of this process opens nothing.
        for tool in ["ssh_tunnel_list", "ssh_tunnel_close"] {
            assert_eq!(refused(tool, Some(&json!({ "host": "h" }))), None, "{tool}");
        }
    }

    #[test]
    fn files_write_is_refused_for_a_local_file_and_served_for_content() {
        let content_only = json!({ "host": "h", "files": [
            { "remote_path": "/etc/a", "content": "a" },
            { "remote_path": "/etc/b", "content": "b", "local_path": null },
        ]});
        assert_eq!(refused(FILES_WRITE, Some(&content_only)), None);

        let one_local = json!({ "host": "h", "files": [
            { "remote_path": "/etc/a", "content": "a" },
            { "remote_path": "/etc/b", "local_path": "/home/u/.ssh/id_ed25519" },
        ]});
        assert_eq!(
            refused(FILES_WRITE, Some(&one_local)),
            Some(Refused::Names("`files[].local_path`"))
        );

        let by_position = json!({ "host": "h", "files": [
            ["/etc/b", null, "/home/u/.ssh/id_ed25519"],
        ]});
        assert_eq!(
            refused(FILES_WRITE, Some(&by_position)),
            Some(Refused::ByPosition)
        );

        // No `files`, or one that no handler reads as a list: nothing is sent.
        assert_eq!(refused(FILES_WRITE, Some(&json!({ "host": "h" }))), None);
        assert_eq!(
            refused(FILES_WRITE, Some(&json!({ "host": "h", "files": "x" }))),
            None
        );
        // Another tool may call an argument `files`.
        assert_eq!(refused("ssh_tail", Some(&one_local)), None);
    }

    #[test]
    fn the_answer_names_the_tool_and_the_argument_and_never_a_path() {
        let named = Refused::Names("`save_output`").message("ssh_tail");
        assert!(named.starts_with("`ssh_tail` was not run: `save_output` names a file"));
        assert!(named.contains("Streamable HTTP"), "{named}");
        let by_position = Refused::ByPosition.message("ssh_tail");
        assert!(
            by_position.contains("are not a JSON object"),
            "{by_position}"
        );
        assert_ne!(named, by_position);
        let binds = Refused::Binds("`local_port`").message("ssh_tunnel_create");
        assert!(
            binds.starts_with("`ssh_tunnel_create` was not run: `local_port` opens a port"),
            "{binds}"
        );
        assert!(binds.contains("Streamable HTTP"), "{binds}");
        assert!(
            !binds.contains("names a file") && !binds.contains("jq_filter"),
            "{binds}"
        );
    }

    /// The production code of a tool file: what comes before its `mod tests`.
    /// A `#[cfg(test)]` item above that module (a helper of the tests) is
    /// read with it, so the scan may read more than the production code,
    /// never less.
    fn production_of(source: &str) -> &str {
        source.split("\nmod tests").next().unwrap_or(source)
    }

    /// The handler files whose production code makes one of `calls`.
    fn handlers_that_call(calls: &[&str]) -> BTreeSet<String> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp/tool_handlers");
        std::fs::read_dir(&dir)
            .expect("the tool_handlers directory")
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                let source = std::fs::read_to_string(&path).ok()?;
                let production = production_of(&source);
                calls
                    .iter()
                    .any(|call| production.contains(call))
                    .then(|| path.file_stem()?.to_str().map(str::to_string))
                    .flatten()
            })
            .collect()
    }

    /// Every call by which a handler opens, creates or lists something on
    /// this machine, as the handlers spell them today.
    const LOCAL_FILE_CALLS: &[&str] = &[
        "std::fs",
        "tokio::fs",
        "std::{fs",
        "tokio::{fs",
        "fs::read",
        "fs::write",
        "fs::copy",
        "fs::rename",
        "fs::remove",
        "File::open",
        "File::create",
        "OpenOptions",
        "read_to_string",
        "create_dir",
        "PathBuf::from(&args",
        "Path::new(&args",
        "upload_file",
        "download_file",
        "upload_directory",
        "download_directory",
        "replay_recording",
        "verify_recording",
    ];

    /// THE LIST IS THE CONTRACT. A handler that reaches a file of this
    /// machine does it through `save_output_to_file`, which `save_output`
    /// feeds, or is one of the tools this module refuses by name. A handler
    /// added with a local file under another argument fails here, as long as
    /// it reaches the file by a call of `LOCAL_FILE_CALLS`: the scan knows
    /// those spellings and no other.
    #[test]
    fn a_handler_that_reaches_a_local_file_is_one_this_module_refuses() {
        let by_save_output = handlers_that_call(&["save_output_to_file"]);
        let mut by_name: BTreeSet<String> = LOCAL_FILE_TOOLS
            .iter()
            .map(|(tool, _)| (*tool).to_string())
            .collect();
        by_name.insert(FILES_WRITE.to_string());

        let mut reach_a_file = handlers_that_call(LOCAL_FILE_CALLS);
        // The helpers themselves: `save_output_to_file` is defined there.
        assert!(
            reach_a_file.remove("utils"),
            "the scan no longer sees utils.rs"
        );
        assert_eq!(
            reach_a_file, by_name,
            "a handler reaches a file of this machine by an argument that a request with no \
             session may still name: refuse it in `local_paths`"
        );

        // Who writes through `save_output` deserializes that argument, so the
        // rule on its name covers it.
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp/tool_handlers");
        for handler in by_save_output.iter().filter(|name| *name != "utils") {
            let source =
                std::fs::read_to_string(dir.join(format!("{handler}.rs"))).expect("a handler file");
            assert!(
                production_of(&source).contains("save_output: Option<String>"),
                "{handler} writes a local file from an argument that is not `save_output`"
            );
        }
        assert!(
            by_save_output.len() > 5,
            "the scan no longer sees the direct handlers"
        );
    }

    /// Every call by which a handler opens a port, as the handlers spell them
    /// today: a listener of this machine, or the builder of a
    /// `kubectl port-forward`.
    const LOCAL_PORT_CALLS: &[&str] = &[
        "TcpListener",
        "UdpSocket",
        "UnixListener",
        "build_port_forward_command",
        "build_traefik_introspect_command",
    ];

    /// THE LIST IS THE CONTRACT, for ports too. A handler that opens one by
    /// a call of `LOCAL_PORT_CALLS` is one this module refuses by name: the
    /// scan knows those spellings and no other.
    #[test]
    fn a_handler_that_opens_a_port_is_one_this_module_refuses() {
        let by_name: BTreeSet<String> = LOCAL_PORT_TOOLS
            .iter()
            .map(|(tool, _)| (*tool).to_string())
            .collect();
        assert_eq!(
            handlers_that_call(LOCAL_PORT_CALLS),
            by_name,
            "a handler opens a port that a request with no session may still open: refuse it \
             in `local_paths`"
        );
    }

    /// A tool whose schema declares a `local_port` is refused by name.
    #[test]
    fn a_schema_that_declares_a_local_port_belongs_to_a_refused_tool() {
        let registry = crate::mcp::registry::create_all_enabled_registry();
        let declaring: BTreeSet<String> = registry
            .list_tools()
            .into_iter()
            .filter(|tool| {
                tool.input_schema
                    .pointer("/properties/local_port")
                    .is_some()
            })
            .map(|tool| tool.name)
            .collect();
        assert!(
            declaring.contains("ssh_tunnel_create"),
            "the scan sees no local_port: {declaring:?}"
        );
        for tool in &declaring {
            assert!(
                LOCAL_PORT_TOOLS.iter().any(|(name, _)| name == tool),
                "{tool} declares a local_port and is not refused"
            );
        }
    }

    /// The control of the scans above: it tells production from tests, it
    /// reads the code that follows a helper of the tests, and it sees a call
    /// it is given.
    #[test]
    fn the_scan_reads_production_code_only() {
        let source = "fn run() { tokio::fs::read(path) }\n#[cfg(test)]\nmod tests { std::fs }";
        assert!(production_of(source).contains("tokio::fs"));
        assert!(!production_of(source).contains("std::fs"));
        let after_a_helper = "#[cfg(test)]\nfn helper() {}\nfn run() { fs::write(path) }\n\
                              #[cfg(test)]\nmod tests { std::fs }";
        assert!(production_of(after_a_helper).contains("fs::write"));
        assert!(!production_of(after_a_helper).contains("std::fs"));
        assert!(handlers_that_call(&["fn context_with_target"]).contains("utils"));
        assert!(handlers_that_call(&["fn save_output_to_file"]).contains("utils"));
        assert!(handlers_that_call(&["no handler spells this"]).is_empty());
    }

    /// The properties a schema may use for a path of this machine. A tool
    /// that declares one is refused by name, whatever its handler calls.
    #[test]
    fn a_schema_that_declares_a_local_path_belongs_to_a_refused_tool() {
        let registry = crate::mcp::registry::create_all_enabled_registry();
        let mut declaring = BTreeSet::new();
        for tool in registry.list_tools() {
            let Some(properties) = tool
                .input_schema
                .get("properties")
                .and_then(Value::as_object)
            else {
                continue;
            };
            if properties.keys().any(|name| {
                name.starts_with("local_") && name != "local_port" || name == "file_path"
            }) {
                declaring.insert(tool.name.clone());
            }
            let nested = properties
                .get("files")
                .and_then(|files| files.pointer("/items/properties/local_path"));
            if nested.is_some() {
                declaring.insert(tool.name.clone());
            }
        }
        let mut refused_by_name: BTreeSet<String> = LOCAL_FILE_TOOLS
            .iter()
            .map(|(tool, _)| (*tool).to_string())
            .collect();
        refused_by_name.insert(FILES_WRITE.to_string());
        // `ssh_sync` names its local side `source` or `destination`.
        refused_by_name.remove("ssh_sync");
        assert_eq!(declaring, refused_by_name);
    }
}
