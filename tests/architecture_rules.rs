//! Architecture Enforcement Tests
//!
//! Verifies that the hexagonal architecture boundaries are respected:
//! - Domain layer must NOT import from adapters (ssh, mcp, config loader/watcher)
//! - Ports layer must NOT import from adapters (mcp)
//!
//! Known exceptions are documented and allowlisted to prevent new violations
//! while acknowledging existing intentional couplings.

#![expect(
    clippy::arithmetic_side_effects,
    reason = "test code computes in the open, and the test profile fails a test that overflows"
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Collect all `.rs` files under a directory recursively.
fn collect_rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !dir.is_dir() {
        return files;
    }
    for entry in std::fs::read_dir(dir).expect("failed to read directory") {
        let entry = entry.expect("failed to read dir entry");
        let path = entry.path();
        if path.is_dir() {
            files.extend(collect_rs_files(&path));
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
    files
}

/// Extract all `use crate::` lines from a file, returning (line number, line content) pairs.
///
/// **This sees only `use` lines, so an INLINE path crosses every boundary
/// below unseen** — `crate::mcp::some_fn()` in the middle of an expression is
/// invisible here. That is not hypothetical: the audit-honesty wave moved
/// three types out of `src/mcp/` citing `domain_must_not_import_mcp_adapter`,
/// and the domain call the move exists to allow is itself an inline
/// `crate::security::…` path, so the rule was right and this test was green
/// for another reason.
///
/// **Measured, and deliberately NOT fixed here.** Widening the filter to
/// `trimmed.contains("crate::")` and the prefixes to bare paths was tried:
/// the five `domain_*` rules and `ports_must_not_import_cli` stay green — so
/// the wave's own justification holds under the stronger check — and exactly
/// one rule reddens, `ports_must_not_import_mcp_adapter`, on **14**
/// pre-existing inline `crate::mcp::protocol` / `crate::mcp::logger` /
/// `crate::mcp::progress` paths in `src/ports/tools.rs` (a file no commit of
/// that wave touched). Closing that is an architecture decision about
/// `ToolContext`, not a test fix, so it goes to the plan rather than being
/// smuggled in behind an allowlist entry.
fn extract_crate_imports(path: &Path) -> Vec<(usize, String)> {
    let content = std::fs::read_to_string(path).expect("failed to read file");
    content
        .lines()
        .enumerate()
        .filter(|(_, line)| {
            let trimmed = line.trim();
            !trimmed.starts_with("//") && trimmed.starts_with("use crate::")
        })
        .map(|(num, line)| (num + 1, line.trim().to_string()))
        .collect()
}

/// An allowlisted exception to architecture rules.
struct Allowlisted {
    file_suffix: &'static str,
    import_fragment: &'static str,
}

/// Check for forbidden imports, excluding allowlisted exceptions.
fn check_forbidden_imports(
    files: &[PathBuf],
    forbidden_prefixes: &[&str],
    allowlist: &[Allowlisted],
) -> BTreeMap<String, Vec<(usize, String)>> {
    let mut violations = BTreeMap::new();

    for file in files {
        let imports = extract_crate_imports(file);
        let file_str = file.display().to_string();

        let file_violations: Vec<(usize, String)> = imports
            .into_iter()
            .filter(|(_, line)| {
                let is_forbidden = forbidden_prefixes
                    .iter()
                    .any(|prefix| line.contains(prefix));
                if !is_forbidden {
                    return false;
                }
                // Check if this violation is allowlisted
                let is_allowed = allowlist
                    .iter()
                    .any(|a| file_str.ends_with(a.file_suffix) && line.contains(a.import_fragment));
                !is_allowed
            })
            .collect();

        if !file_violations.is_empty() {
            let relative = file
                .strip_prefix(env!("CARGO_MANIFEST_DIR"))
                .unwrap_or(file);
            violations.insert(relative.display().to_string(), file_violations);
        }
    }

    violations
}

fn format_violations(violations: &BTreeMap<String, Vec<(usize, String)>>) -> String {
    let mut msg = String::new();
    for (file, lines) in violations {
        for (line_num, line) in lines {
            use std::fmt::Write;
            let _ = writeln!(msg, "  {file}:{line_num}: {line}");
        }
    }
    msg
}

// ─── Domain layer rules ────────────────────────────────────────────

#[test]
fn domain_must_not_import_ssh_adapter() {
    let domain_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/domain");
    let files = collect_rs_files(&domain_dir);
    assert!(!files.is_empty(), "No domain source files found");

    let violations = check_forbidden_imports(&files, &["use crate::ssh::"], &[]);
    assert!(
        violations.is_empty(),
        "Domain layer must not import from SSH adapter:\n{}",
        format_violations(&violations)
    );
}

#[test]
fn domain_must_not_import_mcp_adapter() {
    let domain_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/domain");
    let files = collect_rs_files(&domain_dir);

    let violations = check_forbidden_imports(&files, &["use crate::mcp::"], &[]);
    assert!(
        violations.is_empty(),
        "Domain layer must not import from MCP adapter:\n{}",
        format_violations(&violations)
    );
}

#[test]
fn domain_must_not_import_config_loader() {
    let domain_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/domain");
    let files = collect_rs_files(&domain_dir);

    let violations = check_forbidden_imports(
        &files,
        &["use crate::config::loader", "use crate::config::watcher"],
        &[],
    );
    assert!(
        violations.is_empty(),
        "Domain layer must not import config loader/watcher (adapter-level):\n{}",
        format_violations(&violations)
    );
}

#[test]
fn domain_must_not_import_cli() {
    let domain_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/domain");
    let files = collect_rs_files(&domain_dir);

    let violations = check_forbidden_imports(&files, &["use crate::cli::"], &[]);
    assert!(
        violations.is_empty(),
        "Domain layer must not import from CLI adapter:\n{}",
        format_violations(&violations)
    );
}

#[test]
fn domain_security_import_limited_to_execute_command() {
    // execute_command.rs is the use case that orchestrates security checks.
    // No OTHER domain file should import security.
    let domain_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/domain");
    let files = collect_rs_files(&domain_dir);

    let allowlist = &[Allowlisted {
        file_suffix: "execute_command.rs",
        import_fragment: "crate::security::",
    }];

    let violations = check_forbidden_imports(&files, &["use crate::security::"], allowlist);
    assert!(
        violations.is_empty(),
        "Only execute_command.rs may import from security (use case orchestration):\n{}",
        format_violations(&violations)
    );
}

// ─── Ports layer rules ─────────────────────────────────────────────

#[test]
fn ports_must_not_import_mcp_adapter() {
    let ports_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ports");
    let files = collect_rs_files(&ports_dir);
    assert!(!files.is_empty(), "No ports source files found");

    let violations = check_forbidden_imports(&files, &["use crate::mcp::"], &[]);
    assert!(
        violations.is_empty(),
        "Ports layer must not import from MCP adapter:\n{}",
        format_violations(&violations)
    );
}

#[test]
fn ports_must_not_import_cli() {
    let ports_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ports");
    let files = collect_rs_files(&ports_dir);

    let violations = check_forbidden_imports(&files, &["use crate::cli::"], &[]);
    assert!(
        violations.is_empty(),
        "Ports layer must not import from CLI adapter:\n{}",
        format_violations(&violations)
    );
}

// ─── Sanity checks ─────────────────────────────────────────────────

// ─── SDK boundary ──────────────────────────────────────────────────

/// The official SDK (`rmcp`) is held in two tiers.
///
/// What runs the protocol (the service, the transports, the handler trait,
/// the peers and the request contexts) is named by two files and no other:
/// `src/mcp/server/sdk.rs`, which binds the server to the SDK, and
/// `src/mcp/transport/http.rs`, which mounts its Streamable HTTP service
/// around the handler `sdk.rs` builds.
///
/// The SDK's model of the protocol (`rmcp::model::…` and `rmcp::ErrorData`:
/// messages, results and errors, which are data) is named by the closed
/// list [`SDK_MODEL_FILES`].
///
/// Unlike the rules above these read every line of code, not only the `use`
/// lines: an inline `rmcp::…` path counts. A file of the model tier writes
/// its imports `use rmcp::model::{…}` and `use rmcp::ErrorData`, one path a
/// line, so that the scan sees which tier each line belongs to.
const SDK_MACHINERY_FILES: [&str; 2] = ["src/mcp/server/sdk.rs", "src/mcp/transport/http.rs"];

/// The files that name the SDK's model of the protocol. A file enters this
/// list in the change that first makes it name the model, and the rule
/// fails an entry that no longer does.
const SDK_MODEL_FILES: [&str; 7] = [
    "src/mcp/notifications.rs",
    "src/mcp/progress.rs",
    "src/mcp/refusals.rs",
    "src/mcp/server.rs",
    "src/mcp/server/answer.rs",
    "src/mcp/server/sdk.rs",
    "src/mcp/transport/http.rs",
];

/// Which tier of the SDK a line of source names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SdkUse {
    /// Only `rmcp::model::…` and `rmcp::ErrorData`.
    Model,
    /// Anything else of the SDK.
    Machinery,
}

/// What `line` names of the SDK, if anything. A comment names nothing; a
/// line that names both tiers names the machinery, and so does one that
/// gives the crate another name, under which no line could be read.
fn sdk_use(line: &str) -> Option<SdkUse> {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let code = line.trim_start();
    if code.starts_with("//") {
        return None;
    }
    let renamed = code
        .match_indices("rmcp as ")
        .any(|(at, _)| !code[..at].chars().next_back().is_some_and(is_word));
    if renamed || code.starts_with("extern crate rmcp") {
        return Some(SdkUse::Machinery);
    }
    let mut named = None;
    for (at, path) in code.match_indices("rmcp::") {
        // `armcp::x` is another name: a path starts a word.
        if code[..at].chars().next_back().is_some_and(is_word) {
            continue;
        }
        let rest = &code[at + path.len()..];
        let model = rest.starts_with("model::")
            || rest
                .strip_prefix("ErrorData")
                .is_some_and(|after| !after.starts_with(is_word));
        if !model {
            return Some(SdkUse::Machinery);
        }
        named = Some(SdkUse::Model);
    }
    named
}

/// The lines of every file of `src/` that name `tier` of the SDK, by file.
fn sdk_uses(tier: SdkUse) -> BTreeMap<String, Vec<(usize, String)>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut uses = BTreeMap::new();
    for file in collect_rs_files(&root.join("src")) {
        let content = std::fs::read_to_string(&file).expect("failed to read a source file");
        let found: Vec<(usize, String)> = content
            .lines()
            .enumerate()
            .filter(|(_, line)| sdk_use(line) == Some(tier))
            .map(|(index, line)| (index + 1, line.trim().to_string()))
            .collect();
        if !found.is_empty() {
            let relative = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .display()
                .to_string();
            uses.insert(relative, found);
        }
    }
    uses
}

/// Hold `tier` of the SDK to the files of `allowed`: no other file names
/// it, and each of them does, so that a list keeps no entry it no longer
/// needs.
fn assert_sdk_tier_is_held(tier: SdkUse, allowed: &[&str], rule: &str) {
    let mut uses = sdk_uses(tier);
    for file in allowed {
        assert!(
            uses.remove(*file).is_some(),
            "{file} no longer names this tier of the SDK ({tier:?}): take it off the list"
        );
    }
    assert!(uses.is_empty(), "{rule}:\n{}", format_violations(&uses));
}

#[test]
fn the_sdk_is_driven_only_by_its_binding_and_the_http_transport() {
    assert_sdk_tier_is_held(
        SdkUse::Machinery,
        &SDK_MACHINERY_FILES,
        "The SDK must be driven only by its binding and the HTTP transport",
    );
}

#[test]
fn the_model_of_the_sdk_is_named_by_a_closed_list_of_files() {
    assert_sdk_tier_is_held(
        SdkUse::Model,
        &SDK_MODEL_FILES,
        "The SDK's model must be named only by the files of SDK_MODEL_FILES",
    );
}

/// The scan tells the two tiers of the SDK apart, and a comment from code.
#[test]
fn the_sdk_scan_reads_a_line_as_the_rules_mean_it() {
    let read = [
        (
            "use rmcp::model::{ErrorCode, RequestId};",
            Some(SdkUse::Model),
        ),
        (
            "    ) -> Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {",
            Some(SdkUse::Model),
        ),
        ("use rmcp::ErrorData;", Some(SdkUse::Model)),
        (
            "use rmcp::{ErrorData, ServerHandler};",
            Some(SdkUse::Machinery),
        ),
        (
            "use rmcp::service::{Peer, RequestContext};",
            Some(SdkUse::Machinery),
        ),
        (
            "    fn x(e: rmcp::model::ErrorCode, p: rmcp::Peer<R>) {}",
            Some(SdkUse::Machinery),
        ),
        ("use rmcp::ErrorDataExt;", Some(SdkUse::Machinery)),
        ("// use rmcp::service::Peer;", None),
        ("    /// See `rmcp::model::Tool`.", None),
        ("use crate::mcp::notifications::Outbox;", None),
        ("let x = armcp::service::y();", None),
        ("use rmcp as sdk;", Some(SdkUse::Machinery)),
        ("use ::rmcp as sdk;", Some(SdkUse::Machinery)),
        ("extern crate rmcp;", Some(SdkUse::Machinery)),
        ("use rmcp::model as sdk;", Some(SdkUse::Machinery)),
        ("let small = armcp as u8;", None),
    ];
    for (line, expected) in read {
        assert_eq!(sdk_use(line), expected, "{line}");
    }
}

#[test]
fn architecture_file_counts_sanity_check() {
    let domain_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/domain");
    let ports_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ports");

    let domain_files = collect_rs_files(&domain_dir);
    let ports_files = collect_rs_files(&ports_dir);

    // Domain should have 35+ files (use cases + supporting modules)
    assert!(
        domain_files.len() >= 35,
        "Expected at least 35 domain files, found {}. Directory structure may have changed.",
        domain_files.len()
    );

    // Ports should have at least 2 files
    assert!(
        ports_files.len() >= 2,
        "Expected at least 2 ports files, found {}. Directory structure may have changed.",
        ports_files.len()
    );
}

// ─── System calls ──────────────────────────────────────────────────

/// Whether `line` names the crate `nix`: a path `nix::…` that no letter,
/// digit or underscore precedes (so `unix::` is not it), outside a comment.
fn names_nix(line: &str) -> bool {
    let code = line.trim_start();
    if code.starts_with("//") {
        return false;
    }
    code.match_indices("nix::").any(|(at, _)| {
        code.get(..at)
            .and_then(|before| before.chars().next_back())
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
    })
}

/// The `unsafe` of the system calls the daemon needs (who this process
/// runs as, a signal, an open that does not follow a link) is in `nix`, and
/// one file of this crate names it: `src/os.rs`. Every other file asks that
/// one, so what the crate asks of the system is read in one place.
#[test]
fn nix_is_named_by_src_os_rs_alone() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut named: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
    for file in collect_rs_files(&root.join("src")) {
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<(usize, String)> = text
            .lines()
            .enumerate()
            .filter(|(_, line)| names_nix(line))
            .map(|(number, line)| (number + 1, line.trim().to_string()))
            .collect();
        if !lines.is_empty() {
            let relative = file.strip_prefix(root).unwrap().display().to_string();
            named.insert(relative, lines);
        }
    }
    let os = named.remove("src/os.rs");
    assert!(
        os.is_some_and(|lines| lines.len() >= 3),
        "src/os.rs is where nix is named: the scan found it nowhere"
    );
    assert!(
        named.is_empty(),
        "nix is named outside src/os.rs:\n{}",
        format_violations(&named)
    );
}

/// The scan reads a path of `nix`, and not a word that ends with the same
/// letters or a comment about it.
#[test]
fn the_nix_scan_reads_a_line_as_the_rule_means_it() {
    assert!(names_nix("    nix::unistd::geteuid().as_raw()"));
    assert!(names_nix("    use nix::sys::signal::{Signal, kill};"));
    assert!(names_nix(
        "    let flags = (nix::fcntl::OFlag::O_NOFOLLOW).bits();"
    ));
    assert!(!names_nix("use std::os::unix::fs::MetadataExt;"));
    assert!(!names_nix("    let x = my_nix::f();"));
    assert!(!names_nix("    // nix::unistd::geteuid is the call"));
    assert!(!names_nix("    /// asks `nix::unistd`"));
}

// ─── Filters of a caller ───────────────────────────────────────────

/// Whether `line` names `word` as a whole identifier (no letter, digit or
/// underscore on either side), outside a comment.
fn names_identifier(line: &str, word: &str) -> bool {
    let code = line.trim_start();
    if code.starts_with("//") {
        return false;
    }
    let part_of_a_word = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices(word).any(|(at, _)| {
        let before = code.get(..at).and_then(|text| text.chars().next_back());
        let after = code
            .get(at + word.len()..)
            .and_then(|text| text.chars().next());
        !before.is_some_and(part_of_a_word) && !after.is_some_and(part_of_a_word)
    })
}

/// The files of `src/` whose code names one of `words`, with those lines.
fn files_naming(words: &[&str]) -> BTreeMap<String, Vec<(usize, String)>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut named = BTreeMap::new();
    for file in collect_rs_files(&root.join("src")) {
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<(usize, String)> = text
            .lines()
            .enumerate()
            .filter(|(_, line)| words.iter().any(|word| names_identifier(line, word)))
            .map(|(number, line)| (number + 1, line.trim().to_string()))
            .collect();
        if !lines.is_empty() {
            let relative = file.strip_prefix(root).unwrap().display().to_string();
            named.insert(relative, lines);
        }
    }
    named
}

/// A caller's filter runs in a filter process only (`src/filter_process/`):
/// the engine is reached through `filter_json`, `filter_each` and
/// `filter_yaml`, which the domain files define and the child alone calls.
/// A call anywhere else would run a filter in the bridge, where a filter
/// that never ends or overflows its stack takes the whole process.
#[test]
fn a_filter_runs_in_the_filter_process_alone() {
    let mut named = files_naming(&["filter_json", "filter_each", "filter_yaml"]);
    for file in [
        "src/domain/jq_filter.rs",
        "src/domain/yq_filter.rs",
        "src/filter_process/child.rs",
    ] {
        assert!(
            named.remove(file).is_some(),
            "the scan found nothing in {file}"
        );
    }
    assert!(
        named.is_empty(),
        "the jq engine is called outside the filter process:\n{}",
        format_violations(&named)
    );
}

// ─── The config of a running server ────────────────────────────────

/// The config file is watched by `McpServer::serve` alone, for the stdio
/// server (the daemon gives it no path), never by the HTTP transport:
/// `http::serve` checks the
/// confirmation policy once, at start (`refuse_unconfirmed_destructive`),
/// and a reload could otherwise turn it off under a server that
/// authenticates nobody. A file that starts a watcher joins this list in
/// the change that runs that check again on reload.
#[test]
fn the_config_is_watched_by_mcp_server_serve_alone() {
    let mut named = files_naming(&["ConfigWatcher", "spawn_config_watcher"]);
    for file in [
        "src/config/mod.rs",
        "src/config/watcher.rs",
        "src/mcp/server.rs",
    ] {
        assert!(
            named.remove(file).is_some(),
            "the scan found nothing in {file}"
        );
    }
    assert!(
        named.is_empty(),
        "a config watcher is named outside McpServer::serve:\n{}",
        format_violations(&named)
    );
}

/// The jq engine is named by one file, the one that confines it.
#[test]
fn jaq_is_named_by_the_jq_filter_alone() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut named: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
    for file in collect_rs_files(&root.join("src")) {
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<(usize, String)> = text
            .lines()
            .enumerate()
            .filter(|(_, line)| {
                let code = line.trim_start();
                !code.starts_with("//") && code.contains("jaq_")
            })
            .map(|(number, line)| (number + 1, line.trim().to_string()))
            .collect();
        if !lines.is_empty() {
            let relative = file.strip_prefix(root).unwrap().display().to_string();
            named.insert(relative, lines);
        }
    }
    assert!(
        named.remove("src/domain/jq_filter.rs").is_some(),
        "the scan found jaq nowhere"
    );
    assert!(
        named.is_empty(),
        "jaq is named outside src/domain/jq_filter.rs:\n{}",
        format_violations(&named)
    );
}

/// The filter process holds nothing of a session: no MCP, no CLI, no SSH,
/// nothing that reaches a host or a client.
#[test]
fn the_filter_process_imports_no_adapter() {
    let files = collect_rs_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src/filter_process"));
    assert!(
        files.len() >= 4,
        "src/filter_process holds {} files",
        files.len()
    );
    let violations = check_forbidden_imports(
        &files,
        &[
            "crate::mcp",
            "crate::cli",
            "crate::ssh",
            "crate::ports",
            "crate::security",
            "crate::config::loader",
        ],
        &[],
    );
    assert!(
        violations.is_empty(),
        "src/filter_process imports an adapter:\n{}",
        format_violations(&violations)
    );
}

#[test]
fn the_identifier_scan_reads_a_line_as_the_rule_means_it() {
    assert!(names_identifier(
        "    filter_json(&input, f, format, budget)",
        "filter_json"
    ));
    assert!(names_identifier(
        "use crate::domain::jq_filter::{OutputBudget, filter_json};",
        "filter_json"
    ));
    assert!(!names_identifier("    my_filter_json(x)", "filter_json"));
    assert!(!names_identifier("    filter_json_lines(x)", "filter_json"));
    assert!(!names_identifier(
        "    // filter_json(x) runs the engine",
        "filter_json"
    ));
    assert!(!names_identifier(
        "    /// see `filter_json`",
        "filter_json"
    ));
}

// ─── Kernel rules ──────────────────────────────────────────────────

/// The files of the kernel, the module file aside, in a stable order.
fn kernel_files() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/kernel");
    let mut files: Vec<PathBuf> = collect_rs_files(&dir)
        .into_iter()
        .filter(|file| file.file_name().is_some_and(|name| name != "mod.rs"))
        .collect();
    files.sort();
    assert!(
        !files.is_empty(),
        "src/kernel holds no file: the rules about it would check nothing"
    );
    files
}

/// A file of the kernel is read alone by the model checker, so it stands
/// alone: it names nothing of this crate, and imports nothing but the
/// standard library and, inside its own `tests` and `proofs` modules, itself.
///
/// This sees paths into the crate and `use` lines. A name of another crate
/// written inline is seen by `make kani`, which compiles each file alone.
#[test]
fn a_file_of_the_kernel_names_nothing_but_the_standard_library() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let leaves_the_file = |line: &str| {
        let code = line.trim_start();
        if code.starts_with("//") {
            return false;
        }
        let import = code
            .strip_prefix("pub use ")
            .or_else(|| code.strip_prefix("use "));
        let own_items = line.starts_with(' ') && code == "use super::*;";
        code.contains("crate::")
            || code.starts_with("extern crate")
            || code.starts_with("mod ") && code.ends_with(';')
            || import.is_some_and(|path| {
                !(path.starts_with("std::") || path.starts_with("core::") || own_items)
            })
    };

    let mut violations = BTreeMap::new();
    for file in kernel_files() {
        let content = std::fs::read_to_string(&file).expect("failed to read a kernel file");
        let found: Vec<(usize, String)> = content
            .lines()
            .enumerate()
            .filter(|(_, line)| leaves_the_file(line))
            .map(|(index, line)| (index + 1, line.trim().to_string()))
            .collect();
        if !found.is_empty() {
            let relative = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .display()
                .to_string();
            violations.insert(relative, found);
        }
    }
    assert!(
        violations.is_empty(),
        "A file of the kernel must stand alone:\n{}",
        format_violations(&violations)
    );

    // The control: the rule does see what it forbids.
    for line in [
        "use crate::error::Result;",
        "    let limit = crate::config::LIMIT;",
        "use serde_json::Value;",
        "use super::convert::elapsed_ms;",
        "pub use super::*;",
        "extern crate alloc;",
        "mod helper;",
    ] {
        assert!(leaves_the_file(line), "not seen: {line}");
    }
    for line in [
        "use std::time::Duration;",
        "use core::num::NonZeroU64;",
        "    use super::*;",
        "// use crate::error::Result;",
        "mod tests {",
    ] {
        assert!(!leaves_the_file(line), "refused: {line}");
    }
}

/// A file of the kernel is compiled, and is proved: the module declares it,
/// and it holds at least one harness under `cfg(kani)`. `make kani` refuses
/// a file without a harness too; this says so without Kani installed.
#[test]
fn a_file_of_the_kernel_is_declared_and_holds_a_proof() {
    let module =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/kernel/mod.rs"))
            .expect("failed to read src/kernel/mod.rs");

    for file in kernel_files() {
        let name = file
            .file_stem()
            .and_then(|stem| stem.to_str())
            .expect("a kernel file has a name");
        assert!(
            module
                .lines()
                .any(|line| line.trim() == format!("pub mod {name};")),
            "src/kernel/mod.rs does not declare `{name}`: the file is not compiled"
        );
        let content = std::fs::read_to_string(&file).expect("failed to read a kernel file");
        let harnesses = content
            .lines()
            .filter(|line| line.trim() == "#[kani::proof]")
            .count();
        assert!(harnesses > 0, "{name}.rs holds no #[kani::proof]");
        assert!(
            content.lines().any(|line| line.trim() == "#[cfg(kani)]"),
            "{name}.rs holds its harnesses outside `cfg(kani)`: a normal build would not compile"
        );
    }
}
