//! A filter in its process (`bridge-mcp filter-child`, the executable cargo
//! built for the integration tests): what stops a hostile filter, what the
//! process holds of the bridge, and that the bridge serves the next filter
//! whatever the last one did.

#![cfg(all(feature = "jq", feature = "cli"))]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use bridge_mcp::BridgeError;
use bridge_mcp::config::LimitsConfig;
use bridge_mcp::domain::data_reduction::DataReductionArgs;
use bridge_mcp::domain::output_kind::OutputKind;
use bridge_mcp::mcp::standard_tool::apply_reduction;

const MIB: usize = 1024 * 1024;

fn limits(command_timeout_seconds: u64, max_output_bytes: usize) -> LimitsConfig {
    LimitsConfig {
        command_timeout_seconds,
        max_output_bytes,
        ..LimitsConfig::default()
    }
}

/// Reduce `input` with `{argument: filter}`, as a tool whose output is `kind`.
async fn reduce(
    argument: &str,
    filter: &str,
    input: &str,
    kind: OutputKind,
    limits: &LimitsConfig,
) -> Result<String, BridgeError> {
    let _ =
        bridge_mcp::filter_process::use_program(PathBuf::from(env!("CARGO_BIN_EXE_bridge-mcp")));
    let mut args = serde_json::json!({ argument: filter });
    let dr = DataReductionArgs::extract(&mut args).expect("reduction arguments");
    let mut out = input.to_string();
    let applied = apply_reduction(&mut out, &dr, kind, limits).await?;
    assert!(applied, "{argument} {filter}");
    Ok(out)
}

async fn jq(filter: &str, input: &str, limits: &LimitsConfig) -> Result<String, BridgeError> {
    reduce("jq_filter", filter, input, OutputKind::Json, limits).await
}

/// The text of a refusal: `McpInvalidRequest`, nothing else.
fn refusal(result: Result<String, BridgeError>) -> String {
    match result {
        Err(BridgeError::McpInvalidRequest(message)) => message,
        other => panic!("a refusal was expected, got {other:?}"),
    }
}

/// The bridge still runs a filter: whatever ended the last child ended it
/// alone.
async fn still_serves() {
    let out = jq(".a", r#"{"a":1}"#, &LimitsConfig::default()).await;
    assert_eq!(out.expect("a plain filter after a stopped one"), "1");
}

/// A job of 10 MiB, a third of the ceiling, fits the memory of its process:
/// one long string, and five million values.
#[tokio::test]
async fn a_job_of_ten_mebibytes_fits_its_bounds() {
    let string = format!("\"{}\"", "x".repeat(10 * MIB));
    assert_eq!(
        jq("length", &string, &LimitsConfig::default())
            .await
            .unwrap(),
        (10 * MIB).to_string()
    );
    let array = format!("[{}1]", "1,".repeat(5 * MIB - 1));
    assert_eq!(
        jq("length", &array, &LimitsConfig::default())
            .await
            .unwrap(),
        (5 * MIB).to_string()
    );
}

/// A filter that never ends is killed at its time limit, the command timeout,
/// and the call returns then.
#[tokio::test]
async fn a_filter_that_never_ends_is_stopped_at_its_time_limit() {
    for filter in ["def f: f; f", "until(false; .)", "last(range(1e18))"] {
        let started = Instant::now();
        let message = refusal(jq(filter, "1", &limits(2, 1024)).await);
        assert_eq!(
            message, "jq_filter stopped: it ran past its time limit of 2 s",
            "{filter}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "{filter}: {:?}",
            started.elapsed()
        );
    }
    let message = refusal(
        reduce(
            "yq_filter",
            "until(false; .)",
            "a: 1\n",
            OutputKind::Yaml,
            &limits(1, 1024),
        )
        .await,
    );
    assert_eq!(
        message,
        "yq_filter stopped: it ran past its time limit of 1 s"
    );
    still_serves().await;
}

/// A value that doubles until no allocation succeeds, a stream collected
/// without end: the memory limit of the process stops them.
#[tokio::test]
async fn a_filter_that_takes_too_much_memory_is_stopped() {
    for filter in [
        r#"reduce range(40) as $i ("x"; . + .)"#,
        "[range(0; 1; 0)] | length",
    ] {
        let message = refusal(jq(filter, "1", &LimitsConfig::default()).await);
        assert_eq!(
            message, "jq_filter stopped: it needed more memory than a filter may take",
            "{filter}"
        );
    }
    still_serves().await;
}

/// Recursion in the filter, in its text, and in the JSON a filter parses: the
/// stack of the filter thread stops each.
#[tokio::test]
async fn a_filter_that_recurses_too_deep_is_stopped() {
    let deep_text = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
    let deep_json = serde_json::to_string(&format!(
        "{}{}",
        "[".repeat(1_000_000),
        "]".repeat(1_000_000)
    ))
    .unwrap();
    for (filter, input) in [
        ("def f: 1 + f; f", "1"),
        (deep_text.as_str(), "1"),
        ("fromjson | length", deep_json.as_str()),
    ] {
        let message = refusal(jq(filter, input, &LimitsConfig::default()).await);
        assert_eq!(
            message,
            "jq_filter stopped: it recursed deeper than a filter may",
            "{}",
            filter.get(..40).unwrap_or(filter)
        );
    }
    still_serves().await;
}

/// A recursion of 600 levels needs more stack than a thread gets by default
/// (2 MiB); the filter thread has 32 MiB, and the filter ends.
#[tokio::test]
async fn a_recursion_past_a_default_stack_runs() {
    let filter = "def f($n): if $n == 0 then 0 else 1 + f($n - 1) end; f(600)";
    assert_eq!(
        jq(filter, "null", &LimitsConfig::default()).await.unwrap(),
        "600"
    );
}

/// A panic of the engine ends the filter, not the bridge.
#[tokio::test]
async fn an_internal_error_of_the_engine_is_stopped() {
    let message = refusal(
        jq(
            r#""ab" * 9223372036854775807"#,
            "1",
            &LimitsConfig::default(),
        )
        .await,
    );
    assert_eq!(
        message,
        "jq_filter stopped: it reached an internal error of the jq engine"
    );
    still_serves().await;
}

/// An endless stream of outputs stops at `limits.max_output_bytes`, counted
/// as the filter writes.
#[tokio::test]
async fn a_filter_writes_no_more_than_the_output_budget() {
    for filter in ["repeat(.)", "range(0; 1; 0)"] {
        let message = refusal(jq(filter, "1", &limits(30, 1024)).await);
        assert!(
            message.contains("exceeds 1024 bytes") && message.contains("limits.max_output_bytes"),
            "{filter}: {message}"
        );
    }
    let out = jq("[range(100)] | length", "1", &limits(30, 3))
        .await
        .unwrap();
    assert_eq!(out, "100");
}

/// The engine's refusals reach the caller: the environment and the exit of
/// the process are not available to a filter, and a filter that does not
/// parse says why.
#[tokio::test]
async fn what_the_engine_refuses_reaches_the_caller() {
    for (filter, said) in [
        ("env.PATH", "`env` is not available"),
        ("halt", "`halt` is not available"),
        (r#""x" | halt_error(1)"#, "`halt` is not available"),
    ] {
        let out = jq(filter, "1", &LimitsConfig::default()).await;
        let text = match out {
            Ok(text) => text,
            Err(e) => e.to_string(),
        };
        assert!(text.contains(said), "{filter}: {text}");
        assert!(!text.contains("/usr/bin"), "{filter}: {text}");
    }
    let message = refusal(jq(".[", "1", &LimitsConfig::default()).await);
    assert!(message.contains("jq"), "{message}");
}

/// Text crosses the two pipes unchanged: accents, a control character, an
/// emoji, quotes.
#[tokio::test]
async fn text_crosses_the_process_unchanged() {
    let input = serde_json::json!({ "s": "é\u{1}\t\"😀" }).to_string();
    let out = jq(".s", &input, &LimitsConfig::default()).await.unwrap();
    assert_eq!(out, r#""é\u0001\t\"😀""#);
    let out = reduce(
        "yq_filter",
        ".s",
        "s: \"é😀\"\n",
        OutputKind::Yaml,
        &LimitsConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(out, "\"é😀\"");
}

/// Eight filters at once, twice the places: the last ones wait for a place
/// and every one answers.
#[tokio::test]
async fn filters_past_the_places_wait_for_one() {
    let mut calls = tokio::task::JoinSet::new();
    for n in 0..8 {
        calls.spawn(async move {
            let input = format!(r#"{{"n":{n}}}"#);
            (n, jq(".n", &input, &LimitsConfig::default()).await)
        });
    }
    while let Some(call) = calls.join_next().await {
        let (n, out) = call.unwrap();
        assert_eq!(out.unwrap(), n.to_string());
    }
}

/// The process of a filter that runs: its limits, its standing with the
/// out-of-memory killer, that its `/proc` files are closed, and that it ends
/// when the call is dropped. Linux only: it reads `/proc`.
///
/// The command timeout of 7 s makes the CPU limit 8 s, which names this
/// test's child among those the other tests start.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_running_filter_holds_its_limits_and_ends_with_its_call() {
    const FILTER: &str = "def f: f; f";
    const INPUT: &str = "1";
    let call = tokio::spawn(async { jq(FILTER, INPUT, &limits(7, 1024)).await });

    // The child is read once it has confined itself to the end: the last
    // step is to become not dumpable, which closes its `environ` (to all but
    // root, for whom the address space, set before it, has to do).
    let data = u64::try_from(INPUT.len() + FILTER.len()).unwrap() * 32 + 256 * 1024 * 1024;
    let address_space = (data + 2 * 1024 * 1024 * 1024).to_string();
    let started = Instant::now();
    let pid = loop {
        if let Some(pid) = own_child_with_arguments(&["filter-child", "--cpu-seconds", "8"])
            && confined(pid, &address_space)
        {
            break pid;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "no filter child confined itself"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    let text = read_limits(pid).unwrap();
    let data = data.to_string();
    assert_eq!(limit_of(&text, "Max cpu time"), ("8", "9"), "{text}");
    assert_eq!(
        limit_of(&text, "Max data size"),
        (data.as_str(), data.as_str()),
        "{text}"
    );
    assert_eq!(
        limit_of(&text, "Max address space"),
        (address_space.as_str(), address_space.as_str()),
        "{text}"
    );
    assert_eq!(limit_of(&text, "Max core file size"), ("0", "0"), "{text}");
    assert_eq!(limit_of(&text, "Max open files"), ("16", "16"), "{text}");
    let adjustment = std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj")).unwrap();
    assert_eq!(adjustment.trim(), "1000", "the first the OOM killer picks");

    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    let dropped = Instant::now();
    while !has_ended(pid) {
        assert!(
            dropped.elapsed() < Duration::from_secs(5),
            "process {pid} outlived its call"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    still_serves().await;
}

/// The exit code of the child says what it could not do: 65 a request that
/// does not read, 74 a reply it could not write (`/dev/full`, Linux only).
#[cfg(target_os = "linux")]
#[test]
fn the_exit_code_of_the_child_tells_what_failed() {
    const REQUEST: &[u8] =
        br#"{"engine":"jq","format":"json","filter":".a","input":"{\"a\":[1]}","max_output_bytes":64}"#;
    let full = || {
        std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap()
    };
    assert_eq!(child_exit(REQUEST, std::process::Stdio::null()), Some(0));
    assert_eq!(
        child_exit(b"not a request", std::process::Stdio::null()),
        Some(65)
    );
    assert_eq!(child_exit(REQUEST, full().into()), Some(74));
}

/// Run `bridge-mcp filter-child` as the bridge does, on `request`, with its
/// standard output on `stdout`; its exit code.
#[cfg(target_os = "linux")]
fn child_exit(request: &[u8], stdout: std::process::Stdio) -> Option<i32> {
    use std::io::Write;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_bridge-mcp"))
        .args([
            "filter-child",
            "--cpu-seconds",
            "5",
            "--data-bytes",
            "268435456",
            "--address-space-bytes",
            "2415919104",
        ])
        .env_clear()
        .env("MIMALLOC_ARENA_RESERVE", "0")
        .stdin(std::process::Stdio::piped())
        .stdout(stdout)
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(request).unwrap();
    child.wait().unwrap().code()
}

/// Whether the child `pid` has confined itself to the end: its `environ`
/// is closed (not dumpable), or, for root, its address space is the one
/// asked for.
#[cfg(target_os = "linux")]
fn confined(pid: u32, address_space: &str) -> bool {
    if running_as_root() {
        return read_limits(pid).is_some_and(|text| {
            limit_of(&text, "Max address space") == (address_space, address_space)
        });
    }
    std::fs::read(format!("/proc/{pid}/environ"))
        .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
}

/// A child of this process whose command line holds `arguments` in a row.
#[cfg(target_os = "linux")]
fn own_child_with_arguments(arguments: &[&str]) -> Option<u32> {
    let me = std::process::id();
    std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .find_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let parent: u32 = stat
                .rsplit_once(')')?
                .1
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()?;
            let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
            let words: Vec<&[u8]> = cmdline.split(|byte| *byte == 0).collect();
            let wanted: Vec<&[u8]> = arguments.iter().map(|a| a.as_bytes()).collect();
            (parent == me && words.windows(wanted.len()).any(|w| w == wanted.as_slice()))
                .then_some(pid)
        })
}

#[cfg(target_os = "linux")]
fn read_limits(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/limits")).ok()
}

/// The soft and hard values of the line `name` of `/proc/<pid>/limits`.
#[cfg(target_os = "linux")]
fn limit_of<'a>(limits: &'a str, name: &str) -> (&'a str, &'a str) {
    let line = limits
        .lines()
        .find(|line| line.starts_with(name))
        .unwrap_or_else(|| panic!("no {name} in {limits}"));
    let mut values = line
        .get(name.len()..)
        .unwrap_or_default()
        .split_whitespace();
    (
        values.next().unwrap_or_default(),
        values.next().unwrap_or_default(),
    )
}

/// Gone, or a zombie that runs no more.
#[cfg(target_os = "linux")]
fn has_ended(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit_once(')')
            .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
    }
}

#[cfg(target_os = "linux")]
fn running_as_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|ids| ids.split_whitespace().nth(1).map(|euid| euid == "0"))
        })
        .unwrap_or(false)
}
