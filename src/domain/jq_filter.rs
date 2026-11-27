//! JQ Filter Engine
//!
//! Applies jq expressions to JSON output using `jaq-core` for
//! server-side data reduction before returning results to the LLM.
//! This can reduce token consumption by up to 99% on large JSON outputs.
//!
//! Feature-gated behind the `jq` feature flag.

use jaq_core::load::{Arena, File, Loader};
use jaq_core::native::Fun;
use jaq_core::{Compiler, Ctx, Error, Exn, Native, ValX, ValXs, Vars, data};
use jaq_json::Val;

use crate::error::{BridgeError, Result};

/// The data a filter runs on here.
type Data = data::JustLut<Val>;

/// The error of a filter that calls `name`, which reaches the bridge process
/// rather than the output it is given.
fn unavailable<'a>(name: &str) -> ValXs<'a, Val> {
    Box::new(core::iter::once(Err(Exn::from(Error::str(format!(
        "`{name}` is not available in a filter of bridge-mcp"
    ))))))
}

/// A native of jaq as a filter of a caller may run it.
///
/// A filter runs inside the bridge process, for whoever sent the tool call,
/// on every transport: it reads the output it is given and nothing else. So
/// `env` (the process environment, which holds the bridge's own keys and
/// tokens) and `halt` (which `jaq_core::unwrap_valr` turns into
/// `std::process::exit`) are refused, and `stderr` and `debug` write nothing
/// to the bridge's log. The definitions of jaq that use them still compile:
/// `halt_error` is refused through `halt`, `debug` passes its input on.
fn confined(fun: Fun<Data>) -> Fun<Data> {
    let (name, arity, native) = fun;
    let native = match name {
        "env" => Native::new(|_| unavailable("env")),
        "halt" => Native::new(|_| unavailable("halt")),
        "stderr_empty" | "debug_empty" => Native::new(|_| Box::new(core::iter::empty())),
        _ => native,
    };
    (name, arity, native)
}

/// Compile `filter_expr` with the definitions of jaq and its natives as
/// `natives` gives them: [`confined`] for a filter of a caller.
fn compile(
    filter_expr: &str,
    natives: fn(Fun<Data>) -> Fun<Data>,
) -> Result<jaq_core::Filter<Data>> {
    let defs = jaq_core::defs()
        .chain(jaq_std::defs())
        .chain(jaq_json::defs());
    let funs = jaq_core::funs()
        .chain(jaq_std::funs())
        .chain(jaq_json::funs())
        .map(natives);

    let loader = Loader::new(defs);
    let arena = Arena::default();
    let program = File {
        code: filter_expr,
        path: (),
    };

    // Only the second half of each pair is reported. jaq pairs every error
    // with the `File` it came from, and `{:?}` on the pair would echo the
    // whole struct, the caller's own filter read back in Rust syntax. The
    // filter is quoted once, plainly, instead.
    let modules = loader.load(&arena, program).map_err(|errs| {
        let msg = errs
            .into_iter()
            .map(|(_file, e)| format!("{e:?}"))
            .collect::<Vec<_>>()
            .join("; ");
        BridgeError::McpInvalidRequest(format!("jq filter parse error in `{filter_expr}`: {msg}"))
    })?;

    Compiler::default()
        .with_funs(funs)
        .compile(modules)
        .map_err(|errs| {
            let msg = errs
                .into_iter()
                .map(|e| format!("{e:?}"))
                .collect::<Vec<_>>()
                .join("; ");
            BridgeError::McpInvalidRequest(format!("jq filter compile error: {msg}"))
        })
}

/// Parse `input` as the JSON a filter reads.
fn parse_input(input: &str) -> Result<Val> {
    serde_json::from_str(input).map_err(|e| {
        BridgeError::McpInvalidRequest(format!(
            "jq_filter requires JSON output, but command returned plain text: {e}. \
             Use 'columns' or 'limit' parameters for non-JSON output."
        ))
    })
}

/// One output of a filter, or the line that reports its error.
///
/// Read here rather than through `jaq_core::unwrap_valr`, which ends the
/// process on a halt: whatever stops a filter stops that filter only.
fn outcome(value: ValX<'_, Val>) -> std::result::Result<Val, String> {
    value.map_err(|exception| match exception.get_err() {
        Ok(error) => format!("jq error: {error}"),
        Err(_) => "jq error: the filter stopped".to_string(),
    })
}

/// Run `filter_expr` on `input` and render each output with `render`.
fn run(input: &str, filter_expr: &str, render: fn(&Val) -> String) -> Result<Vec<String>> {
    let input_val = parse_input(input)?;
    let filter = compile(filter_expr, confined)?;
    let ctx = Ctx::<Data>::new(&filter.lut, Vars::new([]));
    Ok(filter
        .id
        .run((ctx, input_val))
        .map(outcome)
        .map(|r| r.map_or_else(|error| error, |val| render(&val)))
        .collect())
}

/// Apply a jq filter expression to a JSON string.
///
/// Returns the filtered output as a string. If the filter produces
/// multiple results, they are joined with newlines.
///
/// If `input` is not valid JSON, returns an error suggesting the use
/// of other data reduction params (`columns`, `limit`) instead.
///
/// The filter reads its input and nothing of the bridge process: `env` and
/// `halt` are refused, and `stderr` and `debug` write nothing.
///
/// # Errors
///
/// Returns `BridgeError::McpInvalidRequest` if:
/// - The input is not valid JSON
/// - The filter expression fails to parse or compile
///
/// A runtime error of the filter is a line of the output.
pub fn apply_jq_filter(input: &str, filter_expr: &str) -> Result<String> {
    Ok(run(input, filter_expr, Val::to_string)?.join("\n"))
}

/// Apply a jq filter expression and serialize results as TSV
/// (tab-separated values).
///
/// Each result that is a JSON array becomes one TSV line, with elements
/// joined by `\t`. Each result that is a JSON object becomes one TSV line
/// with values joined by `\t` (in the order returned by jaq, which is
/// insertion-order for objects). Scalar results are stringified directly.
///
/// Strings have their JSON quotes stripped (so `"web01"` becomes `web01`).
/// Null becomes the empty string.
///
/// This is a token-efficient alternative to JSON output for tabular data:
/// `[{"a":"1","b":"2"}]` (15 chars) → `1\t2` (3 chars).
///
/// # Errors
///
/// Returns the same errors as `apply_jq_filter` (parse, compile).
pub fn apply_jq_filter_tsv(input: &str, filter_expr: &str) -> Result<String> {
    Ok(run(input, filter_expr, val_to_tsv_line)?.join("\n"))
}

/// Convert a single jaq `Val` to one TSV line.
///
/// Arrays/objects → values joined by `\t`. Scalars → unquoted string.
/// Implementation note: jaq's `Val` does not implement `serde::Serialize`,
/// so we go through its `Display` impl which produces valid JSON.
fn val_to_tsv_line(val: &Val) -> String {
    let json_str = val.to_string();
    match serde_json::from_str::<serde_json::Value>(&json_str) {
        Ok(json) => json_to_tsv_line(&json),
        // Fallback: jaq's string representation if it's not valid JSON
        // (shouldn't happen since jaq Val::Display always emits JSON)
        Err(_) => json_str,
    }
}

/// Convert a `serde_json::Value` to one TSV line.
fn json_to_tsv_line(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::Array(arr) => arr
            .iter()
            .map(json_scalar_to_string)
            .collect::<Vec<_>>()
            .join("\t"),
        serde_json::Value::Object(obj) => obj
            .values()
            .map(json_scalar_to_string)
            .collect::<Vec<_>>()
            .join("\t"),
        _ => json_scalar_to_string(val),
    }
}

/// Stringify a scalar JSON value without surrounding quotes.
/// A boolean, a number and a nested array or object are written as compact
/// JSON, which is how a boolean or a number is written anyway.
fn json_scalar_to_string(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        _ => serde_json::to_string(val).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a filter reaches of the bridge process: nothing. `env` is
    /// refused and the environment does not appear in the output; `halt`,
    /// with or without a code and through `halt_error`, stops the filter and
    /// not this process (which ran `std::process::exit` before, and the
    /// test binary with it); `debug` and `stderr` pass their input on.
    #[test]
    fn a_filter_reaches_nothing_of_the_process() {
        let path = std::env::var("PATH").unwrap_or_default();
        for filter in ["env", "env | keys", "env.PATH", "[env]"] {
            let out = apply_jq_filter("{}", filter).unwrap();
            assert!(out.contains("`env` is not available"), "{filter}: {out}");
            assert!(path.is_empty() || !out.contains(&path), "{filter}: {out}");
        }
        for filter in [
            "halt",
            "halt(3)",
            "halt_error",
            "\"x\" | halt_error(1)",
            ". , halt",
        ] {
            let out = apply_jq_filter("1", filter).unwrap();
            assert!(out.contains("`halt` is not available"), "{filter}: {out}");
            let out = apply_jq_filter_tsv("[1]", filter).unwrap();
            assert!(out.contains("`halt` is not available"), "{filter}: {out}");
        }
        assert_eq!(apply_jq_filter("[1,2]", "debug").unwrap(), "[1,2]");
        assert_eq!(apply_jq_filter("[1,2]", "stderr").unwrap(), "[1,2]");
        assert_eq!(
            apply_jq_filter("[1,2]", "debug(\"m\") | length").unwrap(),
            "2"
        );
    }

    /// The natives of jaq whose effect on the bridge process was read: every
    /// one reads its input and returns values, except the four `confined`
    /// replaces. An update of jaq that adds a native fails here until it is
    /// read, because a native runs inside the bridge for whoever sent the
    /// call.
    #[test]
    fn the_natives_of_jaq_are_the_ones_reviewed() {
        let natives: std::collections::BTreeSet<&str> = jaq_core::funs::<Data>()
            .chain(jaq_std::funs())
            .chain(jaq_json::funs())
            .map(|(name, _, _)| name)
            .collect();
        let reviewed: std::collections::BTreeSet<&str> = REVIEWED_NATIVES.iter().copied().collect();
        assert_eq!(natives, reviewed);
    }

    /// `now`, `localtime` and `strflocaltime` read the clock and the time
    /// zone of the machine: the time a filter may compute with. `log` is the
    /// logarithm.
    const REVIEWED_NATIVES: &[&str] = &[
        "acos",
        "acosh",
        "ascii_downcase",
        "ascii_upcase",
        "asin",
        "asinh",
        "atan",
        "atan2",
        "atanh",
        "bsearch",
        "cbrt",
        "ceil",
        "contains",
        "copysign",
        "cos",
        "cosh",
        "debug_empty",
        "decode_base64",
        "decode_uri",
        "encode_base64",
        "encode_uri",
        "endswith",
        "env",
        "erf",
        "erfc",
        "error_empty",
        "escape_html",
        "escape_sh",
        "exp",
        "exp10",
        "exp2",
        "explode",
        "expm1",
        "fabs",
        "fdim",
        "first",
        "floor",
        "fma",
        "fmax",
        "fmin",
        "fmod",
        "frexp",
        "fromdateiso8601",
        "fromjson",
        "gmtime",
        "group_by",
        "halt",
        "has",
        "hypot",
        "ilogb",
        "implode",
        "indices",
        "j0",
        "j1",
        "jn",
        "key_values",
        "keys_unsorted",
        "last",
        "ldexp",
        "length",
        "lgamma",
        "limit",
        "localtime",
        "log",
        "log10",
        "log1p",
        "log2",
        "ltrim",
        "ltrimstr",
        "matches",
        "max_by_or_empty",
        "min_by_or_empty",
        "mktime",
        "modf",
        "nearbyint",
        "nextafter",
        "now",
        "path",
        "path_value",
        "pow",
        "range",
        "remainder",
        "reverse",
        "rint",
        "round",
        "rtrim",
        "rtrimstr",
        "scalbln",
        "sin",
        "sinh",
        "skip",
        "sort",
        "sort_by",
        "split_",
        "split_matches",
        "sqrt",
        "startswith",
        "stderr_empty",
        "strflocaltime",
        "strftime",
        "strptime",
        "tan",
        "tanh",
        "tgamma",
        "tobytes",
        "todateiso8601",
        "tojson",
        "trim",
        "trunc",
        "unescape_html",
        "utf8bytelength",
        "y0",
        "y1",
        "yn",
    ];

    /// `stderr` and `debug` in a filter write nothing to the log of the
    /// bridge, and the filter still passes its input on. The control runs
    /// `stderr` with the natives of jaq as they come: its text reaches the
    /// same log, through the `log` records that `tracing_subscriber` forwards.
    #[test]
    fn stderr_and_debug_in_a_filter_write_nothing_to_the_log() {
        use tracing_subscriber::util::SubscriberInitExt;

        let log = tempfile::NamedTempFile::new().unwrap();
        let _scope = tracing_subscriber::fmt()
            .with_writer(std::sync::Arc::new(log.reopen().unwrap()))
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish()
            .set_default();
        let written = || std::fs::read_to_string(log.path()).unwrap();

        for filter in ["stderr", "debug", r#"debug("canary")"#] {
            let output = apply_jq_filter(r#""canary""#, filter).unwrap();
            assert_eq!(output, r#""canary""#, "{filter}");
        }
        assert!(!written().contains("canary"), "{}", written());

        let filter = compile("stderr", core::convert::identity).unwrap();
        let ctx = Ctx::<Data>::new(&filter.lut, Vars::new([]));
        let input = parse_input(r#""canary""#).unwrap();
        assert_eq!(filter.id.run((ctx, input)).count(), 1);
        assert!(
            written().contains("canary"),
            "the control logs: {}",
            written()
        );
    }

    /// The confinement replaces four natives and keeps every other one: the
    /// filters of the standard library still run.
    #[test]
    fn the_rest_of_the_standard_library_still_runs() {
        assert_eq!(
            apply_jq_filter("[3,1,2]", "sort | map(. * 2)").unwrap(),
            "[2,4,6]"
        );
        assert_eq!(
            apply_jq_filter("\"a,b\"", "split(\",\") | join(\"-\")").unwrap(),
            "\"a-b\""
        );
        assert_eq!(apply_jq_filter("\"abc\"", "test(\"b\")").unwrap(), "true");
        assert_eq!(apply_jq_filter("0", "now > 0").unwrap(), "true");
    }

    #[test]
    fn test_identity_filter() {
        let input = r#"{"name": "test", "value": 42}"#;
        let result = apply_jq_filter(input, ".").unwrap();
        assert!(result.contains("name"));
        assert!(result.contains("42"));
    }

    #[test]
    fn test_field_selection() {
        let input = r#"{"name": "web", "status": "running", "pid": 1234}"#;
        let result = apply_jq_filter(input, ".name").unwrap();
        assert_eq!(result, r#""web""#);
    }

    #[test]
    fn test_object_construction() {
        let input = r#"[{"name": "web", "status": "running", "cpu": 45}, {"name": "db", "status": "running", "cpu": 12}]"#;
        let result = apply_jq_filter(input, ".[] | {name, cpu}").unwrap();
        assert!(result.contains(r#""web""#));
        assert!(result.contains(r#""db""#));
    }

    #[test]
    fn test_select_filter() {
        let input = r#"[{"name": "web", "cpu": 45}, {"name": "db", "cpu": 5}]"#;
        let result = apply_jq_filter(input, "[.[] | select(.cpu > 10)]").unwrap();
        assert!(result.contains("web"));
        assert!(!result.contains(r#""db""#));
    }

    #[test]
    fn test_length() {
        let input = r"[1, 2, 3, 4, 5]";
        let result = apply_jq_filter(input, "length").unwrap();
        assert_eq!(result, "5");
    }

    #[test]
    fn test_keys() {
        let input = r#"{"b": 1, "a": 2, "c": 3}"#;
        let result = apply_jq_filter(input, "keys").unwrap();
        assert!(result.contains(r#""a""#));
        assert!(result.contains(r#""b""#));
    }

    #[test]
    fn test_map() {
        let input = r"[1, 2, 3]";
        let result = apply_jq_filter(input, "map(. * 2)").unwrap();
        assert!(result.contains('2'));
        assert!(result.contains('4'));
        assert!(result.contains('6'));
    }

    #[test]
    fn test_invalid_json_input() {
        let input = "not json at all";
        let result = apply_jq_filter(input, ".");
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("jq_filter requires JSON"));
        // The hint must name params that actually exist (columns/limit),
        // not the never-implemented `fields`.
        assert!(
            err.contains("'columns'"),
            "hint must mention columns: {err}"
        );
        assert!(
            !err.contains("'fields'"),
            "hint must not mention fields: {err}"
        );
    }

    #[test]
    fn test_invalid_filter() {
        let input = r#"{"a": 1}"#;
        let result = apply_jq_filter(input, ".[invalid syntax");
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_result() {
        let input = r#"[{"a": 1}, {"a": 2}]"#;
        let result = apply_jq_filter(input, "[.[] | select(.a > 100)]").unwrap();
        assert_eq!(result, "[]");
    }

    #[test]
    fn test_multiple_results() {
        let input = r"[1, 2, 3]";
        let result = apply_jq_filter(input, ".[]").unwrap();
        assert_eq!(result, "1\n2\n3");
    }

    #[test]
    fn test_nested_access() {
        let input = r#"{"a": {"b": {"c": "deep"}}}"#;
        let result = apply_jq_filter(input, ".a.b.c").unwrap();
        assert_eq!(result, r#""deep""#);
    }

    #[test]
    fn test_array_slice() {
        let input = r"[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]";
        let result = apply_jq_filter(input, ".[0:3]").unwrap();
        assert!(result.contains('0'));
        assert!(result.contains('1'));
        assert!(result.contains('2'));
    }

    #[test]
    fn test_sort_by() {
        let input = r#"[{"name": "c", "v": 3}, {"name": "a", "v": 1}, {"name": "b", "v": 2}]"#;
        let result = apply_jq_filter(input, "sort_by(.v) | .[0].name").unwrap();
        assert_eq!(result, r#""a""#);
    }

    // ============== K8s-style patterns ==============

    #[test]
    fn test_k8s_items_field_access() {
        let input = r#"{"items":[{"name":"a"},{"name":"b"},{"name":"c"}]}"#;
        let result = apply_jq_filter(input, ".items").unwrap();
        assert!(result.contains(r#""a""#));
    }

    #[test]
    fn test_k8s_items_slice() {
        let input =
            r#"{"items":[{"name":"a"},{"name":"b"},{"name":"c"},{"name":"d"},{"name":"e"}]}"#;
        let result = apply_jq_filter(input, "[.items[:2][] | {name}]").unwrap();
        assert!(result.contains(r#""a""#), "got: {result}");
        assert!(result.contains(r#""b""#), "got: {result}");
        assert!(
            !result.contains(r#""c""#),
            "should not contain c, got: {result}"
        );
    }

    #[test]
    fn test_k8s_nested_field_extraction() {
        let input = r#"{"items":[{"metadata":{"name":"pod1","namespace":"ns1"},"status":{"phase":"Running"}}]}"#;
        let result = apply_jq_filter(
            input,
            r"[.items[] | {name: .metadata.name, ns: .metadata.namespace, phase: .status.phase}]",
        )
        .unwrap();
        assert!(result.contains("pod1"), "got: {result}");
        assert!(result.contains("ns1"), "got: {result}");
        assert!(result.contains("Running"), "got: {result}");
    }

    #[test]
    fn test_tab_join_workaround() {
        // @tsv is not supported by jaq-core, but join("\t") works
        let input = r#"[{"a":"1","b":"2"},{"a":"3","b":"4"}]"#;
        let result = apply_jq_filter(input, r#".[] | [.a, .b] | join("\t")"#).unwrap();
        // jaq returns JSON strings: "1\t2" (with literal \t inside quotes)
        assert!(result.contains(r"1\t2"), "got: {result}");
        assert!(result.contains(r"3\t4"), "got: {result}");
    }

    // ============== TSV output tests ==============

    #[test]
    fn test_tsv_array_of_arrays() {
        let input = r"[[1,2,3],[4,5,6]]";
        let result = apply_jq_filter_tsv(input, ".[]").unwrap();
        assert_eq!(result, "1\t2\t3\n4\t5\t6");
    }

    #[test]
    fn test_tsv_array_of_objects() {
        // When jq emits objects, value order depends on serde_json's
        // map implementation (alphabetical by default). For predictable
        // TSV column order, users should wrap in arrays:
        //     ".[] | [.host, .ok, .changed]"
        // This test validates that all values are present and tab-separated.
        let input = r#"[{"host":"web01","ok":12,"changed":2},{"host":"web02","ok":8,"changed":0}]"#;
        let result = apply_jq_filter_tsv(input, ".[]").unwrap();
        let lines: Vec<&str> = result.lines().collect();
        assert_eq!(lines.len(), 2, "Expected 2 lines, got: {result:?}");
        // First row contains web01, 12, 2 (in some order)
        assert!(lines[0].contains("web01"));
        assert!(lines[0].contains("12"));
        assert!(lines[0].contains('\t'));
        // Second row contains web02, 8, 0
        assert!(lines[1].contains("web02"));
        assert!(lines[1].contains('8'));
    }

    #[test]
    fn test_tsv_built_arrays() {
        // Most common pattern: filter selects fields into an array per row
        let input = r#"[{"id":1,"name":"a"},{"id":2,"name":"b"}]"#;
        let result = apply_jq_filter_tsv(input, ".[] | [.id, .name]").unwrap();
        assert_eq!(result, "1\ta\n2\tb");
    }

    #[test]
    fn test_tsv_strings_unquoted() {
        let input = r#"["hello","world"]"#;
        let result = apply_jq_filter_tsv(input, ".[]").unwrap();
        // Strings appear without surrounding quotes
        assert_eq!(result, "hello\nworld");
        assert!(!result.contains('"'));
    }

    #[test]
    fn test_tsv_booleans_and_numbers_read_as_json() {
        let input = r"[[true,false,0,-3,2.5,[1,2]]]";
        let result = apply_jq_filter_tsv(input, ".[]").unwrap();
        assert_eq!(result, "true\tfalse\t0\t-3\t2.5\t[1,2]");
    }

    #[test]
    fn test_tsv_null_becomes_empty() {
        let input = r"[1,null,3]";
        let result = apply_jq_filter_tsv(input, ".").unwrap();
        // [1,null,3] as one array → "1\t\t3"
        assert_eq!(result, "1\t\t3");
    }

    #[test]
    fn test_tsv_scalar_result() {
        let input = r#"{"name":"web01"}"#;
        let result = apply_jq_filter_tsv(input, ".name").unwrap();
        // Scalar string result, unquoted
        assert_eq!(result, "web01");
    }

    #[test]
    fn test_tsv_invalid_json_input() {
        let input = "not json";
        let result = apply_jq_filter_tsv(input, ".");
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("'columns'"),
            "hint must mention columns: {err}"
        );
        assert!(
            !err.contains("'fields'"),
            "hint must not mention fields: {err}"
        );
    }

    #[test]
    fn test_tsv_token_efficiency() {
        // Demonstrate the actual token saving on a realistic AWX-like input
        let input = r#"[{"host_name":"web01","ok":12,"changed":2,"failures":0},{"host_name":"web02","ok":8,"changed":0,"failures":1}]"#;
        let json_result =
            apply_jq_filter(input, ".[] | {host_name, ok, changed, failures}").unwrap();
        let tsv_result =
            apply_jq_filter_tsv(input, ".[] | [.host_name, .ok, .changed, .failures]").unwrap();
        // TSV must be smaller (typically by 60%+)
        assert!(
            tsv_result.len() < json_result.len(),
            "TSV ({} chars) should be smaller than JSON ({} chars)",
            tsv_result.len(),
            json_result.len()
        );
        // Sanity: TSV contains the data
        assert!(tsv_result.contains("web01"));
        assert!(tsv_result.contains("12"));
    }

    #[test]
    fn test_group_by() {
        let input = r#"[{"type": "a", "v": 1}, {"type": "b", "v": 2}, {"type": "a", "v": 3}]"#;
        let result = apply_jq_filter(
            input,
            "[group_by(.type)[] | {type: .[0].type, count: length}]",
        )
        .unwrap();
        assert!(result.contains(r#""a""#));
        assert!(result.contains(r#""b""#));
    }
}
