//! JQ Filter Engine
//!
//! Applies jq expressions to JSON output using `jaq-core` for
//! server-side data reduction before returning results to the LLM.
//! This can reduce token consumption by up to 99% on large JSON outputs.
//!
//! The engine runs in a child process of the bridge, never in the bridge
//! itself (`crate::filter_process`): the child calls `filter_json` and
//! `filter_each`, and a filter that never ends, exhausts memory, overflows
//! the stack or panics ends that child only.
//!
//! Feature-gated behind the `jq` feature flag.

use jaq_core::load::{Arena, File, Loader};
use jaq_core::native::Fun;
use jaq_core::{Compiler, Ctx, Error, Exn, Native, ValX, ValXs, Vars, data};
use jaq_json::Val;

use crate::domain::tsv;
use crate::error::{BridgeError, Result};

/// The data a filter runs on here.
type Data = data::JustLut<Val>;

/// The error of a filter that calls `name`, which reaches the process that
/// runs the filter rather than the output it is given.
fn unavailable<'a>(name: &str) -> ValXs<'a, Val> {
    Box::new(core::iter::once(Err(Exn::from(Error::str(format!(
        "`{name}` is not available in a filter of bridge-mcp"
    ))))))
}

/// A native of jaq as a filter of a caller may run it.
///
/// A filter runs for whoever sent the tool call, on every transport: it reads
/// the output it is given and nothing else. So `env` (the process environment,
/// empty in the child, which the bridge's own keys and tokens never reach) and
/// `halt` (which `jaq_core::unwrap_valr` turns into `std::process::exit`) are
/// refused, and `stderr` and `debug` write nothing. The definitions of jaq
/// that use them still compile: `halt_error` is refused through `halt`,
/// `debug` passes its input on.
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

/// How each output of a filter is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Format {
    /// Compact JSON, one value per line.
    Json,
    /// One tab-separated row per output (`output_format=tsv`).
    ///
    /// An array or an object is one row of its elements or values (an
    /// object in key order); a string loses its JSON quotes (`"web01"` is
    /// `web01`), null is empty, a boolean, a number or a nested value is
    /// compact JSON. Each cell is escaped as jq's `@tsv` does
    /// (`crate::domain::tsv`), so an output is one line. A token-efficient
    /// alternative for tabular data: `[{"a":"1","b":"2"}]` (15 chars) gives
    /// `1\t2` (3 chars).
    Tsv,
}

impl Format {
    fn render(self) -> fn(&Val) -> String {
        match self {
            Self::Json => Val::to_string,
            Self::Tsv => val_to_tsv_line,
        }
    }
}

/// The bytes the outputs of a filter may take, the newlines between them
/// included.
///
/// Charged as each output is written, so a filter that would write without
/// end (`repeat(.)`) stops once it has written `max` bytes rather than when
/// its process runs out of memory or time.
pub(crate) struct OutputBudget {
    max: usize,
    /// `max` plus the newline the last output is charged and does not take.
    left: usize,
}

impl OutputBudget {
    /// A budget of `max` bytes.
    pub(crate) fn new(max: usize) -> Self {
        Self {
            max,
            left: max.saturating_add(1),
        }
    }

    /// Charge `line` and the newline that follows it.
    fn charge(&mut self, line: &str) -> Result<()> {
        let left = self
            .left
            .checked_sub(line.len().saturating_add(1))
            .ok_or_else(|| {
                BridgeError::McpInvalidRequest(format!(
                    "the output of the filter exceeds {} bytes (limits.max_output_bytes): \
                     narrow the filter",
                    self.max
                ))
            })?;
        self.left = left;
        Ok(())
    }
}

/// A filter of a caller, compiled once, and the format of its outputs.
struct Program {
    filter: jaq_core::Filter<Data>,
    format: Format,
}

impl Program {
    fn compile(filter_expr: &str, format: Format) -> Result<Self> {
        Ok(Self {
            filter: compile(filter_expr, confined)?,
            format,
        })
    }

    /// Run on `input`: each output, or the line that reports its error,
    /// written in the format, charged to `budget` and joined with newlines.
    fn run(&self, input: Val, budget: &mut OutputBudget) -> Result<String> {
        let render = self.format.render();
        let ctx = Ctx::<Data>::new(&self.filter.lut, Vars::new([]));
        let mut lines = Vec::new();
        for value in self.filter.id.run((ctx, input)) {
            let line = outcome(value).map_or_else(|error| error, |val| render(&val));
            budget.charge(&line)?;
            lines.push(line);
        }
        Ok(lines.join("\n"))
    }
}

/// Run `filter_expr` on the JSON text `input`.
///
/// The outputs are joined with newlines. The filter reads its input and
/// nothing of the process: `env` and `halt` are refused, and `stderr` and
/// `debug` write nothing. A runtime error of the filter is a line of the
/// output.
///
/// # Errors
///
/// `BridgeError::McpInvalidRequest` when `input` is not JSON (the message
/// suggests `columns` or `limit` instead), when the filter does not parse or
/// compile, and when the outputs exceed `budget`.
pub(crate) fn filter_json(
    input: &str,
    filter_expr: &str,
    format: Format,
    budget: &mut OutputBudget,
) -> Result<String> {
    let input = parse_input(input)?;
    Program::compile(filter_expr, format)?.run(input, budget)
}

/// Run `filter_expr` on each JSON text of `documents`, compiled once.
///
/// The outputs of each document that has any are joined with newlines, in
/// order, all charged to the one `budget`. No document, no compilation: an
/// empty stream reports no error of the filter.
///
/// # Errors
///
/// What [`filter_json`] returns, for the first document that fails.
pub(crate) fn filter_each(
    documents: &[String],
    filter_expr: &str,
    format: Format,
    budget: &mut OutputBudget,
) -> Result<String> {
    if documents.is_empty() {
        return Ok(String::new());
    }
    let program = Program::compile(filter_expr, format)?;
    let mut outputs = Vec::new();
    for document in documents {
        let output = program.run(parse_input(document)?, budget)?;
        if !output.is_empty() {
            outputs.push(output);
        }
    }
    Ok(outputs.join("\n"))
}

/// Convert a single jaq `Val` to one TSV line, each cell escaped by
/// `tsv::row`.
///
/// Arrays/objects → values joined by `\t`. Scalars → unquoted string.
/// Implementation note: jaq's `Val` does not implement `serde::Serialize`,
/// so we go through its `Display` impl which produces valid JSON.
fn val_to_tsv_line(val: &Val) -> String {
    let json_str = val.to_string();
    match serde_json::from_str::<serde_json::Value>(&json_str) {
        Ok(json) => json_to_tsv_line(&json),
        // Fallback: jaq's string representation if it's not valid JSON
        // (shouldn't happen since jaq Val::Display always emits JSON),
        // as one cell.
        Err(_) => tsv::row([json_str]),
    }
}

/// Convert a `serde_json::Value` to one TSV line.
fn json_to_tsv_line(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::Array(arr) => tsv::row(arr.iter().map(json_scalar_to_string)),
        serde_json::Value::Object(obj) => tsv::row(obj.values().map(json_scalar_to_string)),
        _ => tsv::row([json_scalar_to_string(val)]),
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

    /// The engine as its child process runs it, with no bound on the output.
    fn apply_jq_filter(input: &str, filter_expr: &str) -> Result<String> {
        filter_json(
            input,
            filter_expr,
            Format::Json,
            &mut OutputBudget::new(usize::MAX),
        )
    }

    /// [`apply_jq_filter`] with each output written as a TSV row.
    fn apply_jq_filter_tsv(input: &str, filter_expr: &str) -> Result<String> {
        filter_json(
            input,
            filter_expr,
            Format::Tsv,
            &mut OutputBudget::new(usize::MAX),
        )
    }

    /// The outputs fill the budget exactly, newlines between them included,
    /// and one byte more is refused. A filter that would write without end
    /// stops at the budget, runtime errors included.
    #[test]
    fn the_budget_bounds_what_a_filter_writes() {
        let run = |filter: &str, max| {
            filter_json("[1,2,3]", filter, Format::Json, &mut OutputBudget::new(max))
        };
        assert_eq!(run(".[]", 5).unwrap(), "1\n2\n3");
        let err = run(".[]", 4).unwrap_err().to_string();
        assert!(err.contains("exceeds 4 bytes"), "{err}");
        assert!(err.contains("limits.max_output_bytes"), "{err}");
        assert_eq!(run("empty", 0).unwrap(), "");
        for filter in ["repeat(.)", "range(1e18) | error"] {
            let err = run(filter, 1024).unwrap_err().to_string();
            assert!(err.contains("exceeds 1024 bytes"), "{filter}: {err}");
        }
    }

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

    /// The natives of jaq whose effect on the process that runs them was
    /// read: every one reads its input and returns values, except the four
    /// `confined` replaces. An update of jaq that adds a native fails here
    /// until it is read: a native runs, for whoever sent the call, in a
    /// filter process that holds nothing of the bridge but has the rights of
    /// its user.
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

    /// A value holding a tab, a line feed, a carriage return or a backslash
    /// stays in its cell: each output is one line with one tab fewer than it
    /// has cells, whatever its values hold.
    #[test]
    fn a_value_cannot_add_a_column_or_a_row() {
        assert_eq!(
            apply_jq_filter_tsv(r#"[["a\tb","c\nd","e\rf","g\\h"]]"#, ".[]").unwrap(),
            "a\\tb\tc\\nd\te\\rf\tg\\\\h"
        );
        assert_eq!(
            apply_jq_filter_tsv(r#"["x\ny\tz"]"#, ".[]").unwrap(),
            "x\\ny\\tz"
        );
        let rows = apply_jq_filter_tsv(r#"["a\nb","c\td","e\\f"]"#, ".[] | [., .]").unwrap();
        assert_eq!(rows.lines().count(), 3, "{rows}");
        assert!(
            rows.lines().all(|row| row.matches('\t').count() == 1),
            "{rows}"
        );
    }

    /// The values of an object, and the JSON text of a nested value, are
    /// escaped the same way: one rule reads every cell back.
    #[test]
    fn an_object_and_a_nested_value_are_escaped_too() {
        assert_eq!(
            apply_jq_filter_tsv(r#"{"a":"1\t2","b":"3\n4"}"#, ".").unwrap(),
            "1\\t2\t3\\n4"
        );
        assert_eq!(
            apply_jq_filter_tsv(r#"[[["a\tb"]]]"#, ".[]").unwrap(),
            r#"["a\\tb"]"#
        );
    }

    /// A tab the filter writes itself is a value like any other: written
    /// `\t`, it leaves the row one cell. jaq has no `@tsv`.
    #[test]
    fn a_tab_the_filter_writes_is_escaped() {
        assert_eq!(
            apply_jq_filter_tsv("[[1,2]]", r#".[] | map(tostring) | join("\t")"#).unwrap(),
            "1\\t2"
        );
        assert!(apply_jq_filter("[[1]]", ".[] | @tsv").is_err());
    }

    /// The line of an error is JSON text, as jaq writes it: a value that
    /// holds a tab or a line break leaves it one line with no tab.
    #[test]
    fn an_error_line_holds_no_tab_and_no_line_break() {
        let out = apply_jq_filter_tsv(r#"["a\tb\nc"]"#, ".[] | error").unwrap();
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(!out.contains('\t'), "{out}");
    }

    /// The output budget counts the bytes as written, escapes included: the
    /// cell `a<tab>b` is written in 4 bytes, so a budget of 4 holds it and a
    /// budget of 3, the size of the raw cell, does not.
    #[test]
    fn the_budget_counts_the_escapes() {
        let input = r#"["a\tb"]"#;
        assert_eq!(
            filter_json(input, ".[]", Format::Tsv, &mut OutputBudget::new(4)).unwrap(),
            "a\\tb"
        );
        assert!(filter_json(input, ".[]", Format::Tsv, &mut OutputBudget::new(3)).is_err());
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
