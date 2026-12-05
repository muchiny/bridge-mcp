//! `apply_reduction` with a `jq_filter` or a `yq_filter`: the filter runs in a
//! child process, the `bridge-mcp` cargo built for these tests, and `limit`
//! caps its results afterwards.

#![cfg(all(feature = "jq", feature = "cli"))]

use std::path::PathBuf;

use bridge_mcp::config::LimitsConfig;
use bridge_mcp::domain::data_reduction::DataReductionArgs;
use bridge_mcp::domain::output_kind::OutputKind;
use bridge_mcp::mcp::standard_tool::apply_reduction;

/// Reduce `stdout` with the reduction arguments `args`, as a tool whose
/// output is `kind`: whether a filter ran, and the output.
async fn reduce(stdout: &str, args: serde_json::Value, kind: OutputKind) -> (bool, String) {
    let _ =
        bridge_mcp::filter_process::use_program(PathBuf::from(env!("CARGO_BIN_EXE_bridge-mcp")));
    let mut args = args;
    let dr = DataReductionArgs::extract(&mut args).expect("reduction arguments");
    let mut out = stdout.to_string();
    let applied = apply_reduction(&mut out, &dr, kind, &LimitsConfig::default())
        .await
        .unwrap();
    (applied, out)
}

#[tokio::test]
async fn a_jq_filter_selects_a_field_of_json_output() {
    for kind in [OutputKind::Json, OutputKind::Auto] {
        let (applied, out) = reduce(
            r#"{"name": "test", "value": 42}"#,
            serde_json::json!({"jq_filter": ".name"}),
            kind,
        )
        .await;
        assert!(applied, "{kind:?}");
        assert_eq!(out, "\"test\"", "{kind:?}");
    }
}

#[tokio::test]
async fn a_yq_filter_selects_a_field_of_yaml_output() {
    let (applied, out) = reduce(
        "name: test\nvalue: 42\n",
        serde_json::json!({"yq_filter": ".name"}),
        OutputKind::Yaml,
    )
    .await;
    assert!(applied, "yq must report applied when yq_filter is set");
    assert_eq!(out, "\"test\"");
}

/// For `OutputKind::Json`, the `limit` fallback on a top-level array runs
/// only when jq did not: with both `jq_filter` and `limit`, jq wins.
#[tokio::test]
async fn json_jq_wins_over_limit() {
    let (applied, out) = reduce(
        r#"[{"a":1},{"a":2},{"a":3},{"a":4},{"a":5}]"#,
        serde_json::json!({"jq_filter": ".[0:1]", "limit": 2}),
        OutputKind::Json,
    )
    .await;
    assert!(applied, "jq must be applied for Json kind with jq_filter");
    let parsed: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
    assert_eq!(
        parsed.len(),
        1,
        "jq's `.[0:1]` slice (1 element) must win over limit=2"
    );
}

#[tokio::test]
async fn json_limit_caps_jq_results() {
    let (applied, out) = reduce(
        r#"{"items":[{"n":"a"},{"n":"b"},{"n":"c"}]}"#,
        serde_json::json!({"jq_filter": ".items[].n", "limit": 2}),
        OutputKind::Json,
    )
    .await;
    assert!(applied);
    assert_eq!(out, "\"a\"\n\"b\"");
}

#[tokio::test]
async fn auto_limit_caps_jq_tsv_rows() {
    let (applied, out) = reduce(
        r#"{"items":[{"n":"a"},{"n":"b"},{"n":"c"}]}"#,
        serde_json::json!({"jq_filter": ".items[] | [.n]", "output_format": "tsv", "limit": 1}),
        OutputKind::Auto,
    )
    .await;
    assert!(applied);
    assert_eq!(out, "a");
}

#[tokio::test]
async fn yaml_limit_caps_yq_results() {
    let (applied, out) = reduce(
        "items:\n- a\n- b\n- c\n",
        serde_json::json!({"yq_filter": ".items[]", "limit": 2}),
        OutputKind::Yaml,
    )
    .await;
    assert!(applied);
    assert_eq!(out, "\"a\"\n\"b\"");
}

#[tokio::test]
async fn auto_applies_yq_filter_to_yaml_output() {
    let (applied, out) = reduce(
        "items:\n- metadata:\n    name: a\n- metadata:\n    name: b\n",
        serde_json::json!({"yq_filter": ".items[] | [.metadata.name]", "output_format": "tsv"}),
        OutputKind::Auto,
    )
    .await;
    assert!(applied);
    assert_eq!(out, "a\nb");
}

#[tokio::test]
async fn limit_larger_than_the_result_set_changes_nothing() {
    let (applied, out) = reduce(
        r#"{"items":[{"n":"a"},{"n":"b"}]}"#,
        serde_json::json!({"jq_filter": ".items[].n", "limit": 10}),
        OutputKind::Json,
    )
    .await;
    assert!(applied);
    assert_eq!(out, "\"a\"\n\"b\"");
}
