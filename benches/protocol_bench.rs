//! Benchmarks for what the application handlers do with a request the SDK
//! has read: extracting the params of a call, writing a result or a refusal
//! as the JSON the SDK then frames.
//!
//! Run with: `cargo bench --bench protocol_bench`

use bridge_mcp::mcp::protocol::{ToolCallParams, ToolCallResult, tool_result_value};
use bridge_mcp::mcp::refusals;
use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::{Value, json};
use std::hint::black_box;

fn tools_call_params() -> Value {
    json!({
        "name": "ssh_exec",
        "arguments": {
            "host": "production-server",
            "command": "docker ps --format '{{.Names}}\\t{{.Status}}'"
        }
    })
}

fn finished_tool_result() -> ToolCallResult {
    ToolCallResult::text(
        "CONTAINER ID   IMAGE   COMMAND   CREATED   STATUS   PORTS   NAMES\nabc123   nginx   \"nginx -g 'daemon off;'\"   2 hours ago   Up 2 hours   80/tcp   web",
    )
    .with_remote_exit_code(0)
}

fn benchmark_params_extraction(c: &mut Criterion) {
    let params_value = tools_call_params();

    c.bench_function("protocol: extract ToolCallParams from Value", |b| {
        b.iter(|| serde_json::from_value::<ToolCallParams>(black_box(params_value.clone())));
    });
}

fn benchmark_answer_serialization(c: &mut Criterion) {
    let result = finished_tool_result();

    c.bench_function("protocol: write a tool result", |b| {
        b.iter(|| tool_result_value(black_box(&result)).unwrap());
    });

    let refusal = refusals::initialize_removed("2025-11-25");

    c.bench_function("protocol: write a refusal", |b| {
        b.iter(|| serde_json::to_string(black_box(&refusal)).unwrap());
    });
}

criterion_group!(
    benches,
    benchmark_params_extraction,
    benchmark_answer_serialization,
);
criterion_main!(benches);
