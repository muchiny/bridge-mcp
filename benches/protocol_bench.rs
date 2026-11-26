//! Benchmarks for what the application handlers do with a request the SDK
//! has read: extracting the params of a call, serializing a result.
//!
//! Run with: `cargo bench --bench protocol_bench`

use bridge_mcp::mcp::protocol::{JsonRpcResponse, ToolCallParams};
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

fn create_success_response() -> JsonRpcResponse {
    JsonRpcResponse::success(
        Some(Value::Number(42.into())),
        json!({
            "content": [{
                "type": "text",
                "text": "CONTAINER ID   IMAGE   COMMAND   CREATED   STATUS   PORTS   NAMES\nabc123   nginx   \"nginx -g 'daemon off;'\"   2 hours ago   Up 2 hours   80/tcp   web"
            }],
            "isError": false
        }),
    )
}

fn benchmark_params_extraction(c: &mut Criterion) {
    let params_value = tools_call_params();

    c.bench_function("protocol: extract ToolCallParams from Value", |b| {
        b.iter(|| serde_json::from_value::<ToolCallParams>(black_box(params_value.clone())));
    });
}

fn benchmark_response_serialization(c: &mut Criterion) {
    let response = create_success_response();

    c.bench_function("protocol: serialize success response", |b| {
        b.iter(|| serde_json::to_string(black_box(&response)).unwrap());
    });

    let error_response = JsonRpcResponse::error(
        Some(Value::Number(1.into())),
        bridge_mcp::mcp::protocol::JsonRpcError::internal_error("Connection refused"),
    );

    c.bench_function("protocol: serialize error response", |b| {
        b.iter(|| serde_json::to_string(black_box(&error_response)).unwrap());
    });
}

criterion_group!(
    benches,
    benchmark_params_extraction,
    benchmark_response_serialization,
);
criterion_main!(benches);
