//! SSH AWX Activity Tool Handler
//!
//! Queries the AWX activity stream (audit trail) via REST API relayed
//! through SSH.

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;

use crate::domain::output_kind::OutputKind;
use crate::domain::use_cases::awx::{AwxCommandBuilder, HttpMethod};
use crate::error::{BridgeError, Result};
use crate::mcp::protocol::ToolCallResult;
use crate::mcp_tool;
use crate::ports::{ToolContext, ToolHandler, ToolSchema};

/// Arguments for `ssh_awx_activity` tool.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshAwxActivityArgs {
    #[serde(default)]
    object_type: Option<String>,
    #[serde(default)]
    operation: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    page_size: Option<u32>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
}

/// Handler for the `ssh_awx_activity` tool.
#[mcp_tool(name = "ssh_awx_activity", group = "awx", annotation = "read_only")]
pub struct SshAwxActivityHandler;

impl Default for SshAwxActivityHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl SshAwxActivityHandler {
    /// Create a new handler instance.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    const SCHEMA: &'static str = r#"{
        "type": "object",
        "properties": {
            "object_type": {
                "type": "string",
                "description": "Filter by object type (maps to query 'object1', e.g. 'job', 'host')"
            },
            "operation": {
                "type": "string",
                "description": "Filter by operation (e.g. 'create', 'update', 'delete')"
            },
            "actor": {
                "type": "string",
                "description": "Filter by actor username (maps to query 'actor__username')"
            },
            "page_size": {
                "type": "integer",
                "description": "Number of results per page (default: 50)",
                "minimum": 1,
                "maximum": 200
            },
            "timeout_seconds": {
                "type": "integer",
                "description": "Optional timeout in seconds (default: from config)",
                "minimum": 1,
                "maximum": 3600
            }
        },
        "required": []
    }"#;
}

#[async_trait]
impl ToolHandler for SshAwxActivityHandler {
    fn name(&self) -> &'static str {
        "ssh_awx_activity"
    }

    fn description(&self) -> &'static str {
        "Audit trail: who launched/changed what. jq_filter='.results[] | \
         {timestamp,operation,object1,actor:.summary_fields.actor.username}'"
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name(),
            description: self.description(),
            input_schema: Self::SCHEMA,
        }
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::Json
    }

    async fn execute(&self, args: Option<Value>, ctx: &ToolContext) -> Result<ToolCallResult> {
        let mut raw = args.ok_or_else(|| BridgeError::McpMissingParam {
            param: "arguments".to_string(),
        })?;
        let dr = crate::domain::data_reduction::DataReductionArgs::extract_for(
            &mut raw,
            self.name(),
            self.output_kind(),
        )?;
        let args: SshAwxActivityArgs = serde_json::from_value(raw)
            .map_err(|e| BridgeError::McpInvalidRequest(e.to_string()))?;

        let awx = ctx.config.awx.as_ref().ok_or_else(|| {
            BridgeError::McpInvalidRequest(
                "AWX not configured. Add 'awx:' section to config.yaml".to_string(),
            )
        })?;

        let page_size_str = args.page_size.unwrap_or(50).to_string();
        let mut query_params: Vec<(&str, &str)> = vec![("page_size", &page_size_str)];
        if let Some(ref object_type) = args.object_type {
            query_params.push(("object1", object_type));
        }
        if let Some(ref operation) = args.operation {
            query_params.push(("operation", operation));
        }
        if let Some(ref actor) = args.actor {
            query_params.push(("actor__username", actor));
        }
        query_params.push(("order_by", "-timestamp"));

        let timeout = AwxCommandBuilder::resolve_timeout(args.timeout_seconds, awx.api_timeout)?;
        let cmd = AwxCommandBuilder::build_api_call_checked(
            &awx.url,
            &awx.token,
            "/api/v2/activity_stream/",
            HttpMethod::Get,
            None,
            awx.verify_ssl,
            &query_params,
            timeout,
        );

        let host = &awx.ssh_host;
        let host_config = ctx
            .config
            .hosts
            .get(host)
            .ok_or_else(|| BridgeError::UnknownHost { host: host.clone() })?;
        if let Some(reason) = crate::mcp::tool_handlers::utils::awx_host_refusal(host, host_config)
        {
            ctx.execute_use_case
                .log_denied(self.name(), host, "", &reason);
            return Ok(ToolCallResult::error(reason));
        }

        let limits = ctx.config.limits.clone();
        let mut conn = ctx
            .connection_pool
            .get_connection_with_jump(host, host_config, &limits, None)
            .await?;
        let output = conn.exec(&cmd, &limits).await?;

        let raw = ctx
            .execute_use_case
            .process_success(self.name(), host, &cmd, &output.into(), &dr.used_params())
            .stdout;
        let mut stdout = AwxCommandBuilder::parse_checked_response(&raw)?;
        crate::mcp::standard_tool::apply_reduction_recorded(
            ctx,
            &mut stdout,
            &dr,
            OutputKind::Json,
        )
        .await?;
        Ok(ToolCallResult::text(stdout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::BridgeError;
    use crate::ports::ToolHandler;
    use crate::ports::mock::create_test_context;
    use serde_json::json;

    #[tokio::test]
    async fn test_missing_arguments() {
        let handler = SshAwxActivityHandler;
        let ctx = create_test_context();

        let result = handler.execute(None, &ctx).await;
        assert!(result.is_err());

        match result.unwrap_err() {
            BridgeError::McpMissingParam { param } => {
                assert_eq!(param, "arguments");
            }
            e => panic!("Expected McpMissingParam error, got: {e:?}"),
        }
    }

    #[test]
    fn test_schema() {
        let handler = SshAwxActivityHandler;
        assert_eq!(handler.name(), "ssh_awx_activity");
        assert_ne!(handler.description(), "");

        let schema = handler.schema();
        assert_eq!(schema.name, "ssh_awx_activity");

        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        assert_eq!(schema_json["type"], "object");
    }

    #[test]
    fn test_args_deserialization() {
        let json = json!({
            "object_type": "job",
            "operation": "create",
            "actor": "admin",
            "page_size": 25,
            "timeout_seconds": 60
        });

        let args: SshAwxActivityArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.object_type, Some("job".to_string()));
        assert_eq!(args.operation, Some("create".to_string()));
        assert_eq!(args.actor, Some("admin".to_string()));
        assert_eq!(args.page_size, Some(25));
        assert_eq!(args.timeout_seconds, Some(60));
    }

    #[test]
    fn test_args_minimal_deserialization() {
        let json = json!({});

        let args: SshAwxActivityArgs = serde_json::from_value(json).unwrap();
        assert!(args.object_type.is_none());
        assert!(args.operation.is_none());
        assert!(args.actor.is_none());
        assert!(args.page_size.is_none());
        assert!(args.timeout_seconds.is_none());
    }

    #[test]
    fn test_schema_optional_fields() {
        let schema_json: serde_json::Value =
            serde_json::from_str(SshAwxActivityHandler.schema().input_schema).unwrap();
        assert!(schema_json["properties"].is_object());
    }

    #[test]
    fn test_args_debug() {
        let json = json!({});
        let args: SshAwxActivityArgs = serde_json::from_value(json).unwrap();
        let debug_str = format!("{args:?}");
        assert!(debug_str.contains("SshAwxActivityArgs"));
    }

    #[tokio::test]
    async fn test_invalid_json_type() {
        let handler = SshAwxActivityHandler;
        let ctx = create_test_context();
        let result = handler
            .execute(Some(json!({"page_size": "not_a_number"})), &ctx)
            .await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::McpInvalidRequest(_) => {}
            e => panic!("Expected McpInvalidRequest, got: {e:?}"),
        }
    }

    #[tokio::test]
    async fn test_no_awx_config() {
        let handler = SshAwxActivityHandler;
        let ctx = create_test_context();

        let result = handler.execute(Some(json!({})), &ctx).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::McpInvalidRequest(msg) => {
                assert!(msg.contains("AWX not configured"));
            }
            e => panic!("Expected McpInvalidRequest about AWX config, got: {e:?}"),
        }
    }

    #[test]
    fn test_output_kind() {
        let handler = SshAwxActivityHandler;
        assert_eq!(handler.output_kind(), OutputKind::Json);
    }
}
