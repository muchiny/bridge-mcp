//! SSH AWX Schedules Tool Handler
//!
//! Lists AWX schedules via REST API relayed through SSH.

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;

use crate::domain::output_kind::OutputKind;
use crate::domain::use_cases::awx::{AwxCommandBuilder, HttpMethod};
use crate::error::{BridgeError, Result};
use crate::mcp::protocol::ToolCallResult;
use crate::mcp_tool;
use crate::ports::{ToolContext, ToolHandler, ToolSchema};

/// Arguments for `ssh_awx_schedules` tool.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshAwxSchedulesArgs {
    #[serde(default)]
    page_size: Option<u32>,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
}

/// Handler for the `ssh_awx_schedules` tool.
#[mcp_tool(name = "ssh_awx_schedules", group = "awx", annotation = "read_only")]
pub struct SshAwxSchedulesHandler;

impl Default for SshAwxSchedulesHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl SshAwxSchedulesHandler {
    /// Create a new handler instance.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    const SCHEMA: &'static str = r#"{
        "type": "object",
        "properties": {
            "page_size": {
                "type": "integer",
                "description": "Number of results per page (default: 50)",
                "minimum": 1,
                "maximum": 200
            },
            "search": {
                "type": "string",
                "description": "Search filter for schedule names"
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
impl ToolHandler for SshAwxSchedulesHandler {
    fn name(&self) -> &'static str {
        "ssh_awx_schedules"
    }

    fn description(&self) -> &'static str {
        "List AWX schedules. Returns schedule names, IDs, and recurrence rules. Use \
         jq_filter to extract specific fields (e.g., '.results[] | {id,name,enabled,next_run,rrule}')."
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
        let args: SshAwxSchedulesArgs = serde_json::from_value(raw)
            .map_err(|e| BridgeError::McpInvalidRequest(e.to_string()))?;

        let awx = ctx.config.awx.as_ref().ok_or_else(|| {
            BridgeError::McpInvalidRequest(
                "AWX not configured. Add 'awx:' section to config.yaml".to_string(),
            )
        })?;

        let page_size_str = args.page_size.unwrap_or(50).to_string();
        let mut query_params: Vec<(&str, &str)> = vec![("page_size", &page_size_str)];
        if let Some(ref search) = args.search {
            query_params.push(("search", search));
        }

        let timeout = AwxCommandBuilder::resolve_timeout(args.timeout_seconds, awx.api_timeout)?;
        let cmd = AwxCommandBuilder::build_api_call_checked(
            &awx.url,
            &awx.token,
            "/api/v2/schedules/",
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
        let handler = SshAwxSchedulesHandler;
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
        let handler = SshAwxSchedulesHandler;
        assert_eq!(handler.name(), "ssh_awx_schedules");
        assert_ne!(handler.description(), "");

        let schema = handler.schema();
        assert_eq!(schema.name, "ssh_awx_schedules");

        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        assert_eq!(schema_json["type"], "object");
    }

    #[test]
    fn test_args_deserialization() {
        let json = json!({
            "page_size": 25,
            "search": "nightly",
            "timeout_seconds": 60
        });

        let args: SshAwxSchedulesArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.page_size, Some(25));
        assert_eq!(args.search, Some("nightly".to_string()));
        assert_eq!(args.timeout_seconds, Some(60));
    }

    #[test]
    fn test_args_minimal_deserialization() {
        let json = json!({});

        let args: SshAwxSchedulesArgs = serde_json::from_value(json).unwrap();
        assert!(args.page_size.is_none());
        assert!(args.search.is_none());
        assert!(args.timeout_seconds.is_none());
    }

    #[test]
    fn test_schema_optional_fields() {
        let schema_json: serde_json::Value =
            serde_json::from_str(SshAwxSchedulesHandler.schema().input_schema).unwrap();
        assert!(schema_json["properties"].is_object());
    }

    #[test]
    fn test_args_debug() {
        let json = json!({});
        let args: SshAwxSchedulesArgs = serde_json::from_value(json).unwrap();
        let debug_str = format!("{args:?}");
        assert!(debug_str.contains("SshAwxSchedulesArgs"));
    }

    #[tokio::test]
    async fn test_invalid_json_type() {
        let handler = SshAwxSchedulesHandler;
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
        let handler = SshAwxSchedulesHandler;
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
        let handler = SshAwxSchedulesHandler;
        assert_eq!(handler.output_kind(), OutputKind::Json);
    }
}
