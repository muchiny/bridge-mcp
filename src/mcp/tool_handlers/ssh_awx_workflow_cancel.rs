//! SSH AWX Workflow Cancel Tool Handler
//!
//! Cancels a running AWX workflow job via REST API relayed through SSH.

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;

use crate::domain::output_kind::OutputKind;
use crate::domain::use_cases::awx::{AwxCommandBuilder, HttpMethod};
use crate::error::{BridgeError, Result};
use crate::mcp::protocol::ToolCallResult;
use crate::mcp_tool;
use crate::ports::{ToolContext, ToolHandler, ToolSchema};

/// Arguments for the `ssh_awx_workflow_cancel` tool.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshAwxWorkflowCancelArgs {
    /// AWX workflow job ID to cancel.
    workflow_job_id: u64,
}

/// Handler for the `ssh_awx_workflow_cancel` tool.
#[mcp_tool(
    name = "ssh_awx_workflow_cancel",
    group = "awx",
    annotation = "destructive"
)]
pub struct SshAwxWorkflowCancelHandler;

impl Default for SshAwxWorkflowCancelHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl SshAwxWorkflowCancelHandler {
    /// Create a new handler instance.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    const SCHEMA: &'static str = r#"{
    "type": "object",
    "properties": {
        "workflow_job_id": {
            "type": "integer",
            "description": "AWX workflow job ID to cancel",
            "minimum": 1
        }
    },
    "required": ["workflow_job_id"]
}"#;
}

#[async_trait]
impl ToolHandler for SshAwxWorkflowCancelHandler {
    fn name(&self) -> &'static str {
        "ssh_awx_workflow_cancel"
    }

    fn description(&self) -> &'static str {
        "Cancel a running AWX workflow job, stopping its remaining nodes. Find the ID with ssh_awx_workflow_status."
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
        let args: SshAwxWorkflowCancelArgs = serde_json::from_value(raw)
            .map_err(|e| BridgeError::McpInvalidRequest(e.to_string()))?;

        AwxCommandBuilder::validate_id(args.workflow_job_id)?;

        let awx = ctx.config.awx.as_ref().ok_or_else(|| {
            BridgeError::McpInvalidRequest(
                "AWX not configured. Add 'awx:' section to config.yaml".to_string(),
            )
        })?;

        let endpoint = format!("/api/v2/workflow_jobs/{}/cancel/", args.workflow_job_id);

        let cmd = AwxCommandBuilder::build_api_call_checked(
            &awx.url,
            &awx.token,
            &endpoint,
            HttpMethod::Post,
            None,
            awx.verify_ssl,
            &[],
            awx.api_timeout,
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
        let handler = SshAwxWorkflowCancelHandler;
        let ctx = create_test_context();
        let result = handler.execute(None, &ctx).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::McpMissingParam { param } => assert_eq!(param, "arguments"),
            e => panic!("Expected McpMissingParam, got: {e:?}"),
        }
    }

    #[test]
    fn test_schema() {
        let handler = SshAwxWorkflowCancelHandler;
        assert_eq!(handler.name(), "ssh_awx_workflow_cancel");
        assert_ne!(handler.description(), "");
        let schema = handler.schema();
        assert_eq!(schema.name, "ssh_awx_workflow_cancel");
        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        assert_eq!(schema_json["type"], "object");
        let required = schema_json["required"].as_array().unwrap();
        assert!(required.contains(&json!("workflow_job_id")));
    }

    #[test]
    fn test_args_deserialization() {
        let json = json!({"workflow_job_id": 42});
        let args: SshAwxWorkflowCancelArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.workflow_job_id, 42);
    }

    #[test]
    fn test_args_minimal_deserialization() {
        let json = json!({"workflow_job_id": 1});
        let args: SshAwxWorkflowCancelArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.workflow_job_id, 1);
    }

    #[test]
    fn test_schema_optional_fields() {
        let schema_json: serde_json::Value =
            serde_json::from_str(SshAwxWorkflowCancelHandler.schema().input_schema).unwrap();
        assert!(schema_json["properties"].is_object());
    }

    #[test]
    fn test_args_debug() {
        let json = json!({"workflow_job_id": 1});
        let args: SshAwxWorkflowCancelArgs = serde_json::from_value(json).unwrap();
        let debug_str = format!("{args:?}");
        assert!(debug_str.contains("SshAwxWorkflowCancelArgs"));
    }

    #[tokio::test]
    async fn test_invalid_json_type() {
        let handler = SshAwxWorkflowCancelHandler;
        let ctx = create_test_context();
        let result = handler
            .execute(Some(json!({"workflow_job_id": "not_a_number"})), &ctx)
            .await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::McpInvalidRequest(_) => {}
            e => panic!("Expected McpInvalidRequest, got: {e:?}"),
        }
    }

    #[tokio::test]
    async fn test_no_awx_config() {
        let handler = SshAwxWorkflowCancelHandler;
        let ctx = create_test_context();
        let result = handler
            .execute(Some(json!({"workflow_job_id": 42})), &ctx)
            .await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("AWX not configured"),
            "Expected AWX not configured error, got: {err_msg}"
        );
    }

    #[test]
    fn test_output_kind() {
        let handler = SshAwxWorkflowCancelHandler;
        assert_eq!(handler.output_kind(), OutputKind::Json);
    }

    #[test]
    fn test_endpoint_uses_id() {
        let endpoint = format!("/api/v2/workflow_jobs/{}/cancel/", 77u64);
        assert_eq!(endpoint, "/api/v2/workflow_jobs/77/cancel/");
    }

    #[tokio::test]
    async fn test_validate_workflow_job_zero() {
        let handler = SshAwxWorkflowCancelHandler;
        let ctx = create_test_context();
        let result = handler
            .execute(Some(json!({"workflow_job_id": 0})), &ctx)
            .await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::CommandDenied { .. } => {}
            e => panic!("Expected CommandDenied, got: {e:?}"),
        }
    }
}
