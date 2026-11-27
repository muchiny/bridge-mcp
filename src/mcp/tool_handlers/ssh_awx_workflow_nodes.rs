//! SSH AWX Workflow Nodes Tool Handler
//!
//! Lists the per-node job results of an AWX workflow job via REST API relayed through SSH.

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;

use crate::domain::output_kind::OutputKind;
use crate::domain::use_cases::awx::{AwxCommandBuilder, HttpMethod};
use crate::error::{BridgeError, Result};
use crate::mcp::protocol::ToolCallResult;
use crate::mcp_tool;
use crate::ports::{ToolContext, ToolHandler, ToolSchema};

/// Arguments for the `ssh_awx_workflow_nodes` tool.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshAwxWorkflowNodesArgs {
    /// AWX workflow job ID.
    workflow_job_id: u64,
    #[serde(default)]
    page_size: Option<u32>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
}

/// Handler for the `ssh_awx_workflow_nodes` tool.
#[mcp_tool(
    name = "ssh_awx_workflow_nodes",
    group = "awx",
    annotation = "read_only"
)]
pub struct SshAwxWorkflowNodesHandler;

impl Default for SshAwxWorkflowNodesHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl SshAwxWorkflowNodesHandler {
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
                "description": "AWX workflow job ID",
                "minimum": 1
            },
            "page_size": {
                "type": "integer",
                "description": "Number of nodes per page (default: 200)",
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
        "required": ["workflow_job_id"]
    }"#;
}

#[async_trait]
impl ToolHandler for SshAwxWorkflowNodesHandler {
    fn name(&self) -> &'static str {
        "ssh_awx_workflow_nodes"
    }

    fn description(&self) -> &'static str {
        "List the nodes of an AWX workflow job, each with its spawned job ID and status. \
         Use this to find which node failed, then fetch its log with ssh_awx_job_stdout. \
         Use jq_filter (e.g. '.results[] | {id: .id, job: .job, status: .summary_fields.job.status}')."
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
        let args: SshAwxWorkflowNodesArgs = serde_json::from_value(raw)
            .map_err(|e| BridgeError::McpInvalidRequest(e.to_string()))?;

        AwxCommandBuilder::validate_id(args.workflow_job_id)?;

        let awx = ctx.config.awx.as_ref().ok_or_else(|| {
            BridgeError::McpInvalidRequest(
                "AWX not configured. Add 'awx:' section to config.yaml".to_string(),
            )
        })?;

        let endpoint = format!(
            "/api/v2/workflow_jobs/{}/workflow_nodes/",
            args.workflow_job_id
        );
        let page_size_str = args.page_size.unwrap_or(200).to_string();
        let query_params: Vec<(&str, &str)> = vec![("page_size", &page_size_str)];

        let timeout = AwxCommandBuilder::resolve_timeout(args.timeout_seconds, awx.api_timeout)?;
        let cmd = AwxCommandBuilder::build_api_call_checked(
            &awx.url,
            &awx.token,
            &endpoint,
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
        let handler = SshAwxWorkflowNodesHandler;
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
        let handler = SshAwxWorkflowNodesHandler;
        assert_eq!(handler.name(), "ssh_awx_workflow_nodes");
        assert_ne!(handler.description(), "");
        let schema = handler.schema();
        assert_eq!(schema.name, "ssh_awx_workflow_nodes");
        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        assert_eq!(schema_json["type"], "object");
        let required = schema_json["required"].as_array().unwrap();
        assert!(required.contains(&json!("workflow_job_id")));
    }

    #[test]
    fn test_args_deserialization() {
        let json = json!({"workflow_job_id": 50, "page_size": 100, "timeout_seconds": 30});
        let args: SshAwxWorkflowNodesArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.workflow_job_id, 50);
        assert_eq!(args.page_size, Some(100));
        assert_eq!(args.timeout_seconds, Some(30));
    }

    #[test]
    fn test_args_minimal_deserialization() {
        let json = json!({"workflow_job_id": 1});
        let args: SshAwxWorkflowNodesArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.workflow_job_id, 1);
        assert!(args.page_size.is_none());
        assert!(args.timeout_seconds.is_none());
    }

    #[test]
    fn test_args_debug() {
        let json = json!({"workflow_job_id": 1});
        let args: SshAwxWorkflowNodesArgs = serde_json::from_value(json).unwrap();
        let debug_str = format!("{args:?}");
        assert!(debug_str.contains("SshAwxWorkflowNodesArgs"));
    }

    #[tokio::test]
    async fn test_invalid_json_type() {
        let handler = SshAwxWorkflowNodesHandler;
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
        let handler = SshAwxWorkflowNodesHandler;
        let ctx = create_test_context();
        let result = handler
            .execute(Some(json!({"workflow_job_id": 1})), &ctx)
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
        let handler = SshAwxWorkflowNodesHandler;
        assert_eq!(handler.output_kind(), OutputKind::Json);
    }
}
