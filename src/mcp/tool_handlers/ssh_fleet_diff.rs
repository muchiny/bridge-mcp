//! SSH Fleet Diff Tool Handler
//!
//! Executes a command on a host and returns its output for fleet-wide
//! comparison. Run on multiple hosts and compare outputs to detect
//! configuration drift.

use serde::Deserialize;

use crate::config::HostConfig;
use crate::domain::use_cases::orchestration::OrchestrationCommandBuilder;
use crate::error::Result;
use crate::mcp::protocol::ToolCallResult;
use crate::mcp::standard_tool::{
    StandardTool, StandardToolHandler, impl_common_args, validate_free_form_command,
};
use crate::mcp_standard_tool;
use crate::ports::ToolContext;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshFleetDiffArgs {
    host: String,
    command: String,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default)]
    max_output: Option<u64>,
    #[serde(default)]
    save_output: Option<String>,
}

impl_common_args!(SshFleetDiffArgs);

#[mcp_standard_tool(
    name = "ssh_fleet_diff",
    group = "orchestration",
    annotation = "destructive"
)]
pub struct FleetDiffTool;

impl StandardTool for FleetDiffTool {
    type Args = SshFleetDiffArgs;

    const NAME: &'static str = "ssh_fleet_diff";

    const DESCRIPTION: &'static str = "Execute a READ-ONLY command on ONE host and return its \
        raw output so you can compare it against other hosts to detect configuration drift. Call \
        this tool once per host with the same command, then diff the outputs yourself. For \
        structured drift detection using saved snapshots use ssh_env_snapshot / ssh_env_diff \
        instead. For mutating operations use ssh_canary_exec (first host) or ssh_rolling_exec \
        (each subsequent host) instead.";

    const SCHEMA: &'static str = r#"{
        "type": "object",
        "properties": {
            "host": {
                "type": "string",
                "description": "Host alias from config.yaml"
            },
            "command": {
                "type": "string",
                "description": "Read-only command to run (e.g. 'cat /etc/os-release', 'uname -a', 'systemctl list-units'). Use the same command on every host call so outputs are comparable."
            },
            "timeout_seconds": {
                "type": "integer",
                "description": "Timeout in seconds (default: from config)",
                "minimum": 1,
                "maximum": 300
            },
            "max_output": {
                "type": "integer",
                "description": "Max output characters (default: from config)",
                "minimum": 0
            },
            "save_output": {
                "type": "string",
                "description": "Save full output to a file on the remote host (absolute path)"
            }
        },
        "required": ["host", "command"]
    }"#;
    const RAW_COMMAND: bool = true;

    /// `command` is a free-form shell fragment straight from the request, so it
    /// gets the same whitelist treatment as `ssh_exec` instead of the
    /// blacklist-only `validate_builtin` the pipeline applies to
    /// builder-produced commands.
    fn pre_execute(
        args: &SshFleetDiffArgs,
        ctx: &ToolContext,
    ) -> impl std::future::Future<Output = Result<Option<ToolCallResult>>> + Send {
        std::future::ready(
            validate_free_form_command(ctx, FleetDiffTool::NAME, &args.host, &args.command)
                .map(|()| None),
        )
    }

    fn build_command(args: &SshFleetDiffArgs, _host_config: &HostConfig) -> Result<String> {
        Ok(OrchestrationCommandBuilder::build_fleet_diff_command(
            &args.command,
        ))
    }
}

pub type SshFleetDiffHandler = StandardToolHandler<FleetDiffTool>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::BridgeError;
    use crate::ports::ToolHandler;
    use crate::ports::mock::create_test_context;
    use serde_json::json;

    #[tokio::test]
    async fn test_missing_arguments() {
        let handler = SshFleetDiffHandler::new();
        let ctx = create_test_context();
        let result = handler.execute(None, &ctx).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::McpMissingParam { param } => assert_eq!(param, "arguments"),
            e => panic!("Expected McpMissingParam, got: {e:?}"),
        }
    }

    #[tokio::test]
    async fn test_unknown_host() {
        let handler = SshFleetDiffHandler::new();
        let ctx = create_test_context();
        let result = handler
            .execute(
                Some(json!({"host": "nonexistent", "command": "cat /etc/os-release"})),
                &ctx,
            )
            .await;
        assert!(result.is_err());
    }

    #[test]
    fn test_schema() {
        let handler = SshFleetDiffHandler::new();
        assert_eq!(handler.name(), "ssh_fleet_diff");
        assert_ne!(handler.description(), "");
        let schema = handler.schema();
        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        let required = schema_json["required"].as_array().unwrap();
        assert!(required.contains(&json!("host")));
        assert!(required.contains(&json!("command")));
    }

    #[test]
    fn test_args_deserialization() {
        let json = json!({
            "host": "web1",
            "command": "cat /etc/os-release",
            "timeout_seconds": 30
        });
        let args: SshFleetDiffArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.host, "web1");
        assert_eq!(args.command, "cat /etc/os-release");
        assert_eq!(args.timeout_seconds, Some(30));
    }

    #[test]
    fn test_args_minimal() {
        let json = json!({"host": "server1", "command": "uname -a"});
        let args: SshFleetDiffArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.host, "server1");
        assert_eq!(args.command, "uname -a");
        assert!(args.timeout_seconds.is_none());
    }

    #[test]
    fn test_build_command() {
        use crate::config::{HostConfig, HostKeyVerification, OsType};
        let host_config = HostConfig {
            hostname: "test".to_string(),
            port: 22,
            user: "test".to_string(),
            auth: crate::config::AuthConfig::Agent,
            description: None,
            host_key_verification: HostKeyVerification::default(),
            proxy_jump: None,
            socks_proxy: None,
            sudo_password: None,
            tags: Vec::new(),
            os_type: OsType::default(),
            shell: None,
            retry: None,
            protocol: crate::config::Protocol::default(),

            #[cfg(feature = "winrm")]
            winrm_use_tls: None,

            #[cfg(feature = "winrm")]
            winrm_accept_invalid_certs: None,

            #[cfg(feature = "winrm")]
            winrm_operation_timeout_secs: None,

            #[cfg(feature = "winrm")]
            winrm_max_envelope_size: None,
            ansible: None,
        };
        let args = SshFleetDiffArgs {
            host: "web1".to_string(),
            command: "cat /etc/os-release".to_string(),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        };
        let cmd = FleetDiffTool::build_command(&args, &host_config).unwrap();
        assert_eq!(cmd, "cat /etc/os-release");
    }

    // ── whitelist enforcement (AUDIT-2026-08 B1) ─────────────

    fn args_with(command: &str) -> SshFleetDiffArgs {
        SshFleetDiffArgs {
            host: "server1".to_string(),
            command: command.to_string(),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        }
    }

    #[tokio::test]
    async fn test_command_outside_whitelist_is_denied() {
        let ctx = crate::ports::mock::create_test_context_with_whitelist(&["^cat"]);
        let result = FleetDiffTool::pre_execute(&args_with("id"), &ctx).await;
        assert!(
            matches!(result, Err(BridgeError::CommandDenied { .. })),
            "command must be whitelist-checked, got: {result:?}"
        );
    }

    /// F54: the tool runs any command, so a client must not auto-approve it
    /// and the pipeline must not replay it after a timeout.
    #[test]
    fn fleet_diff_is_not_advertised_as_read_only() {
        let ann = crate::mcp::registry::tool_annotations("ssh_fleet_diff");
        assert_ne!(ann.read_only_hint, Some(true));
    }

    #[tokio::test]
    async fn test_whitelisted_command_is_allowed() {
        let ctx = crate::ports::mock::create_test_context_with_whitelist(&["^cat"]);
        let result = FleetDiffTool::pre_execute(&args_with("cat /etc/os-release"), &ctx).await;
        assert!(result.is_ok(), "got: {result:?}");
    }
}
