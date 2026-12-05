//! crictl exec Tool Handler — execute a command inside a CRI container.

use serde::Deserialize;

use crate::config::HostConfig;
use crate::domain::use_cases::crictl::{CrictlCommandBuilder, validate_container_id};
use crate::error::{BridgeError, Result};
use crate::mcp::protocol::ToolCallResult;
use crate::mcp::standard_tool::{
    StandardTool, StandardToolHandler, impl_common_args, validate_free_form_command,
};
use crate::mcp_standard_tool;
use crate::ports::ToolContext;

/// Arguments for the `ssh_crictl_exec` tool.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshCrictlExecArgs {
    host: String,
    container_id: String,
    command: String,
    #[serde(default = "default_true")]
    sync: bool,
    #[serde(default)]
    crictl_bin: Option<String>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default)]
    max_output: Option<u64>,
    save_output: Option<String>,
}

fn default_true() -> bool {
    true
}

impl_common_args!(SshCrictlExecArgs);

/// Handler marker for `ssh_crictl_exec`.
#[mcp_standard_tool(name = "ssh_crictl_exec", group = "cri", annotation = "destructive")]
pub struct CrictlExecTool;

impl StandardTool for CrictlExecTool {
    type Args = SshCrictlExecArgs;
    const NAME: &'static str = "ssh_crictl_exec";
    const DESCRIPTION: &'static str = "Execute a command inside a running CRI container on a K3s node via `crictl exec`. \
        The command is run as `sh -c <command>` inside the container. \
        `sync=true` (default) waits for completion and returns stdout/stderr; \
        `sync=false` runs detached. Use for in-container diagnostics without kubectl.";
    const SCHEMA: &'static str = r#"{
        "type": "object",
        "properties": {
            "host": {"type": "string", "description": "Host alias from config.yaml (use ssh_status to list hosts)"},
            "container_id": {"type": "string", "description": "Container ID to execute the command in (from ssh_crictl_ps)"},
            "command": {"type": "string", "description": "Shell command to run inside the container (executed as 'sh -c <command>')"},
            "sync": {"type": "boolean", "description": "Wait for command completion and return output (crictl exec -s). Default true."},
            "crictl_bin": {"type": "string", "description": "Custom crictl binary/prefix (default: auto-detect 'k3s crictl')"},
            "timeout_seconds": {"type": "integer", "description": "Optional timeout in seconds (default: from config)", "minimum": 1, "maximum": 3600},
            "max_output": {"type": "integer", "description": "Max output characters (0 = no limit). Truncated output yields an output_id for ssh_output_fetch.", "minimum": 0},
            "save_output": {"type": "string", "description": "Save full output to a local file on the MCP server."}
        },
        "required": ["host", "container_id", "command"]
    }"#;

    // RawText is the default output kind — no OUTPUT_KIND const needed.

    fn validate(args: &SshCrictlExecArgs, _host_config: &HostConfig) -> Result<()> {
        // `sh -c` reads a command string that starts with `-` as its own options.
        crate::domain::use_cases::shell::refuse_option_like("command", &args.command)
    }

    /// `command` is a free-form script from the request, so it faces the same
    /// whitelist as `ssh_exec`, not only the blacklist `validate_builtin`
    /// applies to builder-produced commands.
    fn pre_execute(
        args: &SshCrictlExecArgs,
        ctx: &ToolContext,
    ) -> impl std::future::Future<Output = Result<Option<ToolCallResult>>> + Send {
        std::future::ready(
            validate_free_form_command(ctx, Self::NAME, &args.host, &args.command).map(|()| None),
        )
    }

    fn build_command(args: &SshCrictlExecArgs, _host_config: &HostConfig) -> Result<String> {
        if args.container_id.is_empty() {
            return Err(BridgeError::McpMissingParam {
                param: "container_id".to_string(),
            });
        }
        if args.command.is_empty() {
            return Err(BridgeError::McpMissingParam {
                param: "command".to_string(),
            });
        }
        validate_container_id(&args.container_id)?;
        Ok(CrictlCommandBuilder::build_exec_command(
            args.crictl_bin.as_deref(),
            &args.container_id,
            &args.command,
            args.sync,
        ))
    }
}

/// Handler for `ssh_crictl_exec`.
pub type SshCrictlExecHandler = StandardToolHandler<CrictlExecTool>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HostKeyVerification, OsType};
    use crate::error::BridgeError;
    use crate::ports::ToolHandler;
    use crate::ports::mock::create_test_context;
    use serde_json::json;

    fn test_host_config() -> HostConfig {
        HostConfig {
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
        }
    }

    #[tokio::test]
    async fn test_missing_arguments() {
        let handler = SshCrictlExecHandler::new();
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
        let handler = SshCrictlExecHandler::new();
        let ctx = create_test_context();
        let result = handler
            .execute(
                Some(json!({
                    "host": "nonexistent",
                    "container_id": "abc123",
                    "command": "ls /"
                })),
                &ctx,
            )
            .await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::UnknownHost { host } => assert_eq!(host, "nonexistent"),
            e => panic!("Expected UnknownHost, got: {e:?}"),
        }
    }

    #[test]
    fn test_schema() {
        let handler = SshCrictlExecHandler::new();
        assert_eq!(handler.name(), "ssh_crictl_exec");
        assert_ne!(handler.description(), "");
        let schema = handler.schema();
        assert_eq!(schema.name, "ssh_crictl_exec");
        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        assert_eq!(schema_json["type"], "object");
        let required = schema_json["required"].as_array().unwrap();
        assert!(required.contains(&json!("host")));
        assert!(required.contains(&json!("container_id")));
        assert!(required.contains(&json!("command")));
    }

    #[test]
    fn test_args_deserialization() {
        let json = json!({
            "host": "k3s-node",
            "container_id": "abc123def456",
            "command": "cat /etc/hostname",
            "sync": false,
            "crictl_bin": "crictl",
            "timeout_seconds": 30,
            "max_output": 10000
        });
        let args: SshCrictlExecArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.host, "k3s-node");
        assert_eq!(args.container_id, "abc123def456");
        assert_eq!(args.command, "cat /etc/hostname");
        assert!(!args.sync);
        assert_eq!(args.crictl_bin, Some("crictl".to_string()));
        assert_eq!(args.timeout_seconds, Some(30));
        assert_eq!(args.max_output, Some(10000));
    }

    #[test]
    fn test_args_minimal_deserialization() {
        let json = json!({
            "host": "k3s-node",
            "container_id": "abc123",
            "command": "ls /"
        });
        let args: SshCrictlExecArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.host, "k3s-node");
        assert_eq!(args.container_id, "abc123");
        assert_eq!(args.command, "ls /");
        assert!(args.sync); // default_true
        assert!(args.crictl_bin.is_none());
    }

    #[test]
    fn test_schema_optional_fields() {
        let handler = SshCrictlExecHandler::new();
        let schema = handler.schema();
        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        let properties = schema_json["properties"].as_object().unwrap();

        assert!(properties.contains_key("sync"));
        assert!(properties.contains_key("crictl_bin"));
        assert!(properties.contains_key("timeout_seconds"));
        assert!(properties.contains_key("max_output"));
        assert!(properties.contains_key("save_output"));
    }

    #[test]
    fn test_args_debug() {
        let json = json!({
            "host": "k3s-node",
            "container_id": "abc123",
            "command": "date"
        });
        let args: SshCrictlExecArgs = serde_json::from_value(json).unwrap();
        let debug_str = format!("{args:?}");
        assert!(debug_str.contains("SshCrictlExecArgs"));
    }

    #[tokio::test]
    async fn test_invalid_json_type() {
        let handler = SshCrictlExecHandler::new();
        let ctx = create_test_context();
        let result = handler.execute(Some(json!({"host": 123})), &ctx).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::McpInvalidRequest(_) => {}
            e => panic!("Expected McpInvalidRequest, got: {e:?}"),
        }
    }

    // ============== build_command Tests ==============

    #[test]
    fn test_build_command_exec_sync() {
        let args = SshCrictlExecArgs {
            host: "s1".into(),
            container_id: "abc123".into(),
            command: "ls /tmp".into(),
            sync: true,
            crictl_bin: Some("crictl".into()),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        };
        let cmd = CrictlExecTool::build_command(&args, &test_host_config()).unwrap();
        assert!(cmd.contains("crictl exec -s"), "cmd: {cmd}");
        assert!(cmd.contains("'abc123'"), "cmd: {cmd}");
        assert!(cmd.contains("sh -c 'ls /tmp'"), "cmd: {cmd}");
    }

    #[test]
    fn test_build_command_exec_no_sync() {
        let args = SshCrictlExecArgs {
            host: "s1".into(),
            container_id: "abc123".into(),
            command: "date".into(),
            sync: false,
            crictl_bin: Some("crictl".into()),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        };
        let cmd = CrictlExecTool::build_command(&args, &test_host_config()).unwrap();
        assert!(cmd.contains("crictl exec"), "cmd: {cmd}");
        assert!(!cmd.contains("-s"), "no -s flag: {cmd}");
        assert!(cmd.contains("sh -c 'date'"), "cmd: {cmd}");
    }

    #[tokio::test]
    async fn test_command_outside_whitelist_is_denied() {
        let ctx = crate::ports::mock::create_test_context_with_whitelist(&["^echo"]);
        let args: SshCrictlExecArgs = serde_json::from_value(
            json!({"host": "server1", "container_id": "abc", "command": "id"}),
        )
        .unwrap();
        let result = CrictlExecTool::pre_execute(&args, &ctx).await;
        assert!(
            matches!(result, Err(BridgeError::CommandDenied { .. })),
            "command must be whitelist-checked, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn test_whitelisted_command_is_allowed() {
        let ctx = crate::ports::mock::create_test_context_with_whitelist(&["^echo"]);
        let args: SshCrictlExecArgs = serde_json::from_value(
            json!({"host": "server1", "container_id": "abc", "command": "echo ok"}),
        )
        .unwrap();
        let result = CrictlExecTool::pre_execute(&args, &ctx).await;
        assert!(result.is_ok(), "got: {result:?}");
    }

    #[tokio::test]
    async fn a_command_starting_with_a_dash_is_refused() {
        let ctx = crate::ports::mock::create_test_context_with_host();
        let err = SshCrictlExecHandler::new()
            .execute(
                Some(json!({"host": "server1", "container_id": "c", "command": "-s"})),
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("'command' must not start with '-'"),
            "{err}"
        );
    }
}
