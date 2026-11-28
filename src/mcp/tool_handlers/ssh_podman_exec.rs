//! SSH Podman Exec Tool Handler
//!
//! Executes a command inside a running Podman container on a remote host via SSH.

use serde::Deserialize;

use crate::config::HostConfig;
use crate::domain::use_cases::podman::PodmanCommandBuilder;
use crate::domain::use_cases::shell::refuse_option_like;
use crate::error::Result;
use crate::mcp::protocol::ToolCallResult;
use crate::mcp::standard_tool::{
    StandardTool, StandardToolHandler, impl_common_args, validate_free_form_command,
};
use crate::mcp_standard_tool;
use crate::ports::ToolContext;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshPodmanExecArgs {
    host: String,
    container: String,
    command: String,
    #[serde(default)]
    interactive: Option<bool>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default)]
    max_output: Option<u64>,
    #[serde(default)]
    save_output: Option<String>,
}

impl_common_args!(SshPodmanExecArgs);

#[mcp_standard_tool(name = "ssh_podman_exec", group = "podman", annotation = "destructive")]
pub struct PodmanExecTool;

impl StandardTool for PodmanExecTool {
    type Args = SshPodmanExecArgs;

    const NAME: &'static str = "ssh_podman_exec";

    const DESCRIPTION: &'static str = "Execute a command inside a running Podman container on a \
        remote host (runs `podman exec`). Use ssh_podman_ps first to confirm the container is \
        running and obtain its name or ID. For host-level commands use ssh_exec instead. \
        For Docker containers use ssh_docker_exec instead. Note: interactive=true adds a \
        pseudo-TTY (-it) and is rarely useful over a non-interactive SSH connection; \
        leave it false for scripted commands.";

    const SCHEMA: &'static str = r#"{
        "type": "object",
        "properties": {
            "host": {
                "type": "string",
                "description": "Host alias from config.yaml (use ssh_status to list available hosts)"
            },
            "container": {
                "type": "string",
                "description": "Container name or ID to execute in (discover running containers with ssh_podman_ps)"
            },
            "command": {
                "type": "string",
                "description": "Command to execute inside the container"
            },
            "interactive": {
                "type": "boolean",
                "description": "Run in interactive mode with pseudo-TTY (default: false)"
            },
            "timeout_seconds": {
                "type": "integer",
                "description": "Optional timeout in seconds (default: from config)",
                "minimum": 1,
                "maximum": 3600
            },
            "max_output": {
                "type": "integer",
                "description": "Max output characters (default: from server config, typically 40000, 0 = no limit). Truncated output includes an output_id for retrieval via ssh_output_fetch.",
                "minimum": 0
            },
            "save_output": {
                "type": "string",
                "description": "Save full output to a local file (on MCP server). Claude Code can then read this file directly with its Read tool."
            }
        },
        "required": ["host", "container", "command"]
    }"#;

    fn validate(args: &SshPodmanExecArgs, _host_config: &HostConfig) -> Result<()> {
        refuse_option_like("container", &args.container)?;
        // `sh -c` reads a command string that starts with `-` as its own options.
        refuse_option_like("command", &args.command)
    }

    /// `command` is a free-form script from the request, so it faces the same
    /// whitelist as `ssh_exec`, not only the blacklist `validate_builtin`
    /// applies to builder-produced commands.
    fn pre_execute(
        args: &SshPodmanExecArgs,
        ctx: &ToolContext,
    ) -> impl std::future::Future<Output = Result<Option<ToolCallResult>>> + Send {
        std::future::ready(
            validate_free_form_command(ctx, Self::NAME, &args.host, &args.command).map(|()| None),
        )
    }

    fn build_command(args: &SshPodmanExecArgs, _host_config: &HostConfig) -> Result<String> {
        Ok(PodmanCommandBuilder::build_exec_command(
            &args.container,
            &args.command,
            args.interactive.unwrap_or(false),
        ))
    }
}

/// Handler for the `ssh_podman_exec` tool.
pub type SshPodmanExecHandler = StandardToolHandler<PodmanExecTool>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::BridgeError;
    use crate::ports::ToolHandler;
    use crate::ports::mock::create_test_context;
    use serde_json::json;

    #[tokio::test]
    async fn test_missing_arguments() {
        let handler = SshPodmanExecHandler::new();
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
        let handler = SshPodmanExecHandler::new();
        let ctx = create_test_context();
        let result = handler
            .execute(
                Some(json!({"host": "nonexistent", "container": "myapp", "command": "ls"})),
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
        let handler = SshPodmanExecHandler::new();
        assert_eq!(handler.name(), "ssh_podman_exec");
        let schema = handler.schema();
        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        let required = schema_json["required"].as_array().unwrap();
        assert!(required.contains(&json!("host")));
        assert!(required.contains(&json!("container")));
        assert!(required.contains(&json!("command")));
    }

    fn test_host_config() -> crate::config::HostConfig {
        crate::config::HostConfig {
            hostname: "test".to_string(),
            port: 22,
            user: "test".to_string(),
            auth: crate::config::AuthConfig::Agent,
            description: None,
            host_key_verification: crate::config::HostKeyVerification::default(),
            proxy_jump: None,
            socks_proxy: None,
            sudo_password: None,
            tags: Vec::new(),
            os_type: crate::config::OsType::default(),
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

    #[test]
    fn test_build_command_defaults() {
        let args: SshPodmanExecArgs =
            serde_json::from_value(json!({"host": "s", "container": "myapp", "command": "ls"}))
                .unwrap();
        let host = test_host_config();
        let cmd = PodmanExecTool::build_command(&args, &host).unwrap();
        assert_ne!(cmd, "");
        assert!(cmd.contains("podman"));
    }

    fn mock_output(stdout: &str) -> crate::ssh::CommandOutput {
        crate::ssh::CommandOutput {
            stdout: stdout.to_string(),
            stderr: String::new(),
            exit_code: 0,
            duration_ms: 42,
        }
    }

    fn server1_hosts() -> std::collections::HashMap<String, crate::config::HostConfig> {
        use crate::config::{AuthConfig, HostConfig, HostKeyVerification, OsType};
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "server1".to_string(),
            HostConfig {
                hostname: "192.168.1.100".to_string(),
                port: 22,
                user: "test".to_string(),
                auth: AuthConfig::Agent,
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
            },
        );
        hosts
    }

    fn permissive_ctx(mock_out: crate::ssh::CommandOutput) -> crate::ports::ToolContext {
        use crate::config::SessionConfig;
        use crate::config::{Config, LimitsConfig, SecurityConfig, SecurityMode};
        use crate::domain::CommandHistory;
        use crate::domain::ExecuteCommandUseCase;
        use crate::domain::TunnelManager;
        use crate::domain::history::HistoryConfig;
        use crate::ports::ExecutorRouter;
        use crate::security::AuditLogger;
        use crate::security::RateLimiter;
        use crate::security::{CommandValidator, Sanitizer};
        use crate::ssh::SessionManager;
        use std::sync::Arc;
        let sec = SecurityConfig {
            mode: SecurityMode::Permissive,
            blacklist: Vec::new(),
            ..SecurityConfig::default()
        };
        let config = Config {
            hosts: server1_hosts(),
            security: sec.clone(),
            limits: LimitsConfig::default(),
            ..Config::default()
        };
        let validator = Arc::new(CommandValidator::new(&sec));
        let sanitizer = Arc::new(Sanitizer::with_defaults());
        let audit_logger = Arc::new(AuditLogger::disabled());
        let history = Arc::new(CommandHistory::new(&HistoryConfig::default()));
        let execute_use_case = Arc::new(ExecuteCommandUseCase::new(
            Arc::clone(&validator),
            Arc::clone(&sanitizer),
            Arc::clone(&audit_logger),
            Arc::clone(&history),
        ));
        crate::ports::ToolContext {
            mrtr: crate::ports::MrtrSlot::default(),
            config: Arc::new(config),
            validator,
            sanitizer,
            audit_logger,
            history,
            connection_pool: Arc::new(ExecutorRouter::mock(mock_out)),
            execute_use_case,
            rate_limiter: Arc::new(RateLimiter::new(0)),
            session_manager: Arc::new(SessionManager::new(SessionConfig::default())),
            tunnel_manager: Arc::new(TunnelManager::new(20)),
            output_cache: None,
            runtime_max_output_chars: None,
            roots: Vec::new(),
            session_recorder: None,
            metrics: None,
            cancel_token: None,
            notification_tx: None,
            progress_token: None,
            client_supports_elicitation: false,
            client_supports_sampling: false,
            mcp_logger: None,
        }
    }

    #[tokio::test]
    async fn test_full_pipeline_success() {
        let handler = SshPodmanExecHandler::new();
        let ctx = permissive_ctx(mock_output("mock output"));
        let result = handler
            .execute(
                Some(json!({"host": "server1", "container": "mycontainer", "command": "ls"})),
                &ctx,
            )
            .await
            .unwrap();
        assert!(result.is_error.is_none() || result.is_error == Some(false));
    }

    #[tokio::test]
    async fn test_container_starting_with_dash_is_refused() {
        let handler = SshPodmanExecHandler::new();
        let ctx = crate::ports::mock::create_test_context_with_host();
        let err = handler
            .execute(
                Some(json!({"host": "server1", "container": "-x", "command": "ls"})),
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("'container' must not start with '-'"),
            "{err}"
        );
    }

    #[test]
    fn test_build_command_runs_command_through_sh_c() {
        let args: SshPodmanExecArgs = serde_json::from_value(
            json!({"host": "s", "container": "c", "command": "true; id; #"}),
        )
        .unwrap();
        let cmd = PodmanExecTool::build_command(&args, &test_host_config()).unwrap();
        assert!(cmd.ends_with(" 'c' sh -c 'true; id; #'"), "{cmd}");
    }

    #[tokio::test]
    async fn test_command_outside_whitelist_is_denied() {
        let ctx = crate::ports::mock::create_test_context_with_whitelist(&["^echo"]);
        let args: SshPodmanExecArgs =
            serde_json::from_value(json!({"host": "server1", "container": "c", "command": "id"}))
                .unwrap();
        let result = PodmanExecTool::pre_execute(&args, &ctx).await;
        assert!(
            matches!(result, Err(BridgeError::CommandDenied { .. })),
            "command must be whitelist-checked, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn test_whitelisted_command_is_allowed() {
        let ctx = crate::ports::mock::create_test_context_with_whitelist(&["^echo"]);
        let args: SshPodmanExecArgs = serde_json::from_value(
            json!({"host": "server1", "container": "c", "command": "echo ok"}),
        )
        .unwrap();
        let result = PodmanExecTool::pre_execute(&args, &ctx).await;
        assert!(result.is_ok(), "got: {result:?}");
    }

    #[tokio::test]
    async fn a_command_starting_with_a_dash_is_refused() {
        let ctx = crate::ports::mock::create_test_context_with_host();
        let err = SshPodmanExecHandler::new()
            .execute(
                Some(json!({"host": "server1", "container": "c", "command": "-s"})),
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
