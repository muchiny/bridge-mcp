//! SSH Kubernetes Exec Tool Handler
//!
//! Executes a command inside a Kubernetes pod via `kubectl` on a remote host.
//! Runs commands in a specified container within the pod.
//! Auto-detects `kubectl` binary (k8s, k3s, microk8s).

use serde::Deserialize;

use crate::config::HostConfig;
use crate::domain::use_cases::kubernetes::KubernetesCommandBuilder;
use crate::error::Result;
use crate::mcp::protocol::ToolCallResult;
use crate::mcp::standard_tool::{
    StandardTool, StandardToolHandler, impl_common_args, validate_free_form_command,
};
use crate::mcp_standard_tool;
use crate::ports::ToolContext;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshK8sExecArgs {
    host: String,
    pod: String,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    container: Option<String>,
    #[serde(default)]
    argv: Option<Vec<String>>,
    #[serde(default)]
    stdin: Option<bool>,
    #[serde(default)]
    kubectl_bin: Option<String>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default)]
    max_output: Option<u64>,
    #[serde(default)]
    save_output: Option<String>,
}

impl_common_args!(SshK8sExecArgs);

#[mcp_standard_tool(
    name = "ssh_k8s_exec",
    group = "kubernetes",
    annotation = "destructive"
)]
pub struct K8sExecTool;

impl StandardTool for K8sExecTool {
    type Args = SshK8sExecArgs;

    const NAME: &'static str = "ssh_k8s_exec";

    const DESCRIPTION: &'static str = "Execute a command inside a Kubernetes pod via kubectl exec on a remote host. Use \
        ssh_k8s_get with resource 'pods' first to find pod names. Provide either `command` \
        (wrapped as 'sh -c', supports shell syntax) or `argv` (raw exec, no shell). For \
        reading logs without exec, use ssh_k8s_logs instead. For multi-container pods, \
        specify the container parameter. Auto-detects kubectl binary (k8s, k3s, microk8s). \
        Returns command stdout/stderr.";

    const SCHEMA: &'static str = r#"{
        "type": "object",
        "properties": {
            "host": {
                "type": "string",
                "description": "Host alias from config.yaml (use ssh_status to list available hosts)"
            },
            "pod": {
                "type": "string",
                "description": "Pod name to execute the command in"
            },
            "command": {
                "type": "string",
                "description": "Command to execute inside the pod (optional when argv is provided). Wrapped as 'sh -c <command>', so shell syntax (pipes, redirects) is supported."
            },
            "namespace": {
                "type": "string",
                "description": "Kubernetes namespace"
            },
            "container": {
                "type": "string",
                "description": "Container name for multi-container pods"
            },
            "argv": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Command and arguments as an array (alternative to command). Use this for binary arguments that should not go through sh -c."
            },
            "stdin": {
                "type": "boolean",
                "description": "Pass stdin to the container (-i flag)"
            },
            "kubectl_bin": {
                "type": "string",
                "description": "Custom kubectl binary path (default: auto-detect kubectl, k3s kubectl, microk8s kubectl)"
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
            }
        },
        "required": ["host", "pod"]
    }"#;

    /// `command` and `argv` run in the pod as a free-form script from the
    /// request, so they face the same whitelist as `ssh_exec`, not only the
    /// blacklist `validate_builtin` applies to builder-produced commands.
    /// `argv` is judged as the shell line that would pass the same words: a
    /// word with anything but plain characters is quoted, so a `'` inside an
    /// element cannot pose as the quoting a whitelist entry expects.
    fn pre_execute(
        args: &SshK8sExecArgs,
        ctx: &ToolContext,
    ) -> impl std::future::Future<Output = Result<Option<ToolCallResult>>> + Send {
        let script = match (args.command.as_deref(), args.argv.as_deref()) {
            (Some(command), _) => command.to_string(),
            (None, Some(words)) => argv_as_shell_line(words),
            (None, None) => String::new(),
        };
        std::future::ready(if script.is_empty() {
            Ok(None)
        } else {
            validate_free_form_command(ctx, Self::NAME, &args.host, &script).map(|()| None)
        })
    }

    fn build_command(args: &SshK8sExecArgs, _host_config: &HostConfig) -> Result<String> {
        crate::domain::use_cases::kubernetes::refuse_option_like_all(&[(
            "pod",
            Some(args.pod.as_str()),
        )])?;
        // `sh -c` reads a command starting with `-` as its own options.
        if let Some(command) = args.command.as_deref() {
            crate::domain::use_cases::shell::refuse_option_like("command", command)?;
        }
        KubernetesCommandBuilder::validate_exec_invocation(
            args.command.as_deref(),
            args.argv.as_deref(),
        )?;
        if let Some(ns) = args.namespace.as_deref() {
            KubernetesCommandBuilder::validate_namespace(ns)?;
        }
        Ok(KubernetesCommandBuilder::build_exec_command(
            args.kubectl_bin.as_deref(),
            &args.pod,
            args.command.as_deref(),
            args.namespace.as_deref(),
            args.container.as_deref(),
            args.argv.as_deref(),
            args.stdin.unwrap_or(false),
        ))
    }
}

/// `words` as one POSIX shell line that passes the same words.
fn argv_as_shell_line(words: &[String]) -> String {
    words
        .iter()
        .map(|w| crate::domain::use_cases::shell::posix_word(w))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Handler for the `ssh_k8s_exec` tool.
pub type SshK8sExecHandler = StandardToolHandler<K8sExecTool>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HostKeyVerification, OsType};
    use crate::error::BridgeError;
    use crate::ports::ToolHandler;
    use crate::ports::mock::create_test_context;
    use serde_json::json;

    #[test]
    fn argv_is_judged_as_the_shell_line_that_passes_it() {
        let words = |w: &[&str]| w.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(
            argv_as_shell_line(&words(&["ls", "-la", "/var/log"])),
            "ls -la /var/log"
        );
        // Quotes inside elements no longer imitate one quoted word.
        assert_eq!(
            argv_as_shell_line(&words(&[
                "grep",
                "'a",
                "/etc/shadow",
                "b'",
                "/var/log/app.log"
            ])),
            r"grep ''\''a' /etc/shadow 'b'\''' /var/log/app.log"
        );
        assert_eq!(
            argv_as_shell_line(&words(&["echo", "a b", ""])),
            "echo 'a b' ''"
        );
    }

    #[tokio::test]
    async fn test_missing_arguments() {
        let handler = SshK8sExecHandler::new();
        let ctx = create_test_context();

        let result = handler.execute(None, &ctx).await;
        assert!(result.is_err());

        match result.unwrap_err() {
            BridgeError::McpMissingParam { param } => {
                assert_eq!(param, "arguments");
            }
            e => panic!("Expected McpMissingParam, got: {e:?}"),
        }
    }

    #[tokio::test]
    async fn test_unknown_host() {
        let handler = SshK8sExecHandler::new();
        let ctx = create_test_context();

        let result = handler
            .execute(
                Some(json!({
                    "host": "nonexistent",
                    "pod": "my-pod",
                    "command": "ls -la"
                })),
                &ctx,
            )
            .await;

        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::UnknownHost { host } => {
                assert_eq!(host, "nonexistent");
            }
            e => panic!("Expected UnknownHost, got: {e:?}"),
        }
    }

    #[test]
    fn test_schema() {
        let handler = SshK8sExecHandler::new();
        assert_eq!(handler.name(), "ssh_k8s_exec");
        assert_ne!(handler.description(), "");

        let schema = handler.schema();
        assert_eq!(schema.name, "ssh_k8s_exec");

        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        let required = schema_json["required"].as_array().unwrap();
        assert!(required.contains(&json!("host")));
        assert!(required.contains(&json!("pod")));
        assert!(!required.contains(&json!("command")));
    }

    #[test]
    fn test_args_deserialization() {
        let json = json!({
            "host": "server1",
            "pod": "my-pod",
            "command": "cat /etc/hostname",
            "namespace": "production",
            "container": "app",
            "kubectl_bin": "k3s kubectl",
            "timeout_seconds": 30,
            "max_output": 5000
        });

        let args: SshK8sExecArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.host, "server1");
        assert_eq!(args.pod, "my-pod");
        assert_eq!(args.command, Some("cat /etc/hostname".to_string()));
        assert_eq!(args.namespace, Some("production".to_string()));
        assert_eq!(args.container, Some("app".to_string()));
        assert_eq!(args.kubectl_bin, Some("k3s kubectl".to_string()));
        assert_eq!(args.timeout_seconds, Some(30));
        assert_eq!(args.max_output, Some(5000));
    }

    #[test]
    fn test_args_minimal_deserialization() {
        let json = json!({
            "host": "server1",
            "pod": "my-pod",
            "command": "ls -la"
        });

        let args: SshK8sExecArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.host, "server1");
        assert_eq!(args.pod, "my-pod");
        assert_eq!(args.command, Some("ls -la".to_string()));
        assert!(args.namespace.is_none());
        assert!(args.container.is_none());
        assert!(args.kubectl_bin.is_none());
    }

    #[tokio::test]
    async fn test_missing_required_field() {
        let handler = SshK8sExecHandler::new();
        let ctx = create_test_context();

        // Missing pod field
        let result = handler
            .execute(
                Some(json!({
                    "host": "server1"
                })),
                &ctx,
            )
            .await;

        // Missing pod - should fail with McpInvalidRequest
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::McpInvalidRequest(_) => {}
            e => panic!("Expected McpInvalidRequest, got: {e:?}"),
        }
    }

    #[test]
    fn test_schema_optional_fields() {
        let handler = SshK8sExecHandler::new();
        let schema = handler.schema();
        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        let properties = schema_json["properties"].as_object().unwrap();

        // Check ALL optional fields exist in schema
        assert!(properties.contains_key("namespace"));
        assert!(properties.contains_key("container"));
        assert!(properties.contains_key("kubectl_bin"));
        assert!(properties.contains_key("timeout_seconds"));
        assert!(properties.contains_key("max_output"));
    }

    #[test]
    fn test_args_debug() {
        let json = json!({"host": "server1", "pod": "my-pod", "command": "ls -la"});
        let args: SshK8sExecArgs = serde_json::from_value(json).unwrap();
        let debug_str = format!("{args:?}");
        assert!(debug_str.contains("SshK8sExecArgs"));
    }

    #[tokio::test]
    async fn test_invalid_json_type() {
        let handler = SshK8sExecHandler::new();
        let ctx = create_test_context();
        // Pass integer where string is expected for host
        let result = handler
            .execute(
                Some(json!({"host": 123, "pod": "my-pod", "command": "ls -la"})),
                &ctx,
            )
            .await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::McpInvalidRequest(_) => {}
            e => panic!("Expected McpInvalidRequest, got: {e:?}"),
        }
    }

    // ============== build_command Tests ==============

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

    #[test]
    fn test_build_command_defaults() {
        let args = SshK8sExecArgs {
            host: "server1".to_string(),
            pod: "my-pod".to_string(),
            command: Some("ls -la".to_string()),
            namespace: None,
            container: None,
            argv: None,
            stdin: None,
            kubectl_bin: Some("kubectl".to_string()),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        };
        let host_config = test_host_config();
        let cmd = K8sExecTool::build_command(&args, &host_config).unwrap();
        assert!(cmd.starts_with("kubectl exec 'my-pod'"));
        assert!(cmd.contains("-- sh -c 'ls -la'"));
    }

    #[test]
    fn test_build_command_with_namespace_container() {
        let args = SshK8sExecArgs {
            host: "server1".to_string(),
            pod: "my-pod".to_string(),
            command: Some("cat /etc/hostname".to_string()),
            namespace: Some("production".to_string()),
            container: Some("app".to_string()),
            argv: None,
            stdin: None,
            kubectl_bin: Some("kubectl".to_string()),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        };
        let host_config = test_host_config();
        let cmd = K8sExecTool::build_command(&args, &host_config).unwrap();
        assert!(cmd.contains("-n 'production'"));
        assert!(cmd.contains("-c 'app'"));
        assert!(cmd.contains("-- sh -c"));
    }

    #[test]
    fn test_build_command_refuses_a_command_starting_with_a_dash() {
        let args: SshK8sExecArgs =
            serde_json::from_value(json!({"host": "h", "pod": "p", "command": "-ZQXdash"}))
                .unwrap();
        let err = K8sExecTool::build_command(&args, &test_host_config()).unwrap_err();
        assert!(matches!(err, BridgeError::CommandDenied { .. }), "{err}");
        let args: SshK8sExecArgs =
            serde_json::from_value(json!({"host": "h", "pod": "p", "command": "ls -la"})).unwrap();
        let cmd = K8sExecTool::build_command(&args, &test_host_config()).unwrap();
        assert!(cmd.contains("-- sh -c 'ls -la'"), "{cmd}");
    }

    #[test]
    fn test_build_command_custom_bin() {
        let args = SshK8sExecArgs {
            host: "server1".to_string(),
            pod: "my-pod".to_string(),
            command: Some("env".to_string()),
            namespace: None,
            container: None,
            argv: None,
            stdin: None,
            kubectl_bin: Some("k3s kubectl".to_string()),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        };
        let host_config = test_host_config();
        let cmd = K8sExecTool::build_command(&args, &host_config).unwrap();
        // "k3s kubectl" has a space so is_named_binary rejects it; falls back to auto-detect
        assert!(cmd.contains("exec 'my-pod'"));
    }

    #[test]
    fn test_build_command_all_opts() {
        let args = SshK8sExecArgs {
            host: "server1".to_string(),
            pod: "web-pod".to_string(),
            command: Some("cat /var/log/app.log".to_string()),
            namespace: Some("staging".to_string()),
            container: Some("nginx".to_string()),
            argv: None,
            stdin: None,
            kubectl_bin: Some("kubectl".to_string()),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        };
        let host_config = test_host_config();
        let cmd = K8sExecTool::build_command(&args, &host_config).unwrap();
        assert!(cmd.starts_with("kubectl exec 'web-pod'"));
        assert!(cmd.contains("-n 'staging'"));
        assert!(cmd.contains("-c 'nginx'"));
        assert!(cmd.contains("-- sh -c 'cat /var/log/app.log'"));
    }

    #[test]
    fn test_build_command_with_argv() {
        let args = SshK8sExecArgs {
            host: "server1".to_string(),
            pod: "my-pod".to_string(),
            command: None,
            namespace: None,
            container: None,
            argv: Some(vec![
                "ls".to_string(),
                "-la".to_string(),
                "/tmp".to_string(),
            ]),
            stdin: None,
            kubectl_bin: Some("kubectl".to_string()),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        };
        let host_config = test_host_config();
        let cmd = K8sExecTool::build_command(&args, &host_config).unwrap();
        assert!(cmd.contains("-- 'ls' '-la' '/tmp'"), "cmd: {cmd}");
        assert!(!cmd.contains("sh -c"), "cmd: {cmd}");
    }

    #[test]
    fn test_build_command_with_stdin() {
        let args = SshK8sExecArgs {
            host: "server1".to_string(),
            pod: "my-pod".to_string(),
            command: Some("cat".to_string()),
            namespace: None,
            container: None,
            argv: None,
            stdin: Some(true),
            kubectl_bin: Some("kubectl".to_string()),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        };
        let host_config = test_host_config();
        let cmd = K8sExecTool::build_command(&args, &host_config).unwrap();
        assert!(cmd.contains("exec -i"), "cmd: {cmd}");
    }

    #[test]
    fn test_build_command_rejects_both_command_and_argv() {
        let args = SshK8sExecArgs {
            host: "server1".to_string(),
            pod: "my-pod".to_string(),
            command: Some("ls".to_string()),
            namespace: None,
            container: None,
            argv: Some(vec!["ls".to_string()]),
            stdin: None,
            kubectl_bin: Some("kubectl".to_string()),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        };
        let host_config = test_host_config();
        let result = K8sExecTool::build_command(&args, &host_config);
        assert!(
            result.is_err(),
            "expected error when both command and argv provided"
        );
    }

    #[test]
    fn test_build_command_rejects_neither_command_nor_argv() {
        let args = SshK8sExecArgs {
            host: "server1".to_string(),
            pod: "my-pod".to_string(),
            command: None,
            namespace: None,
            container: None,
            argv: None,
            stdin: None,
            kubectl_bin: Some("kubectl".to_string()),
            timeout_seconds: None,
            max_output: None,
            save_output: None,
        };
        let host_config = test_host_config();
        let result = K8sExecTool::build_command(&args, &host_config);
        assert!(
            result.is_err(),
            "expected error when neither command nor argv provided"
        );
    }

    #[test]
    fn test_option_like_pod_is_refused() {
        let args: SshK8sExecArgs =
            serde_json::from_value(serde_json::json!({"host": "h", "pod": "-x"})).unwrap();
        let err = K8sExecTool::build_command(&args, &test_host_config()).unwrap_err();
        assert!(
            err.to_string().contains("'pod' must not start with '-'"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_command_outside_whitelist_is_denied() {
        let ctx = crate::ports::mock::create_test_context_with_whitelist(&["^echo"]);
        let args: SshK8sExecArgs =
            serde_json::from_value(json!({"host": "server1", "pod": "p", "command": "id"}))
                .unwrap();
        let result = K8sExecTool::pre_execute(&args, &ctx).await;
        assert!(
            matches!(result, Err(BridgeError::CommandDenied { .. })),
            "command must be whitelist-checked, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn test_argv_outside_whitelist_is_denied() {
        let ctx = crate::ports::mock::create_test_context_with_whitelist(&["^echo"]);
        let args: SshK8sExecArgs = serde_json::from_value(
            json!({"host": "server1", "pod": "p", "argv": ["sh", "-c", "id"]}),
        )
        .unwrap();
        let result = K8sExecTool::pre_execute(&args, &ctx).await;
        assert!(
            matches!(result, Err(BridgeError::CommandDenied { .. })),
            "argv must be whitelist-checked, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn test_whitelisted_command_is_allowed() {
        let ctx = crate::ports::mock::create_test_context_with_whitelist(&["^echo"]);
        let args: SshK8sExecArgs =
            serde_json::from_value(json!({"host": "server1", "pod": "p", "command": "echo ok"}))
                .unwrap();
        let result = K8sExecTool::pre_execute(&args, &ctx).await;
        assert!(result.is_ok(), "got: {result:?}");
    }
}
