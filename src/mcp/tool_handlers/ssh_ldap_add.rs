//! SSH LDAP Add Tool Handler
//!
//! Adds an entry to an LDAP directory on a remote host via SSH using LDIF format.

use serde::Deserialize;

use crate::config::HostConfig;
use crate::domain::use_cases::ldap::LdapCommandBuilder;
use crate::error::Result;
use crate::mcp::standard_tool::{StandardTool, StandardToolHandler, impl_common_args};
use crate::mcp_standard_tool;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshLdapAddArgs {
    host: String,
    ldif: String,
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default)]
    max_output: Option<u64>,
    #[serde(default)]
    save_output: Option<String>,
}

impl_common_args!(SshLdapAddArgs);

#[mcp_standard_tool(name = "ssh_ldap_add", group = "ldap", annotation = "destructive")]
pub struct LdapAddTool;

impl StandardTool for LdapAddTool {
    type Args = SshLdapAddArgs;

    const NAME: &'static str = "ssh_ldap_add";

    const DESCRIPTION: &'static str = "Add a new entry to an LDAP directory on a remote host \
        using LDIF format via ldapadd. Use for new entries only — fails if the DN already \
        exists; to update an existing entry use ssh_ldap_modify instead. A record without a \
        'changetype:' line is added; ldapadd carries out a record that has one as written \
        (delete, modify, modrdn), so the tool asks for confirmation. Simple bind (-x), \
        anonymous: no bind DN, password or SASL mechanism (EXTERNAL, GSSAPI) is used and no \
        credential is passed on the command line. \
        The TLS trust settings of the host's ldap.conf apply (TLS_CACERT, TLS_REQCERT); its TLS \
        client certificate (TLS_CERT/TLS_KEY) is presented only to a server of the host itself \
        (ldapi://, localhost or a loopback address), never to another 'uri'.";

    const SCHEMA: &'static str = r#"{
        "type": "object",
        "properties": {
            "host": {
                "type": "string",
                "description": "Host alias from config.yaml (use ssh_status to list available hosts)"
            },
            "ldif": {
                "type": "string",
                "description": "LDIF content for the entry to add (e.g. 'dn: cn=test,dc=example,dc=com\nobjectClass: top'). A record without a 'changetype:' line is added."
            },
            "uri": {
                "type": "string",
                "description": "One ldap://, ldaps:// or ldapi:// URI of the form scheme://host[:port] (e.g. 'ldaps://ldap.example.com'); no list, path or query. Uses the server of the host's ldap.conf if omitted. The host's TLS client certificate is presented only to a local server (ldapi://, localhost, loopback address), not to another host."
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
        "required": ["host", "ldif"]
    }"#;

    fn build_command(args: &SshLdapAddArgs, _host_config: &HostConfig) -> Result<String> {
        Ok(LdapCommandBuilder::build_add_command(
            &args.ldif,
            args.uri.as_deref(),
        ))
    }

    fn validate(args: &SshLdapAddArgs, _host_config: &HostConfig) -> Result<()> {
        LdapCommandBuilder::validate_ldif(&args.ldif)?;
        args.uri
            .as_deref()
            .map_or(Ok(()), LdapCommandBuilder::validate_uri)
    }
}

/// Handler for the `ssh_ldap_add` tool.
pub type SshLdapAddHandler = StandardToolHandler<LdapAddTool>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::BridgeError;
    use crate::ports::ToolHandler;
    use crate::ports::mock::create_test_context;
    use serde_json::json;

    #[tokio::test]
    async fn test_missing_arguments() {
        let handler = SshLdapAddHandler::new();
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
        let handler = SshLdapAddHandler::new();
        let ctx = create_test_context();
        let result = handler
            .execute(
                Some(json!({"host": "nonexistent", "ldif": "dn: cn=test\nobjectClass: top"})),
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
        let handler = SshLdapAddHandler::new();
        assert_eq!(handler.name(), "ssh_ldap_add");
        let schema = handler.schema();
        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        let required = schema_json["required"].as_array().unwrap();
        assert!(required.contains(&json!("host")));
        assert!(required.contains(&json!("ldif")));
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
        let args: SshLdapAddArgs =
            serde_json::from_value(json!({"host": "s", "ldif": "dn: cn=test\nobjectClass: top"}))
                .unwrap();
        let host = test_host_config();
        let cmd = LdapAddTool::build_command(&args, &host).unwrap();
        assert_ne!(cmd, "");
        assert!(cmd.contains("ldapadd"));
    }

    #[tokio::test]
    async fn test_refuses_ldif_file_value() {
        use crate::ports::mock::create_test_context_with_host;
        let handler = SshLdapAddHandler::new();
        let ctx = create_test_context_with_host();
        let result = handler
            .execute(
                Some(json!({"host": "server1", "ldif": "dn: cn=x\nsn:< file:///etc/shadow"})),
                &ctx,
            )
            .await;
        match result.unwrap_err() {
            crate::error::BridgeError::CommandDenied { reason } => {
                assert!(reason.contains("'ldif'"));
            }
            e => panic!("Expected CommandDenied, got: {e:?}"),
        }
    }

    #[tokio::test]
    async fn test_refuses_a_uri_that_is_not_one_ldap_uri() {
        use crate::ports::mock::create_test_context_with_host;
        let handler = SshLdapAddHandler::new();
        let ctx = create_test_context_with_host();
        for uri in [
            "",
            "ldap://a ldap://b",
            "ldap://a,ldap://b",
            "ldap://user@h",
            "ldap://h/dc=x",
            "http://h",
            "ldap://$(id)",
            "-H",
        ] {
            let result = handler
                .execute(
                    Some(json!({"host": "server1", "ldif": "dn: cn=x", "uri": uri})),
                    &ctx,
                )
                .await;
            match result.unwrap_err() {
                BridgeError::CommandDenied { reason } => {
                    assert!(reason.contains("'uri'"), "{uri:?}: {reason}");
                }
                e => panic!("Expected CommandDenied for {uri:?}, got: {e:?}"),
            }
        }
    }

    #[test]
    fn test_client_certificate_of_the_host_goes_to_a_local_server_only() {
        let host = test_host_config();
        let args: SshLdapAddArgs = serde_json::from_value(
            json!({"host": "server1", "ldif": "dn: cn=x", "uri": "ldaps://ldap.example.com"}),
        )
        .unwrap();
        assert_eq!(
            LdapAddTool::build_command(&args, &host).unwrap(),
            "printf '%s' 'dn: cn=x' | LDAPTLS_CERT= LDAPTLS_KEY= ldapadd -x \
             -H 'ldaps://ldap.example.com'"
        );
        let args: SshLdapAddArgs = serde_json::from_value(
            json!({"host": "server1", "ldif": "dn: cn=x", "uri": "ldap://localhost"}),
        )
        .unwrap();
        assert_eq!(
            LdapAddTool::build_command(&args, &host).unwrap(),
            "printf '%s' 'dn: cn=x' | ldapadd -x -H 'ldap://localhost'"
        );
        assert!(LdapAddTool::validate(&args, &host).is_ok());
    }

    #[test]
    fn test_description_does_not_claim_sasl_or_ldap_conf_credentials() {
        assert!(!LdapAddTool::DESCRIPTION.contains("ldap.conf / SASL configuration"));
        assert!(LdapAddTool::DESCRIPTION.contains("Simple bind (-x), anonymous"));
        assert!(LdapAddTool::SCHEMA.contains("ldapi://"));
    }
}
