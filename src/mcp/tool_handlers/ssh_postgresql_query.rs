//! SSH `PostgreSQL` Query Tool Handler
//!
//! Execute read-only SQL queries on remote `PostgreSQL` databases.

use serde::Deserialize;

use crate::config::HostConfig;
use crate::domain::{DatabaseCommandBuilder, DatabaseType};
use crate::error::Result;
use crate::mcp::standard_tool::{StandardTool, StandardToolHandler, impl_common_args};
use crate::mcp_standard_tool;

use super::utils::shell_escape;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshPostgresqlQueryArgs {
    host: String,
    query: String,
    database: Option<String>,
    db_user: Option<String>,
    db_port: Option<u16>,
    format: Option<String>,
    timeout_seconds: Option<u64>,
    max_output: Option<u64>,
    save_output: Option<String>,
}

impl_common_args!(SshPostgresqlQueryArgs);

#[mcp_standard_tool(
    name = "ssh_postgresql_query",
    group = "postgresql",
    annotation = "destructive"
)]
pub struct PostgresqlQueryTool;

impl StandardTool for PostgresqlQueryTool {
    type Args = SshPostgresqlQueryArgs;

    const NAME: &'static str = "ssh_postgresql_query";

    const DESCRIPTION: &'static str = "Execute a SQL query on a remote PostgreSQL database via \
        psql. Returns query results in table, CSV, or unaligned format. Suitable for both \
        read-only queries (SELECT) and DML/DDL; for schema migrations prefer a dedicated \
        migration tool. Auth is sourced from the remote host's ~/.pgpass file or \
        PGPASSWORD/PGPASSFILE environment variables — do not pass passwords as arguments. \
        Use ssh_postgresql_status instead if you only need server health, version, and \
        connection counts. Prefer this over ssh_exec for PostgreSQL interactions as it handles \
        connection parameters automatically.";

    const SCHEMA: &'static str = r#"{
        "type": "object",
        "properties": {
            "host": {
                "type": "string",
                "description": "Host alias from config.yaml (use ssh_status to list available hosts)"
            },
            "query": {
                "type": "string",
                "description": "SQL query to execute (e.g. SELECT, INSERT, UPDATE, DELETE, DDL)"
            },
            "database": {
                "type": "string",
                "description": "Database name (default: postgres)"
            },
            "db_user": {
                "type": "string",
                "description": "Database user (default: postgres)"
            },
            "db_port": {
                "type": "integer",
                "description": "Database port (default: 5432)",
                "minimum": 1,
                "maximum": 65535
            },
            "format": {
                "type": "string",
                "description": "Output format: table (default, aligned columns), csv (comma-separated), json (unaligned tuples via psql -t -A, one value per line — not JSON serialization)",
                "enum": ["table", "csv", "json"]
            },
            "timeout_seconds": {
                "type": "integer",
                "description": "Command timeout in seconds",
                "minimum": 1
            },
            "max_output": {
                "type": "integer",
                "description": "Maximum output characters",
                "minimum": 100
            },
            "save_output": {
                "type": "string",
                "description": "File path to save full output"
            }
        },
        "required": ["host", "query"]
    }"#;

    const OUTPUT_KIND: crate::domain::output_kind::OutputKind =
        crate::domain::output_kind::OutputKind::Auto;

    fn build_command(args: &SshPostgresqlQueryArgs, _host_config: &HostConfig) -> Result<String> {
        let db = args.database.as_deref().unwrap_or("postgres");
        let user = args.db_user.as_deref().unwrap_or("postgres");
        let port = args.db_port.unwrap_or(5432);

        let format_flag = match args.format.as_deref() {
            Some("csv") => " --csv",
            Some("json") => " -t -A",
            _ => "",
        };

        Ok(format!(
            "psql -h localhost -p {port} -U {user} -d {db}{format_flag} -c {query}",
            port = port,
            user = shell_escape(user),
            db = shell_escape(db),
            format_flag = format_flag,
            query = shell_escape(&args.query),
        ))
    }

    fn validate(args: &SshPostgresqlQueryArgs, _host_config: &HostConfig) -> Result<()> {
        if let Some(db) = args.database.as_deref() {
            DatabaseCommandBuilder::validate_postgres_database(db)?;
        }
        DatabaseCommandBuilder::validate_client_query(&DatabaseType::PostgreSQL, &args.query)
    }
}

/// Handler for the `ssh_postgresql_query` tool.
pub type SshPostgresqlQueryHandler = StandardToolHandler<PostgresqlQueryTool>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::BridgeError;
    use crate::ports::ToolHandler;
    use crate::ports::mock::create_test_context;
    use serde_json::json;

    #[tokio::test]
    async fn test_missing_arguments() {
        let handler = SshPostgresqlQueryHandler::new();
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
        let handler = SshPostgresqlQueryHandler::new();
        let ctx = create_test_context();
        let result = handler
            .execute(
                Some(json!({"host": "nonexistent", "query": "SELECT 1"})),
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
        let handler = SshPostgresqlQueryHandler::new();
        assert_eq!(handler.name(), "ssh_postgresql_query");
        assert_ne!(handler.description(), "");
        let schema = handler.schema();
        assert_eq!(schema.name, "ssh_postgresql_query");
        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        let required = schema_json["required"].as_array().unwrap();
        assert!(required.contains(&json!("host")));
        assert!(required.contains(&json!("query")));
    }

    #[test]
    fn test_args_deserialization() {
        let json = json!({
            "host": "myhost",
            "query": "SELECT * FROM users",
            "database": "mydb",
            "db_user": "admin",
            "db_port": 5433,
            "format": "csv",
            "timeout_seconds": 30,
            "max_output": 5000,
            "save_output": "/tmp/pg_query.txt"
        });
        let args: SshPostgresqlQueryArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.host, "myhost");
        assert_eq!(args.query, "SELECT * FROM users");
        assert_eq!(args.database.as_deref(), Some("mydb"));
        assert_eq!(args.db_user.as_deref(), Some("admin"));
        assert_eq!(args.db_port, Some(5433));
        assert_eq!(args.format.as_deref(), Some("csv"));
        assert_eq!(args.timeout_seconds, Some(30));
        assert_eq!(args.max_output, Some(5000));
        assert_eq!(args.save_output.as_deref(), Some("/tmp/pg_query.txt"));
    }

    #[test]
    fn test_args_minimal_deserialization() {
        let json = json!({"host": "myhost", "query": "SELECT 1"});
        let args: SshPostgresqlQueryArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.host, "myhost");
        assert_eq!(args.query, "SELECT 1");
        assert!(args.database.is_none());
        assert!(args.db_user.is_none());
        assert!(args.db_port.is_none());
        assert!(args.format.is_none());
        assert!(args.timeout_seconds.is_none());
        assert!(args.max_output.is_none());
        assert!(args.save_output.is_none());
    }

    #[test]
    fn test_schema_optional_fields() {
        let handler = SshPostgresqlQueryHandler::new();
        let schema = handler.schema();
        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        let properties = schema_json["properties"].as_object().unwrap();
        assert!(properties.contains_key("timeout_seconds"));
        assert!(properties.contains_key("max_output"));
        assert!(properties.contains_key("save_output"));
        assert!(properties.contains_key("database"));
        assert!(properties.contains_key("db_user"));
        assert!(properties.contains_key("db_port"));
        assert!(properties.contains_key("format"));
    }

    #[test]
    fn test_args_debug() {
        let json = json!({"host": "myhost", "query": "SELECT 1"});
        let args: SshPostgresqlQueryArgs = serde_json::from_value(json).unwrap();
        let debug_str = format!("{args:?}");
        assert!(debug_str.contains("SshPostgresqlQueryArgs"));
    }

    #[tokio::test]
    async fn test_invalid_json_type() {
        let handler = SshPostgresqlQueryHandler::new();
        let ctx = create_test_context();
        let result = handler.execute(Some(json!({"host": 123})), &ctx).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::McpInvalidRequest(_) => {}
            e => panic!("Expected McpInvalidRequest, got: {e:?}"),
        }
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
        let handler = SshPostgresqlQueryHandler::new();
        let ctx = permissive_ctx(mock_output("mock output"));
        let result = handler
            .execute(
                Some(json!({"host": "server1", "query": "SELECT 1", "database": "testdb"})),
                &ctx,
            )
            .await
            .unwrap();
        assert!(result.is_error.is_none() || result.is_error == Some(false));
    }

    #[tokio::test]
    async fn test_refuses_psql_backslash_command() {
        use crate::ports::mock::create_test_context_with_host;
        let handler = SshPostgresqlQueryHandler::new();
        let ctx = create_test_context_with_host();
        let result = handler
            .execute(
                Some(json!({"host": "server1", "query": r"\! id > /tmp/o"})),
                &ctx,
            )
            .await;
        match result.unwrap_err() {
            BridgeError::CommandDenied { reason } => assert!(reason.contains("'query'")),
            e => panic!("Expected CommandDenied, got: {e:?}"),
        }
    }

    #[tokio::test]
    async fn test_refuses_connection_string_database() {
        use crate::ports::mock::create_test_context_with_host;
        let handler = SshPostgresqlQueryHandler::new();
        let ctx = create_test_context_with_host();
        for database in [
            "dbname=postgres host=10.0.0.66 port=5432",
            "postgres://10.0.0.66/db",
            "PostgreSQL://10.0.0.66/db",
        ] {
            let result = handler
                .execute(
                    Some(json!({"host": "server1", "query": "SELECT 1", "database": database})),
                    &ctx,
                )
                .await;
            match result.unwrap_err() {
                BridgeError::CommandDenied { reason } => assert!(reason.contains("'database'")),
                e => panic!("Expected CommandDenied for {database:?}, got: {e:?}"),
            }
        }
    }

    /// These tools always connect to the local server and rely on the host's
    /// stored credentials, so they must not offer a destination or a password:
    /// a caller-chosen `db_host` would receive those credentials.
    #[test]
    fn test_schema_has_no_db_host_or_db_password() {
        let handler = SshPostgresqlQueryHandler::new();
        let schema = handler.schema();
        let schema_json: serde_json::Value = serde_json::from_str(schema.input_schema).unwrap();
        let properties = schema_json["properties"].as_object().unwrap();
        assert!(!properties.contains_key("db_host"));
        assert!(!properties.contains_key("db_password"));
    }
}
