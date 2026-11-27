//! CLI module for direct command-line usage
//!
//! This module provides a command-line interface to use the SSH bridge
//! without going through the MCP protocol.

mod runner;

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

pub use runner::{
    DataReductionFlags, EXIT_CONFIG_ERROR, EXIT_REMOTE_FAILURE, map_exit_code, run_config_diff,
    run_describe_tool, run_download, run_exec, run_history, run_list_tools, run_status, run_tool,
    run_upload, run_validate,
};

/// Bridge MCP - Secure SSH access to air-gapped environments
#[derive(Parser)]
#[command(name = "bridge-mcp")]
#[command(about = "MCP server for SSH access to air-gapped environments")]
#[command(version)]
// `-V` keeps the bare semver; `--version` adds the revision. Two builds of the
// same release are otherwise byte-identical in their version output, which is
// exactly how a 23-commit-stale binary went unnoticed for 17 days.
#[command(long_version = concat!(
    env!("CARGO_PKG_VERSION"),
    " (rev ",
    env!("BRIDGE_MCP_BUILD_REV"),
    ")"
))]
#[command(after_help = "EXAMPLES:
    # Start MCP server (default mode, for Claude Code integration)
    bridge-mcp

    # Start MCP server with custom config
    bridge-mcp --config /path/to/config.yaml

    # Execute a command on a remote host
    bridge-mcp exec prod-server \"docker ps\"

    # Invoke any of the 476 MCP tools directly via CLI
    bridge-mcp tool ssh_docker_ps host=prod
    bridge-mcp tool ssh_exec host=prod command=\"ls -la\" --json
    bridge-mcp tool ssh_k8s_get --json-args '{\"host\":\"k8s\",\"resource\":\"pods\"}'

    # Reduce output with jq / columns / limit / output-format (ergonomic flags)
    bridge-mcp --json --jq '.containers[].Names' tool ssh_docker_ps host=prod
    bridge-mcp --columns name,status --limit 10 tool ssh_docker_ps host=prod
    bridge-mcp --jq '.items[] | [.metadata.name, .status.phase]' --output-format=tsv \\
        tool ssh_k8s_get host=k8s resource=pods
    bridge-mcp tool ssh_output_fetch output_id=abc123 offset=40000  # paginate truncated output

    # Progressive tool discovery (token-efficient for AI agents)
    bridge-mcp list-tools --groups-only
    bridge-mcp list-tools --group docker
    bridge-mcp list-tools --search kubernetes
    bridge-mcp describe-tool ssh_docker_ps

    # Show configured hosts and security settings
    bridge-mcp status

    # View command history
    bridge-mcp history --limit 20

    # Upload a file
    bridge-mcp upload prod-server ./script.sh /tmp/script.sh

    # Download a file
    bridge-mcp download prod-server /var/log/app.log ./app.log")]
pub struct Cli {
    /// Path to configuration file
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,

    /// Dry-run mode: show commands without executing
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// Output as JSON (applies to all commands)
    #[arg(long, global = true)]
    pub json: bool,

    /// Confirm destructive tools without prompting.
    ///
    /// A tool annotated `destructiveHint` asks for confirmation on a terminal
    /// and is refused when stdin is not one. This flag answers yes in advance,
    /// which is what a script or a CI job needs; the choice is recorded in the
    /// audit log — `command_confirmed`, naming `--yes` or the prompt that
    /// answered, when the call goes through, and `command_denied` when it is
    /// refused. The line carries the tool and its arguments, with any value
    /// over 256 characters replaced by its length and the whole rendering cut
    /// at 2048, so a file passed as `content=` cannot be copied into the
    /// trail whole.
    ///
    /// **A value that fits in 256 characters is written as it stands**, after
    /// the same redaction every audit line gets. With `security.sanitize` at
    /// its defaults that redaction is strong against the obvious case:
    /// entropy detection is on (4.5 bits per character, which in effect
    /// means 23 bytes minimum), so a random base64 token is masked from 23
    /// bytes up; a shorter one is not. What it does not
    /// separate goes through — a hexadecimal token (4.0 bits per character at
    /// most, and `entropy_hex_threshold` is off by default), a passphrase, an
    /// excerpt of a configuration file, an internal host name. So: nothing on
    /// a destructive call's command line that does not belong in `audit.log`.
    ///
    /// Recorded only while audit logging is on (`audit.enabled`, default
    /// true): with it off there is no trail to write to, and a run whose
    /// audit file cannot be opened says so on stderr.
    #[arg(long, global = true)]
    pub yes: bool,

    /// jq expression to apply to tool output (equivalent to `jq_filter=<expr>`).
    /// Explicit `jq_filter=...` in tool args takes precedence over this flag.
    /// Example: `--jq '.containers[].Names'`
    #[cfg(feature = "jq")]
    #[arg(long, global = true)]
    pub jq: Option<String>,

    /// Comma-separated columns to keep in tabular tool output (equivalent to
    /// `columns=name,status,...`). Explicit `columns=...` in tool args wins.
    #[arg(long, global = true, value_delimiter = ',')]
    pub columns: Option<Vec<String>>,

    /// Maximum number of rows/entries to return (equivalent to `limit=N`).
    /// Explicit `limit=N` in tool args wins.
    #[arg(long, global = true)]
    pub limit: Option<usize>,

    /// Output format for jq/yq filter results: `json` (default) or `tsv` for
    /// 60-80% token savings on list-shaped data. Equivalent to
    /// `output_format=<value>`. Explicit `output_format=...` in tool args wins.
    /// Example: `--output-format=tsv`
    #[cfg(feature = "jq")]
    #[arg(long = "output-format", global = true, value_parser = ["json", "tsv"])]
    pub output_format: Option<String>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Available CLI commands
#[derive(Subcommand)]
pub enum Commands {
    /// Start MCP server (JSON-RPC over stdio) - same as running without arguments
    Serve,

    /// Start MCP server over Streamable HTTP transport
    #[cfg(feature = "http")]
    ServeHttp {
        /// Bind address (overrides config, e.g. "127.0.0.1:3000")
        #[arg(short, long)]
        bind: Option<String>,

        /// SECURITY: allow binding to a non-loopback address with OAuth
        /// disabled. Required only when fronted by an external auth proxy.
        /// Without this flag, non-loopback binds are refused unless OAuth
        /// is enabled in config.
        #[arg(long)]
        insecure_bind: bool,
    },

    /// Execute a command on a remote host
    Exec {
        /// SSH host alias from configuration
        host: String,

        /// Command to execute
        command: String,

        /// Timeout in seconds
        #[arg(short, long, default_value = "120")]
        timeout: u64,

        /// Working directory for command execution
        #[arg(short, long)]
        working_dir: Option<String>,
    },

    /// Show configured hosts and security settings
    Status,

    /// Show command execution history
    History {
        /// Number of entries to show
        #[arg(short, long, default_value = "10")]
        limit: usize,

        /// Filter by host
        #[arg(long)]
        host: Option<String>,
    },

    /// Upload a file to remote host via SFTP
    Upload {
        /// SSH host alias
        host: String,

        /// Local file path
        local_path: PathBuf,

        /// Remote destination path
        remote_path: String,

        /// Transfer mode: overwrite, append, resume, fail-if-exists
        #[arg(long, default_value = "overwrite")]
        mode: String,

        /// Chunk size in bytes for streaming (default: 1MB)
        #[arg(long, default_value = "1048576")]
        chunk_size: u64,

        /// Compute a SHA256 checksum after transfer and print it. Not a
        /// verification: it is never compared against a remote-side hash, and
        /// is rejected when mode is resume or append (only a partial hash
        /// could be computed there).
        #[arg(long)]
        verify_checksum: bool,

        /// Preserve file permissions
        #[arg(long, default_value = "true")]
        preserve_permissions: bool,

        /// Show transfer progress
        #[arg(long, short)]
        progress: bool,
    },

    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },

    /// Invoke any registered MCP tool directly via CLI
    ///
    /// Accepts tool arguments as key=value pairs or as a JSON object via --json-args.
    /// Values are auto-coerced to the type declared in the tool's input schema.
    #[command(alias = "t")]
    Tool {
        /// Tool name (e.g. `ssh_docker_ps`, `ssh_exec`, `ssh_k8s_get`)
        tool_name: String,

        /// Tool arguments as key=value pairs (e.g. host=prod command="ls -la")
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,

        /// Tool arguments as a JSON object (alternative to key=value pairs)
        #[arg(long)]
        json_args: Option<String>,
    },

    /// Show full schema and description for a single tool
    #[command(alias = "dt")]
    DescribeTool {
        /// Tool name (e.g. `ssh_docker_ps`)
        tool_name: String,
    },

    /// List all available MCP tools
    ListTools {
        /// Filter by tool group name
        #[arg(short, long)]
        group: Option<String>,

        /// Show only group names with tool counts (compact output for AI agents)
        #[arg(long)]
        groups_only: bool,

        /// Search tools by keyword in name or description
        #[arg(short, long)]
        search: Option<String>,

        /// Output as JSON (deprecated: use global --json instead)
        #[arg(long)]
        json: bool,
    },

    /// Validate configuration file
    Validate,

    /// Show differences between current and default configuration
    ConfigDiff,

    /// Manage the local daemon that keeps a shared SSH connection pool
    /// alive across CLI invocations.
    ///
    /// When running, the daemon listens on a Unix socket (default:
    /// `$XDG_RUNTIME_DIR/bridge-mcp.sock`, or
    /// `~/.local/state/bridge-mcp/bridge-mcp.sock`). CLI commands of the
    /// same user detect the socket, forward their tool calls to it, and
    /// skip the SSH handshake on subsequent invocations.
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },

    /// Download a file from remote host via SFTP
    Download {
        /// SSH host alias
        host: String,

        /// Remote file path
        remote_path: String,

        /// Local destination path
        local_path: PathBuf,

        /// Transfer mode: overwrite, append, resume, fail-if-exists
        #[arg(long, default_value = "overwrite")]
        mode: String,

        /// Chunk size in bytes for streaming (default: 1MB)
        #[arg(long, default_value = "1048576")]
        chunk_size: u64,

        /// Compute a SHA256 checksum after transfer and print it. Not a
        /// verification: it is never compared against a remote-side hash, and
        /// is rejected when mode is resume or append (only a partial hash
        /// could be computed there).
        #[arg(long)]
        verify_checksum: bool,

        /// Preserve file permissions
        #[arg(long, default_value = "true")]
        preserve_permissions: bool,

        /// Show transfer progress
        #[arg(long, short)]
        progress: bool,
    },

    /// Run one `jq_filter` or `yq_filter` for a bridge, in a process of its
    /// own: the bridge starts its own executable with this subcommand, writes
    /// the request on its standard input and reads the reply on its standard
    /// output (`bridge_mcp::filter_process`). Internal, hidden, not a stable
    /// interface. The process sets the limits it is given on itself before
    /// it reads its request.
    #[cfg(feature = "jq")]
    #[command(name = "filter-child", hide = true)]
    FilterChild {
        /// CPU seconds, then `SIGXCPU`, and `SIGKILL` a second later.
        #[arg(long)]
        cpu_seconds: u64,

        /// Private writable memory, in bytes (`RLIMIT_DATA`).
        #[arg(long)]
        data_bytes: u64,

        /// Address space, in bytes (`RLIMIT_AS`).
        #[arg(long)]
        address_space_bytes: u64,
    },
}

/// Sub-actions for the `daemon` command.
#[derive(Subcommand, Clone, Debug)]
pub enum DaemonAction {
    /// Start the daemon in the foreground (blocks until SIGINT or SIGTERM).
    Start {
        /// Override the socket path. Defaults to
        /// `$XDG_RUNTIME_DIR/bridge-mcp.sock` when that directory is yours and
        /// mode 0700, otherwise `~/.local/state/bridge-mcp/bridge-mcp.sock` in
        /// a directory of mode 0700. Choose a directory only you can write.
        #[arg(long)]
        socket_path: Option<PathBuf>,
    },
    /// Stop the daemon listening on the socket (SIGTERM), and wait until it
    /// has shut down.
    Stop {
        #[arg(long)]
        socket_path: Option<PathBuf>,
    },
    /// Show whether a daemon is currently running.
    Status {
        #[arg(long)]
        socket_path: Option<PathBuf>,
    },
}

/// Output format for daemon status (used by `--output`).
#[derive(ValueEnum, Clone, Debug, Default)]
#[allow(
    dead_code,
    reason = "reserved for future --output flag on daemon status"
)]
pub enum DaemonOutputFormat {
    #[default]
    Text,
    Json,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The limits the bridge writes on the command line of a filter child are
    /// the ones the child reads, and the subcommand is not in the help.
    #[cfg(feature = "jq")]
    #[test]
    fn the_limits_of_a_filter_child_read_back_as_written() {
        use clap::CommandFactory;

        let confinement = crate::filter_process::Confinement {
            cpu_seconds: 20,
            data_bytes: 600_000_000,
            address_space_bytes: 2_700_000_000,
        };
        let argv = ["bridge-mcp", "filter-child"]
            .into_iter()
            .map(String::from)
            .chain(confinement.to_argv());
        let cli = Cli::try_parse_from(argv).unwrap();
        let Some(Commands::FilterChild {
            cpu_seconds,
            data_bytes,
            address_space_bytes,
        }) = cli.command
        else {
            panic!("filter-child must parse");
        };
        assert_eq!(
            crate::filter_process::Confinement {
                cpu_seconds,
                data_bytes,
                address_space_bytes,
            },
            confinement
        );
        let help = Cli::command().render_long_help().to_string();
        assert!(!help.contains("filter-child"), "{help}");
    }

    #[test]
    fn test_no_args_is_serve_mode() {
        let cli = Cli::try_parse_from(["bridge-mcp"]).unwrap();
        assert!(cli.command.is_none());
        assert!(cli.config.is_none());
    }

    #[test]
    fn test_serve_subcommand() {
        let cli = Cli::try_parse_from(["bridge-mcp", "serve"]).unwrap();
        assert!(matches!(cli.command, Some(Commands::Serve)));
    }

    #[test]
    fn test_status_subcommand() {
        let cli = Cli::try_parse_from(["bridge-mcp", "status"]).unwrap();
        assert!(matches!(cli.command, Some(Commands::Status)));
    }

    #[test]
    fn test_exec_subcommand() {
        let cli = Cli::try_parse_from(["bridge-mcp", "exec", "prod", "docker ps"]).unwrap();
        match cli.command {
            Some(Commands::Exec {
                host,
                command,
                timeout,
                working_dir,
            }) => {
                assert_eq!(host, "prod");
                assert_eq!(command, "docker ps");
                assert_eq!(timeout, 120); // default
                assert!(working_dir.is_none());
            }
            _ => panic!("Expected Exec command"),
        }
    }

    #[test]
    fn test_exec_with_timeout() {
        let cli = Cli::try_parse_from(["bridge-mcp", "exec", "srv", "ls", "-t", "30"]).unwrap();
        match cli.command {
            Some(Commands::Exec { timeout, .. }) => assert_eq!(timeout, 30),
            _ => panic!("Expected Exec command"),
        }
    }

    #[test]
    fn test_exec_with_working_dir() {
        let cli =
            Cli::try_parse_from(["bridge-mcp", "exec", "srv", "ls", "-w", "/var/log"]).unwrap();
        match cli.command {
            Some(Commands::Exec { working_dir, .. }) => {
                assert_eq!(working_dir, Some("/var/log".to_string()));
            }
            _ => panic!("Expected Exec command"),
        }
    }

    #[test]
    fn test_history_defaults() {
        let cli = Cli::try_parse_from(["bridge-mcp", "history"]).unwrap();
        match cli.command {
            Some(Commands::History { limit, host }) => {
                assert_eq!(limit, 10); // default
                assert!(host.is_none());
            }
            _ => panic!("Expected History command"),
        }
    }

    #[test]
    fn test_history_with_options() {
        let cli =
            Cli::try_parse_from(["bridge-mcp", "history", "-l", "50", "--host", "prod"]).unwrap();
        match cli.command {
            Some(Commands::History { limit, host }) => {
                assert_eq!(limit, 50);
                assert_eq!(host, Some("prod".to_string()));
            }
            _ => panic!("Expected History command"),
        }
    }

    #[test]
    fn test_global_config_flag() {
        let cli =
            Cli::try_parse_from(["bridge-mcp", "--config", "/etc/mcp.yaml", "status"]).unwrap();
        assert_eq!(cli.config, Some(PathBuf::from("/etc/mcp.yaml")));
        assert!(matches!(cli.command, Some(Commands::Status)));
    }

    #[test]
    fn test_config_short_flag() {
        let cli = Cli::try_parse_from(["bridge-mcp", "-c", "/tmp/config.yaml", "serve"]).unwrap();
        assert_eq!(cli.config, Some(PathBuf::from("/tmp/config.yaml")));
    }

    #[test]
    fn test_upload_subcommand() {
        let cli = Cli::try_parse_from([
            "bridge-mcp",
            "upload",
            "prod",
            "./script.sh",
            "/tmp/script.sh",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Upload {
                host,
                local_path,
                remote_path,
                mode,
                chunk_size,
                verify_checksum,
                ..
            }) => {
                assert_eq!(host, "prod");
                assert_eq!(local_path, PathBuf::from("./script.sh"));
                assert_eq!(remote_path, "/tmp/script.sh");
                assert_eq!(mode, "overwrite");
                assert_eq!(chunk_size, 1_048_576);
                assert!(!verify_checksum);
            }
            _ => panic!("Expected Upload command"),
        }
    }

    #[test]
    fn test_download_subcommand() {
        let cli = Cli::try_parse_from([
            "bridge-mcp",
            "download",
            "prod",
            "/var/log/app.log",
            "./app.log",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Download {
                host,
                remote_path,
                local_path,
                ..
            }) => {
                assert_eq!(host, "prod");
                assert_eq!(remote_path, "/var/log/app.log");
                assert_eq!(local_path, PathBuf::from("./app.log"));
            }
            _ => panic!("Expected Download command"),
        }
    }

    #[test]
    fn test_exec_missing_args_fails() {
        let result = Cli::try_parse_from(["bridge-mcp", "exec"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_unknown_subcommand_fails() {
        let result = Cli::try_parse_from(["bridge-mcp", "unknown"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_upload_with_verify_checksum() {
        let cli = Cli::try_parse_from([
            "bridge-mcp",
            "upload",
            "srv",
            "./f",
            "/tmp/f",
            "--verify-checksum",
            "--progress",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Upload {
                verify_checksum,
                progress,
                ..
            }) => {
                assert!(verify_checksum);
                assert!(progress);
            }
            _ => panic!("Expected Upload command"),
        }
    }

    #[test]
    fn test_tool_subcommand() {
        let cli = Cli::try_parse_from([
            "bridge-mcp",
            "tool",
            "ssh_docker_ps",
            "host=prod",
            "all=true",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Tool {
                tool_name,
                args,
                json_args,
            }) => {
                assert_eq!(tool_name, "ssh_docker_ps");
                assert_eq!(args, vec!["host=prod", "all=true"]);
                assert!(json_args.is_none());
            }
            _ => panic!("Expected Tool command"),
        }
    }

    #[test]
    fn test_tool_with_json_args() {
        let cli = Cli::try_parse_from([
            "bridge-mcp",
            "tool",
            "ssh_exec",
            "--json-args",
            r#"{"host":"prod","command":"ls"}"#,
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Tool {
                tool_name,
                json_args,
                ..
            }) => {
                assert_eq!(tool_name, "ssh_exec");
                assert!(json_args.is_some());
            }
            _ => panic!("Expected Tool command"),
        }
    }

    #[test]
    fn test_tool_alias() {
        let cli = Cli::try_parse_from(["bridge-mcp", "t", "ssh_status"]).unwrap();
        assert!(matches!(cli.command, Some(Commands::Tool { .. })));
    }

    #[test]
    fn test_describe_tool_subcommand() {
        let cli = Cli::try_parse_from(["bridge-mcp", "describe-tool", "ssh_docker_ps"]).unwrap();
        match cli.command {
            Some(Commands::DescribeTool { tool_name }) => {
                assert_eq!(tool_name, "ssh_docker_ps");
            }
            _ => panic!("Expected DescribeTool command"),
        }
    }

    #[test]
    fn test_describe_tool_alias() {
        let cli = Cli::try_parse_from(["bridge-mcp", "dt", "ssh_exec"]).unwrap();
        assert!(matches!(cli.command, Some(Commands::DescribeTool { .. })));
    }

    #[test]
    fn test_list_tools_groups_only() {
        let cli = Cli::try_parse_from(["bridge-mcp", "list-tools", "--groups-only"]).unwrap();
        match cli.command {
            Some(Commands::ListTools { groups_only, .. }) => {
                assert!(groups_only);
            }
            _ => panic!("Expected ListTools command"),
        }
    }

    #[test]
    fn test_list_tools_search() {
        let cli = Cli::try_parse_from(["bridge-mcp", "list-tools", "--search", "docker"]).unwrap();
        match cli.command {
            Some(Commands::ListTools { search, .. }) => {
                assert_eq!(search, Some("docker".to_string()));
            }
            _ => panic!("Expected ListTools command"),
        }
    }

    #[test]
    fn test_global_json_flag() {
        let cli = Cli::try_parse_from(["bridge-mcp", "--json", "status"]).unwrap();
        assert!(cli.json);
        assert!(matches!(cli.command, Some(Commands::Status)));
    }

    #[test]
    fn test_global_json_flag_with_tool() {
        let cli =
            Cli::try_parse_from(["bridge-mcp", "--json", "tool", "ssh_exec", "host=prod"]).unwrap();
        assert!(cli.json);
        assert!(matches!(cli.command, Some(Commands::Tool { .. })));
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_global_jq_flag() {
        let cli = Cli::try_parse_from([
            "bridge-mcp",
            "--jq",
            ".containers[].name",
            "tool",
            "ssh_docker_ps",
            "host=prod",
        ])
        .unwrap();
        assert_eq!(cli.jq.as_deref(), Some(".containers[].name"));
        assert!(matches!(cli.command, Some(Commands::Tool { .. })));
    }

    #[cfg(not(feature = "jq"))]
    #[test]
    fn test_global_jq_flag_rejected_without_feature() {
        // When the binary is built without the `jq` feature, --jq must NOT be
        // accepted silently — clap should reject it as an unknown argument so
        // the user knows the filter cannot be applied (#2A).
        let result = Cli::try_parse_from([
            "bridge-mcp",
            "--jq",
            ".x",
            "tool",
            "ssh_exec",
            "host=h",
            "command=true",
        ]);
        assert!(
            result.is_err(),
            "--jq should be rejected when feature 'jq' is disabled"
        );
    }

    #[test]
    fn test_global_columns_flag_splits_on_comma() {
        let cli = Cli::try_parse_from([
            "bridge-mcp",
            "--columns",
            "name,status,image",
            "tool",
            "ssh_docker_ps",
            "host=prod",
        ])
        .unwrap();
        let cols = cli.columns.expect("expected columns to be set");
        assert_eq!(cols, vec!["name", "status", "image"]);
    }

    #[test]
    fn test_global_limit_flag() {
        let cli = Cli::try_parse_from([
            "bridge-mcp",
            "--limit",
            "5",
            "tool",
            "ssh_docker_ps",
            "host=prod",
        ])
        .unwrap();
        assert_eq!(cli.limit, Some(5));
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_data_reduction_flags_combined() {
        let cli = Cli::try_parse_from([
            "bridge-mcp",
            "--json",
            "--jq",
            ".items[].id",
            "--columns",
            "a,b",
            "--limit",
            "10",
            "tool",
            "ssh_k8s_get",
            "host=k8s",
            "resource=pods",
        ])
        .unwrap();
        assert!(cli.json);
        assert_eq!(cli.jq.as_deref(), Some(".items[].id"));
        assert_eq!(cli.columns.as_ref().map(Vec::len), Some(2));
        assert_eq!(cli.limit, Some(10));
    }
}
