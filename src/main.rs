// No unwrap/expect in production code (tests are exempted via
// allow-unwrap-in-tests / allow-expect-in-tests in clippy.toml).
#![warn(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use tracing::info;

use bridge_mcp::McpServer;
use bridge_mcp::cli::{
    Cli, Commands, DaemonAction, DataReductionFlags, EXIT_CONFIG_ERROR, map_exit_code,
    run_config_diff, run_describe_tool, run_download, run_exec, run_history, run_list_tools,
    run_status, run_tool, run_upload, run_validate,
};
use bridge_mcp::config::{default_config_path, load_config};
use bridge_mcp::daemon;
use bridge_mcp::telemetry::{TelemetryConfig, init_telemetry, shutdown_telemetry};

fn main() -> Result<()> {
    let cli = Cli::parse();

    // A filter child runs one filter and exits: no runtime, no telemetry, no
    // configuration, nothing of the bridge it serves.
    #[cfg(feature = "jq")]
    if let Some(Commands::FilterChild {
        cpu_seconds,
        data_bytes,
        address_space_bytes,
    }) = cli.command
    {
        std::process::exit(bridge_mcp::filter_process::serve_child(
            bridge_mcp::filter_process::Confinement {
                cpu_seconds,
                data_bytes,
                address_space_bytes,
            },
        ));
    }

    run(cli)
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn run(cli: Cli) -> Result<()> {
    // Before any TLS client exists (see the function for why).
    bridge_mcp::install_tls_provider();

    // Determine if we're in MCP mode (no command or serve command)
    #[allow(unused_mut)]
    let mut is_mcp_mode = matches!(cli.command, None | Some(Commands::Serve));
    #[cfg(feature = "http")]
    {
        is_mcp_mode = is_mcp_mode || matches!(cli.command, Some(Commands::ServeHttp { .. }));
    }

    // Initialize telemetry (logging + optional OTLP export via `otel` feature)
    // Stdout is used for MCP protocol in MCP mode, so logs go to stderr.
    let telemetry_config = TelemetryConfig::from_env(is_mcp_mode);
    init_telemetry(&telemetry_config).context("Failed to initialize telemetry")?;

    // Get config path
    let config_path = cli.config.unwrap_or_else(default_config_path);

    info!(config = %config_path.display(), "Loading configuration");

    // Load configuration
    let config = match load_config(&config_path) {
        Ok(config) => config,
        Err(err) => {
            // Any failure of `load_config` is a configuration error, by call
            // site rather than by variant: the ways it can fail (absent,
            // unreadable, malformed, a referenced key file missing, ...) are an
            // open set that lives in another module, and a list of them here
            // would go stale. From the user's side it is one class: the config
            // they gave did not load. The `{err}` Display carries the cause.
            eprintln!(
                "Error: Failed to load config from {}\n\nCaused by:\n    {err}",
                config_path.display()
            );
            std::process::exit(EXIT_CONFIG_ERROR);
        }
    };

    let config = Arc::new(config);

    info!(
        hosts = config.hosts.len(),
        security_mode = ?config.security.mode,
        "Configuration loaded"
    );

    // Dispatch based on command
    match cli.command {
        None | Some(Commands::Serve) => {
            // MCP mode (default, for Claude Code integration)
            let (server, audit_task) = McpServer::new((*config).clone());
            let server = Arc::new(server);
            server.run(audit_task, Some(&config_path)).await?;
        }
        #[cfg(feature = "http")]
        Some(Commands::ServeHttp {
            bind,
            insecure_bind,
        }) => {
            use bridge_mcp::mcp::transport::http as http_transport;
            use bridge_mcp::mcp::transport::oauth::OAuthConfig as TransportOAuthConfig;

            let (server, audit_task) = McpServer::new((*config).clone());
            let server = Arc::new(server);

            let oauth = TransportOAuthConfig {
                // Left empty on purpose: the HTTP transport fills it at boot
                // from the address it actually binds, which is the only place
                // that knows it. It is not a YAML key.
                resource_metadata_url: String::new(),
                enabled: config.http.oauth.enabled,
                issuer: config.http.oauth.issuer.clone(),
                audience: config.http.oauth.audience.clone(),
                jwks_uri: config.http.oauth.jwks_uri.clone(),
                client_id: config.http.oauth.client_id.clone(),
                required_scopes: config.http.oauth.required_scopes.clone(),
                static_keys: config
                    .http
                    .oauth
                    .static_keys
                    .iter()
                    .map(|k| (k.kid.clone(), k.public_key_pem.clone()))
                    .collect(),
            };

            let http_config = http_transport::HttpTransportConfig {
                bind: bind.unwrap_or_else(|| config.http.bind.clone()),
                max_body_size: config.http.max_body_size,
                oauth,
                allowed_origins: config.http.allowed_origins.clone(),
                allow_unsafe_bind: insecure_bind || config.http.allow_unsafe_bind,
            };

            http_transport::serve(server, http_config, audit_task).await?;
        }
        Some(Commands::Exec {
            host,
            command,
            timeout,
            working_dir,
        }) => {
            if cli.dry_run {
                println!("[dry-run] Would execute on host '{host}': {command}");
                if let Some(ref dir) = working_dir {
                    println!("[dry-run] Working directory: {dir}");
                }
                println!("[dry-run] Timeout: {timeout}s");
                return Ok(());
            }
            run_exec(
                config,
                &host,
                &command,
                timeout,
                working_dir.as_deref(),
                cli.json,
            )
            .await?;
        }
        Some(Commands::Status) => {
            run_status(config, cli.json).await?;
        }
        Some(Commands::History { limit, host }) => {
            run_history(config, limit, host.as_deref(), cli.json).await?;
        }
        Some(Commands::Completions { shell }) => {
            use clap::CommandFactory;
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "bridge-mcp",
                &mut std::io::stdout(),
            );
        }
        Some(Commands::Tool {
            tool_name,
            args,
            json_args,
        }) => {
            if cli.dry_run {
                println!("[dry-run] Would invoke tool '{tool_name}' with args: {args:?}");
                if let Some(ref ja) = json_args {
                    println!("[dry-run] JSON args: {ja}");
                }
                return Ok(());
            }
            let data_reduction = DataReductionFlags {
                #[cfg(feature = "jq")]
                jq: cli.jq.clone(),
                columns: cli.columns.clone(),
                limit: cli.limit,
                #[cfg(feature = "jq")]
                output_format: cli.output_format.clone(),
            };
            let result = run_tool(
                config,
                &tool_name,
                &args,
                json_args.as_deref(),
                cli.json,
                data_reduction,
                cli.yes,
            )
            .await;
            // Printing stays here with `process::exit`: the mapping is a pure
            // `BridgeError -> i32` in the lib so a test can walk its arms.
            let exit_code = match result {
                Ok(code) => code,
                Err(err) => {
                    eprintln!("Error: {err}");
                    std::process::exit(map_exit_code(&err));
                }
            };
            // Propagate the code `run_tool` computed rather than flattening
            // everything to 1: it distinguishes a remote command that failed
            // (`bridge_mcp::cli::EXIT_REMOTE_FAILURE`) from the
            // bridge's own failure to run it. Flattening here would have
            // thrown that distinction away right after it was established.
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }
        Some(Commands::DescribeTool { tool_name }) => {
            run_describe_tool(config, &tool_name, cli.json).await?;
        }
        Some(Commands::ListTools {
            group,
            groups_only,
            search,
            json,
        }) => {
            if json {
                eprintln!(
                    "warning: --json under list-tools is deprecated; use the global --json flag"
                );
            }
            run_list_tools(
                config,
                group.as_deref(),
                json || cli.json,
                groups_only,
                search.as_deref(),
            )
            .await?;
        }
        Some(Commands::Validate) => {
            run_validate(config, cli.json).await?;
        }
        Some(Commands::ConfigDiff) => {
            run_config_diff(config, cli.json).await?;
        }
        Some(Commands::Upload {
            host,
            local_path,
            remote_path,
            mode,
            chunk_size,
            verify_checksum,
            preserve_permissions,
            progress,
        }) => {
            run_upload(
                config,
                &host,
                &local_path,
                &remote_path,
                &mode,
                chunk_size,
                verify_checksum,
                preserve_permissions,
                progress,
            )
            .await?;
        }
        Some(Commands::Daemon { action }) => match action {
            DaemonAction::Start { socket_path } => {
                let path = match socket_path {
                    Some(path) => path,
                    None => daemon::prepare_default_socket()?,
                };
                info!(path = %path.display(), "Starting daemon");
                daemon::run_daemon(config, &path).await?;
            }
            DaemonAction::Stop { socket_path } => {
                let path = match socket_path {
                    Some(path) => path,
                    None => daemon::default_socket_path()?,
                };
                daemon::stop_daemon(&path).await?;
                println!("Daemon stopped.");
            }
            DaemonAction::Status { socket_path } => {
                let path = match socket_path {
                    Some(path) => path,
                    None => daemon::default_socket_path()?,
                };
                let status = daemon::daemon_status(&path)?;
                let unlocked_listener = !matches!(status, daemon::DaemonStatus::Running { .. })
                    && daemon::something_listens(&path).await;
                match status {
                    daemon::DaemonStatus::NotRunning => {
                        println!("Daemon is not running.");
                        println!("Socket path: {}", path.display());
                    }
                    daemon::DaemonStatus::Running { pid, socket } => {
                        println!("Daemon is running.");
                        println!("  PID:    {pid}");
                        println!("  Socket: {}", socket.display());
                    }
                    daemon::DaemonStatus::Stale { pid } => {
                        println!("Daemon is stopped (stale PID file).");
                        println!("  Last PID: {pid}");
                        println!("  Socket:   {}", path.display());
                    }
                }
                if unlocked_listener {
                    println!(
                        "Something listens on this socket without holding the lock: a daemon \
                         of bridge-mcp 8.0.0 or earlier, or another program."
                    );
                }
            }
        },
        Some(Commands::Download {
            host,
            remote_path,
            local_path,
            mode,
            chunk_size,
            verify_checksum,
            preserve_permissions,
            progress,
        }) => {
            run_download(
                config,
                &host,
                &remote_path,
                &local_path,
                &mode,
                chunk_size,
                verify_checksum,
                preserve_permissions,
                progress,
            )
            .await?;
        }
        #[cfg(feature = "jq")]
        Some(Commands::FilterChild { .. }) => {
            anyhow::bail!("filter-child is served before the runtime starts");
        }
    }

    shutdown_telemetry();
    Ok(())
}
