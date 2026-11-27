// No unwrap/expect in production code (tests are exempted via
// allow-unwrap-in-tests / allow-expect-in-tests in clippy.toml).
#![warn(clippy::unwrap_used, clippy::expect_used)]
// Test code is held to no conversion rule: it builds its values the short
// way. Production code is, by the same lint, when the crate is built without
// `cfg(test)`, which `make lint` and CI do in the same run.
#![cfg_attr(
    test,
    expect(
        clippy::as_conversions,
        reason = "tests build their values with `as`; production code is checked by the non-test build"
    )
)]
// Nor to the arithmetic rule: a test adds and subtracts in the open, and the
// test profile checks overflow, so a test that overflows fails. Indexing in
// a test is what `allow-indexing-slicing-in-tests` of `clippy.toml` allows.
#![cfg_attr(
    test,
    expect(
        clippy::arithmetic_side_effects,
        reason = "tests compute in the open, and the test profile fails a test that overflows; production code is checked by the non-test build"
    )
)]

// Alias the current crate under its own name so the `#[mcp_tool]`
// proc macro (defined in `bridge-mcp-macros`) can emit fully-
// qualified paths like `::bridge_mcp::mcp::registry::…` that
// resolve both from within this crate AND from downstream crates.
extern crate self as bridge_mcp;

// Use mimalloc allocator when the feature is enabled (recommended for musl builds)
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Re-export the `inventory` crate so code produced by the
/// `#[mcp_tool]` proc macro can reference it via a fully-qualified
/// path (`::bridge_mcp::inventory::submit!`) without requiring
/// callers to add `inventory` to their own `Cargo.toml`.
pub use ::inventory;

/// Re-export the `#[mcp_tool]` and `#[mcp_standard_tool]` attribute
/// macros so handler files only need
/// `use bridge_mcp::{mcp_tool, mcp_standard_tool};`.
pub use bridge_mcp_macros::{mcp_standard_tool, mcp_tool};

/// Install aws-lc-rs as the process-wide rustls crypto provider.
///
/// Call it once at start-up, before any TLS client is built. rustls picks a
/// provider from its crate features only when exactly one is enabled, and
/// several crates here call `ClientConfig::builder()`, which panics when it
/// cannot (kube-client, hyper-rustls, tokio-tungstenite):
/// - with `winrm` next to `ssm` or `azure`, winrm-rs enables `ring` and the
///   AWS SDK and reqwest enable `aws_lc_rs`, so rustls has two;
/// - a `k8s-exec` build without either has none.
///
/// winrm-rs 1.x hid the first case by installing `ring` when a `WinRM` client
/// was built, so it depended on which client came first; 2.x no longer
/// installs anything and uses the provider installed here. aws-lc-rs is
/// already in every build (russh).
///
/// A no-op in builds without a rustls client, and when a provider is
/// already installed, which is then kept.
pub fn install_tls_provider() {
    #[cfg(any(
        feature = "winrm",
        feature = "k8s-exec",
        feature = "ssm",
        feature = "azure"
    ))]
    {
        // `Err` only means a provider is already installed.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

#[cfg(feature = "cli")]
pub mod cli;
pub mod config;
#[cfg(feature = "cli")]
pub mod daemon;
pub mod domain;
pub mod error;
#[cfg(feature = "jq")]
pub mod filter_process;
pub mod kernel;
pub mod mcp;
pub mod metrics;
mod os;
pub mod path_utils;
pub mod ports;
pub mod security;
pub mod ssh;
pub mod telemetry;

#[cfg(any(feature = "azure", feature = "gcp"))]
pub mod cloud_exec;
#[cfg(feature = "k8s-exec")]
pub mod k8s_exec;
#[cfg(feature = "psrp")]
pub mod psrp;
#[cfg(feature = "serial")]
pub mod serial_port;
#[cfg(feature = "ssm")]
pub mod ssm;
#[cfg(feature = "telnet")]
pub mod telnet;
#[cfg(feature = "winrm")]
pub mod winrm;

pub use config::Config;
pub use error::{BridgeError, Result};
pub use mcp::McpServer;
pub use ports::{
    ExecutorRouter, RemoteExecutor, SshExecutor, ToolAnnotations, ToolContext, ToolHandler,
    ToolSchema,
};
pub use security::{AuditLogger, Sanitizer};

// Re-exports for fuzzing
#[doc(hidden)]
pub use config::{HostConfig, SecurityConfig};
#[doc(hidden)]
pub use config::{SanitizeConfig, validate_config};
#[doc(hidden)]
pub use domain::output_truncator::{ceil_char_boundary, floor_char_boundary, truncate_output};
#[doc(hidden)]
pub use domain::use_cases::ansible::AnsibleCommandBuilder;
#[doc(hidden)]
pub use domain::use_cases::kubernetes::{
    HelmCommandBuilder, KubernetesCommandBuilder, helm_detect_prefix, kubectl_detect_prefix,
};
#[doc(hidden)]
pub use domain::use_cases::parse_metrics::{parse_cpu, parse_disk, parse_load, parse_memory};
#[doc(hidden)]
pub use mcp::protocol::ToolCallParams;
#[doc(hidden)]
pub use security::{AuditEvent, CommandResult, CommandValidator, RateLimiter};
#[doc(hidden)]
pub use ssh::TransferMode;
// Resource URI parsers and the command builders they feed, for
// `fuzz_resource_uri`. See `mcp/resources/mod.rs` for why `read` itself
// cannot serve.
#[doc(hidden)]
pub use mcp::resources::{
    FileUri, LogUri, file_read_command, log_tail_command, parse_file_uri, parse_log_uri,
    parse_relative_duration,
};
// Protocol types for fuzzing (MCP Tasks + Completions + Logging + Elicitation + Sampling)
//
// `ElicitationCreateParams` and `SamplingCreateMessageParams` are `Serialize`
// only: they are server->client *requests*, so nothing here ever parses them.
// The inbound halves — the client's replies, which a hostile or buggy client
// controls — are `ElicitationCreateResult` and `SamplingCreateMessageResult`,
// and those are what the fuzz targets need.
#[doc(hidden)]
pub use mcp::protocol::{
    CompletionsCompleteParams, ElicitationCreateParams, ElicitationCreateResult, PromptsGetParams,
    ResourcesReadParams, SamplingCreateMessageParams, SamplingCreateMessageResult,
    TaskCancelParams, TaskGetParams,
};

#[cfg(all(
    test,
    any(
        feature = "winrm",
        feature = "k8s-exec",
        feature = "ssm",
        feature = "azure"
    )
))]
mod tls_provider_tests {
    #[test]
    fn install_tls_provider_lets_rustls_build_a_client_config() {
        super::install_tls_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
        // Panics with both rustls providers compiled in and none installed,
        // which is what kube-client and hyper-rustls hit.
        let _config = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        // A second call keeps the installed provider instead of failing.
        super::install_tls_provider();
    }
}
