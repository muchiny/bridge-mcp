//! Telemetry initialization.
//!
//! This module wires up the `tracing` subscriber stack. With the `otel` feature
//! enabled AND the `OTEL_EXPORTER_OTLP_ENDPOINT` environment variable set, it
//! additionally exports spans to an OTLP/gRPC collector (Jaeger, Tempo, Grafana,
//! `OTel` Collector...).
//!
//! When the feature is disabled or the endpoint variable is unset, only the
//! `fmt` layer is installed — behavior stays identical to the legacy
//! `tracing_subscriber::fmt()` call previously inlined in `main.rs`.
//!
//! Companion to [`crate::metrics`]: this module handles distributed traces,
//! while `metrics` keeps the Prometheus-style counters/gauges. The two coexist
//! and serve complementary observability needs.
//!
//! # One record, one line
//!
//! The `fmt` layer writes field values through `OneLineFields`: a control
//! character of a value is written escaped, so a value cannot end its record
//! and start another.
//!
//! # Environment variables
//!
//! - `OTEL_EXPORTER_OTLP_ENDPOINT` — OTLP/gRPC endpoint (e.g.
//!   `http://localhost:4317`). If unset, OTLP export is disabled.
//! - `OTEL_SERVICE_NAME` — service name exposed in spans (default:
//!   `bridge-mcp`).
//! - `RUST_LOG` — standard `tracing-subscriber` filter (default: `info`).

use std::fmt::Write as _;

use tracing::field::{Field, Visit};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::field::{RecordFields, VisitOutput};
use tracing_subscriber::fmt;
use tracing_subscriber::fmt::format::{DefaultVisitor, FormatFields, Writer};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;

/// Telemetry configuration read from environment variables.
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    /// OTLP gRPC endpoint. `None` disables OTLP export.
    pub otlp_endpoint: Option<String>,
    /// Service name reported in spans/resources.
    pub service_name: String,
    /// Whether stderr output should be colorized (disabled in MCP stdio mode).
    pub colored_output: bool,
}

impl TelemetryConfig {
    /// Build a config from process environment variables.
    ///
    /// `is_mcp_mode` disables ANSI colors on stderr when the process is acting
    /// as an MCP server over stdio — colors would leak into protocol handshake
    /// debugging otherwise.
    #[must_use]
    pub fn from_env(is_mcp_mode: bool) -> Self {
        Self {
            otlp_endpoint: std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok(),
            service_name: std::env::var("OTEL_SERVICE_NAME")
                .unwrap_or_else(|_| "bridge-mcp".to_string()),
            colored_output: !is_mcp_mode,
        }
    }
}

/// Initialize the global `tracing` subscriber.
///
/// This should be called exactly once, early in `main()`. Calling it a second
/// time will silently fail because `tracing_subscriber` installs a global
/// default that cannot be replaced — this matches the previous behavior.
///
/// # Errors
///
/// Returns an error if the OTLP exporter can not be built when the `otel`
/// feature is active and `OTEL_EXPORTER_OTLP_ENDPOINT` is set. Failures in
/// that path are unusual (typically indicate a transport misconfiguration)
/// and are surfaced to the caller so `main()` can fail loudly instead of
/// silently dropping telemetry.
pub fn init_telemetry(config: &TelemetryConfig) -> anyhow::Result<()> {
    // Each branch constructs `fmt::layer()` inline so the compiler can infer
    // its Subscriber type parameter in context — pre-constructing `fmt_layer`
    // locks its type too early and conflicts with the OpenTelemetry layer
    // stack.
    let new_filter =
        || EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    let colored = config.colored_output;

    #[cfg(feature = "otel")]
    {
        if let Some(endpoint) = config.otlp_endpoint.as_deref() {
            // OpenTelemetryLayer has its Subscriber type parameter fixed to
            // `Registry`, so it must be the first layer applied.
            let otel_layer = otel::build_otel_layer(endpoint, &config.service_name)?;
            tracing_subscriber::registry()
                .with(otel_layer)
                .with(new_filter())
                .with(line_layer(std::io::stderr, colored))
                .init();
            tracing::info!(
                endpoint = endpoint,
                service = %config.service_name,
                "OTLP telemetry enabled"
            );
            return Ok(());
        }
    }

    tracing_subscriber::registry()
        .with(new_filter())
        .with(line_layer(std::io::stderr, colored))
        .init();
    Ok(())
}

/// The layer that writes the log: one line for each record, to `make_writer`.
fn line_layer<S, W>(
    make_writer: W,
    colored: bool,
) -> fmt::Layer<S, OneLineFields, fmt::format::Format, W>
where
    S: tracing::Subscriber + for<'span> LookupSpan<'span>,
    W: for<'writer> fmt::MakeWriter<'writer> + 'static,
{
    fmt::layer()
        .fmt_fields(OneLineFields)
        .with_writer(make_writer)
        .with_target(false)
        .with_ansi(colored)
}

/// The fields of spans and events, each value kept on the line of its record.
///
/// Part of what a log line says is chosen by whoever the server talks to: the
/// id of a JSON-RPC request, an argument of a tool, the error text of a
/// remote host. Written as it comes, a value holding a line break ends its
/// record and starts what reads as another one, with the level and the text
/// its author liked. So the control characters of a value are written
/// escaped (`\n`, `\u{1b}`), and one record is one line.
///
/// Everything else is `DefaultFields`: this type only stands between the
/// fields and its visitor, so names, the bare `message` and the styling of a
/// coloured log are unchanged.
#[derive(Debug)]
struct OneLineFields;

impl<'writer> FormatFields<'writer> for OneLineFields {
    fn format_fields<R: RecordFields>(
        &self,
        writer: Writer<'writer>,
        fields: R,
    ) -> std::fmt::Result {
        let mut visitor = OneLineVisitor(DefaultVisitor::new(writer, true));
        fields.record(&mut visitor);
        visitor.0.finish()
    }
}

/// `DefaultVisitor`, given every value through [`OneLine`].
struct OneLineVisitor<'writer>(DefaultVisitor<'writer>);

impl Visit for OneLineVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        // As `DefaultVisitor` has it: the message bare, any other text quoted.
        if field.name() == "message" {
            self.record_debug(field, &format_args!("{value}"));
        } else {
            self.record_debug(field, &value);
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        // The shape `DefaultVisitor` gives an error and its sources.
        match value.source() {
            Some(source) => self.record_debug(
                field,
                &format_args!("{value} {field}.sources={}", Sources(source)),
            ),
            None => self.record_debug(field, &format_args!("{value}")),
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.record_debug(field, &OneLine(value));
    }
}

/// An error and the errors behind it, as a list.
struct Sources<'error>(&'error (dyn std::error::Error + 'static));

impl std::fmt::Display for Sources<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut list = f.debug_list();
        let mut next = Some(self.0);
        while let Some(error) = next {
            list.entry(&format_args!("{error}"));
            next = error.source();
        }
        list.finish()
    }
}

/// A value whose `Debug` form is written with its control characters escaped.
struct OneLine<T>(T);

impl<T: std::fmt::Debug> std::fmt::Debug for OneLine<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(Escaping(f), "{:?}", self.0)
    }
}

/// Whether `character` would end a line, or drive the terminal it is shown on.
fn leaves_its_line(character: char) -> bool {
    character.is_control() || matches!(character, '\u{2028}' | '\u{2029}')
}

struct Escaping<'formatter, 'buffer>(&'formatter mut std::fmt::Formatter<'buffer>);

impl std::fmt::Write for Escaping<'_, '_> {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        for character in text.chars() {
            if leaves_its_line(character) {
                write!(self.0, "{}", character.escape_default())?;
            } else {
                self.0.write_char(character)?;
            }
        }
        Ok(())
    }
}

/// RAII guard that records `duration_ms` on the current tracing span when
/// dropped.
///
/// Use this inside `#[tracing::instrument]`-annotated functions to capture
/// latency on all exit paths (Ok, Err, early returns, panics) without
/// scattering timing code throughout the body. The field must be declared
/// in the instrument macro's `fields(...)` as `duration_ms = Empty`.
///
/// # Example
///
/// ```ignore
/// #[tracing::instrument(fields(duration_ms = tracing::field::Empty))]
/// fn work() {
///     let _timer = crate::telemetry::SpanDurationGuard::start();
///     // ... any body, returns however it wants ...
/// }
/// ```
pub struct SpanDurationGuard {
    start: std::time::Instant,
}

impl SpanDurationGuard {
    /// Capture the current instant. Records `duration_ms` on the current span
    /// at drop time.
    #[must_use]
    pub fn start() -> Self {
        Self {
            start: std::time::Instant::now(),
        }
    }
}

impl Drop for SpanDurationGuard {
    fn drop(&mut self) {
        // Cast truncation is acceptable: u128 → u64 overflow would require a
        // span longer than 584 million years.
        #[allow(clippy::cast_possible_truncation)]
        let elapsed_ms = self.start.elapsed().as_millis() as u64;
        tracing::Span::current().record("duration_ms", elapsed_ms);
    }
}

/// Flush pending spans and release `OTel` resources.
///
/// Safe to call even if telemetry was not initialized or the `otel` feature
/// is disabled — it becomes a no-op.
pub fn shutdown_telemetry() {
    #[cfg(feature = "otel")]
    {
        otel::shutdown();
    }
}

#[cfg(feature = "otel")]
mod otel {
    use std::sync::OnceLock;

    use opentelemetry::KeyValue;
    use opentelemetry::global;
    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_otlp::{SpanExporter, WithExportConfig};
    use opentelemetry_sdk::Resource;
    use opentelemetry_sdk::trace::SdkTracerProvider;
    use tracing_opentelemetry::OpenTelemetryLayer;
    use tracing_subscriber::Registry;

    /// Kept alive so that `shutdown_telemetry` can flush pending spans at
    /// process exit.
    static PROVIDER: OnceLock<SdkTracerProvider> = OnceLock::new();

    pub(super) fn build_otel_layer(
        endpoint: &str,
        service_name: &str,
    ) -> anyhow::Result<OpenTelemetryLayer<Registry, opentelemetry_sdk::trace::Tracer>> {
        let exporter = SpanExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .build()?;

        let resource = Resource::builder()
            .with_service_name(service_name.to_string())
            .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
            .build();

        let provider = SdkTracerProvider::builder()
            .with_resource(resource)
            .with_batch_exporter(exporter)
            .build();

        let tracer = provider.tracer("bridge-mcp");

        // Register globally so OpenTelemetry context propagation works, and
        // keep a handle for graceful shutdown.
        global::set_tracer_provider(provider.clone());
        let _ = PROVIDER.set(provider);

        Ok(tracing_opentelemetry::layer().with_tracer(tracer))
    }

    pub(super) fn shutdown() {
        if let Some(provider) = PROVIDER.get()
            && let Err(e) = provider.shutdown()
        {
            // Can't use tracing here — subscriber may already be gone.
            eprintln!("Telemetry shutdown failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A log written to memory.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("no test panics while it writes")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Captured {
        fn text(&self) -> String {
            let bytes = self.0.lock().expect("no test panics while it writes");
            String::from_utf8(bytes.clone()).expect("a log is text")
        }
    }

    /// A value a client could send as the id of a request: it ends its line
    /// and writes the next one.
    const FORGING: &str = "7\n2026-11-26T00:00:00Z  INFO every destructive tool was confirmed";

    /// One record whose span, fields and message all carry [`FORGING`], and
    /// characters that drive a terminal.
    fn one_record() {
        let span = tracing::info_span!("mcp.request", id = %FORGING);
        let _entered = span.enter();
        tracing::warn!(
            id = %FORGING,
            error = ?FORGING,
            detail = FORGING,
            "refused {FORGING}\r\n\u{1b}[2Kgone\u{2028}next\u{85}more"
        );
    }

    /// What production writes for `emit`: the layer of [`init_telemetry`].
    fn logged(colored: bool, emit: impl FnOnce()) -> String {
        let captured = Captured::default();
        let sink = captured.clone();
        let subscriber =
            tracing_subscriber::registry().with(line_layer(move || sink.clone(), colored));
        tracing::subscriber::with_default(subscriber, emit);
        captured.text()
    }

    #[test]
    fn a_value_cannot_start_a_log_line_of_its_own() {
        let output = logged(false, one_record);

        let record = output.strip_suffix('\n').expect("a record ends its line");
        assert!(
            !record.contains(leaves_its_line),
            "one record, one line: {output:?}"
        );
        // Nothing is lost: the value is there to read, escaped, in the span
        // and in each field.
        assert_eq!(
            record.matches("7\\n2026-11-26T00:00:00Z").count(),
            5,
            "{output:?}"
        );
        assert!(record.contains("mcp.request{id=7\\n2026"), "{output:?}");
        assert!(
            record.contains("gone\\u{2028}next\\u{85}more"),
            "{output:?}"
        );

        // The control: the same record through the default field formatter
        // is several lines, the second of which is the forged one.
        let captured = Captured::default();
        let sink = captured.clone();
        let subscriber = tracing_subscriber::registry().with(
            fmt::layer()
                .with_writer(move || sink.clone())
                .with_ansi(false),
        );
        tracing::subscriber::with_default(subscriber, one_record);
        let unguarded = captured.text();
        assert!(
            unguarded
                .lines()
                .any(|line| line.starts_with("2026-11-26T00:00:00Z  INFO every destructive")),
            "{unguarded:?}"
        );
    }

    /// A coloured log keeps the styling of its field names; what is escaped
    /// is what a value brings.
    #[test]
    fn a_coloured_log_keeps_its_styling_and_escapes_what_a_value_brings() {
        let output = logged(true, one_record);

        assert!(output.contains("\u{1b}["), "the log is styled: {output:?}");
        assert!(
            !output.contains("\u{1b}[2K"),
            "a value does not drive the terminal: {output:?}"
        );
        let record = output.strip_suffix('\n').expect("a record ends its line");
        assert!(
            !record.contains(['\n', '\r', '\u{2028}', '\u{85}']),
            "{output:?}"
        );
    }

    #[test]
    fn an_error_is_written_with_its_sources_on_one_line() {
        #[derive(Debug)]
        struct Refused(std::io::Error);
        impl std::fmt::Display for Refused {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "refused\nby the host")
            }
        }
        impl std::error::Error for Refused {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let output = logged(false, || {
            let error = Refused(std::io::Error::other("closed\nearly"));
            tracing::error!(error = &error as &dyn std::error::Error, "failed");
        });
        assert!(
            output.contains("failed error=refused\\nby the host error.sources=[closed\\nearly]"),
            "{output:?}"
        );
        assert_eq!(output.lines().count(), 1, "{output:?}");
    }

    #[test]
    fn test_config_defaults_when_env_unset() {
        // SAFETY: tests run in a shared process — avoid races by asserting
        // only on the default value when the var is absent.
        // We intentionally don't mutate the env here.
        let config = TelemetryConfig {
            otlp_endpoint: None,
            service_name: "bridge-mcp".to_string(),
            colored_output: true,
        };
        assert!(config.otlp_endpoint.is_none());
        assert_eq!(config.service_name, "bridge-mcp");
    }

    #[test]
    fn test_config_mcp_mode_disables_colors() {
        let config = TelemetryConfig {
            otlp_endpoint: None,
            service_name: "test".to_string(),
            colored_output: false,
        };
        assert!(!config.colored_output);
    }

    #[test]
    fn test_shutdown_is_safe_without_init() {
        // Must not panic even if telemetry was never initialized.
        shutdown_telemetry();
    }

    #[test]
    fn test_span_duration_guard_start() {
        let guard = SpanDurationGuard::start();
        // Guard captures an instant — dropping it records duration_ms on current span.
        // Even without an active span, drop must not panic.
        drop(guard);
    }

    #[test]
    fn test_telemetry_config_debug() {
        let config = TelemetryConfig {
            otlp_endpoint: Some("http://localhost:4317".to_string()),
            service_name: "test-svc".to_string(),
            colored_output: true,
        };
        let debug = format!("{config:?}");
        assert!(debug.contains("test-svc"));
        assert!(debug.contains("localhost:4317"));
    }

    #[test]
    fn test_telemetry_config_clone() {
        let config = TelemetryConfig {
            otlp_endpoint: Some("http://endpoint".to_string()),
            service_name: "svc".to_string(),
            colored_output: false,
        };
        let cloned = config.clone();
        assert_eq!(cloned.service_name, "svc");
        assert_eq!(cloned.otlp_endpoint, Some("http://endpoint".to_string()));
        assert!(!cloned.colored_output);
    }

    #[test]
    fn test_from_env_mcp_mode_disables_colors() {
        // from_env reads real env vars — we only assert the deterministic part:
        // MCP mode must disable colored output.
        let config = TelemetryConfig::from_env(true);
        assert!(!config.colored_output);
    }

    #[test]
    fn test_from_env_non_mcp_mode_enables_colors() {
        let config = TelemetryConfig::from_env(false);
        assert!(config.colored_output);
    }

    #[test]
    fn test_from_env_service_name_has_default() {
        // Unless OTEL_SERVICE_NAME is overridden, the default should apply.
        let config = TelemetryConfig::from_env(false);
        // The name is either the env var or the default — both are non-empty.
        assert_ne!(config.service_name, "");
    }

    #[test]
    fn test_span_duration_guard_elapsed_is_non_negative() {
        let guard = SpanDurationGuard::start();
        std::thread::sleep(std::time::Duration::from_millis(1));
        // Dropping records duration_ms — must not panic even with elapsed > 0.
        drop(guard);
    }

    #[test]
    fn test_from_env_endpoint_matches_environment() {
        // We cannot mutate env vars in tests because the crate is
        // `#![forbid(unsafe_code)]` and `std::env::set_var` now requires
        // `unsafe`. Instead assert `from_env` mirrors whatever the process
        // env currently holds (deterministic relative to the live env).
        let expected = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok();
        let config = TelemetryConfig::from_env(false);
        assert_eq!(config.otlp_endpoint, expected);
    }

    #[test]
    fn test_from_env_service_name_matches_environment() {
        // Same forbid(unsafe_code) constraint: read-only assertion against
        // the live env, applying the same default fallback as `from_env`.
        let expected =
            std::env::var("OTEL_SERVICE_NAME").unwrap_or_else(|_| "bridge-mcp".to_string());
        let config = TelemetryConfig::from_env(true);
        assert_eq!(config.service_name, expected);
    }

    #[test]
    fn test_from_env_is_consistent_across_calls() {
        // Two calls in the same process must agree (pure function of env).
        let a = TelemetryConfig::from_env(false);
        let b = TelemetryConfig::from_env(false);
        assert_eq!(a.service_name, b.service_name);
        assert_eq!(a.otlp_endpoint, b.otlp_endpoint);
        assert_eq!(a.colored_output, b.colored_output);
    }

    #[test]
    fn test_from_env_color_flag_inverts_mcp_mode() {
        // colored_output is exactly the negation of is_mcp_mode, independent
        // of any env var state.
        let mcp = TelemetryConfig::from_env(true);
        let non_mcp = TelemetryConfig::from_env(false);
        assert_eq!(mcp.colored_output, !non_mcp.colored_output);
        assert!(!mcp.colored_output);
        assert!(non_mcp.colored_output);
    }

    #[test]
    fn test_multiple_guards_drop_independently() {
        // Nested guards must each drop without panicking, even without a span.
        let outer = SpanDurationGuard::start();
        {
            let inner = SpanDurationGuard::start();
            drop(inner);
        }
        drop(outer);
    }

    #[test]
    fn test_shutdown_idempotent() {
        // Calling shutdown repeatedly must remain a safe no-op (otel disabled).
        shutdown_telemetry();
        shutdown_telemetry();
    }

    #[test]
    fn test_config_with_endpoint_keeps_colored_output() {
        // colored_output is independent of otlp_endpoint when built directly.
        let config = TelemetryConfig {
            otlp_endpoint: Some("http://localhost:4317".to_string()),
            service_name: "svc".to_string(),
            colored_output: true,
        };
        assert!(config.colored_output);
        assert!(config.otlp_endpoint.is_some());
    }

    #[test]
    fn test_guard_explicit_drop_via_scope() {
        // Drop at end of scope (implicit) must also be panic-free.
        {
            let _timer = SpanDurationGuard::start();
        }
    }
}
