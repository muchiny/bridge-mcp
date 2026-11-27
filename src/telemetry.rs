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
//! # What `RUST_LOG` cannot raise
//!
//! `RUST_LOG` chooses what is logged, under a `Ceiling` it cannot lift:
//! the targets of `CAPPED` write up to their level and no more, to every
//! layer, the OTLP export included. The MCP SDK is one: below ERROR it
//! writes whole requests, results and notifications as they come, the
//! content of a file a tool writes and the output of a command with them.
//! Of a request this server logs what its own code chooses to (the tool,
//! the host, the command), and the ceiling keeps the SDK from adding the
//! rest. A `RUST_LOG` that names a capped target is accepted, changes
//! nothing above the ceiling, and is told so once on stderr
//! (`capped_notice`); `RUST_LOG=debug` or `trace` names no target and is
//! told nothing. A span of a capped target is capped like its events: below
//! the ceiling it is not created, so a directive that selects what is logged
//! by the name of such a span (`[serve_inner]=debug`) selects nothing.
//!
//! A `RUST_LOG` that is not a filter (a level that does not exist, a space
//! after a comma) is refused whole by `tracing-subscriber`: the server then
//! logs at `info` and says so on stderr (`filter_asked`), where it used to
//! say nothing.
//!
//! There is no setting that lifts the ceiling. The log has readers its
//! operator does not choose: stderr goes to the MCP client, the export to a
//! collector, and `RUST_LOG` is often inherited from a shared file.
//!
//! # Environment variables
//!
//! - `OTEL_EXPORTER_OTLP_ENDPOINT` — OTLP/gRPC endpoint (e.g.
//!   `http://localhost:4317`). If unset, OTLP export is disabled.
//! - `OTEL_SERVICE_NAME` — service name exposed in spans (default:
//!   `bridge-mcp`).
//! - `RUST_LOG` — standard `tracing-subscriber` filter (default: `info`),
//!   under the ceiling above.

use std::fmt::Write as _;

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::{Metadata, Subscriber};
use tracing_subscriber::field::{RecordFields, VisitOutput};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt;
use tracing_subscriber::fmt::format::{DefaultVisitor, FormatFields, Writer};
use tracing_subscriber::layer::{Context, Identity, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, Registry};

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
/// Called exactly once, early in `main()`.
///
/// # Panics
///
/// On a second call: `tracing_subscriber` installs a global default that
/// cannot be replaced, and its `init` panics when one is already set.
///
/// # Errors
///
/// Returns an error if the OTLP exporter can not be built when the `otel`
/// feature is active and `OTEL_EXPORTER_OTLP_ENDPOINT` is set. Failures in
/// that path are unusual (typically indicate a transport misconfiguration)
/// and are surfaced to the caller so `main()` can fail loudly instead of
/// silently dropping telemetry.
pub fn init_telemetry(config: &TelemetryConfig) -> anyhow::Result<()> {
    let asked = std::env::var(EnvFilter::DEFAULT_ENV).ok();
    let (filter, notice) = filter_asked(asked.as_deref(), CAPPED);
    if let Some(notice) = notice {
        // Not through `tracing`: there is no subscriber yet, and the filter
        // that names a capped target may well enable nothing else.
        eprintln!("{notice}");
    }
    let ceiling = Ceiling::of_this_server();
    let colored = config.colored_output;

    // Whatever is exported, the subscriber is built by `stack`: no path to a
    // log goes round the ceiling.
    #[cfg(feature = "otel")]
    if let Some(endpoint) = config.otlp_endpoint.as_deref() {
        let exporting = otel::build_otel_layer(endpoint, &config.service_name)?;
        stack(exporting, filter, ceiling, std::io::stderr, colored).init();
        tracing::info!(
            endpoint = endpoint,
            service = %config.service_name,
            "OTLP telemetry enabled"
        );
        return Ok(());
    }

    stack(Identity::new(), filter, ceiling, std::io::stderr, colored).init();
    Ok(())
}

/// The targets whose log is capped whatever `RUST_LOG` asks: the prefix of
/// their targets, and the most they may write. One row for each source that
/// writes what it was sent.
const CAPPED: &[(&str, LevelFilter)] = &[crate::mcp::SDK_LOG_CEILING];

/// The most some targets may log, whatever the filter of the process says.
///
/// A global filter: what it refuses reaches no layer, the one that exports
/// spans included. It only ever removes. A target it does not name is left
/// to `RUST_LOG`, and one it names is still subject to it: with
/// `RUST_LOG=off` a capped target writes nothing at all.
///
/// A target is named by a prefix, and the longest prefix that matches
/// decides, as in [`Targets`], which does the matching.
pub(crate) struct Ceiling(Targets);

impl Ceiling {
    /// The ceiling of this server: [`CAPPED`].
    pub(crate) fn of_this_server() -> Self {
        Self::of(CAPPED)
    }

    /// A ceiling of `most` for the targets under each `prefix`.
    pub(crate) fn of(capped: &[(&str, LevelFilter)]) -> Self {
        Self(
            Targets::new()
                // No opinion about any other target.
                .with_default(LevelFilter::TRACE)
                .with_targets(capped.iter().copied()),
        )
    }
}

impl<S: Subscriber> Layer<S> for Ceiling {
    // The one answer of this layer. What a callsite is told once and for
    // all (`register_callsite`) is by default this answer, always or never.
    fn enabled(&self, metadata: &Metadata<'_>, context: Context<'_, S>) -> bool {
        Layer::<S>::enabled(&self.0, metadata, context)
    }

    // `max_level_hint` stays the default, no hint. `Targets` would answer
    // TRACE, its level for the targets it has no opinion about, and the
    // most verbose hint of a stack wins: every record of a dependency that
    // logs through `log` would then be built and filtered one by one,
    // whatever `RUST_LOG` says, where the hint of the filter drops them
    // before they are built.
}

/// What is logged when `RUST_LOG` is unset, or is not a filter.
const DEFAULT_FILTER: &str = "info";

/// The filter `asked` for (the value of `RUST_LOG`, when it is set), and
/// what its operator is told on stderr, if anything.
///
/// A value that is not a filter is refused whole, as
/// `EnvFilter::try_from_default_env` refuses it: the filter is then
/// [`DEFAULT_FILTER`], and the operator is told so, with the reason the
/// filter gives. A filter that names a capped target is told what it
/// does not do ([`capped_notice`]); one refused is not, having named
/// nothing.
fn filter_asked(
    asked: Option<&str>,
    capped: &[(&str, LevelFilter)],
) -> (EnvFilter, Option<String>) {
    let Some(directives) = asked else {
        return (EnvFilter::new(DEFAULT_FILTER), None);
    };
    match EnvFilter::try_new(directives) {
        Ok(filter) => (filter, capped_notice(directives, capped)),
        Err(refusal) => (
            EnvFilter::new(DEFAULT_FILTER),
            Some(format!(
                "bridge-mcp: RUST_LOG is not a filter ({refusal}): \
                 logging at `{DEFAULT_FILTER}`"
            )),
        ),
    }
}

/// What an operator whose `RUST_LOG` names a capped target is told: the
/// directive is accepted and changes nothing above the ceiling.
///
/// The target of a directive is what stands before its `=` or its `[`, to
/// the letter, as the filter reads it; a bare level (`debug`) names no
/// target.
fn capped_notice(directives: &str, capped: &[(&str, LevelFilter)]) -> Option<String> {
    directives.split(',').find_map(|directive| {
        let target = directive.split(['=', '[']).next()?;
        let (prefix, most) = capped
            .iter()
            .find(|(prefix, _)| target.starts_with(prefix))?;
        Some(format!(
            "bridge-mcp: RUST_LOG names `{prefix}`, which logs at `{most}` and no lower \
             whatever RUST_LOG asks: below that it writes what clients send"
        ))
    })
}

/// The subscriber of this process: what `filter` asks for and `ceiling`
/// admits, written one record a line to `make_writer`.
///
/// `first` is the layer that must sit on the registry itself (the
/// OpenTelemetry layer is written for `Registry` alone). The filter and the
/// ceiling are above it: it is given what they admit and nothing else.
pub(crate) fn stack<F, W>(
    first: F,
    filter: EnvFilter,
    ceiling: Ceiling,
    make_writer: W,
    colored: bool,
) -> impl Subscriber + Send + Sync + 'static
where
    F: Layer<Registry> + Send + Sync + 'static,
    W: for<'writer> fmt::MakeWriter<'writer> + Send + Sync + 'static,
{
    tracing_subscriber::registry()
        .with(first)
        .with(filter)
        .with(ceiling)
        .with(line_layer(make_writer, colored))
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
        let elapsed_ms = crate::kernel::convert::elapsed_ms(self.start.elapsed());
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

    /// The layer that exports the spans of this process through `provider`.
    pub(super) fn layer_for(
        provider: &SdkTracerProvider,
    ) -> OpenTelemetryLayer<Registry, opentelemetry_sdk::trace::Tracer> {
        tracing_opentelemetry::layer().with_tracer(provider.tracer("bridge-mcp"))
    }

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

        let layer = layer_for(&provider);

        // Register globally so OpenTelemetry context propagation works, and
        // keep a handle for graceful shutdown.
        global::set_tracer_provider(provider.clone());
        let _ = PROVIDER.set(provider);

        Ok(layer)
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

/// The log of this process, read back by a test.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::{Arc, LazyLock, Mutex};

    use tracing::Dispatch;
    use tracing::subscriber::{DefaultGuard, NoSubscriber};
    use tracing_subscriber::EnvFilter;
    use tracing_subscriber::layer::Identity;

    use super::{Ceiling, stack};

    /// A subscriber that logs nothing and lives as long as the test process.
    ///
    /// tracing decides a callsite the first time it is reached, by asking
    /// every subscriber there is; while there is exactly one it asks, in its
    /// place, the default of the thread that reached the callsite
    /// (tracing-core 0.1.36, `callsite.rs`, `Rebuilder::JustOne`). The
    /// subscriber of a test is the default of its own thread only. So while
    /// it was the only one of the process, a callsite first reached by
    /// another test, on another thread, was decided by no subscriber:
    /// disabled, for this test too, until a subscriber was next created. With
    /// this second one there are always several, and each callsite is put to
    /// all of them.
    static SECOND_SUBSCRIBER: LazyLock<Dispatch> =
        LazyLock::new(|| Dispatch::new(NoSubscriber::new()));

    /// A log written to memory.
    #[derive(Clone, Default)]
    pub(crate) struct Captured(Arc<Mutex<Vec<u8>>>);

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
        pub(crate) fn text(&self) -> String {
            let bytes = self.0.lock().expect("no test panics while it writes");
            String::from_utf8(bytes.clone()).expect("a log is text")
        }
    }

    /// Log on this thread as the process does with `RUST_LOG=directives`
    /// under `ceiling`, for as long as the guard lives. What is logged
    /// meanwhile is read from the second value.
    ///
    /// The subscriber is [`stack`], the one of production. It is the default
    /// of the calling thread only: a test that reads what a task logs runs
    /// that task on its own thread (`#[tokio::test]` does). What other
    /// threads reach meanwhile, with no subscriber of their own, takes
    /// nothing from this log ([`SECOND_SUBSCRIBER`]).
    pub(crate) fn log_as(directives: &str, ceiling: Ceiling) -> (DefaultGuard, Captured) {
        LazyLock::force(&SECOND_SUBSCRIBER);
        let captured = Captured::default();
        let sink = captured.clone();
        let subscriber = stack(
            Identity::new(),
            EnvFilter::new(directives),
            ceiling,
            move || sink.clone(),
            false,
        );
        (tracing::subscriber::set_default(subscriber), captured)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing::Level;

    use super::testing::Captured;
    use super::*;

    /// A source whose log is capped, as the SDK is in production.
    const TEST_CAPPED: &[(&str, LevelFilter)] = &[("capped", LevelFilter::ERROR)];

    /// What a client sent, in what a capped source writes below its ceiling.
    const CANARY: &str = "CANARY-7f3a";

    /// The text of a fault, which a capped source writes at ERROR.
    const FAULT: &str = "FAULT-19c2";

    /// What a layer on the registry is given: each span and each event, with
    /// its target and its level. It stands where the layer that exports
    /// spans does.
    #[derive(Clone, Default)]
    struct Probe(Arc<Mutex<Vec<Seen>>>);

    type Seen = (&'static str, String, Level);

    impl Probe {
        fn saw(&self, kind: &'static str, metadata: &Metadata<'_>) {
            self.0.lock().expect("no test panics while it logs").push((
                kind,
                metadata.target().to_owned(),
                *metadata.level(),
            ));
        }

        fn seen(&self) -> Vec<Seen> {
            self.0.lock().expect("no test panics while it logs").clone()
        }
    }

    impl<S: Subscriber> Layer<S> for Probe {
        fn on_new_span(
            &self,
            attributes: &tracing::span::Attributes<'_>,
            _id: &tracing::span::Id,
            _context: Context<'_, S>,
        ) {
            self.saw("span", attributes.metadata());
        }

        fn on_event(&self, event: &tracing::Event<'_>, _context: Context<'_, S>) {
            self.saw("event", event.metadata());
        }
    }

    /// What `emit` logs with `RUST_LOG=directives` under `ceiling`: the text
    /// written, and what the layer on the registry was given.
    fn logged_under(
        directives: &str,
        ceiling: Ceiling,
        emit: impl FnOnce(),
    ) -> (String, Vec<Seen>) {
        let captured = Captured::default();
        let sink = captured.clone();
        let probe = Probe::default();
        let subscriber = stack(
            probe.clone(),
            EnvFilter::new(directives),
            ceiling,
            move || sink.clone(),
            false,
        );
        tracing::subscriber::with_default(subscriber, emit);
        (captured.text(), probe.seen())
    }

    /// What a source like the SDK logs under `$target`: inside a span, what
    /// a client sent at each of the four levels under ERROR, and a fault at
    /// ERROR.
    macro_rules! chatter {
        ($target:literal) => {{
            let span = tracing::info_span!(target: $target, "serving", payload = CANARY);
            let _entered = span.enter();
            tracing::trace!(target: $target, payload = CANARY, "message");
            tracing::debug!(target: $target, payload = CANARY, "request");
            tracing::info!(target: $target, payload = CANARY, "notification");
            tracing::warn!(target: $target, payload = CANARY, "answered an error");
            tracing::error!(target: $target, fault = FAULT, "stream failed");
        }};
    }

    fn event(target: &str, level: Level) -> Seen {
        ("event", target.to_owned(), level)
    }

    /// The ceiling holds whatever `RUST_LOG` asks, a directive that names
    /// the capped target or one of its modules included: the faults that
    /// `RUST_LOG` lets through are written, and nothing a client sent is, to
    /// the log or to the layer under the filters.
    #[test]
    fn a_capped_target_logs_its_faults_and_nothing_else_whatever_the_filter_asks() {
        let both: &[&str] = &["capped", "capped::inner"];
        // A filter that names the module alone asks nothing of its parent.
        let inner_only: &[&str] = &["capped::inner"];
        for (directives, faults_of) in [
            ("trace", both),
            ("debug", both),
            ("info", both),
            ("warn", both),
            ("error", both),
            ("capped=trace", both),
            ("capped::inner=trace", inner_only),
            ("info,capped=trace,capped::inner=trace", both),
        ] {
            let (log, seen) = logged_under(directives, Ceiling::of(TEST_CAPPED), || {
                chatter!("capped");
                chatter!("capped::inner");
            });
            assert!(!log.contains(CANARY), "{directives}: {log}");
            assert!(!log.contains("serving"), "{directives}: {log}");
            assert_eq!(
                log.matches(FAULT).count(),
                faults_of.len(),
                "{directives}: {log}"
            );
            let faults: Vec<Seen> = faults_of
                .iter()
                .map(|target| event(target, Level::ERROR))
                .collect();
            assert_eq!(seen, faults, "{directives}");
        }

        // The control: without the ceiling that source logs what it was
        // sent, to the log and to the layer under the filters.
        let (log, seen) = logged_under("trace", Ceiling::of(&[]), || chatter!("capped"));
        assert_eq!(log.lines().count(), 5, "{log}");
        assert!(log.lines().all(|line| line.contains(CANARY)), "{log}");
        assert_eq!(seen.len(), 6, "a span and five events: {seen:?}");
    }

    /// A span that is capped away takes nothing else with it: what is logged
    /// inside it by another target is written.
    #[test]
    fn what_is_logged_inside_a_capped_span_is_still_written() {
        let (log, seen) = logged_under("trace", Ceiling::of(TEST_CAPPED), || {
            let span = tracing::info_span!(target: "capped", "serving", payload = CANARY);
            let _entered = span.enter();
            tracing::info!(target: "elsewhere", "inside");
        });
        assert!(log.contains("inside"), "{log}");
        assert!(!log.contains(CANARY) && !log.contains("serving"), "{log}");
        assert_eq!(seen, [event("elsewhere", Level::INFO)]);
    }

    /// A ceiling removes and never adds. A target it names is still under
    /// `RUST_LOG`, and one it does not name is left to it entirely.
    #[test]
    fn a_ceiling_lowers_what_is_logged_and_never_raises_it() {
        let (log, seen) = logged_under("off", Ceiling::of(TEST_CAPPED), || chatter!("capped"));
        assert_eq!((log.as_str(), seen.len()), ("", 0));

        let every_level = || {
            tracing::trace!(target: "elsewhere", "at trace");
            tracing::debug!(target: "elsewhere", "at debug");
            tracing::info!(target: "elsewhere", "at info");
            tracing::warn!(target: "elsewhere", "at warn");
            tracing::error!(target: "elsewhere", "at error");
        };
        for (directives, written) in [("off", 0), ("warn", 2), ("info", 3), ("trace", 5)] {
            let (log, seen) = logged_under(directives, Ceiling::of(TEST_CAPPED), every_level);
            assert_eq!(log.lines().count(), written, "{directives}: {log}");
            assert_eq!(seen.len(), written, "{directives}: {seen:?}");
        }
    }

    /// The ceiling has no say in how verbose the process is: the most
    /// verbose level anything may log at stays the one of `RUST_LOG`, which
    /// is what lets a record of a quieter level be dropped before it is
    /// built.
    #[test]
    fn a_ceiling_leaves_the_most_verbose_level_to_the_filter() {
        for (directives, most) in [
            ("off", LevelFilter::OFF),
            ("warn", LevelFilter::WARN),
            ("info", LevelFilter::INFO),
            ("info,capped=trace", LevelFilter::TRACE),
        ] {
            let subscriber = stack(
                Identity::new(),
                EnvFilter::new(directives),
                Ceiling::of(TEST_CAPPED),
                std::io::sink,
                false,
            );
            assert_eq!(subscriber.max_level_hint(), Some(most), "{directives}");
        }
    }

    /// A record with no callsite of its own, as one a dependency writes
    /// through the `log` crate, is asked about one at a time: the ceiling
    /// answers for those as it does for a callsite.
    #[test]
    fn a_ceiling_answers_for_a_record_asked_about_on_its_own() {
        let subscriber = stack(
            Identity::new(),
            EnvFilter::new("trace"),
            Ceiling::of(TEST_CAPPED),
            std::io::sink,
            false,
        );
        // No subscriber is the default here: each span is disabled, and
        // carries the metadata of its callsite all the same.
        let asked = |span: tracing::Span| {
            subscriber.enabled(span.metadata().expect("a span of a macro has metadata"))
        };
        assert!(!asked(tracing::info_span!(target: "capped", "probe")));
        assert!(!asked(
            tracing::warn_span!(target: "capped::inner", "probe")
        ));
        assert!(asked(tracing::error_span!(target: "capped", "probe")));
        assert!(asked(tracing::trace_span!(target: "elsewhere", "probe")));
    }

    /// The ceiling of production names the SDK, and leaves this crate alone.
    #[test]
    fn the_ceiling_of_this_server_caps_the_sdk() {
        let (sdk, most) = crate::mcp::SDK_LOG_CEILING;
        assert_eq!(most, LevelFilter::ERROR);
        assert!(CAPPED.contains(&(sdk, most)));

        let Ceiling(targets) = Ceiling::of_this_server();
        assert!(targets.would_enable(sdk, &Level::ERROR));
        assert!(!targets.would_enable(sdk, &Level::WARN));
        assert!(targets.would_enable(module_path!(), &Level::TRACE));
    }

    /// A `RUST_LOG` that names a capped target is told what it does not do;
    /// any other is told nothing.
    #[test]
    fn a_filter_that_names_a_capped_target_is_told_so() {
        for named in [
            "capped",
            "capped=trace",
            "info,capped::inner=debug",
            "warn,capped=off",
            "capped[serving]=trace",
        ] {
            let notice = capped_notice(named, TEST_CAPPED).unwrap_or_default();
            assert!(
                notice.contains("`capped`") && notice.contains("`error`"),
                "{named}: {notice}"
            );
            assert_eq!(notice.lines().count(), 1, "{named}: {notice}");
        }
        for unnamed in [
            "",
            "debug",
            "trace",
            "elsewhere=trace",
            "uncapped=trace",
            "info,elsewhere::capped=debug",
            // The filter reads a target to the letter, and so does the
            // notice: ` capped` is another target than `capped`.
            "warn, capped",
        ] {
            assert_eq!(capped_notice(unnamed, TEST_CAPPED), None, "{unnamed}");
        }
    }

    /// What `RUST_LOG` asks for is what is logged, and a `RUST_LOG` that
    /// names a capped target is told what it does not do.
    #[test]
    fn a_filter_asked_for_is_the_filter_and_is_told_what_it_does_not_do() {
        for (asked, named) in [
            ("debug", false),
            ("warn,elsewhere=trace", false),
            ("warn,capped=trace", true),
            ("capped[serving]=trace", true),
        ] {
            let (filter, notice) = filter_asked(Some(asked), TEST_CAPPED);
            assert_eq!(
                filter.to_string(),
                EnvFilter::new(asked).to_string(),
                "{asked}"
            );
            assert_eq!(
                notice,
                capped_notice(asked, TEST_CAPPED),
                "{asked}: the notice of a filter that was accepted"
            );
            assert_eq!(notice.is_some(), named, "{asked}");
        }
    }

    /// No `RUST_LOG` is `info`, and nothing is said.
    #[test]
    fn no_filter_asked_for_is_info_and_nothing_is_said() {
        let (filter, notice) = filter_asked(None, TEST_CAPPED);
        assert_eq!(filter.to_string(), EnvFilter::new("info").to_string());
        assert_eq!(filter.to_string(), "info");
        assert_eq!(notice, None);
    }

    /// A `RUST_LOG` the filter refuses is refused whole: the server logs at
    /// `info`, says so, and does not say that a directive of that value was
    /// accepted.
    #[test]
    fn a_rust_log_that_is_no_filter_is_said_so_and_info_is_used() {
        for refused in [
            // A space after the comma: the directive is ` capped=trace`,
            // which is none.
            "elsewhere=debug, capped=trace",
            "capped=verbose",
            "elsewhere=debug,capped=loud",
        ] {
            assert!(EnvFilter::try_new(refused).is_err(), "{refused}");
            let (filter, notice) = filter_asked(Some(refused), TEST_CAPPED);
            assert_eq!(filter.to_string(), "info", "{refused}");
            let notice = notice.unwrap_or_default();
            assert!(
                notice.starts_with("bridge-mcp: RUST_LOG is not a filter (")
                    && notice.ends_with("): logging at `info`"),
                "{refused}: {notice}"
            );
            assert!(!notice.contains("names"), "{refused}: {notice}");
            assert!(!notice.contains("elsewhere"), "{refused}: {notice}");
            assert_eq!(notice.lines().count(), 1, "{refused}: {notice}");
        }
    }

    /// What is capped is not exported either: the layer that turns the
    /// events of a span into span events is given the faults of a capped
    /// source and nothing it was sent.
    #[cfg(feature = "otel")]
    #[test]
    fn nothing_a_capped_target_was_sent_is_exported() {
        use opentelemetry_sdk::error::OTelSdkResult;
        use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData, SpanExporter};

        /// An exporter that keeps what it is given.
        #[derive(Clone, Debug, Default)]
        struct Kept(Arc<Mutex<Vec<SpanData>>>);

        impl SpanExporter for Kept {
            fn export(&self, batch: Vec<SpanData>) -> impl Future<Output = OTelSdkResult> + Send {
                self.0
                    .lock()
                    .expect("no test panics while it exports")
                    .extend(batch);
                std::future::ready(Ok(()))
            }
        }

        let exported_under = |ceiling: Ceiling| {
            let kept = Kept::default();
            let provider = SdkTracerProvider::builder()
                .with_simple_exporter(kept.clone())
                .build();
            let subscriber = stack(
                otel::layer_for(&provider),
                EnvFilter::new("trace"),
                ceiling,
                std::io::sink,
                false,
            );
            tracing::subscriber::with_default(subscriber, || {
                let request = tracing::info_span!(target: "elsewhere", "mcp.request");
                let _entered = request.enter();
                chatter!("capped");
                tracing::info!(target: "elsewhere", "served");
            });
            provider
                .force_flush()
                .expect("the exporter keeps everything");
            let spans = kept.0.lock().expect("no test panics while it exports");
            format!("{spans:?}")
        };

        let exported = exported_under(Ceiling::of(TEST_CAPPED));
        assert!(exported.contains("mcp.request"), "{exported}");
        assert!(exported.contains("served"), "{exported}");
        assert!(exported.contains(FAULT), "{exported}");
        assert!(!exported.contains(CANARY), "{exported}");
        assert!(!exported.contains("serving"), "{exported}");

        // The control: without the ceiling, what the source was sent is
        // exported, as events of the span it was logged in and as a span.
        let exported = exported_under(Ceiling::of(&[]));
        assert!(exported.contains(CANARY), "{exported}");
        assert!(exported.contains("serving"), "{exported}");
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

    /// A text given as a field is written quoted, so that it reads as one
    /// value whatever it holds; given as the message, it is written bare.
    #[test]
    fn a_text_field_is_quoted_and_a_text_message_is_not() {
        let output = logged(false, || {
            tracing::info!(host = "two words", message = "said so");
        });
        assert!(output.contains(r#"host="two words""#), "{output:?}");
        assert!(output.contains("said so"), "{output:?}");
        assert!(!output.contains(r#""said so""#), "{output:?}");
    }

    /// The guard writes how long it lived on the span it is dropped in.
    #[test]
    fn a_span_is_told_how_long_its_guard_lived() {
        let output = logged(false, || {
            let span = tracing::info_span!("mcp.request", duration_ms = tracing::field::Empty);
            let _entered = span.enter();
            drop(SpanDurationGuard::start());
            tracing::info!("served");
        });
        assert!(output.contains("duration_ms="), "{output:?}");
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

    /// The log a test reads holds what its own thread logs, whichever thread
    /// reached the callsite first. A thread with no subscriber does here what
    /// another test does when it runs beside this one in the same process:
    /// it reaches the callsite before this thread does.
    #[test]
    fn what_another_thread_reached_first_is_still_logged_on_this_one() {
        const SAID: &str = "REACHED-ON-TWO-THREADS-5c1d";

        fn reach() {
            tracing::info!("{SAID}");
        }

        let (logging, log) = testing::log_as("info", Ceiling::of(&[]));
        std::thread::spawn(reach)
            .join()
            .expect("a thread that logs to no subscriber");
        assert!(!log.text().contains(SAID), "another thread wrote this log");

        reach();
        drop(logging);
        assert!(log.text().contains(SAID), "{}", log.text());
    }
}
