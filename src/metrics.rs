//! Application metrics for observability
//!
//! Provides counters and gauges for monitoring tool execution,
//! SSH connections, and request handling.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// Application-wide metrics collector
pub struct Metrics {
    /// Total tool call count
    pub tool_calls_total: AtomicU64,
    /// Total tool call errors
    pub tool_errors_total: AtomicU64,
    /// Per-tool call counts
    tool_counts: RwLock<HashMap<String, u64>>,
    /// Per-host call counts
    host_counts: RwLock<HashMap<String, u64>>,
    /// Active SSH connections gauge
    pub ssh_connections_active: AtomicU64,
    /// Total SSH connection attempts
    pub ssh_connections_total: AtomicU64,
    /// Total SSH connection errors
    pub ssh_connection_errors: AtomicU64,
    /// Total requests processed
    pub requests_total: AtomicU64,
    /// Server start time (unix timestamp)
    pub start_time: u64,

    // ---- Token consumption analytics ----
    /// Total output characters across all tool calls
    pub output_chars_total: AtomicU64,
    /// Estimated total tokens (~3.5 chars/token)
    pub estimated_tokens_total: AtomicU64,
    /// Per-tool output character totals
    tool_output_chars: RwLock<HashMap<String, u64>>,
    /// Total chars before data reduction pipeline
    pub chars_before_reduction: AtomicU64,
    /// Total chars after data reduction pipeline
    pub chars_after_reduction: AtomicU64,
    /// Number of times output was truncated
    pub truncation_events: AtomicU64,
    /// Per-`OutputKind` call counts
    output_kind_counts: RwLock<HashMap<String, u64>>,
    /// Per-param adoption counters for the reduction pipeline
    /// (`jq_filter`, `yq_filter`, `columns`, `limit`, `output_format`).
    reduction_param_counts: RwLock<HashMap<String, u64>>,
    /// Number of pipeline calls that supplied at least one reduction param.
    calls_with_reduction: AtomicU64,
}

impl Metrics {
    /// Create a new metrics collector
    #[must_use]
    pub fn new() -> Self {
        Self {
            tool_calls_total: AtomicU64::new(0),
            tool_errors_total: AtomicU64::new(0),
            tool_counts: RwLock::new(HashMap::new()),
            host_counts: RwLock::new(HashMap::new()),
            ssh_connections_active: AtomicU64::new(0),
            ssh_connections_total: AtomicU64::new(0),
            ssh_connection_errors: AtomicU64::new(0),
            requests_total: AtomicU64::new(0),
            start_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            output_chars_total: AtomicU64::new(0),
            estimated_tokens_total: AtomicU64::new(0),
            tool_output_chars: RwLock::new(HashMap::new()),
            chars_before_reduction: AtomicU64::new(0),
            chars_after_reduction: AtomicU64::new(0),
            truncation_events: AtomicU64::new(0),
            output_kind_counts: RwLock::new(HashMap::new()),
            reduction_param_counts: RwLock::new(HashMap::new()),
            calls_with_reduction: AtomicU64::new(0),
        }
    }

    /// Record a tool call
    pub fn record_tool_call(&self, tool_name: &str, host: &str) {
        self.tool_calls_total.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut counts) = self.tool_counts.write() {
            add_to_counter(&mut counts, tool_name, 1);
        }
        if let Ok(mut counts) = self.host_counts.write() {
            add_to_counter(&mut counts, host, 1);
        }
    }

    /// Record a tool error
    pub fn record_tool_error(&self) {
        self.tool_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Record output size for a tool call.
    ///
    /// Updates total output chars, estimated tokens (~3.5 chars/token),
    /// and per-tool output tracking.
    pub fn record_tool_output(&self, tool_name: &str, output_chars: u64) {
        add_to_total(&self.output_chars_total, output_chars);
        add_to_total(&self.estimated_tokens_total, estimated_tokens(output_chars));
        if let Ok(mut counts) = self.tool_output_chars.write() {
            add_to_counter(&mut counts, tool_name, output_chars);
        }
    }

    /// Record data reduction pipeline stats from `StandardToolHandler`.
    ///
    /// `params_used` lists the reduction params supplied on this call
    /// (see `DataReductionArgs::used_params`), so adoption per param can
    /// be measured instead of only aggregate bytes saved.
    pub fn record_pipeline_stats(
        &self,
        chars_before: u64,
        chars_after: u64,
        truncated: bool,
        output_kind: &str,
        params_used: &[&'static str],
    ) {
        add_to_total(&self.chars_before_reduction, chars_before);
        add_to_total(&self.chars_after_reduction, chars_after);
        if truncated {
            self.truncation_events.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut counts) = self.output_kind_counts.write() {
            add_to_counter(&mut counts, output_kind, 1);
        }
        if !params_used.is_empty() {
            self.calls_with_reduction.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut counts) = self.reduction_param_counts.write() {
                for param in params_used {
                    add_to_counter(&mut counts, param, 1);
                }
            }
        }
    }

    /// Render a human-readable token consumption summary for `ssh_health`.
    #[must_use]
    pub fn render_token_summary(&self) -> String {
        let mut out = String::new();
        let total_calls = self.tool_calls_total.load(Ordering::Relaxed);
        let total_chars = self.output_chars_total.load(Ordering::Relaxed);
        let total_tokens = self.estimated_tokens_total.load(Ordering::Relaxed);

        out.push_str("=== Token Consumption ===\n");
        let _ = writeln!(out, "Total output chars: {total_chars}");
        let _ = writeln!(out, "Estimated tokens: {total_tokens} (~3.5 chars/token)");
        let _ = writeln!(out, "Total tool calls: {total_calls}");
        if let (Some(avg_chars), Some(avg_tokens)) = (
            total_chars.checked_div(total_calls),
            total_tokens.checked_div(total_calls),
        ) {
            let _ = writeln!(out, "Avg chars/call: {avg_chars}");
            let _ = writeln!(out, "Avg tokens/call: {avg_tokens}");
        }
        out.push('\n');

        // Top 5 tools by output
        if let Ok(output_chars) = self.tool_output_chars.read()
            && let Ok(call_counts) = self.tool_counts.read()
        {
            let mut sorted: Vec<_> = output_chars.iter().collect();
            sorted.sort_by(|a, b| b.1.cmp(a.1));
            if !sorted.is_empty() {
                out.push_str("Top 5 tools by output:\n");
                for (tool, chars) in sorted.iter().take(5) {
                    let tokens = estimated_tokens(**chars);
                    let calls = call_counts.get(*tool).copied().unwrap_or(0);
                    let _ = writeln!(
                        out,
                        "  {tool:<25} {chars} chars (~{tokens} tokens, {calls} calls)"
                    );
                }
                out.push('\n');
            }
        }

        // Data reduction effectiveness
        let before = self.chars_before_reduction.load(Ordering::Relaxed);
        let after = self.chars_after_reduction.load(Ordering::Relaxed);
        let truncations = self.truncation_events.load(Ordering::Relaxed);
        if before > 0 {
            out.push_str("Data Reduction:\n");
            let _ = writeln!(out, "  Before reduction: {before} chars");
            let _ = writeln!(out, "  After reduction:  {after} chars");
            let saved = before.saturating_sub(after);
            let pct = percent(saved, before);
            let tokens_saved = estimated_tokens(saved);
            let _ = writeln!(out, "  Savings: {pct}% (~{tokens_saved} tokens saved)");
            let _ = writeln!(out, "  Truncation events: {truncations}");
            out.push('\n');
        }

        // Per-param adoption
        if let Ok(params) = self.reduction_param_counts.read()
            && !params.is_empty()
        {
            let with_reduction = self.calls_with_reduction.load(Ordering::Relaxed);
            out.push_str("Reduction Param Adoption:\n");
            let _ = writeln!(out, "  Calls with ≥1 reduction param: {with_reduction}");
            let mut sorted: Vec<_> = params.iter().collect();
            sorted.sort_by(|a, b| b.1.cmp(a.1));
            for (param, count) in &sorted {
                let _ = writeln!(out, "  {param:<15} {count} calls");
            }
            out.push('\n');
        }

        // Output format distribution
        if let Ok(kinds) = self.output_kind_counts.read()
            && !kinds.is_empty()
        {
            let total_kind = kinds
                .values()
                .fold(0_u64, |total, count| total.saturating_add(*count));
            out.push_str("Output Format Distribution:\n");
            let mut sorted: Vec<_> = kinds.iter().collect();
            sorted.sort_by(|a, b| b.1.cmp(a.1));
            for (kind, count) in &sorted {
                let pct = percent(**count, total_kind);
                let _ = writeln!(out, "  {kind:<10} {count} calls ({pct}%)");
            }
            out.push('\n');
        }

        out
    }

    /// Render metrics in Prometheus text exposition format
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus(&self) -> String {
        let mut output = String::new();

        // Uptime
        let uptime = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_sub(self.start_time);

        let _ = write!(
            output,
            "# HELP bridge_mcp_uptime_seconds Server uptime in seconds\n\
             # TYPE bridge_mcp_uptime_seconds gauge\n\
             bridge_mcp_uptime_seconds {uptime}\n\n"
        );

        let _ = write!(
            output,
            "# HELP bridge_mcp_requests_total Total requests processed\n\
             # TYPE bridge_mcp_requests_total counter\n\
             bridge_mcp_requests_total {}\n\n",
            self.requests_total.load(Ordering::Relaxed)
        );

        let _ = write!(
            output,
            "# HELP bridge_mcp_tool_calls_total Total tool calls\n\
             # TYPE bridge_mcp_tool_calls_total counter\n\
             bridge_mcp_tool_calls_total {}\n\n",
            self.tool_calls_total.load(Ordering::Relaxed)
        );

        let _ = write!(
            output,
            "# HELP bridge_mcp_tool_errors_total Total tool errors\n\
             # TYPE bridge_mcp_tool_errors_total counter\n\
             bridge_mcp_tool_errors_total {}\n\n",
            self.tool_errors_total.load(Ordering::Relaxed)
        );

        let _ = write!(
            output,
            "# HELP bridge_mcp_ssh_connections_active Active SSH connections\n\
             # TYPE bridge_mcp_ssh_connections_active gauge\n\
             bridge_mcp_ssh_connections_active {}\n\n",
            self.ssh_connections_active.load(Ordering::Relaxed)
        );

        let _ = write!(
            output,
            "# HELP bridge_mcp_ssh_connections_total Total SSH connection attempts\n\
             # TYPE bridge_mcp_ssh_connections_total counter\n\
             bridge_mcp_ssh_connections_total {}\n\n",
            self.ssh_connections_total.load(Ordering::Relaxed)
        );

        // Per-tool counts
        if let Ok(counts) = self.tool_counts.read() {
            output.push_str(
                "# HELP bridge_mcp_tool_calls_by_name Tool calls by tool name\n\
                 # TYPE bridge_mcp_tool_calls_by_name counter\n",
            );
            for (tool, count) in counts.iter() {
                let _ = writeln!(
                    output,
                    "bridge_mcp_tool_calls_by_name{{tool=\"{tool}\"}} {count}"
                );
            }
            output.push('\n');
        }

        // Token consumption
        let _ = write!(
            output,
            "# HELP bridge_mcp_output_chars_total Total output characters\n\
             # TYPE bridge_mcp_output_chars_total counter\n\
             bridge_mcp_output_chars_total {}\n\n",
            self.output_chars_total.load(Ordering::Relaxed)
        );

        let _ = write!(
            output,
            "# HELP bridge_mcp_estimated_tokens_total Estimated tokens (~3.5 chars/token)\n\
             # TYPE bridge_mcp_estimated_tokens_total counter\n\
             bridge_mcp_estimated_tokens_total {}\n\n",
            self.estimated_tokens_total.load(Ordering::Relaxed)
        );

        let _ = write!(
            output,
            "# HELP bridge_mcp_truncation_events_total Times output was truncated\n\
             # TYPE bridge_mcp_truncation_events_total counter\n\
             bridge_mcp_truncation_events_total {}\n\n",
            self.truncation_events.load(Ordering::Relaxed)
        );

        // Per-host counts
        if let Ok(counts) = self.host_counts.read() {
            output.push_str(
                "# HELP bridge_mcp_tool_calls_by_host Tool calls by host\n\
                 # TYPE bridge_mcp_tool_calls_by_host counter\n",
            );
            for (host, count) in counts.iter() {
                let _ = writeln!(
                    output,
                    "bridge_mcp_tool_calls_by_host{{host=\"{host}\"}} {count}"
                );
            }
            output.push('\n');
        }

        // Both `bridge_mcp_reduction_*` families share one lock guard (like
        // the per-tool/per-host blocks above): a poisoned `reduction_param_counts`
        // lock means we emit nothing for either metric family, rather than
        // a HELP/TYPE header with no matching data.
        if let Ok(params) = self.reduction_param_counts.read() {
            output.push_str("# HELP bridge_mcp_reduction_calls_with_params_total Pipeline calls that supplied at least one reduction param\n");
            output.push_str("# TYPE bridge_mcp_reduction_calls_with_params_total counter\n");
            let _ = writeln!(
                output,
                "bridge_mcp_reduction_calls_with_params_total {}",
                self.calls_with_reduction.load(Ordering::Relaxed)
            );
            output.push('\n');

            output.push_str(
                "# HELP bridge_mcp_reduction_param_used_total Reduction param adoption by param name\n",
            );
            output.push_str("# TYPE bridge_mcp_reduction_param_used_total counter\n");
            let mut sorted: Vec<_> = params.iter().collect();
            sorted.sort();
            for (param, count) in sorted {
                let _ = writeln!(
                    output,
                    "bridge_mcp_reduction_param_used_total{{param=\"{param}\"}} {count}"
                );
            }
            output.push('\n');
        }

        output
    }
}

/// Add `by` to the counter of `key`, creating it at zero; a full counter stays full.
fn add_to_counter(counts: &mut HashMap<String, u64>, key: &str, by: u64) {
    let slot = counts.entry(key.to_owned()).or_insert(0);
    *slot = slot.saturating_add(by);
}

/// Add `by` to a total that counts characters or tokens; a full total stays
/// full, like the counter of one key.
fn add_to_total(total: &AtomicU64, by: u64) {
    total.update(Ordering::Relaxed, Ordering::Relaxed, |held| {
        held.saturating_add(by)
    });
}

/// The tokens `chars` characters come to, at about 3.5 characters a token.
///
/// Computed on 128 bits: ten times a `u64` fits there, and the quotient is
/// under a third of `u64::MAX`.
fn estimated_tokens(chars: u64) -> u64 {
    u64::try_from(u128::from(chars).saturating_mul(10) / 35).unwrap_or(u64::MAX)
}

/// `part` as a whole percentage of `whole`, and 0 of nothing.
///
/// Computed on 128 bits: a hundred times a `u64` fits there, so a part
/// equal to the whole is 100% at any size.
fn percent(part: u64, whole: u64) -> u64 {
    u128::from(part)
        .saturating_mul(100)
        .checked_div(u128::from(whole))
        .map_or(0, |percent| u64::try_from(percent).unwrap_or(u64::MAX))
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_new() {
        let m = Metrics::new();
        assert_eq!(m.tool_calls_total.load(Ordering::Relaxed), 0);
        assert_eq!(m.tool_errors_total.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_record_tool_call() {
        let m = Metrics::new();
        m.record_tool_call("ssh_exec", "prod-1");
        m.record_tool_call("ssh_exec", "prod-2");
        m.record_tool_call("ssh_ls", "prod-1");
        assert_eq!(m.tool_calls_total.load(Ordering::Relaxed), 3);

        // Per-tool count must accumulate via `+=`, not `*=`. The
        // `*= 1` mutation leaves the entry at 0 — assert the
        // accumulated count is what we recorded.
        let tool_counts = m.tool_counts.read().expect("tool_counts");
        assert_eq!(
            *tool_counts.get("ssh_exec").expect("ssh_exec recorded"),
            2,
            "ssh_exec must have been recorded twice"
        );
        assert_eq!(*tool_counts.get("ssh_ls").expect("ssh_ls recorded"), 1);

        let host_counts = m.host_counts.read().expect("host_counts");
        assert_eq!(
            *host_counts.get("prod-1").expect("prod-1 recorded"),
            2,
            "prod-1 must have been recorded twice"
        );
        assert_eq!(*host_counts.get("prod-2").expect("prod-2 recorded"), 1);
    }

    #[test]
    fn test_record_tool_error() {
        let m = Metrics::new();
        m.record_tool_error();
        m.record_tool_error();
        assert_eq!(m.tool_errors_total.load(Ordering::Relaxed), 2);
    }

    /// A counter that is full stays full, the total like the counter of one
    /// tool, and what the summary computes from full counters is right: all
    /// of the output saved is 100%, and every call of the one format is.
    #[test]
    fn a_full_counter_stays_full_and_its_ratios_stay_right() {
        let m = Metrics::new();
        m.record_tool_output("big", u64::MAX);
        m.record_tool_output("big", u64::MAX);
        m.record_pipeline_stats(u64::MAX, 0, false, "json", &[]);
        m.record_pipeline_stats(u64::MAX, 0, false, "json", &[]);
        {
            let per_tool = m.tool_output_chars.read().expect("tool_output_chars");
            assert_eq!(per_tool.get("big").copied(), Some(u64::MAX));
        }
        assert_eq!(m.output_chars_total.load(Ordering::Relaxed), u64::MAX);
        assert_eq!(m.chars_before_reduction.load(Ordering::Relaxed), u64::MAX);
        assert_eq!(
            m.estimated_tokens_total.load(Ordering::Relaxed),
            10_540_996_613_548_315_208,
            "twice the 5 270 498 306 774 157 604 tokens of a full counter"
        );
        let summary = m.render_token_summary();
        assert!(
            summary.contains("Savings: 100% (~5270498306774157604 tokens saved)"),
            "{summary}"
        );
        assert!(
            summary.contains("18446744073709551615 chars (~5270498306774157604 tokens"),
            "{summary}"
        );
        let share = format!("  {:<10} 2 calls (100%)", "json");
        assert!(summary.contains(&share), "{summary}");
    }

    /// Each total stays full on its own: the tokens estimated, which four
    /// full outputs fill, and the characters on either side of a reduction.
    #[test]
    fn every_total_stays_full_once_it_is() {
        let m = Metrics::new();
        for _ in 0..4 {
            m.record_tool_output("big", u64::MAX);
        }
        assert_eq!(m.output_chars_total.load(Ordering::Relaxed), u64::MAX);
        assert_eq!(m.estimated_tokens_total.load(Ordering::Relaxed), u64::MAX);

        m.record_pipeline_stats(u64::MAX, u64::MAX, false, "json", &[]);
        m.record_pipeline_stats(u64::MAX, u64::MAX, false, "json", &[]);
        assert_eq!(m.chars_before_reduction.load(Ordering::Relaxed), u64::MAX);
        assert_eq!(m.chars_after_reduction.load(Ordering::Relaxed), u64::MAX);
    }

    /// The share of a format is taken from a sum of the formats that stays
    /// full: two formats with a full count each are all of it, each.
    #[test]
    fn the_share_of_a_format_is_taken_from_a_sum_that_stays_full() {
        let m = Metrics::new();
        {
            let mut kinds = m.output_kind_counts.write().expect("output_kind_counts");
            kinds.insert("json".to_owned(), u64::MAX);
            kinds.insert("text".to_owned(), u64::MAX);
        }
        let summary = m.render_token_summary();
        for kind in ["json", "text"] {
            let share = format!("  {kind:<10} {} calls (100%)", u64::MAX);
            assert!(summary.contains(&share), "{summary}");
        }
    }

    /// A share and an estimate, at their edges.
    #[test]
    fn a_share_and_an_estimate_at_their_edges() {
        assert_eq!(percent(0, 0), 0, "a share of nothing");
        assert_eq!(percent(1, 3), 33);
        assert_eq!(percent(2, 3), 66);
        assert_eq!(percent(u64::MAX, u64::MAX), 100);
        assert_eq!(percent(u64::MAX, 1), u64::MAX, "more than a `u64` holds");
        assert_eq!(estimated_tokens(0), 0);
        assert_eq!(estimated_tokens(34), 9);
        assert_eq!(estimated_tokens(35), 10);
        assert_eq!(estimated_tokens(u64::MAX), 5_270_498_306_774_157_604);
    }

    /// Half of the output saved is 50%, at any size the counters hold.
    #[test]
    fn the_share_saved_is_exact_where_a_product_would_not_fit() {
        let m = Metrics::new();
        let before = u64::MAX - 1;
        m.record_pipeline_stats(before, before / 2, false, "json", &[]);
        let summary = m.render_token_summary();
        assert!(summary.contains("Savings: 50% "), "{summary}");
    }

    #[test]
    fn test_ssh_connection_counters() {
        let m = Metrics::new();
        m.ssh_connections_total.fetch_add(3, Ordering::Relaxed);
        m.ssh_connection_errors.fetch_add(1, Ordering::Relaxed);
        m.ssh_connections_active.fetch_add(2, Ordering::Relaxed);
        assert_eq!(m.ssh_connections_total.load(Ordering::Relaxed), 3);
        assert_eq!(m.ssh_connection_errors.load(Ordering::Relaxed), 1);
        assert_eq!(m.ssh_connections_active.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn test_requests_counter() {
        let m = Metrics::new();
        m.requests_total.fetch_add(5, Ordering::Relaxed);
        assert_eq!(m.requests_total.load(Ordering::Relaxed), 5);
    }

    #[test]
    fn test_metrics_default() {
        let m = Metrics::default();
        assert_eq!(m.tool_calls_total.load(Ordering::Relaxed), 0);
        assert!(m.start_time > 0);
    }

    #[test]
    fn test_render_prometheus_with_ssh_metrics() {
        let m = Metrics::new();
        m.ssh_connections_total.fetch_add(10, Ordering::Relaxed);
        m.ssh_connections_active.fetch_add(2, Ordering::Relaxed);
        m.requests_total.fetch_add(50, Ordering::Relaxed);
        let output = m.render_prometheus();
        assert!(output.contains("bridge_mcp_ssh_connections_total 10"));
        assert!(output.contains("bridge_mcp_ssh_connections_active 2"));
        assert!(output.contains("bridge_mcp_requests_total 50"));
    }

    #[test]
    fn test_render_prometheus() {
        let m = Metrics::new();
        m.record_tool_call("ssh_exec", "prod-1");
        m.record_tool_error();
        let output = m.render_prometheus();
        assert!(output.contains("bridge_mcp_tool_calls_total 1"));
        assert!(output.contains("bridge_mcp_tool_errors_total 1"));
        assert!(output.contains("ssh_exec"));
        assert!(output.contains("prod-1"));
    }

    #[test]
    fn test_record_tool_output() {
        let m = Metrics::new();
        m.record_tool_output("ssh_exec", 3500);
        m.record_tool_output("ssh_ls", 700);

        assert_eq!(m.output_chars_total.load(Ordering::Relaxed), 4200);
        // 3500 * 10/35 = 1000, 700 * 10/35 = 200
        assert_eq!(m.estimated_tokens_total.load(Ordering::Relaxed), 1200);

        let counts = m.tool_output_chars.read().unwrap();
        assert_eq!(*counts.get("ssh_exec").unwrap(), 3500);
        assert_eq!(*counts.get("ssh_ls").unwrap(), 700);
    }

    #[test]
    fn test_record_pipeline_stats() {
        let m = Metrics::new();
        m.record_pipeline_stats(10000, 6000, true, "Tabular", &[]);
        m.record_pipeline_stats(5000, 5000, false, "Json", &[]);

        assert_eq!(m.chars_before_reduction.load(Ordering::Relaxed), 15000);
        assert_eq!(m.chars_after_reduction.load(Ordering::Relaxed), 11000);
        assert_eq!(m.truncation_events.load(Ordering::Relaxed), 1);

        let kinds = m.output_kind_counts.read().unwrap();
        assert_eq!(*kinds.get("Tabular").unwrap(), 1);
        assert_eq!(*kinds.get("Json").unwrap(), 1);
    }

    #[test]
    fn test_render_token_summary() {
        let m = Metrics::new();
        m.record_tool_call("ssh_exec", "prod");
        m.record_tool_call("ssh_ls", "prod");
        m.record_tool_output("ssh_exec", 3500);
        m.record_tool_output("ssh_ls", 700);
        m.record_pipeline_stats(5000, 3000, true, "Tabular", &[]);

        let summary = m.render_token_summary();
        assert!(summary.contains("=== Token Consumption ==="));
        assert!(summary.contains("Total output chars: 4200"));
        assert!(summary.contains("Top 5 tools by output:"));
        assert!(summary.contains("ssh_exec"));
        assert!(summary.contains("Data Reduction:"));
        assert!(summary.contains("Tabular"));
    }

    /// Pin the *numeric* output of `render_token_summary` so that
    /// arithmetic mutations on `/`, `*`, `+`, and `>` in the token /
    /// percentage / tokens-saved formulas produce observably wrong
    /// strings. The numbers below are chosen so each formula yields
    /// a unique, easy-to-assert integer.
    #[test]
    fn render_token_summary_pins_arithmetic_results() {
        let m = Metrics::new();
        m.record_tool_call("ssh_exec", "prod");
        m.record_tool_output("ssh_exec", 350); // 350*10/35 = 100 tokens
        m.record_pipeline_stats(1000, 500, false, "Json", &[]);

        let s = m.render_token_summary();
        // total_chars
        assert!(
            s.contains("Total output chars: 350"),
            "exact total_chars missing — got:\n{s}"
        );
        // total_tokens = 350*10/35 = 100 — kills line 105 token math
        // (record_tool_output) and pins the Estimated tokens line.
        assert!(
            s.contains("Estimated tokens: 100"),
            "Estimated tokens=100 missing — got:\n{s}"
        );
        // Avg chars/call = 350/1 = 350
        assert!(
            s.contains("Avg chars/call: 350"),
            "Avg chars/call=350 missing — got:\n{s}"
        );
        // Avg tokens/call = 100/1 = 100
        assert!(
            s.contains("Avg tokens/call: 100"),
            "Avg tokens/call=100 missing — got:\n{s}"
        );
        // Per-tool token line: 350 chars (~100 tokens, 1 calls) — kills
        // line 155 mutations (`*` and `/` on `chars * 10 / 35`).
        assert!(
            s.contains("350 chars (~100 tokens, 1 calls)"),
            "per-tool numbers wrong — got:\n{s}"
        );
        // Data reduction: before=1000, after=500, saved=500, pct=50%,
        // tokens_saved = 500*10/35 = 142. Pins lines 175/176.
        assert!(
            s.contains("Savings: 50% (~142 tokens saved)"),
            "savings/tokens_saved wrong — got:\n{s}"
        );
        // Output kind 100% — kills line 191/192 mutations on the
        // `*count * 100 / total_kind` percentage formula.
        assert!(
            s.contains("Json       1 calls (100%)"),
            "kind percentage wrong — got:\n{s}"
        );
    }

    /// `render_token_summary` must NOT divide by zero when no calls
    /// have been recorded. Mutations `> -> ==`, `> -> >=` on line 140
    /// turn the `total_calls > 0` guard into "always enter" or
    /// "enter when zero", which divides by zero.
    #[test]
    fn render_token_summary_handles_empty_state_safely() {
        let m = Metrics::new();
        let s = m.render_token_summary();
        assert!(
            s.contains("=== Token Consumption ==="),
            "header still rendered on empty state"
        );
        // Avg lines are gated on `total_calls > 0` — must be absent.
        assert!(
            !s.contains("Avg chars/call:"),
            "must not render Avg lines when no calls — got:\n{s}"
        );
        // Data Reduction block is gated on `before > 0` (line 170).
        // The mutation `> -> >=` would render the section with
        // all-zero stats; assert the marker is absent.
        assert!(
            !s.contains("Data Reduction:"),
            "must not render Data Reduction block when before=0 — got:\n{s}"
        );
        // Output Format Distribution is gated on `!kinds.is_empty()`.
        assert!(
            !s.contains("Output Format Distribution:"),
            "must not render Output Format block when no kinds — got:\n{s}"
        );
    }

    /// Two-kind variant pins the percentage formula
    /// `*count * 100 / total_kind`. With kinds `{Json: 2, Tabular: 1}`,
    /// `total = 3`:
    ///
    /// - Json:    `2 * 100 / 3 = 66`
    /// - Tabular: `1 * 100 / 3 = 33`
    ///
    /// The mutation `/ -> *` would print `2 * 100 * 3 = 600` and
    /// `1 * 100 * 3 = 300` instead.
    #[test]
    fn render_token_summary_kind_percentages_use_division() {
        let m = Metrics::new();
        m.record_pipeline_stats(100, 50, false, "Json", &[]);
        m.record_pipeline_stats(100, 50, false, "Json", &[]);
        m.record_pipeline_stats(100, 50, false, "Tabular", &[]);
        let s = m.render_token_summary();
        assert!(
            s.contains("Json       2 calls (66%)"),
            "Json must report 66% — got:\n{s}"
        );
        assert!(
            s.contains("Tabular    1 calls (33%)"),
            "Tabular must report 33% — got:\n{s}"
        );
    }

    #[test]
    fn test_prometheus_includes_token_metrics() {
        let m = Metrics::new();
        m.record_tool_output("ssh_exec", 1000);
        m.record_pipeline_stats(2000, 1500, true, "Json", &[]);

        let output = m.render_prometheus();
        assert!(output.contains("bridge_mcp_output_chars_total 1000"));
        assert!(output.contains("bridge_mcp_estimated_tokens_total"));
        assert!(output.contains("bridge_mcp_truncation_events_total 1"));
    }

    #[test]
    fn test_record_pipeline_stats_param_adoption() {
        let m = Metrics::new();
        m.record_pipeline_stats(10000, 2000, false, "Json", &["jq_filter", "output_format"]);
        m.record_pipeline_stats(5000, 1000, false, "Tabular", &["columns", "limit"]);
        m.record_pipeline_stats(3000, 3000, false, "Json", &[]);

        let summary = m.render_token_summary();
        assert!(
            summary.contains("Reduction Param Adoption"),
            "got: {summary}"
        );
        assert!(summary.contains("jq_filter"), "got: {summary}");
        assert!(summary.contains("columns"), "got: {summary}");

        let prom = m.render_prometheus();
        assert!(
            prom.contains("bridge_mcp_reduction_param_used_total{param=\"jq_filter\"} 1"),
            "got: {prom}"
        );
        assert!(
            prom.contains("bridge_mcp_reduction_calls_with_params_total 2"),
            "got: {prom}"
        );
    }
}
