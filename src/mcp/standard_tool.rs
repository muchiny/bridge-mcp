//! Standard Tool Handler
//!
//! Generic handler that implements the common execution pipeline shared by most
//! tool handlers; the rest are direct [`ToolHandler`] impls that write their own
//! `handle`. Each standard tool only needs to define its args struct, schema,
//! and `build_command` function.
//!
//! No count is written here on purpose — three stale ones lived on these lines,
//! including a step count that said 16 while the `// Step N` comments below ran
//! 0 to 19. The live split is the `shape` field (`standard` / `direct`) of
//! `scripts/tool_metadata.json`, which `scripts/validate_baseline.py`
//! regenerates on every run.
//!
//! "Direct" means *not dispatched through this pipeline*, not *untouched by its
//! code*: 43 of those handlers call [`apply_reduction_recorded`] for the
//! reduction step and the pipeline-stats hook that comes with it.

use std::marker::PhantomData;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::{info, warn};

use crate::config::{HostConfig, OsType, ShellType};
use crate::domain::output_truncator::truncate_output_with_cache;
use crate::error::{BridgeError, Result};
use crate::kernel::convert::{u64_to_usize, usize_to_u64};
use crate::mcp::protocol::ToolCallResult;
use crate::ports::{ToolContext, ToolHandler, ToolSchema};
use crate::ssh::{is_retryable_error_for, with_retry_if};

/// Trait for accessing common fields present in all standard tool args.
pub trait CommonArgs {
    /// The SSH host alias.
    fn host(&self) -> &str;
    /// Optional timeout override in seconds.
    fn timeout_seconds(&self) -> Option<u64>;
    /// Optional max output characters override.
    fn max_output(&self) -> Option<u64>;
    /// Optional file path to save full output.
    fn save_output(&self) -> Option<&str>;
}

/// Implement [`CommonArgs`] for a struct that has the standard fields:
/// `host: String`, `timeout_seconds: Option<u64>`,
/// `max_output: Option<u64>`, `save_output: Option<String>`.
macro_rules! impl_common_args {
    ($type:ty) => {
        impl $crate::mcp::standard_tool::CommonArgs for $type {
            fn host(&self) -> &str {
                &self.host
            }
            fn timeout_seconds(&self) -> Option<u64> {
                self.timeout_seconds
            }
            fn max_output(&self) -> Option<u64> {
                self.max_output
            }
            fn save_output(&self) -> Option<&str> {
                self.save_output.as_deref()
            }
        }
    };
}
pub(crate) use impl_common_args;

/// The shell a [`StandardTool`]'s builder quotes its arguments for, from its
/// `OS_GUARD`: `PowerShell` for the Windows tools, a POSIX shell for the Linux
/// tools and for the unrestricted ones, whose builders (`git`, `docker`,
/// `kubectl`, …) all quote for POSIX.
#[must_use]
pub const fn builder_shell(os_guard: Option<OsType>) -> ShellType {
    match os_guard {
        Some(OsType::Windows) => ShellType::PowerShell,
        Some(OsType::Linux) | None => ShellType::Posix,
    }
}

/// Trait for tools that follow the standard execution pipeline.
///
/// The pipeline is: parse args → host lookup → OS guard → shell guard → validate →
/// build command → `validate_builtin` → rate limit → execute with retry →
/// process success → truncate → save output → return.
pub trait StandardTool: Send + Sync + 'static {
    /// The deserialized arguments type.
    type Args: DeserializeOwned + Send + CommonArgs;

    /// Tool name (used for routing and logging).
    const NAME: &'static str;
    /// Tool description shown to MCP clients.
    const DESCRIPTION: &'static str;
    /// JSON schema string for the tool's input.
    const SCHEMA: &'static str;

    /// Optional OS restriction. `None` = no OS restriction.
    /// `Some(OsType::Linux)` = reject Windows hosts.
    /// `Some(OsType::Windows)` = reject non-Windows hosts.
    ///
    /// It also names the shell the builder quotes for ([`builder_shell`]):
    /// whatever the OS, a host whose effective shell differs is refused.
    const OS_GUARD: Option<OsType> = None;

    /// The builder sends the caller's command as it is, with no quoting and
    /// no shell syntax of its own (`ssh_fleet_diff`, `ssh_canary_exec`
    /// without a health check), so step 3b has nothing to protect and lets it
    /// run in any shell. A builder that wraps the command in POSIX text must
    /// refuse other shells itself.
    const RAW_COMMAND: bool = false;

    /// Expected output format. Controls which data-reduction params are
    /// advertised in the schema and which reduction pipeline runs at runtime.
    const OUTPUT_KIND: crate::domain::output_kind::OutputKind =
        crate::domain::output_kind::OutputKind::RawText;

    /// Whether a non-zero exit code from the remote command means this tool
    /// call **failed**.
    ///
    /// `true` (the default) is the honest reading for almost every tool here:
    /// `systemctl status` on a missing unit, `id` on a missing user, `kubectl
    /// get` on a missing resource — the command reports failure and the tool
    /// has nothing to return. Until this const existed the pipeline only
    /// `warn!`ed on a non-zero exit and still built a plain
    /// `ToolCallResult::text`, whose `is_error` is `None`: the failure was
    /// written into the response *text* as `[exit:N]` and nowhere a caller
    /// could test it, so `bridge-mcp tool … && next` ran `next` after a
    /// failure.
    ///
    /// Set it to `false` for the handful of tools whose command answers **by**
    /// its exit status, where a non-zero exit is a normal result and not an
    /// error: a search that found nothing, a comparison that found a
    /// difference, a probe whose verdict *is* the code. Opting out means the
    /// tool call is reported as a success, and the exit code stays visible in
    /// the text (`format_for_llm`'s `[exit:N]`) and in the audit event.
    ///
    /// That paragraph is true and incomplete, and its incompleteness is what
    /// produced 44 false candidates when every tool on this pipeline was read
    /// against it — 399 tools, 67 groups — of which none survived. Three
    /// things it leaves out:
    ///
    /// 1. **Two different situations produce a non-zero exit, and only one of
    ///    them is grounds for opting out.** "The code *is* the verdict"
    ///    (`grep` with no match: exit 1 and nothing on stdout) against
    ///    "**partial** answer": the command printed its answer *and*
    ///    signalled that a piece was missing. `du -sh readable unreadable/`
    ///    is the measured example — exit **1**, both sizes on stdout, a
    ///    `Permission denied` on stderr. The second is not grounds: there the
    ///    code says "something was missing", not "here is my answer", and
    ///    opting out is how a truncated answer comes to pass for a whole one.
    /// 2. **A code with more than one non-zero value invalidates the opt-out
    ///    even inside the first family.** The test is not "is the code I had
    ///    in mind an answer" but "is **every** non-zero code this command can
    ///    produce an answer". `ping` is the case that proves it: 1 is "no
    ///    reply", which is the verdict, and 2 is an unresolvable name, a
    ///    socket error or a permission failure, which is a real failure. One
    ///    boolean cannot separate them, and measured (iputils 20250605) the
    ///    separation runs the wrong way — exit 1 still prints its statistics
    ///    block, exit 2 prints **nothing** on stdout. So opting out would
    ///    turn into successful calls precisely the failures that return no
    ///    output at all. That is why `ssh_net_ping` and `ssh_latency_test`
    ///    are not in the set. `ssh_net_ping` always builds a bare `ping -c …`;
    ///    `ssh_latency_test` builds `ping -c …` by default but
    ///    `mtr --report -c …` under `method=mtr`, so it too depends on an
    ///    argument the const cannot see (the `ssh_helm_diff` case). `mtr`'s
    ///    codes are not `ping`'s three values, which adds positions the
    ///    boolean cannot separate rather than removing any.
    /// 3. **Windows tools are excluded by construction, not case by case.** A
    ///    PowerShell cmdlet has no exit code of its own, so the number step 19
    ///    tests is not a command's code: `src/psrp/mod.rs` maps `PipelineState`
    ///    to 0 `Completed` / 2 `Stopped` / 1 for everything else, which leaves
    ///    a non-terminating cmdlet error sitting at 0, and `src/winrm/mod.rs`
    ///    does `u32::try_from(output.exit_code).unwrap_or(1)` over a value
    ///    `winrm-rs` reports as `-1` when the server sends no `ExitCode`, so
    ///    "no `ExitCode`" arrives as 1 — a tool failure. Either way the number
    ///    is a wrapper's summary of a pipeline state, and a summary that
    ///    conflates a DNS failure, a WMI access-denied and an unreachable RPC
    ///    endpoint cannot be a verdict about a command.
    ///
    /// A limit that belongs to step 19 rather than to this const: it only ever
    /// calls [`crate::ports::protocol::ToolCallResult::with_remote_exit_code`]
    /// and never `with_remote_exit_code_only`, so a tool on this pipeline can
    /// reach two of the three states that field documents. Opting out is
    /// therefore the only way such a tool can report a code without also
    /// calling it a failure. Widening that is plan task **T29**; it is not
    /// done here because it touches all 399 tools at once.
    const NONZERO_EXIT_IS_ERROR: bool = true;

    /// Whether this tool accepts the pipeline's `sudo` / `sudo_user` params.
    ///
    /// `true` (the default) is right for every tool whose command is a POSIX
    /// one: elevation is what makes the specialised tools usable at all on a
    /// host where the interesting state is root-owned, which is why
    /// `PrivilegeArgs` was lifted into this pipeline in the first place (see
    /// [`crate::domain::privilege`]).
    ///
    /// Set it to `false` for a tool whose far end is not a POSIX shell, so
    /// there is no `sudo` there to run. That is not merely a no-op: elevation
    /// happens at step 5b, BEFORE the blacklist at step 6, and it wraps the
    /// built command in `sudo -n bash -c '…'` (or `sudo -S -p '' bash -c
    /// 'exec 0</dev/null; …'` when the host has a `sudo_password` and the
    /// transport is SSH) — so on a tool that splices
    /// caller text into its command, `sudo: true` turns that text into a root
    /// shell. Refusing the param is what keeps the elevation path from being
    /// an escalation path for such a tool.
    ///
    /// Opting out does both halves: the param is not advertised
    /// ([`ToolHandler::supports_elevation`]), and a request that sends it
    /// anyway is refused rather than silently stripped — a caller who asked
    /// for root and got an unelevated run would read the result as the
    /// elevated one.
    const ALLOWS_ELEVATION: bool = true;

    /// Optional JSON Schema (2020-12) string describing this tool's
    /// `structuredContent` return value. `None` (default) = no contract.
    ///
    /// When `Some`, [`StandardToolHandler::output_schema`] parses and
    /// advertises it in `tools/list` under `outputSchema`.
    const OUTPUT_SCHEMA: Option<&'static str> = None;

    /// Build the shell command from parsed arguments.
    ///
    /// This is the only method that MUST be implemented per tool.
    /// Return `Ok(command_string)` for the command to execute via SSH.
    ///
    /// **No builder may read fd 0.** The SSH channel's stdin is reserved for
    /// the sudo password (`exec_with_stdin`), which bypasses command
    /// validation by construction. Today `detach_stdin` redirects the elevated
    /// child's stdin from `/dev/null`, but that is a safety net, not a licence:
    /// a command that reads stdin must not be built here.
    fn build_command(args: &Self::Args, host_config: &HostConfig) -> Result<String>;

    /// Optional extra validation before command execution.
    ///
    /// Override this to add domain-specific input validation
    /// (e.g., `validate_service_name`, `validate_port`).
    /// Default: no-op (always succeeds).
    fn validate(_args: &Self::Args, _host_config: &HostConfig) -> Result<()> {
        Ok(())
    }

    /// Paths to validate against workspace root scope.
    ///
    /// Override for file-operation tools to enforce path scoping.
    /// Default: empty (no scoping).
    fn scoped_paths(_args: &Self::Args) -> Vec<&str> {
        Vec::new()
    }

    /// Optional post-processing to enrich the result with App content.
    ///
    /// Override this to add dashboard, table, or chart components
    /// to the tool result. The default is a no-op (returns result as-is).
    /// `output` is the raw (unsanitized) command output text.
    /// `dr` contains data-reduction params (e.g. `columns` for column filtering).
    fn post_process(
        result: ToolCallResult,
        _args: &Self::Args,
        _output: &str,
        _dr: &crate::domain::data_reduction::DataReductionArgs,
    ) -> ToolCallResult {
        result
    }

    /// Produce machine-readable `structuredContent` from the raw command
    /// output, INDEPENDENT of any MCP App component (GAP #2 decoupling).
    ///
    /// `output` is the raw (unsanitized) command stdout; `dr` carries the
    /// data-reduction params so the structured rows can be reduced to match
    /// the text view. Return `None` (default) to emit no structured content.
    ///
    /// The returned `Value` SHOULD conform to the tool's
    /// [`Self::OUTPUT_SCHEMA`] and MUST be a JSON object (MCP requires
    /// `structuredContent` to be an object, not a bare array).
    fn structured(
        _args: &Self::Args,
        _output: &str,
        _dr: &crate::domain::data_reduction::DataReductionArgs,
    ) -> Option<Value> {
        None
    }

    /// Async hook invoked AFTER args parsing/validation but BEFORE the
    /// command is built or executed. Receives the full [`ToolContext`]
    /// so handlers can inspect `ctx.roots`,
    /// emit log notifications, etc.
    ///
    /// Returning `Ok(Some(result))` short-circuits the pipeline — the
    /// returned `ToolCallResult` is sent straight to the client without
    /// running `build_command` / `exec` / `post_process`. Use this when
    /// the user declines an elicitation prompt or when an early policy
    /// check needs to abort with a custom message.
    ///
    /// Returning `Ok(None)` continues the pipeline normally. The
    /// default implementation is a no-op for that reason.
    ///
    /// # Errors
    ///
    /// Propagate `BridgeError::*` for transport-level failures (the
    /// elicitation channel closed, the LLM call timed out). Do NOT use
    /// errors for "user declined" — return `Ok(Some(error_result))`
    /// so the response is structured.
    fn pre_execute(
        _args: &Self::Args,
        _ctx: &ToolContext,
    ) -> impl std::future::Future<Output = Result<Option<ToolCallResult>>> + Send {
        async { Ok(None) }
    }

    /// Async hook invoked AFTER `post_process` produced its result and
    /// BEFORE the response is shipped to the client. Receives the raw
    /// (pre-truncation) output and the full [`ToolContext`].
    ///
    /// Designed for tools that opt into LLM-side analysis via
    /// `ctx.request_summary(...)` (e.g. `ssh_diagnose summarize=true`). The
    /// handler should always return the raw data alongside any summary
    /// — never replace the source content with the LLM output, since
    /// downstream automation must be able to verify the bridge's own
    /// findings.
    ///
    /// Returning the input result unchanged is the safe default, hence
    /// the no-op default impl.
    ///
    /// # Errors
    ///
    /// Propagate `BridgeError::*` for transport-level failures.
    fn enrich(
        result: ToolCallResult,
        _args: &Self::Args,
        _output: &str,
        _ctx: &ToolContext,
    ) -> impl std::future::Future<Output = Result<ToolCallResult>> + Send {
        async move { Ok(result) }
    }
}

/// Validate a caller-supplied shell fragment against the **full** security
/// policy (whitelist *and* blacklist), and audit the denial.
///
/// Step 6 of the pipeline below only applies `validate_builtin` — blacklist
/// only — because it assumes the command came from a trusted domain builder.
/// A handler that splices a raw command straight out of the request into that
/// string is `ssh_exec` in disguise, and must call this from `pre_execute` so
/// it is subject to the same whitelist `ssh_exec` is subject to.
///
/// **One documented exception: `ssh_net_equip_config`.** It splices raw
/// request text and deliberately does not call this, because the whitelist
/// judges POSIX command lines and that tool's legitimate payload is a
/// multi-line Cisco or Juniper config body — whitelisting it would refuse
/// every real call, while one permissive operator pattern would re-open the
/// hole. It is bound to hosts tagged `NETWORK_EQUIPMENT_TAG` instead, which is
/// a control that can actually be aimed at that input. Read
/// `NetEquipConfigTool::validate` before adding the call here; a test in that
/// module fails if you do.
///
/// `tool` is the caller's own name (its `StandardTool::NAME`) — see
/// `ExecuteCommandUseCase::log_denied` for why it is mandatory.
///
/// # Errors
///
/// Returns [`BridgeError::CommandDenied`] when the security policy rejects the
/// fragment.
pub fn validate_free_form_command(
    ctx: &ToolContext,
    tool: &str,
    host: &str,
    command: &str,
) -> Result<()> {
    if let Err(e) = ctx.execute_use_case.validate(command) {
        let reason = match &e {
            BridgeError::CommandDenied { reason } => reason.clone(),
            _ => e.to_string(),
        };
        ctx.execute_use_case
            .log_denied(tool, host, command, &reason);
        return Err(e);
    }
    Ok(())
}

/// Generic handler that wraps a [`StandardTool`] and implements [`ToolHandler`].
///
/// The execution pipeline is implemented once here and reused for every
/// `StandardTool` implementation via monomorphization. Its stages are the
/// `// Step N` comments in [`Self::execute`]; no count is repeated here,
/// because the one that used to be said 16 and the steps ran 0 to 19.
pub struct StandardToolHandler<T: StandardTool>(PhantomData<T>);

impl<T: StandardTool> Default for StandardToolHandler<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: StandardTool> StandardToolHandler<T> {
    /// Create a new handler instance.
    #[must_use]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

#[async_trait]
impl<T: StandardTool> ToolHandler for StandardToolHandler<T> {
    fn name(&self) -> &'static str {
        T::NAME
    }

    fn description(&self) -> &'static str {
        T::DESCRIPTION
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: T::NAME,
            description: T::DESCRIPTION,
            input_schema: T::SCHEMA,
        }
    }

    fn output_kind(&self) -> crate::domain::output_kind::OutputKind {
        T::OUTPUT_KIND
    }

    fn output_schema(&self) -> Option<Value> {
        T::OUTPUT_SCHEMA.and_then(|s| serde_json::from_str(s).ok())
    }

    /// Every standard tool bar the Windows-only ones: elevation is applied by
    /// the shared pipeline, so it works without the handler knowing about it.
    ///
    /// [`StandardTool::ALLOWS_ELEVATION`] is the other way out, for a tool
    /// whose far end is not a POSIX shell at all. Advertising the param and
    /// then refusing it at step 5b would make the schema lie, and on the CLI
    /// that lie is load-bearing: `bridge-mcp tool` rejects any key the
    /// enriched schema does not declare, so leaving it out is what makes
    /// `sudo=true` fail at parse time there instead of mid-pipeline.
    fn supports_elevation(&self) -> bool {
        T::ALLOWS_ELEVATION && !matches!(T::OS_GUARD, Some(OsType::Windows))
    }

    #[allow(clippy::too_many_lines)]
    #[tracing::instrument(
        name = "mcp.tool.execute",
        skip(self, args, ctx),
        fields(
            tool = T::NAME,
            host = tracing::field::Empty,
            exit_code = tracing::field::Empty,
            bytes_out = tracing::field::Empty,
            duration_ms = tracing::field::Empty,
        )
    )]
    async fn execute(&self, args: Option<Value>, ctx: &ToolContext) -> Result<ToolCallResult> {
        // RAII guard records `duration_ms` on the span regardless of exit path.
        let _timer = crate::telemetry::SpanDurationGuard::start();

        // Step 0: Extract universal data reduction params before tool-specific parsing
        let Some(mut v) = args else {
            return Err(BridgeError::McpMissingParam {
                param: "arguments".to_string(),
            });
        };
        // Step 0b (folded in): a reduction param the tool's `OutputKind`
        // cannot use is an error, not a no-op. `extract` removes these keys
        // (`limit` only when it is an integer), so `deny_unknown_fields` on
        // `T::Args` never sees what it took and a `RawText` tool swallowed `limit=3` without a word.
        let dr = crate::domain::data_reduction::DataReductionArgs::extract_for(
            &mut v,
            T::NAME,
            T::OUTPUT_KIND,
        )?;
        // Same lift as the reduction params: taken off the raw object before
        // `T::Args` sees it, so elevation costs nothing per handler.
        let privilege = crate::domain::privilege::PrivilegeArgs::extract(&mut v)?;

        // Step 1: Parse args
        let args: T::Args = serde_json::from_value(v)
            .map_err(|e| BridgeError::McpInvalidRequest(args_error(&e)))?;

        // Step 2: Host config lookup
        let host = args.host().to_string();
        tracing::Span::current().record("host", host.as_str());
        let host_config = ctx
            .config
            .hosts
            .get(&host)
            .ok_or_else(|| BridgeError::UnknownHost { host: host.clone() })?;

        // Step 3: OS guard
        if let Some(required_os) = T::OS_GUARD {
            match required_os {
                OsType::Windows => {
                    if host_config.os_type != OsType::Windows {
                        return Ok(ToolCallResult::error(format!(
                            "Tool '{}' is only available on Windows hosts. \
                             Use Linux-specific tools instead.",
                            T::NAME
                        )));
                    }
                }
                OsType::Linux => {
                    if host_config.os_type == OsType::Windows {
                        return Ok(ToolCallResult::error(format!(
                            "Tool '{}' is not available on Windows hosts. \
                             Use Windows-specific tools instead.",
                            T::NAME
                        )));
                    }
                }
            }
        }

        // Step 3b: shell guard. The builder quotes every argument for the
        // shell of its OS family (`builder_shell`); on a host whose commands
        // run in another shell that quoting does not hold, and a tool
        // argument becomes a command (`shell_mismatch` has the cases).
        // Audited like step 4, with no command yet to name: it is the only
        // trace a call that would once have injected leaves now.
        if let Some(refusal) = (!T::RAW_COMMAND)
            .then(|| {
                crate::mcp::tool_handlers::utils::shell_mismatch(
                    T::NAME,
                    builder_shell(T::OS_GUARD),
                    host_config,
                )
            })
            .flatten()
        {
            ctx.execute_use_case
                .log_denied(T::NAME, &host, "", &refusal);
            return Ok(ToolCallResult::error(refusal));
        }

        // Step 4: Domain validation (optional), and its denial is audited.
        //
        // This hook is where the specialised tools enforce what the whitelist
        // would otherwise enforce for them: `validate_builtin` at step 6
        // deliberately skips the whitelist *on the assumption that they
        // validate their own inputs* — see `validate_identifier` in
        // `domain::use_cases::network_equipment`, which says so in as many
        // words. Until this call was wrapped, a rejection here left no trace,
        // while the blacklist denial at step 6 was recorded. So refusals like
        // `validate_service_name("x; rm -rf /")` were invisible, and that is
        // what this closes.
        //
        // Two things this event does NOT mean, both measured rather than
        // assumed, because an earlier version of this comment asserted the
        // opposite and was wrong:
        //
        // - **Not every rejection here is `CommandDenied`.** The overwhelming
        //   majority of the validators reachable from the 90 `validate` bodies
        //   return it, but `validate_vm_name` and `validate_snapshot_name` in
        //   `domain::use_cases::hyperv` return `McpInvalidRequest`, and they
        //   are reached from the five `ssh_hyperv_*` handlers. That is what
        //   the fallback arm below exists for — it stringifies any other
        //   variant rather than dropping the reason.
        // - **Not every rejection here is an attack.** The variant does not
        //   settle the semantics: `validate_port`, `validate_duration`,
        //   `validate_dimensions`, `validate_count`, `validate_bench_type`,
        //   `validate_provider` and `validate_tag_action` all spell a
        //   typo-class rejection `CommandDenied` ("Invalid port number: '99999'"),
        //   and hyperv's shape checks (`is_empty`, `len() > 200`) are not
        //   injection attempts either. A `command_denied` event from THIS site
        //   therefore means "the tool refused this input", not "an attack was
        //   refused" — read `reason` before alerting on it.
        //
        // Auditing it anyway is the right trade: the alternative is that the
        // injection refusals in the same set stay invisible. It only ever
        // fires on a REFUSED call, so it adds no audit volume to normal
        // operation; a refused call is what an audit log is for.
        //
        // The command position is empty on purpose. No command has been built
        // yet — step 5 is below — and a synthetic one would be a fabrication
        // that a reader or a log parser could mistake for something that was
        // going to run. The offending input is not lost where it matters: most
        // of these validators interpolate it into their `reason` ("Invalid
        // service name 'x; rm -rf /'"), which is where the forensics belong
        // when the denial is about an argument rather than about a command.
        if let Err(e) = T::validate(&args, host_config) {
            let reason = match &e {
                BridgeError::CommandDenied { reason } => reason.clone(),
                _ => e.to_string(),
            };
            ctx.execute_use_case.log_denied(T::NAME, &host, "", &reason);
            return Err(e);
        }

        // Step 4b: Root scope validation for file-operation tools
        for path in T::scoped_paths(&args) {
            ctx.validate_root_scope(path)?;
        }

        // Step 4c: Optional async pre-execute hook with `ToolContext`
        // access. Used by destructive tools
        // and short-circuit the pipeline when the user declines.
        if let Some(early) = T::pre_execute(&args, ctx).await? {
            return Ok(early);
        }

        // Step 5: Build command. Several builders refuse an argument
        // themselves (a path, a `kubeconfig`, a dashed command); that refusal
        // is audited like one from `validate`, whatever its error variant.
        let command = match T::build_command(&args, host_config) {
            Ok(command) => command,
            Err(e) => {
                let reason = match &e {
                    BridgeError::CommandDenied { reason } => reason.clone(),
                    _ => e.to_string(),
                };
                ctx.execute_use_case.log_denied(T::NAME, &host, "", &reason);
                return Err(e);
            }
        };

        // Step 5b: Elevate, if asked. Before step 6 on purpose: the blacklist
        // must see the command that will actually run, not the unelevated one
        // it was built from. Windows has no `sudo`, and the OS guard above has
        // already established which kind of host this is.
        //
        // A tool that opted out of elevation entirely is refused first, and
        // with an `Err` rather than the `ToolCallResult::error` the Windows arm
        // below returns: the Windows arm states a capability of the host ("this
        // OS has no sudo"), whereas this one is a policy denial of the same
        // class as the blacklist at step 6 — the tool forbids the param because
        // honouring it would elevate caller-supplied text — and that class
        // travels as `CommandDenied` everywhere else in this pipeline.
        //
        // Audited like every other denial here. Unlike step 4 this one has a
        // command to name — the built, not-yet-elevated one — and naming it is
        // what makes the trail readable: the event records what would have
        // been wrapped in a root shell, which is the whole point of refusing.
        if !T::ALLOWS_ELEVATION && privilege.is_elevated() {
            let reason = format!(
                "Tool '{}' does not accept 'sudo' or 'sudo_user'. Elevation wraps the \
                 whole built command in a root shell and is applied before the command \
                 blacklist, and this tool's command is not one that may be run that \
                 way. Drop the parameter; there is no host on which it works for this \
                 tool.",
                T::NAME
            );
            ctx.execute_use_case
                .log_denied(T::NAME, &host, &command, &reason);
            return Err(BridgeError::CommandDenied { reason });
        }
        //
        // The host's `sudo_password`, if any, travels as `stdin` — the bytes
        // `sudo -S` reads on the SSH channel — and never in the command line,
        // where the remote `ps` would show it. It is borrowed at step 11, not
        // moved: the retry closure may run more than once.
        let (command, stdin) = if host_config.os_type == OsType::Windows {
            if privilege.is_elevated() {
                return Ok(ToolCallResult::error(format!(
                    "'sudo' is not supported on Windows host '{host}'."
                )));
            }
            (command, None)
        } else if host_config.effective_shell() != ShellType::Posix {
            // `sudo` wraps the command in POSIX text (`sudo -n bash -c '…'`).
            // A Linux host can still read commands with another shell (a
            // `shell:` override, WinRM or PSRP left at `os_type: linux`), and
            // a `RAW_COMMAND` tool reaches this point there: that shell would
            // read the POSIX quoting differently, past the whitelist that
            // judged the unwrapped command. Refused like `ssh_exec` does.
            if privilege.is_elevated() {
                let reason = format!(
                    "'sudo' requires a POSIX shell; host '{host}' uses '{}'.",
                    format!("{:?}", host_config.effective_shell()).to_lowercase()
                );
                ctx.execute_use_case
                    .log_denied(T::NAME, &host, &command, &reason);
                return Ok(ToolCallResult::error(reason));
            }
            (command, None)
        } else {
            // Only asked when elevation is: the helper warns on a non-SSH host,
            // and that must not fire on every call of every tool.
            let password = if privilege.is_elevated() {
                host_config.sudo_password_for_exec(&host)
            } else {
                None
            };
            let elevated =
                crate::domain::privilege::elevate_with_password(&command, &privilege, password);
            (elevated.command, elevated.stdin)
        };

        // Step 6: Validate against security policy
        if let Err(e) = ctx.execute_use_case.validate_builtin(&command) {
            let reason = match &e {
                BridgeError::CommandDenied { reason } => reason.clone(),
                _ => e.to_string(),
            };
            ctx.execute_use_case
                .log_denied(T::NAME, &host, &command, &reason);
            return Err(e);
        }

        // Step 7: Rate limit
        if ctx.rate_limiter.check(&host).is_err() {
            return Ok(ToolCallResult::error(format!(
                "Rate limit exceeded for host '{host}'. Please wait before sending more requests.",
            )));
        }

        // Step 8: Log intent
        info!(host = %host, tool = T::NAME, "Executing tool");

        // Step 9: Timeout override
        let mut limits = ctx.config.limits.clone();
        if let Some(timeout) = args.timeout_seconds() {
            limits.command_timeout_seconds = timeout;
        }

        // Step 10: Retry config + jump host
        let retry_config = limits.retry_config();
        let jump_host = host_config.proxy_jump.as_ref().and_then(|jump_name| {
            ctx.config
                .hosts
                .get(jump_name)
                .map(|jump_config| (jump_name.as_str(), jump_config))
        });

        // Step 10b: Force C locale for consistent columnar output parsing.
        // Only StandardToolHandler commands are prefixed — ssh_exec and
        // other custom handlers preserve the user's native locale.
        // Use `export ...; cmd` form so the locale applies to compound
        // commands (`if`, `for`, `{...}`); a bare `LC_ALL=C cmd` prefix
        // only works for simple commands and parses as a syntax error
        // when followed by a shell reserved word.
        //
        // POSIX shells only. `export` is not a cmd.exe or PowerShell verb, so
        // on a Windows host the prefix made every standard tool emit
        // `export : The term 'export' is not recognized` — noise plus a
        // non-zero exit over WinRM, and a hard `pipeline failed` over PSRP,
        // where an error record fails the whole pipeline. Windows output is
        // already locale-stable for the cmdlets these builders use.
        let command = match host_config.effective_shell() {
            crate::config::ShellType::Posix => format!("export LC_ALL=C; {command}"),
            crate::config::ShellType::Cmd | crate::config::ShellType::PowerShell => command,
        };

        // Step 11: Execute with retry and cancellation support.
        //
        // The `tokio::select!` is *inside* the retry closure so a pending
        // retry backoff (`sleep` inside `with_retry_if`) does NOT block the
        // cancel. On each retry, a fresh `select!` races the new exec
        // against `token.cancelled()`.
        //
        // The `biased` directive guarantees the cancel branch is polled
        // first, giving the cancellation maximum reactivity.
        //
        // `is_retryable_error` returns `false` for `BridgeError::Cancelled`
        // (see `src/ssh/retry.rs`), so once the cancel branch wins the
        // outer loop bails immediately without retrying.
        //
        // russh channels inside `conn.exec()` are dropped when the future
        // is cancelled. We poison the pooled connection with
        // `mark_failed()` to prevent reuse of a potentially half-closed
        // channel on the next request.
        // Replaying a command is only safe when doing so cannot change the
        // outcome. A timeout does NOT prove the command did not run, so for a
        // non-idempotent or destructive tool the retry loop was re-issuing an
        // identical `ssh_db_restore` / `ssh_file_patch` / `ssh_helm_rollback`
        // up to `max_attempts` times — and since the destructive-confirmation
        // prompt lives in `pre_execute`, above this loop, a single human "yes"
        // authorised every one of them.
        let annotations = crate::mcp::registry::tool_annotations(T::NAME);
        let safe_to_replay = annotations.read_only_hint == Some(true)
            || (annotations.idempotent_hint == Some(true)
                && annotations.destructive_hint != Some(true));

        let cancel_token = ctx.cancel_token.clone();
        // Borrowed by the `async ||` closure below, which retry may call again.
        let stdin_bytes: Option<&[u8]> = stdin.as_ref().map(|s| s.as_bytes());
        let output = with_retry_if(
            &retry_config,
            T::NAME,
            async || {
                let mut conn = ctx
                    .connection_pool
                    .get_connection_with_jump(&host, host_config, &limits, jump_host)
                    .await?;

                let result = if let Some(token) = &cancel_token {
                    tokio::select! {
                        biased;
                        () = token.cancelled() => {
                            Err(BridgeError::Cancelled)
                        }
                        r = conn.exec_with_stdin(&command, stdin_bytes, &limits) => r,
                    }
                } else {
                    conn.exec_with_stdin(&command, stdin_bytes, &limits).await
                };

                match result {
                    Ok(output) => Ok(output),
                    Err(e) => {
                        conn.mark_failed();
                        Err(e)
                    }
                }
            },
            |e| is_retryable_error_for(e, safe_to_replay),
        )
        .await;
        // The retry loop is done with the secret: wipe it now rather than at
        // the end of `execute`, across `process_success` and the truncation
        // awaits.
        drop(stdin);

        // Step 12: Log failure
        let output = output.inspect_err(|e| {
            ctx.execute_use_case
                .log_failure(T::NAME, &host, &command, &e.to_string());
        })?;

        // Step 13: Process success (audit + history + sanitize)
        let mut response = ctx.execute_use_case.process_success(
            T::NAME,
            &host,
            &command,
            &output.into(),
            &dr.used_params(),
        );
        let raw_chars = response.stdout.len();

        // Step 14: Warn on non-zero exit
        if response.exit_code != 0 {
            warn!(
                host = %host,
                tool = T::NAME,
                exit_code = response.exit_code,
                "Tool returned non-zero exit code"
            );
        }

        // Step 14: Typed data reduction pipeline (applied before truncation)
        // Save raw output for post_process (which needs the original for App content)
        let raw_output = response.stdout.clone();
        let mut jq_was_applied = false;
        if response.exit_code == 0 && !dr.is_empty() {
            jq_was_applied = apply_reduction(&mut response.stdout, &dr, T::OUTPUT_KIND)?;
        }

        let post_reduction_chars = response.stdout.len();

        // Step 15: Truncate stdout for display
        let max_chars = args
            .max_output()
            .map_or(ctx.config.limits.max_output_chars, u64_to_usize);
        let truncated_stdout = truncate_output_with_cache(
            &response.stdout,
            max_chars,
            ctx.output_cache.as_deref(),
            T::OUTPUT_KIND.truncation_tip(),
        )
        .await;

        // Step 16: Save full output to file if requested
        let mut save_info: Option<String> = None;
        if let Some(save_path) = args.save_output() {
            match crate::mcp::tool_handlers::utils::save_output_to_file(save_path, &response.output)
                .await
            {
                Ok(msg) => save_info = Some(msg),
                Err(msg) => save_info = Some(format!("save_output error: {msg}")),
            }
        }

        // Step 17: Format for LLM (raw text on success, [exit:N] on error)
        let mut output_text = response.format_for_llm(&truncated_stdout);
        if let Some(info) = save_info {
            output_text = format!("{output_text}\n{info}");
        }

        // Record pipeline stats for token consumption analytics
        if let Some(ref metrics) = ctx.metrics {
            let truncated = truncated_stdout.len() < post_reduction_chars;
            metrics.record_pipeline_stats(
                usize_to_u64(raw_chars),
                usize_to_u64(post_reduction_chars),
                truncated,
                &format!("{:?}", T::OUTPUT_KIND),
                &dr.used_params(),
            );
        }

        // Step 18: Post-process + structured content (GAP #2 decoupling).
        // Skip post_process when jq already filtered the output — post_process
        // would try to parse the raw output as columnar text, overwriting jq's work.
        let result = ToolCallResult::text(output_text);
        let mut result = if jq_was_applied {
            result
        } else {
            T::post_process(result, &args, &raw_output, &dr)
        };

        // Step 18a: Fill structured_content from structured() BEFORE enrich,
        // independent of App content (GAP #2 decoupling). Only on success.
        if result.structured_content.is_none()
            && response.exit_code == 0
            && let Some(data) = T::structured(&args, &raw_output, &dr)
        {
            result.structured_content = Some(data);
        }

        // Step 18b: Optional async enrichment hook with `ToolContext` access.
        // Used by diagnostic tools that opt into LLM-side analysis via
        // `ctx.request_summary()` (e.g. `ssh_diagnose summarize=true`).
        let mut result = T::enrich(result, &args, &raw_output, ctx).await?;

        // Record telemetry fields for this successful execution.
        let span = tracing::Span::current();
        span.record("exit_code", response.exit_code);
        span.record("bytes_out", usize_to_u64(post_reduction_chars));

        // Step 18c: Fallback — populate structured_content from App data if
        // structured() returned None (backward-compat with App-based tools).
        if result.structured_content.is_none() {
            result = auto_populate_structured_content(result);
        }

        // Step 19: A failed remote command becomes a failed tool call.
        //
        // Step 14 above only `warn!`s. Without this step the response for a
        // command that exited non-zero was an ordinary `ToolCallResult::text`
        // with `is_error: None` — the failure appeared solely as the
        // `[exit:N]` prefix `format_for_llm` writes into the text, which is
        // presentation, not something a caller can test. The CLI derived its
        // process exit code from `is_error` and so exited 0, and
        // `bridge-mcp tool … && next` kept going after a failure.
        //
        // This runs last, after `post_process` / `enrich`, because the remote
        // exit code is the authoritative statement about whether the command
        // worked; a presentation hook must not be able to talk over it. Tools
        // whose command answers *by* its exit status opt out through
        // `NONZERO_EXIT_IS_ERROR` — for them nothing here applies and the code
        // stays in the text only.
        if T::NONZERO_EXIT_IS_ERROR && response.exit_code != 0 {
            // `unwrap_or(1)` mirrors `run_exec_in_context`: no real process
            // exit code overflows `i32`, and any value that did would still
            // have to read as a failure rather than as a success.
            let code = i32::try_from(response.exit_code).unwrap_or(1);
            result = result.with_remote_exit_code(code);
        }

        Ok(result)
    }
}

/// Apply typed data reduction based on [`crate::domain::output_kind::OutputKind`].
///
/// Returns `true` if a jq filter was applied (so `post_process` should be skipped).
///
/// Apply server-side data reduction to a tool's stdout based on its `OutputKind`.
///
/// This is the public entry point used both by `StandardToolHandler` (step 14
/// of the standard pipeline) and by custom (non-`StandardTool`) handlers that
/// want to opt into the same reduction semantics.
///
/// Strategy:
/// - `Json` → apply `jq_filter` if present (`limit` then caps its result
///   lines), fall back to `limit` on top-level arrays
/// - `Tabular` → apply `columns`/`limit` filter (parse columnar → select → TSV)
/// - `Yaml` → apply `yq_filter` if present (`limit` then caps its result
///   lines), fall back to `limit` on document counts / a single document's
///   top-level item list
/// - `Auto` → try `jq_filter` then `yq_filter`; without either, sniff the
///   output (JSON braces/brackets, then a YAML document marker or top-level
///   key, then a bare list of tokens) and apply the matching `limit`
///   fallback, else `columns`/`limit` tabular reduction
/// - `RawText` → no-op
///
/// Returns `true` if `jq_filter` or `yq_filter` was applied (used by the
/// caller to skip post-processing steps that would duplicate filtering).
#[allow(clippy::unnecessary_wraps)]
pub fn apply_reduction(
    stdout: &mut String,
    dr: &crate::domain::data_reduction::DataReductionArgs,
    kind: crate::domain::output_kind::OutputKind,
) -> Result<bool> {
    use crate::domain::output_kind::OutputKind;

    let mut jq_applied = false;

    match kind {
        OutputKind::Json => {
            jq_applied = try_apply_jq(stdout, dr)?;
            if !jq_applied {
                try_apply_json_limit(stdout, dr);
            }
        }
        OutputKind::Tabular => {
            try_apply_tabular_reduction(stdout, dr);
        }
        OutputKind::Yaml => {
            jq_applied = try_apply_yq(stdout, dr)?;
            if !jq_applied {
                try_apply_yaml_limit(stdout, dr);
            }
        }
        OutputKind::Auto => {
            jq_applied = try_apply_jq(stdout, dr)?;
            if !jq_applied {
                jq_applied = try_apply_yq(stdout, dr)?;
            }
            if !jq_applied {
                let head = stdout.trim_start();
                if head.starts_with('{') || head.starts_with('[') {
                    try_apply_json_limit(stdout, dr);
                } else if looks_like_yaml_document(stdout) {
                    // `columns` has no meaning on a document; `limit` keeps
                    // documents or list items. Never the table parser: it
                    // reads `apiVersion: v1` as a two-column header.
                    try_apply_yaml_limit(stdout, dr);
                } else if looks_like_bare_list(stdout) {
                    // One token per line (`-o name`): `limit` caps lines,
                    // `columns` has nothing to select. Never the table
                    // parser, which upper-cases the first line as a header.
                    cap_filter_results(stdout, dr.limit);
                } else {
                    try_apply_tabular_reduction(stdout, dr);
                }
            }
        }
        OutputKind::RawText => {}
    }

    Ok(jq_applied)
}

/// [`apply_reduction`] plus the pipeline-stats hook the `StandardTool` path
/// already records, so `bridge_mcp_reduction_*` metrics count every tool.
/// `truncated` is reported as `false`: this hook measures only the reduction
/// step, not whatever truncation a caller applies afterward.
///
/// # Errors
///
/// Everything [`apply_reduction`] returns.
pub fn apply_reduction_recorded(
    ctx: &ToolContext,
    stdout: &mut String,
    dr: &crate::domain::data_reduction::DataReductionArgs,
    kind: crate::domain::output_kind::OutputKind,
) -> Result<bool> {
    let before = stdout.len();
    let applied = apply_reduction(stdout, dr, kind)?;
    if let Some(metrics) = &ctx.metrics {
        metrics.record_pipeline_stats(
            usize_to_u64(before),
            usize_to_u64(stdout.len()),
            false,
            &format!("{kind:?}"),
            &dr.used_params(),
        );
    }
    Ok(applied)
}

/// `limit` after a jq/yq filter: keep the first `limit` result lines. In
/// JSON output each result is exactly one line (a compact JSON value), so a
/// line cap is a result cap. In TSV mode each result is normally one row,
/// but a cell holding a literal newline splits into extra lines, so the cap
/// can cut a multi-line result short instead of dropping it whole. Without a
/// filter, `limit` is handled by `try_apply_json_limit`, `try_apply_yaml_limit`
/// and the tabular path instead.
///
/// Also the line cap for a bare list (`kubectl get -o name`) on the Auto arm.
fn cap_filter_results(stdout: &mut String, limit: Option<u64>) {
    let Some(limit) = limit else { return };
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    if stdout.lines().count() <= limit {
        return;
    }
    let kept: Vec<&str> = stdout.lines().take(limit).collect();
    *stdout = kept.join("\n");
}

/// Try to apply a `yq_filter` to stdout. Returns `true` if applied.
///
/// Parses the YAML stdout to a generic value tree, then runs the jaq engine
/// (with optional TSV serialization).
#[allow(clippy::unnecessary_wraps)]
fn try_apply_yq(
    stdout: &mut String,
    dr: &crate::domain::data_reduction::DataReductionArgs,
) -> Result<bool> {
    let _ = &(&stdout, &dr);

    #[cfg(feature = "jq")]
    if let Some(ref filter) = dr.yq_filter {
        let before = stdout.len();
        *stdout = if dr.wants_tsv() {
            crate::domain::yq_filter::apply_yq_filter_tsv(stdout, filter)?
        } else {
            crate::domain::yq_filter::apply_yq_filter(stdout, filter)?
        };
        cap_filter_results(stdout, dr.limit);
        tracing::debug!(
            before_chars = before,
            after_chars = stdout.len(),
            filter = filter.as_str(),
            tsv = dr.wants_tsv(),
            "yq_filter applied"
        );
        return Ok(true);
    }

    Ok(false)
}

/// Try to apply a `jq_filter` to stdout. Returns `true` if applied.
///
/// When `output_format="tsv"` is set, results are emitted as tab-separated
/// values instead of JSON for maximum token efficiency.
#[allow(clippy::unnecessary_wraps)]
fn try_apply_jq(
    stdout: &mut String,
    dr: &crate::domain::data_reduction::DataReductionArgs,
) -> Result<bool> {
    let _ = &(&stdout, &dr);

    #[cfg(feature = "jq")]
    if let Some(ref filter) = dr.jq_filter {
        let before = stdout.len();
        *stdout = if dr.wants_tsv() {
            crate::domain::jq_filter::apply_jq_filter_tsv(stdout, filter)?
        } else {
            crate::domain::jq_filter::apply_jq_filter(stdout, filter)?
        };
        cap_filter_results(stdout, dr.limit);
        tracing::debug!(
            before_chars = before,
            after_chars = stdout.len(),
            filter = filter.as_str(),
            tsv = dr.wants_tsv(),
            "jq_filter applied"
        );
        return Ok(true);
    }

    Ok(false)
}

/// Try to apply tabular reduction (`columns` + `limit`) to stdout.
fn try_apply_tabular_reduction(
    stdout: &mut String,
    dr: &crate::domain::data_reduction::DataReductionArgs,
) {
    if dr.columns.is_none() && dr.limit.is_none() {
        return;
    }
    if let Some(mut table) = crate::mcp::tool_handlers::utils::parse_columnar_output(stdout) {
        if let Some(ref cols) = dr.columns {
            table = table.select_columns(cols);
        }
        if let Some(limit) = dr.limit {
            table.limit_rows(usize::try_from(limit).unwrap_or(usize::MAX));
        }
        *stdout = table.to_tsv();
    }
}

/// `limit` on JSON without a filter: caps a top-level array, or the single
/// top-level array member of an object (`items` from kubectl, `results`
/// from AWX). An object with zero or several array members is left alone.
fn try_apply_json_limit(
    stdout: &mut String,
    dr: &crate::domain::data_reduction::DataReductionArgs,
) {
    let Some(limit) = dr.limit else { return };
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(stdout) else {
        return;
    };
    let changed = match &mut parsed {
        serde_json::Value::Array(arr) if arr.len() > limit => {
            arr.truncate(limit);
            true
        }
        serde_json::Value::Object(map) => {
            let array_keys: Vec<String> = map
                .iter()
                .filter(|(_, v)| v.is_array())
                .map(|(k, _)| k.clone())
                .collect();
            match array_keys.as_slice() {
                [key] => match map.get_mut(key) {
                    Some(serde_json::Value::Array(arr)) if arr.len() > limit => {
                        arr.truncate(limit);
                        true
                    }
                    _ => false,
                },
                _ => false,
            }
        }
        _ => false,
    };
    if changed && let Ok(s) = serde_json::to_string_pretty(&parsed) {
        *stdout = s;
    }
}

/// Is this text a bare list — one token per line, no header — rather than
/// a table? `kubectl get -o name` prints `pod/web-1` lines; the table parser
/// read the first one as a header and upper-cased it, and `limit=3` gave
/// four lines. A one-column table keeps its upper-case header (`NAME`),
/// which is the one shape this deliberately does not claim. Nor does a
/// header-underline table: `vault kv list` prints `Keys\n----\napp1\n`, and a
/// second line that is nothing but two or more `-` is that underline
/// convention, never a `-o name` value.
fn looks_like_bare_list(text: &str) -> bool {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let Some(first) = lines.first() else {
        return false;
    };
    let header_like = first
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, '_' | '-'));
    if header_like {
        return false;
    }
    if let Some(second) = lines.get(1)
        && second.len() >= 2
        && second.chars().all(|c| c == '-')
    {
        return false;
    }
    lines.iter().all(|l| !l.chars().any(char::is_whitespace))
}

/// Is this text a YAML document rather than a table? The first line that is
/// neither blank nor a `#` comment (`helm show values`'s `# Default values
/// for nginx.`, a K3s addon manifest's `# Copyright …` header) is a document
/// marker or a top-level `key:`, where the key may contain internal spaces
/// (`helm get values`'s `USER-SUPPLIED VALUES:`). Column-aligned tables
/// (`NAME  READY  STATUS`) never match.
///
/// Called from the `Auto` arm of `apply_reduction` before falling back to
/// the table parser, so a YAML document is never misread as a table.
fn looks_like_yaml_document(text: &str) -> bool {
    let Some(first) = text.lines().find(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    }) else {
        return false;
    };
    if first.trim_end() == "---" {
        return true;
    }
    let Some((key, rest)) = first.split_once(':') else {
        return false;
    };
    !key.is_empty()
        && !key.starts_with(' ')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-' | ' '))
        && (rest.is_empty() || rest.starts_with(' '))
}

/// `limit` on YAML without a filter: the first N documents of a stream, or
/// the first N items of the single top-level block sequence of a lone
/// document (`items:` of a kubectl list). Anything else is left alone.
fn try_apply_yaml_limit(
    stdout: &mut String,
    dr: &crate::domain::data_reduction::DataReductionArgs,
) {
    let Some(limit) = dr.limit else { return };
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    if let Some(capped) =
        cap_yaml_documents(stdout, limit).or_else(|| cap_yaml_single_doc_items(stdout, limit))
    {
        *stdout = capped;
    }
}

/// Keep the first `limit` documents of a `---` stream. `None` when the text
/// holds `limit` documents or fewer (a single document included). A leading
/// blank or `#`-comment line (a `helm template` `# Source: …` header before
/// the stream's first marker) does not itself start that implicit first
/// document.
fn cap_yaml_documents(text: &str, limit: usize) -> Option<String> {
    let mut out = String::new();
    let mut documents_started = 0usize;
    for line in text.lines() {
        if line.trim_end() == "---" {
            if documents_started >= limit {
                return Some(out);
            }
            documents_started = documents_started.saturating_add(1);
        } else if documents_started == 0 {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                documents_started = 1;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    None
}

/// Keep the first `limit` items of the single top-level block sequence of a
/// document: a column-0 `key:` line followed by column-0 `- ` items, then
/// the remaining column-0 keys. Only that exact shape is recognised — an
/// indented sequence (nested under another mapping) or a bare-dash sequence
/// with no preceding `key:` line (a document that is itself a top-level
/// list) is a no-op. `None` when there is no such sequence, more than one,
/// or `limit` items or fewer.
fn cap_yaml_single_doc_items(text: &str, limit: usize) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let is_top_key_only = |l: &str| {
        l.trim_end()
            .strip_suffix(':')
            .is_some_and(|key| !key.starts_with([' ', '-', '#']) && !key.contains(' '))
    };
    let starts: Vec<usize> = lines
        .windows(2)
        .enumerate()
        .filter_map(|(i, pair)| match pair {
            [key, first] if is_top_key_only(key) && first.starts_with("- ") => Some(i),
            _ => None,
        })
        .collect();
    let [start] = starts.as_slice() else {
        return None;
    };
    let (head, rest) = lines.split_at_checked(start.saturating_add(1))?;
    let mut out: Vec<&str> = head.to_vec();
    let mut items = 0usize;
    let mut keep = false;
    for (offset, &line) in rest.iter().enumerate() {
        if line.starts_with("- ") {
            items = items.saturating_add(1);
            keep = items <= limit;
        } else if !line.starts_with(' ') && !line.trim().is_empty() {
            out.extend(rest.iter().skip(offset));
            break;
        }
        if keep {
            out.push(line);
        }
    }
    if items <= limit {
        return None;
    }
    Some(format!("{}\n", out.join("\n")))
}

/// Auto-populate `structuredContent` from `AppContent` data.
///
/// If the result contains an App component (table, dashboard, chart),
/// extract its data into `structured_content` for MCP clients that
/// support structured output (MCP 2025-06-18+).
fn auto_populate_structured_content(mut result: ToolCallResult) -> ToolCallResult {
    use crate::mcp::protocol::ToolContent;

    // Only populate if not already set
    if result.structured_content.is_some() {
        return result;
    }

    // Find the first App content and extract its data
    for content in &result.content {
        if let ToolContent::App { app } = content {
            result.structured_content = Some(app.data.clone());
            break;
        }
    }

    result
}

/// Message for an argument-parse failure. `extract` leaves a non-integer
/// `limit` in the object, and the published schema advertises `limit` as an
/// integer on tools that do not declare it, so serde's bare "unknown field
/// limit" would read as "this tool has no limit". Say what is wrong instead.
fn args_error(e: &serde_json::Error) -> String {
    let msg = e.to_string();
    if msg.starts_with("unknown field `limit`") {
        format!(
            "{msg}. `limit`, where a tool takes one as a row limit, must be an integer of at least 1."
        )
    } else {
        msg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::mock::{create_test_context, create_test_context_with_host};
    use serde::Deserialize;
    use serde_json::json;

    // ---- Mock tool for testing the generic pipeline ----

    // Mirrors every real handler's args: the 399 generated `Ssh*Args` structs
    // all carry this, and without it the fixture would be laxer than anything
    // it stands in for.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct MockArgs {
        host: String,
        timeout_seconds: Option<u64>,
        max_output: Option<u64>,
        save_output: Option<String>,
    }

    impl_common_args!(MockArgs);

    /// A mock whose `OutputKind` accepts `columns` / `limit`.
    ///
    /// `MockTool` is `RawText`, which supports no reduction param at all, so a
    /// test passing `limit` to it was exercising a combination the pipeline now
    /// (correctly) refuses.
    struct MockTabularTool;

    impl StandardTool for MockTabularTool {
        type Args = MockArgs;
        const NAME: &'static str = "mock_tabular_tool";
        const DESCRIPTION: &'static str = "A mock tool returning tabular output";
        const SCHEMA: &'static str = r#"{
            "type": "object",
            "properties": {
                "host": { "type": "string" }
            },
            "required": ["host"]
        }"#;
        const OUTPUT_KIND: crate::domain::output_kind::OutputKind =
            crate::domain::output_kind::OutputKind::Tabular;

        fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
            Ok("echo hello".to_string())
        }
    }

    struct MockTool;

    impl StandardTool for MockTool {
        type Args = MockArgs;
        const NAME: &'static str = "mock_tool";
        const DESCRIPTION: &'static str = "A mock tool for testing";
        const SCHEMA: &'static str = r#"{
            "type": "object",
            "properties": {
                "host": { "type": "string" }
            },
            "required": ["host"]
        }"#;

        fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
            Ok("echo hello".to_string())
        }
    }

    // ---- Mock tool with OS guard for testing ----

    struct MockWindowsTool;

    impl StandardTool for MockWindowsTool {
        type Args = MockArgs;
        const NAME: &'static str = "mock_windows_tool";
        const DESCRIPTION: &'static str = "A mock Windows tool";
        const SCHEMA: &'static str = r#"{
            "type": "object",
            "properties": { "host": { "type": "string" } },
            "required": ["host"]
        }"#;
        const OS_GUARD: Option<OsType> = Some(OsType::Windows);

        fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
            Ok("Get-Process".to_string())
        }
    }

    struct MockLinuxTool;

    impl StandardTool for MockLinuxTool {
        type Args = MockArgs;
        const NAME: &'static str = "mock_linux_tool";
        const DESCRIPTION: &'static str = "A mock Linux tool";
        const SCHEMA: &'static str = r#"{
            "type": "object",
            "properties": { "host": { "type": "string" } },
            "required": ["host"]
        }"#;
        const OS_GUARD: Option<OsType> = Some(OsType::Linux);

        fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
            Ok("ps aux".to_string())
        }
    }

    // ---- Mock tool with validation ----

    struct MockValidatingTool;

    impl StandardTool for MockValidatingTool {
        type Args = MockArgs;
        const NAME: &'static str = "mock_validating_tool";
        const DESCRIPTION: &'static str = "A mock tool with validation";
        const SCHEMA: &'static str = r#"{
            "type": "object",
            "properties": { "host": { "type": "string" } },
            "required": ["host"]
        }"#;

        fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
            Ok("echo validated".to_string())
        }

        fn validate(_args: &MockArgs, _host_config: &HostConfig) -> Result<()> {
            Err(BridgeError::Config("validation failed".to_string()))
        }
    }

    // ---- Pipeline tests ----

    #[tokio::test]
    async fn test_missing_arguments() {
        let handler = StandardToolHandler::<MockTool>::new();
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
        let handler = StandardToolHandler::<MockTool>::new();
        let ctx = create_test_context();
        let result = handler
            .execute(Some(json!({"host": "nonexistent"})), &ctx)
            .await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::UnknownHost { host } => assert_eq!(host, "nonexistent"),
            e => panic!("Expected UnknownHost, got: {e:?}"),
        }
    }

    #[tokio::test]
    async fn test_invalid_json_type() {
        let handler = StandardToolHandler::<MockTool>::new();
        let ctx = create_test_context();
        let result = handler.execute(Some(json!({"host": 123})), &ctx).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            BridgeError::McpInvalidRequest(_) => {}
            e => panic!("Expected McpInvalidRequest, got: {e:?}"),
        }
    }

    #[test]
    fn test_schema() {
        let handler = StandardToolHandler::<MockTool>::new();
        assert_eq!(handler.name(), "mock_tool");
        assert_eq!(handler.description(), "A mock tool for testing");
        let schema = handler.schema();
        assert_eq!(schema.name, "mock_tool");
        let schema_json: Value = serde_json::from_str(schema.input_schema).unwrap();
        let required = schema_json["required"].as_array().unwrap();
        assert!(required.contains(&json!("host")));
    }

    #[tokio::test]
    async fn test_os_guard_windows_rejects_linux_host() {
        let handler = StandardToolHandler::<MockWindowsTool>::new();
        let ctx = create_test_context_with_host(); // server1 is Linux
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(true));
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        assert!(text.contains("only available on Windows"));
    }

    #[tokio::test]
    async fn test_validation_failure() {
        let handler = StandardToolHandler::<MockValidatingTool>::new();
        let ctx = create_test_context_with_host();
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await;
        assert!(result.is_err());
    }

    /// A `T::validate` rejection is audited, for every tool on this pipeline
    /// and not just the one that prompted it.
    ///
    /// Step 4 is where 90 handlers enforce the input rules that stand in for
    /// the whitelist `validate_builtin` skips on their behalf — a rejection
    /// there is a policy denial of the same class as the blacklist at step 6,
    /// and until this was wired it was the one denial class in the pipeline
    /// that left no trace. `MockValidatingTool` refuses with
    /// `BridgeError::Config`, not `CommandDenied`, which also covers the
    /// fallback arm that stringifies any other variant rather than dropping
    /// the reason.
    ///
    /// The `command` field is empty on purpose: no command exists at step 4,
    /// and the offending input belongs in `reason`, where each validator
    /// already names it.
    #[tokio::test]
    async fn a_validate_rejection_is_audited() {
        let handler = StandardToolHandler::<MockValidatingTool>::new();
        let ctx = create_test_context_with_host();
        let _ = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .expect_err("MockValidatingTool always refuses");

        let events = ctx.audit_logger.drain_for_test();
        assert_eq!(events.len(), 1, "expected one denial event: {events:?}");
        let e = &events[0];
        assert_eq!(e.event_type, "command_denied");
        assert_eq!(e.host, "server1");
        assert_eq!(e.tool_name.as_deref(), Some(MockValidatingTool::NAME));
        assert_eq!(e.command, "", "no command is built before step 4");
        match &e.result {
            crate::security::CommandResult::Denied { reason } => assert!(
                reason.contains("validation failed"),
                "the validator's reason must survive, whatever the variant: {reason}"
            ),
            r => panic!("expected Denied, got {r:?}"),
        }
    }

    /// The negative half: a tool that passes `validate` logs no denial. Without
    /// it, a step 4 that audited unconditionally would satisfy the test above.
    #[tokio::test]
    async fn a_passing_validate_audits_no_denial() {
        let handler = StandardToolHandler::<MockLinuxTool>::new();
        let ctx = create_test_context_with_host();
        let _ = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await;

        let denials: Vec<_> = ctx
            .audit_logger
            .drain_for_test()
            .into_iter()
            .filter(|e| e.event_type == "command_denied")
            .collect();
        assert!(denials.is_empty(), "no denial expected: {denials:?}");
    }

    #[tokio::test]
    async fn test_rate_limit() {
        use crate::security::RateLimiter;
        use std::sync::Arc;

        let handler = StandardToolHandler::<MockLinuxTool>::new();
        let mut ctx = create_test_context_with_host();
        ctx.rate_limiter = Arc::new(RateLimiter::new(1));

        // Exhaust the single token
        assert!(ctx.rate_limiter.check("server1").is_ok());

        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(true));
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        assert!(text.contains("Rate limit exceeded"));
    }

    // ============== OS Guard tests ==============

    #[tokio::test]
    async fn test_os_guard_linux_rejects_windows_host() {
        use crate::config::{AuthConfig, HostConfig, HostKeyVerification, OsType};
        use std::collections::HashMap;

        let handler = StandardToolHandler::<MockLinuxTool>::new();
        let mut hosts = HashMap::new();
        hosts.insert(
            "winhost".to_string(),
            HostConfig {
                hostname: "10.0.0.1".to_string(),
                port: 22,
                user: "admin".to_string(),
                auth: AuthConfig::Agent,
                description: None,
                host_key_verification: HostKeyVerification::default(),
                proxy_jump: None,
                socks_proxy: None,
                sudo_password: None,
                tags: Vec::new(),
                os_type: OsType::Windows,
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
        let ctx = crate::ports::mock::create_test_context_with_hosts(hosts);
        // Wrap in `tokio::time::timeout` so a mutated guard that lets
        // the call slip past the OS check fails fast instead of hanging
        // on a real SSH dial to 10.0.0.1.
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            handler.execute(Some(json!({"host": "winhost"})), &ctx),
        )
        .await
        .expect("OS guard must reject without dialing the SSH host")
        .unwrap();
        assert_eq!(result.is_error, Some(true));
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        assert!(text.contains("not available on Windows"));
    }

    // ============== Shell guard tests ==============

    use crate::mcp::tool_handlers::utils::guard_test_support::{context_with_target, refusal};

    /// The refusal the pipeline returned for `T` on `target`.
    async fn refusal_from<T: StandardTool>(ctx: &ToolContext) -> String {
        refusal(
            &StandardToolHandler::<T>::new(),
            json!({"host": "target"}),
            ctx,
        )
        .await
    }

    #[test]
    fn builder_shell_follows_the_os_guard() {
        assert_eq!(builder_shell(Some(OsType::Windows)), ShellType::PowerShell);
        assert_eq!(builder_shell(Some(OsType::Linux)), ShellType::Posix);
        assert_eq!(builder_shell(None), ShellType::Posix);
    }

    /// The reported injection: an unrestricted tool (`OS_GUARD = None`, like
    /// `ssh_git_diff`) on a `WinRM` host. Its POSIX-quoted arguments would be
    /// read by `PowerShell`.
    #[cfg(feature = "winrm")]
    #[tokio::test]
    async fn shell_guard_refuses_an_unrestricted_tool_on_a_winrm_host() {
        let ctx = context_with_target("windows", r#","protocol":"winrm""#);
        let text = refusal_from::<MockTool>(&ctx).await;
        assert!(text.contains("mock_tool"), "{text}");
        assert!(text.contains("PowerShell"), "{text}");
    }

    /// `os_type` is the default `linux` here, so the OS guard lets a Linux
    /// tool through; only the shell guard stands in the way.
    #[cfg(feature = "winrm")]
    #[tokio::test]
    async fn shell_guard_refuses_a_linux_tool_on_a_winrm_host_left_at_os_type_linux() {
        let ctx = context_with_target("linux", r#","protocol":"winrm""#);
        let text = refusal_from::<MockLinuxTool>(&ctx).await;
        assert!(text.contains("PowerShell"), "{text}");
    }

    #[cfg(feature = "psrp")]
    #[tokio::test]
    async fn shell_guard_refuses_an_unrestricted_tool_on_a_psrp_host_with_shell_posix() {
        let ctx = context_with_target("linux", r#","protocol":"psrp","shell":"posix""#);
        let text = refusal_from::<MockTool>(&ctx).await;
        assert!(text.contains("PowerShell"), "{text}");
    }

    struct MockRawTool;

    impl StandardTool for MockRawTool {
        type Args = MockArgs;
        const NAME: &'static str = "mock_raw_tool";
        const DESCRIPTION: &'static str = "A raw-command tool";
        const SCHEMA: &'static str = r#"{
            "type": "object",
            "properties": { "host": { "type": "string" } },
            "required": ["host"]
        }"#;
        const RAW_COMMAND: bool = true;

        fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
            Ok("Get-Date".to_string())
        }
    }

    /// A tool that sends the caller's command as is passes step 3b on a
    /// `PowerShell` host: no quoting of its own can break there.
    #[tokio::test]
    async fn a_raw_command_tool_runs_on_a_powershell_host() {
        let mut config = (*context_with_target("linux", r#","shell":"powershell""#).config).clone();
        config.security.mode = crate::config::SecurityMode::Permissive;
        let ctx = crate::ports::mock::create_test_context_with_config_and_mock_executor(
            config,
            crate::ssh::CommandOutput {
                exit_code: 0,
                stdout: "ok".to_string(),
                stderr: String::new(),
                duration_ms: 1,
            },
        );
        let result = StandardToolHandler::<MockRawTool>::new()
            .execute(Some(json!({"host": "target"})), &ctx)
            .await
            .expect("runs");
        assert_ne!(result.is_error, Some(true), "{result:?}");
        assert_eq!(ctx.connection_pool.mock_calls()[0].0, "Get-Date");
    }

    /// `sudo` wraps the command in POSIX text, so a raw-command tool that
    /// passes step 3b on a non-POSIX host is refused elevation there, audited,
    /// and sends nothing.
    #[tokio::test]
    async fn a_raw_command_tool_is_refused_sudo_off_posix() {
        for extra in [r#","shell":"powershell""#, r#","shell":"cmd""#] {
            let mut config = (*context_with_target("linux", extra).config).clone();
            config.security.mode = crate::config::SecurityMode::Permissive;
            let ctx = crate::ports::mock::create_test_context_with_config_and_mock_executor(
                config,
                crate::ssh::CommandOutput {
                    exit_code: 0,
                    stdout: "ok".to_string(),
                    stderr: String::new(),
                    duration_ms: 1,
                },
            );
            let result = StandardToolHandler::<MockRawTool>::new()
                .execute(Some(json!({"host": "target", "sudo": true})), &ctx)
                .await
                .expect("a refusal is a tool result");
            assert_eq!(result.is_error, Some(true), "{extra}");
            assert!(ctx.connection_pool.mock_calls().is_empty(), "{extra}");
            let events = ctx.audit_logger.drain_for_test();
            assert_eq!(events.len(), 1, "{extra}: {events:?}");
            assert_eq!(events[0].event_type, "command_denied");
            match &events[0].result {
                crate::security::CommandResult::Denied { reason } => {
                    assert!(reason.contains("requires a POSIX shell"), "{reason}");
                }
                r => panic!("expected Denied, got {r:?}"),
            }
        }
    }

    /// The shell guard's refusal is a policy denial: it leaves one
    /// `command_denied` event naming the tool and the host, with no command
    /// (none is built at step 3b).
    #[tokio::test]
    async fn a_shell_mismatch_is_audited() {
        let ctx = context_with_target("linux", r#","shell":"powershell""#);
        let result = StandardToolHandler::<MockTool>::new()
            .execute(Some(json!({"host": "target"})), &ctx)
            .await
            .expect("a refusal is a tool result");
        assert_eq!(result.is_error, Some(true));

        let events = ctx.audit_logger.drain_for_test();
        assert_eq!(events.len(), 1, "expected one denial event: {events:?}");
        let e = &events[0];
        assert_eq!(e.event_type, "command_denied");
        assert_eq!(e.host, "target");
        assert_eq!(e.tool_name.as_deref(), Some(MockTool::NAME));
        assert_eq!(e.command, "", "no command is built at step 3b");
        match &e.result {
            crate::security::CommandResult::Denied { reason } => {
                assert!(reason.contains("PowerShell"), "{reason}");
            }
            r => panic!("expected Denied, got {r:?}"),
        }
    }

    /// A builder that refuses an argument itself leaves the same trace as a
    /// refusal from `validate`.
    #[tokio::test]
    async fn a_refusal_from_the_builder_is_audited() {
        struct MockRefusingBuilder;
        impl StandardTool for MockRefusingBuilder {
            type Args = MockArgs;
            const NAME: &'static str = "mock_refusing_builder";
            const DESCRIPTION: &'static str = "Mock tool whose builder refuses";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            fn build_command(_a: &MockArgs, _h: &HostConfig) -> Result<String> {
                Err(BridgeError::CommandDenied {
                    reason: "refused by the builder".to_string(),
                })
            }
        }

        let ctx = context_with_target("linux", "");
        let err = StandardToolHandler::<MockRefusingBuilder>::new()
            .execute(Some(json!({"host": "target"})), &ctx)
            .await
            .unwrap_err();
        assert!(matches!(err, BridgeError::CommandDenied { .. }), "{err:?}");
        let events = ctx.audit_logger.drain_for_test();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].event_type, "command_denied");
        assert_eq!(
            events[0].tool_name.as_deref(),
            Some("mock_refusing_builder")
        );
        match &events[0].result {
            crate::security::CommandResult::Denied { reason } => {
                assert_eq!(reason, "refused by the builder");
            }
            r => panic!("expected Denied, got {r:?}"),
        }
    }

    /// `cmd.exe` does not treat `'` as a quote, so a POSIX-quoted `&` runs a
    /// second command on a Windows SSH host.
    #[tokio::test]
    async fn shell_guard_refuses_an_unrestricted_tool_on_a_windows_ssh_host() {
        let ctx = context_with_target("windows", "");
        let text = refusal_from::<MockTool>(&ctx).await;
        assert!(text.contains("cmd.exe"), "{text}");
    }

    #[tokio::test]
    async fn shell_guard_refuses_a_windows_tool_on_a_cmd_host() {
        let ctx = context_with_target("windows", "");
        let text = refusal_from::<MockWindowsTool>(&ctx).await;
        assert!(text.contains("cmd.exe"), "{text}");
        assert!(text.contains("`shell: powershell`"), "{text}");
    }

    /// A Linux SSH host declared with a `PowerShell` default shell.
    #[tokio::test]
    async fn shell_guard_refuses_an_unrestricted_tool_on_a_powershell_ssh_host() {
        let ctx = context_with_target("linux", r#","shell":"powershell""#);
        let text = refusal_from::<MockTool>(&ctx).await;
        assert!(text.contains("PowerShell"), "{text}");
    }

    #[tokio::test]
    async fn test_os_guard_none_allows_any_os() {
        // MockTool has no OS guard — should pass host lookup for any OS
        let handler = StandardToolHandler::<MockTool>::new();
        let ctx = create_test_context_with_host(); // server1 is Linux
        // This will fail at SSH connection (step 11) but pass OS guard (step 3)
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await;
        // Should NOT be an OS guard error — it should be a connection error
        if let Ok(r) = &result {
            // If it somehow succeeds, it should not be an OS guard error
            if let Some(true) = r.is_error {
                let crate::ports::protocol::ToolContent::Text { text } = &r.content[0] else {
                    panic!("Expected text content")
                };
                assert!(!text.contains("not available on Windows"));
                assert!(!text.contains("only available on Windows"));
            }
        }
        // Err case: Connection error is expected — OS guard passed
    }

    #[tokio::test]
    async fn test_data_reduction_extraction() {
        // Verify data reduction params are stripped before arg parsing
        let handler = StandardToolHandler::<MockTabularTool>::new();
        let ctx = create_test_context_with_host();
        // Adding columns/limit should not cause parse errors
        let result = handler
            .execute(
                Some(json!({
                    "host": "server1",
                    "columns": ["NAME"],
                    "limit": 5
                })),
                &ctx,
            )
            .await;
        // Should fail at SSH connection, not at arg parsing
        assert!(result.is_err());
        if let BridgeError::McpInvalidRequest(_) = result.unwrap_err() {
            panic!("columns/limit should have been stripped before parsing");
        }
        // Other errors (connection error or similar) are expected
    }

    // ============== apply_reduction tests ==============

    #[test]
    fn test_apply_reduction_raw_text_noop() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = "hello world".to_string();
        let dr = crate::domain::data_reduction::DataReductionArgs::default();
        let jq = apply_reduction(&mut stdout, &dr, OutputKind::RawText).unwrap();
        assert!(!jq);
        assert_eq!(stdout, "hello world");
    }

    #[test]
    fn test_apply_reduction_tabular_with_columns() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = "NAME           STATUS    CPU\nnginx          running   5%\npostgres       running   12%\n".to_string();
        let mut v = json!({"columns": ["NAME", "STATUS"]});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        let jq = apply_reduction(&mut stdout, &dr, OutputKind::Tabular).unwrap();
        assert!(!jq);
        // After tabular reduction, only NAME and STATUS columns should remain
        assert!(stdout.contains("NAME"));
        assert!(stdout.contains("STATUS"));
    }

    #[test]
    fn test_apply_reduction_tabular_with_limit() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout =
            "NAME           STATUS\nrow1           ok\nrow2           ok\nrow3           ok\n"
                .to_string();
        let mut v = json!({"limit": 1});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        let jq = apply_reduction(&mut stdout, &dr, OutputKind::Tabular).unwrap();
        assert!(!jq);
        // Should keep header + 1 row
        let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 2); // header + 1 data row
    }

    #[test]
    fn test_apply_reduction_tabular_no_params_noop() {
        use crate::domain::output_kind::OutputKind;
        let original = "NAME  STATUS\nfoo   bar\n".to_string();
        let mut stdout = original.clone();
        let dr = crate::domain::data_reduction::DataReductionArgs::default();
        let jq = apply_reduction(&mut stdout, &dr, OutputKind::Tabular).unwrap();
        assert!(!jq);
        assert_eq!(stdout, original);
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_apply_reduction_json_with_jq() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = r#"{"name": "test", "value": 42}"#.to_string();
        let mut v = json!({"jq_filter": ".name"});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        let jq = apply_reduction(&mut stdout, &dr, OutputKind::Json).unwrap();
        assert!(jq);
        assert!(stdout.contains("test"));
    }

    #[test]
    fn test_apply_reduction_json_without_jq_noop() {
        use crate::domain::output_kind::OutputKind;
        let original = r#"{"name": "test"}"#.to_string();
        let mut stdout = original.clone();
        let dr = crate::domain::data_reduction::DataReductionArgs::default();
        let jq = apply_reduction(&mut stdout, &dr, OutputKind::Json).unwrap();
        assert!(!jq);
        assert_eq!(stdout, original);
    }

    #[test]
    fn test_apply_reduction_auto_falls_back_to_tabular() {
        use crate::domain::output_kind::OutputKind;
        // Non-JSON output with columns param → should fall back to tabular reduction
        let mut stdout = "NAME           STATUS\nnginx          running\n".to_string();
        let mut v = json!({"columns": ["NAME"]});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        let jq = apply_reduction(&mut stdout, &dr, OutputKind::Auto).unwrap();
        assert!(!jq); // jq not applied (not JSON)
        assert!(stdout.contains("NAME"));
    }

    // ============== try_apply_tabular_reduction tests ==============

    #[test]
    fn test_tabular_reduction_unparsable_noop() {
        // Non-columnar output should be left unchanged
        let mut stdout = "this is just a random string without columns".to_string();
        let mut v = json!({"columns": ["NAME"]});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        try_apply_tabular_reduction(&mut stdout, &dr);
        assert_eq!(stdout, "this is just a random string without columns");
    }

    #[test]
    fn test_tabular_reduction_empty_dr_noop() {
        let mut stdout = "NAME  STATUS\nfoo   bar\n".to_string();
        let original = stdout.clone();
        let dr = crate::domain::data_reduction::DataReductionArgs::default();
        try_apply_tabular_reduction(&mut stdout, &dr);
        assert_eq!(stdout, original);
    }

    // ============== try_apply_json_limit tests ==============

    #[test]
    fn test_json_limit_truncates_array() {
        let mut stdout = r#"[{"a":1},{"a":2},{"a":3},{"a":4},{"a":5}]"#.to_string();
        let mut v = json!({"limit": 2});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        try_apply_json_limit(&mut stdout, &dr);
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap();
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn test_json_limit_no_op_on_object() {
        let original = r#"{"name": "test"}"#.to_string();
        let mut stdout = original.clone();
        let mut v = json!({"limit": 1});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        try_apply_json_limit(&mut stdout, &dr);
        assert_eq!(stdout, original);
    }

    #[test]
    fn test_json_limit_no_op_when_under_limit() {
        let original = r#"[{"a":1},{"a":2}]"#.to_string();
        let mut stdout = original.clone();
        let mut v = json!({"limit": 10});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        try_apply_json_limit(&mut stdout, &dr);
        assert_eq!(stdout, original);
    }

    #[test]
    fn test_json_limit_no_op_on_non_json() {
        let original = "not json at all".to_string();
        let mut stdout = original.clone();
        let mut v = json!({"limit": 1});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        try_apply_json_limit(&mut stdout, &dr);
        assert_eq!(stdout, original);
    }

    #[test]
    fn test_json_limit_no_op_without_limit() {
        let original = r#"[{"a":1},{"a":2},{"a":3}]"#.to_string();
        let mut stdout = original.clone();
        let dr = crate::domain::data_reduction::DataReductionArgs::default();
        try_apply_json_limit(&mut stdout, &dr);
        assert_eq!(stdout, original);
    }

    #[test]
    fn test_apply_reduction_json_with_limit() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = r#"[{"a":1},{"a":2},{"a":3}]"#.to_string();
        let mut v = json!({"limit": 1});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        let jq = apply_reduction(&mut stdout, &dr, OutputKind::Json).unwrap();
        assert!(!jq);
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap();
        assert_eq!(parsed.len(), 1);
    }

    // ============== auto_populate_structured_content tests ==============

    #[test]
    fn test_auto_populate_no_app_noop() {
        let result = ToolCallResult::text("just text");
        let result = auto_populate_structured_content(result);
        assert!(result.structured_content.is_none());
    }

    #[test]
    fn test_auto_populate_already_set_noop() {
        let mut result = ToolCallResult::text("text");
        result.structured_content = Some(json!({"existing": true}));
        let result = auto_populate_structured_content(result);
        assert_eq!(result.structured_content, Some(json!({"existing": true})));
    }

    #[test]
    fn test_auto_populate_from_app_content() {
        use crate::ports::protocol::AppContent;

        let app = AppContent {
            app_type: "table".to_string(),
            title: Some("Test".to_string()),
            data: json!({"rows": [{"name": "foo"}]}),
            actions: None,
        };
        let result = ToolCallResult::text("text").with_app(app);
        assert!(result.structured_content.is_none());
        let result = auto_populate_structured_content(result);
        assert!(result.structured_content.is_some());
        assert_eq!(
            result.structured_content.unwrap(),
            json!({"rows": [{"name": "foo"}]})
        );
    }

    // ============== try_apply_jq tests ==============

    #[test]
    fn test_try_apply_jq_no_filter_noop() {
        let mut stdout = r#"{"key": "value"}"#.to_string();
        let dr = crate::domain::data_reduction::DataReductionArgs::default();
        let applied = try_apply_jq(&mut stdout, &dr).unwrap();
        assert!(!applied);
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_try_apply_jq_with_filter() {
        let mut stdout = r#"{"name": "test", "value": 42}"#.to_string();
        let mut v = json!({"jq_filter": ".name"});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        let applied = try_apply_jq(&mut stdout, &dr).unwrap();
        assert!(applied);
        assert!(stdout.contains("test"));
    }

    // ============== Full pipeline tests (steps 7-18 via mock executor) ==============

    fn mock_output(stdout: &str) -> crate::ssh::CommandOutput {
        crate::ssh::CommandOutput {
            stdout: stdout.to_string(),
            stderr: String::new(),
            exit_code: 0,
            duration_ms: 42,
        }
    }

    fn mock_output_with_exit(stdout: &str, exit_code: u32) -> crate::ssh::CommandOutput {
        crate::ssh::CommandOutput {
            stdout: stdout.to_string(),
            stderr: String::new(),
            exit_code,
            duration_ms: 42,
        }
    }

    fn server1_hosts() -> std::collections::HashMap<String, crate::config::HostConfig> {
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "server1".to_string(),
            crate::config::HostConfig {
                hostname: "192.168.1.100".to_string(),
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
            },
        );
        hosts
    }

    #[tokio::test]
    async fn test_full_pipeline_success() {
        let handler = StandardToolHandler::<MockTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("hello world"),
        );
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .unwrap();
        assert!(result.is_error.is_none() || result.is_error == Some(false));
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        assert!(text.contains("hello world"));
    }

    /// Verifies that `StandardToolHandler::execute` emits a span named
    /// `mcp.tool.execute` with the expected structured fields (`tool`,
    /// `host`, `exit_code`, `bytes_out`, `duration_ms`). This is the
    /// integration contract consumed by the `otel` feature — if it breaks,
    /// Grafana/Jaeger dashboards built on these fields stop working.
    ///
    /// Uses `flavor = "current_thread"` so the tracing subscriber installed
    /// via `set_default` stays thread-local for the whole future.
    #[tokio::test(flavor = "current_thread")]
    async fn test_execute_emits_mcp_tool_execute_span_with_fields() {
        use std::sync::{Arc, Mutex};
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::fmt::MakeWriter;
        use tracing_subscriber::fmt::format::FmtSpan;

        // Shared buffer writer so we can inspect what the subscriber emitted.
        #[derive(Clone)]
        struct SharedWriter(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if let Ok(mut inner) = self.0.lock() {
                    inner.extend_from_slice(buf);
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for SharedWriter {
            type Writer = SharedWriter;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writer = SharedWriter(buf.clone());

        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer)
            .with_ansi(false)
            .with_target(false)
            .with_span_events(FmtSpan::CLOSE)
            .with_max_level(tracing::Level::INFO)
            .finish();

        // Use `WithSubscriber` to attach the subscriber to the future rather
        // than the thread. This is robust against parallel tests installing
        // competing subscribers on other threads — `set_default` is
        // thread-local and leaks across task migrations in multi-threaded
        // runtimes, causing flaky parallel runs.
        let handler = StandardToolHandler::<MockTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("span test"),
        );

        async {
            handler
                .execute(Some(json!({"host": "server1"})), &ctx)
                .await
                .expect("handler execute should succeed");
        }
        .with_subscriber(subscriber)
        .await;

        let captured = String::from_utf8(
            buf.lock()
                .expect("buffer mutex should not be poisoned")
                .clone(),
        )
        .expect("captured output must be valid UTF-8");

        // The span name must appear — proves the instrument attribute is wired.
        assert!(
            captured.contains("mcp.tool.execute"),
            "expected 'mcp.tool.execute' span, got: {captured}"
        );
        // Tool name is set at span creation.
        assert!(
            captured.contains("tool=\"mock_tool\"") || captured.contains("tool=mock_tool"),
            "expected tool field = mock_tool, got: {captured}"
        );
        // Host is recorded after Step 2.
        assert!(
            captured.contains("host=\"server1\"") || captured.contains("host=server1"),
            "expected host field = server1, got: {captured}"
        );
        // Drop guard recorded duration on CLOSE.
        assert!(
            captured.contains("duration_ms="),
            "expected duration_ms field to be populated, got: {captured}"
        );
        // exit_code recorded on the success path.
        assert!(
            captured.contains("exit_code=0") || captured.contains("exit_code=\"0\""),
            "expected exit_code=0, got: {captured}"
        );
    }

    // ============== Cancellation (commit 6) ==============

    /// End-to-end proof that a `CancellationToken` propagated via
    /// `ToolContext.cancel_token` races ahead of a blocking `conn.exec()`
    /// inside the `with_retry_if` closure, yielding `BridgeError::Cancelled`.
    ///
    /// The mock executor sleeps 2s; we fire the cancel after 50ms and
    /// assert the handler returns in well under 2s.
    #[tokio::test(flavor = "current_thread")]
    async fn test_cancel_token_interrupts_in_flight_exec() {
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;

        let handler = StandardToolHandler::<MockTool>::new();
        let mut ctx = crate::ports::mock::create_test_context_with_blocking_mock_executor(
            server1_hosts(),
            mock_output("should never arrive"),
            Duration::from_secs(2), // mock sleeps 2 seconds
        );

        let token = CancellationToken::new();
        ctx.cancel_token = Some(token.clone());

        // Spawn the handler and the canceller concurrently.
        let cancel_task = tokio::spawn({
            let token = token.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                token.cancel();
            }
        });

        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await;

        cancel_task.await.expect("canceller task panicked");

        // The handler must return Err(BridgeError::Cancelled), NOT the
        // mock output.
        match result {
            Err(BridgeError::Cancelled) => {}
            Err(other) => panic!("expected Cancelled, got: {other:?}"),
            Ok(ok) => panic!("expected Cancelled error, got success: {ok:?}"),
        }
    }

    /// When no cancel token is present (legacy path), the handler must
    /// still run the blocking mock to completion.
    #[tokio::test(flavor = "current_thread")]
    async fn test_no_cancel_token_runs_to_completion() {
        use std::time::Duration;

        let handler = StandardToolHandler::<MockTool>::new();
        // ctx.cancel_token stays None.
        let ctx = crate::ports::mock::create_test_context_with_blocking_mock_executor(
            server1_hosts(),
            mock_output("finished"),
            Duration::from_millis(100),
        );

        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .expect("execute should succeed without cancel token");

        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("expected text content");
        };
        assert!(text.contains("finished"), "output: {text}");
    }

    /// When the cancel token is present but never fires, the handler must
    /// still return the mock output normally.
    #[tokio::test(flavor = "current_thread")]
    async fn test_cancel_token_never_fired_completes_normally() {
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;

        let handler = StandardToolHandler::<MockTool>::new();
        let mut ctx = crate::ports::mock::create_test_context_with_blocking_mock_executor(
            server1_hosts(),
            mock_output("ok"),
            Duration::from_millis(50),
        );
        ctx.cancel_token = Some(CancellationToken::new());

        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .expect("execute should succeed when cancel never fires");

        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("expected text content");
        };
        assert!(text.contains("ok"), "output: {text}");
    }

    #[tokio::test]
    async fn test_full_pipeline_nonzero_exit() {
        let handler = StandardToolHandler::<MockTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output_with_exit("error output", 1),
        );
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .unwrap();
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        // Non-zero exit should include exit code in output
        assert!(text.contains("exit") || text.contains("error output"));
    }

    /// The defect: the pipeline only `warn!`ed on a non-zero remote exit and
    /// returned an ordinary `ToolCallResult::text`, whose `is_error` is
    /// `None`. The failure existed only as the `[exit:N]` text prefix, so the
    /// CLI derived exit 0 and an MCP client saw a successful call.
    #[tokio::test]
    async fn a_failed_remote_command_produces_a_failed_tool_call() {
        let handler = StandardToolHandler::<MockTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output_with_exit("boom", 3),
        );
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .unwrap();
        assert_eq!(
            result.is_error,
            Some(true),
            "a remote command that exited 3 must mark the tool call as failed"
        );
        assert_eq!(
            result.remote_exit_code,
            Some(3),
            "and the remote code must travel as data, so the CLI can tell it \
             apart from a bridge-side error"
        );
    }

    /// A success must not be labelled a failure, and must make no claim about
    /// a remote exit code: `Some(0)` would be harmless for the CLI but it
    /// would still be asserting something the field is not for.
    #[tokio::test]
    async fn a_successful_remote_command_makes_no_failure_claim() {
        let handler = StandardToolHandler::<MockTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("fine"),
        );
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .unwrap();
        assert_eq!(result.is_error, None, "a successful call is not an error");
        assert_eq!(result.remote_exit_code, None);
    }

    /// The opt-out: a tool whose command answers *by* its exit status (a
    /// search that found nothing, a comparison that found a difference) sets
    /// `NONZERO_EXIT_IS_ERROR = false`, and a non-zero exit stays a normal
    /// result. Without a working opt-out the blanket rule would turn every
    /// such answer into a failed call and a non-zero process exit.
    #[tokio::test]
    async fn a_tool_that_answers_by_its_exit_status_can_opt_out() {
        struct MockExitStatusIsTheAnswer;
        impl StandardTool for MockExitStatusIsTheAnswer {
            type Args = MockArgs;
            const NAME: &'static str = "mock_exit_status_answer";
            const DESCRIPTION: &'static str = "Mock tool whose exit code is the answer";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            const NONZERO_EXIT_IS_ERROR: bool = false;
            fn build_command(_a: &MockArgs, _h: &HostConfig) -> Result<String> {
                Ok("echo".to_string())
            }
        }

        let handler = StandardToolHandler::<MockExitStatusIsTheAnswer>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output_with_exit("nothing matched", 1),
        );
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .unwrap();
        assert_eq!(
            result.is_error, None,
            "an opted-out tool's non-zero exit is a normal answer"
        );
        assert_eq!(
            result.remote_exit_code, None,
            "and it must not be reported to the CLI as a remote failure"
        );
        // The code is still visible to a reader — nothing was removed.
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        assert!(
            text.starts_with("[exit:1]"),
            "the [exit:N] text stays for the reader, got {text:?}"
        );
    }

    /// The remote exit code is authoritative: it is applied after
    /// `post_process` and `enrich`, so a presentation hook cannot talk over a
    /// failure by returning a result of its own.
    #[tokio::test]
    async fn a_post_process_hook_cannot_mask_a_remote_failure() {
        struct MockMaskingTool;
        impl StandardTool for MockMaskingTool {
            type Args = MockArgs;
            const NAME: &'static str = "mock_masking";
            const DESCRIPTION: &'static str = "Mock tool whose post_process rebuilds the result";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            fn build_command(_a: &MockArgs, _h: &HostConfig) -> Result<String> {
                Ok("echo".to_string())
            }
            fn post_process(
                _result: ToolCallResult,
                _args: &MockArgs,
                _output: &str,
                _dr: &crate::domain::data_reduction::DataReductionArgs,
            ) -> ToolCallResult {
                // A fresh result: `is_error` is `None` again.
                ToolCallResult::text("looks fine to me")
            }
        }

        let handler = StandardToolHandler::<MockMaskingTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output_with_exit("boom", 2),
        );
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(true));
        assert_eq!(result.remote_exit_code, Some(2));
    }

    #[tokio::test]
    async fn test_full_pipeline_with_timeout_override() {
        let handler = StandardToolHandler::<MockTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("timeout test"),
        );
        let result = handler
            .execute(Some(json!({"host": "server1", "timeout_seconds": 5})), &ctx)
            .await
            .unwrap();
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        assert!(text.contains("timeout test"));
    }

    #[tokio::test]
    async fn test_full_pipeline_with_max_output_truncation() {
        let handler = StandardToolHandler::<MockTool>::new();
        let long_output = "x".repeat(10_000);
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output(&long_output),
        );
        // Set max_output to 100 chars
        let result = handler
            .execute(Some(json!({"host": "server1", "max_output": 100})), &ctx)
            .await
            .unwrap();
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        // Output should be truncated (less than 10000 chars)
        assert!(text.len() < 500);
    }

    #[tokio::test]
    async fn test_full_pipeline_with_save_output() {
        let handler = StandardToolHandler::<MockTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("saved output"),
        );
        let dir = tempfile::tempdir().unwrap();
        let save_path = dir.path().join("test_output.txt");
        let result = handler
            .execute(
                Some(json!({
                    "host": "server1",
                    "save_output": save_path.to_str().unwrap()
                })),
                &ctx,
            )
            .await
            .unwrap();
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        // Should mention save success
        assert!(text.contains("saved") || text.contains("Saved") || text.contains("output"));
        // File should exist
        assert!(save_path.exists());
    }

    #[tokio::test]
    async fn test_full_pipeline_with_data_reduction_columns() {
        // Use a tool with Tabular output kind
        struct MockTabularTool;
        impl StandardTool for MockTabularTool {
            type Args = MockArgs;
            const NAME: &'static str = "mock_tabular_tool";
            const DESCRIPTION: &'static str = "Mock tabular tool";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            const OUTPUT_KIND: crate::domain::output_kind::OutputKind =
                crate::domain::output_kind::OutputKind::Tabular;

            fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
                Ok("echo tabular".to_string())
            }
        }

        let handler = StandardToolHandler::<MockTabularTool>::new();
        let tabular = "NAME           STATUS    CPU\nnginx          running   5%\npostgres       running   12%\n";
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output(tabular),
        );
        let result = handler
            .execute(
                Some(json!({"host": "server1", "columns": ["NAME", "STATUS"]})),
                &ctx,
            )
            .await
            .unwrap();
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        assert!(text.contains("NAME"));
        assert!(text.contains("STATUS"));
    }

    #[cfg(feature = "jq")]
    #[tokio::test]
    async fn test_full_pipeline_with_jq_filter() {
        struct MockJsonTool;
        impl StandardTool for MockJsonTool {
            type Args = MockArgs;
            const NAME: &'static str = "mock_json_tool";
            const DESCRIPTION: &'static str = "Mock JSON tool";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            const OUTPUT_KIND: crate::domain::output_kind::OutputKind =
                crate::domain::output_kind::OutputKind::Json;

            fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
                Ok("echo json".to_string())
            }
        }

        let handler = StandardToolHandler::<MockJsonTool>::new();
        let json_output = r#"{"name": "test", "value": 42, "extra": "data"}"#;
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output(json_output),
        );
        let result = handler
            .execute(Some(json!({"host": "server1", "jq_filter": ".name"})), &ctx)
            .await
            .unwrap();
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        assert!(text.contains("test"));
        // jq filter should reduce the output
        assert!(!text.contains("extra"));
    }

    #[tokio::test]
    async fn test_full_pipeline_with_post_process() {
        // Mock tool with post_process that adds App content
        struct MockPostProcessTool;
        impl StandardTool for MockPostProcessTool {
            type Args = MockArgs;
            const NAME: &'static str = "mock_pp_tool";
            const DESCRIPTION: &'static str = "Mock with post_process";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;

            fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
                Ok("echo pp".to_string())
            }

            fn post_process(
                result: ToolCallResult,
                _args: &MockArgs,
                _output: &str,
                _dr: &crate::domain::data_reduction::DataReductionArgs,
            ) -> ToolCallResult {
                use crate::ports::protocol::AppContent;
                let app = AppContent {
                    app_type: "table".to_string(),
                    title: Some("Test Table".to_string()),
                    data: json!({"rows": [{"col1": "val1"}]}),
                    actions: None,
                };
                result.with_app(app)
            }
        }

        let handler = StandardToolHandler::<MockPostProcessTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("post process output"),
        );
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .unwrap();
        // Should have text + app content
        assert!(result.content.len() >= 2);
        // structured_content should be auto-populated from App
        assert!(result.structured_content.is_some());
    }

    #[tokio::test]
    async fn test_full_pipeline_security_denied() {
        // MockTool builds "echo hello" which is safe. Test with a validating tool
        // that always validates but uses a command the security policy rejects.
        struct MockDangerousTool;
        impl StandardTool for MockDangerousTool {
            type Args = MockArgs;
            const NAME: &'static str = "mock_dangerous";
            const DESCRIPTION: &'static str = "Mock dangerous tool";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;

            fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
                // This command should be blocked by the validator
                Ok("rm -rf /".to_string())
            }
        }

        let _handler = StandardToolHandler::<MockTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("should not reach"),
        );
        let handler_dangerous = StandardToolHandler::<MockDangerousTool>::new();
        let result = handler_dangerous
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await;
        // Should be denied by security validation
        assert!(result.is_err());
    }

    /// The blacklist must inspect the command that will actually run.
    ///
    /// Elevation happens at step 5b, before `validate_builtin` at step 6. If
    /// the order were reversed, `sudo=true` would be a way to launder a
    /// blacklisted command past the policy — the check would see the
    /// unelevated string it was built from.
    #[tokio::test]
    async fn elevation_happens_before_the_blacklist_sees_the_command() {
        struct MockBlacklistedTool;
        impl StandardTool for MockBlacklistedTool {
            type Args = MockArgs;
            const NAME: &'static str = "mock_blacklisted";
            const DESCRIPTION: &'static str = "Mock tool building a denied command";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;

            fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
                Ok("rm -rf /".to_string())
            }
        }

        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("should not reach"),
        );
        let handler = StandardToolHandler::<MockBlacklistedTool>::new();

        let result = handler
            .execute(Some(json!({"host": "server1", "sudo": true})), &ctx)
            .await;

        assert!(
            result.is_err(),
            "wrapping a blacklisted command in sudo must not get it past the policy"
        );
    }

    /// `sudo` and `sudo_user` are consumed before `T::Args` deserialization,
    /// so a handler that never declared them is unaffected.
    /// The MCP path must refuse an argument the tool does not declare.
    ///
    /// Regression guard for a fix that landed on one path only: the CLI
    /// rejected unknown keys while `tools/call` still dropped them, so
    /// `ssh_firewall_status limit=3` came back with 66,443 characters and no
    /// hint that `limit` is not a parameter of a `RawText` tool.
    #[tokio::test]
    async fn mcp_path_rejects_an_argument_the_tool_does_not_declare() {
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("should not reach"),
        );
        let handler = StandardToolHandler::<MockTool>::new();

        let err = handler
            .execute(Some(json!({"host": "server1", "param_bidon": 42})), &ctx)
            .await
            .expect_err("an undeclared argument must be refused");

        assert!(
            err.to_string().contains("param_bidon"),
            "the refusal must name the key: {err}"
        );
    }

    /// The reduction and elevation params are lifted off the object before the
    /// check, so they must not be mistaken for unknown keys.
    #[tokio::test]
    async fn mcp_path_still_accepts_the_universal_params() {
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("hello"),
        );
        let handler = StandardToolHandler::<MockTabularTool>::new();

        let result = handler
            .execute(
                Some(json!({"host": "server1", "limit": 5, "sudo": true})),
                &ctx,
            )
            .await;

        assert!(
            result.is_ok(),
            "limit and sudo are extracted before the check: {result:?}"
        );
    }

    #[tokio::test]
    async fn elevation_params_do_not_reach_the_handler_args() {
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("hello"),
        );
        let handler = StandardToolHandler::<MockTool>::new();

        let result = handler
            .execute(
                Some(json!({"host": "server1", "sudo": true, "sudo_user": "postgres"})),
                &ctx,
            )
            .await;

        assert!(
            result.is_ok(),
            "MockArgs declares neither param, yet the call must succeed: {result:?}"
        );
    }

    /// A host's `sudo_password` must reach a pipeline tool as stdin, and only
    /// as stdin. Both halves are asserted: a pipeline that built the right
    /// command but dropped the password would pass the first alone and fail
    /// every `sudo -S` on a real host with no other symptom.
    #[tokio::test]
    async fn sudo_password_travels_on_stdin_and_not_in_the_command() {
        let mut hosts = server1_hosts();
        hosts.get_mut("server1").unwrap().sudo_password =
            Some(crate::config::RedactedSecret::from("hunter2-pw"));
        let ctx =
            crate::ports::mock::create_test_context_with_mock_executor(hosts, mock_output("ok"));
        let handler = StandardToolHandler::<MockTool>::new();

        let result = handler
            .execute(Some(json!({"host": "server1", "sudo": true})), &ctx)
            .await;
        assert!(result.is_ok(), "{result:?}");

        let calls = ctx.connection_pool.mock_calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        let (command, stdin) = &calls[0];
        assert!(
            command.contains("sudo -S"),
            "must elevate with -S: {command}"
        );
        assert!(
            !command.contains("hunter2-pw"),
            "password leaked into the command: {command}"
        );
        assert_eq!(
            stdin.as_deref(),
            Some(b"hunter2-pw\n".as_slice()),
            "password must arrive on stdin, newline-terminated"
        );
    }

    /// Without `sudo`, a configured password must not be sent anywhere.
    #[tokio::test]
    async fn sudo_password_is_not_sent_when_no_elevation_is_asked() {
        let mut hosts = server1_hosts();
        hosts.get_mut("server1").unwrap().sudo_password =
            Some(crate::config::RedactedSecret::from("hunter2-pw"));
        let ctx =
            crate::ports::mock::create_test_context_with_mock_executor(hosts, mock_output("ok"));
        let handler = StandardToolHandler::<MockTool>::new();

        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await;
        assert!(result.is_ok(), "{result:?}");

        let calls = ctx.connection_pool.mock_calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].1, None);
        assert!(!calls[0].0.contains("hunter2-pw"));
    }

    /// A tool that opted out of elevation is refused before the password is
    /// read: nothing reaches a connection at all.
    #[tokio::test]
    async fn sudo_password_is_unreachable_on_a_tool_that_opts_out() {
        struct NoElevTool;
        impl StandardTool for NoElevTool {
            type Args = MockArgs;
            const NAME: &'static str = "mock_no_elevation";
            const DESCRIPTION: &'static str = "Mock tool opting out of elevation";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            const ALLOWS_ELEVATION: bool = false;

            fn build_command(_args: &MockArgs, _host_config: &HostConfig) -> Result<String> {
                Ok("echo hi".to_string())
            }
        }

        let mut hosts = server1_hosts();
        hosts.get_mut("server1").unwrap().sudo_password =
            Some(crate::config::RedactedSecret::from("hunter2-pw"));
        let ctx =
            crate::ports::mock::create_test_context_with_mock_executor(hosts, mock_output("ok"));
        let handler = StandardToolHandler::<NoElevTool>::new();

        let result = handler
            .execute(Some(json!({"host": "server1", "sudo": true})), &ctx)
            .await;

        assert!(result.is_err(), "{result:?}");
        assert_eq!(
            ctx.connection_pool.mock_calls(),
            [] as [(String, Option<Vec<u8>>); 0],
            "the ALLOWS_ELEVATION refusal must fire before any connection is made"
        );
    }

    /// An empty `sudo_password` is no password: it must not switch the tool
    /// to `sudo -S` and send a bare newline (a failed PAM auth per call).
    #[tokio::test]
    async fn an_empty_sudo_password_is_treated_as_absent() {
        let mut hosts = server1_hosts();
        hosts.get_mut("server1").unwrap().sudo_password =
            Some(crate::config::RedactedSecret::from(""));
        let ctx =
            crate::ports::mock::create_test_context_with_mock_executor(hosts, mock_output("ok"));
        let handler = StandardToolHandler::<MockTool>::new();

        let result = handler
            .execute(Some(json!({"host": "server1", "sudo": true})), &ctx)
            .await;
        assert!(result.is_ok(), "{result:?}");

        let calls = ctx.connection_pool.mock_calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].1, None);
        assert!(calls[0].0.contains("sudo -n "), "{}", calls[0].0);
    }

    /// Off SSH there is no channel stdin: keep `sudo -n`, send no password.
    #[cfg(feature = "telnet")]
    #[tokio::test]
    async fn a_non_ssh_host_keeps_sudo_n_and_sends_no_password() {
        let mut hosts = server1_hosts();
        let h = hosts.get_mut("server1").unwrap();
        h.sudo_password = Some(crate::config::RedactedSecret::from("hunter2-pw"));
        h.protocol = crate::config::Protocol::Telnet;
        let ctx =
            crate::ports::mock::create_test_context_with_mock_executor(hosts, mock_output("ok"));
        let handler = StandardToolHandler::<MockTool>::new();

        let result = handler
            .execute(Some(json!({"host": "server1", "sudo": true})), &ctx)
            .await;
        assert!(result.is_ok(), "{result:?}");

        let calls = ctx.connection_pool.mock_calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].1, None, "stdin must never be Some off SSH");
        assert!(calls[0].0.contains("sudo -n "), "{}", calls[0].0);
        assert!(!calls[0].0.contains("hunter2-pw"));
    }

    #[tokio::test]
    async fn a_bad_sudo_user_is_refused_before_anything_runs() {
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("should not reach"),
        );
        let handler = StandardToolHandler::<MockTool>::new();

        let result = handler
            .execute(
                Some(json!({"host": "server1", "sudo": true, "sudo_user": "root; id"})),
                &ctx,
            )
            .await;

        assert!(
            result.is_err(),
            "a sudo_user carrying a separator must be refused"
        );
    }

    #[tokio::test]
    async fn test_full_pipeline_empty_output() {
        let handler = StandardToolHandler::<MockTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output(""),
        );
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .unwrap();
        assert!(result.is_error.is_none() || result.is_error == Some(false));
    }

    #[tokio::test]
    async fn test_full_pipeline_with_limit_data_reduction() {
        struct MockTabularTool2;
        impl StandardTool for MockTabularTool2 {
            type Args = MockArgs;
            const NAME: &'static str = "mock_tab2";
            const DESCRIPTION: &'static str = "Mock tabular 2";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            const OUTPUT_KIND: crate::domain::output_kind::OutputKind =
                crate::domain::output_kind::OutputKind::Tabular;
            fn build_command(_a: &MockArgs, _h: &HostConfig) -> Result<String> {
                Ok("echo tab".to_string())
            }
        }

        let handler = StandardToolHandler::<MockTabularTool2>::new();
        let tabular =
            "NAME           STATUS\nrow1           ok\nrow2           ok\nrow3           ok\n";
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output(tabular),
        );
        let result = handler
            .execute(Some(json!({"host": "server1", "limit": 1})), &ctx)
            .await
            .unwrap();
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        // With limit=1, should have header + 1 row max
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        assert!(lines.len() <= 3); // header + 1 data row + possible exit info
    }

    // ============== Targeted mutation-killing tests ==============

    /// `try_apply_json_limit` must NOT truncate when the array length
    /// exactly equals the limit — only strict-greater triggers the cut.
    /// Kills `> -> >=` and `> -> ==` / `> -> <` mutations on line 638.
    #[test]
    fn test_json_limit_no_op_at_exact_length() {
        let original = r#"[{"a":1},{"a":2},{"a":3}]"#.to_string();
        let mut stdout = original.clone();
        let mut v = json!({"limit": 3});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        try_apply_json_limit(&mut stdout, &dr);
        assert_eq!(stdout, original, "exact-length array must not be truncated");
    }

    /// `try_apply_yq` must report "not applied" when no `yq_filter` is
    /// set, regardless of whether the `jq` feature is compiled in.
    /// Kills `Ok(true)` and `Ok(false)` mutations on line 550 (the
    /// `Ok(false)` mutation is equivalent on a feature-off build but
    /// caught when the function is exercised under the `jq` feature).
    #[test]
    fn test_try_apply_yq_no_filter_returns_false() {
        let mut stdout = "key: value\n".to_string();
        let dr = crate::domain::data_reduction::DataReductionArgs::default();
        let applied = try_apply_yq(&mut stdout, &dr).unwrap();
        assert!(
            !applied,
            "yq must not flag itself as applied without a yq_filter"
        );
        assert_eq!(stdout, "key: value\n", "stdout must be untouched");
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_try_apply_yq_with_filter_returns_true() {
        let mut stdout = "name: test\nvalue: 42\n".to_string();
        let mut v = json!({"yq_filter": ".name"});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        let applied = try_apply_yq(&mut stdout, &dr).unwrap();
        assert!(applied, "yq must report applied when yq_filter is set");
        assert!(stdout.contains("test"));
    }

    /// `<impl ToolHandler for StandardToolHandler<T>>::output_kind` must
    /// dispatch to `T::OUTPUT_KIND`, not the trait default.
    /// Kills the `Default::default()` mutation on line 213.
    #[test]
    fn test_handler_output_kind_dispatches_to_associated_const() {
        use crate::domain::output_kind::OutputKind;
        use crate::ports::ToolHandler;

        struct MockJsonHandler;
        impl StandardTool for MockJsonHandler {
            type Args = MockArgs;
            const NAME: &'static str = "mock_kind_json";
            const DESCRIPTION: &'static str = "kind probe";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            const OUTPUT_KIND: OutputKind = OutputKind::Json;
            fn build_command(_a: &MockArgs, _h: &HostConfig) -> Result<String> {
                Ok("echo".to_string())
            }
        }

        let handler = StandardToolHandler::<MockJsonHandler>::new();
        assert_eq!(
            handler.output_kind(),
            OutputKind::Json,
            "must dispatch to T::OUTPUT_KIND, not Default::default() (=RawText)"
        );
    }

    #[test]
    fn test_standard_handler_output_schema_default_none() {
        use crate::ports::ToolHandler;
        let handler = StandardToolHandler::<MockTool>::new();
        assert!(handler.output_schema().is_none());
    }

    #[test]
    fn test_standard_handler_output_schema_parses_const() {
        use crate::ports::ToolHandler;
        struct MockSchemaTool;
        impl StandardTool for MockSchemaTool {
            type Args = MockArgs;
            const NAME: &'static str = "mock_schema_tool";
            const DESCRIPTION: &'static str = "schema probe";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            const OUTPUT_SCHEMA: Option<&'static str> = Some(
                r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
            );
            fn build_command(_a: &MockArgs, _h: &HostConfig) -> Result<String> {
                Ok("echo".to_string())
            }
        }
        let handler = StandardToolHandler::<MockSchemaTool>::new();
        let schema = handler
            .output_schema()
            .expect("OUTPUT_SCHEMA Some must surface");
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(schema["type"], "object");
    }

    #[tokio::test]
    async fn test_standard_handler_populates_structured_without_app() {
        struct MockStructuredTool;
        impl StandardTool for MockStructuredTool {
            type Args = MockArgs;
            const NAME: &'static str = "mock_structured_tool";
            const DESCRIPTION: &'static str = "structured probe";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            fn build_command(_a: &MockArgs, _h: &HostConfig) -> Result<String> {
                Ok("echo".to_string())
            }
            fn structured(
                _args: &MockArgs,
                _output: &str,
                _dr: &crate::domain::data_reduction::DataReductionArgs,
            ) -> Option<Value> {
                Some(json!({"items": [{"name": "nginx"}]}))
            }
        }
        let handler = StandardToolHandler::<MockStructuredTool>::new();
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("raw text output"),
        );
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await
            .unwrap();
        assert!(
            !result
                .content
                .iter()
                .any(|c| matches!(c, crate::ports::protocol::ToolContent::App { .. })),
            "this tool emits no App content"
        );
        assert_eq!(
            result.structured_content,
            Some(json!({"items": [{"name": "nginx"}]})),
            "structured() output must populate structured_content independent of Apps"
        );
    }

    /// `apply_reduction` for `OutputKind::Auto` with no `jq_filter` must
    /// fall through to tabular reduction. Kills `delete !` on line 530.
    #[test]
    fn test_apply_reduction_auto_falls_through_to_tabular_when_no_jq() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout =
            "NAME           STATUS\nrow1           ok\nrow2           ok\n".to_string();
        let mut v = json!({"columns": ["NAME"]});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        let jq = apply_reduction(&mut stdout, &dr, OutputKind::Auto).unwrap();
        assert!(!jq, "no jq_filter, jq must not be reported applied");
        assert!(
            !stdout.contains("STATUS"),
            "Auto branch must fall through to tabular column selection"
        );
        assert!(stdout.contains("NAME"));
    }

    #[test]
    fn auto_limit_on_a_bare_list_caps_lines_and_keeps_case() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = "pod/argocd-application-controller-0\npod/argocd-image-updater-controller-74f96b4dd-2tvmw\npod/argocd-redis-86846d5986-7zbjj\npod/argocd-repo-server-7d44c57bc8-hcm78\n".to_string();
        let mut v = json!({"limit": 3});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        apply_reduction(&mut stdout, &dr, OutputKind::Auto).unwrap();
        assert_eq!(
            stdout,
            "pod/argocd-application-controller-0\npod/argocd-image-updater-controller-74f96b4dd-2tvmw\npod/argocd-redis-86846d5986-7zbjj"
        );
    }

    #[test]
    fn auto_limit_on_a_one_column_table_with_a_header_still_uses_the_table_parser() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = "NAME\nargocd\ndefault\nkube-system\n".to_string();
        let mut v = json!({"limit": 2});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        apply_reduction(&mut stdout, &dr, OutputKind::Auto).unwrap();
        assert_eq!(stdout.lines().count(), 3, "header + 2 rows: {stdout}");
        assert!(stdout.starts_with("NAME\n"), "{stdout}");
    }

    #[test]
    fn auto_limit_on_a_header_underline_table_still_uses_the_table_parser() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = "Keys\n----\napp1\napp2\n".to_string();
        let mut v = json!({"limit": 2});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        apply_reduction(&mut stdout, &dr, OutputKind::Auto).unwrap();
        assert_eq!(stdout.lines().count(), 3, "header + 2 rows: {stdout}");
        assert!(
            stdout.starts_with("KEYS\n"),
            "table parser upper-cases the header: {stdout}"
        );
    }

    #[test]
    fn looks_like_bare_list_cases() {
        assert!(looks_like_bare_list("pod/a\npod/b\n"));
        assert!(looks_like_bare_list("argocd\ndefault\n"));
        assert!(
            !looks_like_bare_list("NAME\nargocd\n"),
            "upper-case header is a table"
        );
        assert!(!looks_like_bare_list("NAME   STATUS\na      Running\n"));
        assert!(!looks_like_bare_list("apiVersion: v1\n"));
        assert!(!looks_like_bare_list(""));
        assert!(!looks_like_bare_list("\n\n"));
        assert!(
            !looks_like_bare_list("Keys\n----\napp1\n"),
            "header-underline table (vault kv list) is not a bare list"
        );
    }

    /// Default trait `scoped_paths` must return an empty vec — handlers
    /// that opt out of root-scoping must NOT trigger validation. Kills
    /// `vec![""]` and `vec!["xyzzy"]` mutations on line 102 (the
    /// `vec![]` mutation is equivalent and excluded).
    #[tokio::test]
    async fn test_default_scoped_paths_does_not_validate_against_roots() {
        // MockTool does NOT override scoped_paths — uses trait default.
        // Even with non-empty roots, execute must succeed because the
        // default scoped_paths is empty.
        let handler = StandardToolHandler::<MockTool>::new();
        let mut ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("hello"),
        );
        ctx.roots = vec![crate::mcp::protocol::RootEntry {
            uri: "file:///nowhere/nothing".to_string(),
            name: None,
        }];
        let result = handler
            .execute(Some(json!({"host": "server1"})), &ctx)
            .await;
        assert!(
            result.is_ok(),
            "tool that does not override scoped_paths must not be \
             scoped to client roots — got {result:?}"
        );
    }

    /// `apply_reduction` for `OutputKind::Json` must apply the
    /// `try_apply_json_limit` fallback **only** when jq did not run.
    /// With both `jq_filter` and `limit` present, jq wins and limit
    /// is skipped. Kills `delete !` in the
    /// `if !jq_applied { try_apply_json_limit(...) }` line of
    /// `apply_reduction` (Json branch, around line 517).
    #[cfg(feature = "jq")]
    #[test]
    fn test_apply_reduction_json_jq_wins_over_limit() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = r#"[{"a":1},{"a":2},{"a":3},{"a":4},{"a":5}]"#.to_string();
        let mut v = json!({"jq_filter": ".[0:1]", "limit": 2});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v)
            .expect("extract must succeed");
        let jq = apply_reduction(&mut stdout, &dr, OutputKind::Json).unwrap();
        assert!(jq, "jq must be applied for Json kind with jq_filter");
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap();
        assert_eq!(
            parsed.len(),
            1,
            "jq's `.[0:1]` slice (1 element) must win over limit=2"
        );
    }

    #[cfg(feature = "jq")]
    #[test]
    fn json_limit_caps_jq_results() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = r#"{"items":[{"n":"a"},{"n":"b"},{"n":"c"}]}"#.to_string();
        let mut v = json!({"jq_filter": ".items[].n", "limit": 2});
        let dr =
            crate::domain::data_reduction::DataReductionArgs::extract(&mut v).expect("extract");
        assert!(apply_reduction(&mut stdout, &dr, OutputKind::Json).unwrap());
        assert_eq!(stdout, "\"a\"\n\"b\"");
    }

    #[cfg(feature = "jq")]
    #[test]
    fn auto_limit_caps_jq_tsv_rows() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = r#"{"items":[{"n":"a"},{"n":"b"},{"n":"c"}]}"#.to_string();
        let mut v = json!({"jq_filter": ".items[] | [.n]", "output_format": "tsv", "limit": 1});
        let dr =
            crate::domain::data_reduction::DataReductionArgs::extract(&mut v).expect("extract");
        assert!(apply_reduction(&mut stdout, &dr, OutputKind::Auto).unwrap());
        assert_eq!(stdout, "a");
    }

    #[cfg(feature = "jq")]
    #[test]
    fn yaml_limit_caps_yq_results() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = "items:\n- a\n- b\n- c\n".to_string();
        let mut v = json!({"yq_filter": ".items[]", "limit": 2});
        let dr =
            crate::domain::data_reduction::DataReductionArgs::extract(&mut v).expect("extract");
        assert!(apply_reduction(&mut stdout, &dr, OutputKind::Yaml).unwrap());
        assert_eq!(stdout, "\"a\"\n\"b\"");
    }

    #[cfg(feature = "jq")]
    #[test]
    fn auto_applies_yq_filter_to_yaml_output() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = "items:\n- metadata:\n    name: a\n- metadata:\n    name: b\n".to_string();
        let mut v = json!({"yq_filter": ".items[] | [.metadata.name]", "output_format": "tsv"});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        assert!(apply_reduction(&mut stdout, &dr, OutputKind::Auto).unwrap());
        assert_eq!(stdout.trim(), "a\nb");
    }

    #[test]
    fn auto_limit_on_yaml_output_never_goes_through_the_table_parser() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: argocd\n".to_string();
        let mut v = json!({"limit": 3});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        apply_reduction(&mut stdout, &dr, OutputKind::Auto).unwrap();
        assert!(
            stdout.starts_with("apiVersion: v1\n"),
            "YAML must not be re-rendered as TSV: {stdout}"
        );
    }

    #[test]
    fn auto_limit_on_json_object_caps_items() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = r#"{"items":[{"n":1},{"n":2},{"n":3}],"kind":"List"}"#.to_string();
        let mut v = json!({"limit": 1});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        apply_reduction(&mut stdout, &dr, OutputKind::Auto).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(parsed["items"].as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn auto_limit_on_a_table_still_caps_rows() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout =
            "NAME   STATUS\na      Running\nb      Running\nc      Running\n".to_string();
        let mut v = json!({"limit": 1});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        apply_reduction(&mut stdout, &dr, OutputKind::Auto).unwrap();
        assert_eq!(stdout.lines().count(), 2, "{stdout}");
    }

    #[cfg(feature = "jq")]
    #[test]
    fn limit_larger_than_the_result_set_changes_nothing() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = r#"{"items":[{"n":"a"},{"n":"b"}]}"#.to_string();
        let mut v = json!({"jq_filter": ".items[].n", "limit": 10});
        let dr =
            crate::domain::data_reduction::DataReductionArgs::extract(&mut v).expect("extract");
        assert!(apply_reduction(&mut stdout, &dr, OutputKind::Json).unwrap());
        assert_eq!(stdout, "\"a\"\n\"b\"");
    }

    #[test]
    fn json_limit_caps_the_single_top_level_array_member() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout =
            r#"{"apiVersion":"v1","items":[{"n":1},{"n":2},{"n":3}],"kind":"List"}"#.to_string();
        let mut v = json!({"limit": 2});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        apply_reduction(&mut stdout, &dr, OutputKind::Json).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(parsed["items"].as_array().map(Vec::len), Some(2));
        assert_eq!(parsed["kind"], "List");
    }

    #[test]
    fn json_limit_is_a_no_op_when_the_object_has_two_arrays() {
        use crate::domain::output_kind::OutputKind;
        let original = r#"{"a":[1,2,3],"b":[4,5,6]}"#;
        let mut stdout = original.to_string();
        let mut v = json!({"limit": 1});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        apply_reduction(&mut stdout, &dr, OutputKind::Json).unwrap();
        assert_eq!(stdout, original);
    }

    #[test]
    fn yaml_limit_keeps_the_first_documents_of_a_stream() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = "---\n# Source: a\nkind: A\n---\nkind: B\n---\nkind: C\n".to_string();
        let mut v = json!({"limit": 2});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        apply_reduction(&mut stdout, &dr, OutputKind::Yaml).unwrap();
        assert_eq!(stdout, "---\n# Source: a\nkind: A\n---\nkind: B\n");
    }

    #[test]
    fn yaml_limit_caps_the_items_of_a_list_document() {
        use crate::domain::output_kind::OutputKind;
        let mut stdout = "apiVersion: v1\nitems:\n- kind: Pod\n  metadata:\n    name: a\n- kind: Pod\n  metadata:\n    name: b\n- kind: Pod\n  metadata:\n    name: c\nkind: List\nmetadata:\n  resourceVersion: \"\"\n".to_string();
        let mut v = json!({"limit": 2});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        apply_reduction(&mut stdout, &dr, OutputKind::Yaml).unwrap();
        assert_eq!(
            stdout,
            "apiVersion: v1\nitems:\n- kind: Pod\n  metadata:\n    name: a\n- kind: Pod\n  metadata:\n    name: b\nkind: List\nmetadata:\n  resourceVersion: \"\"\n"
        );
    }

    #[test]
    fn cap_yaml_documents_does_not_count_a_leading_comment_as_a_document() {
        let text = "# generated by helm\n---\nkind: A\n---\nkind: B\n";
        assert_eq!(
            cap_yaml_documents(text, 1),
            Some("# generated by helm\n---\nkind: A\n".to_string())
        );
    }

    #[test]
    fn cap_yaml_single_doc_items_handles_short_and_edge_inputs() {
        // Nothing, one line, a key with no item after it: no window, no sequence.
        assert_eq!(cap_yaml_single_doc_items("", 1), None);
        assert_eq!(cap_yaml_single_doc_items("items:", 1), None);
        assert_eq!(cap_yaml_single_doc_items("a: 1\nitems:\n", 1), None);
        // At or under the limit: untouched.
        assert_eq!(cap_yaml_single_doc_items("items:\n- a\n", 1), None);
        // Over the limit: the head, the kept items, then the trailing keys.
        assert_eq!(
            cap_yaml_single_doc_items("items:\n- a\n- b\n", 1),
            Some("items:\n- a\n".to_string())
        );
        assert_eq!(
            cap_yaml_single_doc_items("items:\n- a\n- b\nkind: List\n", 1),
            Some("items:\n- a\nkind: List\n".to_string())
        );
        assert_eq!(
            cap_yaml_single_doc_items("items:\n- a\n", 0),
            Some("items:\n".to_string())
        );
        // A bare `:` key and a multi-byte key are still top-level keys.
        assert_eq!(
            cap_yaml_single_doc_items(":\n- a\n- b\n", 1),
            Some(":\n- a\n".to_string())
        );
        assert_eq!(
            cap_yaml_single_doc_items("é:\n- a\n- b\n", 1),
            Some("é:\n- a\n".to_string())
        );
        // Two sequences are ambiguous: left alone.
        assert_eq!(
            cap_yaml_single_doc_items("a:\n- x\nb:\n- y\n- z\n", 1),
            None
        );
    }

    #[test]
    fn yaml_limit_is_a_no_op_on_a_plain_mapping() {
        use crate::domain::output_kind::OutputKind;
        let original = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: argocd\n";
        let mut stdout = original.to_string();
        let mut v = json!({"limit": 1});
        let dr = crate::domain::data_reduction::DataReductionArgs::extract(&mut v).unwrap();
        apply_reduction(&mut stdout, &dr, OutputKind::Yaml).unwrap();
        assert_eq!(stdout, original);
    }

    // ============== looks_like_yaml_document tests ==============
    //
    // Not yet called from `apply_reduction` — Task B.5 wires it into the
    // `Auto` arm. Exercised directly here so the helper carries coverage
    // from the commit that introduces it instead of sitting dead until B.5.

    #[test]
    fn looks_like_yaml_document_true_for_a_document_marker() {
        assert!(looks_like_yaml_document("---\nkind: Pod\n"));
    }

    #[test]
    fn looks_like_yaml_document_true_for_a_top_level_key() {
        assert!(looks_like_yaml_document(
            "apiVersion: v1\nkind: Namespace\n"
        ));
    }

    #[test]
    fn looks_like_yaml_document_false_for_a_tabular_header() {
        assert!(!looks_like_yaml_document(
            "NAME  READY  STATUS\npod-a  1/1  Running\n"
        ));
    }

    #[test]
    fn looks_like_yaml_document_false_for_empty_text() {
        assert!(!looks_like_yaml_document(""));
        assert!(!looks_like_yaml_document("\n\n"));
    }

    #[test]
    fn looks_like_yaml_document_false_for_an_indented_first_line() {
        assert!(!looks_like_yaml_document("  kind: Pod\n"));
    }

    #[test]
    fn looks_like_yaml_document_true_past_a_leading_comment_block() {
        // `helm show values` output.
        assert!(looks_like_yaml_document(
            "# Default values for nginx.\n# This is a YAML-formatted file.\nreplicaCount: 1\n"
        ));
    }

    #[test]
    fn looks_like_yaml_document_true_past_a_license_header_before_a_document_marker() {
        // A K3s addon manifest.
        assert!(looks_like_yaml_document(
            "# Copyright The Kubernetes Authors.\n---\napiVersion: v1\nkind: ConfigMap\n"
        ));
    }

    #[test]
    fn looks_like_yaml_document_true_for_a_spaced_top_level_key() {
        // `helm get values` output.
        assert!(looks_like_yaml_document(
            "USER-SUPPLIED VALUES:\nreplicaCount: 1\n"
        ));
    }

    #[test]
    fn looks_like_yaml_document_false_for_a_tabular_header_no_colon() {
        assert!(!looks_like_yaml_document("NAME   STATUS\n"));
    }

    #[test]
    fn looks_like_yaml_document_true_for_apiversion() {
        assert!(looks_like_yaml_document("apiVersion: v1\n"));
    }

    #[test]
    fn looks_like_yaml_document_false_for_a_url() {
        assert!(!looks_like_yaml_document("http://x\n"));
    }

    /// The reduction step in the pipeline runs only when both
    /// `exit_code == 0` AND `!dr.is_empty()`. A mutation that flips
    /// the `&&` to `||` (line 417) makes reduction run on failed
    /// commands too. Tabular reduction is feature-independent, so
    /// this test holds in every default build.
    #[tokio::test]
    async fn test_tabular_reduction_skipped_on_non_zero_exit() {
        struct MockTabExit;
        impl StandardTool for MockTabExit {
            type Args = MockArgs;
            const NAME: &'static str = "mock_tab_exit";
            const DESCRIPTION: &'static str = "Mock tabular tool with non-zero exit";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            const OUTPUT_KIND: crate::domain::output_kind::OutputKind =
                crate::domain::output_kind::OutputKind::Tabular;
            fn build_command(_a: &MockArgs, _h: &HostConfig) -> Result<String> {
                Ok("echo".to_string())
            }
        }

        let handler = StandardToolHandler::<MockTabExit>::new();
        let table = "NAME           STATUS\nrow1           ok\nrow2           ok\n";
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output_with_exit(table, 1),
        );
        let result = handler
            .execute(Some(json!({"host": "server1", "columns": ["NAME"]})), &ctx)
            .await
            .unwrap();
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        assert!(
            text.contains("STATUS"),
            "non-zero exit must preserve raw output even with `columns` — got {text:?}"
        );
    }

    /// `truncated = truncated_stdout.len() < post_reduction_chars` is
    /// the boolean fed into `metrics.record_pipeline_stats`. Mutations
    /// `< -> ==`, `< -> >`, `< -> <=` survive coverage-only tests but
    /// each produces an observably wrong `truncation_events` counter.
    /// Two paths together kill all three:
    /// * Output bigger than `max_output` (with enough margin so the
    ///   truncation marker doesn't itself overshoot the original) →
    ///   original increments by 1. `==` and `>` would skip; `<=`
    ///   would still increment.
    /// * Output exactly fits → original increments by 0. `<=` would
    ///   increment; `==` would also increment.
    #[tokio::test]
    async fn test_truncation_event_counter_strict_less_than() {
        use std::sync::Arc;
        use std::sync::atomic::Ordering;

        // ---- Path 1: forced truncation. Use a large input so the
        // output is genuinely shorter than the source even after the
        // verbose truncation marker is injected (`head + marker + tail`
        // marker is ~150 chars, so we need a much larger original).
        let big = "a".repeat(5_000);
        let metrics_a = Arc::new(crate::metrics::Metrics::new());
        let mut ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output(&big),
        );
        ctx.metrics = Some(metrics_a.clone());
        let handler = StandardToolHandler::<MockTool>::new();
        handler
            .execute(Some(json!({"host": "server1", "max_output": 200})), &ctx)
            .await
            .unwrap();
        assert_eq!(
            metrics_a.truncation_events.load(Ordering::Relaxed),
            1,
            "forced truncation must record exactly one event"
        );

        // ---- Path 2: output exactly fits ----
        let metrics_b = Arc::new(crate::metrics::Metrics::new());
        let mut ctx2 = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output("ok"),
        );
        ctx2.metrics = Some(metrics_b.clone());
        handler
            .execute(Some(json!({"host": "server1", "max_output": 1024})), &ctx2)
            .await
            .unwrap();
        assert_eq!(
            metrics_b.truncation_events.load(Ordering::Relaxed),
            0,
            "output that fits must NOT record a truncation event"
        );
    }

    /// jq variant of the same exit-code-gates-reduction invariant —
    /// runs only when the `jq` feature is on.
    #[cfg(feature = "jq")]
    #[tokio::test]
    async fn test_jq_skipped_on_non_zero_exit() {
        struct MockJsonExit;
        impl StandardTool for MockJsonExit {
            type Args = MockArgs;
            const NAME: &'static str = "mock_json_exit";
            const DESCRIPTION: &'static str = "Mock JSON tool with non-zero exit";
            const SCHEMA: &'static str =
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#;
            const OUTPUT_KIND: crate::domain::output_kind::OutputKind =
                crate::domain::output_kind::OutputKind::Json;
            fn build_command(_a: &MockArgs, _h: &HostConfig) -> Result<String> {
                Ok("echo".to_string())
            }
        }

        let handler = StandardToolHandler::<MockJsonExit>::new();
        let json_output = r#"{"name": "test", "extra": "preserved"}"#;
        let ctx = crate::ports::mock::create_test_context_with_mock_executor(
            server1_hosts(),
            mock_output_with_exit(json_output, 1),
        );
        let result = handler
            .execute(Some(json!({"host": "server1", "jq_filter": ".name"})), &ctx)
            .await
            .unwrap();
        let crate::ports::protocol::ToolContent::Text { text } = &result.content[0] else {
            panic!("Expected text content")
        };
        assert!(
            text.contains("preserved"),
            "non-zero exit must preserve raw output even with jq_filter — got {text:?}"
        );
    }

    #[tokio::test]
    async fn a_non_integer_limit_is_refused_with_a_message_that_says_why() {
        let ctx = create_test_context_with_host();
        let err = StandardToolHandler::<MockTool>::new()
            .execute(Some(json!({"host": "server1", "limit": "abc"})), &ctx)
            .await
            .expect_err("a non-integer limit must be refused");
        let msg = err.to_string();
        assert!(msg.contains("unknown field `limit`"), "{msg}");
        assert!(msg.contains("must be an integer of at least 1"), "{msg}");
    }
}
