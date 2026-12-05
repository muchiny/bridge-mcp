//! Every `jq_filter` and `yq_filter` of a caller runs in a child process.
//!
//! A filter is a program the caller writes, and the jq engine runs whatever
//! it is given: a filter that never ends, that builds a value larger than the
//! machine's memory, that recurses deeper than a stack, or that reaches a
//! panic of the engine. In the bridge process it would stall a runtime thread
//! or end the process (the release build aborts on a panic, and a stack
//! overflow aborts any build) for every client of a daemon or an HTTP server.
//! So it runs in a process of its own, which ends alone.
//!
//! The child is this executable, started as `bridge-mcp filter-child` (a
//! hidden subcommand, not a stable interface; on Linux the kernel names the
//! process `exe`, after `/proc/self/exe`) with an environment that holds
//! nothing of the bridge (one variable, which keeps the allocator under the
//! memory limit), `/` as its working directory and three pipes. Before it
//! reads a byte it limits itself (`crate::os::confine_process`): CPU seconds,
//! private memory, address space, no core dump, 16 open files, first in line
//! for the out-of-memory killer, not dumpable. It reads one JSON request on
//! its standard input, runs the engine on a thread with a stack of its own,
//! writes one JSON reply on its standard output and exits. The bridge waits
//! for it under a deadline, reads a bounded reply, and kills it at the
//! deadline, when the reply runs past its cap, when the exchange fails, and
//! when the call is dropped (a cancelled request, a client gone); a reply
//! that does not read is refused.
//!
//! | Bound | Value |
//! |---|---|
//! | Time | `limits.command_timeout_seconds`, at most 20 s, from the spawn to the reply; a call may first wait as long for its share of memory, and a killed child is waited for up to 5 s more |
//! | CPU | one second more, then `SIGXCPU`, and `SIGKILL` a second later: a child whose bridge died |
//! | Memory | 256 MiB plus 32 bytes per byte of input and filter (`RLIMIT_DATA`), address space 2 GiB more; enforced on Linux, set but not enforced on macOS |
//! | All children | 1280 MiB of memory limits together, what a job at the ceiling holds alone; each child holds its own limit and at least a quarter, until it is gone |
//! | Out of memory | each child sets `oom_score_adj` to 1000 (Linux): the kernel ends a child before the bridge |
//! | Stack | 32 MiB for the thread that runs the filter |
//! | Input | input and filter together at most 32 MiB |
//! | Output | `limits.max_output_bytes`, charged as the filter writes |
//! | Processes | at most 4 at once, from the shares; a call that finds no share within its time bound fails, as an error of the bridge, not of the call |
//!
//! Under systemd, `OOMPolicy=stop` (the default of a service) stops the whole
//! unit when the kernel kills any of its processes, a filter child included:
//! a unit that runs the bridge sets `OOMPolicy=continue`.
//!
//! There is no fallback that runs a filter in the bridge: when the child
//! cannot run, the call fails. A program that embeds the library rather than
//! running the `bridge-mcp` executable names one with [`use_program`].

mod child;
mod limits;
mod protocol;
mod runner;

pub use child::serve as serve_child;
pub use limits::Confinement;
pub use runner::use_program;

pub(crate) use protocol::Engine;

use crate::config::LimitsConfig;
use crate::domain::jq_filter::Format;
use crate::error::Result;

/// Run `filter` on `input` in a child process, with the bounds `limits`
/// gives, and return what it writes: the outputs, one per line, written in
/// `format`.
///
/// # Errors
///
/// `BridgeError::McpInvalidRequest` when the input or the filter is wrong (the
/// engine's message, cut at 4 KiB) or a bound stopped the filter (a fixed
/// text that says which); `BridgeError::Io` when the child could not run.
pub(crate) async fn run_filter(
    engine: Engine,
    input: &str,
    filter: &str,
    format: Format,
    limits: &LimitsConfig,
) -> Result<String> {
    let bounds = limits::FilterLimits::for_job(input.len().saturating_add(filter.len()), limits)
        .map_err(|failure| failure.into_error(engine))?;
    let request = protocol::RequestRef {
        engine,
        format,
        filter,
        input,
        max_output_bytes: bounds.max_output_bytes,
    };
    runner::ChildRunner::shared()
        .run(&request, &bounds)
        .await
        .map_err(|failure| failure.into_error(engine))
}
