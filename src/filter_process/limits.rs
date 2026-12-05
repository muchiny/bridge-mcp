//! The bounds of one filter, from its size and the bridge's `limits`.

use std::time::Duration;

use super::runner::{Bound, Failure};
use crate::config::LimitsConfig;

/// The longest a filter runs, whatever `limits.command_timeout_seconds` says.
pub(crate) const WALL_CEILING_SECONDS: u64 = 20;
/// The input and the filter together, at most.
pub(crate) const INPUT_CEILING_BYTES: usize = 32 * 1024 * 1024;
/// The private memory of a child before its input is counted: the
/// executable, the allocator, the stack of the filter.
const DATA_BASE_BYTES: u64 = 256 * 1024 * 1024;
/// The private memory a child may take for each byte of its input and filter.
const DATA_PER_JOB_BYTE: u64 = 32;
/// The address space a child may reserve beyond its private memory, for what
/// an allocator reserves and does not use.
const ADDRESS_SPACE_HEADROOM_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// The stack of the thread that runs a filter in the child.
pub(crate) const FILTER_STACK_BYTES: usize = 32 * 1024 * 1024;
/// The filters that run at once in one bridge process, at most.
pub(crate) const MAX_CHILDREN: u32 = 4;
const MIB: u64 = 1024 * 1024;
/// The private memory the filter children of one bridge process may hold
/// together, in MiB: what a job at [`INPUT_CEILING_BYTES`] may hold alone
/// (a test pins the two together). Each child takes a share of it, its own
/// memory bound and at least a quarter, so that at most [`MAX_CHILDREN`] run
/// at once and a job at the ceiling runs alone.
pub(crate) const MEMORY_BUDGET_MIB: u32 = 1280;
/// The reply the bridge reads beyond the budget of the filter: a character
/// of the output takes up to 6 bytes in a JSON string (`\u0001`), and the
/// envelope a few more.
const REPLY_ESCAPE_FACTOR: usize = 6;
const REPLY_SLACK_BYTES: usize = 64 * 1024;

/// The limits a filter child sets on itself before it reads its request,
/// carried on its command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Confinement {
    /// CPU seconds before `SIGXCPU`; `SIGKILL` one second later. One second
    /// more than the time bound: the bridge kills a child at its time bound,
    /// and this stops one the bridge no longer waits for (a bridge that
    /// died).
    pub cpu_seconds: u64,
    /// Private writable memory (`RLIMIT_DATA`).
    pub data_bytes: u64,
    /// Address space (`RLIMIT_AS`).
    pub address_space_bytes: u64,
}

impl Confinement {
    /// The arguments of `bridge-mcp filter-child` that carry these limits.
    pub(crate) fn to_argv(self) -> [String; 6] {
        [
            "--cpu-seconds".to_string(),
            self.cpu_seconds.to_string(),
            "--data-bytes".to_string(),
            self.data_bytes.to_string(),
            "--address-space-bytes".to_string(),
            self.address_space_bytes.to_string(),
        ]
    }
}

/// The bounds of one run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FilterLimits {
    /// From the spawn to the reply, and again for a place among the
    /// [`MAX_CHILDREN`].
    pub wall: Duration,
    pub confinement: Confinement,
    /// What the outputs of the filter may take.
    pub max_output_bytes: usize,
    /// What the bridge reads of the reply before it kills the child.
    pub reply_cap: usize,
    /// The share of [`MEMORY_BUDGET_MIB`] the child holds until it is gone.
    pub share_mib: u32,
}

impl FilterLimits {
    /// The bounds of a filter whose input and text take `job_bytes`.
    ///
    /// # Errors
    ///
    /// [`Bound::InputTooLarge`] past [`INPUT_CEILING_BYTES`]: no child is
    /// started.
    pub(crate) fn for_job(job_bytes: usize, limits: &LimitsConfig) -> Result<Self, Failure> {
        if job_bytes > INPUT_CEILING_BYTES {
            return Err(Failure::Bound(Bound::InputTooLarge(INPUT_CEILING_BYTES)));
        }
        let seconds = limits
            .command_timeout_seconds
            .clamp(1, WALL_CEILING_SECONDS);
        let data_bytes = u64::try_from(job_bytes)
            .unwrap_or(u64::MAX)
            .saturating_mul(DATA_PER_JOB_BYTE)
            .saturating_add(DATA_BASE_BYTES);
        let quarter = MEMORY_BUDGET_MIB.div_ceil(MAX_CHILDREN);
        let share_mib = u32::try_from(data_bytes.div_ceil(MIB))
            .unwrap_or(MEMORY_BUDGET_MIB)
            .clamp(quarter, MEMORY_BUDGET_MIB);
        Ok(Self {
            wall: Duration::from_secs(seconds),
            confinement: Confinement {
                cpu_seconds: seconds.saturating_add(1),
                data_bytes,
                address_space_bytes: data_bytes.saturating_add(ADDRESS_SPACE_HEADROOM_BYTES),
            },
            max_output_bytes: limits.max_output_bytes,
            reply_cap: limits
                .max_output_bytes
                .saturating_mul(REPLY_ESCAPE_FACTOR)
                .saturating_add(REPLY_SLACK_BYTES),
            share_mib,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(command_timeout_seconds: u64, max_output_bytes: usize) -> LimitsConfig {
        LimitsConfig {
            command_timeout_seconds,
            max_output_bytes,
            ..LimitsConfig::default()
        }
    }

    /// The time bound is the command timeout, between 1 and 20 seconds, and
    /// the CPU bound one second more; the memory grows with the job; the
    /// reply may be six times the output budget and 64 KiB more.
    #[test]
    fn the_bounds_follow_the_job_and_the_limits() {
        const MIB: u64 = 1024 * 1024;
        for (timeout, seconds) in [(0, 1), (1, 1), (7, 7), (20, 20), (1800, 20), (u64::MAX, 20)] {
            let bounds = FilterLimits::for_job(0, &limits(timeout, 10)).unwrap();
            assert_eq!(bounds.wall, Duration::from_secs(seconds), "{timeout}");
            assert_eq!(bounds.confinement.cpu_seconds, seconds + 1, "{timeout}");
        }
        let bounds =
            FilterLimits::for_job(10 * 1024 * 1024, &limits(30, 10 * 1024 * 1024)).unwrap();
        assert_eq!(bounds.confinement.data_bytes, 576 * MIB);
        assert_eq!(bounds.confinement.address_space_bytes, (576 + 2048) * MIB);
        assert_eq!(bounds.max_output_bytes, 10 * 1024 * 1024);
        assert_eq!(bounds.reply_cap, 60 * 1024 * 1024 + 64 * 1024);

        let ceiling = FilterLimits::for_job(INPUT_CEILING_BYTES, &limits(30, usize::MAX)).unwrap();
        assert_eq!(ceiling.confinement.data_bytes, (256 + 32 * 32) * MIB);
        assert_eq!(ceiling.reply_cap, usize::MAX);
    }

    /// The children hold together what the largest job holds alone: four of
    /// the smallest jobs, a job of 10 MiB and two small ones, or a job at
    /// the ceiling alone.
    #[test]
    fn the_shares_of_the_memory_budget() {
        let share = |job| {
            FilterLimits::for_job(job, &LimitsConfig::default())
                .unwrap()
                .share_mib
        };
        assert_eq!(MEMORY_BUDGET_MIB, 1280);
        assert_eq!(MAX_CHILDREN, 4);
        assert_eq!(share(0), 320);
        assert_eq!(share(1024), 320);
        assert_eq!(share(2 * 1024 * 1024), 320);
        assert_eq!(share(3 * 1024 * 1024), 352);
        assert_eq!(share(10 * 1024 * 1024), 576);
        assert_eq!(share(10 * 1024 * 1024 + 1), 577);
        assert_eq!(share(INPUT_CEILING_BYTES), 1280);
        assert!(share(0) * (MAX_CHILDREN + 1) > MEMORY_BUDGET_MIB);
        assert!(share(10 * 1024 * 1024) + 2 * share(0) <= MEMORY_BUDGET_MIB);
    }

    /// One byte past the ceiling, and no child is started.
    #[test]
    fn a_job_past_the_ceiling_is_refused() {
        for job in [INPUT_CEILING_BYTES + 1, usize::MAX] {
            assert_eq!(
                FilterLimits::for_job(job, &LimitsConfig::default()),
                Err(Failure::Bound(Bound::InputTooLarge(INPUT_CEILING_BYTES)))
            );
        }
    }

    #[test]
    fn the_confinement_is_written_as_flags_with_their_values() {
        let argv = Confinement {
            cpu_seconds: 3,
            data_bytes: 4,
            address_space_bytes: 5,
        }
        .to_argv();
        assert_eq!(
            argv,
            [
                "--cpu-seconds",
                "3",
                "--data-bytes",
                "4",
                "--address-space-bytes",
                "5"
            ]
        );
    }
}
