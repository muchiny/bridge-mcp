//! Start a filter child, give it its request, read its reply, and end it
//! when a bound is reached.

use std::ffi::OsString;
use std::fmt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::child::EXIT_PANIC;
use super::limits::{FilterLimits, MEMORY_BUDGET_MIB};
use super::protocol::{Engine, Reply, RequestRef};
use crate::error::BridgeError;
use crate::os::{EndSignal, end_signal};

/// What the bridge keeps of a child's standard error, to tell why it ended.
const STDERR_KEPT_BYTES: usize = 8 * 1024;
/// How long the bridge waits for a child it killed to be gone.
const REAP_WAIT: Duration = Duration::from_secs(5);
/// The one variable of a child's environment.
const MIMALLOC_ARENA_RESERVE: &str = "MIMALLOC_ARENA_RESERVE";

/// A bound that stopped a filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bound {
    /// The child had not replied within the time bound.
    Deadline(Duration),
    /// The child used its CPU seconds.
    CpuTime(u64),
    /// An allocation of the child failed.
    Memory,
    /// The thread of the filter overflowed its stack.
    Stack,
    /// The engine panicked.
    Panic,
    /// The child ended by another signal.
    Crashed,
    /// The child was killed, not by the bridge.
    Killed,
    /// The reply ran past what the bridge reads.
    OutputTooLarge(usize),
    /// The input and the filter run past the ceiling; no child started.
    InputTooLarge(usize),
    /// The running filters held the memory budget for the whole time bound;
    /// no child started.
    Busy,
}

impl fmt::Display for Bound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deadline(wall) => {
                write!(f, "it ran past its time limit of {} s", wall.as_secs())
            }
            Self::CpuTime(seconds) => write!(f, "it used its CPU limit of {seconds} s"),
            Self::Memory => f.write_str("it needed more memory than a filter may take"),
            Self::Stack => f.write_str("it recursed deeper than a filter may"),
            Self::Panic => f.write_str("it reached an internal error of the jq engine"),
            Self::Crashed => f.write_str("its process ended abnormally"),
            Self::Killed => {
                f.write_str("its process was killed (out of memory, or past its CPU limit)")
            }
            Self::OutputTooLarge(bytes) => write!(
                f,
                "its output exceeds {bytes} bytes (limits.max_output_bytes)"
            ),
            Self::InputTooLarge(bytes) => {
                write!(f, "the input and the filter exceed {bytes} bytes")
            }
            Self::Busy => f.write_str(
                "the filters of other calls held all the memory filters may take for its whole time limit; retry later",
            ),
        }
    }
}

/// Why a filter gave no output.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The input or the filter is wrong: the engine's message.
    Invalid(String),
    /// A bound stopped the filter.
    Bound(Bound),
    /// The child could not run, or broke the protocol: what happened, for
    /// the bridge's log only.
    Unavailable(String),
}

impl Failure {
    /// The error of the tool call. Nothing the child wrote reaches it but the
    /// engine's message about the caller's own input or filter.
    ///
    /// A bound the filter reached is the caller's (`McpInvalidRequest`); no
    /// room for it among the filters of other calls is not, and is an error of
    /// the bridge, which a client may retry.
    pub(crate) fn into_error(self, engine: Engine) -> BridgeError {
        match self {
            Self::Invalid(message) => BridgeError::McpInvalidRequest(message),
            Self::Bound(Bound::Busy) => BridgeError::Io(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                format!("{} not run: {}", engine.argument(), Bound::Busy),
            )),
            Self::Bound(bound) => {
                BridgeError::McpInvalidRequest(format!("{} stopped: {bound}", engine.argument()))
            }
            Self::Unavailable(detail) => {
                tracing::warn!(
                    filter = engine.argument(),
                    detail = %detail,
                    "a filter child could not run"
                );
                BridgeError::Io(std::io::Error::other(format!(
                    "the {} could not run in a process of its own; the bridge's log says why",
                    engine.argument()
                )))
            }
        }
    }
}

/// The program a filter child runs, and the arguments before its limits.
#[derive(Debug)]
struct ChildSpec {
    program: PathBuf,
    prefix: Vec<OsString>,
}

impl ChildSpec {
    /// `program filter-child`: a `bridge-mcp` executable.
    fn bridge(program: PathBuf) -> Self {
        Self {
            program,
            prefix: vec![OsString::from("filter-child")],
        }
    }
}

/// Starts filter children, each holding its share of the memory budget
/// ([`MEMORY_BUDGET_MIB`]) until it is gone.
#[derive(Debug)]
pub(crate) struct ChildRunner {
    spec: ChildSpec,
    budget: Arc<Semaphore>,
}

static SHARED: OnceLock<ChildRunner> = OnceLock::new();

/// Run every filter with `program`, a `bridge-mcp` executable, rather than
/// the executable of this process.
///
/// For a program that embeds the library, and for the integration tests,
/// which run the `bridge-mcp` that cargo built. Call it before the first
/// filter: it returns `false`, and changes nothing, once filters run with a
/// program.
#[must_use = "false means filters already run with another program"]
pub fn use_program(program: PathBuf) -> bool {
    SHARED
        .set(ChildRunner::new(ChildSpec::bridge(program)))
        .is_ok()
}

/// The executable of this process. On Linux `/proc/self/exe`, which still
/// names it after the file was replaced (an install under a running daemon);
/// a child started through it is named `exe` by the kernel (`ps -o comm`),
/// and its command line holds `filter-child`.
fn own_program() -> PathBuf {
    if cfg!(target_os = "linux") {
        PathBuf::from("/proc/self/exe")
    } else {
        std::env::current_exe().unwrap_or_default()
    }
}

impl ChildRunner {
    fn new(spec: ChildSpec) -> Self {
        Self {
            spec,
            budget: Arc::new(Semaphore::new(budget_permits())),
        }
    }

    /// The runner of this process: the one [`use_program`] set, or else one
    /// that runs this executable.
    pub(crate) fn shared() -> &'static Self {
        SHARED.get_or_init(|| Self::new(ChildSpec::bridge(own_program())))
    }

    /// A runner that starts `program` with `prefix`, then the limits.
    #[cfg(test)]
    pub(crate) fn with_command(program: impl Into<PathBuf>, prefix: &[&str]) -> Self {
        Self::new(ChildSpec {
            program: program.into(),
            prefix: prefix.iter().map(OsString::from).collect(),
        })
    }

    /// Run `request` in a child under `limits`, and return its output.
    ///
    /// The call first waits, up to its time bound, for its share of the
    /// memory budget. Dropping the future kills the child: a cancelled call
    /// ends its filter, and the share goes back once the child is gone.
    ///
    /// # Errors
    ///
    /// A [`Failure`]: the engine's refusal, a bound, or a child that could
    /// not run. A reply counts only when the child exited with 0 and wrote
    /// one complete reply and nothing after it.
    pub(crate) async fn run(
        &self,
        request: &RequestRef<'_>,
        limits: &FilterLimits,
    ) -> Result<String, Failure> {
        let share = match tokio::time::timeout(
            limits.wall,
            Arc::clone(&self.budget).acquire_many_owned(limits.share_mib),
        )
        .await
        {
            Ok(Ok(share)) => share,
            Ok(Err(closed)) => return Err(Failure::Unavailable(closed.to_string())),
            Err(_) => return Err(Failure::Bound(Bound::Busy)),
        };
        let body = serde_json::to_vec(request)
            .map_err(|e| Failure::Unavailable(format!("the request was not written: {e}")))?;
        let mut child = Command::new(&self.spec.program)
            .args(&self.spec.prefix)
            .args(limits.confinement.to_argv())
            .env_clear()
            // mimalloc (the allocator of a build with the `mimalloc` feature)
            // otherwise reserves an arena of 1 GiB at its first allocation,
            // writable memory that `RLIMIT_DATA` counts: the child could not
            // map the stack of its filter thread under the limit, and would
            // allocate inside that arena past it.
            .env(MIMALLOC_ARENA_RESERVE, "0")
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                Failure::Unavailable(format!(
                    "{} did not start: {e}",
                    self.spec.program.display()
                ))
            })?;
        let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let mut running = Running {
            child: Some(child),
            share: Some(share),
        };
        let (Some(stdin), Some(stdout), Some(stderr)) = pipes else {
            running.end().await;
            return Err(Failure::Unavailable(
                "a pipe of the child is missing".into(),
            ));
        };
        let Some(child) = running.child.as_mut() else {
            return Err(Failure::Unavailable("the child is gone".into()));
        };
        let exchange = exchange(child, (stdin, stdout, stderr), body, limits.reply_cap);
        let failure = match tokio::time::timeout(limits.wall, exchange).await {
            Ok(Ok((status, reply, errors))) => {
                running.reaped();
                return read_end(status, &reply, &errors, limits);
            }
            Ok(Err(Exchange::TooLarge)) => {
                Failure::Bound(Bound::OutputTooLarge(limits.max_output_bytes))
            }
            Ok(Err(Exchange::Io(e))) => Failure::Unavailable(format!("the exchange failed: {e}")),
            Err(_) => Failure::Bound(Bound::Deadline(limits.wall)),
        };
        running.end().await;
        Err(failure)
    }
}

/// The permits of the memory budget: one per MiB.
fn budget_permits() -> usize {
    usize::try_from(MEMORY_BUDGET_MIB).unwrap_or(usize::MAX)
}

/// A started child and its share of the memory budget. The share goes back
/// when the child is gone, not before: a child that was killed holds its
/// memory until it has exited.
struct Running {
    child: Option<Child>,
    share: Option<OwnedSemaphorePermit>,
}

impl Running {
    /// The child exited and was waited for.
    fn reaped(mut self) {
        self.child = None;
    }

    /// Kill the child and wait for it, up to [`REAP_WAIT`]; one still there
    /// is left to [`Drop`], which reaps it in the background.
    async fn end(mut self) {
        if let Some(child) = self.child.as_mut() {
            // An error means it has already ended.
            let _ = child.start_kill();
            if tokio::time::timeout(REAP_WAIT, child.wait()).await.is_ok() {
                self.child = None;
            }
        }
    }
}

impl Drop for Running {
    /// A child not known to be gone (a dropped call, a child that outlived
    /// [`REAP_WAIT`]) is killed, and a task of the runtime waits for it before
    /// its share goes back. Without a runtime the child is dropped, which
    /// kills it (`kill_on_drop`), and the share goes back at once.
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let _ = child.start_kill();
        let share = self.share.take();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = child.wait().await;
                drop(share);
            });
        }
    }
}

/// Give the child its request, read its reply and its standard error, and
/// wait for it to exit.
async fn exchange(
    child: &mut Child,
    (stdin, stdout, stderr): (ChildStdin, ChildStdout, ChildStderr),
    body: Vec<u8>,
    reply_cap: usize,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), Exchange> {
    let ((), reply, errors) = tokio::try_join!(
        send(stdin, body),
        receive(stdout, reply_cap),
        keep_head(stderr, STDERR_KEPT_BYTES),
    )?;
    let status = child.wait().await.map_err(Exchange::Io)?;
    Ok((status, reply, errors))
}

/// What stopped the exchange with a child before it ended.
enum Exchange {
    /// The reply ran past the cap.
    TooLarge,
    Io(std::io::Error),
}

/// Write the request and close the child's standard input; the request is
/// freed once written. A child that ended without reading it is told by its
/// status, not here.
async fn send(mut stdin: impl AsyncWrite + Unpin, body: Vec<u8>) -> Result<(), Exchange> {
    match stdin.write_all(&body).await {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(Exchange::Io(e)),
        _ => Ok(()),
    }
}

/// Read the reply to its end, or stop past `cap` bytes.
async fn receive(stdout: impl AsyncRead + Unpin, cap: usize) -> Result<Vec<u8>, Exchange> {
    let mut reply = Vec::new();
    let most = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    stdout
        .take(most)
        .read_to_end(&mut reply)
        .await
        .map_err(Exchange::Io)?;
    if reply.len() > cap {
        return Err(Exchange::TooLarge);
    }
    Ok(reply)
}

/// Keep the first `kept` bytes of the child's standard error and read the
/// rest to its end, so a child that writes there is never held by a full
/// pipe.
async fn keep_head(mut stderr: impl AsyncRead + Unpin, kept: usize) -> Result<Vec<u8>, Exchange> {
    let mut head = Vec::new();
    (&mut stderr)
        .take(u64::try_from(kept).unwrap_or(u64::MAX))
        .read_to_end(&mut head)
        .await
        .map_err(Exchange::Io)?;
    tokio::io::copy(&mut stderr, &mut tokio::io::sink())
        .await
        .map_err(Exchange::Io)?;
    Ok(head)
}

/// Read how a child that ended on its own did: its reply, or why it has
/// none.
fn read_end(
    status: ExitStatus,
    reply: &[u8],
    errors: &[u8],
    limits: &FilterLimits,
) -> Result<String, Failure> {
    if let Some(signal) = status.signal() {
        let bound = match end_signal(signal) {
            EndSignal::CpuTime => Bound::CpuTime(limits.confinement.cpu_seconds),
            EndSignal::Kill => Bound::Killed,
            EndSignal::Other => bound_told_by(errors),
        };
        tracing::debug!(
            signal,
            stderr = %String::from_utf8_lossy(errors),
            "a filter child ended by a signal"
        );
        return Err(Failure::Bound(bound));
    }
    match status.code() {
        Some(0) => match serde_json::from_slice::<Reply>(reply) {
            Ok(Reply::Output(output)) => Ok(output),
            Ok(Reply::Invalid(message)) => Err(Failure::Invalid(message)),
            Err(e) => Err(Failure::Unavailable(format!(
                "the reply of {} bytes does not read: {e}",
                reply.len()
            ))),
        },
        Some(EXIT_PANIC) => Err(Failure::Bound(Bound::Panic)),
        code => Err(Failure::Unavailable(format!(
            "the child exited with {code:?}: {}",
            String::from_utf8_lossy(errors)
        ))),
    }
}

/// What the runtime of the child wrote before it aborted: an allocation
/// that failed, a stack overflow, a panic.
fn bound_told_by(errors: &[u8]) -> Bound {
    let errors = String::from_utf8_lossy(errors);
    if errors.contains("memory allocation of") {
        Bound::Memory
    } else if errors.contains("has overflowed its stack") {
        Bound::Stack
    } else if errors.contains("panicked at") {
        Bound::Panic
    } else {
        Bound::Crashed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::jq_filter::Format;
    use crate::filter_process::limits::Confinement;

    /// The smallest share of the budget: four of them fill it.
    const QUARTER: u32 = MEMORY_BUDGET_MIB / 4;

    fn limits(wall_seconds: u64, reply_cap: usize) -> FilterLimits {
        FilterLimits {
            wall: Duration::from_secs(wall_seconds),
            confinement: Confinement {
                cpu_seconds: wall_seconds,
                data_bytes: 1 << 30,
                address_space_bytes: 1 << 32,
            },
            max_output_bytes: 77,
            reply_cap,
            share_mib: QUARTER,
        }
    }

    /// A runner whose child is `/bin/sh -c script`; the limits follow as
    /// positional parameters the script ignores.
    fn shell(script: &str) -> ChildRunner {
        ChildRunner::with_command("/bin/sh", &["-c", script, "sh"])
    }

    const REQUEST: RequestRef<'static> = RequestRef {
        engine: Engine::Jq,
        format: Format::Json,
        filter: ".",
        input: "1",
        max_output_bytes: 77,
    };

    async fn run(script: &str) -> Result<String, Failure> {
        shell(script).run(&REQUEST, &limits(10, 1024)).await
    }

    /// Whether process `pid` is gone or a zombie waiting to be reaped: in
    /// either case it runs no more. Linux only: it reads `/proc`.
    #[cfg(target_os = "linux")]
    fn has_ended(pid: u32) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat
                .rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        }
    }

    #[cfg(target_os = "linux")]
    fn pid_in(path: &std::path::Path) -> u32 {
        std::fs::read_to_string(path)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    /// Wait until `ready` holds, five seconds at most.
    async fn until(ready: impl Fn() -> bool) {
        let waited = tokio::time::timeout(Duration::from_secs(5), async {
            while !ready() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(waited.is_ok(), "the awaited state did not come");
    }

    /// A writer that refuses every write with one kind of error.
    struct Refusing(std::io::ErrorKind);

    impl AsyncWrite for Refusing {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(self.0.into()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// The reply of a child that exits with 0 is its output, or the
    /// engine's refusal.
    #[tokio::test]
    async fn the_reply_of_a_child_that_exits_0_is_read() {
        assert_eq!(run(r#"printf '{"Output":"ok"}'"#).await, Ok("ok".into()));
        assert_eq!(
            run(r#"printf '{"Invalid":"no"}'"#).await,
            Err(Failure::Invalid("no".into()))
        );
    }

    /// A call gives its share back before it returns, whether its child
    /// replied or was stopped: the next call never waits for the share of
    /// one that ended.
    #[tokio::test]
    async fn a_call_that_ended_gives_its_share_back_at_once() {
        for (script, ran) in [
            (r#"printf '{"Output":"ok"}'"#, Ok("ok".into())),
            (
                "while :; do printf 0123456789abcdef; done",
                Err(Failure::Bound(Bound::OutputTooLarge(77))),
            ),
        ] {
            let runner = shell(script);
            assert_eq!(runner.run(&REQUEST, &limits(10, 1024)).await, ran);
            assert_eq!(
                runner.budget.available_permits(),
                budget_permits(),
                "{script}"
            );
        }
    }

    /// A child that ended without reading the request closed the pipe: the
    /// write fails with a broken pipe, and the status of the child tells
    /// what happened. Any other error of the write fails the exchange.
    #[tokio::test]
    async fn only_a_broken_pipe_is_left_to_the_status_of_the_child() {
        assert!(matches!(
            send(Refusing(std::io::ErrorKind::BrokenPipe), vec![1]).await,
            Ok(())
        ));
        assert!(matches!(
            send(Refusing(std::io::ErrorKind::Other), vec![1]).await,
            Err(Exchange::Io(e)) if e.kind() == std::io::ErrorKind::Other
        ));
    }

    /// Nothing but exit 0 with one complete reply and nothing after it is a
    /// result; exit 101 is a panic of a build that unwinds.
    #[tokio::test]
    async fn anything_else_is_no_result() {
        for script in [
            r#"printf '{"Output":"ok"}'; exit 1"#,
            r#"printf '{"Output":"ok"} x'"#,
            r#"printf '{"Output":"ok"}{"Output":"again"}'"#,
            r#"printf '{"Output":'"#,
            r#"printf '{"Other":"ok"}'"#,
            "exit 0",
            "exit 2",
            "exit 65",
            "exit 71",
        ] {
            let ran = run(script).await;
            assert!(
                matches!(ran, Err(Failure::Unavailable(_))),
                "{script}: {ran:?}"
            );
        }
        assert_eq!(run("exit 101").await, Err(Failure::Bound(Bound::Panic)));
    }

    /// The signal says which bound: `SIGXCPU` the CPU, `SIGKILL` a kill not
    /// sent by the bridge; after an abort, what the runtime of the child
    /// wrote, found in the kept head of its standard error after kilobytes
    /// of other text. None of that text reaches the error.
    #[tokio::test]
    async fn the_signal_that_ended_a_child_names_the_bound() {
        for (script, bound) in [
            ("kill -XCPU $$", Bound::CpuTime(10)),
            ("kill -KILL $$", Bound::Killed),
            ("kill -SEGV $$", Bound::Crashed),
            (
                "printf 'memory allocation of 9 bytes failed\\n' >&2; kill -ABRT $$",
                Bound::Memory,
            ),
            (
                "printf '%06144d\\n' 0 >&2; printf 'memory allocation of 9 bytes failed\\n' >&2; kill -ABRT $$",
                Bound::Memory,
            ),
            (
                "printf \"thread 'filter' has overflowed its stack\\n\" >&2; kill -ABRT $$",
                Bound::Stack,
            ),
            (
                "printf \"thread 'filter' panicked at x\\n\" >&2; kill -ABRT $$",
                Bound::Panic,
            ),
        ] {
            assert_eq!(run(script).await, Err(Failure::Bound(bound)), "{script}");
        }
    }

    /// A child that does not reply in time is killed and reaped.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_child_past_its_time_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let script = format!("echo $$ > {}; exec /bin/sleep 30", pid_file.display());
        let started = std::time::Instant::now();
        let ran = shell(&script).run(&REQUEST, &limits(1, 1024)).await;
        assert_eq!(
            ran,
            Err(Failure::Bound(Bound::Deadline(Duration::from_secs(1))))
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(has_ended(pid_in(&pid_file)));
    }

    /// A reply past the cap stops the exchange: the child is killed. A reply
    /// of the cap exactly is read.
    #[tokio::test]
    async fn a_reply_past_the_cap_is_not_read_to_its_end() {
        let ran = run("while :; do printf 0123456789abcdef; done").await;
        assert_eq!(ran, Err(Failure::Bound(Bound::OutputTooLarge(77))));
        let reply = r#"printf '{"Output":"abc"}'"#;
        let cap = r#"{"Output":"abc"}"#.len();
        assert_eq!(
            shell(reply).run(&REQUEST, &limits(10, cap)).await,
            Ok("abc".into())
        );
        assert_eq!(
            shell(reply).run(&REQUEST, &limits(10, cap - 1)).await,
            Err(Failure::Bound(Bound::OutputTooLarge(77)))
        );
    }

    /// A child that writes far more than the kept head to its standard error
    /// is read to its end, not held by a full pipe, and its reply counts.
    #[tokio::test]
    async fn a_long_standard_error_holds_nothing() {
        let script = r#"i=0; while [ $i -lt 4096 ]; do printf '%064d\n' 0 >&2; i=$((i+1)); done; printf '{"Output":"ok"}'"#;
        assert_eq!(run(script).await, Ok("ok".into()));
    }

    /// The program of the runner of this process is this executable: run
    /// with `--list`, the test binary names this test.
    #[test]
    fn the_own_program_is_this_executable() {
        let listed = std::process::Command::new(own_program())
            .args([
                "--list",
                "--exact",
                "filter_process::runner::tests::the_own_program_is_this_executable",
            ])
            .output()
            .unwrap();
        let listed = String::from_utf8_lossy(&listed.stdout);
        assert!(
            listed.contains(
                "filter_process::runner::tests::the_own_program_is_this_executable: test"
            ),
            "{listed}"
        );
        assert_eq!(
            ChildSpec::bridge(own_program()).prefix,
            [OsString::from("filter-child")]
        );
    }

    /// The child gets no variable of the bridge, the one that keeps
    /// mimalloc under the memory limit, and `/` as its directory.
    #[tokio::test]
    async fn the_child_inherits_no_environment() {
        assert!(
            std::env::var_os("HOME").is_some(),
            "the test needs HOME set"
        );
        let script = r#"[ -z "$HOME" ] && [ "$MIMALLOC_ARENA_RESERVE" = 0 ] && [ "$(pwd)" = / ] || exit 9; printf '{"Output":"clean"}'"#;
        assert_eq!(run(script).await, Ok("clean".into()));
    }

    /// A child that reads none of a large request does not hold the bridge.
    #[tokio::test]
    async fn a_request_the_child_does_not_read_holds_nothing() {
        let input = "x".repeat(4 * 1024 * 1024);
        let request = RequestRef {
            input: &input,
            ..REQUEST
        };
        let ran = shell(r#"printf '{"Output":"ok"}'"#)
            .run(&request, &limits(10, 1024))
            .await;
        assert_eq!(ran, Ok("ok".into()));
    }

    /// Dropping the call kills its child, and its share of the budget goes
    /// back once the child is gone, not before.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_dropped_call_ends_its_child_then_gives_its_share_back() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let runner = shell(&format!(
            "echo $$ > {}; exec /bin/sleep 30",
            pid_file.display()
        ));
        let bounds = limits(30, 1024);
        let call = runner.run(&REQUEST, &bounds);
        assert!(
            tokio::time::timeout(Duration::from_millis(500), call)
                .await
                .is_err()
        );
        let pid = pid_in(&pid_file);
        let back = tokio::time::timeout(
            Duration::from_secs(5),
            runner.budget.acquire_many(MEMORY_BUDGET_MIB),
        )
        .await;
        assert!(back.is_ok(), "the share of process {pid} did not come back");
        assert!(
            has_ended(pid),
            "the share came back while process {pid} ran"
        );
    }

    /// A guard dropped while its child runs kills the child (`SIGKILL`: the
    /// child ignores `SIGTERM`) and keeps the share taken until the child is
    /// reaped.
    #[tokio::test]
    async fn a_guard_keeps_its_share_until_its_child_is_gone() {
        let budget = Arc::new(Semaphore::new(1));
        let share = Arc::clone(&budget).acquire_owned().await.unwrap();
        let child = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; exec /bin/sleep 30"])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        drop(Running {
            child: Some(child),
            share: Some(share),
        });
        assert_eq!(
            budget.available_permits(),
            0,
            "the share went back before the kill"
        );
        let back = tokio::time::timeout(Duration::from_secs(5), budget.acquire()).await;
        assert!(back.is_ok(), "the share did not come back after the kill");
    }

    /// Four children of the smallest share fill the budget: a fifth call
    /// waits up to its time bound, then is refused, and no child starts for
    /// it. Once they are gone the budget is whole again.
    #[tokio::test]
    async fn a_call_finds_no_share_for_the_whole_of_its_time() {
        let runner = Arc::new(shell("exec /bin/sleep 30"));
        let mut held = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let runner = Arc::clone(&runner);
            held.spawn(async move { runner.run(&REQUEST, &limits(30, 1024)).await });
        }
        until(|| runner.budget.available_permits() == 0).await;
        let started = std::time::Instant::now();
        let ran = runner.run(&REQUEST, &limits(1, 1024)).await;
        assert_eq!(ran, Err(Failure::Bound(Bound::Busy)));
        assert!(started.elapsed() >= Duration::from_secs(1));
        held.shutdown().await;
        let whole = tokio::time::timeout(
            Duration::from_secs(5),
            runner.budget.acquire_many(MEMORY_BUDGET_MIB),
        )
        .await;
        assert!(whole.is_ok(), "the budget did not come back whole");
    }

    /// A job whose share is the whole budget waits for every other child.
    /// The small child holds its share two seconds past the time bound of
    /// the whole job, whatever the time it takes to start: with as long a
    /// sleep as that bound, a loaded machine could give the share back just
    /// before the bound, and the whole job would then run past it.
    #[tokio::test]
    async fn a_job_at_the_ceiling_runs_alone() {
        let runner = Arc::new(shell(r#"sleep 3; printf '{"Output":"small"}'"#));
        let small = {
            let runner = Arc::clone(&runner);
            tokio::spawn(async move { runner.run(&REQUEST, &limits(10, 1024)).await })
        };
        until(|| runner.budget.available_permits() < budget_permits()).await;
        let whole = FilterLimits {
            share_mib: MEMORY_BUDGET_MIB,
            ..limits(1, 1024)
        };
        let ran = runner.run(&REQUEST, &whole).await;
        assert_eq!(ran, Err(Failure::Bound(Bound::Busy)));
        assert_eq!(small.await.unwrap(), Ok("small".into()));
        let whole = FilterLimits {
            share_mib: MEMORY_BUDGET_MIB,
            ..limits(10, 1024)
        };
        assert_eq!(
            shell(r#"printf '{"Output":"alone"}'"#)
                .run(&REQUEST, &whole)
                .await,
            Ok("alone".into())
        );
    }

    #[tokio::test]
    async fn a_program_that_does_not_start_is_no_result() {
        let runner = ChildRunner::with_command("/nonexistent/bridge-mcp", &["filter-child"]);
        let ran = runner.run(&REQUEST, &limits(10, 1024)).await;
        assert!(
            matches!(&ran, Err(Failure::Unavailable(detail)) if detail.contains("did not start")),
            "{ran:?}"
        );
    }

    /// The error of the call: the engine's message as it is, a bound as a
    /// fixed text, and of a child that could not run nothing but that it
    /// could not.
    #[test]
    fn a_failure_becomes_the_error_of_the_call() {
        let error = Failure::Invalid("jq filter parse error".into()).into_error(Engine::Jq);
        assert!(
            matches!(&error, BridgeError::McpInvalidRequest(m) if m == "jq filter parse error")
        );
        let error = Failure::Bound(Bound::Deadline(Duration::from_secs(20))).into_error(Engine::Yq);
        assert!(
            matches!(&error, BridgeError::McpInvalidRequest(m)
                if m == "yq_filter stopped: it ran past its time limit of 20 s"),
            "{error}"
        );
        let error = Failure::Unavailable("secret detail".into()).into_error(Engine::Jq);
        assert!(matches!(&error, BridgeError::Io(_)), "{error}");
        assert!(!error.to_string().contains("secret detail"), "{error}");
        let error = Failure::Bound(Bound::Busy).into_error(Engine::Jq);
        assert!(
            matches!(&error, BridgeError::Io(e) if e.kind() == std::io::ErrorKind::ResourceBusy),
            "no room is not the caller's fault: {error}"
        );
        assert!(error.to_string().contains("jq_filter not run"), "{error}");
        assert!(error.to_string().contains("retry later"), "{error}");
        let bounds = [
            Bound::Deadline(Duration::from_secs(3)),
            Bound::CpuTime(3),
            Bound::Memory,
            Bound::Stack,
            Bound::Panic,
            Bound::Crashed,
            Bound::Killed,
            Bound::OutputTooLarge(5),
            Bound::InputTooLarge(6),
            Bound::Busy,
        ];
        let texts: std::collections::BTreeSet<String> =
            bounds.iter().map(ToString::to_string).collect();
        assert_eq!(
            texts.len(),
            bounds.len(),
            "two bounds read the same: {texts:?}"
        );
    }
}
