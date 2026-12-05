//! Local daemon mode: one long-lived server that CLI invocations share.
//!
//! `bridge-mcp daemon start` serves an [`McpServer`] on a Unix domain socket.
//! `bridge-mcp tool …` finds the socket, connects, and forwards its
//! `tools/call`; the daemon's connection pool keeps the SSH handshakes
//! between invocations.
//!
//! The socket and its pid file are for one user, the one the daemon runs as,
//! and each side asks the kernel who the other is:
//!
//! - the default socket is in a directory only that user can enter
//!   ([`default_socket_path`]), never under `/tmp`;
//! - the daemon serves only peers of that user (or root), and replaces at its
//!   path only a socket that user left there ([`UnixSocketTransport::bind`]);
//! - the CLI writes a call only to a socket the kernel says that user serves
//!   (`cli::runner`);
//! - `daemon stop` signals only the process the kernel says listens on the
//!   socket, and only when the pid file records it as the daemon that holds
//!   its lock ([`stop_daemon`]).
//!
//! The daemon plugs a [`UnixSocketTransport`] into [`McpServer::serve`], as
//! stdio mode plugs in its own transport. Unlike stdio mode, it does not
//! reload its configuration: it is restarted after a change.

mod pidfile;

use std::ffi::OsStr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::config::Config;
use crate::error::{BridgeError, Result};
use crate::mcp::McpServer;
use crate::mcp::transport::unix_socket::UnixSocketTransport;

pub use pidfile::{DaemonStatus, PidFile};

/// The name of the daemon socket in its directory.
const SOCKET_NAME: &str = "bridge-mcp.sock";

/// The directory of the socket under the user's state directory.
const STATE_SUBDIR: &str = "bridge-mcp";

/// The longest socket path, in bytes. The address of a Unix socket holds 104
/// bytes on macOS and 108 on Linux, the final NUL included: one limit for
/// both, so that a path that works on one works on the other.
const MAX_SOCKET_PATH_BYTES: usize = 103;

/// How long a connection to a socket may take: to find out, before a daemon
/// starts, whether one already listens there, and to ask a daemon who it is
/// before it is stopped. A listener that accepts nothing fills its queue and
/// leaves a connection waiting; this is where the wait ends.
const CONNECT_PATIENCE: Duration = Duration::from_secs(5);

/// How long `daemon stop` waits for the daemon to release its lock after the
/// signal, and how often it looks. The daemon closes its sessions, drains its
/// audit log and closes its pools before it lets go.
const STOP_PATIENCE: Duration = Duration::from_secs(10);
const STOP_POLL: Duration = Duration::from_millis(100);

/// Where the daemon socket is when no `--socket-path` says.
#[derive(Debug, PartialEq, Eq)]
struct DefaultSocket {
    path: PathBuf,
    /// The directory this crate creates for the socket and keeps to the user:
    /// `Some` under the state directory, `None` under `XDG_RUNTIME_DIR`,
    /// which belongs to the login session.
    private_dir: Option<PathBuf>,
    /// An `XDG_RUNTIME_DIR` that was not used because users other than this
    /// one can enter it.
    passed_over: Option<PathBuf>,
}

/// The default socket for a process whose environment gives `runtime_dir` as
/// `XDG_RUNTIME_DIR` and whose state directory is `state_dir`, where
/// `private` says whether a directory is one only this user can enter.
///
/// A directory that is not an absolute path is not a directory to trust: an
/// empty or relative `XDG_RUNTIME_DIR` is ignored, as the XDG specification
/// asks. One that others can enter is passed over: under `WSLg` it is
/// `/mnt/wslg/runtime-dir`, mode `0777`, shared by every distribution.
fn socket_in(
    runtime_dir: Option<&OsStr>,
    state_dir: Option<&Path>,
    private: impl Fn(&Path) -> bool,
) -> Result<DefaultSocket> {
    let runtime_dir = runtime_dir.map(Path::new).filter(|dir| dir.is_absolute());
    let passed_over = runtime_dir
        .filter(|dir| !private(dir))
        .map(Path::to_path_buf);
    let runtime_dir = runtime_dir.filter(|_| passed_over.is_none());
    let state_dir = state_dir.filter(|dir| dir.is_absolute());
    let socket = if let Some(dir) = runtime_dir {
        DefaultSocket {
            path: dir.join(SOCKET_NAME),
            private_dir: None,
            passed_over,
        }
    } else if let Some(dir) = state_dir.map(|state| state.join(STATE_SUBDIR)) {
        DefaultSocket {
            path: dir.join(SOCKET_NAME),
            private_dir: Some(dir),
            passed_over,
        }
    } else {
        return Err(BridgeError::Config(
            "no directory of this user for the daemon socket: set XDG_RUNTIME_DIR \
             to a directory only this user can enter, or pass --socket-path"
                .to_string(),
        ));
    };
    if socket.path.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
        return Err(BridgeError::Config(format!(
            "the daemon socket path {} is longer than the {MAX_SOCKET_PATH_BYTES} bytes \
             a socket address holds: pass a shorter --socket-path",
            socket.path.display()
        )));
    }
    Ok(socket)
}

/// [`socket_in`] for this process.
fn default_socket() -> Result<DefaultSocket> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR");
    let state_dir =
        dirs::state_dir().or_else(|| dirs::home_dir().map(|home| home.join(".local/state")));
    socket_in(runtime_dir.as_deref(), state_dir.as_deref(), is_private_dir)
}

/// Whether `dir` is a directory only this user can enter. A symbolic link is
/// followed: it is the user's own layout.
fn is_private_dir(dir: &Path) -> bool {
    std::fs::metadata(dir).is_ok_and(|meta| {
        meta.is_dir() && only_for(meta.uid(), meta.mode(), crate::os::effective_uid())
    })
}

/// The socket path used when `--socket-path` is not given.
///
/// - `$XDG_RUNTIME_DIR/bridge-mcp.sock` when `XDG_RUNTIME_DIR` is an absolute
///   path to a directory this user owns and nobody else can enter: the
///   per-user directory a login session provides (`/run/user/<uid>`, mode
///   `0700`, emptied at logout).
/// - Otherwise `<state>/bridge-mcp/bridge-mcp.sock`, where `<state>` is
///   `$XDG_STATE_HOME` or `~/.local/state`. `daemon start` creates that
///   `bridge-mcp` directory with mode `0700`, and refuses to start in one
///   another user owns or can enter ([`prepare_default_socket`]). It must be
///   on storage of this machine: a home shared by several machines over NFS
///   would share the pid lock with them, not the socket.
///
/// No path under `/tmp` is chosen, and who the user is never comes from the
/// environment: a directory any user can write is one where any user can put
/// a socket first.
///
/// # Errors
///
/// Returns an error when neither directory is known, or when the path is too
/// long for a socket address.
pub fn default_socket_path() -> Result<PathBuf> {
    default_socket().map(|socket| socket.path)
}

/// [`default_socket_path`] for a daemon about to start: the directory this
/// crate creates for the socket is created, and checked.
///
/// # Errors
///
/// Returns the errors of [`default_socket_path`], and an error when the
/// directory cannot be created, belongs to another user, or lets another
/// user in.
pub fn prepare_default_socket() -> Result<PathBuf> {
    let socket = default_socket()?;
    if let Some(dir) = &socket.passed_over {
        tracing::warn!(
            runtime_dir = %dir.display(),
            socket = %socket.path.display(),
            "XDG_RUNTIME_DIR is a directory other users can enter: the daemon socket goes \
             under the state directory instead"
        );
    }
    if let Some(dir) = &socket.private_dir {
        ensure_private_dir(dir)?;
    }
    Ok(socket.path)
}

/// Whether a directory with this owner and mode is one only `me` can use.
#[expect(
    clippy::verbose_bit_mask,
    reason = "`0o077` names the group and other bits of a mode; `trailing_zeros() >= 6` hides it"
)]
fn only_for(owner: u32, mode: u32, me: u32) -> bool {
    owner == me && mode & 0o077 == 0
}

/// Create `dir` with mode `0700` if it is missing, and refuse it unless it is
/// a directory only this user can use.
///
/// A directory that exists is not changed: its mode is the user's decision,
/// and a daemon that silently closed a directory other things use would
/// break them. A symbolic link to such a directory is the user's own layout
/// and is followed.
fn ensure_private_dir(dir: &Path) -> Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| {
            BridgeError::Config(format!(
                "cannot create the directory of the daemon socket {}: {e}",
                dir.display()
            ))
        })?;
    let meta = std::fs::metadata(dir).map_err(BridgeError::Io)?;
    let me = crate::os::effective_uid();
    if !meta.is_dir() || !only_for(meta.uid(), meta.mode(), me) {
        return Err(BridgeError::Config(format!(
            "{} must be a directory that only uid {me} can use (chmod 700), \
             or pass --socket-path",
            dir.display()
        )));
    }
    Ok(())
}

/// What knocking on a socket found.
#[derive(Debug)]
pub(crate) enum Knock {
    /// A listener took the connection.
    Answered(tokio::net::UnixStream),
    /// A listener is there and took nothing: its queue is full (the system
    /// then refuses the connection at once), or the wait ran out.
    Busy,
    /// No socket at the path, or one nobody listens on.
    Nobody,
    /// The attempt failed for a reason that says neither.
    Failed(std::io::Error),
}

/// Try to connect to `socket_path`, for at most `patience`.
pub(crate) async fn knock(socket_path: &Path, patience: Duration) -> Knock {
    match tokio::time::timeout(patience, tokio::net::UnixStream::connect(socket_path)).await {
        Ok(Ok(stream)) => Knock::Answered(stream),
        Err(_) => Knock::Busy,
        Ok(Err(e)) => match e.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => Knock::Nobody,
            std::io::ErrorKind::WouldBlock => Knock::Busy,
            _ => Knock::Failed(e),
        },
    }
}

/// Refuse to start where something already answers on `socket_path`.
///
/// The pid lock keeps two daemons of this version apart. This keeps a daemon
/// from taking the socket of a listener that holds no lock: a daemon of
/// 8.0.0 or earlier, or another program. It runs before the lock is taken,
/// so that a start refused here leaves that listener's pid file as it was.
/// A socket nobody listens on is left to [`UnixSocketTransport::bind`],
/// which replaces it only if it is a socket of this user. A socket that
/// cannot be asked is not replaced either.
async fn refuse_if_listening(socket_path: &Path) -> Result<()> {
    match knock(socket_path, CONNECT_PATIENCE).await {
        Knock::Nobody => Ok(()),
        Knock::Answered(_) | Knock::Busy => Err(BridgeError::Config(format!(
            "something is already listening on {}: stop it first, or pass \
             a different --socket-path",
            socket_path.display()
        ))),
        Knock::Failed(e) => Err(BridgeError::Config(format!(
            "cannot tell whether something listens on {}: {e}",
            socket_path.display()
        ))),
    }
}

/// Start the daemon listening on `socket_path`.
///
/// Blocks until the process receives `SIGINT` (Ctrl+C) or `SIGTERM`.
///
/// # Errors
///
/// Returns an error if:
/// - Another daemon holds the pid lock, or something listens on the socket.
/// - The socket path holds something that is not a socket of this user, or
///   cannot be bound (permissions, parent directory missing).
/// - The underlying `McpServer` fails to start (config load error).
pub async fn run_daemon(config: Arc<Config>, socket_path: &Path) -> Result<()> {
    // 1. A listener is not replaced, whether it holds a lock or not.
    refuse_if_listening(socket_path).await?;

    // 2. Take the pid lock, held until this function returns: one daemon of
    //    this version per socket, and the record `daemon stop` reads.
    let _pid_file = PidFile::acquire(socket_path)?;

    // 3. Build the shared McpServer. The audit writer task is passed
    //    through to `serve()` so it runs under the same lifecycle as
    //    every other global worker (cleanup, config watcher).
    let (server, audit_task) = McpServer::new((*config).clone());
    let server = Arc::new(server);

    // 4. Bind the Unix socket listener and hook SIGINT and SIGTERM to its
    //    shutdown token, so that both unwind the serve loop: the audit drain,
    //    the pool `close_all`s and the socket cleanup. SIGTERM is the signal
    //    `daemon stop` sends.
    let transport = UnixSocketTransport::bind(socket_path)?;
    let shutdown_token = transport.shutdown_token();
    tokio::spawn(async move {
        crate::mcp::transport::shutdown_signal().await;
        shutdown_token.cancel();
    });

    tracing::info!(
        path = %socket_path.display(),
        "Daemon listening for CLI connections"
    );

    // 5. Run the unified serve loop. This consumes the transport,
    //    which removes the socket file on shutdown as part of its
    //    `shutdown()` implementation.
    server.serve(transport, audit_task, None).await?;

    tracing::info!("Daemon stopped");
    Ok(())
}

/// The process the kernel reports at the other end of a connection to the
/// daemon socket: the one that listens on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Listener {
    uid: u32,
    /// `None` on a system that does not report the pid of a peer.
    pid: Option<i32>,
}

/// What `daemon stop` does about `socket_path`, from who listens on it and
/// what its pid file says.
///
/// `Ok` is the pid to signal. It is the pid the kernel reports for the
/// listener, never one read from a file alone: the signal goes out only when
/// that process runs as this user (`me`) and the pid file records the same
/// pid under a lock that is held. Each of the two says what the other cannot:
/// the kernel, that the process is alive and listens here; the lock, that it
/// is a daemon of this crate and not another program on a socket path given
/// by mistake.
fn stop_decision(
    listener: Option<Listener>,
    status: &DaemonStatus,
    me: u32,
    socket_path: &Path,
) -> std::result::Result<u32, String> {
    let socket = socket_path.display();
    let pid_file = pidfile::pid_path_for(socket_path);
    let pid_file = pid_file.display();
    let Some(listener) = listener else {
        return Err(match status {
            DaemonStatus::NotRunning => {
                format!(
                    "No daemon is running: nothing listens on {socket} and {pid_file} is absent"
                )
            }
            DaemonStatus::Stale { pid } => {
                format!("Daemon (PID {pid}) is not running; removed stale PID file {pid_file}")
            }
            DaemonStatus::Running { pid, .. } => format!(
                "nothing listens on {socket}, yet a process holds the lock of {pid_file} \
                 (the file shows PID {pid}). A daemon that is starting has not bound its \
                 socket yet: retry. Otherwise `lsof {pid_file}` names the process that \
                 holds the lock"
            ),
        });
    };
    if listener.uid != me {
        return Err(format!(
            "{socket} is served by uid {}, not by a daemon of this user (uid {me})",
            listener.uid
        ));
    }
    // `0` is what Linux reports for a listener in another pid namespace (a
    // container, another WSL distribution): a pid of nothing here.
    let Some(pid) = listener
        .pid
        .filter(|pid| *pid > 0)
        .and_then(|pid| u32::try_from(pid).ok())
    else {
        return Err(format!(
            "this system does not say which process listens on {socket}: it may run in \
             another pid namespace (a container, another WSL distribution), and is stopped \
             from there"
        ));
    };
    match status {
        DaemonStatus::Running { pid: recorded, .. } if *recorded == pid => Ok(pid),
        _ => Err(format!(
            "PID {pid} listens on {socket}, but {pid_file} does not record it as the daemon \
             that holds its lock, so it was not signalled. If it is a daemon started by \
             bridge-mcp 8.0.0 or earlier (`ps -p {pid}` says), stop it with `kill {pid}`"
        )),
    }
}

/// Who listens on `socket_path`, if anything does.
async fn listener_of(socket_path: &Path) -> Result<Option<Listener>> {
    let stream = match knock(socket_path, CONNECT_PATIENCE).await {
        Knock::Answered(stream) => stream,
        Knock::Nobody => return Ok(None),
        Knock::Busy => {
            return Err(BridgeError::Config(format!(
                "{} did not take a connection, so who listens on it is not known",
                socket_path.display()
            )));
        }
        Knock::Failed(e) => return Err(BridgeError::Io(e)),
    };
    let peer = stream.peer_cred().map_err(BridgeError::Io)?;
    Ok(Some(Listener {
        uid: peer.uid(),
        pid: peer.pid(),
    }))
}

/// Stop the daemon that listens on `socket_path`: send it `SIGTERM`, and
/// wait until it has released its pid lock, which it does last.
///
/// # Errors
///
/// Returns an error, and signals nothing, unless a process of this user
/// listens on the socket and the pid file records it as the daemon holding
/// its lock. Returns an error too when the daemon still
/// holds its lock ten seconds after the signal.
pub async fn stop_daemon(socket_path: &Path) -> Result<()> {
    let listener = listener_of(socket_path).await?;
    let status = PidFile::status(socket_path)?;
    let me = crate::os::effective_uid();
    let pid = match stop_decision(listener, &status, me, socket_path) {
        Ok(pid) => pid,
        Err(why) => {
            if listener.is_none() && matches!(status, DaemonStatus::Stale { .. }) {
                PidFile::remove_stale(socket_path);
            }
            return Err(BridgeError::Config(why));
        }
    };

    crate::os::terminate(pid)
        .map_err(|e| BridgeError::Config(format!("cannot signal the daemon (PID {pid}): {e}")))?;
    tracing::info!(pid, "Sent SIGTERM to daemon");

    released(pid, || PidFile::status(socket_path)).await
}

/// Wait until `status` no longer reports the daemon as running: asked every
/// [`STOP_POLL`], for [`STOP_PATIENCE`] at most after the signal sent to
/// `pid`.
async fn released(pid: u32, mut status: impl FnMut() -> Result<DaemonStatus>) -> Result<()> {
    let asked = tokio::time::Instant::now();
    loop {
        if !matches!(status()?, DaemonStatus::Running { .. }) {
            return Ok(());
        }
        if asked.elapsed() >= STOP_PATIENCE {
            return Err(BridgeError::Config(format!(
                "SIGTERM was sent to the daemon (PID {pid}), which is still shutting down \
                 after {} s",
                STOP_PATIENCE.as_secs()
            )));
        }
        tokio::time::sleep(STOP_POLL).await;
    }
}

/// Report the current daemon status (running, stopped, stale PID file).
///
/// # Errors
///
/// Returns an error when the PID file cannot be opened or is not a regular
/// file of this user with no other name.
pub fn daemon_status(socket_path: &Path) -> Result<DaemonStatus> {
    PidFile::status(socket_path)
}

/// Whether something listens on `socket_path`: what `daemon status` adds
/// when no daemon holds the lock, for a listener that holds none (a daemon of
/// bridge-mcp 8.0.0 or earlier, or another program).
pub async fn something_listens(socket_path: &Path) -> bool {
    matches!(
        knock(socket_path, CONNECT_PATIENCE).await,
        Knock::Answered(_) | Knock::Busy
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use tempfile::TempDir;

    fn socket(path: &str, private_dir: Option<&str>) -> DefaultSocket {
        DefaultSocket {
            path: PathBuf::from(path),
            private_dir: private_dir.map(PathBuf::from),
            passed_over: None,
        }
    }

    /// Every directory reads as one only this user can enter.
    fn all_private(_: &Path) -> bool {
        true
    }

    /// The runtime directory of the session first, then a directory of this
    /// crate under the state directory. Never `/tmp`, whatever the
    /// environment holds: with neither directory there is no default.
    #[test]
    fn the_socket_is_in_the_runtime_dir_then_under_the_state_dir_and_never_in_tmp() {
        let state = Path::new("/home/u/.local/state");
        let runtime = |dir: &'static str| Some(OsStr::new(dir));

        assert_eq!(
            socket_in(runtime("/run/user/1000"), Some(state), all_private).unwrap(),
            socket("/run/user/1000/bridge-mcp.sock", None)
        );
        let under_state = socket(
            "/home/u/.local/state/bridge-mcp/bridge-mcp.sock",
            Some("/home/u/.local/state/bridge-mcp"),
        );
        // Unset, empty and relative read the same: not a directory to trust.
        for ignored in [None, runtime(""), runtime("run/user/1000"), runtime(".")] {
            assert_eq!(
                socket_in(ignored, Some(state), all_private).unwrap(),
                under_state
            );
        }

        for (runtime_dir, state_dir) in [
            (None, None),
            (runtime(""), None),
            (None, Some(Path::new("relative/state"))),
        ] {
            let error = socket_in(runtime_dir, state_dir, all_private)
                .unwrap_err()
                .to_string();
            assert!(error.contains("--socket-path"), "{error}");
        }
    }

    /// A runtime directory others can enter is passed over for the state
    /// directory, and named so that `daemon start` can say so. With no state
    /// directory there is no default.
    #[test]
    fn a_runtime_dir_others_can_enter_is_passed_over() {
        let state = Path::new("/home/u/.local/state");
        let wslg = OsStr::new("/mnt/wslg/runtime-dir");
        let only_runtime = |dir: &Path| dir != Path::new(wslg);

        let found = socket_in(Some(wslg), Some(state), only_runtime).unwrap();
        assert_eq!(
            found,
            DefaultSocket {
                passed_over: Some(PathBuf::from(wslg)),
                ..socket(
                    "/home/u/.local/state/bridge-mcp/bridge-mcp.sock",
                    Some("/home/u/.local/state/bridge-mcp"),
                )
            }
        );
        let error = socket_in(Some(wslg), None, only_runtime)
            .unwrap_err()
            .to_string();
        assert!(error.contains("only this user can enter"), "{error}");
    }

    /// The test of a runtime directory on the disk: a directory of this user
    /// that nobody else enters, through a link too. Not a loose one, not a
    /// file, not a path where nothing is.
    #[test]
    fn a_private_dir_is_a_directory_of_this_user_that_nobody_else_enters() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("runtime");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(is_private_dir(&dir));
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(is_private_dir(&link));

        for loose in [0o777, 0o755, 0o710] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(loose)).unwrap();
            assert!(!is_private_dir(&dir), "{loose:o}");
        }
        let file = tmp.path().join("file");
        std::fs::write(&file, b"").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!is_private_dir(&file));
        assert!(!is_private_dir(&tmp.path().join("absent")));
    }

    /// A path a socket address cannot hold is refused here, with the way
    /// out, not at the bind with an error of the system. 103 bytes fit.
    #[test]
    fn a_default_path_too_long_for_a_socket_address_is_refused() {
        // "/" + padding + "/bridge-mcp.sock" (16 bytes).
        let dir_of = |len: usize| format!("/{}", "d".repeat(len - 17));
        let fits = dir_of(MAX_SOCKET_PATH_BYTES);
        let found = socket_in(Some(OsStr::new(&fits)), None, all_private).unwrap();
        assert_eq!(found.path.as_os_str().len(), MAX_SOCKET_PATH_BYTES);

        let too_long = dir_of(MAX_SOCKET_PATH_BYTES + 1);
        let error = socket_in(Some(OsStr::new(&too_long)), None, all_private)
            .unwrap_err()
            .to_string();
        assert!(error.contains("shorter --socket-path"), "{error}");
    }

    /// The default of this process ends with the socket's name, and is in no
    /// directory every user can write.
    #[test]
    fn the_default_socket_of_this_process_is_not_under_tmp() {
        if let Ok(path) = default_socket_path() {
            assert_eq!(path.file_name(), Some(OsStr::new(SOCKET_NAME)));
            assert!(path.is_absolute());
            assert!(
                !path.starts_with("/tmp") && !path.starts_with("/var/tmp"),
                "{}",
                path.display()
            );
        }
    }

    /// The directory is created `0700`, parents included, and an existing
    /// one is used only if this user alone can enter it.
    #[test]
    fn the_socket_directory_is_created_private_and_a_loose_one_is_refused() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("state").join("bridge-mcp");
        ensure_private_dir(&dir).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(dir.parent().unwrap()), 0o700);
        ensure_private_dir(&dir).unwrap();

        for loose in [0o750, 0o705, 0o701, 0o777] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(loose)).unwrap();
            let error = ensure_private_dir(&dir).unwrap_err().to_string();
            assert!(error.contains("chmod 700"), "{loose:o}: {error}");
            assert_eq!(mode(&dir), loose, "the directory is not changed");
        }

        // A link the user made to a private directory is the user's layout.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        ensure_private_dir(&link).unwrap();

        // A file where the directory should be is not one.
        let file = tmp.path().join("file");
        std::fs::write(&file, b"").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(ensure_private_dir(&file).is_err());
    }

    /// No second user exists in a test: the rule is read on the owner and
    /// the mode it is given.
    #[test]
    fn a_directory_is_private_when_this_user_owns_it_and_nobody_else_enters() {
        assert!(only_for(1000, 0o700, 1000));
        assert!(only_for(1000, 0o40_700, 1000));
        assert!(only_for(1000, 0o500, 1000));
        assert!(!only_for(1001, 0o700, 1000), "of another user");
        assert!(!only_for(0, 0o700, 1000), "of root");
        for mode in [0o710, 0o701, 0o770, 0o707, 0o740, 0o704] {
            assert!(!only_for(1000, mode, 1000), "{mode:o}");
        }
    }

    #[test]
    fn test_daemon_status_returns_not_running_for_absent_socket() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("never-existed.sock");
        // Public wrapper delegates to PidFile::status.
        let status = daemon_status(&sock).expect("status read must succeed");
        assert_eq!(status, DaemonStatus::NotRunning);
    }

    const ME: u32 = 1000;

    fn running(pid: u32) -> DaemonStatus {
        DaemonStatus::Running {
            pid,
            socket: PathBuf::from("/run/user/1000/bridge-mcp.sock"),
        }
    }

    fn decision(
        listener: Option<Listener>,
        status: &DaemonStatus,
    ) -> std::result::Result<u32, String> {
        stop_decision(
            listener,
            status,
            ME,
            Path::new("/run/user/1000/bridge-mcp.sock"),
        )
    }

    /// The one case that signals: a process of this user listens, and the
    /// pid file records that same pid under a lock that is held.
    #[test]
    fn stop_signals_the_listener_the_kernel_reports_when_the_lock_records_it() {
        let listener = Some(Listener {
            uid: ME,
            pid: Some(4242),
        });
        assert_eq!(decision(listener, &running(4242)), Ok(4242));
    }

    /// Everything else signals nothing, and says why.
    #[test]
    fn stop_signals_nothing_unless_the_kernel_and_the_lock_agree() {
        let me = |pid| {
            Some(Listener {
                uid: ME,
                pid: Some(pid),
            })
        };
        let refused: Vec<(&str, Option<Listener>, DaemonStatus, &str)> = vec![
            (
                "the listener is another user's",
                Some(Listener {
                    uid: ME + 1,
                    pid: Some(4242),
                }),
                running(4242),
                "served by uid 1001",
            ),
            (
                "the listener is root's",
                Some(Listener {
                    uid: 0,
                    pid: Some(4242),
                }),
                running(4242),
                "served by uid 0",
            ),
            (
                "the file records another pid",
                me(4242),
                running(4243),
                "PID 4242 listens",
            ),
            (
                "the file is held and shows no pid",
                me(4242),
                running(0),
                "was not signalled",
            ),
            (
                "nobody holds the lock: a daemon of 8.0.0, or another program",
                me(4242),
                DaemonStatus::Stale { pid: 4242 },
                "`kill 4242`",
            ),
            (
                "there is no pid file",
                me(4242),
                DaemonStatus::NotRunning,
                "was not signalled",
            ),
            (
                "the system does not report the pid",
                Some(Listener { uid: ME, pid: None }),
                running(4242),
                "does not say which process",
            ),
            (
                "the reported pid is not one",
                me(-1),
                running(4242),
                "does not say which process",
            ),
            (
                "the listener runs in another pid namespace",
                me(0),
                running(4242),
                "another pid namespace",
            ),
            (
                "nothing listens and nothing is recorded",
                None,
                DaemonStatus::NotRunning,
                "No daemon is running",
            ),
            (
                "nothing listens and the file is left behind",
                None,
                DaemonStatus::Stale { pid: 4242 },
                "is not running; removed stale PID file",
            ),
            (
                "nothing listens and the lock is held",
                None,
                running(4242),
                "`lsof",
            ),
        ];
        for (case, listener, status, said) in refused {
            let why = decision(listener, &status).expect_err(case);
            assert!(why.contains(said), "{case}: {why}");
            // A command to signal is offered only for the pid the kernel
            // reports for a listener, never for one a file shows.
            let reported = listener.and_then(|l| l.pid).filter(|pid| *pid > 0);
            match reported {
                Some(pid) if why.contains("kill") => {
                    assert!(why.contains(&format!("`kill {pid}`")), "{case}: {why}");
                }
                Some(_) => {}
                None => assert!(!why.contains("kill"), "{case}: {why}"),
            }
        }
    }

    /// With nothing at the socket, `stop` signals nobody and removes the
    /// file a daemon left behind, even when that file shows the pid of a
    /// live process: here, a child that must still run afterwards.
    #[tokio::test]
    async fn stop_signals_nobody_from_a_pid_file_alone() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("gone.sock");
        let pid_path = pidfile::pid_path_for(&sock);
        let mut bystander = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        std::fs::write(&pid_path, format!("{}\n", bystander.id())).unwrap();

        let error = stop_daemon(&sock).await.unwrap_err().to_string();
        assert!(
            error.contains("is not running; removed stale PID file"),
            "{error}"
        );
        assert!(!pid_path.exists());
        assert!(
            bystander.try_wait().unwrap().is_none(),
            "the process the file named was not signalled"
        );
        bystander.kill().unwrap();
        bystander.wait().unwrap();

        let error = stop_daemon(&sock).await.unwrap_err().to_string();
        assert!(error.contains("No daemon is running"), "{error}");
    }

    /// A listener of this user that holds no pid lock (another program, or a
    /// daemon of 8.0.0) is not signalled: here the listener is this test
    /// process, which a signal would end.
    #[tokio::test]
    async fn stop_does_not_signal_a_listener_that_holds_no_lock() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("other.sock");
        let _listener = tokio::net::UnixListener::bind(&sock).unwrap();

        let error = stop_daemon(&sock).await.unwrap_err().to_string();
        assert!(error.contains("was not signalled"), "{error}");
        assert!(
            error.contains(&format!("PID {} listens", std::process::id())),
            "the kernel reports who listens: {error}"
        );
    }

    /// A stop that signals nothing because the listener holds no lock leaves
    /// the pid file at the path as it was: a daemon of 8.0.0 holds no lock,
    /// and its pid file is where its pid is written.
    #[tokio::test]
    async fn a_stop_refused_over_a_listener_leaves_its_pid_file() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("old.sock");
        let _listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let pid_path = pidfile::pid_path_for(&sock);
        let shown = std::process::id().to_string();
        std::fs::write(&pid_path, &shown).unwrap();

        let error = stop_daemon(&sock).await.unwrap_err().to_string();
        assert!(error.contains("was not signalled"), "{error}");
        assert_eq!(std::fs::read_to_string(&pid_path).unwrap(), shown);
    }

    /// After the signal, a stop returns as soon as the daemon no longer holds
    /// its lock, asking every `STOP_POLL`, and reports a daemon that still
    /// holds it once `STOP_PATIENCE` has passed.
    #[tokio::test(start_paused = true)]
    async fn a_stop_waits_until_the_daemon_releases_its_lock() {
        for (running_polls, then, waited) in [
            (0_u32, DaemonStatus::NotRunning, Duration::ZERO),
            (
                3,
                DaemonStatus::Stale { pid: 42 },
                Duration::from_millis(300),
            ),
        ] {
            let mut polls = 0_u32;
            let start = tokio::time::Instant::now();
            released(42, || {
                polls = polls.saturating_add(1);
                Ok(if polls <= running_polls {
                    running(42)
                } else {
                    then.clone()
                })
            })
            .await
            .unwrap();
            assert_eq!(polls, running_polls.saturating_add(1));
            assert_eq!(start.elapsed(), waited);
        }

        let mut polls = 0_u32;
        let start = tokio::time::Instant::now();
        let error = released(42, || {
            polls = polls.saturating_add(1);
            Ok(running(42))
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("(PID 42), which is still shutting down after 10 s"),
            "{error}"
        );
        assert_eq!(start.elapsed(), STOP_PATIENCE);
        assert_eq!(polls, 101, "one poll at the signal, then one every 100 ms");
    }

    /// A daemon does not take the place of something that answers on its
    /// socket, with or without a pid lock, and leaves it listening.
    #[tokio::test]
    async fn a_daemon_does_not_start_where_something_already_listens() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("taken.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        assert!(something_listens(&sock).await);

        let error = run_daemon(Arc::new(Config::default()), &sock)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("already listening"), "{error}");

        let _client = tokio::net::UnixStream::connect(&sock).await.unwrap();
        listener.accept().await.unwrap();
        assert!(
            !pidfile::pid_path_for(&sock).exists(),
            "the refused daemon left no pid file"
        );
    }

    /// A start refused over a daemon of 8.0.0 leaves that daemon's pid file
    /// as it was: its digits, its mode, its place. Taking the lock first
    /// replaced the file and then removed it.
    #[tokio::test]
    async fn a_refused_start_leaves_the_pid_file_of_the_listener_as_it_was() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("old.sock");
        let _listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let pid_path = pidfile::pid_path_for(&sock);
        std::fs::write(&pid_path, "4242").unwrap();
        std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let before = std::fs::metadata(&pid_path).unwrap().ino();

        let error = run_daemon(Arc::new(Config::default()), &sock)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("already listening"), "{error}");

        let after = std::fs::metadata(&pid_path).unwrap();
        assert_eq!(after.ino(), before);
        assert_eq!(after.permissions().mode() & 0o777, 0o644);
        assert_eq!(std::fs::read_to_string(&pid_path).unwrap(), "4242");
        assert!(!something_listens(&tmp.path().join("absent.sock")).await);
    }

    /// A socket nobody answers on does not stop the start: absent, or left
    /// behind by a daemon that is gone.
    #[tokio::test]
    async fn a_socket_nobody_answers_on_does_not_refuse_the_start() {
        let tmp = TempDir::new().unwrap();
        let absent = tmp.path().join("absent.sock");
        refuse_if_listening(&absent).await.unwrap();

        let left = tmp.path().join("left.sock");
        drop(std::os::unix::net::UnixListener::bind(&left).unwrap());
        // A child another test forks may hold the listener open for an
        // instant: the socket is refused only while that lasts.
        let mut refused = true;
        for _ in 0..50 {
            refused = refuse_if_listening(&left).await.is_err();
            if !refused {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!refused);
    }

    /// A listener that accepts nothing fills its queue, and the system then
    /// turns a connection away at once. That is a listener all the same: a
    /// daemon does not replace its socket, and `stop` signals nobody.
    #[tokio::test]
    async fn a_listener_with_a_full_queue_is_a_listener() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("full.sock");
        let socket = tokio::net::UnixSocket::new_stream().unwrap();
        socket.bind(&sock).unwrap();
        let _listener = socket.listen(1).unwrap();
        // Connections nobody accepts, until one is turned away.
        let mut queued = Vec::new();
        let mut full = false;
        for _ in 0..16 {
            match knock(&sock, CONNECT_PATIENCE).await {
                Knock::Answered(stream) => queued.push(stream),
                Knock::Busy => {
                    full = true;
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(full, "the queue of the listener never filled");

        let error = refuse_if_listening(&sock).await.unwrap_err().to_string();
        assert!(error.contains("already listening"), "{error}");

        let error = stop_daemon(&sock).await.unwrap_err().to_string();
        assert!(error.contains("did not take a connection"), "{error}");
    }

    /// What cannot be asked is not taken for an empty place.
    #[tokio::test]
    async fn a_socket_that_cannot_be_asked_is_not_replaced() {
        let tmp = TempDir::new().unwrap();
        let through_a_file = tmp.path().join("file").join("daemon.sock");
        std::fs::write(tmp.path().join("file"), b"").unwrap();

        assert!(matches!(
            knock(&through_a_file, CONNECT_PATIENCE).await,
            Knock::Failed(_)
        ));
        let error = refuse_if_listening(&through_a_file)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("cannot tell whether"), "{error}");
    }
}
