//! The pid file of the daemon: a lock, and the pid of who holds it.
//!
//! A daemon holds an exclusive lock (`flock(2)`, through
//! [`std::fs::File::try_lock`]) on the file next to its socket
//! (`<socket>.pid`) for as long as it runs, and writes its pid in it. The
//! kernel releases the lock when the process ends, however it ends. So the
//! lock is what says a daemon runs, not the pid in the file: that pid
//! outlives a daemon that was killed, and may by then name another process.
//!
//! - **One daemon per socket**: [`PidFile::acquire`] fails while another
//!   process holds the lock.
//! - **`daemon status`**: [`PidFile::status`] reads the lock, and shows the
//!   pid.
//!
//! Nothing here sends a signal: `daemon stop` asks the kernel which process
//! listens on the socket (`super::stop_daemon`) and uses this file as the
//! record that this process is a daemon.
//!
//! The file is opened without following a symbolic link, and is used only if
//! it is a regular file of the user this process runs as with no other name:
//! a link put at the path leads to a file of this user elsewhere, which is
//! never locked, emptied or written.

use std::fs::{File, Metadata, TryLockError};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{BridgeError, Result};

/// A pid and its newline hold in far fewer bytes. The rest of a larger file is
/// not read.
const MAX_PID_BYTES: u64 = 32;

/// How many times [`PidFile::acquire`] opens the file before it gives up. A
/// round is lost when the file it opened is no longer the one at the path (a
/// daemon that was stopping removed it), or when it replaced a file others
/// could open.
const ACQUIRE_ROUNDS: usize = 3;

/// How many times a lock that is held is asked for again, and how long apart.
/// `daemon status` and `daemon stop` hold a shared lock for the time of a
/// system call to read the state; a daemon holds its lock for its life. The
/// second wait tells them apart.
const LOCK_ATTEMPTS: usize = 5;
const LOCK_PAUSE: Duration = Duration::from_millis(20);

/// Derive the PID file path from a socket path.
///
/// Appends `.pid` to the socket path so the two files live side by side.
#[must_use]
pub(super) fn pid_path_for(socket_path: &Path) -> PathBuf {
    let mut name = socket_path.as_os_str().to_os_string();
    name.push(".pid");
    PathBuf::from(name)
}

/// Status reported by [`super::daemon_status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonStatus {
    /// No PID file — the daemon is not running (or was never started).
    NotRunning,
    /// A process holds the lock of the PID file, which shows `pid`.
    Running { pid: u32, socket: PathBuf },
    /// The PID file is there and nobody holds its lock: the daemon that wrote
    /// `pid` in it ended without removing it. `0` when the file shows no pid.
    Stale { pid: u32 },
}

/// The error for a pid file this process will not use.
fn unusable(path: &Path, why: &dyn std::fmt::Display) -> BridgeError {
    BridgeError::Config(format!("cannot use the pid file {}: {why}", path.display()))
}

/// What `file` is, if it is a regular file of the user this process runs as,
/// and has no name but the pid path.
///
/// Read on the open handle, so it describes the file that is locked and
/// written, whatever is done to the path meanwhile. A second name is a hard
/// link someone put at the path, to a file of this user (a `.netrc`, a shell
/// profile) that the daemon would otherwise empty.
fn owned(file: &File, path: &Path) -> Result<Metadata> {
    let meta = file.metadata().map_err(BridgeError::Io)?;
    let me = crate::os::effective_uid();
    if !meta.is_file() || meta.uid() != me || meta.nlink() > 1 {
        return Err(unusable(
            path,
            &format_args!("it is not a regular file of uid {me} with no other name"),
        ));
    }
    Ok(meta)
}

/// Whether users other than the owner may open the file `meta` describes.
fn others_may_open(meta: &Metadata) -> bool {
    meta.mode() & 0o077 != 0
}

/// Whether the file `meta` describes is the one at `path` now.
fn is_at(meta: &Metadata, path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|found| found.dev() == meta.dev() && found.ino() == meta.ino())
}

/// The pid `file` shows, `0` when it shows none.
///
/// For display only. A file written by 8.0.0 or earlier holds the digits
/// alone, a later one ends with a newline.
fn shown_pid(file: &File) -> u32 {
    let mut text = String::new();
    // What could not be read shows no pid.
    let _ = file.take(MAX_PID_BYTES).read_to_string(&mut text);
    text.trim().parse().unwrap_or(0)
}

/// Whether `file` is locked now by somebody else, for a lock `ask` takes.
///
/// `Ok(false)` leaves the lock `ask` took on `file`, until it is unlocked or
/// closed.
fn held_by_another(ask: impl Fn() -> std::result::Result<(), TryLockError>) -> Result<bool> {
    match ask() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(BridgeError::Io(e)),
    }
}

/// Whether the lock `ask` takes is still held by somebody else after
/// [`LOCK_ATTEMPTS`] asks, with a `pause` between two asks and none before the
/// first.
///
/// `Ok(false)` leaves the lock `ask` took, as [`held_by_another`] does.
fn still_held(
    ask: impl Fn() -> std::result::Result<(), TryLockError>,
    mut pause: impl FnMut(),
) -> Result<bool> {
    for attempt in 0..LOCK_ATTEMPTS {
        if attempt > 0 {
            pause();
        }
        if !held_by_another(&ask)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// RAII guard holding the daemon's lock.
///
/// [`Self::acquire`] takes the lock and writes the pid; dropping the guard
/// removes the file and releases the lock.
#[derive(Debug)]
pub struct PidFile {
    path: PathBuf,
    /// The handle that holds the lock: closing it releases the lock.
    file: File,
}

impl PidFile {
    /// Take the daemon's lock next to `socket_path` and write this process's
    /// pid in the file.
    ///
    /// A file nobody holds is one a daemon left behind, and is taken over. If
    /// users other than this one could open it (a file written by 8.0.0 or
    /// earlier is `0644`), it is replaced before its lock is asked for: a
    /// handle they hold would outlive a change of mode, and with it they
    /// could hold the lock and keep every daemon out.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Another daemon holds the lock.
    /// - The path holds a symbolic link, a file with another name, or
    ///   something that is not a regular file of this user.
    /// - The file cannot be created (permission denied, parent directory
    ///   missing).
    pub fn acquire(socket_path: &Path) -> Result<Self> {
        let path = pid_path_for(socket_path);
        for _ in 0..ACQUIRE_ROUNDS {
            let file =
                crate::os::open_private_file(&path, true).map_err(|e| unusable(&path, &e))?;
            let meta = owned(&file, &path)?;
            if others_may_open(&meta) {
                if is_at(&meta, &path) {
                    tracing::warn!(
                        path = %path.display(),
                        "Replacing a pid file that other users could open"
                    );
                    crate::os::remove_if_present(&path).map_err(BridgeError::Io)?;
                }
                continue;
            }
            if Self::held_after_waiting(&file)? {
                return Err(BridgeError::Config(format!(
                    "Another daemon is already running (PID {}). \
                     Use `bridge-mcp daemon stop` to stop it, or pass \
                     a different --socket-path.",
                    shown_pid(&file)
                )));
            }
            // The lock is this process's from here. What the file showed is
            // the pid of a daemon that is gone: erased first, so that nobody
            // reads it under this lock.
            file.set_len(0).map_err(BridgeError::Io)?;
            if !is_at(&meta, &path) {
                continue;
            }
            (&file)
                .write_all(format!("{}\n", std::process::id()).as_bytes())
                .map_err(BridgeError::Io)?;
            tracing::debug!(path = %path.display(), "PID lock acquired");
            return Ok(Self { path, file });
        }
        Err(unusable(
            &path,
            &"it kept being replaced while this daemon started",
        ))
    }

    /// Whether another process still holds the lock of `file` once the time
    /// of a reader's look has passed. `false` leaves this process holding it,
    /// exclusively.
    fn held_after_waiting(file: &File) -> Result<bool> {
        still_held(|| file.try_lock(), || std::thread::sleep(LOCK_PAUSE))
    }

    /// Report whether a daemon holds the lock next to `socket_path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be opened, or is not a regular
    /// file of this user with no other name.
    pub fn status(socket_path: &Path) -> Result<DaemonStatus> {
        let path = pid_path_for(socket_path);
        let file = match crate::os::open_private_file(&path, false) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(DaemonStatus::NotRunning);
            }
            Err(e) => return Err(unusable(&path, &e)),
        };
        owned(&file, &path)?;
        let running = held_by_another(|| file.try_lock_shared())?;
        let pid = shown_pid(&file);
        Ok(if running {
            DaemonStatus::Running {
                pid,
                socket: socket_path.to_path_buf(),
            }
        } else {
            DaemonStatus::Stale { pid }
        })
    }

    /// Remove the file next to `socket_path` if nobody holds its lock.
    ///
    /// The file is removed under an exclusive lock, and only if it is still
    /// the one at the path: a daemon that starts meanwhile either waits for
    /// that lock or creates its own file afterwards, which is not this one.
    /// A file that is held, absent, or not this user's is left alone.
    pub(super) fn remove_stale(socket_path: &Path) {
        let path = pid_path_for(socket_path);
        let Ok(file) = crate::os::open_private_file(&path, false) else {
            return;
        };
        let Ok(meta) = owned(&file, &path) else {
            return;
        };
        if matches!(held_by_another(|| file.try_lock()), Ok(false)) && is_at(&meta, &path) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        // Still under the lock, so no other daemon has taken this file over.
        // The path is removed only if it still leads to it; closing the
        // handle then releases the lock.
        if self
            .file
            .metadata()
            .is_ok_and(|meta| is_at(&meta, &self.path))
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use tempfile::TempDir;

    /// The mode bits of the file at `path`.
    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn test_pid_path_for_appends_dot_pid() {
        let p = pid_path_for(Path::new("/tmp/test.sock"));
        assert_eq!(p, PathBuf::from("/tmp/test.sock.pid"));
    }

    #[test]
    fn test_pid_path_for_socket_without_extension() {
        let p = pid_path_for(Path::new("/run/bridge-mcp"));
        assert_eq!(p, PathBuf::from("/run/bridge-mcp.pid"));
    }

    /// The file holds the pid and a newline, and only this user can open it.
    #[test]
    fn acquire_writes_the_pid_in_a_file_of_this_user_alone() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("test.sock");
        let _guard = PidFile::acquire(&sock).unwrap();

        let pid_path = pid_path_for(&sock);
        assert_eq!(
            std::fs::read_to_string(&pid_path).unwrap(),
            format!("{}\n", std::process::id())
        );
        assert_eq!(mode_of(&pid_path), 0o600);
    }

    /// The lock decides, not the pid: a second daemon is refused while the
    /// first holds the lock, whatever the file says, and is let in once the
    /// first is gone.
    #[test]
    fn a_second_daemon_is_refused_while_the_first_holds_the_lock() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("test.sock");
        let first = PidFile::acquire(&sock).unwrap();
        // The pid of no process: under the rule this replaces, the file would
        // have read as left behind and been taken over.
        std::fs::write(pid_path_for(&sock), "999999999\n").unwrap();

        match PidFile::acquire(&sock) {
            Err(BridgeError::Config(msg)) => {
                assert!(msg.contains("already running (PID 999999999)"), "{msg}");
            }
            other => panic!("expected the refusal, got {other:?}"),
        }

        drop(first);
        let _second = PidFile::acquire(&sock).unwrap();
    }

    /// A pid of a live process in a file nobody holds does not keep a daemon
    /// out: the file was left behind, and that pid now names another process
    /// (here, this one).
    #[test]
    fn a_live_pid_in_a_file_nobody_holds_does_not_keep_a_daemon_out() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("test.sock");
        let pid_path = pid_path_for(&sock);
        std::fs::write(&pid_path, "1\n").unwrap();
        std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        assert_eq!(
            PidFile::status(&sock).unwrap(),
            DaemonStatus::Stale { pid: 1 }
        );
        let _guard = PidFile::acquire(&sock).unwrap();
        assert_eq!(
            std::fs::read_to_string(&pid_path).unwrap(),
            format!("{}\n", std::process::id())
        );
    }

    /// Daemons that start at the same instant: one holds the lock, every
    /// other is refused.
    #[test]
    fn of_daemons_that_start_together_exactly_one_holds_the_lock() {
        const STARTERS: usize = 8;
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("race.sock");
        let barrier = std::sync::Barrier::new(STARTERS);
        // Each starter drops its sender once it has its answer: the receiver
        // sees the channel close when all of them have.
        let (answered, all_answered) = std::sync::mpsc::channel::<()>();

        let winners = std::thread::scope(|scope| {
            let starters: Vec<_> = (0..STARTERS)
                .map(|_| {
                    let answered = answered.clone();
                    let (barrier, sock) = (&barrier, &sock);
                    scope.spawn(move || {
                        barrier.wait();
                        let guard = PidFile::acquire(sock).ok();
                        drop(answered);
                        // The winner returns its guard, which holds the lock
                        // until the thread is joined: as a daemon holds it
                        // while it runs.
                        guard
                    })
                })
                .collect();
            drop(answered);
            assert!(all_answered.recv().is_err());
            starters
                .into_iter()
                .filter_map(|starter| starter.join().unwrap())
                .count()
        });
        assert_eq!(winners, 1);
    }

    /// A file left by a daemon that did not end cleanly is taken over, with
    /// a pid, without one, or empty.
    #[test]
    fn a_file_nobody_holds_is_taken_over_whatever_it_shows() {
        for left in ["999999999", "999999999\n", "not-a-pid", ""] {
            let tmp = TempDir::new().unwrap();
            let sock = tmp.path().join("test.sock");
            let pid_path = pid_path_for(&sock);
            std::fs::write(&pid_path, left).unwrap();

            let guard = PidFile::acquire(&sock).unwrap();
            assert_eq!(
                std::fs::read_to_string(&pid_path).unwrap(),
                format!("{}\n", std::process::id()),
                "{left:?}"
            );
            drop(guard);
        }
    }

    /// A file other users could open is replaced by a new one, not reused:
    /// what such a user holds open afterwards is the old file, which is no
    /// longer the daemon's, and they hold no lock of the new one.
    #[test]
    fn a_file_others_could_open_is_replaced_not_reused() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("test.sock");
        let pid_path = pid_path_for(&sock);
        std::fs::write(&pid_path, "999999999").unwrap();
        std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        // What another user could have done while the file was readable.
        let theirs = File::open(&pid_path).unwrap();
        let before = theirs.metadata().unwrap().ino();

        // ... and the lock they could then hold on it, for as long as they like.
        theirs.try_lock_shared().unwrap();

        let _guard = PidFile::acquire(&sock).unwrap();
        assert_eq!(mode_of(&pid_path), 0o600);
        assert_ne!(std::fs::metadata(&pid_path).unwrap().ino(), before);
        assert!(matches!(
            PidFile::status(&sock).unwrap(),
            DaemonStatus::Running { .. }
        ));
    }

    /// The file is the path itself, never what a symbolic link there leads
    /// to: the target is neither locked nor rewritten. The control is a
    /// plain write through the same link, which does change it.
    #[test]
    fn a_symbolic_link_at_the_path_is_refused_and_its_target_untouched() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("test.sock");
        let pid_path = pid_path_for(&sock);
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, "precious").unwrap();
        std::os::unix::fs::symlink(&victim, &pid_path).unwrap();

        assert!(matches!(
            PidFile::acquire(&sock),
            Err(BridgeError::Config(_))
        ));
        assert!(matches!(
            PidFile::status(&sock),
            Err(BridgeError::Config(_))
        ));
        PidFile::remove_stale(&sock);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");
        assert!(std::fs::symlink_metadata(&pid_path).is_ok());

        std::fs::write(&pid_path, "overwritten").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "overwritten");
    }

    /// A file of this user with another name is refused before it is locked
    /// or written, whatever its mode: a hard link put at the path leads to
    /// that file, which keeps its bytes, its mode and its place.
    #[test]
    fn a_hard_link_at_the_path_is_refused_and_its_file_untouched() {
        for mode in [0o600, 0o644] {
            let tmp = TempDir::new().unwrap();
            let sock = tmp.path().join("test.sock");
            let pid_path = pid_path_for(&sock);
            let victim = tmp.path().join("netrc");
            std::fs::write(&victim, "machine h password p").unwrap();
            std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(mode)).unwrap();
            std::fs::hard_link(&victim, &pid_path).unwrap();

            let error = PidFile::acquire(&sock).unwrap_err().to_string();
            assert!(error.contains("no other name"), "{mode:o}: {error}");
            assert!(PidFile::status(&sock).is_err(), "{mode:o}");
            PidFile::remove_stale(&sock);

            assert_eq!(
                std::fs::read_to_string(&victim).unwrap(),
                "machine h password p",
                "{mode:o}"
            );
            assert_eq!(mode_of(&victim), mode);
            assert!(pid_path.exists(), "{mode:o}: the link is left there");
        }
    }

    /// Something at the path that is not a file is refused, and left there.
    #[test]
    fn a_directory_at_the_path_is_refused() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("test.sock");
        let pid_path = pid_path_for(&sock);
        std::fs::create_dir(&pid_path).unwrap();

        assert!(PidFile::acquire(&sock).is_err());
        assert!(PidFile::status(&sock).is_err());
        PidFile::remove_stale(&sock);
        assert!(pid_path.is_dir());
    }

    /// A FIFO at the path is refused for what it is, not a regular file, by a
    /// start and by a reader, and is left there.
    #[test]
    fn a_fifo_at_the_path_is_refused() {
        use std::os::unix::fs::FileTypeExt;

        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("test.sock");
        let pid_path = pid_path_for(&sock);
        let made = std::process::Command::new("mkfifo")
            .arg(&pid_path)
            .status()
            .unwrap();
        assert!(made.success());

        // An open that held would hold the test too: the two run on a thread
        // of their own, waited for 5 s at most.
        let (sent, refused) = std::sync::mpsc::channel();
        let asked = sock.clone();
        std::thread::spawn(move || {
            let _ = sent.send([
                PidFile::acquire(&asked).unwrap_err().to_string(),
                PidFile::status(&asked).unwrap_err().to_string(),
            ]);
        });
        let refusals = refused
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("no refusal within 5 s");
        for error in refusals {
            assert!(error.contains("not a regular file"), "{error}");
        }
        PidFile::remove_stale(&sock);
        let left = std::fs::symlink_metadata(&pid_path).unwrap();
        assert!(left.file_type().is_fifo());
    }

    /// A lock asked for `free_from` times in vain, then granted.
    fn lock_free_from(
        free_from: usize,
        asked: &std::cell::Cell<usize>,
    ) -> impl Fn() -> std::result::Result<(), TryLockError> + '_ {
        move || {
            let ask = asked.get();
            asked.set(ask.saturating_add(1));
            if ask < free_from {
                Err(TryLockError::WouldBlock)
            } else {
                Ok(())
            }
        }
    }

    /// A free lock is taken at the first ask, with no pause. One released
    /// while it is asked for is taken after one pause for each ask it was
    /// refused. One held throughout is asked for `LOCK_ATTEMPTS` times, with
    /// a pause between two.
    #[test]
    fn a_held_lock_is_asked_for_again_after_each_pause() {
        let last = LOCK_ATTEMPTS.saturating_sub(1);
        for (free_from, held, asks, pauses) in [
            (0, false, 1, 0),
            (2, false, 3, 2),
            (last, false, LOCK_ATTEMPTS, last),
            (LOCK_ATTEMPTS, true, LOCK_ATTEMPTS, last),
        ] {
            let asked = std::cell::Cell::new(0);
            let mut paused = 0_usize;
            let found = still_held(lock_free_from(free_from, &asked), || {
                paused = paused.saturating_add(1);
            })
            .unwrap();
            assert_eq!(
                (found, asked.get(), paused),
                (held, asks, pauses),
                "a lock free from ask {free_from}"
            );
        }

        let failing = || Err(TryLockError::Error(std::io::Error::other("no lock here")));
        assert!(still_held(failing, || {}).is_err());
    }

    #[test]
    fn test_drop_removes_pid_file() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("test.sock");
        let pid_path = pid_path_for(&sock);

        {
            let _guard = PidFile::acquire(&sock).unwrap();
            assert!(pid_path.exists());
        }
        // Guard dropped — file should be gone.
        assert!(!pid_path.exists());
    }

    /// A guard removes its own file and no other: one that replaced it at
    /// the path stays.
    #[test]
    fn drop_leaves_a_file_that_replaced_its_own() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("takeover.sock");
        let pid_path = pid_path_for(&sock);

        {
            let _guard = PidFile::acquire(&sock).unwrap();
            std::fs::remove_file(&pid_path).unwrap();
            std::fs::write(&pid_path, "999999999\n").unwrap();
        }
        assert_eq!(std::fs::read_to_string(&pid_path).unwrap(), "999999999\n");
    }

    #[test]
    fn test_drop_tolerates_externally_removed_file() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("removed.sock");
        let pid_path = pid_path_for(&sock);

        {
            let _guard = PidFile::acquire(&sock).unwrap();
            std::fs::remove_file(&pid_path).unwrap();
        }
        // No panic, and the file is still absent.
        assert!(!pid_path.exists());
    }

    #[test]
    fn test_status_not_running_when_no_file() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("absent.sock");
        let status = PidFile::status(&sock).unwrap();
        assert_eq!(status, DaemonStatus::NotRunning);
    }

    /// Running is the lock being held: by the guard, then by nobody.
    #[test]
    fn status_is_running_exactly_while_the_lock_is_held() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("running.sock");
        let guard = PidFile::acquire(&sock).unwrap();
        assert_eq!(
            PidFile::status(&sock).unwrap(),
            DaemonStatus::Running {
                pid: std::process::id(),
                socket: sock.clone(),
            }
        );
        // Looking takes nothing from the daemon: it still holds its lock.
        assert!(PidFile::acquire(&sock).is_err());

        drop(guard);
        assert_eq!(PidFile::status(&sock).unwrap(), DaemonStatus::NotRunning);
    }

    /// A file nobody holds is stale whatever pid it shows: one of no
    /// process, one of this very process, one written by 8.0.0 (no newline),
    /// none at all.
    #[test]
    fn status_is_stale_for_a_file_nobody_holds() {
        let own = std::process::id();
        for (left, shown) in [
            ("999999999\n".to_string(), 999_999_999),
            ("999999999".to_string(), 999_999_999),
            (format!("{own}\n"), own),
            ("not-a-number".to_string(), 0),
            ("   \n".to_string(), 0),
            (String::new(), 0),
            ("9".repeat(64), 0),
        ] {
            let tmp = TempDir::new().unwrap();
            let sock = tmp.path().join("stale.sock");
            std::fs::write(pid_path_for(&sock), &left).unwrap();
            assert_eq!(
                PidFile::status(&sock).unwrap(),
                DaemonStatus::Stale { pid: shown },
                "{left:?}"
            );
        }
    }

    /// A stale file is removed; one a daemon holds is not, and neither is
    /// the daemon's lock.
    #[test]
    fn remove_stale_removes_a_file_nobody_holds_and_no_other() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("stale.sock");
        let pid_path = pid_path_for(&sock);

        PidFile::remove_stale(&sock);
        assert!(!pid_path.exists(), "nothing is created");

        std::fs::write(&pid_path, "999999999\n").unwrap();
        PidFile::remove_stale(&sock);
        assert!(!pid_path.exists());

        let _guard = PidFile::acquire(&sock).unwrap();
        PidFile::remove_stale(&sock);
        assert!(pid_path.exists());
        assert!(matches!(
            PidFile::status(&sock).unwrap(),
            DaemonStatus::Running { .. }
        ));
    }

    #[test]
    fn test_daemon_status_clone_and_eq() {
        let running = DaemonStatus::Running {
            pid: 42,
            socket: PathBuf::from("/tmp/x.sock"),
        };
        assert_eq!(running.clone(), running);
        assert_ne!(running, DaemonStatus::NotRunning);
        assert_ne!(
            DaemonStatus::Stale { pid: 1 },
            DaemonStatus::Stale { pid: 2 }
        );
    }
}
