//! What the bridge asks the operating system about users, processes and
//! private files.
//!
//! The daemon socket and its pid file are served to, and trusted from, one
//! user: the one this process runs as. The kernel says who that is, not the
//! environment. A filter child sets its own limits before it reads its
//! request, and the signal that ended it is read here. This is the one file
//! that names `nix`, the crate that holds the `unsafe` of these calls
//! (`tests/architecture_rules.rs` checks it).

/// The user this process acts as.
#[must_use]
pub(crate) fn effective_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Give the file at `path` mode `0600`, without following a symbolic link.
///
/// A symbolic link at `path` is never followed: the mode of what it leads to,
/// which may be any file or directory of this user, stays as it is. Linux
/// refuses the call for a link, macOS changes the link's own mode.
///
/// # Errors
///
/// What `fchmodat(2)` reports: `EOPNOTSUPP` for a symbolic link on Linux,
/// `ENOENT` when nothing is at `path`.
pub(crate) fn restrict_to_owner(path: &std::path::Path) -> std::io::Result<()> {
    use nix::fcntl::AT_FDCWD;
    use nix::sys::stat::{FchmodatFlags, Mode, fchmodat};

    fchmodat(
        AT_FDCWD,
        path,
        Mode::S_IRUSR | Mode::S_IWUSR,
        FchmodatFlags::NoFollowSymlink,
    )
    .map_err(std::io::Error::from)
}

/// Remove the file at `path`, if there is one.
///
/// Nothing at `path` is no error: that is what the removal is for, and another
/// process may have removed the file first.
///
/// # Errors
///
/// What `unlink(2)` reports otherwise: `EISDIR` for a directory, `EACCES` when
/// the directory does not let this user remove the file.
pub(crate) fn remove_if_present(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}

/// Ask process `pid` to stop, with `SIGTERM`.
///
/// Refused for the pids that name more than one process, or the caller:
/// `0` is the caller's process group, `1` is init, and a value past `i32`
/// would turn into a negative pid, which is a process group too.
///
/// # Errors
///
/// `InvalidInput` for a refused pid, otherwise what `kill(2)` reports
/// (`ESRCH` when no such process exists, `EPERM` for a process of another
/// user).
#[cfg(feature = "cli")]
pub(crate) fn terminate(pid: u32) -> std::io::Result<()> {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    let refused = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("pid {pid} is not the pid of a daemon"),
        )
    };
    if pid <= 1 || pid == std::process::id() {
        return Err(refused());
    }
    let pid = i32::try_from(pid).map_err(|_| refused())?;
    kill(Pid::from_raw(pid), Signal::SIGTERM).map_err(std::io::Error::from)
}

/// Open the file at `path` itself, for reading, and for writing when `create`
/// is set, in which case a missing file is created with mode `0600`.
///
/// A symbolic link at `path` is not followed (the open fails), an existing
/// file is opened as it is, never truncated, and a FIFO left at `path` does
/// not hold the open. What the file is and whose it is are for the caller to
/// read on the handle.
///
/// # Errors
///
/// What `open(2)` reports: `NotFound` without `create`, `ELOOP` for a
/// symbolic link.
#[cfg(feature = "cli")]
pub(crate) fn open_private_file(
    path: &std::path::Path,
    create: bool,
) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    use nix::fcntl::OFlag;

    std::fs::OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .mode(0o600)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
        .open(path)
}

/// Limit this process for good, before it reads anything it was not
/// started with: `cpu_seconds` of CPU (the kernel sends `SIGXCPU` then, and
/// `SIGKILL` a second later), `data_bytes` of private writable memory and
/// `address_space_bytes` of address space, no core file and 16 open files.
/// On Linux the process also becomes the first the kernel's out-of-memory
/// killer picks (`oom_score_adj` 1000, which an unprivileged process may set
/// on itself), so that a shortage of memory ends it rather than the bridge;
/// then it is made not dumpable: no core dump reaches a crash collector, and
/// another process of the user cannot trace it or read its `/proc` files.
/// The order matters: a process that is not dumpable can no longer write its
/// own `oom_score_adj`, whose file then belongs to root.
///
/// Hard limits are lowered with the soft ones, so the process cannot raise
/// them again. A hard limit the process already has below the one asked for
/// is kept. The memory limits are required on Linux and set as far as the
/// system allows elsewhere; macOS does not enforce them.
///
/// # Errors
///
/// What `getrlimit(2)`, `setrlimit(2)`, the write of `oom_score_adj` or
/// `prctl(2)` report.
#[cfg(feature = "jq")]
pub(crate) fn confine_process(
    cpu_seconds: u64,
    data_bytes: u64,
    address_space_bytes: u64,
) -> std::io::Result<()> {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};

    let limit = |resource: Resource, soft: u64, hard: u64| -> std::io::Result<()> {
        let (_, current_hard) = getrlimit(resource)?;
        let hard = hard.min(current_hard);
        setrlimit(resource, soft.min(hard), hard).map_err(std::io::Error::from)
    };
    limit(Resource::RLIMIT_CORE, 0, 0)?;
    limit(Resource::RLIMIT_NOFILE, 16, 16)?;
    limit(
        Resource::RLIMIT_CPU,
        cpu_seconds,
        cpu_seconds.saturating_add(1),
    )?;
    for (resource, bytes) in [
        (Resource::RLIMIT_DATA, data_bytes),
        (Resource::RLIMIT_AS, address_space_bytes),
    ] {
        let set = limit(resource, bytes, bytes);
        if cfg!(target_os = "linux") {
            set?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::write("/proc/self/oom_score_adj", "1000")?;
        nix::sys::prctl::set_dumpable(false)?;
    }
    Ok(())
}

/// What the signal that ended a child says of why it ended.
#[cfg(feature = "jq")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EndSignal {
    /// `SIGXCPU`: its CPU limit.
    CpuTime,
    /// `SIGKILL`: the hard CPU limit, the kernel's out-of-memory killer, or
    /// someone who sent it.
    Kill,
    /// Any other signal: an abort, a segmentation fault, ...
    Other,
}

/// Read the raw signal number `signal` that ended a child.
#[cfg(feature = "jq")]
pub(crate) fn end_signal(signal: i32) -> EndSignal {
    use nix::sys::signal::Signal;

    match Signal::try_from(signal) {
        Ok(Signal::SIGXCPU) => EndSignal::CpuTime,
        Ok(Signal::SIGKILL) => EndSignal::Kill,
        _ => EndSignal::Other,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;

    /// `SIGXCPU` is the CPU limit, `SIGKILL` a kill; any other signal, and a
    /// number that names none, is another end.
    #[cfg(feature = "jq")]
    #[test]
    fn the_signal_that_ended_a_child_is_read() {
        use nix::sys::signal::Signal;

        assert_eq!(end_signal(Signal::SIGXCPU as i32), EndSignal::CpuTime);
        assert_eq!(end_signal(Signal::SIGKILL as i32), EndSignal::Kill);
        for other in [Signal::SIGABRT, Signal::SIGSEGV, Signal::SIGTERM] {
            assert_eq!(end_signal(other as i32), EndSignal::Other, "{other}");
        }
        assert_eq!(end_signal(0), EndSignal::Other);
        assert_eq!(end_signal(-1), EndSignal::Other);
    }

    #[test]
    fn the_effective_uid_is_the_owner_of_a_file_this_process_creates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mine");
        std::fs::write(&path, b"").unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().uid(), effective_uid());
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    /// A file is removed, and nothing at the path is no error. A directory is
    /// not removed, and the error says why.
    #[test]
    fn remove_if_present_removes_a_file_and_accepts_its_absence_only() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        remove_if_present(&file).unwrap();
        assert!(std::fs::symlink_metadata(&file).is_err());
        remove_if_present(&file).unwrap();

        let directory = dir.path().join("directory");
        std::fs::create_dir(&directory).unwrap();
        let error = remove_if_present(&directory).unwrap_err();
        assert_ne!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
        assert!(directory.is_dir());
    }

    /// A socket and a file at the path get mode `0600`. What a symbolic link
    /// at the path leads to keeps its mode, a file or a directory; the
    /// control is `std::fs::set_permissions` through the same link, which
    /// changes it.
    #[test]
    fn restrict_to_owner_sets_0600_and_never_through_a_symbolic_link() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        for path in [&socket, &file] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666)).unwrap();
            restrict_to_owner(path).unwrap();
            assert_eq!(mode_of(path), 0o600, "{}", path.display());
        }

        let target_dir = dir.path().join("home");
        std::fs::create_dir(&target_dir).unwrap();
        for target in [&file, &target_dir] {
            std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o755)).unwrap();
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(target, &link).unwrap();
            // Linux refuses, macOS changes the link: either way not the target.
            let _ = restrict_to_owner(&link);
            assert_eq!(mode_of(target), 0o755, "{}", target.display());

            std::fs::set_permissions(&link, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(mode_of(target), 0o700, "the control follows the link");
            std::fs::remove_file(&link).unwrap();
        }

        let absent = dir.path().join("absent");
        assert_eq!(
            restrict_to_owner(&absent).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    /// The three pids that are not one other process are refused before any
    /// signal: the process group, init, and this process. So is a value
    /// `kill(2)` would read as a negative pid.
    #[cfg(feature = "cli")]
    #[test]
    fn terminate_refuses_a_pid_that_is_not_one_other_process() {
        for pid in [0, 1, std::process::id(), u32::MAX, 0x8000_0000] {
            let error = terminate(pid).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{pid}");
        }
    }

    /// The process the pid names gets `SIGTERM`, and no other signal.
    #[cfg(feature = "cli")]
    #[test]
    fn terminate_sends_sigterm_to_the_process() {
        use std::os::unix::process::ExitStatusExt;

        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        terminate(child.id()).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(15), "{status:?}");

        // The pid is now free: the kernel says so, and nothing is signalled.
        let error = terminate(child.id()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(3), "ESRCH: {error}");
    }

    /// A created file is `0600`. An existing one is opened as it is: its
    /// bytes are kept, and so is its mode.
    #[cfg(feature = "cli")]
    #[test]
    fn a_private_file_is_created_0600_and_an_existing_one_is_not_truncated() {
        use std::io::Read;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private");
        assert_eq!(
            open_private_file(&path, false).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );

        drop(open_private_file(&path, true).unwrap());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");

        std::fs::write(&path, b"kept").unwrap();
        for create in [true, false] {
            let mut text = String::new();
            open_private_file(&path, create)
                .unwrap()
                .read_to_string(&mut text)
                .unwrap();
            assert_eq!(text, "kept");
        }
    }

    /// A symbolic link is not followed, to a file that exists or not: the
    /// target is neither opened nor created. The control is the same link
    /// through `std::fs::write`, which does reach the target.
    #[cfg(feature = "cli")]
    #[test]
    fn a_private_file_is_never_opened_through_a_symbolic_link() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let absent = dir.path().join("absent");
        let link = dir.path().join("link");
        let dangling = dir.path().join("dangling");
        std::fs::write(&target, b"victim").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        std::os::unix::fs::symlink(&absent, &dangling).unwrap();

        for create in [true, false] {
            assert!(open_private_file(&link, create).is_err());
            assert!(open_private_file(&dangling, create).is_err());
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"victim");
        assert!(!absent.exists(), "nothing is created behind a link");

        std::fs::write(&link, b"followed").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"followed");
    }

    /// A FIFO at the path does not hold the open for a writer that never
    /// comes: the call returns, and the caller sees it is not a file.
    #[cfg(feature = "cli")]
    #[test]
    fn a_fifo_at_the_path_does_not_hold_the_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(made.success());

        // An open that held would hold the test too: it runs on a thread of
        // its own, waited for 5 s at most.
        let (sent, opened) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sent.send(
                open_private_file(&path, false)
                    .and_then(|file| file.metadata())
                    .map(|metadata| metadata.is_file()),
            );
        });
        let is_file = opened
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the open did not return within 5 s")
            .unwrap();
        assert!(!is_file);
    }
}
