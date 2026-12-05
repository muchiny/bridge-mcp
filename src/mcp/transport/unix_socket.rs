//! Unix Domain Socket Transport
//!
//! Multi-session transport backed by a `tokio::net::UnixListener`. Each
//! `accept()` call returns the next client connection as a fresh
//! [`Session`]. This is the transport used by the daemon mode
//! (`bridge-mcp daemon start`) to serve many clients on a shared
//! socket without paying SSH pool cold-start costs per request.
//!
//! The transport owns a `CancellationToken` that callers can trigger
//! (via [`UnixSocketTransport::shutdown_token`]) to break out of the
//! accept loop — used by `run_daemon` to react to SIGINT and SIGTERM.

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use tokio::net::UnixListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};

use super::{Session, Transport};
use crate::domain::Principal;

/// Multi-session Unix socket transport.
pub struct UnixSocketTransport {
    listener: UnixListener,
    socket_path: PathBuf,
    shutdown: CancellationToken,
    /// The user this process runs as: the only user (besides root) whose
    /// connections are served.
    owner_uid: u32,
}

/// Make room at `path` for a socket of the user `me`.
///
/// Nothing at the path is fine. A socket of this user is one a daemon left
/// behind, and is removed. Anything else stays where it is and the bind is
/// refused: a symbolic link (read as itself, not as its target), a file, a
/// directory, or a socket of another user.
fn make_room(path: &Path, me: u32) -> crate::error::Result<()> {
    let found = match std::fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(crate::error::BridgeError::Io(e)),
    };
    if !found.file_type().is_socket() || found.uid() != me {
        return Err(crate::error::BridgeError::Config(format!(
            "refusing to replace {}: it is not a socket of uid {me}",
            path.display()
        )));
    }
    crate::os::remove_if_present(path).map_err(crate::error::BridgeError::Io)
}

/// Who the peer of `stream` is, if it may be served: a process running as
/// `owner_uid` or as root.
///
/// The socket serves a full MCP session with the daemon's SSH keys and sudo
/// passwords, so a connection from any other local user is dropped, whatever
/// the mode of the socket file or of its directory.
///
/// The user the kernel reports is also who the session belongs to. Root is
/// served, and is somebody else than the owner: it holds none of the
/// owner's tasks.
fn admitted_peer(stream: &tokio::net::UnixStream, owner_uid: u32) -> Option<Principal> {
    admitted(stream.peer_cred().ok()?.uid(), owner_uid)
}

/// The decision of [`admitted_peer`], on the user the kernel reported.
fn admitted(uid: u32, owner_uid: u32) -> Option<Principal> {
    (uid == owner_uid || uid == 0).then_some(Principal::Peer { uid })
}

impl UnixSocketTransport {
    /// Bind a new listener at `path`.
    ///
    /// A socket of this user already at the path (one a daemon left behind)
    /// is replaced; anything else there is left alone and the bind is
    /// refused. The socket is then restricted to mode `0600`, a symbolic link
    /// found at the path by then being refused rather than followed.
    /// [`Transport::accept`] only serves peers of the user this process runs
    /// as (or root), checked with `SO_PEERCRED`: who that user is comes from
    /// the kernel, not from the file found at the path after the bind.
    ///
    /// # Errors
    ///
    /// Returns an error if the path holds something that is not a socket of
    /// this user, if it cannot be removed, if the bind fails, or if the
    /// parent directory does not exist.
    pub fn bind(path: &Path) -> crate::error::Result<Self> {
        let owner_uid = crate::os::effective_uid();
        make_room(path, owner_uid)?;

        let listener = UnixListener::bind(path).map_err(crate::error::BridgeError::Io)?;
        // Not through a link: a link put at the path since the bind would
        // otherwise hand its target, a file of this user, the mode.
        crate::os::restrict_to_owner(path).map_err(|e| {
            let _ = std::fs::remove_file(path);
            crate::error::BridgeError::Io(e)
        })?;
        Ok(Self {
            listener,
            socket_path: path.to_path_buf(),
            shutdown: CancellationToken::new(),
            owner_uid,
        })
    }

    /// Return a handle to trigger graceful shutdown.
    ///
    /// Calling `cancel()` on the returned token makes the next
    /// [`Transport::accept`] call return `None`, letting the serve loop
    /// exit cleanly.
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }
}

#[async_trait]
impl Transport for UnixSocketTransport {
    async fn accept(&mut self) -> Option<Session> {
        loop {
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => {
                    return None;
                }
                accept = self.listener.accept() => {
                    match accept {
                        Ok((stream, _addr)) => {
                            if let Some(principal) = admitted_peer(&stream, self.owner_uid) {
                                let (reader, writer) = stream.into_split();
                                return Some(Session::new(
                                    Box::new(reader),
                                    Box::new(writer),
                                    principal,
                                ));
                            }
                            // Dropped: `stream` closes here, and the loop
                            // waits for the next client.
                            warn!("refused a connection from another user on the daemon socket");
                        }
                        Err(e) => {
                            error!(error = %e, "UnixListener accept failed");
                            // Brief backoff so a persistent error doesn't busy-spin,
                            // then fall through to the next loop iteration.
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
    }

    async fn shutdown(&self) {
        self.shutdown.cancel();
        // Best-effort cleanup: remove the socket file. Ignore errors —
        // we're exiting.
        let _ = tokio::fs::remove_file(&self.socket_path).await;
    }

    /// `accept()` here returns `None` for exactly one reason: the token
    /// fired. So reading the token IS reading "was I asked to stop".
    fn shutdown_requested(&self) -> bool {
        self.shutdown.is_cancelled()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_unix_transport_bind_creates_socket_file() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("bind_test.sock");
        let _t = UnixSocketTransport::bind(&path).unwrap();
        assert!(
            path.exists(),
            "UnixSocketTransport::bind must create the socket file"
        );
    }

    /// F47: the socket must not be reachable by other users, whatever the umask.
    #[tokio::test]
    async fn bind_restricts_the_socket_to_its_owner() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("mode.sock");
        let _t = UnixSocketTransport::bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    }

    #[tokio::test]
    async fn peers_of_another_user_are_refused() {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let me = a.peer_cred().unwrap().uid();
        assert_eq!(admitted_peer(&a, me), Some(Principal::Peer { uid: me }));
        if me != 0 {
            assert_eq!(admitted_peer(&a, me.wrapping_add(1)), None);
        }
    }

    /// The owner of the socket and root are served, each as themselves:
    /// root is not taken for the owner, and holds none of the owner's
    /// tasks. Anybody else is refused.
    #[test]
    fn the_owner_and_root_are_admitted_each_as_themselves() {
        assert_eq!(admitted(1000, 1000), Some(Principal::Peer { uid: 1000 }));
        assert_eq!(admitted(0, 1000), Some(Principal::Peer { uid: 0 }));
        assert_eq!(admitted(0, 0), Some(Principal::Peer { uid: 0 }));
        assert_eq!(admitted(1001, 1000), None);
        assert_eq!(admitted(1000, 0), None);
    }

    /// A session of the daemon socket belongs to the user the kernel
    /// reports at the other end: here the user running the test, who owns
    /// the socket.
    #[tokio::test]
    async fn a_session_belongs_to_the_user_of_its_peer() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("peer.sock");
        let mut transport = UnixSocketTransport::bind(&path).unwrap();
        let owner = std::fs::metadata(&path).unwrap().uid();

        let _client = tokio::net::UnixStream::connect(&path).await.unwrap();
        let session = transport.accept().await.expect("the connection");
        assert_eq!(session.principal, Principal::Peer { uid: owner });
    }

    #[tokio::test]
    async fn test_unix_transport_shutdown_token_ends_accept() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("shutdown_test.sock");
        let mut t = UnixSocketTransport::bind(&path).unwrap();
        let token = t.shutdown_token();

        // Cancel the token immediately: next accept must return None.
        token.cancel();
        let session = t.accept().await;
        assert!(session.is_none());
    }

    /// A socket a daemon of this user left behind is replaced, and the new
    /// listener answers at the same path.
    #[tokio::test]
    async fn bind_replaces_a_socket_this_user_left_behind() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("stale.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_socket(),
            "the socket file outlives its listener"
        );

        let mut transport = UnixSocketTransport::bind(&path).unwrap();
        let _client = tokio::net::UnixStream::connect(&path).await.unwrap();
        assert!(transport.accept().await.is_some());
    }

    /// What is at the path and is not a socket is not the daemon's to remove:
    /// a file, a directory, a symbolic link to a file, a symbolic link to a
    /// socket of this user, a link to nothing. Each is refused and is still
    /// there afterwards, and so is what a link points to.
    #[tokio::test]
    async fn bind_refuses_what_is_not_a_socket_and_leaves_it_there() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("file");
        let directory = tmp.path().join("directory");
        let socket = tmp.path().join("socket");
        std::fs::write(&file, b"not a socket").unwrap();
        std::fs::create_dir(&directory).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let to_file = tmp.path().join("to-file");
        let to_socket = tmp.path().join("to-socket");
        let to_nothing = tmp.path().join("to-nothing");
        std::os::unix::fs::symlink(&file, &to_file).unwrap();
        std::os::unix::fs::symlink(&socket, &to_socket).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("nothing"), &to_nothing).unwrap();

        for path in [&file, &directory, &to_file, &to_socket, &to_nothing] {
            let Err(error) = UnixSocketTransport::bind(path) else {
                panic!("{} was replaced", path.display());
            };
            assert!(
                error.to_string().contains("refusing to replace"),
                "{}: {error}",
                path.display()
            );
            assert!(
                std::fs::symlink_metadata(path).is_ok(),
                "{} is still there",
                path.display()
            );
        }
        assert_eq!(std::fs::read(&file).unwrap(), b"not a socket");
        assert!(
            std::os::unix::net::UnixStream::connect(&socket).is_ok(),
            "the socket a link pointed to still listens"
        );
        assert!(!tmp.path().join("nothing").exists());
    }

    /// A socket of another user is not replaced. No second user exists in a
    /// test, so the rule is read on the user it is given.
    #[tokio::test]
    async fn bind_refuses_a_socket_of_another_user() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("theirs.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let owner = std::fs::metadata(&path).unwrap().uid();

        let error = make_room(&path, owner.wrapping_add(1)).unwrap_err();
        assert!(error.to_string().contains("refusing to replace"), "{error}");
        assert!(path.exists(), "the socket of the other user is still there");

        make_room(&path, owner).unwrap();
        assert!(!path.exists(), "a socket of this user is removed");
    }

    /// A path that cannot be looked at is not taken for a free one: here its
    /// parent is a file.
    #[test]
    fn a_path_that_cannot_be_looked_at_is_not_made_room_at() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("file");
        std::fs::write(&file, b"").unwrap();

        let error = make_room(&file.join("under.sock"), crate::os::effective_uid()).unwrap_err();
        assert!(matches!(error, crate::error::BridgeError::Io(_)), "{error}");
    }

    /// The user whose connections are served is the user of this process,
    /// as the kernel reports it.
    #[tokio::test]
    async fn the_served_user_is_the_user_of_the_process() {
        let tmp = TempDir::new().unwrap();
        let transport = UnixSocketTransport::bind(&tmp.path().join("owner.sock")).unwrap();
        assert_eq!(transport.owner_uid, crate::os::effective_uid());
    }

    #[tokio::test]
    async fn test_unix_transport_accept_produces_session() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("accept.sock");
        let mut t = UnixSocketTransport::bind(&path).unwrap();

        // Connect a client in a background task so accept() can return.
        let client_path = path.clone();
        let client_task = tokio::spawn(async move {
            let _stream = tokio::net::UnixStream::connect(&client_path).await.unwrap();
        });

        let session = t.accept().await;
        assert!(
            session.is_some(),
            "accept must yield a Session for a new client connection"
        );
        let _ = client_task.await;
    }
}
