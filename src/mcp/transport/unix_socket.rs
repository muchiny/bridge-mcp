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

use std::os::unix::fs::{MetadataExt, PermissionsExt};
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
    /// The user the socket file belongs to: the only user (besides root) whose
    /// connections are served.
    owner_uid: u32,
}

/// Restrict the socket file at `path` to its owner and return the owner's uid.
fn secure_socket(path: &Path) -> std::io::Result<u32> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(std::fs::metadata(path)?.uid())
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
    /// Removes any pre-existing file at that path (e.g. stale socket
    /// from a crashed daemon) before binding, then restricts the socket to
    /// mode `0600`. [`Transport::accept`] only serves peers of the same user
    /// (or root), checked with `SO_PEERCRED`.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be removed, the bind
    /// fails, or the parent directory does not exist.
    pub fn bind(path: &Path) -> crate::error::Result<Self> {
        // Remove any stale file (but tolerate NotFound).
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(crate::error::BridgeError::Io(e)),
        }

        let listener = UnixListener::bind(path).map_err(crate::error::BridgeError::Io)?;
        let owner_uid = secure_socket(path).map_err(|e| {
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

    #[tokio::test]
    async fn test_unix_transport_bind_removes_stale_file() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("stale.sock");
        // Write a junk file at the socket path to simulate a stale file.
        std::fs::write(&path, b"not a socket").unwrap();
        assert!(path.exists());

        // bind() should remove the stale file and succeed.
        let _t = UnixSocketTransport::bind(&path).unwrap();
        assert!(path.exists(), "new socket file should exist");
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
