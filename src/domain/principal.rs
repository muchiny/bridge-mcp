//! Who a request comes from.
//!
//! A transport establishes it, once per connection or once per request, from
//! what only the transport can know: which process started the server, which
//! user the kernel reports at the other end of a socket, whose access token
//! was validated. What belongs to a caller is then held under its
//! [`Principal`]: a task ([`crate::domain::task_store::TaskStore`]), and the
//! signed state of a request that asked its client for input.
//!
//! There is no value for a caller nobody identified. Where one may be
//! missing the type is `Option<Principal>`, and what belongs to a principal
//! takes a `&Principal`: a caller that is nobody can be given nothing and can
//! claim nothing, by the types and not by a check somewhere.
//!
//! A principal says who a caller is. It grants nothing: this server has no
//! notion of what one caller may do that another may not.

/// The caller of a request, as its transport established it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Principal {
    /// The one client of a stdio server: the process that started it.
    Stdio,
    /// A local process running as the user `uid`, as the kernel reports the
    /// peer of a connection of the daemon socket.
    ///
    /// The user, not the process and not the connection: each run of the
    /// command line is a new connection, and a task outlives the connection
    /// that started it. Two programs of one user are therefore one
    /// principal. That is the finest line the kernel draws here, and the one
    /// the mode of the socket already draws.
    Peer {
        /// The effective user id of the peer.
        uid: u32,
    },
    /// The holder of an OAuth access token this server validated.
    Bearer(Bearer),
}

/// Who an access token says its holder is: the subject it names, at the
/// issuer that names it. Built by [`Principal::bearer`] only, so that a
/// subject is never empty.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Bearer {
    issuer: Box<str>,
    subject: Box<str>,
}

impl Principal {
    /// The holder of a token `issuer` issued to `subject`. `None` when the
    /// token names no subject: it identifies nobody.
    #[must_use]
    pub fn bearer(issuer: &str, subject: &str) -> Option<Self> {
        (!subject.is_empty()).then(|| {
            Self::Bearer(Bearer {
                issuer: issuer.into(),
                subject: subject.into(),
            })
        })
    }

    /// The text a signed `requestState` is bound to. Each principal has one
    /// and no two principals share one: the issuer is written with its
    /// length, so that no issuer and subject read as another pair.
    #[must_use]
    pub fn binding(&self) -> String {
        match self {
            Self::Stdio => "stdio".to_owned(),
            Self::Peer { uid } => format!("uid:{uid}"),
            Self::Bearer(bearer) => format!(
                "oauth:{}:{}:{}",
                bearer.issuer.len(),
                bearer.issuer,
                bearer.subject
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bearer(issuer: &str, subject: &str) -> Principal {
        Principal::bearer(issuer, subject).expect("a subject")
    }

    #[test]
    fn a_token_without_a_subject_identifies_nobody() {
        assert_eq!(Principal::bearer("https://issuer.example", ""), None);
        assert_eq!(
            bearer("", "alice"),
            bearer("", "alice"),
            "an issuer may be empty, a subject may not"
        );
    }

    #[test]
    fn two_principals_are_one_only_when_every_part_is_the_same() {
        assert_eq!(Principal::Peer { uid: 1000 }, Principal::Peer { uid: 1000 });
        assert_ne!(Principal::Peer { uid: 1000 }, Principal::Peer { uid: 0 });
        assert_ne!(Principal::Peer { uid: 0 }, Principal::Stdio);
        assert_eq!(bearer("iss", "alice"), bearer("iss", "alice"));
        assert_ne!(bearer("iss", "alice"), bearer("iss", "bob"));
        assert_ne!(
            bearer("iss", "alice"),
            bearer("other", "alice"),
            "the same subject at another issuer is somebody else"
        );
    }

    /// The text a state is bound to tells every principal from every other.
    /// The pairs that would read alike without the length of the issuer are
    /// in the table.
    #[test]
    fn no_two_principals_share_a_binding() {
        let principals = [
            Principal::Stdio,
            Principal::Peer { uid: 0 },
            Principal::Peer { uid: 1 },
            Principal::Peer { uid: 1000 },
            bearer("a:b", "c"),
            bearer("a", "b:c"),
            bearer("", "a:b:c"),
            bearer("stdio", "x"),
            bearer("uid", "1000"),
            bearer("1", "1"),
            bearer("11", ":1"),
        ];
        for (at, principal) in principals.iter().enumerate() {
            for other in &principals[..at] {
                assert_ne!(
                    principal.binding(),
                    other.binding(),
                    "{principal:?} and {other:?}"
                );
            }
        }
        assert_eq!(Principal::Stdio.binding(), "stdio");
        assert_eq!(Principal::Peer { uid: 1000 }.binding(), "uid:1000");
        assert_eq!(bearer("iss", "alice").binding(), "oauth:3:iss:alice");
    }
}
