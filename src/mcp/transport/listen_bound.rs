//! How many `subscriptions/listen` the HTTP transport holds open.
//!
//! Over HTTP a subscription is a request of its own, and nothing like the
//! window of a connection bounds how many are open. Each costs the server a
//! connection, an entry of the subscription registry, which every
//! publication goes through, and a channel, for as long as its client keeps
//! it. So the transport counts them: [`SUBSCRIPTIONS_ON_HTTP`] in all, and
//! for one caller as many as one connection holds on a byte stream.
//!
//! A caller is told from another by the [`Principal`] of its request, which
//! exists when OAuth validated a token that names a subject. Without OAuth
//! every caller is nobody: the bound of the transport is then the only one,
//! and one client can hold all of it.
//!
//! It is a bound on how many subscriptions are open, not on how long one
//! stays open: nothing here ends a subscription whose client stays. What
//! one subscription may name, and so what it costs to open, is bounded on
//! every transport where the SDK asks what is accepted
//! (`RESOURCES_ON_A_SUBSCRIPTION` and `RESOURCE_BYTES_ON_A_SUBSCRIPTION` of
//! the binding).
//!
//! This module only counts, and names no HTTP and no SDK type.
//! [`super::http`] takes a [`Place`] before the SDK reads a listen, and
//! leaves it with the request.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::domain::Principal;

/// Subscriptions the HTTP transport holds open at once, whoever they belong
/// to.
///
/// A figure of this server, not of its configuration:
/// `limits.max_concurrent_commands` counts commands that run, and a
/// subscription runs none and takes none of those slots. Eight callers at
/// their own bound fill it.
pub(super) const SUBSCRIPTIONS_ON_HTTP: usize = 128;

/// Why a subscription is not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// Its caller already holds as many as one caller may.
    Caller {
        /// How many that is.
        limit: usize,
    },
    /// The transport already holds as many as it may.
    Transport {
        /// How many that is.
        limit: usize,
    },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Caller { limit } => write!(
                f,
                "this caller already holds {limit} subscriptions: end one before opening another"
            ),
            Self::Transport { limit } => write!(
                f,
                "this server already holds {limit} subscriptions over HTTP: try again later"
            ),
        }
    }
}

/// The subscriptions open on the transport, and those of each caller that
/// holds one.
#[derive(Default)]
struct Counts {
    open: usize,
    of: HashMap<Principal, usize>,
}

/// The bound on the subscriptions the HTTP transport holds open. Its clones
/// count together.
#[derive(Clone)]
pub(super) struct ListenBound {
    on_transport: usize,
    per_caller: usize,
    counts: Arc<Mutex<Counts>>,
}

impl ListenBound {
    /// A bound of `on_transport` subscriptions in all and `per_caller` for
    /// one caller.
    pub(super) fn new(on_transport: usize, per_caller: usize) -> Self {
        Self {
            on_transport,
            per_caller,
            counts: Arc::default(),
        }
    }

    /// The place of one more subscription, for `caller` when the transport
    /// knows who that is. It is held until the [`Place`] is dropped.
    ///
    /// A refusal counts nothing. The bound of the caller is looked at
    /// first: a caller at its own bound is told what it can do about it.
    pub(super) fn open(&self, caller: Option<Principal>) -> Result<Place, Refusal> {
        let mut counts = lock(&self.counts);
        if let Some(caller) = &caller
            && counts.of.get(caller).copied().unwrap_or(0) >= self.per_caller
        {
            return Err(Refusal::Caller {
                limit: self.per_caller,
            });
        }
        if counts.open >= self.on_transport {
            return Err(Refusal::Transport {
                limit: self.on_transport,
            });
        }
        counts.open = counts.open.saturating_add(1);
        if let Some(caller) = &caller {
            let held = counts.of.entry(caller.clone()).or_insert(0);
            *held = held.saturating_add(1);
        }
        drop(counts);
        Ok(Place {
            counts: Arc::clone(&self.counts),
            caller,
        })
    }

    /// How many places are held.
    #[cfg(test)]
    pub(super) fn held(&self) -> usize {
        lock(&self.counts).open
    }

    /// How many callers hold a place.
    #[cfg(test)]
    pub(super) fn callers(&self) -> usize {
        lock(&self.counts).of.len()
    }
}

impl Default for ListenBound {
    /// The bound of this server: [`SUBSCRIPTIONS_ON_HTTP`] in all, and for
    /// one caller what one connection holds on a byte stream.
    fn default() -> Self {
        Self::new(
            SUBSCRIPTIONS_ON_HTTP,
            crate::mcp::server::SUBSCRIPTIONS_PER_CONNECTION,
        )
    }
}

/// The counts, whatever happened to a thread that held them: they are two
/// numbers and a map, updated in one step each, and a panic leaves nothing
/// half written.
fn lock(counts: &Mutex<Counts>) -> MutexGuard<'_, Counts> {
    counts.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One subscription's place under a [`ListenBound`], given back when
/// dropped.
pub(super) struct Place {
    counts: Arc<Mutex<Counts>>,
    caller: Option<Principal>,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = lock(&self.counts);
        counts.open = counts.open.saturating_sub(1);
        let Some(caller) = &self.caller else { return };
        if let Some(held) = counts.of.get_mut(caller) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                counts.of.remove(caller);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The caller a token of `subject` names.
    fn caller(subject: &str) -> Option<Principal> {
        let caller = Principal::bearer("https://issuer.example", subject);
        assert!(caller.is_some(), "{subject:?} names nobody");
        caller
    }

    /// A refusal counts nothing and keeps nothing, however many times it is
    /// given; what is held is what was opened.
    #[test]
    fn a_refusal_changes_nothing() {
        let bound = ListenBound::new(2, 1);
        let of_alice = bound.open(caller("alice")).expect("the first of alice");
        let of_bob = bound.open(caller("bob")).expect("the first of bob");
        for _ in 0..1000 {
            assert_eq!(
                bound.open(caller("alice")).err(),
                Some(Refusal::Caller { limit: 1 })
            );
            assert_eq!(
                bound.open(caller("carol")).err(),
                Some(Refusal::Transport { limit: 2 })
            );
            assert_eq!(
                bound.open(None).err(),
                Some(Refusal::Transport { limit: 2 })
            );
        }
        assert_eq!((bound.held(), bound.callers()), (2, 2));

        drop(of_alice);
        assert_eq!((bound.held(), bound.callers()), (1, 1));
        drop(of_bob);
        assert_eq!((bound.held(), bound.callers()), (0, 0));
    }

    /// A place given back is a place to take, by the caller that held it or
    /// by another.
    #[test]
    fn a_place_given_back_is_a_place_to_take() {
        let bound = ListenBound::new(1, 1);
        let held = bound.open(caller("alice")).expect("the only place");
        assert!(bound.open(caller("bob")).is_err());
        drop(held);

        let held = bound
            .open(caller("bob"))
            .expect("the place alice gave back");
        assert!(bound.open(caller("alice")).is_err());
        drop(held);
        let _held = bound
            .open(caller("alice"))
            .expect("the place bob gave back");
    }

    /// A caller at its own bound is told so, whatever room the transport
    /// has left or lacks: that is the refusal it can do something about.
    #[test]
    fn the_bound_of_a_caller_is_looked_at_before_that_of_the_transport() {
        let bound = ListenBound::new(1, 1);
        let _held = bound.open(caller("alice")).expect("the only place");
        assert_eq!(
            bound.open(caller("alice")).err(),
            Some(Refusal::Caller { limit: 1 })
        );
        assert_eq!(
            bound.open(caller("bob")).err(),
            Some(Refusal::Transport { limit: 1 })
        );
    }

    /// The bound of one caller is its own: what another holds does not
    /// count against it, and two issuers that name the same subject name
    /// two callers.
    #[test]
    fn each_caller_has_its_own_bound() {
        let bound = ListenBound::new(8, 2);
        let _first = bound.open(caller("alice")).expect("the first of alice");
        let _second = bound.open(caller("alice")).expect("the second of alice");
        assert_eq!(
            bound.open(caller("alice")).err(),
            Some(Refusal::Caller { limit: 2 })
        );
        let _of_bob = bound.open(caller("bob")).expect("bob holds none yet");
        let elsewhere = Principal::bearer("https://another.example", "alice");
        let _of_the_other_alice = bound.open(elsewhere).expect("another issuer's alice");
        assert_eq!((bound.held(), bound.callers()), (4, 3));
    }

    /// A caller nobody names is bound by the transport alone, and is no
    /// caller to count: there may be many of them.
    #[test]
    fn a_caller_nobody_names_has_only_the_bound_of_the_transport() {
        let bound = ListenBound::new(3, 1);
        let held: Vec<Place> = (0..3)
            .map(|_| bound.open(None).expect("the transport has room"))
            .collect();
        assert_eq!(
            bound.open(None).err(),
            Some(Refusal::Transport { limit: 3 })
        );
        assert_eq!((bound.held(), bound.callers()), (3, 0));
        drop(held);
        assert_eq!(bound.held(), 0);
    }

    /// The check and the count are one step: however many threads ask at
    /// once, no more places are given than the bound has.
    #[test]
    fn places_asked_for_at_once_never_exceed_the_bound() {
        let bound = ListenBound::new(5, 5);
        let start = std::sync::Barrier::new(8);
        let given: Vec<Place> = std::thread::scope(|scope| {
            let asking: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        (0..64)
                            .filter_map(|_| bound.open(None).ok())
                            .collect::<Vec<Place>>()
                    })
                })
                .collect();
            asking
                .into_iter()
                .flat_map(|thread| thread.join().expect("no thread panics"))
                .collect()
        });
        assert_eq!(given.len(), 5);
        assert_eq!(bound.held(), 5);
    }

    /// What a refusal says: who holds too many, and how many that is.
    #[test]
    fn a_refusal_says_whose_bound_it_is() {
        assert_eq!(
            Refusal::Caller { limit: 16 }.to_string(),
            "this caller already holds 16 subscriptions: end one before opening another"
        );
        assert_eq!(
            Refusal::Transport { limit: 128 }.to_string(),
            "this server already holds 128 subscriptions over HTTP: try again later"
        );
    }

    /// The bound of this server: the figure of the transport, and for one
    /// caller the figure of one connection on a byte stream.
    #[test]
    fn the_bound_of_this_server_is_the_one_documented() {
        let bound = ListenBound::default();
        assert_eq!(
            (bound.on_transport, bound.per_caller),
            (
                SUBSCRIPTIONS_ON_HTTP,
                crate::mcp::server::SUBSCRIPTIONS_PER_CONNECTION
            )
        );
        assert_eq!((SUBSCRIPTIONS_ON_HTTP, bound.per_caller), (128, 16));
    }
}
