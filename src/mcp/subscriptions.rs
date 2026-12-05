//! Opt-in notification subscriptions (MCP 2026-07-28,
//! `basic/patterns/subscriptions`).
//!
//! Modern MCP replaced "the server may notify whenever it likes" with an
//! explicit opt-in: the client issues `subscriptions/listen` naming the
//! notification types it wants, and the server MUST NOT deliver a type no
//! live subscription asked for. Before this module, `spawn_config_watcher`
//! broadcast `tools/list_changed` + `resources/list_changed` to every live
//! session unconditionally.
//!
//! The registry is transport-agnostic on purpose: an entry is a filter and
//! the channel of the `subscriptions/listen` request that created it, so a
//! stdio session and an HTTP session register through the same call. It
//! holds no id: whoever reads the channel knows which request it serves, and
//! names that request in every notification it writes for it.
//!
//! Scope: request-scoped notifications do NOT belong here.
//! `notifications/progress` correlates to one in-flight request through
//! its `progressToken` and is absent from the spec's exhaustive opt-in
//! list, so it keeps flowing on the session channel directly.

use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use super::notifications::{self, Outbox};

/// The three list-changed notification types a client can opt into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationTopic {
    /// `notifications/tools/list_changed`
    ToolsListChanged,
    /// `notifications/prompts/list_changed`
    PromptsListChanged,
    /// `notifications/resources/list_changed`
    ResourcesListChanged,
}

/// What one subscription listens to: the opt-in filter of the 2026-07-28
/// spec, as accepted for a `subscriptions/listen` request.
///
/// The SDK reads the request (`params.notifications`) and narrows it to what
/// this server serves; the binding registers the outcome here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionFilter {
    /// `notifications/tools/list_changed`.
    pub tools_list_changed: bool,
    /// `notifications/prompts/list_changed`.
    pub prompts_list_changed: bool,
    /// `notifications/resources/list_changed`.
    pub resources_list_changed: bool,
    /// The resources whose `notifications/resources/updated` are wanted.
    pub resource_subscriptions: Vec<String>,
}

impl SubscriptionFilter {
    /// True when this subscription opted into `topic`.
    #[must_use]
    pub fn wants_topic(&self, topic: NotificationTopic) -> bool {
        match topic {
            NotificationTopic::ToolsListChanged => self.tools_list_changed,
            NotificationTopic::PromptsListChanged => self.prompts_list_changed,
            NotificationTopic::ResourcesListChanged => self.resources_list_changed,
        }
    }

    /// True when this subscription named `uri` in `resourceSubscriptions`.
    #[must_use]
    pub fn wants_resource(&self, uri: &str) -> bool {
        self.resource_subscriptions.iter().any(|u| u == uri)
    }

    /// True when the client asked for nothing at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.tools_list_changed
            && !self.prompts_list_changed
            && !self.resources_list_changed
            && self.resource_subscriptions.is_empty()
    }

    /// Drop resource URIs whose scheme no handler serves.
    ///
    /// The acknowledgement must echo "the subset of supported
    /// notification types", not a copy of the request: a client that
    /// subscribes to `ssh://prod/etc/passwd` has to learn from the ack
    /// that nothing will ever arrive for it.
    #[must_use]
    pub fn restricted_to_schemes(mut self, schemes: &[&str]) -> Self {
        self.resource_subscriptions.retain(|uri| {
            uri.split_once("://")
                .is_some_and(|(scheme, _)| schemes.contains(&scheme))
        });
        self
    }
}

/// One live subscription: what it listens to, and where what is published
/// for it is queued.
///
/// It is known by its channel and by nothing else. The id a client reads in
/// a notification is the JSON-RPC `id` of its `subscriptions/listen` request
/// (MCP 2026-07-28 makes the two the same thing), and it is not kept here:
/// a request id is chosen by its client, so two connections may each hold a
/// subscription `1`.
struct Entry {
    filter: SubscriptionFilter,
    tx: Outbox,
}

/// Server-wide registry of live subscriptions.
///
/// Cloning is cheap (two `Arc`s). `std::sync::Mutex` is deliberate: no
/// `.await` happens inside any critical section, and the publish path is
/// called from non-async contexts such as the config-watcher callback.
#[derive(Default, Clone)]
pub struct SubscriptionRegistry {
    entries: Arc<std::sync::Mutex<Vec<Entry>>>,
}

impl SubscriptionRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a subscription: what is published for `filter` is queued on
    /// `tx` from now on.
    ///
    /// The registry mints nothing and names nothing: MCP 2026-07-28 states
    /// the subscription id "is not an independent identifier space", it is
    /// the id of the `subscriptions/listen` request, and whoever reads the
    /// other end of `tx` writes it into each notification.
    pub fn register(&self, filter: SubscriptionFilter, tx: Outbox) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.push(Entry { filter, tx });
        }
    }

    /// Drop every subscription created over `tx` (session teardown).
    /// Returns how many were removed.
    pub fn remove_for_tx(&self, tx: &Outbox) -> usize {
        let Ok(mut entries) = self.entries.lock() else {
            return 0;
        };
        let before = entries.len();
        entries.retain(|e| !e.tx.same_channel(tx));
        before.saturating_sub(entries.len())
    }

    /// Number of live subscriptions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.lock().map_or(0, |e| e.len())
    }

    /// True when no subscription is live.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Every distinct resource URI some live subscription is watching,
    /// sorted and deduplicated.
    #[must_use]
    pub fn subscribed_resource_uris(&self) -> Vec<String> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        let mut uris: Vec<String> = entries
            .iter()
            .flat_map(|e| e.filter.resource_subscriptions.iter().cloned())
            .collect();
        drop(entries);
        uris.sort();
        uris.dedup();
        uris
    }

    /// Deliver a list-changed notification to the subscriptions that
    /// asked for `topic` — and to nobody else. Returns the delivery count.
    pub fn publish_topic(&self, topic: NotificationTopic) -> usize {
        let targets = self.targets(|f| f.wants_topic(topic));
        let notification = match topic {
            NotificationTopic::ToolsListChanged => notifications::tools_list_changed(),
            NotificationTopic::PromptsListChanged => notifications::prompts_list_changed(),
            NotificationTopic::ResourcesListChanged => notifications::resources_list_changed(),
        };
        self.deliver(&targets, &notification)
    }

    /// Deliver `notifications/resources/updated` for `uri` to the
    /// subscriptions that named it. Returns the delivery count.
    pub fn publish_resource_updated(&self, uri: &str) -> usize {
        let targets = self.targets(|f| f.wants_resource(uri));
        self.deliver(&targets, &notifications::resource_updated(uri))
    }

    fn targets<P>(&self, predicate: P) -> Vec<Outbox>
    where
        P: Fn(&SubscriptionFilter) -> bool,
    {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        entries
            .iter()
            .filter(|e| predicate(&e.filter))
            .map(|e| e.tx.clone())
            .collect()
    }

    /// Fire-and-forget delivery. A full channel drops the message (the
    /// client refreshes on demand); a closed channel prunes its entries so
    /// dead subscriptions cannot accumulate.
    ///
    /// A dead subscription is one whose CHANNEL is closed, which is all the
    /// registry knows a subscription by: the end of one connection is not
    /// the end of another that chose the same request id.
    ///
    /// Each target is queued its own copy of `notification`, whatever it
    /// is: nothing here reads it.
    fn deliver<N: Clone>(&self, targets: &[mpsc::Sender<N>], notification: &N) -> usize {
        let mut delivered: usize = 0;
        let mut any_closed = false;
        for tx in targets {
            match tx.try_send(notification.clone()) {
                Ok(()) => delivered = delivered.saturating_add(1),
                Err(TrySendError::Closed(_)) => any_closed = true,
                Err(TrySendError::Full(_)) => {}
            }
        }
        if any_closed && let Ok(mut entries) = self.entries.lock() {
            entries.retain(|e| !e.tx.is_closed());
        }
        delivered
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tokio::sync::mpsc;

    use super::*;
    use crate::mcp::notifications::{Inbox, wire};

    fn ch() -> (Outbox, Inbox) {
        mpsc::channel(8)
    }

    fn tools_only() -> SubscriptionFilter {
        SubscriptionFilter {
            tools_list_changed: true,
            ..SubscriptionFilter::default()
        }
    }

    fn watching(uri: &str) -> SubscriptionFilter {
        SubscriptionFilter {
            resource_subscriptions: vec![uri.to_string()],
            ..SubscriptionFilter::default()
        }
    }

    #[test]
    fn publish_topic_reaches_only_subscribers_of_that_topic() {
        let reg = SubscriptionRegistry::new();
        let (tx_tools, mut rx_tools) = ch();
        let (tx_res, mut rx_res) = ch();

        reg.register(tools_only(), tx_tools);
        reg.register(
            SubscriptionFilter {
                resources_list_changed: true,
                ..SubscriptionFilter::default()
            },
            tx_res,
        );

        assert_eq!(reg.publish_topic(NotificationTopic::ToolsListChanged), 1);

        let n = rx_tools.try_recv().expect("tools subscriber receives");
        assert_eq!(
            wire(&n),
            json!({ "method": "notifications/tools/list_changed" })
        );
        assert!(
            rx_res.try_recv().is_err(),
            "a resources-only subscriber MUST NOT receive tools/list_changed"
        );
    }

    /// Each topic is published as the notification of that topic, to the
    /// subscriptions that asked for it and to no other.
    #[test]
    fn each_topic_is_published_as_its_own_notification() {
        let reg = SubscriptionRegistry::new();
        let topics = [
            (
                NotificationTopic::ToolsListChanged,
                tools_only(),
                "notifications/tools/list_changed",
            ),
            (
                NotificationTopic::PromptsListChanged,
                SubscriptionFilter {
                    prompts_list_changed: true,
                    ..SubscriptionFilter::default()
                },
                "notifications/prompts/list_changed",
            ),
            (
                NotificationTopic::ResourcesListChanged,
                SubscriptionFilter {
                    resources_list_changed: true,
                    ..SubscriptionFilter::default()
                },
                "notifications/resources/list_changed",
            ),
        ];
        let mut listeners = Vec::new();
        for (_, filter, _) in &topics {
            let (tx, rx) = ch();
            reg.register(filter.clone(), tx);
            listeners.push(rx);
        }

        for (index, (topic, _, method)) in topics.iter().enumerate() {
            assert_eq!(reg.publish_topic(*topic), 1, "{method}");
            for (listener, rx) in listeners.iter_mut().enumerate() {
                let received = rx.try_recv().ok().map(|n| wire(&n));
                let expected = (listener == index).then(|| json!({ "method": method }));
                assert_eq!(received, expected, "{method} read by listener {listener}");
            }
        }
    }

    #[test]
    fn resource_updated_only_for_named_uris() {
        let reg = SubscriptionRegistry::new();
        let (tx, mut rx) = ch();
        reg.register(watching("history://recent"), tx);

        assert_eq!(reg.publish_resource_updated("health://server"), 0);
        assert!(
            rx.try_recv().is_err(),
            "an unrequested URI MUST NOT be delivered"
        );

        assert_eq!(reg.publish_resource_updated("history://recent"), 1);
        let n = rx.try_recv().expect("subscribed URI is delivered");
        // The registry names no subscription: the id is written by whoever
        // reads the channel, for the request it serves.
        assert_eq!(
            wire(&n),
            json!({
                "method": "notifications/resources/updated",
                "params": { "uri": "history://recent" },
            })
        );
    }

    #[test]
    fn remove_for_tx_drops_every_subscription_of_that_session() {
        let reg = SubscriptionRegistry::new();
        let (tx_a, mut rx_a) = ch();
        let (tx_b, mut rx_b) = ch();
        reg.register(tools_only(), tx_a.clone());
        reg.register(
            SubscriptionFilter {
                prompts_list_changed: true,
                ..SubscriptionFilter::default()
            },
            tx_a.clone(),
        );
        reg.register(tools_only(), tx_b);

        assert_eq!(reg.len(), 3);
        assert_eq!(reg.remove_for_tx(&tx_a), 2);
        assert_eq!(reg.len(), 1);

        // FIND-036's guarantee, carried over from the deleted per-session
        // `resources/subscribe` map: the survivor must be B's. A count
        // alone would be satisfied by dropping B and keeping one of A's.
        assert_eq!(reg.publish_topic(NotificationTopic::ToolsListChanged), 1);
        assert_eq!(reg.publish_topic(NotificationTopic::PromptsListChanged), 0);
        assert!(
            rx_b.try_recv().is_ok(),
            "tearing down session A must not touch session B"
        );
        assert!(rx_a.try_recv().is_err(), "A's subscriptions are gone");
    }

    #[test]
    fn closed_channels_are_pruned_on_publish() {
        let reg = SubscriptionRegistry::new();
        let (tx, rx) = ch();
        reg.register(tools_only(), tx);
        drop(rx);

        assert_eq!(reg.publish_topic(NotificationTopic::ToolsListChanged), 0);
        assert_eq!(reg.len(), 0, "a dead subscription must be pruned");
    }

    /// Two connections may each hold a subscription under the same request
    /// id, which a client chooses, and to the same things. The end of one
    /// connection prunes its subscription and leaves the other's alone.
    #[test]
    fn a_dead_subscription_is_pruned_without_the_live_one_like_it() {
        let reg = SubscriptionRegistry::new();
        let (tx_gone, rx_gone) = ch();
        let (tx_live, mut rx_live) = ch();
        reg.register(tools_only(), tx_gone);
        reg.register(tools_only(), tx_live);
        drop(rx_gone);

        assert_eq!(reg.publish_topic(NotificationTopic::ToolsListChanged), 1);
        assert_eq!(reg.len(), 1, "only the dead subscription is pruned");
        assert!(rx_live.try_recv().is_ok());

        assert_eq!(
            reg.publish_topic(NotificationTopic::ToolsListChanged),
            1,
            "the live subscription is still served"
        );
        assert!(rx_live.try_recv().is_ok());
    }

    /// A subscription that does not read loses what does not fit its queue,
    /// and stays: it is its client's to refresh, and it is not dead.
    #[test]
    fn a_full_channel_loses_the_publication_and_keeps_the_subscription() {
        let reg = SubscriptionRegistry::new();
        let (tx, mut rx) = mpsc::channel(1);
        reg.register(tools_only(), tx);

        assert_eq!(reg.publish_topic(NotificationTopic::ToolsListChanged), 1);
        assert_eq!(reg.publish_topic(NotificationTopic::ToolsListChanged), 0);
        assert_eq!(reg.len(), 1, "a slow subscription is not a dead one");

        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
        assert_eq!(reg.publish_topic(NotificationTopic::ToolsListChanged), 1);
    }

    #[test]
    fn restricted_to_schemes_drops_unservable_uris() {
        let f = SubscriptionFilter {
            resource_subscriptions: vec![
                "history://recent".to_string(),
                "ssh://prod/etc/passwd".to_string(),
            ],
            ..SubscriptionFilter::default()
        }
        .restricted_to_schemes(&["history", "health"]);
        assert_eq!(
            f.resource_subscriptions,
            vec!["history://recent".to_string()]
        );
    }

    #[test]
    fn subscribed_resource_uris_is_sorted_and_deduped() {
        let reg = SubscriptionRegistry::new();
        let (tx1, _rx1) = ch();
        let (tx2, _rx2) = ch();
        reg.register(watching("history://recent"), tx1);
        reg.register(
            SubscriptionFilter {
                resource_subscriptions: vec![
                    "history://recent".to_string(),
                    "health://server".to_string(),
                ],
                ..SubscriptionFilter::default()
            },
            tx2,
        );
        assert_eq!(
            reg.subscribed_resource_uris(),
            vec![
                "health://server".to_string(),
                "history://recent".to_string()
            ]
        );
    }
}
