//! DR-9 real-time notification hub (MT-RT-001a).
//!
//! `GET /api/v1/notifications/hub` is a WebSocket that pushes **metadata-only**
//! change events to the connected account. The DR-9 payload rule is absolute:
//! an event carries the change *type* plus the routing ids (account / org /
//! vault id and, where relevant, the new `head_seq`) — never vault content,
//! never key material, never credentials. A client that receives a frame learns
//! "something changed", never "what changed".
//!
//! Channels
//! --------
//! Events fan out over channels named `account:<account_id>` and `org:<org_id>`.
//! A connection subscribes at upgrade time to its own account channel plus
//! every `confirmed` membership of an **active** organization. Membership
//! changes made mid-connection are not retroactively subscribed: the client is
//! told to reconnect, because it has just received an [`HubEvent::OrgMemberChanged`]
//! frame telling it the set moved.
//!
//! Auth
//! ----
//! The handshake is authenticated **before** the upgrade: either a short-lived
//! single-use ticket (`?ticket=`) or an account Bearer. A bad/expired ticket
//! or token is refused with HTTP 401 and the socket is never opened. Static
//! device tokens carry no account identity and are rejected like any other
//! failure, so a channel can only ever be reached by its own account.
//!
//! Slow-client policy
//! ------------------
//! Each channel is a bounded `broadcast` ring. Publishing is non-blocking
//! (`broadcast::send` ignores "no receivers"), so a dead or lagging connection
//! can never stall a writer. A receiver that falls behind the ring observes
//! `Lagged` and is dropped with an explicit `closed` frame rather than being
//! allowed to buffer without bound; a stalled socket write is bounded by
//! [`SLOW_CLIENT_WRITE_TIMEOUT`].

use std::collections::HashMap;
use std::sync::Mutex;
#[cfg(feature = "full")]
use std::time::Duration;

use serde::Serialize;
use tokio::sync::broadcast;
#[cfg(feature = "full")]
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
#[cfg(feature = "full")]
use tokio_stream::wrappers::BroadcastStream;

/// Depth of each channel's `broadcast` ring. A subscriber that falls this far
/// behind is dropped with an explicit `closed` frame.
pub const CHANNEL_CAPACITY: usize = 256;

/// Ticket lifetime (seconds). The client must upgrade within this window.
/// (Used only by the `full` notification surface; the relay subset compiles
/// the hub without the upgrade handlers.)
#[cfg(feature = "full")]
pub const TICKET_TTL_SECS: u64 = 60;

/// The maximum time the hub waits for a single socket write before dropping the
/// client: a stalled peer (mobile radio, suspended laptop) must not pin a task
/// forever.
#[cfg(feature = "full")]
pub const SLOW_CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// `account:<account_id>` — the personal-vault + session channel of one account.
pub fn account_channel(account_id: &str) -> String {
    format!("account:{account_id}")
}

/// `org:<org_id>` — a confirmed member's organization channel.
pub fn org_channel(org_id: &str) -> String {
    format!("org:{org_id}")
}

/// The channel that receives a vault's `SyncVaultUpdate`. A personal vault is
/// keyed by its owner's account id; an organization vault by the org id.
pub fn vault_channel(vault_type: &str, vault_id: &str) -> String {
    if vault_type == "org" {
        org_channel(vault_id)
    } else {
        account_channel(vault_id)
    }
}

/// One notification event. `#[serde(tag = "type")]` fixes the wire discriminator
/// and `rename_all = "PascalCase"` pins the DR-9 names on the wire.
///
/// Every field is a routing id, an enum-like string, or a monotonically
/// increasing sequence number — nothing that could be a secret.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "PascalCase")]
pub enum HubEvent {
    /// A personal or organization vault's `head_seq` advanced, so the client
    /// pulls the increment. `head_seq` is the relay's own water level for that
    /// vault; the payload never says what the new ops contain.
    SyncVaultUpdate {
        vault_type: String,
        vault_id: String,
        head_seq: i64,
    },
    /// A member's role / collections / membership status changed.
    /// `action` is the coarse verb, `account_id` the affected member (absent
    /// when the grantee is a group, which only the org channel can route),
    /// `status` the membership's resulting state.
    OrgMemberChanged {
        org_id: String,
        account_id: Option<String>,
        action: String,
        role: Option<String>,
        status: String,
        permission: Option<String>,
    },
    /// An account session was revoked: the client locks the UI and drops its
    /// cached session immediately rather than waiting for the next request to
    /// fail.
    SessionRevoked { account_id: String },
    /// An emergency-access arrangement reached `Initiated` — the wait window is
    /// open. Both parties are notified; the escrowed envelope stays on the
    /// server behind the wait gate.
    EmergencyAccessInitiated {
        id: String,
        grantor_id: String,
        trustee_id: String,
        mode: String,
        wait_time_days: i64,
    },
}

/// One subscribed channel as a `Stream` of events, so a connection can merge
/// every channel it watches into a single `select!` branch.
///
/// The receiver is wrapped in [`BroadcastStream`] because a broadcast
/// `recv()` future deregisters its waker when it is dropped — polling a fresh
/// `recv()` per call would never wake for an event that arrives between
/// polls. The wrapper keeps the future alive across polls and surfaces the
/// lag signal as [`BroadcastStreamRecvError::Lagged`], mapped back to the
/// broadcast error the connection uses to drop a client that cannot keep up.
#[cfg(feature = "full")]
pub(crate) struct ChannelStream {
    stream: BroadcastStream<HubEvent>,
}

#[cfg(feature = "full")]
impl ChannelStream {
    pub(crate) fn new(receiver: broadcast::Receiver<HubEvent>) -> Self {
        Self {
            stream: BroadcastStream::new(receiver),
        }
    }
}

#[cfg(feature = "full")]
impl futures::Stream for ChannelStream {
    type Item = Result<HubEvent, broadcast::error::RecvError>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match std::pin::Pin::new(&mut self.stream).poll_next(cx) {
            // A closed channel has no further events; `select_all` retires it.
            std::task::Poll::Ready(Some(Ok(event))) => std::task::Poll::Ready(Some(Ok(event))),
            std::task::Poll::Ready(Some(Err(BroadcastStreamRecvError::Lagged(skipped)))) => {
                std::task::Poll::Ready(Some(Err(broadcast::error::RecvError::Lagged(skipped))))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// The process-global hub: a registry of bounded broadcast channels keyed by
/// channel name. Cheap to clone; `AppState` owns one instance and shares it
/// with every connection.
pub struct Hub {
    channels: Mutex<HashMap<String, broadcast::Sender<HubEvent>>>,
}

impl Default for Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Hub {
    pub fn new() -> Self {
        Self {
            channels: Mutex::new(HashMap::new()),
        }
    }

    /// Subscribes to a channel, creating its ring on first use.
    ///
    /// A ring whose last receiver has gone away is pruned on the next subscribe,
    /// so a long-lived server does not accumulate one entry per account that has
    /// ever connected and then disconnected.
    pub fn subscribe(&self, channel: &str) -> broadcast::Receiver<HubEvent> {
        let mut channels = self.channels.lock().expect("hub channels lock");
        channels.retain(|_, sender| sender.receiver_count() > 0);
        channels
            .entry(channel.to_owned())
            .or_insert_with(|| broadcast::channel(CHANNEL_CAPACITY).0)
            .subscribe()
    }

    /// Publishes to one channel, returning immediately whether or not anybody is
    /// listening. A channel with no subscribers is a no-op, never a stall.
    pub fn publish(&self, channel: &str, event: HubEvent) {
        let sender = self
            .channels
            .lock()
            .expect("hub channels lock")
            .get(channel)
            .cloned();
        if let Some(sender) = sender {
            // Non-blocking: a full ring drops the oldest frame and reports it,
            // and "no receivers" is not an error either way.
            let _ = sender.send(event);
        }
    }

    /// Publishes the same event to several channels — an org event goes to the org
    /// channel *and* the affected member's account channel.
    pub fn publish_to(&self, channels: &[&str], event: HubEvent) {
        for channel in channels {
            self.publish(channel, event.clone());
        }
    }

    /// `SyncVaultUpdate` for a vault: a personal vault rides its owner's account
    /// channel, an organization vault the org channel.
    pub fn publish_vault_update(&self, vault_type: &str, vault_id: &str, head_seq: i64) {
        self.publish(
            &vault_channel(vault_type, vault_id),
            HubEvent::SyncVaultUpdate {
                vault_type: vault_type.to_owned(),
                vault_id: vault_id.to_owned(),
                head_seq,
            },
        );
    }

    /// `OrgMemberChanged` for one member of one org. Every confirmed member is
    /// told through the org channel; the affected member is additionally told on
    /// their own account channel so a client can re-subscribe when a pending
    /// invitation becomes confirmed.
    pub fn publish_org_member_changed(
        &self,
        org_id: &str,
        account_id: Option<&str>,
        action: &str,
        role: Option<&str>,
        status: &str,
        permission: Option<&str>,
    ) {
        let event = HubEvent::OrgMemberChanged {
            org_id: org_id.to_owned(),
            account_id: account_id.map(str::to_owned),
            action: action.to_owned(),
            role: role.map(str::to_owned),
            status: status.to_owned(),
            permission: permission.map(str::to_owned),
        };
        match account_id {
            Some(account_id) => self.publish_to(
                &[
                    org_channel(org_id).as_str(),
                    account_channel(account_id).as_str(),
                ],
                event,
            ),
            None => self.publish(&org_channel(org_id), event),
        }
    }

    /// `SessionRevoked` for an account: every live connection of that account is
    /// told to lock and kick immediately.
    pub fn publish_session_revoked(&self, account_id: &str) {
        self.publish(
            &account_channel(account_id),
            HubEvent::SessionRevoked {
                account_id: account_id.to_owned(),
            },
        );
    }

    /// `EmergencyAccessInitiated` for both ends of the arrangement: grantor and
    /// trustee each learn that a wait window opened.
    pub fn publish_emergency_access_initiated(
        &self,
        id: &str,
        grantor_id: &str,
        trustee_id: &str,
        mode: &str,
        wait_time_days: i64,
    ) {
        let event = HubEvent::EmergencyAccessInitiated {
            id: id.to_owned(),
            grantor_id: grantor_id.to_owned(),
            trustee_id: trustee_id.to_owned(),
            mode: mode.to_owned(),
            wait_time_days,
        };
        self.publish_to(
            &[
                account_channel(grantor_id).as_str(),
                account_channel(trustee_id).as_str(),
            ],
            event,
        );
    }
}
