//! Session-face operations of [`super::PersonaService`] (LAY-087, split by
//! complete operation family):
//! - [`lifecycle`]: construction, provider injection, unlock/lock and the
//!   lock cleanup sweep;
//! - [`protection`]: tier protection policies (`V1-SEC-002`), operation
//!   verification grants (`V1-SEC-003`) and the root-secret layer
//!   (`V1-SEC-005`);
//! - [`auto_lock`]: the inactivity auto-lock surfaces;
//! - [`gates`]: the re-auth / authorization gate stack (`V1-AUTHZ-*`);
//! - [`shared_session`]: the shared cross-process session row
//!   (session-contract ruling 3);
//! - [`identity_switch`]: active identity switching (`V1-SESSION-006`).
//!
//! Lock order and audit order are pinned by the service-level tests and must
//! not drift between these files: `lock` sweeps manager-side session →
//! monitoring → capture seam → shared row → local crypto context →
//! verifications → root-secret layer, in that order.

use super::*;

mod auto_lock;
mod gates;
mod identity_switch;
mod lifecycle;
mod protection;
mod shared_session;

/// The shared cross-process session row (docs/src/design/session-contract.md,
/// ruling 3 / V1-SESSION-003). Session metadata only — no key material: the
/// local inactivity window stays process-local, this row is what every entry
/// point re-reads per request to agree on lock state, the transition epoch,
/// and the absolute deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    /// +1 on every state transition (unlock, or active→locked); re-locking an
    /// already-locked row is a no-op and must not bump it.
    pub unlock_epoch: i64,
    /// `false` = armed (active), `true` = locked.
    pub locked: bool,
    /// RFC3339 anchor of the last arm; the absolute deadline is
    /// `armed_at + absolute_timeout_secs` judged locally by every process's
    /// own clock (the armer does not need to stay alive).
    pub armed_at: Option<String>,
    /// Absolute cap copied from the configured timeout at arm time. The
    /// "never" tier is encoded as `i64::MAX` (the deadline never arrives).
    pub absolute_timeout_secs: i64,
    /// Observable snapshot of the active identity (semantic owner:
    /// V1-SESSION-002/006; the persistent authority stays
    /// `workspaces.active_identity_id`).
    pub identity_id: Option<String>,
    /// `desktop` | `cli` | `bridge` | `agent` — who last armed the session.
    pub armed_by: Option<String>,
    pub updated_at: String,
}
