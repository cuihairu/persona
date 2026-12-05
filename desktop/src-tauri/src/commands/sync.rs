use super::*;

mod authorization;
mod config;
mod devices;
mod pairing;
mod runtime;

pub use authorization::*;
pub use config::*;
pub use devices::*;
pub use pairing::*;
pub use runtime::*;

/// Consult the sync-management ruling (`V1-AUTHZ-013`) at the admin command
/// edge: authorize/revoke/rotate are each judged before any local or remote
/// state changes, so a denied principal never reaches a side effect. The
/// desktop face always acts as the local session — the judgment keeps the
/// membership/key-material surface ruled (a data-plane credential would be
/// refused at the PDP).
fn sync_ruling_denial(action: persona_core::authz::AuthzAction) -> Option<String> {
    persona_core::authz::ensure_sync_management_allowed(action)
        .err()
        .map(|e| e.to_string())
}
