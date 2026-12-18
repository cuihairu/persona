//! Number matching authorization relay (数字匹配授权，`docs/design/number-matching.md`).
//!
//! Stateful counterpart of `persona_core::auth::number_matching` (the pure
//! protocol layer): the relay keeps the challenge ledger (TTL / one-time use /
//! wrong-attempt counting), the approver verify-key enrollment, the
//! anti-bombing throttle (per-minute cap + silence period after consecutive
//! rejections) and the "it's not me" panic alert fan-out.
//!
//! The challenge number never reaches this server: it stores only the
//! SHA-256 of the number and the sealed E2EE envelope, which only the two
//! paired devices can open. Signature verification runs against the enrolled
//! Ed25519 verify key of the approver device, so a replayed or forged
//! response cannot flip a challenge to approved.
//!
//! Routes (`/api/v1/nm/*`, all Bearer-gated — device identity comes from the
//! token, unlike the account-less `/pairing` relay, because verification and
//! throttling key on a device identity):
//! - `PUT /nm/pubkey`                        enroll this device's verify key
//! - `POST /nm/challenges`                   create a challenge (requester)
//! - `GET /nm/challenges/inbox`              pending challenges for me (approver)
//! - `POST /nm/challenges/{txid}/response`   submit the signed decision (approver)
//! - `GET /nm/challenges/{txid}`             decision status (requester)
//! - `GET /nm/alerts`                        pending panic alerts for me (fetch consumes)

use axum::extract::{Path, State};

use axum::http::StatusCode;

use axum::response::IntoResponse;

use axum::Extension;

use axum::Json;

use base64::engine::general_purpose::STANDARD as B64;

use base64::Engine as _;

use chrono::Utc;

use serde::Deserialize;

use serde_json::json;

use sqlx::any::AnyRow;

use sqlx::Row;

use super::ApiError;

use crate::auth::DeviceName;

use crate::db::repo::NmRepository;

use crate::state::AppState;

use persona_core::auth::number_matching as nm;

/// Cap on the sealed challenge payload (a sealed challenge is a few hundred
/// bytes; this rejects nonsense early, mirroring the pairing mailbox guard).
const MAX_SEALED_BYTES: usize = 4096;

#[derive(Deserialize)]
pub struct EnrollKeyRequest {
    pub verify_key: String,
}

#[derive(Deserialize)]
pub struct CreateChallengeRequest {
    /// Authorization transaction id (client-generated UUID; the replay anchor).
    pub txid: String,
    /// Approver device name. Must equal the requesting device for a
    /// same-device downgrade.
    pub approver_device: String,
    /// SHA-256(b64) of the challenge number; empty string for a same-device
    /// downgrade (no number exists).
    pub number_hash: String,
    pub context_digest: String,
    /// Context shown on both devices (display only; the digest is the bound copy).
    pub context: nm::NmContext,
    /// Challenge digit count (3..=6; 0 for a same-device downgrade).
    pub digits: u8,
    /// Base64 of `seal_challenge` output.
    pub sealed_challenge: String,
}

#[derive(Deserialize)]
pub struct RespondRequest {
    pub payload: String,
    pub signature: String,
}

#[cfg(test)]
mod tests;

mod challenge;
mod limits;
mod response;

pub use challenge::{challenge_status, create_challenge, enroll_key, inbox};
use limits::*;
pub use response::{alerts, submit_response};
