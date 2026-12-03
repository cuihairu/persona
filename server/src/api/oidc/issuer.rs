//! Issuer keys (Ed25519 seeds, persisted in `oidc_keys`), discovery and JWKS.
//!
//! One active key is kept per server. On first use the key is generated
//! (OS CSPRNG seed) and stored; restarts reload it, so id_tokens stay
//! verifiable across restarts and JWKS consumers can cache. Rotation is a
//! manual operator action (insert a new row + set `retired_at` on the old
//! one) and is intentionally not automated in v1. The server layer only ever
//! handles opaque 32-byte seeds — the JWS face lives in core.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;

use super::{now_rfc3339, oidc_disabled, require_issuer, RfcError};
use crate::state::AppState;

use persona_core::auth::oidc as proto;

/// Load the active issuer key as (kid, seed), creating it on first use. The
/// insert uses `INSERT OR IGNORE` on the derived kid, so two concurrent
/// first boots converge on one key (loser re-reads).
pub(super) async fn ensure_key(state: &AppState) -> Result<(String, [u8; 32]), RfcError> {
    let row: Option<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT kid, secret_seed FROM oidc_keys WHERE retired_at IS NULL
         ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "oidc key read failed");
        RfcError::server("issuer key unavailable")
    })?;

    if let Some((kid, seed)) = row {
        return decode_seed(&kid, seed);
    }

    let seed: [u8; 32] = rand::random();
    let kid = proto::kid_from_seed(&seed);
    let _ = sqlx::query(
        "INSERT OR IGNORE INTO oidc_keys (kid, secret_seed, created_at) VALUES (?, ?, ?)",
    )
    .bind(&kid)
    .bind(seed.as_slice())
    .bind(now_rfc3339())
    .execute(&state.pool)
    .await;
    // Re-read: on a concurrent-insert race the winner's row is what sticks.
    let row: (String, Vec<u8>) = sqlx::query_as(
        "SELECT kid, secret_seed FROM oidc_keys WHERE kid = ? AND retired_at IS NULL",
    )
    .bind(&kid)
    .fetch_one(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "oidc key write/read race failed");
        RfcError::server("issuer key unavailable")
    })?;
    decode_seed(&row.0, row.1)
}

fn decode_seed(kid: &str, seed: Vec<u8>) -> Result<(String, [u8; 32]), RfcError> {
    let seed: [u8; 32] = seed.try_into().map_err(|_| {
        tracing::error!("oidc issuer key seed has the wrong length");
        RfcError::server("issuer key corrupt")
    })?;
    Ok((kid.to_string(), seed))
}

/// GET /.well-known/openid-configuration — the provider advertises exactly
/// one flow shape (code + PKCE S256 + EdDSA id_tokens + openid scope).
pub async fn discovery(State(state): State<AppState>) -> Response {
    let issuer = match require_issuer(&state) {
        Ok(issuer) => issuer,
        Err(error) => return error.into_response_basic(),
    };
    Json(proto::discovery_document(&issuer)).into_response()
}

/// GET /.well-known/jwks.json — the public half of the active issuer key.
pub async fn jwks(State(state): State<AppState>) -> Response {
    if state.oidc_issuer.is_none() {
        return oidc_disabled().into_response_basic();
    }
    let (kid, seed) = match ensure_key(&state).await {
        Ok(pair) => pair,
        Err(error) => return error.into_response_basic(),
    };
    Json(serde_json::json!({ "keys": [proto::jwk_from_seed(&seed, &kid)] })).into_response()
}
