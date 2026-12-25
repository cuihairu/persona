//! MT-IAM-001b: enterprise OIDC / SSO group mapping — the relying-party (RP)
//! half of persona's identity stack (`/api/v1/auth/sso/*`).
//!
//! Persona stops being only an OIDC *provider* and becomes an OIDC *client*
//! to an external enterprise IdP (Entra / Okta / any conformant provider):
//!
//! 1. `GET /api/v1/auth/sso/login` fetches the IdP discovery document
//!    (cached), stores a one-time pending entry (SHA-256 of `state`, the
//!    `nonce`, the PKCE `code_verifier`, a 5-minute TTL) and 302-redirects
//!    the browser to the IdP with `response_type=code`, PKCE S256 and the
//!    `openid email profile` scopes.
//! 2. `GET /api/v1/auth/sso/callback?code&state` redeems the pending entry
//!    (single use), exchanges the code at the token endpoint, verifies the
//!    id_token (signature against the IdP JWKS, then `iss`/`aud`/`exp`/
//!    `nonce`), resolves the account by email (JIT-creating a shadow account
//!    for a first-seen email, exactly like SCIM), re-syncs the group mapping,
//!    and issues a 15-minute account session with `auth_method = 'sso'`.
//!
//! # Strong authentication (no server-side 2FA re-challenge)
//!
//! An SSO login is itself a strong authentication: the IdP performed the
//! user's MFA before it signed the id_token, and the server verifies that
//! assertion against the IdP's published key. The server-side second factors
//! (TOTP / email code / YubiKey / Duo, DR-10) therefore **never re-challenge**
//! an SSO login — exactly like a passkey login — and the organization
//! `require_passkey_or_2fa` policy is satisfied by the federated assertion.
//! The account's own factor stays in place for its password path; SSO does
//! not disable it.
//!
//! # Group mapping ("组映射")
//!
//! The id_token's `groups` claim (or userinfo's, when the id_token omits it)
//! drives a **re-sync** against `sso_group_mappings` (IdP group → org role +
//! optional collection grant):
//!
//! - every login re-derives the desired memberships/roles/grants and adds
//!   what the IdP added;
//! - memberships and grants the IdP no longer lists are removed — but only
//!   the rows SSO itself created (`org_members.sso = 1` and the
//!   `sso_grants` ledger). Rows an owner/admin granted interactively are
//!   never touched, so an IdP group change can never silently demote or
//!   remove a human-managed member;
//! - a revocation goes through the same effects as the org removal path:
//!   the envelope is destroyed, `organizations.key_epoch` rotates (DR-2
//!   forward secrecy), and `member_revoked` + `key_rotated` events land in
//!   the org audit stream.
//!
//! SSO-sourced memberships start as `invited`, like SCIM-provisioned ones:
//! the org_key envelope is sealed client-side, so the two-step zero-knowledge
//! enrollment (accept → confirm) still applies before the member can decrypt
//! org data. The mapped role and collection grants are effective immediately.
//!
//! # JIT provisioning boundaries
//!
//! A first-seen email creates a shadow account (`status = 'active'`, no
//! credential rows) exactly like SCIM, but with `claimed_at` set: the IdP has
//! already vouched for the identity, so an unauthenticated
//! `POST /api/v1/accounts/register` must not be able to claim it and bind a
//! password (that would bypass the IdP). The instance registration policy
//! (`invite_only` / `domain_allowlist`, ADMIN-001) does not gate SSO JIT —
//! the IdP is the provisioning gate; the policy governs self-service
//! registration only.
//!
//! # Fail closed
//!
//! Unknown / expired / reused `state`, a refused code exchange, and any
//! id_token verification failure (signature, `iss`, `aud`, `exp`, `nonce`,
//! unsupported alg) answer a uniform 401 with the reason logged — never a
//! session. The IdP being unreachable answers 503; there is no passwordless
//! fallback anywhere. The code, code_verifier, tokens and the client secret
//! never reach a log line. An IdP group that maps to nothing is ignored
//! (not an error).

use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat, Utc};
use persona_core::auth::oidc as proto;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use super::ApiError;
use crate::api::accounts::{issue_account_session, server_now};
use crate::auth::constant_time_eq;
use crate::sso::{DiscoveryDoc, Jwk, SsoClient, SsoFailure};
use crate::state::AppState;

#[cfg(test)]
mod tests;

mod mappings;

pub use mappings::{create_sso_mapping, delete_sso_mapping, list_sso_mappings, update_sso_mapping};

/// Pending authorization lifetime: long enough for a human to reach their IdP
/// and come back, short enough that a stale entry cannot be redeemed later.
pub(crate) const PENDING_TTL_SECS: i64 = 300;

/// Maximum `groups` claim length honored per login. The re-sync builds one
/// `IN (...)` list from the claim; a bounded cap keeps that statement small.
/// A longer claim is truncated (and logged) — an IdP that emits more than a
/// hundred groups for one user is not a configuration this server supports.
const MAX_GROUPS: usize = 128;

/// Clock-skew leeway for the id_token `exp` check (IdP and server clocks are
/// not synchronized; one minute is the usual RP allowance and never lets a
/// long-expired token through).
const EXP_LEEWAY_SECS: i64 = 60;

// ---------- wire shapes ----------

/// `GET /api/v1/auth/sso/callback` query parameters. The IdP appends either
/// `code` + `state` on success, or `error` + `error_description` on refusal.
#[derive(Debug, Deserialize)]
pub struct SsoCallbackParams {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
}

/// The SSO callback's success body: the account session the login produced.
/// `auth_method` in `account_sessions` is `'sso'`.
#[derive(Debug, Serialize)]
pub struct SsoSessionResponse {
    pub token: String,
    pub expires_in_secs: u64,
    /// The account the IdP identity resolved to (existing or JIT-created) —
    /// the callback is the only place this id is first learned.
    pub account_id: String,
}

// ---------- GET /api/v1/auth/sso/login ----------

/// `GET /api/v1/auth/sso/login` — start the authorization-code + PKCE flow.
///
/// Stores a single-use pending entry (5-minute TTL) and redirects to the
/// IdP's `authorization_endpoint`. Unconfigured → 503; the IdP discovery
/// being unreachable → 503 (never a local fallback).
pub async fn sso_login(State(state): State<AppState>) -> Result<Response, ApiError> {
    // The whole /api surface being disabled disables this login too: a session
    // token it issued could not authenticate anything (same discipline as the
    // SRP endpoints).
    state.auth.as_ref().ok_or_else(ApiError::disabled)?;
    let client = state.sso.as_deref().ok_or_else(ApiError::sso_disabled)?;
    let discovery = client.discovery().await.map_err(map_sso_failure)?;
    let now = server_now(&state)?;

    // Opportunistic hygiene: expired pending entries can never be redeemed
    // again, so every new login sweeps them (bounded by the TTL).
    let _ = state
        .db
        .query("DELETE FROM sso_pending WHERE expires_at < ?")
        .bind(rfc3339_millis(now))
        .execute(state.db.pool())
        .await;

    let sso_state = proto::generate_secret();
    let nonce = proto::generate_secret();
    // A 32-byte base64url string is a valid RFC 7636 verifier (43 chars).
    let code_verifier = proto::generate_secret();
    let challenge = proto::pkce_s256_challenge(&code_verifier);
    let expires_at = rfc3339_millis(now + chrono::Duration::seconds(PENDING_TTL_SECS));
    state
        .db
        .query(
            "INSERT INTO sso_pending (state_hash, nonce, code_verifier, issuer, expires_at, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(proto::hash_secret(&sso_state))
        .bind(&nonce)
        .bind(&code_verifier)
        .bind(client.config().issuer.as_str())
        .bind(&expires_at)
        .bind(rfc3339_millis(now))
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;

    let authorize_url = build_authorize_url(
        &discovery,
        &client.config().client_id,
        &client.config().redirect_uri,
        &sso_state,
        &nonce,
        &challenge,
    )?;
    tracing::info!(
        issuer = %client.config().issuer,
        "sso login started (redirecting to the IdP)"
    );
    Ok((StatusCode::FOUND, [(header::LOCATION, authorize_url)], ()).into_response())
}

/// Builds the IdP authorize URL. Every parameter is percent-encoded by the
/// URL builder; the client secret never appears here.
fn build_authorize_url(
    discovery: &DiscoveryDoc,
    client_id: &str,
    redirect_uri: &str,
    sso_state: &str,
    nonce: &str,
    challenge: &str,
) -> Result<String, ApiError> {
    let mut url = url::Url::parse(&discovery.authorization_endpoint)
        .map_err(|e| ApiError::internal(format!("idp authorization endpoint is not a URL: {e}")))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", "openid email profile")
        .append_pair("state", sso_state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", proto::PKCE_METHOD_S256);
    Ok(url.into())
}

// ---------- GET /api/v1/auth/sso/callback ----------

/// `GET /api/v1/auth/sso/callback?code&state` — complete the login.
///
/// Redeems the pending entry (unknown/expired/reused → uniform 401), exchanges
/// the code, verifies the id_token, resolves the account (JIT shadow account
/// for a first-seen email), re-syncs the SSO group mapping, and issues the
/// session. Every failure is fail-closed: 401 for a refused assertion, 503
/// for an unreachable IdP, never a session.
pub async fn sso_callback(
    State(state): State<AppState>,
    axum::Extension(peer): axum::Extension<crate::api::PeerIp>,
    Query(params): Query<SsoCallbackParams>,
) -> Result<(StatusCode, Json<SsoSessionResponse>), ApiError> {
    state.auth.as_ref().ok_or_else(ApiError::disabled)?;
    let client = state.sso.as_deref().ok_or_else(ApiError::sso_disabled)?;
    if let Some(error) = params.error.as_deref() {
        // The IdP itself refused (user denied consent, policy block, ...).
        tracing::warn!(
            error = %error,
            description = %params.error_description.as_deref().unwrap_or(""),
            "sso callback: the idp refused the authorization"
        );
        return Err(ApiError::sso_refused());
    }
    let Some(code) = params.code.as_deref().filter(|c| !c.is_empty()) else {
        tracing::warn!("sso callback without an authorization code");
        return Err(ApiError::sso_refused());
    };
    let Some(sso_state) = params.state.as_deref().filter(|s| !s.is_empty()) else {
        tracing::warn!("sso callback without a state");
        return Err(ApiError::sso_refused());
    };
    if sso_state.len() > 512 {
        tracing::warn!("sso callback with an oversized state");
        return Err(ApiError::sso_refused());
    }
    let now = server_now(&state)?;

    // Single-use redemption: the conditional UPDATE is the gate, so a replayed
    // state loses the race and answers the same 401 as an unknown one.
    let pending = redeem_pending(&state, sso_state, now).await?;

    let discovery = client.discovery().await.map_err(map_sso_failure)?;
    let token = client
        .exchange_code(&discovery.token_endpoint, code, &pending.code_verifier)
        .await
        .map_err(map_sso_failure)?;

    // The crypto-critical step: signature first, then the claim checks.
    let claims = verify_id_token(client, &discovery, &token.id_token, &pending.nonce, now)
        .await
        .map_err(map_sso_failure)?;
    let identity = resolve_identity(client, &discovery, &claims, token.access_token.as_deref())
        .await
        .map_err(map_sso_failure)?;

    let (account_id, created) = resolve_account(
        &state,
        &identity.email,
        identity.display_name.as_deref(),
        now,
    )
    .await?;

    // Group mapping re-sync. Only runs when the id_token/userinfo actually
    // carried a `groups` claim: an IdP that does not emit one must never
    // revoke every SSO-sourced membership as a side effect of logging in.
    if let Some(groups) = identity.groups.as_deref() {
        sync_sso_groups(&state, &account_id, groups, now).await?;
    }

    let (session_token, expires_in_secs) =
        issue_account_session(&state, &account_id, "sso", now).await?;
    state
        .login_watch
        .record_login(&format!("account:{account_id}:sso"), true, &peer.0);
    tracing::info!(
        account = %account_id,
        created,
        issuer = %client.config().issuer,
        "account SSO login OK"
    );
    Ok((
        StatusCode::OK,
        Json(SsoSessionResponse {
            token: session_token,
            expires_in_secs,
            account_id,
        }),
    ))
}

/// One redeemed pending entry: what the callback needs after the state is
/// proven single-use.
struct PendingEntry {
    nonce: String,
    code_verifier: String,
}

/// Redeems the pending entry bound to `sso_state`. Unknown, expired and
/// reused states all answer the identical uniform 401 (no oracle); the
/// conditional `UPDATE ... WHERE consumed_at IS NULL AND expires_at > now`
/// is what makes the redemption single-use under concurrency.
async fn redeem_pending(
    state: &AppState,
    sso_state: &str,
    now: DateTime<Utc>,
) -> Result<PendingEntry, ApiError> {
    let now_str = rfc3339_millis(now);
    let state_hash = proto::hash_secret(sso_state);
    let redeemed = state
        .db
        .query(
            "UPDATE sso_pending SET consumed_at = ? \
             WHERE state_hash = ? AND consumed_at IS NULL AND expires_at > ?",
        )
        .bind(&now_str)
        .bind(&state_hash)
        .bind(&now_str)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
    if redeemed != 1 {
        tracing::warn!("sso callback: unknown, expired or reused state");
        return Err(ApiError::sso_refused());
    }
    let row = state
        .db
        .query("SELECT nonce, code_verifier FROM sso_pending WHERE state_hash = ?")
        .bind(&state_hash)
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(PendingEntry {
        nonce: row.get("nonce"),
        code_verifier: row.get("code_verifier"),
    })
}

// ---------- id_token verification ----------

/// Verifies the id_token and returns its claims. Order is deliberate: the
/// signature is checked **before** any claim is read (a token that is not
/// signed by the IdP's published key is refused outright), then `iss`, `aud`,
/// `exp` and `nonce`. Any failure is [`SsoFailure::Refused`] — the caller
/// answers a uniform 401 and logs the reason.
async fn verify_id_token(
    client: &SsoClient,
    discovery: &DiscoveryDoc,
    id_token: &str,
    expected_nonce: &str,
    now: DateTime<Utc>,
) -> Result<serde_json::Value, SsoFailure> {
    let mut parts = id_token.split('.');
    let (Some(header_b64), Some(_payload_b64), Some(_sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(SsoFailure::Refused("id_token is not a compact JWS".into()));
    };
    let header_bytes = B64URL
        .decode(header_b64)
        .map_err(|_| SsoFailure::Refused("id_token header is not base64url".into()))?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| SsoFailure::Refused("id_token header is not JSON".into()))?;
    let alg = header
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SsoFailure::Refused("id_token header carries no alg".into()))?;
    let kid = header.get("kid").and_then(|v| v.as_str());

    // Signature first: fetch the key set (cached; a kid miss refetches once)
    // and verify with the algorithm the header names.
    let keys = client.jwks(&discovery.jwks_uri, kid).await?;
    let payload = verify_token_signature(alg, kid, &keys, id_token)?;

    let claims: serde_json::Value = serde_json::from_slice(payload.as_bytes())
        .map_err(|_| SsoFailure::Refused("id_token payload is not JSON".into()))?;

    // iss must be the configured issuer (byte-exact).
    let iss = claims
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SsoFailure::Refused("id_token has no iss".into()))?;
    if iss.trim_end_matches('/') != client.config().issuer {
        return Err(SsoFailure::Refused(
            "id_token iss does not match the configured issuer".into(),
        ));
    }
    // aud must contain this client (string or array form).
    let client_id = client.config().client_id.as_str();
    let aud_ok = claims
        .get("aud")
        .and_then(|aud| match aud {
            serde_json::Value::String(single) => Some(single.as_str() == client_id),
            serde_json::Value::Array(items) => {
                Some(items.iter().any(|item| item.as_str() == Some(client_id)))
            }
            _ => None,
        })
        .unwrap_or(false);
    if !aud_ok {
        return Err(SsoFailure::Refused(
            "id_token aud does not include this client".into(),
        ));
    }
    // exp must not be past (one minute of clock-skew leeway).
    let exp = claims
        .get("exp")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| SsoFailure::Refused("id_token has no exp".into()))?;
    if exp + EXP_LEEWAY_SECS < now.timestamp() {
        return Err(SsoFailure::Refused(format!(
            "id_token expired at {exp} (now {})",
            now.timestamp()
        )));
    }
    // nonce binds this token to the pending entry we minted.
    let nonce = claims
        .get("nonce")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SsoFailure::Refused("id_token has no nonce".into()))?;
    if !constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(SsoFailure::Refused(
            "id_token nonce does not match the pending request".into(),
        ));
    }
    Ok(claims)
}

/// Verifies the compact JWS signature against the JWKS key set. Supported
/// algorithms: **EdDSA (Ed25519)** and **RS256** (RSA PKCS#1 v1.5 / SHA-256).
/// ES256 is deliberately unsupported: an IdP that signs only with it is
/// refused with a clear reason (never accepted unverified) — configure the
/// IdP with an EdDSA or RSA signing key instead.
fn verify_token_signature(
    alg: &str,
    kid: Option<&str>,
    keys: &[Jwk],
    id_token: &str,
) -> Result<String, SsoFailure> {
    let expected_kty = match alg {
        "EdDSA" => "OKP",
        "RS256" => "RSA",
        other => {
            return Err(SsoFailure::Refused(format!(
                "unsupported id_token alg {other:?}: only EdDSA and RS256 are verified"
            )))
        }
    };
    let key = match kid {
        Some(kid) => keys
            .iter()
            .find(|key| key.kid.as_deref() == Some(kid))
            .ok_or_else(|| SsoFailure::Refused("no JWKS key matches the id_token kid".into()))?,
        // No kid in the header: only an unambiguous single-key set may answer.
        None => {
            let mut candidates = keys.iter().filter(|key| key.kty == expected_kty);
            let first = candidates.next().ok_or_else(|| {
                SsoFailure::Refused("id_token has no kid and the JWKS has no usable key".into())
            })?;
            if candidates.next().is_some() {
                return Err(SsoFailure::Refused(
                    "id_token has no kid and the JWKS carries several keys".into(),
                ));
            }
            first
        }
    };
    if key.kty != expected_kty {
        return Err(SsoFailure::Refused(format!(
            "id_token alg {alg:?} needs a {expected_kty} key but the JWKS key is {}",
            key.kty
        )));
    }
    // A JWK that pins its alg must pin the one the header names (RFC 7517 §4.4).
    if let Some(key_alg) = key.alg.as_deref() {
        if key_alg != alg {
            return Err(SsoFailure::Refused(format!(
                "JWKS key alg {key_alg:?} does not match the id_token alg {alg:?}"
            )));
        }
    }
    match alg {
        "EdDSA" => {
            if key.crv.as_deref() != Some("Ed25519") {
                return Err(SsoFailure::Refused(
                    "EdDSA id_token but the JWKS key is not Ed25519".into(),
                ));
            }
            let x = key
                .x
                .as_deref()
                .ok_or_else(|| SsoFailure::Refused("Ed25519 JWKS key has no x".into()))?;
            proto::verify_eddsa_jwk_x(x, id_token)
                .map_err(|e| SsoFailure::Refused(format!("EdDSA verification failed: {e}")))
        }
        "RS256" => {
            let n = key
                .n
                .as_deref()
                .ok_or_else(|| SsoFailure::Refused("RSA JWKS key has no n".into()))?;
            let e = key
                .e
                .as_deref()
                .ok_or_else(|| SsoFailure::Refused("RSA JWKS key has no e".into()))?;
            proto::verify_rs256(n, e, id_token)
                .map_err(|e| SsoFailure::Refused(format!("RS256 verification failed: {e}")))
        }
        _ => unreachable!("alg allow-list checked above"),
    }
}

// ---------- identity resolution ----------

/// The identity the IdP vouched for.
struct SsoIdentity {
    /// Lowercased email — the account key (usernames are email-shaped).
    email: String,
    display_name: Option<String>,
    /// `None` = the IdP carried no `groups` claim anywhere (do not re-sync);
    /// `Some(vec![])` = it carried an empty list (re-sync to "no groups").
    groups: Option<Vec<String>>,
}

/// Resolves email / display name / groups from the verified claims, falling
/// back to userinfo when the id_token lacks them (many IdPs put `groups`
/// only in userinfo). An `email_verified: false` is a refusal: an IdP that
/// says the address is unverified must not mint an account on it.
async fn resolve_identity(
    client: &SsoClient,
    discovery: &DiscoveryDoc,
    claims: &serde_json::Value,
    access_token: Option<&str>,
) -> Result<SsoIdentity, SsoFailure> {
    let mut email = claims
        .get("email")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let mut display_name = claims
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let mut groups = groups_claim(claims);

    if claims
        .get("email_verified")
        .and_then(|v| v.as_bool())
        .is_some_and(|verified| !verified)
    {
        return Err(SsoFailure::Refused(
            "id_token says email_verified: false".into(),
        ));
    }

    // userinfo is consulted only for claims the flow cannot do without
    // (email to key the account, groups to re-sync). A missing display name is
    // cosmetic and must never fail a login on an unreachable userinfo.
    let needs_userinfo = email.is_none() || groups.is_none();
    if needs_userinfo {
        let Some(userinfo_endpoint) = discovery.userinfo_endpoint.as_deref() else {
            return Err(SsoFailure::Refused(
                "id_token is missing claims and the IdP advertises no userinfo endpoint".into(),
            ));
        };
        let Some(access_token) = access_token else {
            return Err(SsoFailure::Refused(
                "id_token is missing claims and there is no access token for userinfo".into(),
            ));
        };
        let userinfo = client.userinfo(userinfo_endpoint, access_token).await?;
        if email.is_none() {
            email = userinfo
                .get("email")
                .and_then(|v| v.as_str())
                .map(str::to_string);
        }
        if display_name.is_none() {
            display_name = userinfo
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::to_string);
        }
        if groups.is_none() {
            groups = groups_claim(&userinfo);
        }
    }

    let email = email
        .map(|email| email.trim().to_ascii_lowercase())
        .filter(|email| !email.is_empty() && email.len() <= 256)
        .ok_or_else(|| SsoFailure::Refused("the IdP identity carries no usable email".into()))?;
    let groups = groups.map(|mut groups| {
        groups.sort();
        groups.dedup();
        if groups.len() > MAX_GROUPS {
            tracing::warn!(
                claimed = groups.len(),
                honored = MAX_GROUPS,
                "sso groups claim exceeds the supported size; truncating"
            );
            groups.truncate(MAX_GROUPS);
        }
        groups
    });
    Ok(SsoIdentity {
        email,
        display_name: display_name.filter(|name| !name.is_empty() && name.len() <= 256),
        groups,
    })
}

/// Reads a `groups` claim as a string array. Absent (or not an array) is
/// `None` — distinct from an empty array, which means "no groups".
fn groups_claim(value: &serde_json::Value) -> Option<Vec<String>> {
    let items = value.get("groups")?.as_array()?;
    Some(
        items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
    )
}

// ---------- JIT provisioning ----------

/// Resolves the account for an IdP-vouched email: an existing account logs in
/// as-is (a locked/inactive one is refused with 423, exactly like the SRP
/// path); an unknown email gets a JIT shadow account — no credential rows,
/// `status = 'active'`, exactly like SCIM — and logs in immediately (the SSO
/// callback is its login; it never needs a claim).
///
/// Returns `(account_id, created)`.
async fn resolve_account(
    state: &AppState,
    email: &str,
    display_name: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(String, bool), ApiError> {
    let existing: Option<(String, String)> = state
        .db
        .query("SELECT id, status FROM accounts WHERE username = ?")
        .bind(email)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .map(|row| (row.get("id"), row.get("status")));
    if let Some((account_id, status)) = existing {
        if status != "active" {
            tracing::warn!(
                account = %account_id,
                status = %status,
                "SSO login refused: the account is locked or inactive"
            );
            return Err(ApiError::rejection(
                StatusCode::LOCKED,
                "account is locked or inactive",
            ));
        }
        return Ok((account_id, false));
    }
    let account_id = Uuid::new_v4().to_string();
    let inserted = state
        .db
        .query(
            // `claimed_at` is set at creation: an account the IdP has already
            // vouched for must not be claimable by an unauthenticated
            // `POST /accounts/register` (which would bind a password to it and
            // bypass the IdP). The register-claim bridge stays reserved for
            // SCIM accounts that have never been authenticated.
            "INSERT INTO accounts \
             (id, username, display_name, status, claimed_at, created_at, updated_at) \
             VALUES (?, ?, ?, 'active', ?, ?, ?)",
        )
        .bind(&account_id)
        .bind(email)
        .bind(display_name)
        .bind(rfc3339_millis(now))
        .bind(rfc3339_millis(now))
        .bind(rfc3339_millis(now))
        .execute(state.db.pool())
        .await;
    match inserted {
        Ok(_) => {
            tracing::info!(account = %account_id, "SSO login provisioned a shadow account (JIT)");
            Ok((account_id, true))
        }
        Err(error) if crate::db::Dialect::is_unique_violation(&error) => {
            // A concurrent login won the insert: re-read and use it.
            let account_id: String = state
                .db
                .query_scalar("SELECT id FROM accounts WHERE username = ?")
                .bind(email)
                .fetch_one(state.db.pool())
                .await
                .map_err(ApiError::internal)?;
            Ok((account_id, false))
        }
        Err(error) => Err(ApiError::internal(error)),
    }
}

// ---------- group mapping re-sync ----------

/// One `sso_group_mappings` row as the sync reads it.
struct SsoMapping {
    org_id: String,
    role: String,
    collection_id: String,
}

/// Re-syncs the account's SSO-sourced memberships, roles and collection
/// grants from the IdP `groups` claim. See the module docs for the ownership
/// rules (SSO rows only; interactive rows untouched).
async fn sync_sso_groups(
    state: &AppState,
    account_id: &str,
    groups: &[String],
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    if groups.is_empty() {
        // Still run the revocation passes: an empty claim means the user is
        // in no mapped group, so everything SSO granted must go.
        revoke_stale_sso_grants(state, account_id, &HashMap::new()).await?;
        revoke_stale_sso_memberships(state, account_id, &HashMap::new(), now).await?;
        return Ok(());
    }
    let mappings = load_mappings(state, groups).await?;

    // Desired role per org: the strongest mapped role wins when several
    // groups point at the same org (admin > manager > user).
    let mut desired_roles: HashMap<String, String> = HashMap::new();
    // Desired grant per org: collection id -> permission, strongest wins.
    let mut desired_grants: HashMap<String, HashMap<String, String>> = HashMap::new();
    for mapping in &mappings {
        let role = desired_roles
            .entry(mapping.org_id.clone())
            .or_insert_with(|| "user".to_string());
        if role_rank(&mapping.role) > role_rank(role) {
            *role = mapping.role.clone();
        }
        if !mapping.collection_id.is_empty() {
            let permission = sso_permission_for_role(&mapping.role);
            let grants = desired_grants.entry(mapping.org_id.clone()).or_default();
            let existing = grants
                .entry(mapping.collection_id.clone())
                .or_insert_with(|| permission.to_string());
            if permission_rank(permission) > permission_rank(existing) {
                *existing = permission.to_string();
            }
        }
    }

    let now_str = rfc3339_millis(now);
    for (org_id, role) in &desired_roles {
        // A suspended tenant is frozen (ADMIN-001): do not touch its rows.
        let status: Option<String> = state
            .db
            .query_scalar("SELECT status FROM organizations WHERE id = ?")
            .bind(org_id)
            .fetch_optional(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        if status.as_deref() != Some("active") {
            tracing::warn!(
                org = %org_id,
                "sso group mapping: skipping a non-active organization"
            );
            continue;
        }
        sync_membership(state, org_id, account_id, role, &now_str).await?;
        if let Some(grants) = desired_grants.get(org_id) {
            for (collection_id, permission) in grants {
                sync_grant(
                    state,
                    org_id,
                    account_id,
                    collection_id,
                    permission,
                    &now_str,
                )
                .await?;
            }
        }
    }

    revoke_stale_sso_grants(state, account_id, &desired_grants).await?;
    revoke_stale_sso_memberships(state, account_id, &desired_roles, now).await?;
    Ok(())
}

/// Loads the mappings matching any claimed group (bounded `IN` list).
async fn load_mappings(state: &AppState, groups: &[String]) -> Result<Vec<SsoMapping>, ApiError> {
    let placeholders = vec!["?"; groups.len()].join(", ");
    let sql = format!(
        "SELECT org_id, role, collection_id FROM sso_group_mappings \
         WHERE idp_group IN ({placeholders})"
    );
    let mut query = state.db.query(&sql);
    for group in groups {
        query = query.bind(group);
    }
    let rows = query
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(rows
        .into_iter()
        .map(|row| SsoMapping {
            org_id: row.get("org_id"),
            role: row.get("role"),
            collection_id: row.get("collection_id"),
        })
        .collect())
}

/// Adds or re-asserts the SSO membership for one org. An interactive
/// membership (sso = 0) is never touched; an SSO one has its role re-synced
/// and is re-invited if it had been revoked.
async fn sync_membership(
    state: &AppState,
    org_id: &str,
    account_id: &str,
    role: &str,
    now: &str,
) -> Result<(), ApiError> {
    let existing = state
        .db
        .query(
            // `(sso <> 0) AS is_sso`: a computed comparison decodes as a
            // boolean on PostgreSQL and an integer on SQLite/MySQL — the same
            // portable shape the orgs roster uses (`any_bool`).
            "SELECT role, status, (sso <> 0) AS is_sso FROM org_members \
             WHERE org_id = ? AND account_id = ?",
        )
        .bind(org_id)
        .bind(account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let Some(row) = existing else {
        state
            .db
            .query(
                "INSERT INTO org_members (org_id, account_id, role, status, sso, invited_at, updated_at) \
                 VALUES (?, ?, ?, 'invited', 1, ?, ?)",
            )
            .bind(org_id)
            .bind(account_id)
            .bind(role)
            .bind(now)
            .bind(now)
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        record_sso_event(
            state,
            org_id,
            "member_invited",
            Some("member"),
            Some(account_id),
            Some(serde_json::json!({ "role": role, "via": "sso" })),
        )
        .await?;
        state.hub.publish_org_member_changed(
            org_id,
            Some(account_id),
            "member_invited",
            Some(role),
            "invited",
            None,
        );
        return Ok(());
    };
    let row_is_sso = flag(&row, "is_sso");
    if !row_is_sso {
        // Interactive membership: the IdP never overrides a human decision.
        return Ok(());
    }
    let current_role: String = row.get("role");
    let status: String = row.get("status");
    if status == "revoked" {
        // The IdP lists the group again: a fresh enrollment cycle.
        state
            .db
            .query(
                "UPDATE org_members SET role = ?, status = 'invited', revoked_at = NULL, \
                 key_envelope = NULL, epoch = 0, invited_at = ?, accepted_at = NULL, \
                 confirmed_at = NULL, updated_at = ? WHERE org_id = ? AND account_id = ?",
            )
            .bind(role)
            .bind(now)
            .bind(now)
            .bind(org_id)
            .bind(account_id)
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        record_sso_event(
            state,
            org_id,
            "member_invited",
            Some("member"),
            Some(account_id),
            Some(serde_json::json!({ "role": role, "via": "sso", "reason": "re-provisioned" })),
        )
        .await?;
        state.hub.publish_org_member_changed(
            org_id,
            Some(account_id),
            "member_invited",
            Some(role),
            "invited",
            None,
        );
        return Ok(());
    }
    if current_role != role {
        state
            .db
            .query("UPDATE org_members SET role = ?, updated_at = ? WHERE org_id = ? AND account_id = ?")
            .bind(role)
            .bind(now)
            .bind(org_id)
            .bind(account_id)
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        record_sso_event(
            state,
            org_id,
            "role_changed",
            Some("member"),
            Some(account_id),
            Some(serde_json::json!({ "from": current_role, "to": role, "via": "sso" })),
        )
        .await?;
        state.hub.publish_org_member_changed(
            org_id,
            Some(account_id),
            "role_changed",
            Some(role),
            &status,
            None,
        );
    }
    Ok(())
}

/// Adds or re-asserts one SSO collection grant. An interactive grant for the
/// same (collection, member) pair is left untouched — the ledger row is the
/// only proof that SSO owns a grant, and the operator's rewrite of a
/// collection's grant list wins until the next login re-asserts the mapping.
async fn sync_grant(
    state: &AppState,
    org_id: &str,
    account_id: &str,
    collection_id: &str,
    permission: &str,
    now: &str,
) -> Result<(), ApiError> {
    let collection_exists: Option<String> = state
        .db
        .query_scalar("SELECT id FROM collections WHERE id = ? AND org_id = ?")
        .bind(collection_id)
        .bind(org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if collection_exists.is_none() {
        tracing::warn!(
            org = %org_id,
            collection = %collection_id,
            "sso group mapping references a missing collection; skipping"
        );
        return Ok(());
    }
    let access: Option<String> = state
        .db
        .query_scalar(
            "SELECT permission FROM collection_access \
             WHERE collection_id = ? AND grantee_type = 'member' AND grantee_id = ?",
        )
        .bind(collection_id)
        .bind(account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let ledger: Option<String> = state
        .db
        .query_scalar(
            "SELECT permission FROM sso_grants \
             WHERE org_id = ? AND account_id = ? AND collection_id = ?",
        )
        .bind(org_id)
        .bind(account_id)
        .bind(collection_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    match (access, ledger) {
        // No grant yet: create it and record SSO ownership.
        (None, _) => {
            state
                .db
                .query(
                    "INSERT INTO collection_access (collection_id, grantee_type, grantee_id, permission, created_at, updated_at) \
                     VALUES (?, 'member', ?, ?, ?, ?)",
                )
                .bind(collection_id)
                .bind(account_id)
                .bind(permission)
                .bind(now)
                .bind(now)
                .execute(state.db.pool())
                .await
                .map_err(ApiError::internal)?;
            upsert_ledger(state, org_id, account_id, collection_id, permission, now).await?;
            record_sso_event(
                state,
                org_id,
                "collection_access_changed",
                Some("collection"),
                Some(collection_id),
                Some(serde_json::json!({ "permission": permission, "via": "sso" })),
            )
            .await?;
        }
        // An interactive grant already exists: never touch it.
        (Some(_), None) => {}
        // SSO owns the grant: keep the mapped permission current.
        (Some(current), Some(_)) => {
            if current != permission {
                state
                    .db
                    .query(
                        "UPDATE collection_access SET permission = ?, updated_at = ? \
                         WHERE collection_id = ? AND grantee_type = 'member' AND grantee_id = ?",
                    )
                    .bind(permission)
                    .bind(now)
                    .bind(collection_id)
                    .bind(account_id)
                    .execute(state.db.pool())
                    .await
                    .map_err(ApiError::internal)?;
                upsert_ledger(state, org_id, account_id, collection_id, permission, now).await?;
                record_sso_event(
                    state,
                    org_id,
                    "collection_access_changed",
                    Some("collection"),
                    Some(collection_id),
                    Some(serde_json::json!({ "permission": permission, "via": "sso" })),
                )
                .await?;
            }
        }
    }
    Ok(())
}

/// Records/replaces the SSO ownership ledger row for one grant.
async fn upsert_ledger(
    state: &AppState,
    org_id: &str,
    account_id: &str,
    collection_id: &str,
    permission: &str,
    now: &str,
) -> Result<(), ApiError> {
    let exists: Option<String> = state
        .db
        .query_scalar(
            "SELECT collection_id FROM sso_grants \
             WHERE org_id = ? AND account_id = ? AND collection_id = ?",
        )
        .bind(org_id)
        .bind(account_id)
        .bind(collection_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if exists.is_some() {
        state
            .db
            .query(
                "UPDATE sso_grants SET permission = ?, updated_at = ? \
                 WHERE org_id = ? AND account_id = ? AND collection_id = ?",
            )
            .bind(permission)
            .bind(now)
            .bind(org_id)
            .bind(account_id)
            .bind(collection_id)
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
    } else {
        state
            .db
            .query(
                "INSERT INTO sso_grants (org_id, account_id, collection_id, permission, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(org_id)
            .bind(account_id)
            .bind(collection_id)
            .bind(permission)
            .bind(now)
            .bind(now)
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
    }
    Ok(())
}

/// Removes the SSO-owned grants that are no longer desired (the IdP dropped
/// the group, or its mapping changed). Only grants whose access row still
/// carries the ledger's permission are removed — an operator who edited the
/// permission has taken the grant over, and SSO stops owning it.
async fn revoke_stale_sso_grants(
    state: &AppState,
    account_id: &str,
    desired: &HashMap<String, HashMap<String, String>>,
) -> Result<(), ApiError> {
    let ledger = state
        .db
        .query("SELECT org_id, collection_id, permission FROM sso_grants WHERE account_id = ?")
        .bind(account_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    for row in ledger {
        let org_id: String = row.get("org_id");
        let collection_id: String = row.get("collection_id");
        let ledger_permission: String = row.get("permission");
        let still_desired = desired
            .get(&org_id)
            .is_some_and(|grants| grants.contains_key(&collection_id));
        if still_desired {
            continue;
        }
        // A suspended tenant is frozen: the SSO re-sync does not write into it
        // (the ledger row is kept, so the grant is reconciled once it is
        // unsuspended and the mapping/claim state settles).
        let org_status: Option<String> = state
            .db
            .query_scalar("SELECT status FROM organizations WHERE id = ?")
            .bind(&org_id)
            .fetch_optional(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        if org_status.as_deref() != Some("active") {
            tracing::warn!(
                org = %org_id,
                "sso re-sync: not revoking grants inside a non-active organization"
            );
            continue;
        }
        let access: Option<String> = state
            .db
            .query_scalar(
                "SELECT permission FROM collection_access \
                 WHERE collection_id = ? AND grantee_type = 'member' AND grantee_id = ?",
            )
            .bind(&collection_id)
            .bind(account_id)
            .fetch_optional(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        if access.as_deref() == Some(ledger_permission.as_str()) {
            state
                .db
                .query(
                    "DELETE FROM collection_access \
                     WHERE collection_id = ? AND grantee_type = 'member' AND grantee_id = ?",
                )
                .bind(&collection_id)
                .bind(account_id)
                .execute(state.db.pool())
                .await
                .map_err(ApiError::internal)?;
            record_sso_event(
                state,
                &org_id,
                "collection_access_changed",
                Some("collection"),
                Some(&collection_id),
                Some(serde_json::json!({ "permission": null, "via": "sso", "reason": "revoked" })),
            )
            .await?;
        } else {
            tracing::info!(
                org = %org_id,
                collection = %collection_id,
                "sso grant was edited interactively; leaving it in place"
            );
        }
        state
            .db
            .query(
                "DELETE FROM sso_grants \
                 WHERE org_id = ? AND account_id = ? AND collection_id = ?",
            )
            .bind(&org_id)
            .bind(account_id)
            .bind(&collection_id)
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
    }
    Ok(())
}

/// Revokes the SSO-sourced memberships no longer backed by any claimed
/// group — the same effects as the org removal path (envelope destroyed,
/// epoch rotated, events written, clients told). Interactive memberships
/// (`sso = 0`) are never in this set. A suspended tenant is skipped (frozen).
async fn revoke_stale_sso_memberships(
    state: &AppState,
    account_id: &str,
    desired_roles: &HashMap<String, String>,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    let memberships = state
        .db
        .query(
            "SELECT org_id, role, status FROM org_members \
             WHERE account_id = ? AND sso = 1 AND status != 'revoked'",
        )
        .bind(account_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let now_str = rfc3339_millis(now);
    for row in memberships {
        let org_id: String = row.get("org_id");
        if desired_roles.contains_key(&org_id) {
            continue;
        }
        let org_status: Option<String> = state
            .db
            .query_scalar("SELECT status FROM organizations WHERE id = ?")
            .bind(&org_id)
            .fetch_optional(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        if org_status.as_deref() != Some("active") {
            tracing::warn!(
                org = %org_id,
                "sso re-sync: not revoking inside a non-active organization"
            );
            continue;
        }
        let role: String = row.get("role");
        if role == "owner" {
            // SSO never grants owner, but an operator may have promoted the
            // member interactively. Interactive promotion wins over the IdP.
            tracing::warn!(
                org = %org_id,
                account = %account_id,
                "sso re-sync: an interactively-promoted owner is not revoked by the IdP"
            );
            continue;
        }
        state
            .db
            .query(
                "UPDATE org_members SET status = 'revoked', revoked_at = ?, key_envelope = NULL, \
                 epoch = 0, updated_at = ? WHERE org_id = ? AND account_id = ?",
            )
            .bind(&now_str)
            .bind(&now_str)
            .bind(&org_id)
            .bind(account_id)
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        // DR-2 forward secrecy: removal rotates the org_key epoch.
        state
            .db
            .query(
                "UPDATE organizations SET key_epoch = key_epoch + 1, updated_at = ? WHERE id = ?",
            )
            .bind(&now_str)
            .bind(&org_id)
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        let epoch: i64 = state
            .db
            .query_scalar("SELECT key_epoch FROM organizations WHERE id = ?")
            .bind(&org_id)
            .fetch_one(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        record_sso_event(
            state,
            &org_id,
            "member_revoked",
            Some("member"),
            Some(account_id),
            Some(serde_json::json!({ "via": "sso" })),
        )
        .await?;
        state.hub.publish_org_member_changed(
            &org_id,
            Some(account_id),
            "member_revoked",
            Some(&role),
            "revoked",
            None,
        );
        record_sso_event(
            state,
            &org_id,
            "key_rotated",
            Some("organization"),
            Some(&org_id),
            Some(serde_json::json!({ "epoch": epoch, "reason": "member_revoked", "via": "sso" })),
        )
        .await?;
        tracing::info!(
            org = %org_id,
            account = %account_id,
            "sso re-sync revoked a membership the IdP no longer grants"
        );
    }
    Ok(())
}

// ---------- shared helpers ----------

/// Writes an org audit event under the system principal (SSO is a server-side
/// automation; `actor_account_id` NULL marks it as such).
async fn record_sso_event(
    state: &AppState,
    org_id: &str,
    event_type: &str,
    target_type: Option<&str>,
    target_id: Option<&str>,
    payload: Option<serde_json::Value>,
) -> Result<(), ApiError> {
    state
        .db
        .query(
            "INSERT INTO org_events (id, org_id, actor_account_id, event_type, target_type, target_id, payload) \
             VALUES (?, ?, NULL, ?, ?, ?, ?)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(org_id)
        .bind(event_type)
        .bind(target_type)
        .bind(target_id)
        .bind(payload.map(|p| p.to_string()))
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(())
}

/// Role strength ladder for picking the strongest mapped role per org.
fn role_rank(role: &str) -> u8 {
    match role {
        "admin" => 3,
        "manager" => 2,
        "user" => 1,
        _ => 0,
    }
}

/// The collection permission an SSO mapping grants for an org role. The
/// ladder is monotone with the role ladder (admin → manage, manager →
/// hide_passwords, user → read_only); finer permission tuning stays an
/// interactive decision on the collection's grant list.
fn sso_permission_for_role(role: &str) -> &'static str {
    match role {
        "admin" => "manage",
        "manager" => "hide_passwords",
        _ => "read_only",
    }
}

fn permission_rank(permission: &str) -> u8 {
    match permission {
        "manage" => 3,
        "hide_passwords" => 2,
        "read_only" => 1,
        _ => 0,
    }
}

/// Reads a boolean-ish column (`INTEGER`/`TINYINT`) across the three engines:
/// PostgreSQL may hand back `bool` for a boolean expression, SQLite/MySQL an
/// integer. Same shape as the orgs module's helper.
fn flag(row: &sqlx::any::AnyRow, column: &str) -> bool {
    match row.try_get::<bool, _>(column) {
        Ok(value) => value,
        Err(_) => row
            .try_get::<i64, _>(column)
            .map(|v| v != 0)
            .unwrap_or(false),
    }
}

/// Maps the client's failure classes onto the API error surface: an
/// unreachable/misbehaving IdP is a 503 (never a fallback), a refused
/// assertion a uniform 401. The reason is logged, never returned.
fn map_sso_failure(failure: SsoFailure) -> ApiError {
    match failure {
        SsoFailure::Unavailable(reason) => {
            tracing::warn!(reason = %reason, "sso login failed: the idp is unavailable");
            ApiError::sso_unavailable(reason)
        }
        SsoFailure::Refused(reason) => {
            tracing::warn!(reason = %reason, "sso login refused");
            ApiError::sso_refused()
        }
    }
}

/// RFC3339 with milliseconds and a `Z` suffix — the exact shape the server's
/// clock source produces, so the `expires_at > now` string comparison in the
/// pending redemption is well-defined across the three engines.
fn rfc3339_millis(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}
