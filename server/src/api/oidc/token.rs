//! `POST /oidc/token` (authorization_code grant, PKCE, client auth in the
//! three registered flavors) and `GET /oidc/userinfo` (Bearer → `sub`, and
//! nothing else).
//!
//! The id_token is the EdDSA JWS from core (`IdTokenClaims`): `sub` is the
//! opaque account id, `amr: ["nm"]` records that the proof was the
//! number-matching approval on a second device (a future passkey assertion
//! slots in as `amr: ["passkey"]` without a protocol change).

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Form, Json};
use base64::Engine as _;
use sqlx::Row;
use subtle::ConstantTimeEq;

use super::issuer::ensure_key;
use super::{
    audit, now_rfc3339, require_issuer, RfcError, ACCESS_TOKEN_TTL_SECS, ID_TOKEN_TTL_SECS,
};
use crate::api::PeerIp;
use crate::state::AppState;

use persona_core::auth::oidc as proto;

/// The token request body (OAuth 2.0 form encoding).
#[derive(Debug, serde::Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    pub code: String,
    pub redirect_uri: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub code_verifier: Option<String>,
}

/// Client credentials as extracted from the Basic header (RFC 6749 §2.3.1).
struct BasicCredentials {
    client_id: String,
    client_secret: String,
}

/// No header → `Ok(None)`; present but malformed → `Err(invalid_request)`.
fn parse_basic(headers: &HeaderMap) -> Result<Option<BasicCredentials>, RfcError> {
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Ok(None);
    };
    let Some(rest) = value
        .strip_prefix("Basic ")
        .or(value.strip_prefix("basic "))
    else {
        // A different auth scheme on the token endpoint is a malformed
        // client-auth attempt, not absence.
        return Err(RfcError::invalid("unsupported Authorization scheme"));
    };
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(rest.trim())
        .map_err(|_| RfcError::invalid("Basic credentials are not base64"))?;
    let decoded = String::from_utf8(decoded)
        .map_err(|_| RfcError::invalid("Basic credentials are not UTF-8"))?;
    let Some((client_id, client_secret)) = decoded.split_once(':') else {
        return Err(RfcError::invalid("Basic credentials missing separator"));
    };
    Ok(Some(BasicCredentials {
        client_id: client_id.to_string(),
        client_secret: client_secret.to_string(),
    }))
}

/// POST /oidc/token.
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(peer): Extension<PeerIp>,
    // Body-consuming extractor must be last (axum handler rule).
    body: Result<Form<TokenRequest>, axum::extract::rejection::FormRejection>,
) -> Response {
    let ip = peer.0.to_string();
    let req = match body {
        Ok(Form(req)) => req,
        Err(rejection) => {
            return RfcError::invalid(format!(
                "form-encoded body required ({})",
                rejection.status()
            ))
            .into_response_basic();
        }
    };
    let issuer = match require_issuer(&state) {
        Ok(issuer) => issuer,
        Err(error) => return error.into_response_basic(),
    };

    if req.grant_type != "authorization_code" {
        return RfcError {
            status: StatusCode::BAD_REQUEST,
            code: proto::ERR_UNSUPPORTED_GRANT_TYPE,
            description: "only grant_type=authorization_code is supported".into(),
        }
        .into_response_basic();
    }

    // ---- client authentication (exactly one registered flavor) ----
    let basic = match parse_basic(&headers) {
        Ok(basic) => basic,
        Err(error) => return error.into_response_basic(),
    };
    // client_id: the Basic header carries it for confidential clients, the
    // body for public ones; both present and disagreeing → uniform reject.
    let client_id = match (
        req.client_id.clone(),
        basic.as_ref().map(|b| b.client_id.clone()),
    ) {
        (Some(body), Some(header_id)) => {
            if body != header_id {
                return invalid_client(
                    &state,
                    &header_id,
                    Some(&ip),
                    "client_id mismatch between basic header and body",
                )
                .await;
            }
            body
        }
        (Some(body), None) => body,
        (None, Some(header_id)) => header_id,
        (None, None) => {
            return RfcError::invalid("client_id is required").into_response_basic();
        }
    };

    let client: Option<(String, Option<String>, String)> = state
        .db
        .query_as(
            "SELECT status, client_secret_hash, token_endpoint_auth_method
         FROM oidc_clients WHERE client_id = ?",
        )
        .bind(&client_id)
        .fetch_optional(state.db.pool())
        .await
        .ok()
        .flatten();
    let Some((client_status, secret_hash, auth_method)) = client else {
        return invalid_client(&state, &client_id, Some(&ip), "unknown client").await;
    };
    if client_status != "active" {
        return invalid_client(&state, &client_id, Some(&ip), "client is not active").await;
    }

    // Secret check: SHA-256 the presented secret, constant-time compare with
    // the stored hash (the plaintext never sits next to the comparison).
    // Owned so the basic credentials can move in the match arms below.
    let presented: Option<String> = basic
        .as_ref()
        .map(|b| b.client_secret.clone())
        .or_else(|| req.client_secret.clone());
    match auth_method.as_str() {
        "none" => {
            // Public client: no secret exists to present; one that shows up
            // is a misconfiguration, not a credential.
            if presented.is_some() {
                return invalid_client(
                    &state,
                    &client_id,
                    Some(&ip),
                    "public client takes no secret",
                )
                .await;
            }
        }
        "client_secret_basic" => {
            if basic.is_none() {
                return invalid_client(
                    &state,
                    &client_id,
                    Some(&ip),
                    "client_secret_basic auth required",
                )
                .await;
            }
            if !secret_matches(presented.as_deref(), secret_hash.as_deref()) {
                return invalid_client(&state, &client_id, Some(&ip), "client secret rejected")
                    .await;
            }
        }
        "client_secret_post" => {
            if basic.is_some() {
                return invalid_client(
                    &state,
                    &client_id,
                    Some(&ip),
                    "client registered for client_secret_post, not basic",
                )
                .await;
            }
            if !secret_matches(presented.as_deref(), secret_hash.as_deref()) {
                return invalid_client(&state, &client_id, Some(&ip), "client secret rejected")
                    .await;
            }
        }
        other => {
            return invalid_client(
                &state,
                &client_id,
                Some(&ip),
                &format!("unknown auth method {other}"),
            )
            .await;
        }
    }

    // ---- code validation ----
    let now = now_rfc3339();
    let code_hash = proto::hash_secret(&req.code);
    let row: Option<sqlx::any::AnyRow> = state
        .db
        .query(
            "SELECT id, account_id, client_id, redirect_uri, nonce, code_challenge,
                status, code_expires_at, decided_at
         FROM oidc_authorizations WHERE code_hash = ?",
        )
        .bind(&code_hash)
        .fetch_optional(state.db.pool())
        .await
        .ok()
        .flatten();
    let Some(row) = row else {
        return rejected(&state, &client_id, None, Some(&ip), "unknown code").await;
    };
    let authorization_id: String = row.get("id");
    let account_id: String = row.get("account_id");
    let bound_client: String = row.get("client_id");
    let bound_redirect: String = row.get("redirect_uri");
    let nonce: Option<String> = row.get("nonce");
    let challenge: String = row.get("code_challenge");
    let code_status: String = row.get("status");
    let code_expires_at: String = row.get("code_expires_at");

    // Every cross-check before the atomic consume; the error surface is a
    // uniform invalid_grant (details land in the audit, not the response).
    if bound_client != client_id {
        return rejected(
            &state,
            &client_id,
            Some(&authorization_id),
            Some(&ip),
            "code bound to another client",
        )
        .await;
    }
    if code_status != "approved" {
        return rejected(
            &state,
            &client_id,
            Some(&authorization_id),
            Some(&ip),
            &format!("code state is {code_status}"),
        )
        .await;
    }
    if code_expires_at.as_str() <= now.as_str() {
        return rejected(
            &state,
            &client_id,
            Some(&authorization_id),
            Some(&ip),
            "code expired",
        )
        .await;
    }
    if req.redirect_uri != bound_redirect {
        return rejected(
            &state,
            &client_id,
            Some(&authorization_id),
            Some(&ip),
            "redirect_uri mismatch",
        )
        .await;
    }
    let Some(verifier) = req.code_verifier.as_deref() else {
        return rejected(
            &state,
            &client_id,
            Some(&authorization_id),
            Some(&ip),
            "code_verifier missing",
        )
        .await;
    };
    if !proto::pkce_verifier_matches(verifier, &challenge) {
        return rejected(
            &state,
            &client_id,
            Some(&authorization_id),
            Some(&ip),
            "PKCE verification failed",
        )
        .await;
    }

    // ---- single-use consume (atomic: one UPDATE wins, replay loses) ----
    let consumed = state
        .db
        .query(
            "UPDATE oidc_authorizations SET status = 'consumed'
         WHERE code_hash = ? AND status = 'approved' AND code_expires_at > ?",
        )
        .bind(&code_hash)
        .bind(&now)
        .execute(state.db.pool())
        .await;
    if consumed.map(|r| r.rows_affected()).unwrap_or(0) != 1 {
        return rejected(
            &state,
            &client_id,
            Some(&authorization_id),
            Some(&ip),
            "code replay or race lost",
        )
        .await;
    }

    // ---- issue the id_token (EdDSA JWS) + access token ----
    let (kid, seed) = match ensure_key(&state).await {
        Ok(pair) => pair,
        Err(error) => return error.into_response_basic(),
    };
    let now_ts = chrono::Utc::now().timestamp();
    let decided_at: Option<String> = row.get("decided_at");
    let claims = proto::IdTokenClaims {
        iss: issuer,
        sub: account_id.clone(),
        aud: client_id.clone(),
        azp: client_id.clone(),
        nonce,
        exp: now_ts + ID_TOKEN_TTL_SECS,
        iat: now_ts,
        auth_time: decided_at.unwrap_or_else(now_rfc3339),
        amr: vec!["nm".to_string()],
    };
    let payload = serde_json::to_string(&claims).expect("IdTokenClaims serializes");
    let id_token = proto::sign_eddsa_seed(&seed, &kid, &payload);

    let access_token = proto::generate_secret();
    let access_expires_at =
        (chrono::Utc::now() + chrono::Duration::seconds(ACCESS_TOKEN_TTL_SECS)).to_rfc3339();
    let stored = state.db.query(
        "INSERT INTO oidc_access_tokens (token_hash, authorization_id, account_id, client_id, expires_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(proto::hash_secret(&access_token))
    .bind(&authorization_id)
    .bind(&account_id)
    .bind(&client_id)
    .bind(&access_expires_at)
    .execute(state.db.pool())
    .await;
    if stored.is_err() {
        return RfcError::server("access token store failed").into_response_basic();
    }

    audit(
        &state,
        proto::AUDIT_TOKEN_ISSUED,
        Some(&client_id),
        Some(&account_id),
        Some(&authorization_id),
        Some(&ip),
        serde_json::json!({ "amr": ["nm"], "access_expires_at": access_expires_at }),
    )
    .await;

    Json(serde_json::json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_TTL_SECS,
        "id_token": id_token,
        "scope": proto::SUPPORTED_SCOPE,
    }))
    .into_response()
}

/// Uniform invalid_client response + audit (RFC 6749 §5.3.1: no detail in
/// the response; 401 with WWW-Authenticate when Basic was attempted).
async fn invalid_client(
    state: &AppState,
    client_id: &str,
    ip: Option<&str>,
    reason: &str,
) -> Response {
    audit(
        state,
        proto::AUDIT_TOKEN_REJECTED,
        Some(client_id),
        None,
        None,
        ip,
        serde_json::json!({ "reason": reason, "stage": "client_auth" }),
    )
    .await;
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, r#"Basic realm="persona oidc""#)],
        Json(serde_json::json!({
            "error": proto::ERR_INVALID_CLIENT,
            "error_description": "client authentication failed",
        })),
    )
        .into_response()
}

/// Uniform invalid_grant response + audit for code-stage failures.
async fn rejected(
    state: &AppState,
    client_id: &str,
    authorization_id: Option<&str>,
    ip: Option<&str>,
    reason: &str,
) -> Response {
    audit(
        state,
        proto::AUDIT_TOKEN_REJECTED,
        Some(client_id),
        None,
        authorization_id,
        ip,
        serde_json::json!({ "reason": reason, "stage": "code" }),
    )
    .await;
    RfcError::grant(reason).into_response_basic()
}

fn secret_matches(presented: Option<&str>, stored_hash: Option<&str>) -> bool {
    let (Some(presented), Some(stored_hash)) = (presented, stored_hash) else {
        return false;
    };
    let presented_hash = proto::hash_secret(presented);
    presented_hash
        .as_bytes()
        .ct_eq(stored_hash.as_bytes())
        .into()
}

/// GET /oidc/userinfo (Bearer access token): the identity the RP gets is the
/// account id and NOTHING else — no email, no username, no profile.
pub async fn userinfo(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if require_issuer(&state).is_err() {
        return super::oidc_disabled().into_response_basic();
    }
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return unauthorized_userinfo("bearer token required");
    };
    let token_hash = proto::hash_secret(token);
    let row: Option<(String, String)> = state
        .db
        .query_as("SELECT account_id, expires_at FROM oidc_access_tokens WHERE token_hash = ?")
        .bind(&token_hash)
        .fetch_optional(state.db.pool())
        .await
        .ok()
        .flatten();
    let Some((account_id, expires_at)) = row else {
        return unauthorized_userinfo("unknown token");
    };
    if expires_at.as_str() <= now_rfc3339().as_str() {
        return unauthorized_userinfo("token expired");
    }
    Json(serde_json::json!({ "sub": account_id })).into_response()
}

fn unauthorized_userinfo(reason: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, r#"Bearer error="invalid_token""#)],
        Json(serde_json::json!({
            "error": proto::ERR_INVALID_TOKEN,
            "error_description": reason,
        })),
    )
        .into_response()
}
