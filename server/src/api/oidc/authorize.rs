//! `GET /oidc/authorize` + the approval bridge to the number-matching relay.
//!
//! Flow: the browser lands on `/oidc/authorize` (the RP's redirect), the
//! request is validated (client active, exact redirect match, openid-only
//! scope, PKCE S256) and stored as a `pending` authorization bound to the
//! persona account named by `login_hint`. The operator's desktop polls the
//! pending queue, runs the E2EE number-matching challenge (the phone approves
//! with the matching digit), and posts the decision — the server then checks
//! the linked challenge in `nm_challenges` (approved + requested by the same
//! device) and hands out the one-time authorization code. The browser's
//! polling page is what actually redirects the RP; the code reaches it
//! nowhere else.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::{Extension, Json};
use sqlx::Row;

use super::{
    audit, check_authorize_rate, now_rfc3339, pending_page, require_issuer, terminal_page,
    RfcError, AUTHORIZATION_TTL_SECS, CODE_TTL_SECS,
};
use crate::api::PeerIp;
use crate::auth::DeviceName;
use crate::state::AppState;

use persona_core::auth::oidc as proto;

/// The parsed `/oidc/authorize` query (RFC 6749 §4.1.1 + PKCE + login hint).
#[derive(Debug, serde::Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// The persona account username being logged into. Not an OIDC standard
    /// parameter — a persona extension: the approval flow must know WHICH
    /// account's devices to wake.
    pub login_hint: Option<String>,
}

/// One pending row on the desktop's queue.
#[derive(serde::Serialize)]
pub struct PendingAuthorization {
    pub id: String,
    pub client_id: String,
    pub client_name: String,
    pub requesting_ip: String,
    pub created_at: String,
    pub expires_at: String,
}

/// GET /oidc/authorize. Dual-face response: an HTML waiting page for browsers
/// (Accept: text/html), JSON `{authorization_id, status}` for programmatic
/// RPs. Both faces carry the same authorization row underneath.
pub async fn authorize(
    State(state): State<AppState>,
    Query(query): Query<AuthorizeQuery>,
    headers: axum::http::HeaderMap,
    Extension(peer): Extension<PeerIp>,
) -> Response {
    let ip = peer.0.to_string();
    let wants_html = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("text/html"))
        .unwrap_or(false);
    match authorize_inner(&state, query, &ip).await {
        Ok(authorized) => {
            if wants_html {
                waiting_page(
                    &authorized.id,
                    &authorized.client_name,
                    &authorized.client_id,
                    &ip,
                )
                .into_response()
            } else {
                Json(serde_json::json!({
                    "authorization_id": authorized.id,
                    "status": "pending",
                    "expires_at": authorized.expires_at,
                }))
                .into_response()
            }
        }
        Err(error) => {
            if wants_html {
                terminal_page("Authorization failed", &error.description).into_response()
            } else {
                error.into_response_basic()
            }
        }
    }
}

struct Authorized {
    id: String,
    client_name: String,
    client_id: String,
    expires_at: String,
}

async fn authorize_inner(
    state: &AppState,
    query: AuthorizeQuery,
    ip: &str,
) -> Result<Authorized, RfcError> {
    require_issuer(state)?;

    // Flow shape is fixed: code only.
    if query.response_type != "code" {
        return Err(RfcError::invalid("only response_type=code is supported"));
    }

    // The client must exist AND be active (the zero-trust review gate — a
    // pending or revoked client gets a uniform rejection, and the operator
    // sees the attempt in the audit).
    let client = state.db.query(
        "SELECT client_id, client_name, redirect_uris, status FROM oidc_clients WHERE client_id = ?",
    )
    .bind(&query.client_id)
    .fetch_optional(state.db.pool())
    .await
    .map_err(|_| RfcError::server("client lookup failed"))?
    .ok_or_else(|| RfcError::invalid("unknown client"))?;
    let status: String = client.get("status");
    if status != "active" {
        audit(
            state,
            proto::AUDIT_AUTHORIZE_START,
            Some(&query.client_id),
            None,
            None,
            Some(ip),
            serde_json::json!({ "rejected": format!("client status is {status}") }),
        )
        .await;
        return Err(RfcError::invalid("client is not approved for logins"));
    }
    let client_name: String = client.get("client_name");
    let redirect_uris_raw: String = client.get("redirect_uris");
    let allowed: Vec<String> =
        serde_json::from_str(&redirect_uris_raw).map_err(|_| RfcError::server("client corrupt"))?;

    // Exact-match redirect (no prefix/wildcard games), checked BEFORE any
    // other validation so errors never reflect into an attacker's URI.
    if !allowed.iter().any(|uri| uri == &query.redirect_uri) {
        return Err(RfcError::invalid(
            "redirect_uri is not registered for this client",
        ));
    }

    // Authentication-only scope model.
    proto::check_scope(&query.scope).map_err(|_| RfcError::scope())?;

    // PKCE S256 is mandatory, `plain` is dead: the challenge must be present,
    // correctly sized, and the method explicit.
    let Some(challenge) = query.code_challenge.as_deref() else {
        return Err(RfcError::invalid("PKCE code_challenge is required"));
    };
    if query.code_challenge_method.as_deref() != Some(proto::PKCE_METHOD_S256)
        || !is_s256_challenge(challenge)
    {
        return Err(RfcError::invalid(
            "PKCE with code_challenge_method=S256 is required",
        ));
    }

    // The account being logged into must exist (the queue is per-account).
    let account_name = query.login_hint.as_deref().unwrap_or_default();
    let account: Option<(String,)> = state
        .db
        .query_as("SELECT id FROM accounts WHERE username = ?")
        .bind(account_name)
        .fetch_optional(state.db.pool())
        .await
        .map_err(|_| RfcError::server("account lookup failed"))?;
    let Some((account_id,)) = account else {
        return Err(RfcError::invalid("unknown login_hint"));
    };

    // Per-client pressure cap before any state is written.
    check_authorize_rate(state, &query.client_id, ip).await?;

    let id = uuid::Uuid::new_v4().to_string();
    let now = now_rfc3339();
    let expires_at =
        (chrono::Utc::now() + chrono::Duration::seconds(AUTHORIZATION_TTL_SECS)).to_rfc3339();
    // `state`/`nonce` are opaque RP strings; cap them so a hostile RP cannot
    // bloat the row.
    let state_param = query.state.filter(|s| s.len() <= 256);
    let nonce = query.nonce.filter(|n| n.len() <= 256);
    let result = state
        .db
        .query(
            "INSERT INTO oidc_authorizations
         (id, account_id, client_id, client_name, redirect_uri, state_param, nonce,
          code_challenge, requesting_ip, status, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
        )
        .bind(&id)
        .bind(&account_id)
        .bind(&query.client_id)
        .bind(&client_name)
        .bind(&query.redirect_uri)
        .bind(&state_param)
        .bind(&nonce)
        .bind(challenge)
        .bind(ip)
        .bind(&now)
        .bind(&expires_at)
        .execute(state.db.pool())
        .await;
    if result.is_err() {
        return Err(RfcError::server("authorization insert failed"));
    }

    audit(
        state,
        proto::AUDIT_AUTHORIZE_START,
        Some(&query.client_id),
        Some(&account_id),
        Some(&id),
        Some(ip),
        serde_json::json!({ "expires_at": expires_at }),
    )
    .await;

    Ok(Authorized {
        id,
        client_name,
        client_id: query.client_id,
        expires_at,
    })
}

fn is_s256_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// GET /oidc/authorize/status?id= — what the browser page polls. Approved =
/// 302 to the RP with the one-time code (+ state passthrough); every other
/// state re-renders the waiting page (or its terminal variant).
pub async fn authorize_status(
    State(state): State<AppState>,
    Query(params): Query<StatusParams>,
) -> Response {
    if require_issuer(&state).is_err() {
        return super::oidc_disabled().into_response_basic();
    }
    let Some(row) = fetch_authorization(&state, &params.id).await else {
        return terminal_page("Unknown request", "No such authorization exists.").into_response();
    };
    let status: String = row.get("status");
    match status.as_str() {
        "approved" => {
            let code_hash: Option<String> = row.get("code_hash");
            let Some(code_hash) = code_hash else {
                return terminal_page("Invalid state", "The approval carries no code.")
                    .into_response();
            };
            let Some(code) = take_redirect_code(&code_hash) else {
                return terminal_page(
                    "Code expired",
                    "The approval code has expired; start again at the application.",
                )
                .into_response();
            };
            let redirect_uri: String = row.get("redirect_uri");
            let mut target = format!(
                "{}?code={code}",
                redirect_uri.split('?').next().unwrap_or(&redirect_uri)
            );
            let state_param: Option<String> = row.get("state_param");
            if let Some(state_param) = state_param {
                target.push_str("&state=");
                target.push_str(&percent_encode(&state_param));
            }
            (StatusCode::FOUND, [(header::LOCATION, target)]).into_response()
        }
        "denied" => terminal_page(
            "Denied",
            "The request was denied on the approval device. If this wasn't you, nothing happened.",
        )
        .into_response(),
        "expired" | "consumed" => terminal_page(
            "Expired",
            "This request has expired. Start again at the application.",
        )
        .into_response(),
        _ => {
            // Pending: lazily expire, then re-render the waiting page.
            expire_if_due(&state, &params.id).await;
            let client_name: String = row.get("client_name");
            let client_id: String = row.get("client_id");
            let ip: String = row.get("requesting_ip");
            waiting_page(&params.id, &client_name, &client_id, &ip).into_response()
        }
    }
}

#[derive(serde::Deserialize)]
pub struct StatusParams {
    pub id: String,
}

/// The HTML waiting page (meta-refresh keeps polling /status until the
/// decision lands; created_at shown is the page render time).
fn waiting_page(id: &str, client_name: &str, client_id: &str, ip: &str) -> Html<String> {
    pending_page(
        &format!("/oidc/authorize/status?id={id}"),
        client_name,
        client_id,
        ip,
        &now_rfc3339(),
    )
}

/// Percentage-encode for query passthrough (state is an opaque RP string).
fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub(super) async fn fetch_authorization(state: &AppState, id: &str) -> Option<sqlx::any::AnyRow> {
    state
        .db
        .query(
            "SELECT id, account_id, client_id, client_name, redirect_uri, state_param, nonce,
                code_challenge, requesting_ip, status, nm_txid, created_at, expires_at,
                decided_at, code_hash, code_expires_at
         FROM oidc_authorizations WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(state.db.pool())
        .await
        .ok()
        .flatten()
}

/// Lazily flip a due pending authorization to `expired`. RFC 3339 UTC strings
/// compare correctly lexicographically (same offset, fixed-width fields) —
/// the same idiom the NM relay's rate window uses.
async fn expire_if_due(state: &AppState, id: &str) {
    let _ = state
        .db
        .query(
            "UPDATE oidc_authorizations SET status = 'expired'
         WHERE id = ? AND status = 'pending' AND expires_at <= ?",
        )
        .bind(id)
        .bind(now_rfc3339())
        .execute(state.db.pool())
        .await;
}

// ---- Redirect code hop ----

/// Plaintext authorization codes for the browser redirect hop. The database
/// stores only hashes (zero-trust posture), but `GET /oidc/authorize/status`
/// must 302 the browser back with `?code=...`, so freshly minted codes live
/// here for the code TTL. Nothing new is exposed — the desktop already
/// received the same plaintext in its decision response — and a restart
/// inside the TTL degrades the redirect to the "expired" page (fail-safe).
static REDIRECT_CODES: LazyLock<Mutex<HashMap<String, (String, Instant)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Store a freshly minted code for the redirect hop (prunes past-TTL entries).
pub(super) fn cache_redirect_code(code_hash: String, code: String) {
    if let Ok(mut codes) = REDIRECT_CODES.lock() {
        codes.retain(|_, (_, at)| at.elapsed() < Duration::from_secs(CODE_TTL_SECS as u64));
        codes.insert(code_hash, (code, Instant::now()));
    }
}

/// The plaintext for a stored code hash, if still inside the TTL.
fn take_redirect_code(code_hash: &str) -> Option<String> {
    let mut codes = REDIRECT_CODES.lock().ok()?;
    codes.retain(|_, (_, at)| at.elapsed() < Duration::from_secs(CODE_TTL_SECS as u64));
    codes.get(code_hash).map(|(code, _)| code.clone())
}

// ---- Management face ----

/// GET /api/v1/oidc/authorizations/pending[?account_id=] (device Bearer):
/// the desktop's queue. No filter lists every pending request — the static
/// device tokens belong to the operator, who approves or denies all of them
/// anyway; a filter narrows to one account.
pub async fn pending_authorizations(
    State(state): State<AppState>,
    Query(query): Query<PendingQuery>,
    _device: Extension<DeviceName>,
) -> Response {
    if require_issuer(&state).is_err() {
        return super::oidc_disabled().into_response_basic();
    }
    expire_all_due(&state).await;
    let rows = match query.account_id.as_deref() {
        Some(account_id) => {
            state
                .db
                .query(
                    "SELECT id, client_id, client_name, requesting_ip, created_at, expires_at
                 FROM oidc_authorizations
                 WHERE account_id = ? AND status = 'pending' ORDER BY created_at",
                )
                .bind(account_id)
                .fetch_all(state.db.pool())
                .await
        }
        None => {
            state
                .db
                .query(
                    "SELECT id, client_id, client_name, requesting_ip, created_at, expires_at
                 FROM oidc_authorizations
                 WHERE status = 'pending' ORDER BY created_at",
                )
                .fetch_all(state.db.pool())
                .await
        }
    }
    .unwrap_or_default();
    let pending: Vec<PendingAuthorization> = rows
        .iter()
        .map(|row| PendingAuthorization {
            id: row.get("id"),
            client_id: row.get("client_id"),
            client_name: row.get("client_name"),
            requesting_ip: row.get("requesting_ip"),
            created_at: row.get("created_at"),
            expires_at: row.get("expires_at"),
        })
        .collect();
    Json(serde_json::json!({ "pending": pending })).into_response()
}

#[derive(serde::Deserialize)]
pub struct PendingQuery {
    pub account_id: Option<String>,
}

/// Sweep every due pending authorization (the queue poll's hygiene step).
async fn expire_all_due(state: &AppState) {
    let _ = state
        .db
        .query(
            "UPDATE oidc_authorizations SET status = 'expired'
         WHERE status = 'pending' AND expires_at <= ?",
        )
        .bind(now_rfc3339())
        .execute(state.db.pool())
        .await;
}

#[derive(serde::Deserialize)]
pub struct DecisionRequest {
    /// `approve` or `deny`. Approve carries the number-matching evidence;
    /// deny is the authorization-level denial (the phone's deny already
    /// flipped the NM challenge itself).
    pub decision: String,
    /// The NM challenge txid this decision is grounded in (approve only).
    pub nm_txid: Option<String>,
    /// The signed NM receipt (payload + signature), stored verbatim in the
    /// audit trail — the human-readable proof of which device approved what.
    pub nm_receipt: Option<serde_json::Value>,
}

/// POST /api/v1/oidc/authorizations/{id}/decision (device Bearer): the
/// approval bridge. Approve validates the NM linkage (challenge approved +
/// requested by THIS device) and mints the one-time code, returned exactly
/// once to the posting device.
pub async fn authorization_decision(
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Extension(device): Extension<DeviceName>,
    // Body-consuming extractor must be last (axum handler rule).
    body: Result<Json<DecisionRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(body) => body,
        Err(rejection) => return RfcError::invalid(rejection.body_text()).into_response_basic(),
    };
    if !matches!(req.decision.as_str(), "approve" | "deny") {
        return RfcError::invalid("decision must be approve or deny").into_response_basic();
    }
    if require_issuer(&state).is_err() {
        return super::oidc_disabled().into_response_basic();
    }

    let Some(row) = fetch_authorization(&state, &id).await else {
        return RfcError {
            status: StatusCode::NOT_FOUND,
            code: "absent",
            description: "no such authorization".into(),
        }
        .into_response_basic();
    };
    let account_id: String = row.get("account_id");
    let client_id: String = row.get("client_id");
    let status: String = row.get("status");
    let expires_at: String = row.get("expires_at");
    let ip: String = row.get("requesting_ip");

    if status != "pending" {
        return RfcError::grant("authorization is no longer pending").into_response_basic();
    }
    if expires_at.as_str() <= now_rfc3339().as_str() {
        let _ = state
            .db
            .query("UPDATE oidc_authorizations SET status = 'expired' WHERE id = ?")
            .bind(&id)
            .execute(state.db.pool())
            .await;
        return RfcError::grant("authorization expired").into_response_basic();
    }

    if req.decision == "deny" {
        let result = state
            .db
            .query(
                "UPDATE oidc_authorizations SET status = 'denied', decided_at = ?
             WHERE id = ? AND status = 'pending'",
            )
            .bind(now_rfc3339())
            .bind(&id)
            .execute(state.db.pool())
            .await;
        if result.map(|r| r.rows_affected()).unwrap_or(0) == 1 {
            audit(
                &state,
                proto::AUDIT_AUTHORIZE_DENIED,
                Some(&client_id),
                Some(&account_id),
                Some(&id),
                Some(&ip),
                serde_json::json!({ "device": device.0 }),
            )
            .await;
            return Json(serde_json::json!({ "status": "denied" })).into_response();
        }
        return RfcError::grant("authorization is no longer pending").into_response_basic();
    }

    // ---- approve leg: the NM linkage is the whole point ----
    let Some(txid) = &req.nm_txid else {
        return RfcError::invalid("approve requires nm_txid (the number-matching challenge)")
            .into_response_basic();
    };
    let nm = state
        .db
        .query_as::<(String, String)>(
            "SELECT requesting_device, status FROM nm_challenges WHERE txid = ?",
        )
        .bind(txid)
        .fetch_optional(state.db.pool())
        .await;
    let (nm_requester, nm_status) = match nm {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            return RfcError::grant("no such number-matching challenge").into_response_basic();
        }
        Err(_) => {
            return RfcError::server("challenge lookup failed").into_response_basic();
        }
    };
    // The approving device must be the one that REQUESTED the challenge: a
    // bystander device cannot approve someone else's login, and a stolen
    // decision post without the challenge is dead on arrival.
    if nm_requester != device.0 {
        return RfcError {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            description: "the challenge was requested by another device".into(),
        }
        .into_response_basic();
    }
    if nm_status != "approved" {
        return RfcError::grant(format!("number-matching challenge is {nm_status}"))
            .into_response_basic();
    }

    // Mint the one-time code (plaintext returned once; storage is the hash).
    let code = proto::generate_secret();
    let code_hash = proto::hash_secret(&code);
    let code_expires_at =
        (chrono::Utc::now() + chrono::Duration::seconds(CODE_TTL_SECS)).to_rfc3339();
    let result = state
        .db
        .query(
            "UPDATE oidc_authorizations
         SET status = 'approved', decided_at = ?, nm_txid = ?, code_hash = ?, code_expires_at = ?
         WHERE id = ? AND status = 'pending'",
        )
        .bind(now_rfc3339())
        .bind(txid)
        .bind(&code_hash)
        .bind(&code_expires_at)
        .bind(&id)
        .execute(state.db.pool())
        .await;
    if result.map(|r| r.rows_affected()).unwrap_or(0) != 1 {
        return RfcError::grant("authorization is no longer pending").into_response_basic();
    }
    cache_redirect_code(code_hash, code.clone());
    audit(
        &state,
        proto::AUDIT_AUTHORIZE_APPROVED,
        Some(&client_id),
        Some(&account_id),
        Some(&id),
        Some(&ip),
        serde_json::json!({
            "nm_txid": txid,
            "device": device.0,
            "receipt": req.nm_receipt,
            "code_expires_at": code_expires_at,
        }),
    )
    .await;

    Json(serde_json::json!({
        "status": "approved",
        "code": code,
        "code_expires_at": code_expires_at,
    }))
    .into_response()
}
