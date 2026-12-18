//! OIDC provider face (`docs/src/zh/design/oidc-provider.md`) — authentication-only
//! third-party login on top of the number-matching approval relay.
//!
//! Two route families:
//! - **Browser face** (no bearer): `GET /oidc/authorize`, `GET /oidc/authorize/status`,
//!   `POST /oidc/token`, `GET /oidc/userinfo`, `POST /oidc/register` plus the
//!   `/.well-known/{openid-configuration,jwks.json}` documents. An RP (test or
//!   third-party) drives exactly these.
//! - **Management face** (`/api/v1/oidc/*`, device Bearer): the desktop polls the
//!   pending authorization queue (`GET authorizations/pending?account_id=`), posts the
//!   number-matching-bound decision (`POST authorizations/{id}/decision`), and the
//!   operator reviews registrations (`GET clients`, `POST clients/{id}/status`).
//!
//! Zero-trust posture: only the `openid` scope exists; registrations land in
//! `pending` until reviewed; PKCE S256 mandatory; redirect URIs exact-match;
//! codes/secrets stored hashed; every step writes an [`oidc_audit`] row (which
//! doubles as the per-client rate ledger).
//!
//! Approval leg: the E2EE number-matching relay stays untouched — the server only
//! ever sees the challenge hash and the decision state in `nm_challenges`. The
//! decision handler additionally cross-checks that the linked challenge was
//! requested by the same device that posts the OIDC decision (Bearer device name),
//! and re-verified the signed receipt lands in the audit trail.

mod authorize;
mod issuer;
mod registration;
mod token;

#[cfg(test)]
mod tests;

// Discovery/JWKS live in `issuer` but are part of the public browser face —
// re-exported for lib.rs's `/.well-known/*` root routes.
pub(crate) use issuer::{discovery, jwks};

use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

use crate::state::AppState;

use persona_core::auth::oidc as proto;

/// Authorization request lifetime. Long enough for a human to reach their
/// phone; short enough that a stale queue entry cannot be approved hours later.
pub(crate) const AUTHORIZATION_TTL_SECS: i64 = 300;

/// Authorization code lifetime (OAuth 2.1: single use, short-lived; 2 minutes
/// covers a slow redirect hop with margin).
pub(crate) const CODE_TTL_SECS: i64 = 120;

/// Access token lifetime: exists only for `GET /oidc/userinfo`, and userinfo
/// carries nothing but `sub`, so there is nothing to keep alive.
pub(crate) const ACCESS_TOKEN_TTL_SECS: i64 = 600;

/// id_token lifetime (short-lived identity assertion; RPs keep their own session).
pub(crate) const ID_TOKEN_TTL_SECS: i64 = 600;

/// Per-client authorize-rate cap (window 60s, ledgered via `authorize_start`
/// audit rows): a registered client cannot hammer the authorize endpoint.
const AUTHORIZE_PER_MINUTE: i64 = 10;

/// Rate-limit window for the audit-ledger count (seconds).
const RATE_WINDOW_SECS: i64 = 60;

/// The browser face: mounted at the server root (`/oidc/*`) so the issuer URL
/// in discovery is just the server origin. No bearer middleware — these are
/// the endpoints an RP calls pre-authentication.
pub(crate) fn browser_routes() -> Router<AppState> {
    Router::new()
        .route("/authorize", get(authorize::authorize))
        .route("/authorize/status", get(authorize::authorize_status))
        .route("/token", post(token::token))
        .route("/userinfo", get(token::userinfo))
        .route("/register", post(registration::register))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .layer(axum::middleware::from_fn(crate::api::peer_ip_guard))
}

/// The management face: mounted under `/api/v1/oidc`, device-Bearer gated —
/// the operator's own desktop drives the pending queue and the review toggle.
pub(crate) fn management_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route(
            "/authorizations/pending",
            get(authorize::pending_authorizations),
        )
        .route(
            "/authorizations/{id}/decision",
            post(authorize::authorization_decision),
        )
        .route("/clients", get(registration::list_clients))
        .route(
            "/clients/{id}/status",
            post(registration::set_client_status),
        )
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::auth::require_bearer,
        ))
}

/// RFC 6749 §5.2 error response body.
pub(crate) struct RfcError {
    pub status: axum::http::StatusCode,
    pub code: &'static str,
    pub description: String,
}

impl RfcError {
    pub fn invalid(description: impl Into<String>) -> Self {
        Self {
            status: axum::http::StatusCode::BAD_REQUEST,
            code: proto::ERR_INVALID_REQUEST,
            description: description.into(),
        }
    }

    pub fn grant(description: impl Into<String>) -> Self {
        Self {
            status: axum::http::StatusCode::BAD_REQUEST,
            code: proto::ERR_INVALID_GRANT,
            description: description.into(),
        }
    }

    pub fn scope() -> Self {
        Self {
            status: axum::http::StatusCode::BAD_REQUEST,
            code: proto::ERR_INVALID_SCOPE,
            description: "only the openid scope is supported".into(),
        }
    }

    pub fn server(description: impl Into<String>) -> Self {
        Self {
            status: axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            code: proto::ERR_SERVER_ERROR,
            description: description.into(),
        }
    }

    pub fn into_response_basic(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({
                "error": self.code,
                "error_description": self.description,
            })),
        )
            .into_response()
    }
}

impl From<RfcError> for Response {
    fn from(e: RfcError) -> Response {
        e.into_response_basic()
    }
}

/// 503 fail-closed when the issuer is not configured (same discipline as the
/// bearer middleware's `ApiError::disabled`).
pub(crate) fn oidc_disabled() -> RfcError {
    RfcError {
        status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
        code: proto::ERR_SERVER_ERROR,
        description: "OIDC provider is disabled: PERSONA_OIDC_ISSUER is not configured".into(),
    }
}

pub(crate) fn require_issuer(state: &AppState) -> Result<String, RfcError> {
    state
        .oidc_issuer
        .as_ref()
        .map(|issuer| issuer.to_string())
        .ok_or_else(oidc_disabled)
}

/// One audit row (the trail is append-only; failures are logged, never
/// surfaced to the caller — an audit write must not become a protocol error).
pub(crate) async fn audit(
    state: &AppState,
    event: &str,
    client_id: Option<&str>,
    account_id: Option<&str>,
    authorization_id: Option<&str>,
    ip: Option<&str>,
    detail: serde_json::Value,
) {
    let result = sqlx::query(
        "INSERT INTO oidc_audit (at, event, client_id, account_id, authorization_id, ip, detail)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(now_rfc3339())
    .bind(event)
    .bind(client_id)
    .bind(account_id)
    .bind(authorization_id)
    .bind(ip)
    .bind(detail.to_string())
    .execute(state.db.pool())
    .await;
    if let Err(error) = result {
        tracing::error!(%error, event, "oidc audit write failed");
    }
}

/// Per-client authorize rate check backed by the audit ledger: count
/// `authorize_start` rows for this client inside the window. Rate-limited
/// requests themselves get audited (`rate_limited`) so the operator sees the
/// pressure attempt.
pub(crate) async fn check_authorize_rate(
    state: &AppState,
    client_id: &str,
    ip: &str,
) -> Result<(), RfcError> {
    let window_start =
        (chrono::Utc::now() - chrono::Duration::seconds(RATE_WINDOW_SECS)).to_rfc3339();
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM oidc_audit
         WHERE event = 'authorize_start' AND client_id = ? AND at >= ?",
    )
    .bind(client_id)
    .bind(&window_start)
    .fetch_one(state.db.pool())
    .await
    .map_err(|error| {
        tracing::error!(%error, "oidc rate ledger read failed");
        RfcError::server("rate check failed")
    })?;
    if count.0 >= AUTHORIZE_PER_MINUTE {
        audit(
            state,
            proto::AUDIT_RATE_LIMITED,
            Some(client_id),
            None,
            None,
            Some(ip),
            serde_json::json!({ "window_starts": window_start, "count": count.0 }),
        )
        .await;
        return Err(RfcError {
            status: axum::http::StatusCode::TOO_MANY_REQUESTS,
            code: proto::ERR_INVALID_REQUEST,
            description: format!(
                "authorize rate exceeded ({AUTHORIZE_PER_MINUTE}/minute); retry later"
            ),
        });
    }
    Ok(())
}

pub(crate) fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

/// Minimal HTML escaping for the pages below (client names and IPs are
/// operator/third-party-controlled strings — never interpolate raw).
pub(crate) fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The browser-side display (单3③): a self-contained page (no external
/// assets, no scripts beyond the meta refresh) that shows WHICH client asked,
/// from WHERE, and keeps polling until the approval lands. The approval
/// itself happens in the Persona app (phone), never on this page.
pub(crate) fn pending_page(
    status_path: &str,
    client_name: &str,
    client_id: &str,
    ip: &str,
    created_at: &str,
) -> Html<String> {
    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="3; url={}">
<title>Persona — waiting for approval</title>
<style>
body {{ font-family: system-ui, sans-serif; background: #111; color: #eee;
       display: flex; min-height: 100vh; margin: 0; }}
main {{ margin: auto; max-width: 30rem; padding: 2rem; }}
h1 {{ font-size: 1.2rem; }}
code {{ background: #222; padding: 0.1rem 0.4rem; border-radius: 4px; }}
table {{ border-collapse: collapse; margin: 1rem 0; }}
td {{ padding: 0.25rem 0.75rem 0.25rem 0; color: #bbb; }}
</style>
</head>
<body>
<main>
<h1>Waiting for approval in your Persona app…</h1>
<p>Open Persona on your approval device, review the request, and enter the
matching number there. This page redirects automatically once the decision
lands.</p>
<table>
<tr><td>Application</td><td><code>{}</code></td></tr>
<tr><td>Client id</td><td><code>{}</code></td></tr>
<tr><td>Request origin</td><td><code>{}</code></td></tr>
<tr><td>Requested at</td><td><code>{}</code></td></tr>
</table>
<p>If you did not start this, deny it in the app — or treat this page as an
attack and change your password.</p>
</main>
</body>
</html>
"#,
        html_escape(status_path),
        html_escape(client_name),
        html_escape(client_id),
        html_escape(ip),
        html_escape(created_at),
    ))
}

/// Terminal-state page (denied / expired / error) — same face, no refresh.
pub(crate) fn terminal_page(title: &str, message: &str) -> Html<String> {
    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Persona — {}</title>
<style>body {{ font-family: system-ui, sans-serif; background: #111; color: #eee;
display: flex; min-height: 100vh; margin: 0; }} main {{ margin: auto; max-width: 30rem; padding: 2rem; }}</style>
</head>
<body>
<main><h1>{}</h1><p>{}</p></main>
</body>
</html>
"#,
        html_escape(title),
        html_escape(title),
        html_escape(message),
    ))
}
