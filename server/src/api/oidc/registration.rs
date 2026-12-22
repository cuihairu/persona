//! RFC 7591 dynamic client registration + the operator review toggle.
//!
//! Zero-trust posture: a registration NEVER activates a client by default —
//! the row lands in `pending` and an operator flips it to `active` through
//! the management face. `PERSONA_OIDC_AUTO_APPROVE` (single-operator
//! deployments) is the documented opt-out, set at boot, not per request.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use sqlx::Row;

use super::{audit, now_rfc3339, oidc_disabled, RfcError};
use crate::state::AppState;

use persona_core::auth::oidc as proto;

/// POST /oidc/register (RFC 7591 §3). 201 with the registration response;
/// the plaintext client_secret appears exactly once, here, and only for
/// confidential clients.
pub async fn register(
    State(state): State<AppState>,
    body: Result<Json<proto::RegistrationRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if state.oidc_issuer.is_none() {
        return oidc_disabled().into_response_basic();
    }
    let Json(req) = match body {
        Ok(body) => body,
        Err(rejection) => {
            return RfcError::invalid(rejection.body_text()).into_response_basic();
        }
    };

    let client = match proto::validate_registration(&req) {
        Ok(client) => client,
        Err(error) => return RfcError::invalid(error.to_string()).into_response_basic(),
    };

    // The review toggle lives in server config, not in the request: a
    // third party cannot self-activate.
    let status = if state.oidc_auto_approve {
        "active"
    } else {
        "pending"
    };
    let now = now_rfc3339();
    let secret = proto::generate_secret();
    let result = state
        .db
        .query(
            "INSERT INTO oidc_clients
         (client_id, client_name, redirect_uris, token_endpoint_auth_method,
          client_secret_hash, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&client.client_id)
        .bind(&client.client_name)
        .bind(serde_json::to_string(&client.redirect_uris).expect("redirect_uris serialize"))
        .bind(&client.token_endpoint_auth_method)
        .bind(proto::hash_secret(&secret))
        .bind(status)
        .bind(&now)
        .execute(state.db.pool())
        .await;

    match result {
        Ok(_) => {
            audit(
                &state,
                proto::AUDIT_CLIENT_REGISTERED,
                Some(&client.client_id),
                None,
                None,
                None,
                serde_json::json!({
                    "client_name": client.client_name,
                    "status": status,
                    "auto_approve": state.oidc_auto_approve,
                }),
            )
            .await;
            let confidential = client.token_endpoint_auth_method != "none";
            // registration_client_uri (RFC 7592 management) is deliberately
            // omitted: v1 has no registration-read/update endpoint, and an
            // optional field pointing at a 404 would be worse than absence.
            let mut response = serde_json::json!({
                "client_id": client.client_id,
                "client_id_issued_at": chrono::Utc::now().timestamp(),
                "client_name": client.client_name,
                "redirect_uris": client.redirect_uris,
                "token_endpoint_auth_method": client.token_endpoint_auth_method,
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "scope": proto::SUPPORTED_SCOPE,
            });
            if confidential {
                response["client_secret"] = secret.into();
                response["client_secret_expires_at"] = serde_json::Value::from(0);
            }
            response["client_status"] = status.into();
            (StatusCode::CREATED, Json(response)).into_response()
        }
        Err(error) => {
            tracing::error!(%error, "oidc client insert failed");
            RfcError::server("registration failed").into_response_basic()
        }
    }
}

/// One row of the operator's client list.
fn client_row_to_json(row: &sqlx::any::AnyRow) -> serde_json::Value {
    let uris: String = row.get("redirect_uris");
    serde_json::json!({
        "client_id": row.get::<String, _>("client_id"),
        "client_name": row.get::<String, _>("client_name"),
        "redirect_uris": serde_json::from_str::<Vec<String>>(&uris).unwrap_or_default(),
        "token_endpoint_auth_method": row.get::<String, _>("token_endpoint_auth_method"),
        "status": row.get::<String, _>("status"),
        "created_at": row.get::<String, _>("created_at"),
        "reviewed_at": row.get::<Option<String>, _>("reviewed_at"),
    })
}

/// GET /api/v1/oidc/clients?status=pending|active|revoked (device Bearer):
/// the operator's review queue.
pub async fn list_clients(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<ClientListQuery>,
) -> Response {
    let clients: Vec<serde_json::Value> = if let Some(status) = &query.status {
        state
            .db
            .query(
                "SELECT client_id, client_name, redirect_uris, token_endpoint_auth_method,
                    status, created_at, reviewed_at
             FROM oidc_clients WHERE status = ? ORDER BY created_at",
            )
            .bind(status)
            .fetch_all(state.db.pool())
            .await
            .unwrap_or_default()
            .iter()
            .map(client_row_to_json)
            .collect()
    } else {
        state
            .db
            .query(
                "SELECT client_id, client_name, redirect_uris, token_endpoint_auth_method,
                    status, created_at, reviewed_at
             FROM oidc_clients ORDER BY created_at",
            )
            .fetch_all(state.db.pool())
            .await
            .unwrap_or_default()
            .iter()
            .map(client_row_to_json)
            .collect()
    };
    Json(serde_json::json!({ "clients": clients })).into_response()
}

#[derive(serde::Deserialize)]
pub struct ClientListQuery {
    pub status: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct ClientStatusRequest {
    /// `active` (approve the review) or `revoked` (disable immediately —
    /// every later authorize/token attempt fails the active check).
    pub status: String,
}

/// POST /api/v1/oidc/clients/{id}/status (device Bearer): the review toggle.
pub async fn set_client_status(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    _device: Extension<crate::auth::DeviceName>,
    // Body-consuming extractor must be last (axum handler rule).
    body: Result<Json<ClientStatusRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(body) => body,
        Err(rejection) => {
            return RfcError::invalid(rejection.body_text()).into_response_basic();
        }
    };
    if !matches!(req.status.as_str(), "active" | "revoked") {
        return RfcError::invalid("status must be active or revoked").into_response_basic();
    }
    let result = state
        .db
        .query("UPDATE oidc_clients SET status = ?, reviewed_at = ? WHERE client_id = ?")
        .bind(&req.status)
        .bind(now_rfc3339())
        .bind(&client_id)
        .execute(state.db.pool())
        .await;
    match result {
        Ok(result) if result.rows_affected() == 1 => {
            let event = if req.status == "active" {
                proto::AUDIT_CLIENT_APPROVED
            } else {
                proto::AUDIT_CLIENT_REVOKED
            };
            audit(
                &state,
                event,
                Some(&client_id),
                None,
                None,
                None,
                serde_json::json!({
                    "status": req.status,
                }),
            )
            .await;
            Json(serde_json::json!({ "client_id": client_id, "status": req.status }))
                .into_response()
        }
        Ok(_) => RfcError {
            status: StatusCode::NOT_FOUND,
            code: "absent",
            description: "no such client".into(),
        }
        .into_response_basic(),
        Err(error) => {
            tracing::error!(%error, "oidc client status update failed");
            RfcError::server("update failed").into_response_basic()
        }
    }
}
