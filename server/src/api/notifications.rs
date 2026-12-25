//! MT-RT-001a (DR-9): the real-time notification hub's HTTP surface.
//!
//! Two endpoints, both account-keyed:
//! - `POST /api/v1/notifications/ticket` — an account Bearer in, a short-lived
//!   single-use ticket out. Browsers cannot set an `Authorization` header on a
//!   WebSocket handshake, so they exchange their session for a ticket first;
//!   the ticket is a database row holding only the SHA-256 of the opaque value
//!   (the `oidc_access_tokens` discipline) and is consumed on first use.
//! - `GET /api/v1/notifications/hub` — the WebSocket upgrade. It accepts either
//!   `?ticket=<opaque>` or an account Bearer, resolved in a middleware that runs
//!   **before** the upgrade extractor, so a bad/expired credential is an HTTP
//!   401 and the socket is never opened.
//!
//! The connection subscribes to `account:<account_id>` plus `org:<org_id>` for
//! every `confirmed` membership of an active organization, then relays the
//! metadata-only `HubEvent`s published by the write paths.

use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::header;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{Duration as ChronoDuration, Utc};
use futures::stream::{SelectAll, StreamExt};
use persona_core::auth::oidc as proto;
use serde::Serialize;
use sqlx::Row;
use tokio::sync::broadcast;
use tokio::time::timeout;

use super::ApiError;
use crate::auth::{
    account_bearer_identity, extract_bearer, require_notification_bearer, AccountId,
};
use crate::db::repo::NotificationTicketsRepository;
use crate::notifications::{
    account_channel, org_channel, ChannelStream, SLOW_CLIENT_WRITE_TIMEOUT, TICKET_TTL_SECS,
};
use crate::state::AppState;

/// `/api/v1/notifications/*` sub-routes (MT-RT-001a, DR-9).
///
/// Registered before the api-wide `require_bearer` layer, like `/sends` and
/// `/emergency-access`, because this surface is account-keyed while the api-wide
/// gate only understands static device tokens. The ticket route carries its own
/// account bearer gate; the hub upgrade route carries [`hub_auth`], which is
/// what admits the ticket rail.
pub fn notifications_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route(
            "/",
            post(issue_ticket).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                require_notification_bearer,
            )),
        )
        .route(
            "/ticket",
            post(issue_ticket).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                require_notification_bearer,
            )),
        )
        .route(
            "/hub",
            get(hub).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                hub_auth,
            )),
        )
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
}

#[cfg(test)]
mod tests;

/// The ticket-issuing response. `expires_in` is seconds from now; the client
/// upgrades within it and discards the ticket.
#[derive(Debug, Serialize)]
pub struct TicketResponse {
    ticket: String,
    expires_in: u64,
}

/// `POST /api/v1/notifications/ticket` — exchange the account Bearer for a
/// short-lived single-use handshake ticket. The middleware has already resolved
/// the caller's [`AccountId`] (static tokens never get this far).
pub async fn issue_ticket(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
) -> Result<Json<TicketResponse>, ApiError> {
    let ticket = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let expires_at = (Utc::now() + ChronoDuration::seconds(TICKET_TTL_SECS as i64)).to_rfc3339();
    NotificationTicketsRepository::issue(
        &state.db,
        &proto::hash_secret(&ticket),
        &account.0,
        &expires_at,
    )
    .await
    .map_err(ApiError::internal)?;
    Ok(Json(TicketResponse {
        ticket,
        expires_in: TICKET_TTL_SECS,
    }))
}

/// Authentication for the hub upgrade, run **before** the WebSocket extractor.
///
/// Fail-closed: an unconfigured auth subsystem is 503; a ticket that is
/// unknown, expired or already spent is 401; a static device token is 401
/// (it carries no account identity); a missing credential is 401. Only a
/// resolved account reaches [`hub`], and only that account's channels are
/// subscribed.
pub async fn hub_auth(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let ticket = query_param(req.uri().query(), "ticket");
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(extract_bearer)
        .map(str::to_owned);
    match hub_identity(&state, ticket.as_deref(), provided.as_deref()).await {
        Ok(account_id) => {
            let mut req = req;
            req.extensions_mut().insert(AccountId(account_id));
            next.run(req).await
        }
        Err(error) => error.into_response(),
    }
}

/// Resolves a hub credential to the owning account id.
async fn hub_identity(
    state: &AppState,
    ticket: Option<&str>,
    provided: Option<&str>,
) -> Result<String, ApiError> {
    let Some(tokens) = state.auth.as_deref() else {
        return Err(ApiError::disabled());
    };
    // The ticket rail: a single-use database row bound to one account. An
    // expired, unknown or already-consumed ticket is indistinguishable from a
    // missing one (the uniform 401), so the response is no existence oracle.
    if let Some(ticket) = ticket.filter(|ticket| !ticket.is_empty()) {
        let account_id = NotificationTicketsRepository::redeem(
            &state.db,
            &proto::hash_secret(ticket),
            &Utc::now().to_rfc3339(),
        )
        .await
        .map_err(ApiError::internal)?;
        return account_id.ok_or_else(ApiError::unauthorized);
    }
    // The Bearer rail: static tokens authenticate but carry no account
    // identity, so they are rejected exactly like the account-keyed surfaces.
    if provided
        .and_then(|token| tokens.authenticate(token.as_bytes()))
        .is_some()
    {
        return Err(ApiError::unauthorized());
    }
    let Some((account_id, _device)) = account_bearer_identity(state, provided).await else {
        return Err(ApiError::unauthorized());
    };
    Ok(account_id)
}

/// `GET /api/v1/notifications/hub` — the WebSocket upgrade. The [`AccountId`]
/// extension was inserted by [`hub_auth`], so this handler only has to open the
/// socket and hand the account to the connection task.
pub async fn hub(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    ws: WebSocketUpgrade,
) -> Response {
    ws.on_upgrade(move |socket| run_connection(socket, state, account.0))
}

/// Drives one upgraded connection: subscribe, greet, relay, and drop the client
/// when it stops keeping up.
async fn run_connection(mut socket: WebSocket, state: AppState, account_id: String) {
    let mut channels = vec![account_channel(&account_id)];
    match confirmed_org_ids(&state, &account_id).await {
        Ok(org_ids) => channels.extend(org_ids.iter().map(|org_id| org_channel(org_id))),
        Err(error) => {
            // Fail open on the account channel only: the client still learns
            // about its own vault and sessions, and the error is logged.
            tracing::warn!(
                target: "persona_server::notifications",
                %error,
                "could not resolve organization channels; serving the account channel only"
            );
        }
    }

    // One stream per channel, merged so a single `select!` can multiplex them
    // alongside the socket. `SelectAll` retires a stream whose channel closed.
    let mut events: SelectAll<ChannelStream> = SelectAll::new();
    for channel in &channels {
        events.push(ChannelStream::new(state.hub.subscribe(channel)));
    }
    let hello = serde_json::json!({ "type": "hello", "channels": channels });
    if !write_frame(&mut socket, &hello.to_string()).await {
        return;
    }

    loop {
        tokio::select! {
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Close(_))) | None => break,
                Some(Ok(_)) => {}
                Some(Err(_)) => break,
            },
            next = events.next() => {
                let Some(next) = next else { break };
                match next {
                    Ok(event) => {
                        let frame = serde_json::to_string(&event).unwrap_or_default();
                        if !write_frame(&mut socket, &frame).await {
                            break;
                        }
                    }
                    // The client fell behind the bounded ring: drop it with an
                    // explicit reason instead of blocking the publisher or
                    // buffering without bound.
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::debug!(
                            target: "persona_server::notifications",
                            skipped,
                            "dropping a notification client that lagged"
                        );
                        let closed = serde_json::json!({
                            "type": "closed",
                            "reason": "slow_client",
                            "skipped": skipped,
                        });
                        let _ = write_frame(&mut socket, &closed.to_string()).await;
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => {}
                }
            }
        }
    }

    // Best-effort close handshake; the write timeout bounds a stalled peer.
    let _ = timeout(Duration::from_secs(1), socket.send(Message::Close(None))).await;
}

/// The org ids this account is a `confirmed` member of, among active orgs only
/// (a suspended org's members stop receiving its events, mirroring the member
/// API's fail-closed behaviour).
async fn confirmed_org_ids(state: &AppState, account_id: &str) -> Result<Vec<String>, sqlx::Error> {
    let rows = state
        .db
        .query(
            "SELECT m.org_id FROM org_members m JOIN organizations o ON o.id = m.org_id \
             WHERE m.account_id = ? AND m.status = 'confirmed' AND o.status = 'active' \
             ORDER BY m.org_id",
        )
        .bind(account_id)
        .fetch_all(state.db.pool())
        .await?;
    Ok(rows
        .iter()
        .map(|row| row.get::<String, _>("org_id"))
        .collect())
}

/// Writes one text frame, bounded by [`SLOW_CLIENT_WRITE_TIMEOUT`]. Returns
/// `false` when the client is gone or too slow, which ends the connection.
async fn write_frame(socket: &mut WebSocket, text: &str) -> bool {
    matches!(
        timeout(
            SLOW_CLIENT_WRITE_TIMEOUT,
            socket.send(Message::text(text.to_owned()))
        )
        .await,
        Ok(Ok(()))
    )
}

/// One query parameter (percent-decoded) from a raw query string.
fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    let query = query?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}
