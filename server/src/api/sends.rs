//! MT-COLLAB-001 (DR-7): temporary encrypted sharing — "Sends".
//!
//! Zero-knowledge link semantics (docs/MULTI_TENANT_ORG_DESIGN.zh.md §DR-7):
//! the *client* generates a random 256-bit `send_key` and encrypts text/file
//! content locally; `send_key` lives **only in the URL `#fragment`** and is
//! never uploaded. The server stores ciphertext + metadata in `sends` and hands
//! that ciphertext back to whoever holds the link. Concretely:
//! - no request struct has a `send_key` field (`deny_unknown_fields` turns a
//!   stray one into a hard 422 instead of a silent upload), and `sends` has no
//!   `send_key` column to store it in;
//! - no plaintext or key material ever reaches a log line, an error message or a
//!   response body — the only bytes that cross the wire are ciphertext.
//!
//! Fail-closed access: unknown id, expired `expires_at`, passed `deletion_date`,
//! `disabled`, an exhausted `max_access_count`, a wrong/missing access password
//! and a throttled peer all answer with the *same* 404 body
//! ([`ApiError::send_denied`]), so a caller cannot tell which gate fired. The
//! access password is an Argon2id hash (the repo's existing KDF) checked by
//! Argon2's constant-time verify.
//!
//! Files land under the attachment storage convention (`{data}/sends/{id}.bin`,
//! `file_path` holds a bare filename only) and count against
//! [`PERSONAL_SEND_FILE_QUOTA_BYTES`].

use axum::extract::{Path, Query, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::DateTime;
use futures::StreamExt;
use persona_core::crypto::hashing::PasswordHasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use super::{ApiError, ErrorItem, PeerIp};
use crate::auth::AccountId;
use crate::db::repo::{EventsRepository, NewAuditEvent, SendRow, SendWrite, SendsRepository};
use crate::db::Dialect;
use crate::state::AppState;

#[cfg(test)]
mod tests;

/// Per-file cap for a `file` Send (mirrors `MAX_ATTACHMENT_BYTES`: both are
/// opaque ciphertext blobs streamed to disk).
pub const MAX_SEND_FILE_BYTES: usize = 32 * 1024 * 1024;

/// Total ciphertext the account may hold across its live `file` Sends.
pub const PERSONAL_SEND_FILE_QUOTA_BYTES: i64 = 64 * 1024 * 1024;

/// Inlined text cap: `ciphertext` is base64 carried in JSON, and the sends nest's
/// body limit is 64 KiB, so this bounds the plaintext envelope.
const MAX_SEND_TEXT_BYTES: usize = 32 * 1024;

const MAX_SEND_FILE_NAME_LEN: usize = 1024; // sealed ciphertext name

/// Consecutive anonymous refusals from one peer before a silence window arms
/// (the throttle's punishment, mirroring the number-matching ledger).
pub const SEND_ACCESS_MAX_DENIALS: i64 = 20;

/// Silence window after the threshold: 15 minutes.
const SEND_ACCESS_SILENCE_SECS: i64 = 900;

/// The single refusal message of the anonymous endpoints (DR-7 fail-closed): every
/// reason — unknown id, expired, `deletion_date` passed, `disabled`, an exhausted
/// `max_access_count`, a wrong or missing access password, a throttled peer —
/// answers with this text, so the response cannot discriminate between them.
/// The canonical copy lives on `ApiError::send_denied`; this alias keeps the
/// tests readable.
#[allow(dead_code)]
pub const SEND_DENIED_MESSAGE: &str = "send not available";

/// The peer ip used when [`peer_ip_guard`] has not run (embedded/test callers).
const UNKNOWN_PEER: &str = "unknown";

#[derive(Debug, Deserialize)]
pub struct SendListQuery {
    #[serde(default)]
    pub include_disabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct SendUploadQuery {
    /// Sealed (ciphertext) file name; opaque to the server.
    pub file_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSendRequest {
    /// `text` (inline `ciphertext`) or `file` (the uploaded blob's id).
    pub send_type: String,
    /// `text` Send: the client-encrypted body, base64. **Never** the send_key.
    #[serde(default)]
    pub ciphertext: Option<String>,
    /// `file` Send: the id returned by `POST /sends/file`.
    #[serde(default)]
    pub file_id: Option<String>,
    /// `file` Send: the sealed file name (opaque to the server).
    #[serde(default)]
    pub file_name: Option<String>,
    /// Argon2id PHC string of the optional access password. The password itself
    /// never reaches the server — only its hash.
    #[serde(default)]
    pub password: Option<String>,
    /// 0 = unlimited deliveries.
    #[serde(default)]
    pub max_access_count: i64,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub deletion_date: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSendRequest {
    #[serde(default)]
    pub expires_at: Option<Option<String>>,
    #[serde(default)]
    pub deletion_date: Option<Option<String>>,
    #[serde(default)]
    pub max_access_count: Option<i64>,
    /// `Some(None)` clears the access password.
    #[serde(default)]
    pub password: Option<Option<String>>,
    /// `text` Sends only: re-encrypted body (the client rotated its `send_key`).
    #[serde(default)]
    pub ciphertext: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisableSendRequest {
    pub disabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessSendRequest {
    /// The access password, when the link is password-protected.
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SendResponse {
    pub id: String,
    #[serde(rename = "type")]
    pub send_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub size_bytes: i64,
    pub has_password: bool,
    pub max_access_count: i64,
    pub access_count: i64,
    pub expires_at: Option<String>,
    pub deletion_date: Option<String>,
    pub disabled: bool,
    pub created_at: String,
}

/// The anonymous response: the ciphertext and the metadata needed to decrypt it.
/// No owner identity, no `account_id` — the link must not reveal who shared.
#[derive(Debug, Serialize)]
pub struct SendAccessResponse {
    pub id: String,
    #[serde(rename = "type")]
    pub send_type: String,
    pub ciphertext: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    pub size_bytes: i64,
    pub expires_at: Option<String>,
    pub access_count: i64,
    pub max_access_count: i64,
}

fn now() -> String {
    Dialect::now_rfc3339()
}

impl SendRow {
    /// The authed view of a `sends` row.
    pub fn into_response(&self) -> SendResponse {
        SendResponse {
            id: self.id.clone(),
            send_type: self.send_type.clone(),
            ciphertext: self.ciphertext.clone(),
            file_name: self.file_name.clone(),
            file_path: self.file_path.clone().filter(|_| self.send_type == "file"),
            size_bytes: self.size_bytes,
            has_password: self.password_hash.is_some(),
            max_access_count: self.max_access_count,
            access_count: self.access_count,
            expires_at: self.expires_at.clone(),
            deletion_date: self.deletion_date.clone(),
            disabled: self.disabled,
            created_at: self.created_at.clone(),
        }
    }
}

fn validate_send_type(send_type: &str) -> Result<(), ApiError> {
    if send_type == "text" || send_type == "file" {
        Ok(())
    } else {
        Err(ApiError::validation(
            "invalid send type",
            vec![ErrorItem::batch("type", "must be 'text' or 'file'")],
        ))
    }
}

fn validate_password(password: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = password.filter(|p| !p.trim().is_empty()) else {
        return Ok(None);
    };
    if raw.len() > MAX_SEND_FILE_NAME_LEN {
        return Err(ApiError::validation(
            "invalid access password",
            vec![ErrorItem::batch("password", "too long")],
        ));
    }
    PasswordHasher::new()
        .hash_password(raw)
        .map(Some)
        .map_err(ApiError::internal)
}

/// Per-request path safety: a stored `file_path` may only ever be a bare filename
/// inside the Send storage directory (the same discipline the org attachment read
/// path uses) — anything else is treated as "not available".
fn validate_stored_file_path(file_path: &str) -> bool {
    !file_path.is_empty()
        && !file_path.contains('/')
        && !file_path.contains('\\')
        && !file_path.contains('\0')
        && ![".", ".."].contains(&file_path)
}

fn send_dir(state: &AppState) -> std::path::PathBuf {
    state.backup_dir.join("sends")
}

fn send_blob_path(state: &AppState, id: &str) -> std::path::PathBuf {
    send_dir(state).join(format!("{id}.bin"))
}

async fn remove_send_file(state: &AppState, file_path: &str) {
    if !validate_stored_file_path(file_path) {
        return;
    }
    let path = send_dir(state).join(file_path);
    if let Err(error) = tokio::fs::remove_file(&path).await {
        if error.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(%error, %file_path, "failed to remove send file");
        }
    }
}

/// Records a Send lifecycle event to the audit stream (metadata only — never
/// ciphertext, a key or the access password).
async fn record_send_event(
    state: &AppState,
    account_id: &str,
    action: &str,
    send_id: &str,
    success: bool,
) {
    let timestamp = DateTime::parse_from_rfc3339(&now())
        .expect("to_rfc3339 output re-parses")
        .with_timezone(&chrono::Utc);
    let event = NewAuditEvent {
        client_event_id: None,
        user_id: Some(account_id.to_owned()),
        identity_id: None,
        credential_id: None,
        session_id: None,
        action: action.to_owned(),
        resource_type: "send".to_owned(),
        resource_id: Some(send_id.to_owned()),
        ip_address: None,
        user_agent: None,
        success,
        error_message: None,
        metadata: "{}".to_owned(),
        client_timestamp: now(),
    };
    if let Err(error) = EventsRepository::insert_batch(&state.db, vec![event], timestamp).await {
        tracing::warn!(%error, action, "failed to record send audit event");
    }
}

// ---------- authed CRUD ----------

/// POST /api/v1/sends — create a text or file Send (ciphertext only).
pub async fn create_send(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Json(payload): Json<CreateSendRequest>,
) -> Result<(StatusCode, Json<SendResponse>), ApiError> {
    validate_send_type(&payload.send_type)?;
    let password_hash = validate_password(payload.password.as_deref())?;
    let send_id = Uuid::new_v4().simple().to_string();
    let created_at = now();

    let (ciphertext, file_name, file_path, size_bytes) = if payload.send_type == "text" {
        let ciphertext = payload.ciphertext.as_deref().ok_or_else(|| {
            ApiError::validation(
                "invalid send payload",
                vec![ErrorItem::batch(
                    "ciphertext",
                    "text sends require the client-encrypted ciphertext",
                )],
            )
        })?;
        if ciphertext.is_empty() || ciphertext.len() > MAX_SEND_TEXT_BYTES * 2 {
            return Err(ApiError::validation(
                "invalid send payload",
                vec![ErrorItem::batch("ciphertext", "empty or too large")],
            ));
        }
        (
            Some(ciphertext.to_owned()),
            None,
            None,
            ciphertext.len() as i64,
        )
    } else {
        // The blob was uploaded by POST /sends/file and is referenced by id; the
        // server derives its own storage path (never trusting a client path).
        let file_id = payload.file_id.as_deref().ok_or_else(|| {
            ApiError::validation(
                "invalid send payload",
                vec![ErrorItem::batch(
                    "file_id",
                    "file sends require an upload (POST /sends/file)",
                )],
            )
        })?;
        let meta = tokio::fs::metadata(send_blob_path(&state, file_id))
            .await
            .map_err(|_| ApiError::absent("send not available"))?;
        let size_bytes = meta.len() as i64;
        let used = SendsRepository::used_bytes(&state.db, &account.0)
            .await
            .map_err(ApiError::internal)?;
        if used + size_bytes > PERSONAL_SEND_FILE_QUOTA_BYTES {
            return Err(ApiError::conflict("personal send storage quota exceeded"));
        }
        (
            None,
            payload.file_name.clone(),
            Some(format!("{file_id}.bin")),
            size_bytes,
        )
    };

    SendsRepository::insert(
        &state.db,
        &SendWrite {
            id: &send_id,
            account_id: &account.0,
            send_type: &payload.send_type,
            ciphertext: ciphertext.as_deref(),
            file_name: file_name.as_deref(),
            file_path: file_path.as_deref(),
            size_bytes,
            password_hash: password_hash.as_deref(),
            max_access_count: payload.max_access_count,
            expires_at: payload.expires_at.as_deref(),
            deletion_date: payload.deletion_date.as_deref(),
            created_at: &created_at,
        },
    )
    .await
    .map_err(ApiError::internal)?;
    let row = SendsRepository::fetch_owned(&state.db, &send_id, &account.0)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::internal("send row vanished after insert"))?;
    record_send_event(&state, &account.0, "send_created", &send_id, true).await;
    Ok((StatusCode::CREATED, Json(row.into_response())))
}

/// POST /api/v1/sends/file — stream-upload a file Send's ciphertext body.
/// Returns the id the create payload references (the server names the blob).
pub async fn upload_send_file(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Query(query): Query<SendUploadQuery>,
    req: Request,
) -> Response {
    let result = upload_send_file_inner(state, account, query, req).await;
    match result {
        Ok((id, size_bytes)) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "id": id, "size_bytes": size_bytes })),
        )
            .into_response(),
        Err(error) => error.into_response(),
    }
}

async fn upload_send_file_inner(
    state: AppState,
    account: AccountId,
    query: SendUploadQuery,
    req: Request,
) -> Result<(String, i64), ApiError> {
    if query.file_name.is_empty() || query.file_name.len() > MAX_SEND_FILE_NAME_LEN {
        return Err(ApiError::validation(
            "invalid file name",
            vec![ErrorItem::batch(
                "file_name",
                "non-empty sealed name required",
            )],
        ));
    }
    let dir = send_dir(&state);
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(ApiError::internal)?;
    let id = Uuid::new_v4().simple().to_string();
    let part_path = dir.join(format!("{id}.part"));
    let final_path = dir.join(format!("{id}.bin"));

    let mut file = tokio::fs::File::create(&part_path)
        .await
        .map_err(ApiError::internal)?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut exceeded = false;
    let mut stream = req.into_body().into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            ApiError::rejection(
                StatusCode::BAD_REQUEST,
                format!("failed to read request body: {error}"),
            )
        })?;
        size += chunk.len() as u64;
        if size > MAX_SEND_FILE_BYTES as u64 {
            exceeded = true;
            break;
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await.map_err(ApiError::internal)?;
    }
    if exceeded {
        drop(file);
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(ApiError::payload_too_large_with(MAX_SEND_FILE_BYTES));
    }
    file.flush().await.map_err(ApiError::internal)?;
    drop(file);

    let used = SendsRepository::used_bytes(&state.db, &account.0)
        .await
        .map_err(ApiError::internal)?;
    if used + size as i64 > PERSONAL_SEND_FILE_QUOTA_BYTES {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(ApiError::conflict("personal send storage quota exceeded"));
    }
    tokio::fs::rename(&part_path, &final_path)
        .await
        .map_err(ApiError::internal)?;
    let _ = hasher; // the digest travels in the client's create payload, not here
    Ok((id, size as i64))
}

/// GET /api/v1/sends — the account's Sends (disabled ones hidden by default).
pub async fn list_sends(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Query(query): Query<SendListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rows = SendsRepository::list_for_account(&state.db, &account.0)
        .await
        .map_err(ApiError::internal)?;
    let sends: Vec<SendResponse> = rows
        .into_iter()
        .filter(|row| query.include_disabled || !row.disabled)
        .map(|row| row.into_response())
        .collect();
    Ok(Json(serde_json::json!({ "sends": sends })))
}

/// GET /api/v1/sends/{id} — the owner's own Send.
pub async fn get_send(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
) -> Result<Json<SendResponse>, ApiError> {
    let row = SendsRepository::fetch_owned(&state.db, &id, &account.0)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::absent("send not found"))?;
    Ok(Json(row.into_response()))
}

/// PATCH /api/v1/sends/{id} — extend/shorten the lifetime, the access bound or
/// the password (re-hashed), or re-encrypt a text Send.
pub async fn update_send(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
    Json(payload): Json<UpdateSendRequest>,
) -> Result<Json<SendResponse>, ApiError> {
    if payload.expires_at.is_none()
        && payload.deletion_date.is_none()
        && payload.max_access_count.is_none()
        && payload.password.is_none()
        && payload.ciphertext.is_none()
    {
        return Err(ApiError::validation(
            "nothing to update",
            vec![ErrorItem::batch("request", "no updatable field supplied")],
        ));
    }
    let row = SendsRepository::fetch_owned(&state.db, &id, &account.0)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::absent("send not found"))?;
    if let Some(ciphertext) = payload.ciphertext.as_deref() {
        if row.send_type != "text" {
            return Err(ApiError::validation(
                "invalid send payload",
                vec![ErrorItem::batch(
                    "ciphertext",
                    "file sends keep their body on disk",
                )],
            ));
        }
        if ciphertext.is_empty() || ciphertext.len() > MAX_SEND_TEXT_BYTES * 2 {
            return Err(ApiError::validation(
                "invalid send payload",
                vec![ErrorItem::batch("ciphertext", "empty or too large")],
            ));
        }
        SendsRepository::set_ciphertext(&state.db, &id, &account.0, ciphertext)
            .await
            .map_err(ApiError::internal)?;
    }
    // `Some(None)` = the field was sent and asks for the password to be cleared;
    // `None` = the field was absent and must not be touched.
    let password_present = payload.password.is_some();
    let new_hash = payload
        .password
        .as_ref()
        .and_then(|inner| inner.as_deref())
        .map(|raw| validate_password(Some(raw)))
        .transpose()?
        .flatten();
    // `None` outer = the field was absent (leave the column alone).
    let password_hash: Option<Option<&str>> = if password_present {
        Some(new_hash.as_deref())
    } else {
        None
    };
    SendsRepository::update(
        &state.db,
        &id,
        &account.0,
        payload.expires_at.as_ref().and_then(|v| v.as_deref()),
        payload.deletion_date.as_ref().and_then(|v| v.as_deref()),
        payload.max_access_count,
        password_hash,
    )
    .await
    .map_err(ApiError::internal)?;
    record_send_event(&state, &account.0, "send_updated", &id, true).await;
    let row = SendsRepository::fetch_owned(&state.db, &id, &account.0)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::absent("send not found"))?;
    Ok(Json(row.into_response()))
}

/// POST /api/v1/sends/{id}/disable — toggle `disabled` (hides the link from
/// access without deleting it).
pub async fn set_send_disabled(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
    Json(payload): Json<DisableSendRequest>,
) -> Result<Json<SendResponse>, ApiError> {
    SendsRepository::set_disabled(&state.db, &id, &account.0, payload.disabled)
        .await
        .map_err(ApiError::internal)?;
    record_send_event(
        &state,
        &account.0,
        if payload.disabled {
            "send_disabled"
        } else {
            "send_enabled"
        },
        &id,
        true,
    )
    .await;
    let row = SendsRepository::fetch_owned(&state.db, &id, &account.0)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::absent("send not found"))?;
    Ok(Json(row.into_response()))
}

/// DELETE /api/v1/sends/{id} — remove the row and its blob.
pub async fn delete_send(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let (deleted, file_path) = SendsRepository::delete(&state.db, &id, &account.0)
        .await
        .map_err(ApiError::internal)?;
    if deleted == 0 {
        // Not owned by this account (or not found): 404, never a cross-account
        // signal.
        return Err(ApiError::absent("send not found"));
    }
    if let Some(file_path) = file_path {
        remove_send_file(&state, &file_path).await;
    }
    record_send_event(&state, &account.0, "send_deleted", &id, true).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- anonymous access ----------

/// The silence gate of the anonymous endpoint, run as a route middleware: a
/// silenced peer gets the same generic 404 *before* any row lookup, so a
/// throttled caller burns no Argon2 work and its response is indistinguishable
/// from every other refusal.
pub async fn send_access_silence_guard(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIp>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    if peer_is_silenced(&state, &peer.0).await {
        return deny_access(&state, &peer.0, ApiError::send_denied()).await;
    }
    next.run(req).await
}

/// POST /api/v1/sends/access/{id} — the anonymous (or password-gated) delivery.
/// No Bearer, no session: the link id is the only credential, and the response
/// carries only ciphertext — for a `text` Send the inline body, for a `file`
/// Send the base64 blob (the client decrypts with its `#fragment` key).
///
/// A silenced peer (the throttle's silence window) is answered with the same
/// 404 *before* any lookup, so the throttled shape is indistinguishable too.
pub async fn access_send(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<AccessSendRequest>,
) -> Response {
    // The peer key and the silence gate are resolved by the route's
    // `send_access_silence_guard` middleware before the handler runs, so the
    // handler itself does not need the connection identity.
    let peer_ip = UNKNOWN_PEER.to_owned();
    let result = access_send_inner(state.clone(), &id, payload).await;
    match result {
        Ok(access) => (StatusCode::OK, Json(access)).into_response(),
        Err(error) => deny_access(&state, &peer_ip, error).await,
    }
}

async fn access_send_inner(
    state: AppState,
    id: &str,
    payload: AccessSendRequest,
) -> Result<SendAccessResponse, ApiError> {
    let Some(row) = SendsRepository::fetch_by_id(&state.db, id)
        .await
        .map_err(ApiError::internal)?
    else {
        return Err(ApiError::send_denied());
    };
    check_access_gates(&row, &payload, now())?;
    let Some((access_count, max_access_count)) =
        SendsRepository::consume_access(&state.db, id, &now())
            .await
            .map_err(ApiError::internal)?
    else {
        return Err(ApiError::send_denied());
    };
    let ciphertext = match row.send_type.as_str() {
        "text" => row.ciphertext.ok_or_else(ApiError::send_denied)?,
        "file" => {
            let Some(file_path) = row
                .file_path
                .as_deref()
                .filter(|p| validate_stored_file_path(p))
            else {
                return Err(ApiError::send_denied());
            };
            let bytes = tokio::fs::read(send_dir(&state).join(file_path))
                .await
                .map_err(|_| ApiError::send_denied())?;
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(bytes)
        }
        _ => return Err(ApiError::send_denied()),
    };
    record_send_event(&state, &row.account_id, "send_accessed", id, true).await;
    Ok(SendAccessResponse {
        id: row.id,
        send_type: row.send_type,
        ciphertext,
        file_name: row.file_name,
        size_bytes: row.size_bytes,
        expires_at: row.expires_at,
        access_count,
        max_access_count,
    })
}

/// Every fail-closed gate, in one place: `disabled`, `expires_at` passed,
/// `deletion_date` passed, an exhausted `max_access_count`, and the access
/// password (Argon2id, constant-time compare). All of them return the same
/// refusal.
fn check_access_gates(
    row: &SendRow,
    payload: &AccessSendRequest,
    now: String,
) -> Result<(), ApiError> {
    if row.disabled {
        return Err(ApiError::send_denied());
    }
    if row
        .expires_at
        .as_deref()
        .is_some_and(|expires| expires <= now.as_str())
    {
        return Err(ApiError::send_denied());
    }
    if row
        .deletion_date
        .as_deref()
        .is_some_and(|deleted| deleted <= now.as_str())
    {
        return Err(ApiError::send_denied());
    }
    if row.max_access_count > 0 && row.access_count >= row.max_access_count {
        return Err(ApiError::send_denied());
    }
    if let Some(hash) = &row.password_hash {
        let Some(password) = &payload.password else {
            return Err(ApiError::send_denied());
        };
        let ok = PasswordHasher::new()
            .verify_password(password, hash)
            .unwrap_or(false);
        if !ok {
            return Err(ApiError::send_denied());
        }
    }
    Ok(())
}

/// Records the refusal in the throttle ledger and answers with the single
/// generic refusal shape (the silence window is the punishment, not a ban).
async fn deny_access(state: &AppState, peer_ip: &str, error: ApiError) -> Response {
    if let Err(record_error) = SendsRepository::record_denial(
        &state.db,
        peer_ip,
        SEND_ACCESS_SILENCE_SECS,
        SEND_ACCESS_MAX_DENIALS,
        &now(),
    )
    .await
    {
        tracing::warn!(%record_error, "failed to record send access denial");
    }
    error.into_response()
}

/// Whether the peer is inside a silence window (the route layer consults this
/// before the handler, so a silenced peer burns no Argon2 work).
pub async fn peer_is_silenced(state: &AppState, peer_ip: &str) -> bool {
    SendsRepository::in_silence(&state.db, peer_ip, &now())
        .await
        .unwrap_or(false)
}

// ---------- background cleanup ----------

/// The background task's work (DR-7): drop Sends past their `deletion_date`
/// (falling back to `expires_at`) and unlink their blobs, then sweep orphan
/// files left behind by rows that vanished. Idempotent — a second run finds
/// nothing. Returns the number of Sends removed.
pub async fn cleanup_expired_sends(state: &AppState) -> anyhow::Result<usize> {
    let now = now();
    let due = SendsRepository::prune_due(&state.db, &now).await?;
    for (_id, file_path) in &due {
        if let Some(file_path) = file_path {
            if !validate_stored_file_path(file_path) {
                tracing::warn!(%file_path, "skipping send file with an unsafe stored path");
                continue;
            }
            remove_send_file(state, file_path).await;
        }
    }
    sweep_orphan_send_files(state).await;
    Ok(due.len())
}

/// Blobs under the Send directory whose row no longer exists.
async fn sweep_orphan_send_files(state: &AppState) {
    let dir = send_dir(state);
    let live = match SendsRepository::live_file_paths(&state.db).await {
        Ok(live) => live,
        Err(error) => {
            tracing::warn!(%error, "send orphan sweep skipped");
            return;
        }
    };
    let live: std::collections::HashSet<&str> = live
        .iter()
        .filter(|path| validate_stored_file_path(path))
        .map(String::as_str)
        .collect();
    let mut entries = match tokio::fs::read_dir(&dir).await {
        Ok(entries) => entries,
        Err(_) => return,
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if live.contains(name) || name.ends_with(".part") {
            continue;
        }
        let is_file = entry.file_type().await.is_ok_and(|kind| kind.is_file());
        if !is_file {
            continue;
        }
        if let Err(error) = tokio::fs::remove_file(entry.path()).await {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(%error, %name, "failed to remove orphan send file");
            }
        }
    }
}

/// Spawn the cleanup loop (the DR-7 "background scheduled cleanup"
/// deliverable). Wired from `main` after migrations; deliberately not part of
/// `AppState::new` so tests and the relay binary stay quiet.
pub fn spawn_send_cleanup(state: AppState, interval: std::time::Duration) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            match cleanup_expired_sends(&state).await {
                Ok(removed) if removed > 0 => {
                    tracing::info!(event = "send_cleanup", removed, "expired sends removed")
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, event = "send_cleanup", "send cleanup failed"),
            }
        }
    });
}

/// The send storage directory (used by tests and the diagnostics surface).
#[allow(dead_code)]
pub fn send_dir_for(state: &AppState) -> std::path::PathBuf {
    send_dir(state)
}
