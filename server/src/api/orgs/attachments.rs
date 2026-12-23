//! ORG-004 (DR-11): org-scoped encrypted attachments + the recycle bin.
//!
//! Files arrive and leave as ciphertext (org_key / per-item key sealed); the
//! server stores opaque blobs under `{data}/org-attachments/{org_id}/` and
//! only ever sees metadata. Sizes count against
//! `organizations.storage_quota_bytes` — and soft-deleted (trashed) files
//! still count until purged, so the bin cannot be used to dodge the quota.
//! Trash semantics: DELETE soft-deletes (`deleted_at`), POST .../restore
//! un-deletes, DELETE .../purge (owner/admin) removes file + row for good.

use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use super::collections::effective_permission;
use super::{membership_of, record_event, require_org_admin, ApiError, ErrorItem};
use crate::auth::AccountId;
use crate::db::dialect::Dialect;
use crate::state::AppState;

/// Per-file upload cap (the orgs nest carries a 64 KiB default body limit;
/// the upload route overrides it with this).
pub const MAX_ATTACHMENT_BYTES: usize = 32 * 1024 * 1024;
const MAX_FILE_NAME_LEN: usize = 1024; // sealed ciphertext

#[derive(Debug, Deserialize)]
pub struct UploadQuery {
    #[serde(default)]
    pub collection_id: Option<String>,
    #[serde(default)]
    pub item_id: Option<String>,
    /// org_key-sealed file name (opaque to the server).
    pub file_name: String,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub item_id: Option<String>,
    /// Owner/admin only: list the recycle bin instead of live attachments.
    #[serde(default)]
    pub trash: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct AttachmentResponse {
    pub id: String,
    pub org_id: String,
    pub collection_id: Option<String>,
    pub item_id: Option<String>,
    pub file_name: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub uploaded_by: String,
    pub deleted_at: Option<String>,
    pub created_at: String,
}

fn attachment_dir(state: &AppState, org_id: &str) -> std::path::PathBuf {
    state.backup_dir.join("org-attachments").join(org_id)
}

fn map_row(row: &sqlx::any::AnyRow) -> AttachmentResponse {
    AttachmentResponse {
        id: row.get("id"),
        org_id: row.get("org_id"),
        collection_id: row.get("collection_id"),
        item_id: row.get("item_id"),
        file_name: row.get("file_name"),
        size_bytes: row.get("size_bytes"),
        sha256: row.get("sha256"),
        uploaded_by: row.get("uploaded_by"),
        deleted_at: row.get("deleted_at"),
        created_at: row.get("created_at"),
    }
}

/// The caller must be a confirmed member (only confirmed members hold an
/// org_key envelope, so attachment ciphertext is useless to anyone else).
async fn require_confirmed_member(
    state: &AppState,
    org_id: &str,
    account_id: &str,
) -> Result<(), ApiError> {
    let Some(membership) = membership_of(state, org_id, account_id).await? else {
        return Err(ApiError::absent("organization not found"));
    };
    if membership.status != "confirmed" {
        return Err(ApiError::forbidden(
            "attachments require a confirmed membership",
        ));
    }
    Ok(())
}

async fn fetch_attachment(
    state: &AppState,
    org_id: &str,
    id: &str,
) -> Result<Option<sqlx::any::AnyRow>, ApiError> {
    state
        .db
        .query("SELECT * FROM org_attachments WHERE id = ? AND org_id = ?")
        .bind(id)
        .bind(org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)
}

/// Trash/restore permission: the uploader, an owner/admin, or a member with
/// `manage` on the attachment's collection.
async fn can_moderate(
    state: &AppState,
    org_id: &str,
    row: &sqlx::any::AnyRow,
    account_id: &str,
) -> Result<bool, ApiError> {
    let uploaded_by: String = row.get("uploaded_by");
    if uploaded_by == account_id {
        return Ok(true);
    }
    let membership = membership_of(state, org_id, account_id)
        .await?
        .ok_or_else(|| ApiError::absent("organization not found"))?;
    if matches!(membership.role.as_str(), "owner" | "admin") && membership.status == "confirmed" {
        return Ok(true);
    }
    let collection_id: Option<String> = row.get("collection_id");
    if let Some(collection_id) = collection_id {
        if let Some(p) = effective_permission(state, org_id, &collection_id, account_id).await? {
            return Ok(p == "manage");
        }
    }
    Ok(false)
}

/// POST /{org_id}/attachments — stream-upload one encrypted file.
pub async fn upload_attachment(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Query(query): Query<UploadQuery>,
    req: Request,
) -> Response {
    let result = upload_inner(state, account, org_id, query, req).await;
    match result {
        Ok(resp) => (StatusCode::CREATED, Json(resp)).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn upload_inner(
    state: AppState,
    account: AccountId,
    org_id: String,
    query: UploadQuery,
    req: Request,
) -> Result<AttachmentResponse, ApiError> {
    require_confirmed_member(&state, &org_id, &account.0).await?;
    if query.file_name.is_empty() || query.file_name.len() > MAX_FILE_NAME_LEN {
        return Err(ApiError::validation(
            "invalid file name",
            vec![ErrorItem::batch(
                "file_name",
                "non-empty sealed name required",
            )],
        ));
    }
    // A collection-scoped attachment requires at least some grant on it.
    if let Some(collection_id) = &query.collection_id {
        if effective_permission(&state, &org_id, collection_id, &account.0)
            .await?
            .is_none()
        {
            return Err(ApiError::absent("collection not found"));
        }
    }

    // Stream to disk with a live byte counter + sha256 (backups pattern).
    let dir = attachment_dir(&state, &org_id);
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(ApiError::internal)?;
    let id = Uuid::new_v4().to_string();
    let part_path = dir.join(format!("{id}.part"));
    let final_path = dir.join(&id);
    let mut file = tokio::fs::File::create(&part_path)
        .await
        .map_err(ApiError::internal)?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut exceeded = false;
    let mut stream = req.into_body().into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| {
            ApiError::rejection(
                StatusCode::BAD_REQUEST,
                format!("failed to read request body: {e}"),
            )
        })?;
        size += chunk.len() as u64;
        if size > MAX_ATTACHMENT_BYTES as u64 {
            exceeded = true;
            break;
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await.map_err(ApiError::internal)?;
    }
    if exceeded {
        drop(file);
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(ApiError::payload_too_large_with(MAX_ATTACHMENT_BYTES));
    }
    file.flush().await.map_err(ApiError::internal)?;
    drop(file);

    // Storage quota: trashed files still count (only purging frees space).
    let quota: Option<i64> = state
        .db
        .query_scalar("SELECT storage_quota_bytes FROM organizations WHERE id = ?")
        .bind(&org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let Some(quota) = quota else {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(ApiError::absent("organization not found"));
    };
    if quota > 0 {
        let used: i64 = state
            .db
            .query_scalar(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM org_attachments WHERE org_id = ?",
            )
            .bind(&org_id)
            .fetch_one(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        if used + size as i64 > quota {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(ApiError::conflict("storage quota exceeded"));
        }
    }

    tokio::fs::rename(&part_path, &final_path)
        .await
        .map_err(ApiError::internal)?;
    let sha256 = hex_lower(&hasher.finalize());
    let insert = state
        .db
        .query(
            "INSERT INTO org_attachments (id, org_id, collection_id, item_id, file_name, size_bytes, sha256, uploaded_by) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&org_id)
        .bind(&query.collection_id)
        .bind(&query.item_id)
        .bind(&query.file_name)
        .bind(size as i64)
        .bind(&sha256)
        .bind(&account.0)
        .execute(state.db.pool())
        .await;
    if let Err(e) = insert {
        let _ = tokio::fs::remove_file(&final_path).await;
        return Err(ApiError::internal(e));
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "attachment_uploaded",
        Some("attachment"),
        Some(&id),
        Some(serde_json::json!({ "size_bytes": size })),
    )
    .await?;
    let row = fetch_attachment(&state, &org_id, &id).await?.unwrap();
    Ok(map_row(&row))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// GET /{org_id}/attachments — list live attachments (or the bin with
/// `?trash=1`, owner/admin only).
pub async fn list_attachments(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_confirmed_member(&state, &org_id, &account.0).await?;
    let trash = query.trash.unwrap_or(false);
    if trash {
        require_org_admin(&state, &org_id, &account.0).await?;
    }
    let rows =
        match (&query.item_id, trash) {
            (Some(item_id), false) => {
                state
                    .db
                    .query(
                        "SELECT * FROM org_attachments WHERE org_id = ? AND item_id = ? \
                     AND deleted_at IS NULL ORDER BY created_at DESC",
                    )
                    .bind(&org_id)
                    .bind(item_id)
                    .fetch_all(state.db.pool())
                    .await
            }
            (None, false) => {
                state
                    .db
                    .query(
                        "SELECT * FROM org_attachments WHERE org_id = ? AND deleted_at IS NULL \
                     ORDER BY created_at DESC",
                    )
                    .bind(&org_id)
                    .fetch_all(state.db.pool())
                    .await
            }
            (_, true) => state
                .db
                .query(
                    "SELECT * FROM org_attachments WHERE org_id = ? AND deleted_at IS NOT NULL \
                     ORDER BY deleted_at DESC",
                )
                .bind(&org_id)
                .fetch_all(state.db.pool())
                .await,
        }
        .map_err(ApiError::internal)?;
    let attachments: Vec<AttachmentResponse> = rows.iter().map(map_row).collect();
    Ok(Json(serde_json::json!({ "attachments": attachments })))
}

/// GET /{org_id}/attachments/{id}/download — stream the ciphertext back
/// (ETag = sha256). Trashed files are not downloadable.
pub async fn download_attachment(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, id)): Path<(String, String)>,
) -> Response {
    let result = async {
        require_confirmed_member(&state, &org_id, &account.0).await?;
        let row = fetch_attachment(&state, &org_id, &id)
            .await?
            .ok_or_else(|| ApiError::absent("attachment not found"))?;
        let deleted_at: Option<String> = row.get("deleted_at");
        if deleted_at.is_some() {
            return Err(ApiError::absent("attachment not found"));
        }
        Ok::<sqlx::any::AnyRow, ApiError>(row)
    }
    .await;
    let row = match result {
        Ok(row) => row,
        Err(e) => return e.into_response(),
    };
    let sha256: String = row.get("sha256");
    let file = match tokio::fs::File::open(attachment_dir(&state, &org_id).join(&id)).await {
        Ok(file) => file,
        Err(_) => return ApiError::absent("attachment content missing").into_response(),
    };
    let stream = ReaderStream::new(file);
    let mut response = Body::from_stream(stream).into_response();
    if let Ok(etag) = HeaderValue::from_str(&format!("\"{sha256}\"")) {
        response.headers_mut().insert(header::ETAG, etag);
    }
    response
}

/// DELETE /{org_id}/attachments/{id} — move to the recycle bin (uploader /
/// owner/admin / collection manager).
pub async fn trash_attachment(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    require_confirmed_member(&state, &org_id, &account.0).await?;
    let row = fetch_attachment(&state, &org_id, &id)
        .await?
        .ok_or_else(|| ApiError::absent("attachment not found"))?;
    if !can_moderate(&state, &org_id, &row, &account.0).await? {
        return Err(ApiError::forbidden("not allowed to trash this attachment"));
    }
    let changed = state
        .db
        .query("UPDATE org_attachments SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL")
        .bind(Dialect::now_rfc3339())
        .bind(&id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if changed.rows_affected() > 0 {
        record_event(
            &state,
            &org_id,
            Some(&account.0),
            "attachment_trashed",
            Some("attachment"),
            Some(&id),
            None,
        )
        .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// POST /{org_id}/attachments/{id}/restore — pull back out of the bin.
pub async fn restore_attachment(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    require_confirmed_member(&state, &org_id, &account.0).await?;
    let row = fetch_attachment(&state, &org_id, &id)
        .await?
        .ok_or_else(|| ApiError::absent("attachment not found"))?;
    if !can_moderate(&state, &org_id, &row, &account.0).await? {
        return Err(ApiError::forbidden(
            "not allowed to restore this attachment",
        ));
    }
    let changed = state
        .db
        .query(
            "UPDATE org_attachments SET deleted_at = NULL WHERE id = ? AND deleted_at IS NOT NULL",
        )
        .bind(&id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if changed.rows_affected() > 0 {
        record_event(
            &state,
            &org_id,
            Some(&account.0),
            "attachment_restored",
            Some("attachment"),
            Some(&id),
            None,
        )
        .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /{org_id}/attachments/{id}/purge — hard-delete (owner/admin):
/// removes the file and the row, finally freeing the quota.
pub async fn purge_attachment(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let deleted = state
        .db
        .query("DELETE FROM org_attachments WHERE id = ? AND org_id = ?")
        .bind(&id)
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::absent("attachment not found"));
    }
    let _ = tokio::fs::remove_file(attachment_dir(&state, &org_id).join(&id)).await;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "attachment_purged",
        Some("attachment"),
        Some(&id),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
