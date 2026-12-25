use super::oplog::{enforce_oplog_retention, validate_op};
use super::*;

/// POST /sync/oplog: push a new local oplog segment. Idempotent by op_id (INSERT OR
/// IGNORE); appended in arrival order, with no sorting or adjudication.
pub async fn push(
    State(state): State<AppState>,
    Extension(vault): Extension<VaultScope>,
    payload: Result<Json<PushRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let request = match payload {
        Ok(Json(request)) => request,
        Err(rejection) => {
            return ApiError::rejection(rejection.status(), rejection.body_text()).into_response();
        }
    };
    if request.ops.len() > MAX_BATCH_OPS {
        return ApiError::validation(
            "too many ops",
            vec![ErrorItem::batch(
                "ops",
                format!("batch exceeds {MAX_BATCH_OPS} ops"),
            )],
        )
        .into_response();
    }
    let mut issues = Vec::new();
    for (index, op) in request.ops.iter().enumerate() {
        issues.extend(validate_op(index, op));
    }
    if !issues.is_empty() {
        return ApiError::validation("invalid ops", issues).into_response();
    }

    let mut accepted = 0u64;
    for op in &request.ops {
        let (ciphertext, wrapped_item_key) = match &op.payload {
            Some(payload) => (
                B64.decode(&payload.ciphertext).unwrap_or_default(),
                B64.decode(&payload.wrapped_item_key).unwrap_or_default(),
            ),
            None => (Vec::new(), Vec::new()),
        };
        let (ciphertext, wrapped_item_key) = if ciphertext.is_empty() && wrapped_item_key.is_empty()
        {
            (None::<Vec<u8>>, None::<Vec<u8>>)
        } else {
            (Some(ciphertext), Some(wrapped_item_key))
        };
        let op_row = NewOp {
            op_id: &op.op_id,
            item_id: &op.item_id,
            kind: &op.kind,
            op: &op.op,
            lamport: op.lamport as i64,
            device_id: &op.device_id,
            timestamp: op.timestamp.as_deref(),
            ciphertext,
            wrapped_item_key,
            // ORG-004 / DR-11: the Trash marker and the collection binding are
            // relayed verbatim (metadata only — the item content stays inside
            // the ciphertext), so a soft delete restores on every device and a
            // restore revives it everywhere by higher lamport.
            deleted_at: op.deleted_at.as_deref(),
            collection_id: op.collection_id.as_deref(),
        };
        match OplogRepository::insert_op(&state.db, &vault, &op_row).await {
            Ok(done) => accepted += done,
            Err(error) => return ApiError::internal(error).into_response(),
        }
    }
    let duplicates = request.ops.len() as u64 - accepted;
    enforce_oplog_retention(&state).await;
    // DR-9: a freshly appended segment means every other connected device of
    // this vault must pull the increment, so the vault's `head_seq` water level
    // is broadcast. Metadata only — never the ciphertext, the wrapped item key
    // or any plaintext. Fire-and-forget, outside the write path, so a dead hub
    // can never block a push. The legacy single-tenant bucket names no account
    // and therefore has no channel to reach (its vault_id is empty).
    if accepted > 0 && !vault.vault_id.is_empty() {
        let head_seq = SyncRepository::status_head_seq(&state.db, &vault)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(
                    target: "persona_server::notifications",
                    %error,
                    "could not read the vault head for the notification fan-out"
                );
                0
            });
        state
            .hub
            .publish_vault_update(&vault.vault_type, &vault.vault_id, head_seq);
    }
    (Json(PushResponse {
        accepted,
        duplicates,
    }))
    .into_response()
}

/// GET /sync/oplog?since=cursor: pull the increment within the request's vault
/// (MT-002 cursor isolation; seq-cursor pagination, following the events convention).
pub async fn pull(
    State(state): State<AppState>,
    Extension(vault): Extension<VaultScope>,
    Query(params): Query<PullQuery>,
) -> Response {
    let limit = match params.limit {
        None => PULL_DEFAULT_LIMIT,
        Some(0) => {
            return ApiError::validation(
                "invalid limit",
                vec![ErrorItem::batch("limit", "must be at least 1")],
            )
            .into_response();
        }
        Some(limit) if limit > PULL_MAX_FETCH => {
            return ApiError::validation(
                "invalid limit",
                vec![ErrorItem::batch(
                    "limit",
                    format!("must be at most {PULL_MAX_FETCH}"),
                )],
            )
            .into_response();
        }
        Some(limit) => limit,
    };
    let cursor = match &params.since {
        None => None,
        Some(raw) => match decode_cursor(raw) {
            Ok(cursor) => Some(cursor),
            Err(error) => return error.into_response(),
        },
    };
    let rows = match OplogRepository::pull_page(
        &state.db,
        &vault,
        cursor.as_ref().map(|(seq, id)| (*seq, id.as_str())),
        limit,
    )
    .await
    {
        Ok(rows) => rows,
        Err(error) => return ApiError::internal(error).into_response(),
    };
    let page = &rows[..rows.len().min(limit as usize)];
    let mut ops = Vec::with_capacity(page.len());
    for row in page {
        let ciphertext: Option<Vec<u8>> = row.get("ciphertext");
        let wrapped_item_key: Option<Vec<u8>> = row.get("wrapped_item_key");
        ops.push(WireOp {
            op_id: row.get("op_id"),
            item_id: row.get("item_id"),
            kind: row.get("kind"),
            op: row.get("op"),
            lamport: row.get::<i64, _>("lamport") as u64,
            device_id: row.get("device_id"),
            timestamp: row.get("timestamp"),
            payload: match (ciphertext, wrapped_item_key) {
                (Some(c), Some(w)) => Some(WirePayload {
                    ciphertext: B64.encode(c),
                    wrapped_item_key: B64.encode(w),
                }),
                (None, None) => None,
                _ => {
                    return ApiError::internal("oplog payload columns partially null")
                        .into_response();
                }
            },
            // A tombstone never carries the Trash marker; both are absent for
            // ops relayed by a client predating soft delete (backward
            // compatible — the client reads the missing marker as active).
            deleted_at: row.get("deleted_at"),
            collection_id: row.get("collection_id"),
        });
    }
    // A non-empty page always returns the cursor of its last row (deliberately diverging
    // from events' has_more semantics): the sync client (core engine.pull_cycle) loops on
    // "stop only on an empty page", so the cursor must always point at the last processed
    // position — save the cursor as soon as the final page is handled, and a crash/restart
    // does not re-pull it. An empty page yields null, and the client breaks.
    let next_cursor = page
        .last()
        .map(|last| encode_cursor(last.get::<i64, _>("seq"), &last.get::<String, _>("op_id")));
    (Json(PullResponse { ops, next_cursor })).into_response()
}
