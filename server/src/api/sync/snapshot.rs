use super::*;

// ---- Library-level snapshots (S2 closeout, E2EE_SYNC_DESIGN §5 "library snapshots and
// operation compaction") ----
// A single snapshot: PUT upserts and overwrites (id = 1), and the transaction deletes the
// ops with seq <= S (compaction running in the same direction as day-based retention, and
// the "a shrunken subset still converges" invariant is unchanged). GET serves bootstrap for
// a new device with an empty store — segments deleted by retention are genuinely lost data
// for a new device (no local source of truth to fill them from), so the snapshot patches
// the holes. The server stores ciphertext blind; the zero-knowledge surface is unchanged.

/// Snapshot package byte limit. One package holds the whole encrypted store (a personal
/// credential store's ciphertext is MB-sized); going over means the client's packaging has
/// run away (or is being abused), so reject rather than silently store it — the same line
/// of defense as the oplog's 512 KiB per entry.
const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Deserialize)]
pub struct PutSnapshotRequest {
    /// Coverage position: pull to head first, then the seq after the pushed acks — the
    /// snapshot claims to contain all effects of `seq <= S`.
    seq: i64,
    /// Self-reported by the packaging device, display only (same convention as the
    /// oplog's device_id).
    device_id: String,
    /// base64 (STANDARD) — a LibrarySnapshotPayload encrypted wholesale with the group key.
    ciphertext: String,
}

#[derive(Debug, Serialize)]
struct PutSnapshotResponse {
    seq: i64,
    /// Number of oplog rows compacted away in this transaction (for tests and observation).
    pruned_ops: u64,
}

#[derive(Debug, Serialize)]
struct SnapshotResponse {
    seq: i64,
    device_id: String,
    ciphertext: String,
    created_at: String,
}

/// PUT /sync/snapshot: upload a snapshot. The overwrite semantics narrow monotonically by
/// water level — accepted only when seq is not below the stored snapshot (or when none is
/// stored yet), so re-packaging the same seq overwrites idempotently, while a lagging end
/// below the stored water level is rejected with 409: otherwise "the snapshot regresses to
/// the older S2 + the ops in the covered range are already deleted" leaves a data hole
/// (bootstrap starts from the old snapshot, and the S2..S1 history has neither snapshot nor
/// ops).
pub async fn put_snapshot(
    State(state): State<AppState>,
    Extension(vault): Extension<VaultScope>,
    payload: Result<Json<PutSnapshotRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let request = match payload {
        Ok(Json(request)) => request,
        Err(rejection) => {
            return ApiError::rejection(rejection.status(), rejection.body_text()).into_response()
        }
    };
    if request.seq < 0 {
        return ApiError::validation(
            "invalid snapshot",
            vec![ErrorItem::batch("seq", "must be at least 0")],
        )
        .into_response();
    }
    if request.device_id.trim().is_empty() {
        return ApiError::validation(
            "invalid snapshot",
            vec![ErrorItem::batch("device_id", "must not be empty")],
        )
        .into_response();
    }
    let ciphertext = match B64.decode(&request.ciphertext) {
        Ok(bytes) => bytes,
        Err(_) => {
            return ApiError::validation(
                "invalid snapshot",
                vec![ErrorItem::batch("ciphertext", "must be valid base64")],
            )
            .into_response()
        }
    };
    if ciphertext.is_empty() {
        return ApiError::validation(
            "invalid snapshot",
            vec![ErrorItem::batch("ciphertext", "must not be empty")],
        )
        .into_response();
    }
    if ciphertext.len() > MAX_SNAPSHOT_BYTES {
        return ApiError::payload_too_large_with(MAX_SNAPSHOT_BYTES).into_response();
    }

    match SyncRepository::put_snapshot(
        &state.db,
        &vault,
        request.seq,
        request.device_id.trim(),
        &ciphertext,
    )
    .await
    {
        Ok(PutSnapshotOutcome::Stored { pruned_ops }) => (Json(PutSnapshotResponse {
            seq: request.seq,
            pruned_ops,
        }))
        .into_response(),
        Ok(PutSnapshotOutcome::BehindWaterLevel) => {
            ApiError::conflict("snapshot seq is behind the stored snapshot; pull and re-package")
                .into_response()
        }
        Err(error) => ApiError::internal(error).into_response(),
    }
}

/// GET /sync/snapshot: the vault's latest snapshot (the bootstrap starter package);
/// 404 absent if none has been uploaded yet (MT-002: per-vault singleton).
pub async fn get_snapshot(
    State(state): State<AppState>,
    Extension(vault): Extension<VaultScope>,
) -> Response {
    match SyncRepository::get_snapshot_row(&state.db, &vault).await {
        Ok(Some((seq, device_id, ciphertext, created_at))) => (Json(SnapshotResponse {
            seq,
            device_id,
            ciphertext: B64.encode(ciphertext),
            created_at,
        }),)
            .into_response(),
        Ok(None) => ApiError::absent("no snapshot uploaded yet").into_response(),
        Err(error) => ApiError::internal(error).into_response(),
    }
}
