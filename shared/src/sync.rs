//! JSON exchanged by the sync HTTP client's push and pull operations.

use serde::{Deserialize, Serialize};

/// Operation fields are strings so the server can report malformed entries by batch index.
#[derive(Debug, Deserialize, Serialize)]
pub struct WireOp {
    pub op_id: String,
    pub item_id: String,
    pub kind: String,
    /// `put` or `delete`; a delete has no payload.
    pub op: String,
    pub lamport: u64,
    pub device_id: String,
    /// Client-reported RFC 3339 value, used for display only.
    pub timestamp: Option<String>,
    pub payload: Option<WirePayload>,
    /// DR-11 / ORG-004 soft-delete marker (RFC 3339): set only on `put` ops that move an
    /// item into Trash while retaining `payload` (ciphertext + wrapped item key) so it can
    /// be restored. `None` on active puts and on hard `delete` tombstones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
    /// Organization collection binding (UUID string) for collection-level RBAC on Trash
    /// operations (`manage` permission). Non-secret routing metadata, never item content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_id: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct WirePayload {
    /// Standard Base64 with padding.
    pub ciphertext: String,
    pub wrapped_item_key: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PushRequest {
    pub ops: Vec<WireOp>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PushResponse {
    pub accepted: u64,
    pub duplicates: u64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PullResponse {
    pub ops: Vec<WireOp>,
    pub next_cursor: Option<String>,
}

/// High-water mark returned by `GET /sync/status`.
#[derive(Debug, Deserialize, Serialize)]
pub struct StatusResponse {
    pub head_seq: i64,
}
