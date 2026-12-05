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
