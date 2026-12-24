//! In-memory [`SyncRemote`] implementation for engine test cases (migrated
//! out of the former single-file engine.rs along with its helpers; LAY-086).
//! The cursor semantics themselves are pinned by the server integration
//! tests; this double only needs to be isomorphic enough to exercise the
//! engine's paging and dedup paths.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use uuid::Uuid;

use super::SyncRemote;
use crate::storage::sync_repository::SyncRepository;
use crate::sync::engine::SyncEngine;
use crate::sync::oplog::{ItemKind, OpType, SyncOp, SyncPayload};
use crate::{PersonaError, Result};

/// In-memory remote: ops accumulate verbatim; pull ignores the cursor and
/// returns everything (replays are caught by the engine's existing_op_ids
/// dedup — the cursor semantics themselves are pinned by the server
/// integration tests).
pub(super) struct MemorySyncRemote {
    pub(super) state: Mutex<MemState>,
}

pub(super) struct MemState {
    pub(super) ops: Vec<SyncOp>,
    pub(super) fail_push: bool,
    /// Library-level snapshot (S2): (coverage position, ciphertext); None =
    /// not uploaded yet.
    pub(super) snapshot: Option<(i64, Vec<u8>)>,
}

impl MemorySyncRemote {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(MemState {
                ops: Vec::new(),
                fail_push: false,
                snapshot: None,
            }),
        }
    }

    pub(super) fn add(&self, ops: Vec<SyncOp>) {
        self.state.lock().unwrap().ops.extend(ops);
    }
}

#[async_trait::async_trait]
impl SyncRemote for MemorySyncRemote {
    async fn push_ops(&self, ops: &[SyncOp]) -> Result<(u64, u64)> {
        let mut state = self.state.lock().unwrap();
        if state.fail_push {
            return Err(PersonaError::Io("push failed".to_string()).into());
        }
        let existing: HashSet<Uuid> = state.ops.iter().map(|op| op.op_id).collect();
        let mut accepted = 0u64;
        let mut duplicates = 0u64;
        for op in ops {
            if existing.contains(&op.op_id) {
                duplicates += 1;
            } else {
                accepted += 1;
            }
        }
        state.ops.extend(ops.iter().cloned());
        Ok((accepted, duplicates))
    }

    async fn pull_ops(
        &self,
        since: Option<&str>,
        limit: u32,
    ) -> Result<(Vec<SyncOp>, Option<String>)> {
        // Cursor semantics are isomorphic with the server's: the cursor position =
        // number of entries returned, and next points at the start of the
        // following page; reaching the last page returns None (otherwise
        // the engine's loop would never terminate).
        let state = self.state.lock().unwrap();
        let start = match since {
            Some(raw) => crate::sync::cursor::decode_cursor(raw)
                .map(|(seq, _)| seq as usize)
                .unwrap_or(0),
            None => 0,
        };
        let total = state.ops.len();
        let end = start.saturating_add(limit as usize).min(total);
        let page = state.ops[start.min(total)..end].to_vec();
        // Same semantics as the server: a non-empty page always returns the cursor
        // of its last row (null for an empty page, and the client loops
        // on "stop only at an empty page") — so the watermark can always
        // advance to the consumed position.
        let next = (end > start).then(|| {
            crate::sync::cursor::encode_cursor(end as i64, &state.ops[end - 1].op_id.to_string())
        });
        Ok((page, next))
    }

    async fn head_seq(&self) -> Result<i64> {
        // The in-memory remote's "server seq" = cumulative op count (head grows by
        // however many ops are pushed)
        Ok(self.state.lock().unwrap().ops.len() as i64)
    }

    async fn put_library_snapshot(
        &self,
        seq: i64,
        _device_id: &str,
        ciphertext: &[u8],
    ) -> Result<u64> {
        // Single-snapshot upsert; the return value bookkeeps "the number of ops to
        // be compacted". The in-memory remote stays append-only — the seq
        // semantics of real deletion (monotonic rowid, absolute cursors)
        // would fork if simulated with a vec, and the server side is
        // already pinned by integration tests
        // (snapshot_put_get_roundtrip_and_prunes_covered_ops).
        let mut state = self.state.lock().unwrap();
        let pruned = (seq as usize).min(state.ops.len());
        state.snapshot = Some((seq, ciphertext.to_vec()));
        Ok(pruned as u64)
    }

    async fn get_library_snapshot(&self) -> Result<Option<(i64, Vec<u8>)>> {
        Ok(self.state.lock().unwrap().snapshot.clone())
    }
}

/// The engine holds an Arc-shared in-memory remote (orphan rule allows: local
/// trait for Arc<T>).
#[async_trait::async_trait]
impl<T: SyncRemote + ?Sized> SyncRemote for Arc<T> {
    async fn push_ops(&self, ops: &[SyncOp]) -> Result<(u64, u64)> {
        self.as_ref().push_ops(ops).await
    }

    async fn pull_ops(
        &self,
        since: Option<&str>,
        limit: u32,
    ) -> Result<(Vec<SyncOp>, Option<String>)> {
        self.as_ref().pull_ops(since, limit).await
    }

    async fn head_seq(&self) -> Result<i64> {
        self.as_ref().head_seq().await
    }

    async fn put_library_snapshot(
        &self,
        seq: i64,
        device_id: &str,
        ciphertext: &[u8],
    ) -> Result<u64> {
        self.as_ref()
            .put_library_snapshot(seq, device_id, ciphertext)
            .await
    }

    async fn get_library_snapshot(&self) -> Result<Option<(i64, Vec<u8>)>> {
        self.as_ref().get_library_snapshot().await
    }
}

pub(super) async fn fixture(
    travel: bool,
) -> (SyncEngine<Arc<MemorySyncRemote>>, Arc<MemorySyncRemote>) {
    let db = crate::storage::Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let remote = Arc::new(MemorySyncRemote::new());
    let engine = SyncEngine::new(
        SyncRepository::new(db),
        remote.clone(),
        Uuid::new_v4(),
        Box::new(move || travel),
    );
    (engine, remote)
}

pub(super) fn put_payload(tag: u8) -> Option<SyncPayload> {
    Some(SyncPayload {
        ciphertext: vec![tag; 8],
        wrapped_item_key: vec![tag; 32],
    })
}

pub(super) fn remote_put(lamport: u64, tag: u8, kind: ItemKind) -> SyncOp {
    SyncOp {
        op_id: Uuid::new_v4(),
        item_id: Uuid::new_v4(),
        kind,
        op: OpType::Put,
        lamport,
        device_id: Uuid::new_v4(),
        timestamp: None,
        payload: put_payload(tag),
        deleted_at: None,
    }
}
