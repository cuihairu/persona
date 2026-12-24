//! Sync engine orchestration (E2EE_SYNC_DESIGN phase 2, batch 4): push/pull
//! cycles, Lamport clock maintenance, and the travel gate.
//!
//! The engine depends only on [`SyncRemote`] (the minimal interface of the
//! remote relay) and [`SyncRepository`]: HTTP details live in
//! [`super::remote`] (cfg remote-auth), and tests use an in-memory
//! implementation ([`memory`], migrated out of this file along with the
//! engine test cases).
//!
//! **Travel gate** (design doc §8): while travel is active,
//! `push_cycle`/`pull_cycle` both stop — pushing the bulk deletions made on
//! enter would flood tombstones onto other devices and wreck their libraries,
//! and pulling could write an evicted identity back into the primary
//! database. `record_local_change` is **ungated** (ordinary local writes
//! queue up as usual during travel and are pushed with a later push cycle;
//! the travel enter's own bulk deletions go through travel.rs and bypass the
//! ordinary write capture point — keep this convention when wiring phase 3).
//!
//! **No coupling to the master password** (§4 key hierarchy): the engine
//! touches only oplog ciphertext and `(lamport, device_id)` along its whole
//! path, never master-password derivation material — changing the master
//! password does not affect sync state (local_lamport/cursor/oplog all live
//! in the database), so the host can rebuild the engine instance and resume.

use chrono::Utc;
use uuid::Uuid;

use crate::storage::sync_repository::SyncRepository;
use crate::sync::oplog::{ItemKind, OpType, SyncOp, SyncPayload};
use crate::{PersonaError, Result};

/// Page size of one pull round (aligned with the server's PULL_DEFAULT_LIMIT).
pub const PULL_PAGE: u32 = 200;

/// Sentinel op_id for the snapshot resume cursor (S2): an op_id is a UUID
/// string (hex alphabet), so lexicographically it is always greater than
/// `"0"`. The cursor `(snapshot seq, "0")` expresses "resume position =
/// snapshot coverage position" exactly through the server's composite
/// `(seq, op_id) >` comparison — rows with seq ≤ S have already been
/// compacted away by the snapshot upload, which is semantically a no-op; the
/// bonus is that the watermark (cursor decoded back to seq) reads the
/// snapshot position directly.
pub const SNAPSHOT_RESUME_OP_ID: &str = "0";

/// The minimal interface of the remote relay. Returned ops are already in
/// [`SyncOp`] form (wire parsing happens inside the implementation; unknown
/// kind → [`ItemKind::Unknown`], entry-level corruption → skip that entry).
#[async_trait::async_trait]
pub trait SyncRemote: Send + Sync {
    /// Push a batch of ops; the server is idempotent by op_id and returns
    /// (accepted, duplicates).
    async fn push_ops(&self, ops: &[SyncOp]) -> Result<(u64, u64)>;
    /// Pull one page of increments: returns (ops, next_cursor). `since`/
    /// next_cursor are server seq cursors, passed through verbatim to
    /// [`SyncRepository::set_last_pull_cursor`].
    async fn pull_ops(
        &self,
        since: Option<&str>,
        limit: u32,
    ) -> Result<(Vec<SyncOp>, Option<String>)>;
    /// The group's current op sequence position (sync-group-mode §2.5.5
    /// "latest group version") — the maximum seq of the server oplog; 0 for
    /// an empty group.
    async fn head_seq(&self) -> Result<i64>;
    /// Upload a library-level snapshot (S2, E2EE_SYNC_DESIGN §5): the whole
    /// group key package ciphertext plus the coverage position seq. The
    /// server upserts a single snapshot and deletes ops with `seq ≤ S` in the
    /// same transaction, returning the number of ops compacted (display
    /// only). Failure must be reported as an error — the covered range may
    /// already be compacted, so silently dropping a snapshot is a real data
    /// hole: a fresh device with an empty library would have no source of
    /// truth to backfill from.
    async fn put_library_snapshot(
        &self,
        seq: i64,
        device_id: &str,
        ciphertext: &[u8],
    ) -> Result<u64>;
    /// Fetch the library-level snapshot: `Ok(None)` = no snapshot available
    /// on the server (a new server has not uploaded one yet, or an old server
    /// lacks the route); both causes converge to the same client behavior —
    /// fall back to full replay. Returns (coverage position seq, group key
    /// ciphertext).
    async fn get_library_snapshot(&self) -> Result<Option<(i64, Vec<u8>)>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PushCycleReport {
    pub pushed: usize,
    pub skipped_travel: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PullCycleReport {
    /// Number of remote ops newly persisted (after dedup).
    pub applied: usize,
    pub skipped_travel: bool,
}

pub struct SyncEngine<R: SyncRemote> {
    repo: SyncRepository,
    remote: R,
    /// This device's id (fixed at registration; local op device_ids and clock
    /// attribution both rely on it).
    device_id: Uuid,
    /// The travel gate (see module docs). Injected at construction; the host
    /// reads WorkspaceSettings.
    travel_active: Box<dyn Fn() -> bool + Send + Sync>,
    pull_page: u32,
}

impl<R: SyncRemote> SyncEngine<R> {
    pub fn new(
        repo: SyncRepository,
        remote: R,
        device_id: Uuid,
        travel_active: Box<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        Self {
            repo,
            remote,
            device_id,
            travel_active,
            pull_page: PULL_PAGE,
        }
    }

    /// Local write capture (called by the service write path): lamport =
    /// local + 1, and the op enters the push queue. **Not travel-gated** (see
    /// module docs).
    pub async fn record_local_change(
        &self,
        item_id: Uuid,
        kind: ItemKind,
        op: OpType,
        payload: Option<SyncPayload>,
    ) -> Result<SyncOp> {
        self.record_local_change_with_deleted_at(item_id, kind, op, payload, None)
            .await
    }

    /// [`Self::record_local_change`] plus the Trash marker (DR-11): a
    /// soft-delete `put` keeps its payload and carries `deleted_at`; active
    /// puts and hard tombstones come through the base method with `None`.
    /// The marker is transport metadata only — the clock attribution and the
    /// (lamport, device_id) ordering below are untouched by it.
    pub async fn record_local_change_with_deleted_at(
        &self,
        item_id: Uuid,
        kind: ItemKind,
        op: OpType,
        payload: Option<SyncPayload>,
        deleted_at: Option<chrono::DateTime<Utc>>,
    ) -> Result<SyncOp> {
        let lamport = self.repo.get_state().await?.local_lamport + 1;
        let sync_op = SyncOp {
            op_id: Uuid::new_v4(),
            item_id,
            kind,
            op,
            lamport,
            device_id: self.device_id,
            timestamp: Some(Utc::now()),
            payload,
            deleted_at,
        };
        // Bump the clock before queueing: a crash in between leaves a
        // "clock advanced but op lost" gap — harmless (lamport only needs a
        // total order, not continuity), while the reverse order could produce
        // a duplicate lamport (two ops with the same device and lamport is a
        // protocol violation).
        self.repo.bump_lamport(lamport).await?;
        self.repo.append_local_op(&sync_op).await?;
        Ok(sync_op)
    }

    /// Drain the local push queue (≤500 ops per batch, one batch per round; any
    /// remainder is pushed in the next round).
    pub async fn push_cycle(&self) -> Result<PushCycleReport> {
        if (self.travel_active)() {
            return Ok(PushCycleReport {
                pushed: 0,
                skipped_travel: true,
            });
        }
        let pending = self.repo.pending_ops(500).await?;
        if pending.is_empty() {
            return Ok(PushCycleReport {
                pushed: 0,
                skipped_travel: false,
            });
        }
        let (_accepted, _duplicates) = self.remote.push_ops(&pending).await?;
        // Mark everything acked: ops the server received are not pushed again;
        // if the server in fact never got them (a lost response misread as
        // success), INSERT OR IGNORE keeps the next round's re-push
        // idempotently safe.
        let ids: Vec<Uuid> = pending.iter().map(|op| op.op_id).collect();
        self.repo.mark_acked(&ids).await?;
        Ok(PushCycleReport {
            pushed: pending.len(),
            skipped_travel: false,
        })
    }

    /// Pull remote increments and land them in the local oplog (the view is
    /// derived from item_view on demand; persisting them does no LWW
    /// materialization). Advances the cursor and the clock (`max` semantics).
    pub async fn pull_cycle(&self) -> Result<PullCycleReport> {
        if (self.travel_active)() {
            return Ok(PullCycleReport {
                applied: 0,
                skipped_travel: true,
            });
        }
        let mut applied = 0usize;
        let mut max_lamport_seen = 0u64;
        loop {
            let since = self.repo.get_state().await?.last_pull_cursor;
            let (ops, next_cursor) = self
                .remote
                .pull_ops(since.as_deref(), self.pull_page)
                .await?;
            if ops.is_empty() {
                break;
            }
            let ids: Vec<Uuid> = ops.iter().map(|op| op.op_id).collect();
            let seen = self.repo.existing_op_ids(&ids).await?;
            for op in ops {
                max_lamport_seen = max_lamport_seen.max(op.lamport);
                if seen.contains(&op.op_id) {
                    continue; // replay/duplicate delivery (second line of defense behind storage-layer idempotency)
                }
                self.repo.record_remote_op(&op).await?;
                applied += 1;
            }
            match next_cursor {
                Some(cursor) => self.repo.set_last_pull_cursor(Some(&cursor)).await?,
                None => break, // last page reached
            }
        }
        if max_lamport_seen > 0 {
            self.repo.bump_lamport(max_lamport_seen).await?;
        }
        // A pull round that ran to completion (even with no new ops) = reconciled
        // with the group; record the last sync time.
        self.repo.mark_synced(Utc::now()).await?;
        Ok(PullCycleReport {
            applied,
            skipped_travel: false,
        })
    }

    /// Library-level snapshot upload primitive (S2, E2EE_SYNC_DESIGN §5): the
    /// caller (service layer, which holds the key layer) packs the whole
    /// library into group key ciphertext via the `pack` callback, while the
    /// engine owns convergence and coverage-position determination — first
    /// drain the local pending push queue (which gets seqs from the server),
    /// then drain remote increments, and upload with the "local synced
    /// watermark" as coverage position S. The push-before-pull cycle order
    /// guarantees that every op with seq ≤ S on the server has already been
    /// reflected into local state (pull pages in (seq, op_id) total order, so
    /// an empty page means the watermark is the head at that moment).
    ///
    /// **Packing must happen after convergence** (2026-11-13 codex deep
    /// review, Critical fix): the earlier signature had the caller call
    /// `snapshot_payload()` before uploading, so remote ops pulled in by the
    /// converging pull were absent from the already-packed ciphertext yet
    /// still inside the watermark, where the server's `seq ≤ S` trimming
    /// pruned them — increments outside the snapshot were deleted forever.
    /// Now the engine converges first, and the watermark and the pack both
    /// read the same consistent post-convergence view (watermark read first,
    /// pack immediately after; this task no longer advances the watermark
    /// after convergence), so the coverage range matches its content; `pack`
    /// must not call the engine's push/pull. On success, record
    /// `last_snapshot_seq` (the trigger threshold baseline).
    /// Returns (coverage position S, number of ops compacted on the server).
    pub async fn upload_library_snapshot<F>(&self, pack: F) -> Result<(i64, u64)>
    where
        F: AsyncFnOnce() -> Result<Vec<u8>>,
    {
        if (self.travel_active)() {
            return Err(PersonaError::InvalidInput(
                "library snapshot upload is blocked while travel mode is active".to_string(),
            )
            .into());
        }
        self.push_cycle().await?;
        self.pull_cycle().await?;
        let seq = self.repo.local_watermark().await?;
        let ciphertext = pack().await?;
        let pruned = self
            .remote
            .put_library_snapshot(seq, &self.device_id.to_string(), &ciphertext)
            .await?;
        self.repo.set_last_snapshot_seq(seq).await?;
        Ok((seq, pruned))
    }

    /// Library-level snapshot install primitive (first step of S2 bootstrap):
    /// fetch the server snapshot → hand the whole package ciphertext to the
    /// callback (the assembly layer holds the keys: unwrap with the group key
    /// and idempotently insert the view-sufficient set into the local oplog
    /// by op_id). Only after the callback succeeds does the pull cursor
    /// advance to the coverage position and record `last_snapshot_seq`, so
    /// later pulls take only increments. A callback failure or a missing
    /// server snapshot never moves the cursor, leaving the full-replay path
    /// as it was (fail-closed: the cursor moving first while install fails
    /// means the covered range is already compacted yet never installed
    /// locally, an unrecoverable data hole).
    ///
    /// While travel is active the whole step is skipped (installing writes
    /// remote data into the oplog and primary database, the same direction
    /// as pull, and must not happen during travel; after leaving travel the
    /// next bootstrap installs as usual, as the cursor was untouched).
    /// Returns `Some(coverage position seq)`; `None` when there is no
    /// snapshot or travel skipped it (both behave the same: they fall back
    /// to the full-replay path, and the cursor decides whether to try again
    /// next time).
    pub async fn install_library_snapshot<F>(&self, install: F) -> Result<Option<i64>>
    where
        F: AsyncFnOnce(i64, Vec<u8>) -> Result<()>,
    {
        if (self.travel_active)() {
            return Ok(None);
        }
        let Some((seq, ciphertext)) = self.remote.get_library_snapshot().await? else {
            return Ok(None);
        };
        install(seq, ciphertext).await?;
        self.repo
            .set_last_pull_cursor(Some(&crate::sync::cursor::encode_cursor(
                seq,
                SNAPSHOT_RESUME_OP_ID,
            )))
            .await?;
        self.repo.set_last_snapshot_seq(seq).await?;
        Ok(Some(seq))
    }

    /// Snapshot upload trigger check (E2EE_SYNC_DESIGN §5 "trigger timing"):
    /// repacking is only worthwhile when `head − last snapshot position >
    /// threshold` (to avoid frequent repacking). Always false during travel
    /// (no upload); a missing snapshot baseline counts as 0. Kept separate
    /// from [`Self::upload_library_snapshot`]: the trigger only means it is
    /// possible — the upload still has to pass the convergence cycle, so the
    /// caller asks after a push ack.
    pub async fn library_snapshot_needed(&self, threshold: i64) -> Result<bool> {
        if (self.travel_active)() {
            return Ok(false);
        }
        let head = self.remote.head_seq().await?;
        let last = self.repo.get_state().await?.last_snapshot_seq;
        Ok(head - last > threshold)
    }

    /// Sync status (sync-group-mode §2.5.5): latest group version, local
    /// synced watermark, lag count, pending push count and last sync time.
    /// Read-only; it touches no cycle state.
    pub async fn sync_status(&self) -> Result<SyncStatusReport> {
        let head_seq = self.remote.head_seq().await?;
        let local_watermark = self.repo.local_watermark().await?;
        let pending_push = self.repo.pending_count().await?;
        let last_sync_at = self.repo.get_state().await?.last_sync_at;
        Ok(SyncStatusReport {
            head_seq,
            local_watermark,
            behind: (head_seq - local_watermark).max(0),
            pending_push,
            last_sync_at,
        })
    }
}

/// Group sync watermark snapshot (the data plane for the settings page
/// status display).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncStatusReport {
    /// Latest group version (maximum server oplog seq; 0 for an empty group).
    pub head_seq: i64,
    /// Local synced watermark (the seq pulled so far; 0 if never pulled).
    pub local_watermark: i64,
    /// How many ops behind the group (head − local, floored at zero).
    pub behind: i64,
    /// Ops produced locally that have not yet been pushed to the group.
    pub pending_push: i64,
    /// Last successful sync cycle; None = never synced.
    pub last_sync_at: Option<chrono::DateTime<Utc>>,
}

#[cfg(test)]
mod memory;
#[cfg(test)]
mod tests;
