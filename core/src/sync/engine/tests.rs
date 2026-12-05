//! Engine test cases (migrated out of the former single-file engine.rs
//! unchanged; LAY-086). The in-memory transport and fixtures live in
//! [`super::memory`].

use super::memory::{fixture, put_payload, remote_put};
use super::*;
use crate::PersonaError;

#[tokio::test]
async fn record_local_change_increments_clock_and_enqueues() {
    let (engine, _remote) = fixture(false).await;
    let device = engine.device_id;
    let item = Uuid::new_v4();

    let first = engine
        .record_local_change(item, ItemKind::Credential, OpType::Put, put_payload(1))
        .await
        .unwrap();
    let second = engine
        .record_local_change(item, ItemKind::Credential, OpType::Put, put_payload(2))
        .await
        .unwrap();

    assert_eq!((first.lamport, second.lamport), (1, 2));
    assert_eq!(first.device_id, device);
    let pending = engine.repo.pending_ops(100).await.unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(engine.repo.get_state().await.unwrap().local_lamport, 2);
}

#[tokio::test]
async fn push_cycle_drains_queue_and_marks_acked() {
    let (engine, remote) = fixture(false).await;
    let item = Uuid::new_v4();
    for tag in 1..=3u8 {
        engine
            .record_local_change(item, ItemKind::Credential, OpType::Put, put_payload(tag))
            .await
            .unwrap();
    }
    let report = engine.push_cycle().await.unwrap();
    assert_eq!(report.pushed, 3);
    assert!(!report.skipped_travel);
    assert!(engine.repo.pending_ops(100).await.unwrap().is_empty());
    assert_eq!(remote.state.lock().unwrap().ops.len(), 3);

    // Push again: empty queue is a no-op
    let again = engine.push_cycle().await.unwrap();
    assert_eq!(again.pushed, 0);
}

#[tokio::test]
async fn push_failure_keeps_queue_for_retry() {
    let (engine, remote) = fixture(false).await;
    let item = Uuid::new_v4();
    engine
        .record_local_change(item, ItemKind::Credential, OpType::Put, put_payload(1))
        .await
        .unwrap();

    remote.state.lock().unwrap().fail_push = true;
    assert!(engine.push_cycle().await.is_err());
    assert_eq!(engine.repo.pending_ops(100).await.unwrap().len(), 1);

    remote.state.lock().unwrap().fail_push = false;
    assert_eq!(engine.push_cycle().await.unwrap().pushed, 1);
    assert!(engine.repo.pending_ops(100).await.unwrap().is_empty());
}

#[tokio::test]
async fn travel_gate_stops_push_and_pull_both() {
    let (engine, remote) = fixture(true).await;
    let item = Uuid::new_v4();
    engine
        .record_local_change(item, ItemKind::Credential, OpType::Put, put_payload(1))
        .await
        .unwrap();

    let push = engine.push_cycle().await.unwrap();
    assert!(push.skipped_travel);
    assert_eq!(push.pushed, 0);
    assert_eq!(engine.repo.pending_ops(100).await.unwrap().len(), 1); // queue kept intact

    remote.add(vec![remote_put(9, 1, ItemKind::Credential)]);
    let pull = engine.pull_cycle().await.unwrap();
    assert!(pull.skipped_travel);
    assert_eq!(pull.applied, 0);
    assert_eq!(engine.repo.get_state().await.unwrap().local_lamport, 1); // clock not advanced by the remote
}

#[tokio::test]
async fn pull_lands_remote_ops_and_advances_clock() {
    let (engine, remote) = fixture(false).await;
    remote.add(vec![
        remote_put(5, 1, ItemKind::Credential),
        remote_put(7, 2, ItemKind::Identity),
    ]);

    let report = engine.pull_cycle().await.unwrap();
    assert_eq!(report.applied, 2);
    assert_eq!(engine.repo.get_state().await.unwrap().local_lamport, 7);

    // Replay the same remote: full dedup
    let replay = engine.pull_cycle().await.unwrap();
    assert_eq!(replay.applied, 0);
}

#[tokio::test]
async fn pull_unknown_kind_still_lands_and_counts_for_clock() {
    let (engine, remote) = fixture(false).await;
    remote.add(vec![remote_put(4, 1, ItemKind::Unknown)]);

    let report = engine.pull_cycle().await.unwrap();
    assert_eq!(report.applied, 1);
    assert_eq!(engine.repo.get_state().await.unwrap().local_lamport, 4);
}

#[tokio::test]
async fn local_write_after_pull_continues_from_max() {
    let (engine, remote) = fixture(false).await;
    remote.add(vec![remote_put(7, 1, ItemKind::Credential)]);
    engine.pull_cycle().await.unwrap();

    // After pulling remote lamport 7, the next local write must continue at 8
    // (clock = max)
    let op = engine
        .record_local_change(
            Uuid::new_v4(),
            ItemKind::Credential,
            OpType::Put,
            put_payload(1),
        )
        .await
        .unwrap();
    assert_eq!(op.lamport, 8);
}

// ---- sync_status (sync-group-mode §2.5.5 status display) ----

#[tokio::test]
async fn sync_status_tracks_head_watermark_pending_and_last_sync() {
    let (engine, remote) = fixture(false).await;

    // Initial: group head=0, local watermark 0, never synced
    let s = engine.sync_status().await.unwrap();
    assert_eq!(
        (s.head_seq, s.local_watermark, s.behind, s.pending_push),
        (0, 0, 0, 0)
    );
    assert_eq!(s.last_sync_at, None);

    // 5 ops appear in the group + 2 offline local writes: behind 5, pending 2
    remote.add(
        (1..=5)
            .map(|i| remote_put(i, 1, ItemKind::Credential))
            .collect(),
    );
    for _ in 0..2 {
        engine
            .record_local_change(
                Uuid::new_v4(),
                ItemKind::Credential,
                OpType::Put,
                put_payload(1),
            )
            .await
            .unwrap();
    }
    let before = engine.sync_status().await.unwrap();
    assert_eq!(
        (
            before.head_seq,
            before.local_watermark,
            before.behind,
            before.pending_push,
            before.last_sync_at.is_none()
        ),
        (5, 0, 5, 2, true)
    );

    // Pull done: watermark at 5, lag cleared, sync time recorded; pending push
    // is unaffected by pull
    engine.pull_cycle().await.unwrap();
    let after = engine.sync_status().await.unwrap();
    assert_eq!(after.local_watermark, 5);
    assert_eq!(after.behind, 0);
    assert_eq!(after.pending_push, 2);
    assert!(after.last_sync_at.is_some());

    // Push done: pending cleared; head is 5 before the 2 unpushed ops are
    // counted, and becomes 7 on the remote after they land
    engine.push_cycle().await.unwrap();
    let final_status = engine.sync_status().await.unwrap();
    assert_eq!(final_status.head_seq, 7, "推上的 2 条计入组流水位");
    assert_eq!(final_status.pending_push, 0);
    assert_eq!(final_status.behind, 2, "远端又被自己推进(自推自) → 还差拉");
}

#[tokio::test]
async fn pull_again_never_loops_and_watermark_reaches_head() {
    // Large batch pulled across pages: the watermark must advance all the way to
    // head (position-based resumption)
    let (engine, remote) = fixture(false).await;
    remote.add(
        (1..=450)
            .map(|i| remote_put(i, 1, ItemKind::Credential))
            .collect(),
    );
    let report = engine.pull_cycle().await.unwrap();
    assert_eq!(report.applied, 450);
    let s = engine.sync_status().await.unwrap();
    assert_eq!((s.local_watermark, s.behind), (450, 0));
    // Once the cursor has advanced to the end, the next pull round is a single
    // empty-page round trip
    let again = engine.pull_cycle().await.unwrap();
    assert_eq!(again.applied, 0);
}

// ---- library-level snapshot primitives (S2, E2EE_SYNC_DESIGN §5) ----

#[tokio::test]
async fn upload_snapshot_converges_then_stamps_watermark() {
    // Coverage position semantics: drain the local queue first, then pull remote
    // increments; the watermark = the position the server has consumed
    let (engine, remote) = fixture(false).await;
    remote.add(vec![
        remote_put(1, 1, ItemKind::Credential),
        remote_put(2, 2, ItemKind::Identity),
        remote_put(3, 3, ItemKind::Passkey),
    ]);
    let item = Uuid::new_v4();
    for tag in 1..=2u8 {
        engine
            .record_local_change(item, ItemKind::Credential, OpType::Put, put_payload(tag))
            .await
            .unwrap();
    }

    let (seq, pruned) = engine
        .upload_library_snapshot(|| async { Ok(vec![7u8; 5]) })
        .await
        .unwrap();
    assert_eq!(seq, 5, "远端 3 条 + 本机推上的 2 条 = 水位 5");
    assert_eq!(pruned, 5, "服务器压缩了覆盖区间内的全部 ops");
    assert_eq!(
        remote.state.lock().unwrap().snapshot,
        Some((5, vec![7u8; 5])),
        "单快照 upsert，密文与覆盖位点原样入库"
    );
    assert_eq!(
        remote.state.lock().unwrap().ops.len(),
        5,
        "内存远端 append-only（真删除由 server 集成测试锁定），只记账"
    );
    assert_eq!(
        engine.repo.get_state().await.unwrap().last_snapshot_seq,
        5,
        "上传成功记触发阈值基线"
    );

    // Continue pulling increments after the snapshot: the cursor's absolute
    // position (absolute seq) is unaffected by compaction
    remote.add(vec![remote_put(4, 4, ItemKind::Credential)]);
    let pull = engine.pull_cycle().await.unwrap();
    assert_eq!(pull.applied, 1, "只拉到快照点之后的增量");
    assert_eq!(engine.repo.local_watermark().await.unwrap(), 6);
}

#[tokio::test]
async fn upload_snapshot_blocked_during_travel() {
    let (engine, remote) = fixture(true).await;
    let err = engine
        .upload_library_snapshot(|| async { Ok(vec![1u8; 4]) })
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("travel"), "{err}");
    assert!(remote.state.lock().unwrap().snapshot.is_none());
}

#[tokio::test]
async fn install_snapshot_advances_cursor_and_pulls_only_increment() {
    let (engine, remote) = fixture(false).await;
    remote.add(vec![
        remote_put(1, 1, ItemKind::Credential),
        remote_put(2, 2, ItemKind::Identity),
        remote_put(3, 3, ItemKind::Credential),
    ]);
    remote.state.lock().unwrap().snapshot = Some((3, vec![9u8; 4]));

    let mut installed = None;
    let seq = engine
        .install_library_snapshot(async |s, bytes| {
            installed = Some((s, bytes));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(seq, Some(3));
    assert_eq!(installed, Some((3, vec![9u8; 4])));
    assert_eq!(
        engine.repo.local_watermark().await.unwrap(),
        3,
        "游标直读快照位点"
    );
    assert_eq!(
        engine.repo.get_state().await.unwrap().last_snapshot_seq,
        3,
        "装包成功记触发阈值基线"
    );

    // Increments after the snapshot point are pulled as usual — starting from
    // the sentinel cursor (3, "0")
    remote.add(vec![remote_put(4, 4, ItemKind::Credential)]);
    let pull = engine.pull_cycle().await.unwrap();
    assert_eq!(pull.applied, 1, "只拉 seq > 3 的增量，不重放已装快照");
    assert_eq!(engine.repo.local_watermark().await.unwrap(), 4);
}

#[tokio::test]
async fn install_without_snapshot_keeps_full_replay_path() {
    let (engine, remote) = fixture(false).await;
    remote.add(vec![remote_put(1, 1, ItemKind::Credential)]);

    let seq = engine
        .install_library_snapshot(async |_, _| panic!("无快照不得调用装包回调"))
        .await
        .unwrap();
    assert_eq!(seq, None);
    assert_eq!(engine.repo.local_watermark().await.unwrap(), 0);

    // Full-replay path still works as before
    let pull = engine.pull_cycle().await.unwrap();
    assert_eq!(pull.applied, 1);
}

#[tokio::test]
async fn install_callback_failure_leaves_cursor_untouched() {
    // Main fail-closed scenario: an install failure leaves the cursor untouched —
    // although the covered range has already been compacted on the server,
    // the device still replays the remaining ops from zero (the shrunken
    // subset converges too), with no half-installed state left behind
    let (engine, remote) = fixture(false).await;
    remote.add(vec![
        remote_put(1, 1, ItemKind::Credential),
        remote_put(2, 2, ItemKind::Credential),
    ]);
    remote.state.lock().unwrap().snapshot = Some((2, vec![5u8; 4]));

    let err = engine
        .install_library_snapshot(async |_, _| {
            Err(PersonaError::CryptographicError("wrong group key".to_string()).into())
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("wrong group key"), "{err}");
    assert_eq!(engine.repo.local_watermark().await.unwrap(), 0, "游标未动");

    let pull = engine.pull_cycle().await.unwrap();
    assert_eq!(pull.applied, 2, "剩余 ops 仍可全量重放");
}

#[tokio::test]
async fn install_snapshot_skipped_during_travel() {
    // Install is skipped outright during travel (it writes remote data into the
    // oplog, the same gate as pull): the callback must not be called and
    // neither the cursor nor the watermark baseline may move — after
    // leaving travel, the next bootstrap will try again
    let (engine, remote) = fixture(true).await;
    remote.state.lock().unwrap().snapshot = Some((3, vec![1u8; 2]));
    let seq = engine
        .install_library_snapshot(async |_, _| panic!("travel 期间不得装包"))
        .await
        .unwrap();
    assert_eq!(seq, None);
    assert_eq!(engine.repo.local_watermark().await.unwrap(), 0);
    assert_eq!(engine.repo.get_state().await.unwrap().last_snapshot_seq, 0);
}

#[tokio::test]
async fn library_snapshot_needed_tracks_threshold_and_travel() {
    let (engine, remote) = fixture(false).await;
    remote.add(
        (1..=5)
            .map(|i| remote_put(i, 1, ItemKind::Credential))
            .collect(),
    );

    // Never snapshotted (baseline 0): head 5 exceeds threshold 3 and triggers;
    // strictly greater — threshold 5 does not trigger
    assert!(engine.library_snapshot_needed(3).await.unwrap());
    assert!(!engine.library_snapshot_needed(5).await.unwrap());

    // After upload the baseline = watermark 5: head 5 − 5 = 0, so no threshold
    // triggers anymore
    engine
        .upload_library_snapshot(|| async { Ok(vec![1u8; 3]) })
        .await
        .unwrap();
    assert!(!engine.library_snapshot_needed(0).await.unwrap());

    // The group keeps advancing: head 8 − baseline 5 = 3 → exceeds 2 and
    // triggers, equal to 3 does not trigger
    remote.add(
        (6..=8)
            .map(|i| remote_put(i, 1, ItemKind::Credential))
            .collect(),
    );
    assert!(engine.library_snapshot_needed(2).await.unwrap());
    assert!(!engine.library_snapshot_needed(3).await.unwrap());

    // Travel active: never triggers (no upload)
    let (travel_engine, travel_remote) = fixture(true).await;
    travel_remote.add(vec![remote_put(1, 1, ItemKind::Credential)]);
    assert!(!travel_engine.library_snapshot_needed(0).await.unwrap());
}
