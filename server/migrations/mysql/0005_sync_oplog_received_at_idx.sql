-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0005_sync_oplog_received_at_idx.sql.
-- server 侧保留策略（E2EE_SYNC_DESIGN §11 开放问题 3 收口）：
-- sync_oplog 按 received_at 滚动清理需要时间索引（表无此列索引时
-- DELETE 退化为全表扫描）。events 侧 idx_audit_events_received_at
-- 已在 0001 就位。
-- MySQL 无 CREATE INDEX IF NOT EXISTS；迁移只执行一次（sqlx 台账保证）。

CREATE INDEX idx_sync_oplog_received_at
    ON sync_oplog(received_at);
