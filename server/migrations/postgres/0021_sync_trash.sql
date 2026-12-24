-- ORG-004 / DR-11 同步回收站软删语义（PostgreSQL）。见 sqlite/0021_sync_trash.sql 注释。
-- 严格增量 ADD COLUMN（可空无默认值）+ CREATE INDEX，零数据重写。

ALTER TABLE sync_oplog ADD COLUMN deleted_at TEXT;
ALTER TABLE sync_oplog ADD COLUMN collection_id TEXT;
CREATE INDEX idx_sync_oplog_trash ON sync_oplog(vault_type, vault_id, deleted_at);
