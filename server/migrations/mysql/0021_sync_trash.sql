-- ORG-004 / DR-11 同步回收站软删语义（MySQL 8）。见 sqlite/0021_sync_trash.sql 注释。
-- 严格增量 ADD COLUMN（可空无默认值）+ CREATE INDEX，零数据重写。
-- deleted_at / collection_id 用定长 VARCHAR(64)（RFC3339 毫秒时间戳与 UUID 均 ≤64 字节），
-- 复合索引长度 (16 + 255 + 64) * 4 = 1340 字节 < InnoDB 3072 字节上限。

ALTER TABLE sync_oplog ADD COLUMN deleted_at VARCHAR(64) NULL;
ALTER TABLE sync_oplog ADD COLUMN collection_id VARCHAR(64) NULL;
CREATE INDEX idx_sync_oplog_trash ON sync_oplog(vault_type, vault_id, deleted_at);
