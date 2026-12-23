-- MT-002 前置：唯一键按库收窄 + 快照/epoch 单行表按库化
-- （MULTI_TENANT_ORG_DESIGN DR-1「按库限定设备唯一键、操作去重键、游标、快照」）。
--   sync_devices:      UNIQUE(device_name) → UNIQUE(vault_type, vault_id, device_name)
--   sync_oplog:        UNIQUE(op_id) → UNIQUE(vault_type, vault_id, op_id)
--   sync_snapshots:    单行 id=1 → 主键 (vault_type, vault_id)（每库一份快照）
--   sync_group_epoch:  单行 id=1 → 主键 (vault_type, vault_id)（每库独立轮换代数）
-- SQLite 无 DROP CONSTRAINT，整表重建；既有数据原样搬运（0014 已保证
-- vault 列存在且既有行 = ('personal','')，原全局唯一性 ⇒ 复合唯一不冲突）。
-- 0014 的 idx_sync_snapshots_vault 随表删除且不再重建（新主键即覆盖该前缀）。

CREATE TABLE sync_devices_new (
    id TEXT PRIMARY KEY,
    device_name TEXT NOT NULL,
    public_key BLOB NOT NULL,          -- X25519 公钥（32B，DR-1）
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    remark TEXT NOT NULL DEFAULT '',
    vault_type TEXT NOT NULL DEFAULT 'personal' CHECK (vault_type IN ('personal', 'org')),
    vault_id TEXT NOT NULL DEFAULT '',
    UNIQUE (vault_type, vault_id, device_name)
);
INSERT INTO sync_devices_new (id, device_name, public_key, created_at, remark, vault_type, vault_id)
    SELECT id, device_name, public_key, created_at, remark, vault_type, vault_id FROM sync_devices;
DROP TABLE sync_devices;
ALTER TABLE sync_devices_new RENAME TO sync_devices;
CREATE INDEX idx_sync_devices_vault ON sync_devices(vault_type, vault_id);

CREATE TABLE sync_oplog_new (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    op_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    op TEXT NOT NULL CHECK (op IN ('put', 'delete')),
    lamport INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    timestamp TEXT,                    -- 客户端自报，仅展示，不参与任何排序
    ciphertext BLOB,                   -- put 必有；delete（tombstone）为 NULL
    wrapped_item_key BLOB,             -- 同上
    received_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    vault_type TEXT NOT NULL DEFAULT 'personal' CHECK (vault_type IN ('personal', 'org')),
    vault_id TEXT NOT NULL DEFAULT '',
    UNIQUE (vault_type, vault_id, op_id)
);
INSERT INTO sync_oplog_new (seq, op_id, item_id, kind, op, lamport, device_id, timestamp, ciphertext, wrapped_item_key, received_at, vault_type, vault_id)
    SELECT seq, op_id, item_id, kind, op, lamport, device_id, timestamp, ciphertext, wrapped_item_key, received_at, vault_type, vault_id FROM sync_oplog;
DROP TABLE sync_oplog;
ALTER TABLE sync_oplog_new RENAME TO sync_oplog;
CREATE INDEX idx_sync_oplog_seq ON sync_oplog(seq);
CREATE INDEX idx_sync_oplog_item ON sync_oplog(item_id);
CREATE INDEX idx_sync_oplog_received_at ON sync_oplog(received_at);
CREATE INDEX idx_sync_oplog_vault_seq ON sync_oplog(vault_type, vault_id, seq);
CREATE INDEX idx_sync_oplog_vault_item ON sync_oplog(vault_type, vault_id, item_id);

CREATE TABLE sync_snapshots_new (
    vault_type TEXT NOT NULL DEFAULT 'personal' CHECK (vault_type IN ('personal', 'org')),
    vault_id TEXT NOT NULL DEFAULT '',
    seq INTEGER NOT NULL CHECK (seq >= 0),
    device_id TEXT NOT NULL,           -- 打包设备自报，仅展示（与 oplog 同口径）
    ciphertext BLOB NOT NULL,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (vault_type, vault_id)
);
INSERT INTO sync_snapshots_new (vault_type, vault_id, seq, device_id, ciphertext, size, created_at)
    SELECT vault_type, vault_id, seq, device_id, ciphertext, size, created_at FROM sync_snapshots;
DROP TABLE sync_snapshots;
ALTER TABLE sync_snapshots_new RENAME TO sync_snapshots;

CREATE TABLE sync_group_epoch_new (
    vault_type TEXT NOT NULL DEFAULT 'personal' CHECK (vault_type IN ('personal', 'org')),
    vault_id TEXT NOT NULL DEFAULT '',
    epoch INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (vault_type, vault_id)
);
-- sync_group_epoch 无 vault 列（0014 未覆盖该表），既有单行直接落入遗留桶。
INSERT INTO sync_group_epoch_new (vault_type, vault_id, epoch)
    SELECT 'personal', '', epoch FROM sync_group_epoch;
DROP TABLE sync_group_epoch;
ALTER TABLE sync_group_epoch_new RENAME TO sync_group_epoch;
