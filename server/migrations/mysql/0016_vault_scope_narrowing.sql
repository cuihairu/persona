-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0016_vault_scope_narrowing.sql.
-- MT-002 前置：唯一键按库收窄 + 快照/epoch 单行表按库化
-- （MULTI_TENANT_ORG_DESIGN DR-1「按库限定设备唯一键、操作去重键、游标、快照」）。
--   sync_devices:      UNIQUE(device_name) → UNIQUE(vault_type, vault_id, device_name)
--   sync_oplog:        UNIQUE(op_id) → UNIQUE(vault_type, vault_id, op_id)
--   sync_snapshots:    单行 id=1 → 主键 (vault_type, vault_id)（每库一份快照）
--   sync_group_epoch:  单行 id=1 → 主键 (vault_type, vault_id)（每库独立轮换代数）
-- 既有行 = ('personal','')（0014 默认值），原全局唯一性 ⇒ 复合唯一不冲突。
-- sync_group_epoch 不在 0014 的加列范围内，其 vault 列在此一并补齐
-- （既有单行随默认值落入遗留桶），再收窄主键。
-- MySQL 列内 UNIQUE 以列名命名索引；删主键列须先 DROP PRIMARY KEY。

ALTER TABLE sync_devices DROP INDEX device_name;
ALTER TABLE sync_devices ADD UNIQUE INDEX uniq_sync_devices_vault_name
    (vault_type, vault_id, device_name);

ALTER TABLE sync_oplog DROP INDEX op_id;
ALTER TABLE sync_oplog ADD UNIQUE INDEX uniq_sync_oplog_vault_op
    (vault_type, vault_id, op_id);

ALTER TABLE sync_snapshots DROP PRIMARY KEY, DROP COLUMN id;
ALTER TABLE sync_snapshots ADD PRIMARY KEY (vault_type, vault_id);
ALTER TABLE sync_snapshots DROP INDEX idx_sync_snapshots_vault;

ALTER TABLE sync_group_epoch ADD COLUMN vault_type VARCHAR(16) NOT NULL DEFAULT 'personal' CHECK (vault_type IN ('personal', 'org'));
ALTER TABLE sync_group_epoch ADD COLUMN vault_id VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE sync_group_epoch DROP PRIMARY KEY, DROP COLUMN id;
ALTER TABLE sync_group_epoch ADD PRIMARY KEY (vault_type, vault_id);
