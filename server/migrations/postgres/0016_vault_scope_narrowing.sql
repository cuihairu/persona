-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0016_vault_scope_narrowing.sql.
-- MT-002 前置：唯一键按库收窄 + 快照/epoch 单行表按库化
-- （MULTI_TENANT_ORG_DESIGN DR-1「按库限定设备唯一键、操作去重键、游标、快照」）。
--   sync_devices:      UNIQUE(device_name) → UNIQUE(vault_type, vault_id, device_name)
--   sync_oplog:        UNIQUE(op_id) → UNIQUE(vault_type, vault_id, op_id)
--   sync_snapshots:    单行 id=1 → 主键 (vault_type, vault_id)（每库一份快照）
--   sync_group_epoch:  单行 id=1 → 主键 (vault_type, vault_id)（每库独立轮换代数）
-- 既有行 = ('personal','')（0014 默认值），原全局唯一性 ⇒ 复合唯一不冲突。
-- sync_group_epoch 不在 0014 的加列范围内，其 vault 列在此一并补齐
-- （既有单行随默认值落入遗留桶），再收窄主键。
-- DROP COLUMN id 会连带删除其上的 PRIMARY KEY 与 CHECK(id = 1)。

ALTER TABLE sync_devices DROP CONSTRAINT sync_devices_device_name_key;
ALTER TABLE sync_devices ADD CONSTRAINT sync_devices_vault_name_unique
    UNIQUE (vault_type, vault_id, device_name);

ALTER TABLE sync_oplog DROP CONSTRAINT sync_oplog_op_id_key;
ALTER TABLE sync_oplog ADD CONSTRAINT sync_oplog_vault_op_unique
    UNIQUE (vault_type, vault_id, op_id);

ALTER TABLE sync_snapshots DROP COLUMN id;
ALTER TABLE sync_snapshots ADD PRIMARY KEY (vault_type, vault_id);
DROP INDEX IF EXISTS idx_sync_snapshots_vault;

ALTER TABLE sync_group_epoch ADD COLUMN vault_type TEXT NOT NULL DEFAULT 'personal' CHECK (vault_type IN ('personal', 'org'));
ALTER TABLE sync_group_epoch ADD COLUMN vault_id TEXT NOT NULL DEFAULT '';
ALTER TABLE sync_group_epoch DROP COLUMN id;
ALTER TABLE sync_group_epoch ADD PRIMARY KEY (vault_type, vault_id);
