-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0014_vault_scope.sql.
-- MT-001 多租户 Vault 作用域化（MULTI_TENANT_ORG_DESIGN DR-1，阶段 1）。
-- 为四张同步表（sync_devices / sync_group_keys / sync_oplog / sync_snapshots）
-- 增加 (vault_type, vault_id) 作用域列与复合索引（backups 表见 0015）：
--   vault_type ∈ {'personal', 'org'}；vault_id = account_id（个人库）或
--   org_id（组织库）。
-- 平滑迁移路径：既有行由默认值落为 ('personal', '')——空串 = 升级前
-- 的未归属遗留数据。单租户部署原路径不变（现有查询不按 vault 过滤）；
-- DR-1 要求未归属数据不得通过多租户接口读取，'' 永远不会匹配真实
-- account_id / org_id（UUID），MT-002 的归属门禁天然将其排除。
-- 唯一键收窄（按库限定设备名 / op_id 去重键）与按库快照单行化属于
-- MT-002 代码面改造，随门禁一并落地；本迁移严格增量（仅 ADD COLUMN
-- 与 CREATE INDEX），零数据重写。
-- MySQL 索引列需定长：vault_type VARCHAR(16)、vault_id VARCHAR(255)
-- （与既有键列翻译口径一致）；VARCHAR 默认值无需表达式形式。

ALTER TABLE sync_devices ADD COLUMN vault_type VARCHAR(16) NOT NULL DEFAULT 'personal' CHECK (vault_type IN ('personal', 'org'));
ALTER TABLE sync_devices ADD COLUMN vault_id VARCHAR(255) NOT NULL DEFAULT '';
CREATE INDEX idx_sync_devices_vault ON sync_devices(vault_type, vault_id);

ALTER TABLE sync_group_keys ADD COLUMN vault_type VARCHAR(16) NOT NULL DEFAULT 'personal' CHECK (vault_type IN ('personal', 'org'));
ALTER TABLE sync_group_keys ADD COLUMN vault_id VARCHAR(255) NOT NULL DEFAULT '';
CREATE INDEX idx_sync_group_keys_vault ON sync_group_keys(vault_type, vault_id);

ALTER TABLE sync_oplog ADD COLUMN vault_type VARCHAR(16) NOT NULL DEFAULT 'personal' CHECK (vault_type IN ('personal', 'org'));
ALTER TABLE sync_oplog ADD COLUMN vault_id VARCHAR(255) NOT NULL DEFAULT '';
CREATE INDEX idx_sync_oplog_vault_seq ON sync_oplog(vault_type, vault_id, seq);
CREATE INDEX idx_sync_oplog_vault_item ON sync_oplog(vault_type, vault_id, item_id);

ALTER TABLE sync_snapshots ADD COLUMN vault_type VARCHAR(16) NOT NULL DEFAULT 'personal' CHECK (vault_type IN ('personal', 'org'));
ALTER TABLE sync_snapshots ADD COLUMN vault_id VARCHAR(255) NOT NULL DEFAULT '';
CREATE INDEX idx_sync_snapshots_vault ON sync_snapshots(vault_type, vault_id);
