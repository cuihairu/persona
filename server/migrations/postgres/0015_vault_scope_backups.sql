-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0015_vault_scope_backups.sql.
-- MT-001 多租户 Vault 作用域化（MULTI_TENANT_ORG_DESIGN DR-1，阶段 1）——
-- backups 表部分（server 专属表面，persona-relay 不建 backups 表，故独立于
-- 0014 单独成迁移，relay 子集只含 0014）。
-- vault_type ∈ {'personal', 'org'}；vault_id = account_id（个人库）或
-- org_id（组织库）。既有行由默认值落为 ('personal', '')——空串 = 升级前
-- 的未归属遗留数据，DR-1 要求未归属数据不得通过多租户接口读取（''
-- 永不匹配真实 account_id / org_id）。单租户原路径不变。
-- 复合索引 (vault_type, vault_id, created_at_ms DESC, id DESC) 直接支撑
-- MT-002 按库倒序分页（与 idx_backups_order 同构的库内游标）。

ALTER TABLE backups ADD COLUMN vault_type TEXT NOT NULL DEFAULT 'personal' CHECK (vault_type IN ('personal', 'org'));
ALTER TABLE backups ADD COLUMN vault_id TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_backups_vault_order ON backups(vault_type, vault_id, created_at_ms DESC, id DESC);
