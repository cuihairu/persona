-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0020_admin_surface.sql.
-- ADMIN-001 企业管理面完整收口（DR-4）：Super-Admin 第二轨标记、会话凭据来源、
-- 实例级策略表。严格增量，relay 不执行本迁移。

ALTER TABLE accounts ADD COLUMN IF NOT EXISTS is_super_admin INTEGER NOT NULL DEFAULT 0;

ALTER TABLE account_sessions ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'srp';

CREATE TABLE IF NOT EXISTS admin_policies (
    policy_key TEXT PRIMARY KEY,
    policy_value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
);
