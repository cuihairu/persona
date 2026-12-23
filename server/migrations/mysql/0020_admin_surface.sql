-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0020_admin_surface.sql.
-- ADMIN-001 企业管理面完整收口（DR-4）：Super-Admin 第二轨标记、会话凭据来源、
-- 实例级策略表。严格增量，relay 不执行本迁移。

ALTER TABLE accounts ADD COLUMN is_super_admin INT NOT NULL DEFAULT 0;

ALTER TABLE account_sessions ADD COLUMN auth_method VARCHAR(16) NOT NULL DEFAULT 'srp';

CREATE TABLE IF NOT EXISTS admin_policies (
    policy_key VARCHAR(64) PRIMARY KEY,
    policy_value TEXT NOT NULL,
    updated_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z'))
);
