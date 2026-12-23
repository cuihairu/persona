-- Engine: SQLite. ADMIN-001 企业管理面完整收口（MULTI_TENANT_ORG_DESIGN DR-4）。
-- 严格增量：为 Super-Admin 第二轨（OIDC/Passkey 会话）与高危 step-up 重认证提供
-- 标记与凭据来源列，并新增实例级策略表（注册策略等）。不入 RELAY_MIGRATION_VERSIONS。

-- Super-Admin 授予标记（环境变量 PERSONA_ADMIN_ACCOUNTS 之外的库内授予轨）
ALTER TABLE accounts ADD COLUMN is_super_admin INTEGER NOT NULL DEFAULT 0;

-- 会话签发凭据来源：srp（密码 SRP）/ passkey（通行密钥断言）——
-- 管理面高危 step-up 要求 auth_method = 'passkey' 且在新鲜窗口内签发。
ALTER TABLE account_sessions ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'srp';

-- 实例级管理策略（白名单键见 server/src/api/admin/governance.rs；缺失行取代码默认值）
CREATE TABLE IF NOT EXISTS admin_policies (
    policy_key TEXT PRIMARY KEY,
    policy_value TEXT NOT NULL,                    -- JSON 编码的策略值
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
