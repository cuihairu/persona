-- MT-RT-001f (DR-11) 组织机器 API 密钥：面向外部自动化的 org 级 client_id +
-- client_secret 凭据，用于管理成员、分组与集合（管理元数据面，绝不触达 vault
-- 内容、密钥信封或 org_key）。
--
-- 零知识 / 凭据卫生：
-- - client_secret 仅以 Argon2id PHC（secret_hash）落库；明文仅在建钥/轮换响应
--   中返回一次，服务端任何地方（响应、日志、审计 payload）都不保留明文。
-- - scopes 为建钥时冻结的允许列表（如 members.read,collections.write），
--   机器调用按端点所需 scope 逐项校验（缺 scope = 403，身份类失败一律 401）。
-- - revoked_at / expires_at 任一生效即拒用；last_used_at 记录最近一次成功调用。
--
-- 本迁移严格增量（仅 CREATE TABLE / CREATE INDEX），不动既有表。
-- relay 不建本表（纯密文中继），故不入 RELAY_MIGRATION_VERSIONS。

CREATE TABLE IF NOT EXISTS org_api_keys (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,                           -- 运维可读名称（如 "ci-bot"）
    client_id TEXT NOT NULL UNIQUE,               -- 公开身份标识（非秘密）
    secret_hash TEXT NOT NULL,                    -- client_secret 的 Argon2id PHC
    scopes TEXT NOT NULL,                         -- 逗号分隔允许列表
    created_by TEXT NOT NULL,                     -- 建钥的 owner/admin account_id
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_used_at TEXT,                            -- 最近一次成功机器调用
    revoked_at TEXT,                              -- 撤销时刻；非 NULL = 立即失效
    expires_at TEXT,                              -- 可选到期时刻（RFC3339）
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_org_api_keys_org ON org_api_keys(org_id);
