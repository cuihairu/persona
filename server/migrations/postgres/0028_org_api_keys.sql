-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0028_org_api_keys.sql.
-- MT-RT-001f (DR-11) 组织机器 API 密钥：见 sqlite 同名文件的注释。凭据不变：
-- client_secret 仅以 Argon2id PHC 落库，明文仅在建钥/轮换响应中返回一次；
-- 本表只承载组织管理元数据面的机器凭据，不含任何 vault 内容或密钥材料。

CREATE TABLE IF NOT EXISTS org_api_keys (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,                           -- 运维可读名称（如 "ci-bot"）
    client_id TEXT NOT NULL UNIQUE,               -- 公开身份标识（非秘密）
    secret_hash TEXT NOT NULL,                    -- client_secret 的 Argon2id PHC
    scopes TEXT NOT NULL,                         -- 逗号分隔允许列表
    created_by TEXT NOT NULL,                     -- 建钥的 owner/admin account_id
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    last_used_at TEXT,                            -- 最近一次成功机器调用
    revoked_at TEXT,                              -- 撤销时刻；非 NULL = 立即失效
    expires_at TEXT,                              -- 可选到期时刻（RFC3339）
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_org_api_keys_org ON org_api_keys(org_id);
