-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0029_org_scim_tokens.sql.
-- MT-IAM-001a (DR-11/DR-2) SCIM 2.0 目录同步令牌 + IdP 外部标识：见 sqlite
-- 同名文件的注释。凭据不变：token_hash 只存 SHA-256（base64url），明文仅在
-- 建钥/轮换响应中返回一次；令牌只授予 SCIM provisioning 面，不含任何 vault
-- 内容或密钥材料。

CREATE TABLE IF NOT EXISTS org_scim_tokens (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4
    org_id TEXT NOT NULL,                         -- 令牌专属组织（解析即限定）
    name TEXT NOT NULL,                           -- 运维可读名称（如 "entra-provisioning"）
    token_hash TEXT NOT NULL UNIQUE,              -- SHA-256(token) 的 base64url
    created_by TEXT NOT NULL,                     -- 建钥的 owner/admin account_id
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    last_used_at TEXT,                            -- 最近一次成功 SCIM 调用
    revoked_at TEXT,                              -- 撤销时刻；非 NULL = 立即失效
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_org_scim_tokens_org ON org_scim_tokens(org_id);

-- IdP 外部标识（externalId）：仅 SCIM provisioning 时写入，可空。
ALTER TABLE org_members ADD COLUMN external_id TEXT;
CREATE INDEX IF NOT EXISTS idx_org_members_external ON org_members(org_id, external_id);

-- 影子账号认领标记（见 sqlite 同名文件注释）。
ALTER TABLE accounts ADD COLUMN claimed_at TEXT;
