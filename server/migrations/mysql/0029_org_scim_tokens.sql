-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0029_org_scim_tokens.sql.
-- MT-IAM-001a (DR-11/DR-2) SCIM 2.0 目录同步令牌 + IdP 外部标识：见 sqlite
-- 同名文件的注释。凭据不变：token_hash 只存 SHA-256（base64url），明文仅在
-- 建钥/轮换响应中返回一次；令牌只授予 SCIM provisioning 面，不含任何 vault
-- 内容或密钥材料。
-- MySQL 键列需定长：id/外键 VARCHAR(255)、时间戳 VARCHAR(64)（同 0028 口径）。

CREATE TABLE IF NOT EXISTS org_scim_tokens (
    id VARCHAR(255) PRIMARY KEY,                  -- server 分配 UUID v4
    org_id VARCHAR(255) NOT NULL,                 -- 令牌专属组织（解析即限定）
    name VARCHAR(255) NOT NULL,                   -- 运维可读名称（如 "entra-provisioning"）
    token_hash VARCHAR(64) NOT NULL UNIQUE,       -- SHA-256(token) 的 base64url
    created_by VARCHAR(255) NOT NULL,             -- 建钥的 owner/admin account_id
    created_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    last_used_at VARCHAR(64),                     -- 最近一次成功 SCIM 调用
    revoked_at VARCHAR(64),                       -- 撤销时刻；非 NULL = 立即失效
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX idx_org_scim_tokens_org ON org_scim_tokens(org_id);

-- IdP 外部标识（externalId）：仅 SCIM provisioning 时写入，可空。
ALTER TABLE org_members ADD COLUMN external_id VARCHAR(255) NULL;
CREATE INDEX idx_org_members_external ON org_members(org_id, external_id);

-- 影子账号认领标记（见 sqlite 同名文件注释）。
ALTER TABLE accounts ADD COLUMN claimed_at VARCHAR(64) NULL;
