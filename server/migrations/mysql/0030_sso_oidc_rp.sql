-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0030_sso_oidc_rp.sql.
-- MT-IAM-001b 企业 OIDC/SSO 组映射：见 sqlite 同名文件的注释。要点：
-- sso_pending 的 state 只存 SHA-256；code_verifier 是 PKCE 瞬态秘密（单次
-- 使用、5 分钟 TTL）；sso_group_mappings 用空串 '' 充当 collection_id 的
-- 「无授权」占位以构成可移植主键；sso_grants 是 SSO 集合授权的 provenance
-- 台账；org_members.sso 标记 SSO 来源成员资格。
-- MySQL 键列需定长：主键/外键 VARCHAR(255)、时间戳 VARCHAR(64)（同 0029 口径）。

CREATE TABLE IF NOT EXISTS sso_pending (
    state_hash VARCHAR(64) PRIMARY KEY,           -- SHA-256(state) 的 base64url
    nonce VARCHAR(255) NOT NULL,                  -- OIDC nonce（id_token 必须回显）
    code_verifier VARCHAR(255) NOT NULL,          -- PKCE 瞬态秘密（单次使用，5 分钟 TTL）
    issuer VARCHAR(255) NOT NULL,                 -- 签发时的 IdP issuer（排障用）
    expires_at VARCHAR(64) NOT NULL,              -- RFC3339；过期即不可兑换
    consumed_at VARCHAR(64),                      -- 兑换时刻；非 NULL = 已用（单次使用闸门）
    created_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z'))
);

CREATE INDEX idx_sso_pending_expires ON sso_pending(expires_at);

CREATE TABLE IF NOT EXISTS sso_group_mappings (
    org_id VARCHAR(255) NOT NULL,
    idp_group VARCHAR(255) NOT NULL,              -- IdP groups 声明值（如 "vault-users"）
    role VARCHAR(32) NOT NULL CHECK (role IN ('admin', 'manager', 'user')),
    collection_id VARCHAR(128) NOT NULL DEFAULT '', -- '' = 仅角色映射，无集合授权（UUID 长 36）
    created_by VARCHAR(255) NOT NULL,             -- 建映射的 owner/admin account_id
    created_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    updated_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    PRIMARY KEY (org_id, idp_group, collection_id),
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX idx_sso_group_mappings_org ON sso_group_mappings(org_id);

CREATE TABLE IF NOT EXISTS sso_grants (
    org_id VARCHAR(255) NOT NULL,
    account_id VARCHAR(255) NOT NULL,
    collection_id VARCHAR(128) NOT NULL,
    permission VARCHAR(32) NOT NULL CHECK (permission IN ('read_only', 'hide_passwords', 'manage')),
    created_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    updated_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    PRIMARY KEY (org_id, account_id, collection_id),
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX idx_sso_grants_account ON sso_grants(account_id);

-- SSO 来源成员资格标记（见 sqlite 同名文件注释）。
ALTER TABLE org_members ADD COLUMN sso TINYINT NOT NULL DEFAULT 0;
