-- MT-IAM-001b 企业 OIDC/SSO 组映射：persona 作为 OIDC 客户端（relying party）
-- 对接外部企业 IdP（Entra/Okta 等），授权码 + PKCE S256 流程，id_token 签名
-- 校验（EdDSA / RS256）后按 groups 声明同步组织角色与集合授权。
--
-- sso_pending：授权码流程的一次性待决记录。
-- - state 只存 SHA-256（base64url）——state 本身即随机 secret，数据库泄漏
--   不能伪造回调（与 oidc codes / mfa_tickets 同口径）。
-- - code_verifier 是 PKCE 瞬态秘密：标准要求它在 token 兑换时出示，因此必须
--   暂存；单次使用（consumed_at 非空即作废）、5 分钟 TTL，兑换失败或过期后
--   再无用途。如实登记：这是 PKCE 协议要求的瞬态凭据，不是长期秘密。
-- - issuer 冗余记录签发配置，便于排障与多配置切换期的行甄别。
--
-- sso_group_mappings：IdP groups 声明 → 组织角色 + 可选集合授权。
-- - collection_id 以空串 '' 表示「仅组织角色、无集合授权」，使
--   (org_id, idp_group, collection_id) 可作真正的 PRIMARY KEY（NULL 在
--   PG/MySQL 主键中不允许）。应用层把 '' 读作 NULL。
-- - role 仅允许 admin/manager/user：SSO 永不铸造 owner（owner 只能交互式
--   授予），因此 SSO 来源的成员资格永远可以安全撤销。
--
-- sso_grants：SSO 创建的集合授权台账（provenance）。
-- - 只有台账在册的 collection_access 行才会被 SSO 再同步增删；交互式授予的
--   行永远不动。撤销时仅当 collection_access.permission 仍等于台账记录才删
--   除（管理员后来改过的授权视为已被接管，不再由 SSO 移除）。
-- - org_members.sso = 1 标记 SSO 来源成员资格：再同步只撤销 sso=1 的行，
--   交互式加入的成员（sso=0）不受组声明变化影响。
--
-- 本迁移严格增量（CREATE TABLE / CREATE INDEX / ADD COLUMN），不动既有数据。
-- relay 不建本表（纯密文中继），故不入 RELAY_MIGRATION_VERSIONS。

CREATE TABLE IF NOT EXISTS sso_pending (
    state_hash TEXT PRIMARY KEY,                  -- SHA-256(state) 的 base64url
    nonce TEXT NOT NULL,                          -- OIDC nonce（id_token 必须回显）
    code_verifier TEXT NOT NULL,                  -- PKCE 瞬态秘密（单次使用，5 分钟 TTL）
    issuer TEXT NOT NULL,                         -- 签发时的 IdP issuer（排障用）
    expires_at TEXT NOT NULL,                     -- RFC3339；过期即不可兑换
    consumed_at TEXT,                             -- 兑换时刻；非 NULL = 已用（单次使用闸门）
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_sso_pending_expires ON sso_pending(expires_at);

CREATE TABLE IF NOT EXISTS sso_group_mappings (
    org_id TEXT NOT NULL,
    idp_group TEXT NOT NULL,                      -- IdP groups 声明值（如 "vault-users"）
    role TEXT NOT NULL CHECK (role IN ('admin', 'manager', 'user')),
    collection_id TEXT NOT NULL DEFAULT '',       -- '' = 仅角色映射，无集合授权
    created_by TEXT NOT NULL,                     -- 建映射的 owner/admin account_id
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (org_id, idp_group, collection_id),
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sso_group_mappings_org ON sso_group_mappings(org_id);

CREATE TABLE IF NOT EXISTS sso_grants (
    org_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    collection_id TEXT NOT NULL,
    permission TEXT NOT NULL CHECK (permission IN ('read_only', 'hide_passwords', 'manage')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (org_id, account_id, collection_id),
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sso_grants_account ON sso_grants(account_id);

-- SSO 来源成员资格标记：0 = 交互式（邀请/接受/确认），1 = SSO 组映射同步创建。
ALTER TABLE org_members ADD COLUMN sso INTEGER NOT NULL DEFAULT 0;
