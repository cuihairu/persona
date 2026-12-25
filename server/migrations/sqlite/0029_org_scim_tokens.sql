-- MT-IAM-001a (DR-11/DR-2) SCIM 2.0 目录同步：组织级 provisioning 令牌 +
-- IdP 外部标识。企业 IdP（Entra/Okta）以 `Authorization: Bearer <token>`
-- 驱动 /scim/v2/* 面：SCIM User ↔ 组织成员、SCIM Group ↔ org_groups。
--
-- 零知识 / 凭据卫生：
-- - token_hash 只存 SHA-256（base64url），高熵令牌不需要慢哈希（与
--   notification_tickets / oidc_access_tokens 同口径）；明文仅在建钥/轮换
--   响应中返回一次，服务端任何地方都不保留。
-- - 令牌只授予 SCIM provisioning 面：不能触达组织管理 API、vault 内容、
--   密钥信封或 org_key（那些路由根本不在 /scim 命名空间里）。
-- - revoked_at 非 NULL 即拒用；last_used_at 记录最近一次成功调用。
-- - org_members.external_id 承载 IdP 侧对象 id（externalId），与本地
--   account_id 稳定可寻址的 SCIM id 互补；仅当 IdP 提供时非空。
--
-- 本迁移严格增量（CREATE TABLE / CREATE INDEX / ADD COLUMN），不动既有数据。
-- relay 不建本表（纯密文中继），故不入 RELAY_MIGRATION_VERSIONS。

CREATE TABLE IF NOT EXISTS org_scim_tokens (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4
    org_id TEXT NOT NULL,                         -- 令牌专属组织（解析即限定）
    name TEXT NOT NULL,                           -- 运维可读名称（如 "entra-provisioning"）
    token_hash TEXT NOT NULL UNIQUE,              -- SHA-256(token) 的 base64url
    created_by TEXT NOT NULL,                     -- 建钥的 owner/admin account_id
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_used_at TEXT,                            -- 最近一次成功 SCIM 调用
    revoked_at TEXT,                              -- 撤销时刻；非 NULL = 立即失效
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_org_scim_tokens_org ON org_scim_tokens(org_id);

-- IdP 外部标识（externalId）：仅 SCIM provisioning 时写入，可空。
ALTER TABLE org_members ADD COLUMN external_id TEXT;
CREATE INDEX IF NOT EXISTS idx_org_members_external ON org_members(org_id, external_id);

-- 影子账号认领标记：SCIM provisioning 建的账号没有任何凭据行，register 的
-- 唯一认领通道是把 claimed_at 从 NULL 置为非空（条件 UPDATE 原子单次）——
-- 已有凭据或已被认领的账号永远 409，绝不覆盖既有凭据。自行注册的账号建行
-- 即置 claimed_at = created_at（注册即认领，之后不可被他人认领）。
ALTER TABLE accounts ADD COLUMN claimed_at TEXT;
