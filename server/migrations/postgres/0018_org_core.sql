-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0018_org_core.sql.
-- ORG-001 组织核心表结构（MULTI_TENANT_ORG_DESIGN DR-3，Phase 2 地基）。
-- 对齐 Vaultwarden Organization → Collection → Group/Member 三层协作模型；
-- 零知识口径：服务端只存密文信封与元数据，org_key 永不明文落地（DR-2）。
-- 本迁移严格增量（仅 CREATE TABLE / CREATE INDEX），不动既有表。
-- relay 不建组织表（纯密文中继），故不入 RELAY_MIGRATION_VERSIONS。

-- 租户/组织实体：family / team / enterprise，配额与状态
CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('family', 'team', 'enterprise')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    seats_limit INTEGER NOT NULL DEFAULT 0,       -- 0 = 不限
    collections_limit INTEGER NOT NULL DEFAULT 0, -- 0 = 不限
    storage_quota_bytes INTEGER NOT NULL DEFAULT 0, -- 0 = 不限
    key_epoch INTEGER NOT NULL DEFAULT 1,         -- org_key 轮换代数（DR-2，移除成员 +1）
    billing_email TEXT,
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
);

-- 成员与角色：两步零知识入组状态机 invited → accepted → confirmed
-- （revoked 终态）；key_envelope = 用成员公钥封装的 org_key 信封（confirmed 时写入）
CREATE TABLE IF NOT EXISTS org_members (
    org_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('owner', 'admin', 'manager', 'user', 'custom')),
    status TEXT NOT NULL DEFAULT 'invited' CHECK (status IN ('invited', 'accepted', 'confirmed', 'revoked')),
    key_envelope BLOB,                            -- org_key 信封（X25519 密封，DR-2）
    epoch INTEGER NOT NULL DEFAULT 0,             -- 信封对应的 org_key 代数（0 = 尚未封装）
    permissions TEXT,                             -- custom 角色的权限掩码/JSON
    reset_password_key BLOB,                      -- DR-6 组织协助重置托管（自愿加入才写入）
    invited_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    accepted_at TEXT,
    confirmed_at TEXT,
    revoked_at TEXT,
    updated_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    PRIMARY KEY (org_id, account_id),
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_org_members_account ON org_members(account_id);
CREATE INDEX IF NOT EXISTS idx_org_members_status ON org_members(org_id, status);

-- 组织内共享凭据集合；名称以 org_key 封装（密文 b64），服务端不可读
CREATE TABLE IF NOT EXISTS collections (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,                           -- org_key 封装的名称密文
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_collections_org ON collections(org_id);

-- 企业部门/小组（批量授权单元）
CREATE TABLE IF NOT EXISTS org_groups (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    UNIQUE (org_id, name),
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

-- 分组成员（账号维度，成员资格独立于 org_members.status 生命周期管理）
CREATE TABLE IF NOT EXISTS org_group_members (
    group_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    PRIMARY KEY (group_id, account_id),
    FOREIGN KEY (group_id) REFERENCES org_groups(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_org_group_members_account ON org_group_members(account_id);

-- 成员或分组对集合的访问授权（RBAC 细粒度权限）
CREATE TABLE IF NOT EXISTS collection_access (
    collection_id TEXT NOT NULL,
    grantee_type TEXT NOT NULL CHECK (grantee_type IN ('member', 'group')),
    grantee_id TEXT NOT NULL,                     -- account_id（member）或 org_groups.id（group）
    permission TEXT NOT NULL CHECK (permission IN ('read_only', 'hide_passwords', 'manage')),
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    PRIMARY KEY (collection_id, grantee_type, grantee_id),
    FOREIGN KEY (collection_id) REFERENCES collections(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_collection_access_grantee ON collection_access(grantee_type, grantee_id);

-- 组织级安全策略（键值行，可扩展；键见 DR-3 / DR-6）
CREATE TABLE IF NOT EXISTS org_policies (
    org_id TEXT NOT NULL,
    policy_key TEXT NOT NULL,                     -- require_passkey_or_2fa / disable_personal_export /
                                                  -- min_password_strength / session_timeout_mins /
                                                  -- allow_org_password_reset ...
    policy_value TEXT NOT NULL,                   -- JSON 值
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    PRIMARY KEY (org_id, policy_key),
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

-- 组织级审计事件流（零知识：payload 不含明文秘密或密钥材料）
CREATE TABLE IF NOT EXISTS org_events (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4
    org_id TEXT NOT NULL,
    actor_account_id TEXT,                        -- 操作者账号（NULL = 系统/服务端）
    event_type TEXT NOT NULL,                     -- member_invited / member_accepted / member_confirmed /
                                                  -- member_revoked / role_changed / collection_created /
                                                  -- collection_access_changed / key_rotated / policy_changed ...
    target_type TEXT,                             -- member / collection / group / policy / organization
    target_id TEXT,
    payload TEXT,                                 -- 事件细节 JSON
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_org_events_org ON org_events(org_id, created_at);
CREATE INDEX IF NOT EXISTS idx_org_events_actor ON org_events(actor_account_id);
