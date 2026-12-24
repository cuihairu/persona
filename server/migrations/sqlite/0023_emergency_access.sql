-- MT-COLLAB-002 紧急访问（MULTI_TENANT_ORG_DESIGN DR-8）。
-- 状态机 invited → accepted → confirmed → initiated → recovery_approved
-- （等待期内授权人可 rejected）。本表只存零知识信封与状态元数据：
-- key_envelope = 授权人用受托人 accounts.public_key 封装（客户端完成）的个人
-- 密钥信封密文，服务端不可解；trustee_key_fingerprint = invite 时受托人公钥的
-- SHA-256（十六进制），confirmed 时重算比对，变化即拒绝（MITM 信号）。
-- 等待期由服务端时钟计算：recovery_approved 仅在 now >= initiated_at +
-- wait_time_days 或授权人显式批准后达成；key_envelope 只在 takeover 模式、
-- 且状态已达 recovery_approved 后释放一次。
-- 本迁移严格增量（仅 CREATE TABLE / CREATE INDEX），不动既有表。
-- relay 不建本表（纯密文中继），故不入 RELAY_MIGRATION_VERSIONS。

CREATE TABLE IF NOT EXISTS emergency_access (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4
    grantor_id TEXT NOT NULL,                     -- 授权人（vault 所有者）
    trustee_id TEXT NOT NULL,                     -- 受托人（紧急联系人）
    mode TEXT NOT NULL CHECK (mode IN ('view', 'takeover')),
    status TEXT NOT NULL DEFAULT 'invited' CHECK (status IN ('invited', 'accepted', 'confirmed', 'initiated', 'recovery_approved', 'rejected')),
    wait_time_days INTEGER NOT NULL DEFAULT 7,    -- 等待期（天）；0 = 立即
    trustee_key_fingerprint TEXT,                 -- invite 时受托人公钥 SHA-256（hex）；NULL = 当时未托管公钥
    key_envelope BLOB,                            -- 封给受托人公钥的个人密钥信封（confirmed 时写入）
    invited_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    accepted_at TEXT,
    confirmed_at TEXT,
    initiated_at TEXT,
    approved_at TEXT,                             -- 授权人显式提前批准的时刻
    rejected_at TEXT,
    released_at TEXT,                             -- key_envelope 已向受托人释放一次的时刻
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (grantor_id) REFERENCES accounts(id) ON DELETE CASCADE,
    FOREIGN KEY (trustee_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_emergency_access_grantor ON emergency_access(grantor_id);
CREATE INDEX IF NOT EXISTS idx_emergency_access_trustee ON emergency_access(trustee_id);
