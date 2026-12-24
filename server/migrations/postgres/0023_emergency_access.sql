-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0023_emergency_access.sql.
-- MT-COLLAB-002 紧急访问（MULTI_TENANT_ORG_DESIGN DR-8）：见 sqlite 同名文件的注释。
-- 零知识不变：服务端只存受托人公钥可解的信封密文与状态元数据，不存明文/主密码。

CREATE TABLE IF NOT EXISTS emergency_access (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4
    grantor_id TEXT NOT NULL,
    trustee_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('view', 'takeover')),
    status TEXT NOT NULL DEFAULT 'invited' CHECK (status IN ('invited', 'accepted', 'confirmed', 'initiated', 'recovery_approved', 'rejected')),
    wait_time_days INTEGER NOT NULL DEFAULT 7,
    trustee_key_fingerprint TEXT,
    key_envelope BYTEA,
    invited_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    accepted_at TEXT,
    confirmed_at TEXT,
    initiated_at TEXT,
    approved_at TEXT,
    rejected_at TEXT,
    released_at TEXT,
    updated_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    FOREIGN KEY (grantor_id) REFERENCES accounts(id) ON DELETE CASCADE,
    FOREIGN KEY (trustee_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_emergency_access_grantor ON emergency_access(grantor_id);
CREATE INDEX IF NOT EXISTS idx_emergency_access_trustee ON emergency_access(trustee_id);
