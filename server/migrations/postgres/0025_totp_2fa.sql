-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0025_totp_2fa.sql.
-- MT-RT-001c 服务端 TOTP 二步验证（MULTI_TENANT_ORG_DESIGN DR-10）：见 sqlite
-- 同名文件的注释。凭据不变：TOTP 共享密钥以 AES-256-GCM 密文落库（密钥来自
-- PERSONA_SERVER_SECRET_KEY），未配置即 enroll fail-closed；票据只存 SHA-256。

CREATE TABLE IF NOT EXISTS account_two_factor (
    account_id TEXT PRIMARY KEY,                   -- 账号（每账号唯一）
    issuer TEXT NOT NULL,                          -- otpauth:// 的 issuer 标签
    account_name TEXT NOT NULL,                    -- otpauth:// 的账号名
    algorithm TEXT NOT NULL DEFAULT 'SHA1',
    digits BIGINT NOT NULL DEFAULT 6,
    period BIGINT NOT NULL DEFAULT 30,
    secret_ciphertext BYTEA,                       -- 待激活：AES-256-GCM 密文（含 tag）
    enabled_at TEXT,                               -- 校验通过时刻；NULL = 尚未激活
    last_step BIGINT,                              -- 最近接受的时间步（重放防护）
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    CHECK (algorithm IN ('SHA1', 'SHA256', 'SHA512')),
    CHECK (digits BETWEEN 4 AND 10),
    CHECK (period BETWEEN 1 AND 900),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS mfa_tickets (
    ticket_hash TEXT PRIMARY KEY,                  -- SHA-256(ticket)
    account_id TEXT NOT NULL,                      -- 票据绑定的账号（SRP 校验通过者）
    expires_at TEXT NOT NULL,                       -- RFC3339；过期即失效
    consumed_at TEXT,                               -- 一次性消费时刻（NULL = 尚未使用）
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_mfa_tickets_expiry ON mfa_tickets(expires_at);