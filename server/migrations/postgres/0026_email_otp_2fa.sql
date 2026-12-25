-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0026_email_otp_2fa.sql.
-- MT-RT-001d (DR-10) Email 验证码二步验证：见 sqlite 同名文件的注释。凭据不变：
-- 验证码以 Argon2id PHC 串落库（含每行随机盐），未配置 SMTP 即 enroll/login 拒绝
-- （fail-closed）；票据与验证码行只存凭据哈希，明文从不落库。

CREATE TABLE IF NOT EXISTS account_email_2fa (
    account_id TEXT PRIMARY KEY,                   -- 账号（每账号唯一）
    enabled_at TEXT,                               -- 校验通过时刻；NULL = 尚未激活
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS account_email_otp (
    id TEXT PRIMARY KEY,                           -- 验证码行 ID
    account_id TEXT NOT NULL,                      -- 验证码绑定的账号
    code_hash TEXT NOT NULL,                       -- Argon2id PHC 串（含每行随机盐）
    expires_at TEXT NOT NULL,                      -- RFC3339；过期即失效
    attempts BIGINT NOT NULL DEFAULT 0,            -- 已失败次数（>=5 即烧码）
    consumed_at TEXT,                              -- 一次性消费时刻（NULL = 尚未使用）
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_account_email_otp_account ON account_email_otp(account_id, consumed_at);
