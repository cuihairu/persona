-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0026_email_otp_2fa.sql.
-- MT-RT-001d (DR-10) Email 验证码二步验证：见 sqlite 同名文件的注释。凭据不变：
-- 验证码以 Argon2id PHC 串落库（含每行随机盐），未配置 SMTP 即 enroll/login 拒绝
-- （fail-closed）；明文验证码从不落库。
-- MySQL 不支持 `CREATE INDEX IF NOT EXISTS`，故与同库其余迁移一致地裸建索引。

CREATE TABLE IF NOT EXISTS account_email_2fa (
    account_id VARCHAR(255) PRIMARY KEY,           -- 账号（每账号唯一）
    enabled_at VARCHAR(64),                         -- 校验通过时刻；NULL = 尚未激活
    created_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    updated_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS account_email_otp (
    id VARCHAR(64) PRIMARY KEY,                    -- 验证码行 ID
    account_id VARCHAR(255) NOT NULL,              -- 验证码绑定的账号
    code_hash TEXT NOT NULL,                       -- Argon2id PHC 串（含每行随机盐）
    expires_at VARCHAR(64) NOT NULL,               -- RFC3339；过期即失效
    attempts BIGINT NOT NULL DEFAULT 0,            -- 已失败次数（>=5 即烧码）
    consumed_at VARCHAR(64),                       -- 一次性消费时刻（NULL = 尚未使用）
    created_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX idx_account_email_otp_account ON account_email_otp(account_id, consumed_at);
