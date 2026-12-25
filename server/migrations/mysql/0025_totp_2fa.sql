-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0025_totp_2fa.sql.
-- MT-RT-001c 服务端 TOTP 二步验证（MULTI_TENANT_ORG_DESIGN DR-10）：见 sqlite
-- 同名文件的注释。凭据不变：TOTP 共享密钥以 AES-256-GCM 密文落库（密钥来自
-- PERSONA_SERVER_SECRET_KEY），未配置即 enroll fail-closed；票据只存 SHA-256。
-- MySQL 不支持 `CREATE INDEX IF NOT EXISTS`，故与同库其余迁移一致地裸建索引。

CREATE TABLE IF NOT EXISTS account_two_factor (
    account_id VARCHAR(255) PRIMARY KEY,           -- 账号（每账号唯一）
    issuer VARCHAR(128) NOT NULL,                  -- otpauth:// 的 issuer 标签
    account_name VARCHAR(255) NOT NULL,            -- otpauth:// 的账号名
    algorithm VARCHAR(16) NOT NULL DEFAULT 'SHA1',
    digits BIGINT NOT NULL DEFAULT 6,
    period BIGINT NOT NULL DEFAULT 30,
    secret_ciphertext BLOB,                        -- 待激活：AES-256-GCM 密文（含 tag）
    enabled_at VARCHAR(64),                       -- 校验通过时刻；NULL = 尚未激活
    last_step BIGINT,                              -- 最近接受的时间步（重放防护）
    created_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    updated_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    CHECK (algorithm IN ('SHA1', 'SHA256', 'SHA512')),
    CHECK (digits BETWEEN 4 AND 10),
    CHECK (period BETWEEN 1 AND 900),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS mfa_tickets (
    ticket_hash VARCHAR(64) PRIMARY KEY,           -- SHA-256(ticket)
    account_id VARCHAR(255) NOT NULL,              -- 票据绑定的账号（SRP 校验通过者）
    expires_at VARCHAR(64) NOT NULL,               -- RFC3339；过期即失效
    consumed_at VARCHAR(64),                       -- 一次性消费时刻（NULL = 尚未使用）
    created_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX idx_mfa_tickets_expiry ON mfa_tickets(expires_at);