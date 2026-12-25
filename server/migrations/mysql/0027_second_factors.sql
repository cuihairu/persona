-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0027_second_factors.sql.
-- MT-RT-001e (DR-10) YubiKey OTP 与 Duo Security 二步验证：见 sqlite 同名文件的
-- 注释。凭据不变：完整 OTP 与 API 密钥从不落库，本表仅存 public ID / username
-- 这类账号认证元数据；每账号至多启用一种 second factor（enroll 处理器强制 409）。

CREATE TABLE IF NOT EXISTS account_second_factor (
    account_id VARCHAR(255) NOT NULL,              -- 账号
    kind VARCHAR(32) NOT NULL,                     -- 因子种类：'yubikey' | 'duo'
    factor_id VARCHAR(255) NOT NULL,               -- yubikey: 12 字符 public ID；duo: username
    enabled_at VARCHAR(64),                        -- 启用时刻；NULL = 已登记待确认
    created_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    updated_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    PRIMARY KEY (account_id, kind),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
