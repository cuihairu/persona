-- MT-RT-001c 服务端 TOTP 二步验证（MULTI_TENANT_ORG_DESIGN DR-10）。
-- 在 Passkey / SRP / 恢复码 / 数字匹配之外新增时间步因子。
--
-- 凭据不变（与 recovery_codes 的 Argon2id 哈希口径同源）：服务器不存明文。
-- TOTP 共享密钥必须由服务端解开才能自己算码，故用 AES-256-GCM 加密落库，
-- 密钥来自 PERSONA_SERVER_SECRET_KEY。加密材料格式 secret_ciphertext =
-- nonce(12 字节) ‖ 密文（tag 由 aes-gcm 附在尾部）。未配置该密钥时 enroll
-- 直接拒绝（fail-closed），任何情况下都不回退明文存储。
--
-- 信任边界（如实声明）：同时持有服务器密钥与数据库的一方可以伪造任意 TOTP
-- 码，这是服务端 TOTP 的固有属性。TOTP 行只承载账号认证元数据，不含任何
-- vault 内容、信封或密钥材料，因此该边界不触及零知识边界。
--
-- 本迁移严格增量（仅 CREATE TABLE / CREATE INDEX），不动既有表。
-- relay 不建本表（纯密文中继），故不入 RELAY_MIGRATION_VERSIONS。

-- 每账号至多一条 TOTP 行。enabled_at 为空表示已登记待校验（密钥仅存在于
-- enroll 的响应里，服务端只保留其密文）；校验通过后写入 enabled_at。
-- last_step 记录最近被接受的 TOTP 时间步，任何 ≤ 它的码都被拒绝，因此同一
-- 时间窗内的码在窗口内不可重放。
CREATE TABLE IF NOT EXISTS account_two_factor (
    account_id TEXT PRIMARY KEY,                   -- 账号（每账号唯一）
    issuer TEXT NOT NULL,                          -- otpauth:// 的 issuer 标签
    account_name TEXT NOT NULL,                    -- otpauth:// 的账号名
    algorithm TEXT NOT NULL DEFAULT 'SHA1' CHECK (algorithm IN ('SHA1', 'SHA256', 'SHA512')),
    digits BIGINT NOT NULL DEFAULT 6 CHECK (digits BETWEEN 4 AND 10),
    period BIGINT NOT NULL DEFAULT 30 CHECK (period BETWEEN 1 AND 900),
    secret_ciphertext BLOB,                        -- 待激活：AES-256-GCM 密文（含 tag）
    enabled_at TEXT,                               -- 校验通过时刻；NULL = 尚未激活
    last_step BIGINT,                              -- 最近接受的时间步（重放防护）
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

-- MFA 挑战票据：SRP 证明通过后、TOTP 校验之前签发，换取最终会话。2 分钟、
-- 一次性、只存 SHA-256（与 notification_tickets / oidc_access_tokens 同口径），
-- 明文票据只出现在签发响应与 challenge 请求里，从不落库。
CREATE TABLE IF NOT EXISTS mfa_tickets (
    ticket_hash TEXT PRIMARY KEY,                  -- SHA-256(ticket)
    account_id TEXT NOT NULL,                      -- 票据绑定的账号（SRP 校验通过者）
    expires_at TEXT NOT NULL,                       -- RFC3339；过期即失效
    consumed_at TEXT,                               -- 一次性消费时刻（NULL = 尚未使用）
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_mfa_tickets_expiry ON mfa_tickets(expires_at);