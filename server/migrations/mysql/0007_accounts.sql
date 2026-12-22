-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0007_accounts.sql.
-- 账号体系（M2 账号体系：注册/登录、通行密钥优先+SRP 密码兜底、设备管理、恢复）。
-- 零知识原则：主密码/主密钥不出设备，服务器只存公开验证材料。
-- 通行密钥：存 credential_id + 公钥（webauthn-rs PasskeyAuthentication）；
-- SRP 密码兜底：复用 auth_devices 表结构（salt + verifier），以 account_id 做前缀键区分。
-- 恢复码：存 Argon2id hash（同核心口令 hash 算法），一次性使用后作废。

CREATE TABLE IF NOT EXISTS accounts (
    id VARCHAR(255) PRIMARY KEY,                  -- server 分配 UUID v4
    username VARCHAR(255) NOT NULL UNIQUE,        -- 用户名/邮箱（唯一标识，登录用）
    display_name TEXT,                            -- 显示名
    created_at VARCHAR(64) NOT NULL DEFAULT (
        CONCAT(
            DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'),
            LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3),
            'Z'
        )
    ),
    updated_at VARCHAR(64) NOT NULL DEFAULT (
        CONCAT(
            DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'),
            LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3),
            'Z'
        )
    ),
    -- 账号状态：active / locked / pending_recovery
    status VARCHAR(32) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'locked', 'pending_recovery')),
    -- 最后登录时间（审计用）
    last_login_at VARCHAR(64),
    -- 版本号（乐观锁，防并发修改竞态）
    version BIGINT NOT NULL DEFAULT 1
);

-- 通行密钥凭据表（每账号多条，WebAuthn 凭据）
-- 复用 core 的 PasskeyAuthentication 数据结构字段
CREATE TABLE IF NOT EXISTS account_passkeys (
    id VARCHAR(255) PRIMARY KEY,                  -- credential_id (base64url)
    account_id VARCHAR(255) NOT NULL,
    public_key BLOB NOT NULL,                     -- COSE 公钥（SPKI/DER 或 raw）
    aaguid BLOB,                                  -- 16 字节 AAGUID（可空）
    sign_count BIGINT NOT NULL DEFAULT 0,         -- 签名计数器（重放防护）
    backed_up BIGINT NOT NULL DEFAULT 0,          -- 是否已备份到云同步器
    transports TEXT,                              -- 逗号分隔：usb/nfc/ble/internal/hybrid
    created_at VARCHAR(64) NOT NULL DEFAULT (
        CONCAT(
            DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'),
            LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3),
            'Z'
        )
    ),
    last_used_at VARCHAR(64),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX idx_account_passkeys_account ON account_passkeys(account_id);

-- SRP 密码兜底：按账号隔离（复用 auth_devices 结构，加 account_id 前缀）
-- 设备名 = account_id:device_name，保证跨账号隔离
CREATE TABLE IF NOT EXISTS account_srp_credentials (
    id VARCHAR(255) PRIMARY KEY,
    account_id VARCHAR(255) NOT NULL,
    device_name VARCHAR(255) NOT NULL,            -- 账号内设备名
    salt BLOB NOT NULL,                           -- SRP salt
    verifier BLOB NOT NULL,                       -- SRP verifier (v = g^x mod N)
    created_at VARCHAR(64) NOT NULL DEFAULT (
        CONCAT(
            DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'),
            LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3),
            'Z'
        )
    ),
    last_used_at VARCHAR(64),
    UNIQUE(account_id, device_name)
);

CREATE INDEX idx_account_srp_account ON account_srp_credentials(account_id);

-- 恢复码（一次性，Argon2id hash，用完即弃）
-- 用户生成一组（如 8 个），每个独立验证、一次性消费
CREATE TABLE IF NOT EXISTS account_recovery_codes (
    id VARCHAR(255) PRIMARY KEY,
    account_id VARCHAR(255) NOT NULL,
    code_hash TEXT NOT NULL,                      -- Argon2id PHC 串
    used_at VARCHAR(64),                          -- null = 未用，非 null = 已消费
    created_at VARCHAR(64) NOT NULL DEFAULT (
        CONCAT(
            DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'),
            LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3),
            'Z'
        )
    ),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX idx_account_recovery_account ON account_recovery_codes(account_id);
-- MySQL 不支持部分索引；普通复合索引（NULL used_at 天然参与索引）
CREATE INDEX idx_account_recovery_unused ON account_recovery_codes(account_id, used_at);

-- 账号级设备授权表（扩展 sync_devices 到账号作用域）
-- 关联 account_id + device_id，记录授权状态、授权方、授权时间
CREATE TABLE IF NOT EXISTS account_devices (
    id VARCHAR(255) PRIMARY KEY,
    account_id VARCHAR(255) NOT NULL,
    device_id VARCHAR(255) NOT NULL,              -- sync_devices.id
    device_name VARCHAR(255) NOT NULL,            -- 冗存设备名（便于列表不 JOIN）
    public_key BLOB NOT NULL,                     -- 冗存公钥（同步时直接读）
    status VARCHAR(32) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'authorized', 'revoked')),
    authorized_by VARCHAR(255),                   -- 授权方设备名
    authorized_at VARCHAR(64),
    revoked_at VARCHAR(64),
    revoked_by VARCHAR(255),
    created_at VARCHAR(64) NOT NULL DEFAULT (
        CONCAT(
            DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'),
            LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3),
            'Z'
        )
    ),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
    FOREIGN KEY (device_id) REFERENCES sync_devices(id) ON DELETE CASCADE,
    UNIQUE(account_id, device_id)
);

CREATE INDEX idx_account_devices_account ON account_devices(account_id);
CREATE INDEX idx_account_devices_status ON account_devices(account_id, status);

-- 登录会话（短期，用于已登录态管理、设备信任）
-- 与 SRP 短期令牌分离：这是账号级会话，不直接用于 sync API Bearer
CREATE TABLE IF NOT EXISTS account_sessions (
    id VARCHAR(255) PRIMARY KEY,
    account_id VARCHAR(255) NOT NULL,
    device_id VARCHAR(255),                       -- 关联设备（可空，首次登录前无设备）
    session_token VARCHAR(255) NOT NULL UNIQUE,   -- 随机 ≥256-bit base64url
    expires_at VARCHAR(64) NOT NULL,              -- RFC3339
    created_at VARCHAR(64) NOT NULL DEFAULT (
        CONCAT(
            DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'),
            LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3),
            'Z'
        )
    ),
    last_activity_at VARCHAR(64),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX idx_account_sessions_account ON account_sessions(account_id);
CREATE INDEX idx_account_sessions_token ON account_sessions(session_token);
CREATE INDEX idx_account_sessions_expires ON account_sessions(expires_at);
