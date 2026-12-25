-- MT-RT-001d (DR-10) Email 验证码二步验证：依赖 001b 的 SMTP 传输，向账号已验证邮箱
-- 发送一次性登录验证码（second factor 的一种；TOTP 见 0025，两因子互斥：每账号至多
-- 启用一种）。
--
-- 凭据不变：服务端不保存验证码明文。`account_email_otp.code_hash` 存 Argon2id
-- PHC 串（自带每行随机盐），服务端只拿它重算校验；6 位数字空间仅 10^6，故真正的防线
-- 是硬性尝试上限（attempts，超限即烧码）+ 5 分钟过期 + 一次性消费，Argon2id 只是让
-- 库泄漏后的离线爆破也要付出代价（与 recovery_codes 的哈希口径同源）。6 位验证码属
-- 低熵码，与 recovery code（128 位随机）不同：这里用 Argon2id 而非 SHA-256 快哈希。
--
-- 信任边界：验证码行只承载账号认证元数据，不含任何 vault 内容、信封或密钥材料，
-- 因此该表不触及 vault 零知识边界。
--
-- 本迁移严格增量（仅 CREATE TABLE / CREATE INDEX），不动既有表。
-- relay 不建本表（纯密文中继），故不入 RELAY_MIGRATION_VERSIONS。

-- 每账号至多一行 email 二因子状态。enabled_at 为空表示已登记待校验（验证码已发出、
-- 等待用户输入）；校验通过后写入 enabled_at。与 account_two_factor 互斥：启用任一
-- 即拒绝另一方的 enroll（409）。
CREATE TABLE IF NOT EXISTS account_email_2fa (
    account_id TEXT PRIMARY KEY,                   -- 账号（每账号唯一）
    enabled_at TEXT,                               -- 校验通过时刻；NULL = 尚未激活
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

-- 一次性登录验证码：每次发送一行（登录或 enroll 时先作废该账号之前的活码）。
-- code_hash = Argon2id PHC 串（含盐），服务端只用它重算验证；过期后的行留着直到
-- 清理（代价是磁盘，不是安全）。
CREATE TABLE IF NOT EXISTS account_email_otp (
    id TEXT PRIMARY KEY,                           -- 验证码行 ID
    account_id TEXT NOT NULL,                      -- 验证码绑定的账号
    code_hash TEXT NOT NULL,                       -- Argon2id PHC 串（含每行随机盐）
    expires_at TEXT NOT NULL,                      -- RFC3339；过期即失效
    attempts BIGINT NOT NULL DEFAULT 0,            -- 已失败次数（>=5 即烧码）
    consumed_at TEXT,                              -- 一次性消费时刻（NULL = 尚未使用）
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_account_email_otp_account ON account_email_otp(account_id, consumed_at);
