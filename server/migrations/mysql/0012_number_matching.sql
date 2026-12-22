-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0012_number_matching.sql.
-- Number matching authorization (数字匹配授权，docs/design/number-matching.md)。
-- 中继侧状态面：挑战台账（TTL / 一次性 / 错次计数）、审批设备的签名公钥登记、
-- 防轰炸节流（每分钟频控 + 连续拒绝静默期）与「不是本人」告警扇出。
-- 数字本身不经服务器：只存 SHA-256 哈希（number_hash），challenge 密文
-- （sealed_challenge，E2EE 信封）只有配对双方能解。

CREATE TABLE IF NOT EXISTS nm_challenges (
    txid VARCHAR(255) PRIMARY KEY,                -- 客户端生成的授权事务 id
    requesting_device VARCHAR(255) NOT NULL,      -- 发起敏感操作的设备（Bearer 校验一致）
    approver_device VARCHAR(255) NOT NULL,        -- 审批设备；同设备降级时与 requesting 相同
    number_hash VARCHAR(128) NOT NULL,            -- challenge 数字的 SHA-256(b64)；同设备降级为 ''
    context_digest VARCHAR(128) NOT NULL,         -- 上下文摘要 SHA-256(b64)，签名绑定
    context_json TEXT NOT NULL,                   -- 授权上下文原文（设备/操作/时间），仅审计用，无敏感数据
    sealed_challenge BLOB NOT NULL,               -- core::auth::number_matching::seal_challenge 输出
    same_device BIGINT NOT NULL DEFAULT 0,        -- 1 = 同设备降级 Approve/Deny（无数字）
    digits BIGINT NOT NULL,                       -- 数字位数（3..=6；同设备降级为 0）
    status VARCHAR(32) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','denied','panicked','failed','expired')),
    attempts_left BIGINT NOT NULL,                -- 剩余错误尝试次数（归零即 failed）
    response_payload TEXT,                        -- 终态后回给发起方的签名回执（payload 原文）
    response_signature TEXT,
    created_at VARCHAR(64) NOT NULL,
    expires_at VARCHAR(64) NOT NULL,
    decided_at VARCHAR(64)
);

CREATE INDEX idx_nm_challenges_approver
    ON nm_challenges(approver_device, status, expires_at);
CREATE INDEX idx_nm_challenges_requester
    ON nm_challenges(requesting_device, created_at);

-- 审批设备登记其 NM 签名验签公钥（Ed25519，core HKDF 自同步组密钥派生）。
-- 同一张表也是「告警广播宇宙」：panic 扇发给所有已登记设备（含发起方）。
CREATE TABLE IF NOT EXISTS nm_device_keys (
    device VARCHAR(255) PRIMARY KEY,
    verify_key VARCHAR(128) NOT NULL,             -- b64 Ed25519 verify key
    enrolled_at VARCHAR(64) NOT NULL
);

-- 防轰炸节流（按审批设备）：连续拒绝/panic 计数与静默期截止。
CREATE TABLE IF NOT EXISTS nm_throttle (
    device VARCHAR(255) PRIMARY KEY,
    consecutive_denials BIGINT NOT NULL DEFAULT 0,
    silence_until VARCHAR(64),
    updated_at VARCHAR(64) NOT NULL
);

-- 「不是本人」告警：按设备投递，GET 即消费（信箱语义，读后删）。
CREATE TABLE IF NOT EXISTS nm_alerts (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    txid VARCHAR(255) NOT NULL,
    target_device VARCHAR(255) NOT NULL,
    origin_device VARCHAR(255) NOT NULL,          -- 提交 panic 的审批设备
    context_digest VARCHAR(128) NOT NULL,
    created_at VARCHAR(64) NOT NULL
);

CREATE INDEX idx_nm_alerts_target ON nm_alerts(target_device, id);
