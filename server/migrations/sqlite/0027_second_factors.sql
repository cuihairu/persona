-- MT-RT-001e (DR-10) YubiKey OTP 与 Duo Security 二步验证：在 TOTP（0025）与
-- Email 验证码（0026）之外新增的两种 second factor，统一落在一张通用状态表里。
--
-- 与 TOTP 的 account_two_factor 不同，这两类因子没有服务端需要复原的共享密钥：
-- - yubikey：完整 OTP（44 字符 modhex）只在校验时发往 YubiCloud，落库的仅是前
--   12 字符 public ID（YubiKey 的公开身份标识，非秘密）；登录时要求提交 OTP 的
--   前缀与登记的 public ID 一致，再经 YubiCloud 验证 status=OK 且回显 OTP 一致。
-- - duo：落库的是 Duo 侧 username 映射（默认取账号邮箱），登录时经 Duo Auth
--   API v2 的 passcode / push（有界单次轮询）流程判定 allow/deny。
--
-- 凭据不变：本表只承载账号认证元数据，不含任何 vault 内容、信封或密钥材料；
-- 完整 OTP 与 Duo/Yubico 的 API 密钥从不落库（密钥仅存在进程内存与出站请求中）。
--
-- 每账号至多启用一种 second factor（与 TOTP/Email 互斥）：约束由 enroll 处理器
-- 强制（409），本表仅保证 (account_id, kind) 唯一。enabled_at 为 NULL 表示已登记
-- 待确认；YubiKey/Duo 的 enroll 在验证通过/映射写入后即置 enabled_at（无独立
-- verify 步骤），保留该列只为与既有因子表形状一致。
--
-- 本迁移严格增量（仅 CREATE TABLE），不动既有表。
-- relay 不建本表（纯密文中继），故不入 RELAY_MIGRATION_VERSIONS。

CREATE TABLE IF NOT EXISTS account_second_factor (
    account_id TEXT NOT NULL,                      -- 账号
    kind TEXT NOT NULL,                            -- 因子种类：'yubikey' | 'duo'
    factor_id TEXT NOT NULL,                       -- yubikey: 12 字符 public ID；duo: username
    enabled_at TEXT,                               -- 启用时刻；NULL = 已登记待确认
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (account_id, kind),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
