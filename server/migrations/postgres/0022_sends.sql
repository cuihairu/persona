-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0022_sends.sql.
-- MT-COLLAB-001 临时加密分享（MULTI_TENANT_ORG_DESIGN DR-7）：见 sqlite 同名文件的注释。
-- 零知识不变：本表无 send_key 字段，服务端只见密文与元数据。

CREATE TABLE IF NOT EXISTS sends (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4（匿名链接靠它不可猜）
    account_id TEXT NOT NULL,                    -- 分享者账号
    type TEXT NOT NULL CHECK (type IN ('text', 'file')),
    ciphertext TEXT,                              -- type='text'：send_key 加密的密文；NULL = file 型
    file_name TEXT,                               -- 可选的 org_key 式封装文件名（密文，可空）
    file_path TEXT,                              -- type='file'：{data}/sends 下的裸文件名；NULL = text 型
    size_bytes BIGINT NOT NULL DEFAULT 0,        -- 密文体字节数（计入个人 Send 配额）
    password_hash TEXT,                           -- 可选访问口令的 Argon2id PHC 串（无口令 = NULL）
    max_access_count BIGINT NOT NULL DEFAULT 0,  -- 0 = 不限次
    access_count BIGINT NOT NULL DEFAULT 0,     -- 成功匿名访问计数（每次成功访问递增）
    expires_at TEXT,                              -- 访问截止（RFC3339，UTC）；NULL = 永久有效
    deletion_date TEXT,                           -- 清理截止（NULL = 回落到 expires_at）
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sends_account ON sends(account_id);
CREATE INDEX IF NOT EXISTS idx_sends_deletion ON sends(deletion_date);
-- 匿名访问热路径的限流/口令爆破记账表（peer_ip = 对端 IP，兜底 'unknown'）。
CREATE TABLE IF NOT EXISTS send_access_throttle (
    peer_ip TEXT PRIMARY KEY,
    consecutive_denials INTEGER NOT NULL DEFAULT 0,
    silence_until TEXT,
    updated_at TEXT NOT NULL
);