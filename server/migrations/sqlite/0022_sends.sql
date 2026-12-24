-- MT-COLLAB-001 临时加密分享（MULTI_TENANT_ORG_DESIGN DR-7）。
-- 零知识分享链接：客户端本地生成 256-bit send_key 加密文本/文件内容，send_key 只进
-- URL #fragment、**永不上传服务端**（本表无该字段，服务端只见密文与元数据）。
-- 本表只存 id / account_id / type / ciphertext / file_path / size_bytes /
-- password_hash（可选 Argon2id 访问口令）/ max_access_count / access_count /
-- expires_at / deletion_date / disabled —— 不存 send_key、不存明文。
-- 文件体存服务端数据目录（{data}/sends/{id}.bin，与本表 file_path 同名的裸文件名），
-- 严格增量；不入 RELAY_MIGRATION_VERSIONS（relay 不建本表）。

CREATE TABLE IF NOT EXISTS sends (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4（匿名链接靠它不可猜）
    account_id TEXT NOT NULL,                    -- 分享者账号
    type TEXT NOT NULL CHECK (type IN ('text', 'file')),
    ciphertext TEXT,                              -- type='text'：send_key 加密的密文；NULL = file 型
    file_name TEXT,                               -- 可选的 org_key 式封装文件名（密文，可空）
    file_path TEXT,                              -- type='file'：{data}/sends 下的裸文件名；NULL = text 型
    size_bytes INTEGER NOT NULL DEFAULT 0,       -- 密文体字节数（计入个人 Send 配额）
    password_hash TEXT,                           -- 可选访问口令的 Argon2id PHC 串（无口令 = NULL）
    max_access_count INTEGER NOT NULL DEFAULT 0,  -- 0 = 不限次
    access_count INTEGER NOT NULL DEFAULT 0,     -- 成功匿名访问计数（每次成功访问递增）
    expires_at TEXT,                              -- 访问截止（RFC3339，UTC）；NULL = 永久有效
    deletion_date TEXT,                           -- 清理截止（NULL = 回落到 expires_at）
    disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sends_account ON sends(account_id);
CREATE INDEX IF NOT EXISTS idx_sends_deletion ON sends(deletion_date);
-- 匿名访问热路径（/api/v1/sends/access/{id}）的限流/口令爆破记账表：
-- peer_ip = 对端 IP（ConnectInfo 优先，反代头次之，兜底 'unknown'）。
CREATE TABLE IF NOT EXISTS send_access_throttle (
    peer_ip TEXT PRIMARY KEY,
    consecutive_denials INTEGER NOT NULL DEFAULT 0,  -- 连续拒绝（口令/可用性拒绝）计数
    silence_until TEXT,                               -- 静默期截止（RFC3339）
    updated_at TEXT NOT NULL
);