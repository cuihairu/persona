-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0028_org_api_keys.sql.
-- MT-RT-001f (DR-11) 组织机器 API 密钥：见 sqlite 同名文件的注释。凭据不变：
-- client_secret 仅以 Argon2id PHC 落库，明文仅在建钥/轮换响应中返回一次；
-- 本表只承载组织管理元数据面的机器凭据，不含任何 vault 内容或密钥材料。
-- MySQL 键列需定长：id/外键 VARCHAR(255)、时间戳 VARCHAR(64) 表达式默认（同 0018 口径）。

CREATE TABLE IF NOT EXISTS org_api_keys (
    id VARCHAR(255) PRIMARY KEY,                  -- server 分配 UUID v4
    org_id VARCHAR(255) NOT NULL,
    name VARCHAR(255) NOT NULL,                   -- 运维可读名称（如 "ci-bot"）
    client_id VARCHAR(255) NOT NULL UNIQUE,       -- 公开身份标识（非秘密）
    secret_hash VARCHAR(255) NOT NULL,            -- client_secret 的 Argon2id PHC
    scopes VARCHAR(512) NOT NULL,                 -- 逗号分隔允许列表
    created_by VARCHAR(255) NOT NULL,             -- 建钥的 owner/admin account_id
    created_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    last_used_at VARCHAR(64),                     -- 最近一次成功机器调用
    revoked_at VARCHAR(64),                       -- 撤销时刻；非 NULL = 立即失效
    expires_at VARCHAR(64),                       -- 可选到期时刻（RFC3339）
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX idx_org_api_keys_org ON org_api_keys(org_id);
