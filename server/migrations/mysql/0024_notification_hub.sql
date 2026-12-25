-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0024_notification_hub.sql.
-- MT-RT-001a 实时通知中心（MULTI_TENANT_ORG_DESIGN DR-9）：见 sqlite 同名文件的注释。
-- 零知识不变：只存 SHA-256 的 ticket 哈希，明文 ticket 从不落库。
-- MySQL 不支持 `CREATE INDEX IF NOT EXISTS`，故与同库其余迁移一致地裸建索引。

CREATE TABLE IF NOT EXISTS notification_tickets (
    ticket_hash VARCHAR(64) PRIMARY KEY,          -- SHA-256(ticket)，十六进制
    account_id VARCHAR(255) NOT NULL,             -- 持有该 ticket 的账号（由 Bearer 推导）
    expires_at VARCHAR(64) NOT NULL,              -- RFC3339；过期即失效
    consumed_at VARCHAR(64),                      -- 一次性消费的时刻（NULL = 尚未使用）
    created_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX idx_notification_tickets_expiry ON notification_tickets(expires_at);