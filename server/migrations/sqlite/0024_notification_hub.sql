-- MT-RT-001a 实时通知中心（MULTI_TENANT_ORG_DESIGN DR-9）。
-- `/api/v1/notifications/hub` 的 WebSocket 握手凭据表。Ticket 是一次性的
-- 短命握手令牌：POST /api/v1/notifications/ticket 由账号 Bearer 换发，
-- 客户端拿它升级 WebSocket 连接，换取后即被消费（consumed_at 写入），
-- 因此 ticket 只能用于一条连接。
-- 零知识/凭据不变：表里只有 SHA-256 的 ticket 哈希（与 oidc_access_tokens 的
-- token_hash 同一口径），明文 ticket 只存在于签发响应与升级请求中，从不落库；
-- 也没有任何 vault 内容、密钥材料或明文字段可存。
-- 本迁移严格增量（仅 CREATE TABLE / CREATE INDEX），不动既有表。
-- relay 不建本表（纯密文中继），故不入 RELAY_MIGRATION_VERSIONS。

CREATE TABLE IF NOT EXISTS notification_tickets (
    ticket_hash TEXT PRIMARY KEY,                -- SHA-256(ticket)，十六进制
    account_id TEXT NOT NULL,                    -- 持有该 ticket 的账号（由 Bearer 推导）
    expires_at TEXT NOT NULL,                    -- RFC3339；过期即失效
    consumed_at TEXT,                            -- 一次性消费的时刻（NULL = 尚未使用）
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_notification_tickets_expiry ON notification_tickets(expires_at);