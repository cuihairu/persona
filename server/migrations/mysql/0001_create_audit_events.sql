-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0001_create_audit_events.sql.
-- MySQL notes: TEXT columns cannot serve as PRIMARY/UNIQUE keys or plain
-- indexes, so key/cursor columns use VARCHAR; TEXT literal defaults must be
-- expression defaults (8.0.13+); partial indexes are unsupported — a plain
-- UNIQUE index already admits multiple NULL client_event_id rows (standard
-- NULL semantics), which matches the SQLite partial-index behavior.
-- persona-server 独立事件存储。
-- 与 core 身份库 schema 无关：本表只承载客户端上报的审计事件摘要
-- （action、资源类型、可选 ID、时间戳、成功标记），协议上不承载
-- 明文 secret 或密钥材料（见 docs/THREAT_MODEL.md 可选服务端边界）。
CREATE TABLE IF NOT EXISTS audit_events (
    id               VARCHAR(255) PRIMARY KEY,  -- server 分配 UUID v4
    client_event_id  VARCHAR(255),              -- 客户端幂等键（可空）
    user_id          VARCHAR(255),
    identity_id      VARCHAR(255),              -- UUID 字符串
    credential_id    VARCHAR(255),              -- UUID 字符串
    session_id       VARCHAR(255),
    action           VARCHAR(128) NOT NULL,     -- core AuditAction 的 snake_case 串
    resource_type    VARCHAR(128) NOT NULL,     -- core ResourceType 的 snake_case 串
    resource_id      TEXT,
    ip_address       VARCHAR(64),               -- 客户端自报，不可信
    user_agent       TEXT,                      -- 客户端自报，不可信
    success          BIGINT NOT NULL CHECK (success IN (0, 1)),
    error_message    TEXT,
    metadata         TEXT NOT NULL DEFAULT ('{}'),
    client_timestamp VARCHAR(64) NOT NULL,      -- RFC3339，客户端时钟（仅参考）
    received_at      VARCHAR(64) NOT NULL,      -- RFC3339，server 时钟
    received_at_ms   BIGINT NOT NULL            -- received_at 毫秒精度，游标/排序键
);

-- SIEM 拉取：按 (received_at_ms, id) 稳定游标翻页
CREATE INDEX idx_audit_events_order ON audit_events(received_at_ms, id);
CREATE INDEX idx_audit_events_action ON audit_events(action);
CREATE INDEX idx_audit_events_received_at ON audit_events(received_at);

-- 幂等去重：仅对非空 client_event_id 唯一（MySQL UNIQUE 允许多个 NULL，
-- 与 SQLite 部分唯一索引 WHERE client_event_id IS NOT NULL 同语义）；
-- 配合 INSERT IGNORE（方言层翻译 INSERT ... ON CONFLICT DO NOTHING）
CREATE UNIQUE INDEX uq_audit_events_client_event_id
    ON audit_events(client_event_id);
