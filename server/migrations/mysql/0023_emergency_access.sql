-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0023_emergency_access.sql.
-- MT-COLLAB-002 紧急访问（MULTI_TENANT_ORG_DESIGN DR-8）：见 sqlite 同名文件的注释。
-- 零知识不变：服务端只存受托人公钥可解的信封密文与状态元数据，不存明文/主密码。

CREATE TABLE IF NOT EXISTS emergency_access (
    id VARCHAR(255) PRIMARY KEY,                   -- server 分配 UUID v4
    grantor_id VARCHAR(255) NOT NULL,
    trustee_id VARCHAR(255) NOT NULL,
    mode VARCHAR(16) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'invited',
    wait_time_days BIGINT NOT NULL DEFAULT 7,
    trustee_key_fingerprint VARCHAR(128),
    key_envelope BLOB,
    invited_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    accepted_at VARCHAR(64),
    confirmed_at VARCHAR(64),
    initiated_at VARCHAR(64),
    approved_at VARCHAR(64),
    rejected_at VARCHAR(64),
    released_at VARCHAR(64),
    updated_at VARCHAR(64) NOT NULL DEFAULT (CONCAT(DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3), 'Z')),
    CHECK (mode IN ('view', 'takeover')),
    CHECK (status IN ('invited', 'accepted', 'confirmed', 'initiated', 'recovery_approved', 'rejected')),
    FOREIGN KEY (grantor_id) REFERENCES accounts(id) ON DELETE CASCADE,
    FOREIGN KEY (trustee_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX idx_emergency_access_grantor ON emergency_access(grantor_id);
CREATE INDEX idx_emergency_access_trustee ON emergency_access(trustee_id);
