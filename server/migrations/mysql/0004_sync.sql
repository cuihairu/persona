-- Engine: MySQL 8 (MT-DB-002). Mirrors sqlite/0004_sync.sql.
-- E2EE 同步：设备登记 / group key 信封 / oplog 中继（阶段 2 批 3，
-- E2EE_SYNC_DESIGN §5/§6，server/src/api/sync.rs）。
-- 服务器定位 = 纯中继 + 密文保管：信封与 oplog 载荷全部是密文字节，
-- 服务器盲存不解释；不做任何 LWW 胜负判定（DR-4）。
-- server 侧连接池 foreign_keys=false（state.rs 惯例），跨表关联为逻辑关联。

CREATE TABLE sync_devices (
    id VARCHAR(255) PRIMARY KEY,
    device_name VARCHAR(255) NOT NULL UNIQUE,
    public_key BLOB NOT NULL,          -- X25519 公钥（32B，DR-1）
    created_at VARCHAR(64) NOT NULL DEFAULT (
        CONCAT(
            DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'),
            LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3),
            'Z'
        )
    )
);

-- 每设备一个 group key 信封（persona-dev-env-1，80B）。「有信封 = 已授权」
-- 由信封存在性表达（§6）；重包（轮换/换钥）= 同 device_id UPSERT 覆盖。
CREATE TABLE sync_group_keys (
    device_id VARCHAR(255) PRIMARY KEY,
    envelope BLOB NOT NULL,
    sealed_by VARCHAR(255) NOT NULL,   -- 上传方设备名（审计用，非裁决依据）
    created_at VARCHAR(64) NOT NULL DEFAULT (
        CONCAT(
            DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'),
            LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3),
            'Z'
        )
    )
);

-- 服务器侧 oplog：到达顺序追加（seq），按 op_id 幂等（UNIQUE + INSERT ...
-- ON DUPLICATE KEY UPDATE 自赋值 no-op，方言层翻译 INSERT OR IGNORE）。
-- 不排序、不合并、不裁决冲突——pull 按 seq 增量转发。
CREATE TABLE sync_oplog (
    seq BIGINT PRIMARY KEY AUTO_INCREMENT,
    op_id VARCHAR(255) NOT NULL UNIQUE,
    item_id VARCHAR(255) NOT NULL,
    kind VARCHAR(64) NOT NULL,
    op VARCHAR(16) NOT NULL CHECK (op IN ('put', 'delete')),
    lamport BIGINT NOT NULL,
    device_id VARCHAR(255) NOT NULL,
    `timestamp` VARCHAR(64),           -- 客户端自报，仅展示，不参与任何排序
    ciphertext LONGBLOB,               -- put 必有；delete（tombstone）为 NULL
    wrapped_item_key LONGBLOB,         -- 同上
    received_at VARCHAR(64) NOT NULL DEFAULT (
        CONCAT(
            DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.'),
            LEFT(DATE_FORMAT(UTC_TIMESTAMP(3), '%f'), 3),
            'Z'
        )
    )
);

CREATE INDEX idx_sync_oplog_seq ON sync_oplog(seq);
CREATE INDEX idx_sync_oplog_item ON sync_oplog(item_id);
