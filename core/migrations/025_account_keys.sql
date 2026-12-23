-- MT-003 账号级 X25519 密钥对（MULTI_TENANT_ORG_DESIGN DR-2）：
-- 私钥经个人主密钥加密存本地库（ciphertext + wrapped_item_key，与凭据同构的
-- 双层信封），公钥托管服务端 accounts.public_key，并作为 sync item
-- （kind = account_key）随个人同步轨流转到账号的其他设备。

CREATE TABLE IF NOT EXISTS account_keys (
    account_id TEXT PRIMARY KEY,        -- 服务端账号 UUID
    item_id TEXT NOT NULL,              -- 同步项 id（UUID 字符串）
    public_key BLOB NOT NULL,           -- X25519 公钥（32B）
    ciphertext BLOB NOT NULL,           -- AccountKeySnapshot（item key 密封）
    wrapped_item_key BLOB NOT NULL,     -- 本地主密钥包裹的 item key
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_account_keys_item ON account_keys(item_id);
