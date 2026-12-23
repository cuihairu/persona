-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0017_account_public_key.sql.
-- MT-003 账号级非对称密钥对（MULTI_TENANT_ORG_DESIGN DR-2）：
-- accounts.public_key 托管账号 X25519 公钥（32B，可空——既有账号与尚未
-- 初始化的账号为 NULL，由注册请求或 PUT /accounts/{id}/public-key
-- 一次性写入；组织两步入组的指纹核验以该公钥为锚，私钥永不出设备）。

ALTER TABLE accounts ADD COLUMN public_key BYTEA;
