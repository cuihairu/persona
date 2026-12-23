-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0019_org_attachments.sql.
-- ORG-004 组织独立附件（MULTI_TENANT_ORG_DESIGN DR-11）。
-- 共享条目附件经 org_key / per-item key 加密后独立上传下载（服务端只见密文），
-- 大小计入 organizations.storage_quota_bytes 配额；deleted_at 软删 = 回收站
-- 语义（restore 还原 / purge 彻底清除，清除才释放配额计数——软删期间仍占额，
-- 防止「删了再传」绕过配额）。
-- 文件体存服务端数据目录（{data}/org-attachments/{org_id}/{id}.bin），本表只存
-- 元数据与完整性校验值。严格增量，relay 不建本表。

CREATE TABLE IF NOT EXISTS org_attachments (
    id TEXT PRIMARY KEY,                          -- server 分配 UUID v4
    org_id TEXT NOT NULL,
    collection_id TEXT,                           -- 所属集合（可空 = 未归类）
    item_id TEXT,                                 -- 客户端条目引用（服务端不透明）
    file_name TEXT NOT NULL,                      -- org_key 封装的文件名（密文）
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,                         -- 密文级完整性校验（下载 ETag）
    uploaded_by TEXT NOT NULL,                    -- account_id
    deleted_at TEXT,                              -- 回收站：非空 = 已软删
    created_at TEXT NOT NULL DEFAULT (to_char(timezone('UTC', now()), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    FOREIGN KEY (collection_id) REFERENCES collections(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_org_attachments_org ON org_attachments(org_id, deleted_at);
CREATE INDEX IF NOT EXISTS idx_org_attachments_item ON org_attachments(org_id, item_id);
