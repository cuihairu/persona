-- ORG-004 / DR-11 同步回收站软删语义（`deleted_at`）。
-- 严格增量：仅在 sync_oplog 追加可空元数据列与索引，不动 credentials 本地表、
-- 不改 op CHECK 约束、不重写既有行。
-- 语义约定（E2EE 零知识不变：密文载荷仍是唯一内容载体）：
--   - op = 'put' 且 deleted_at IS NOT NULL：软删（移入回收站）。ciphertext 与
--     wrapped_item_key 必须非空保留，以便 restore 还原完整条目内容。
--   - op = 'put' 且 deleted_at IS NULL：正常写入 / 从回收站恢复（更高 lamport 胜出）。
--   - op = 'delete'（tombstone，payload 为 NULL）：硬删墓碑；purge（彻底清除）
--     写入新墓碑并物理删除该条目在本库内所有非墓碑载荷行，使密文不可恢复且
--     LWW 墓碑继续阻止离线旧版本复活。
-- collection_id = 组织集合 RBAC 绑定元数据（UUID 文本，非密文内容；与
-- org_attachments.collection_id 同口径），用于服务端在软删/恢复/purge 时按
-- 条目实际绑定集合校验 `manage` 权限（不信任请求方临时自报的集合）。

ALTER TABLE sync_oplog ADD COLUMN deleted_at TEXT;
ALTER TABLE sync_oplog ADD COLUMN collection_id TEXT;
CREATE INDEX idx_sync_oplog_trash ON sync_oplog(vault_type, vault_id, deleted_at);
