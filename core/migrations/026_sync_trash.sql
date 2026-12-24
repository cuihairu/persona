-- Migration 026: ORG-004 / DR-11 soft-delete (`deleted_at`) sync metadata on local sync_oplog.
-- Additive only on the sync oplog transport table; local `credentials` schema and
-- `delete_credential` hard-delete behavior are intentionally unchanged.

ALTER TABLE sync_oplog ADD COLUMN deleted_at TEXT;
ALTER TABLE sync_oplog ADD COLUMN collection_id TEXT;
