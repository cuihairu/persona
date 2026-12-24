-- Migration 027: ORG-004 / DR-11 soft-delete marker on the LOCAL credential row.
--
-- A trashed (soft-deleted) credential keeps its encrypted payload and item
-- key so it can be restored byte-for-byte; only `deleted_at` is set. Rows
-- with `deleted_at IS NOT NULL` are excluded from every normal read face
-- (list / search / suggestions / fill) and are listed from the Trash rail
-- instead. A permanent purge deletes the row outright (the tombstone in the
-- sync oplog is what blocks an offline old version from reviving).
--
-- Additive only: existing rows stay `NULL` = active.

ALTER TABLE credentials ADD COLUMN deleted_at TEXT;

-- The Trash listing is the only face that reads these rows; keep it fast.
CREATE INDEX IF NOT EXISTS idx_credentials_deleted_at
    ON credentials(deleted_at) WHERE deleted_at IS NOT NULL;
