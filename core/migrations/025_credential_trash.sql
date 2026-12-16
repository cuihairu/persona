-- Recycle-bin lifecycle is separate from archive/active state.
ALTER TABLE credentials ADD COLUMN deleted_at TEXT;
CREATE INDEX IF NOT EXISTS idx_credentials_deleted_at ON credentials(deleted_at);
