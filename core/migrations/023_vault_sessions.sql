-- Shared cross-process session metadata (docs/src/design/session-contract.md,
-- ruling 3 / V1-SESSION-003): exactly one row per vault, re-read on every
-- request by every entry point. Local inactivity windows stay process-local
-- by design; this row carries only what all processes must observe together:
-- the lock state, the transition epoch, the absolute-deadline anchor
-- (armed_at + absolute_timeout_secs), the active-identity snapshot (semantic
-- owner: V1-SESSION-002/006), and who armed it. No key material ever lands
-- here.
CREATE TABLE vault_sessions (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    unlock_epoch INTEGER NOT NULL DEFAULT 0,
    locked INTEGER NOT NULL DEFAULT 1,
    armed_at TEXT,
    absolute_timeout_secs INTEGER NOT NULL DEFAULT 3600,
    identity_id TEXT,
    armed_by TEXT,
    updated_at TEXT NOT NULL
);

-- A fresh (or freshly upgraded) vault starts locked: every entry point's
-- first protected request sees the closed state until some process that
-- legitimately holds its own key material advances the row on unlock.
INSERT INTO vault_sessions (id, unlock_epoch, locked, updated_at)
VALUES (1, 0, 1, '1970-01-01T00:00:00+00:00');
