//! The shared cross-process session row of [`super::PersonaService`]
//! (LAY-087; docs/src/design/session-contract.md, ruling 3 / V1-SESSION-003
//! read and write halves, plus the bare-connection shape hosts without a
//! long-lived service use).

use super::*;

/// The shared row's absolute deadline (`armed_at + absolute_timeout_secs`) judged on
/// this process's own clock: `Some(deadline)` once it has passed. The "never" tier
/// is encoded as `i64::MAX` and never arrives (the saturation discipline added in
/// V1-SESSION-005), and a row that was never armed carries no deadline to fail on.
/// An unparseable anchor likewise carries no deadline to judge — the row's `locked`
/// flag, not its timestamp, is what fails closed.
fn absolute_deadline_expired(
    armed_at: &Option<String>,
    absolute_timeout_secs: i64,
) -> Option<String> {
    if absolute_timeout_secs <= 0 || absolute_timeout_secs == i64::MAX {
        return None;
    }
    let armed_at = chrono::DateTime::parse_from_rfc3339(armed_at.as_deref()?).ok()?;
    let deadline = armed_at.checked_add_signed(chrono::Duration::seconds(absolute_timeout_secs))?;
    (chrono::DateTime::parse_from_rfc3339(&chrono::Utc::now().to_rfc3339()).ok()? > deadline)
        .then(|| deadline.to_rfc3339())
}

/// Per-request re-read of the shared row against a bare connection (the
/// connection-free shape of [`PersonaService::observe_session_state`], shared
/// by the bare-connection gate below).
async fn observe_session_state_on(db: &Database) -> Result<SessionRow> {
    let row = sqlx::query_as::<
        _,
        (
            i64,
            i64,
            Option<String>,
            i64,
            Option<String>,
            Option<String>,
            String,
        ),
    >(
        "SELECT unlock_epoch, locked, armed_at, absolute_timeout_secs, identity_id,
                armed_by, updated_at
         FROM vault_sessions WHERE id = 1",
    )
    .fetch_one(db.pool())
    .await
    .map_err(|e| PersonaError::Database(e.to_string()))?;
    Ok(SessionRow {
        unlock_epoch: row.0,
        locked: row.1 != 0,
        armed_at: row.2,
        absolute_timeout_secs: row.3,
        identity_id: row.4,
        armed_by: row.5,
        updated_at: row.6,
    })
}

impl PersonaService {
    /// Per-request re-read of the shared session row — never cached (the
    /// same no-cache-window discipline the Connect token path already uses;
    /// no file watching is introduced).
    pub async fn observe_session_state(&self) -> Result<SessionRow> {
        observe_session_state_on(&self.db).await
    }

    /// Contract read side (ruling 3 / A2, `V1-SESSION-010..012`): does the shared
    /// row refuse this request?
    ///
    /// The unified predicate, evaluated on the shared half only — the process-local
    /// inactivity window is the reader's own `is_unlocked()`. A row locked by any
    /// host, or an arm whose absolute deadline has passed on this process's clock,
    /// refuses. The deadline is judged locally (the armer need not stay alive —
    /// ruling 4's safety net). Re-read per request, never cached.
    ///
    /// A vault without the `vault_sessions` table (predating migration 023) refuses
    /// nothing: there is no cross-process state to enforce yet, so hosts gating on
    /// this keep working on legacy vaults.
    pub async fn ensure_shared_session_unlocked(&self) -> Result<()> {
        Self::ensure_shared_session_unlocked_on(&self.db).await
    }

    /// [`Self::ensure_shared_session_unlocked`] against a bare connection: the
    /// shape hosts whose service does not live across requests use. The SSH
    /// agent keeps only the database it opened at key load (its audit
    /// connection) — the shared row is read through it on every signing
    /// request, never cached, so a lock set by any host applies to the agent's
    /// next sign even though the keys themselves are already in memory.
    pub async fn ensure_shared_session_unlocked_on(db: &Database) -> Result<()> {
        let present: (i64,) = sqlx::query_as(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'vault_sessions'",
        )
        .fetch_one(db.pool())
        .await
        .map_err(|e| PersonaError::Database(e.to_string()))?;
        if present.0 == 0 {
            return Ok(());
        }
        let row = observe_session_state_on(db).await?;
        let armer = row
            .armed_by
            .clone()
            .unwrap_or_else(|| "another client".to_string());
        // The migration seed (locked, epoch 0, never armed) is the pre-session
        // bootstrap state, not a lock someone set: nothing has ever been armed to
        // protect, and the first successful unlock is what creates the session.
        // Only an armed row that a host later locked (or let expire) refuses.
        let bootstrap = row.unlock_epoch == 0 && row.armed_at.is_none();
        let verdict = if row.locked && !bootstrap {
            Some(format!("locked, its session was armed by `{armer}`"))
        } else if !row.locked {
            absolute_deadline_expired(&row.armed_at, row.absolute_timeout_secs)
                .map(|at| format!("past its absolute deadline ({at}) armed by `{armer}`"))
        } else {
            None
        };
        let Some(verdict) = verdict else {
            return Ok(());
        };
        Err(PersonaError::VaultLocked(format!(
            "The vault is {verdict}. A session lock applies to every client, even \
             one still holding its password source; unlock it again in any client \
             that has the master password, then retry.",
        ))
        .into())
    }

    /// Arm the shared row for this process's own successful unlock (the write
    /// half of ruling 3, called from the converged unlock entries in `auth.rs`).
    /// Best-effort, mirroring `lock()`: the row is session metadata, so a write
    /// failure is logged and never turned into a failed login for a correct
    /// password.
    pub(crate) async fn arm_shared_session(&self) {
        if let Err(e) = self.advance_unlocked_session(&self.session_armer).await {
            tracing::warn!("shared session row arm write failed: {e}");
        }
    }

    /// Advance the shared row on unlock (ruling 3 write path): epoch + 1,
    /// `locked = 0`, arm from now with the configured absolute cap, record
    /// the armer. Last writer wins — concurrent unlocks are benign because
    /// each process holds its own key material and never the other's.
    pub async fn advance_unlocked_session(&self, armed_by: &str) -> Result<()> {
        let now = chrono::Utc::now().to_rfc3339();
        // The "never" auto-lock tier must never expire: encode the absolute
        // cap as i64::MAX so the deadline predicate can never fire. The
        // Duration::MAX encoding hosts pass saturates here too (u64::MAX as
        // i64 would wrap negative — an armed row that expires immediately).
        let secs = self.auto_lock_timeout.as_secs();
        let timeout_secs = if secs == 0 {
            i64::MAX
        } else {
            i64::try_from(secs).unwrap_or(i64::MAX)
        };
        sqlx::query(
            "INSERT INTO vault_sessions
                (id, unlock_epoch, locked, armed_at, absolute_timeout_secs, armed_by, updated_at)
             VALUES (1, 1, 0, ?1, ?2, ?3, ?1)
             ON CONFLICT(id) DO UPDATE SET
                unlock_epoch = vault_sessions.unlock_epoch + 1,
                locked = 0,
                armed_at = excluded.armed_at,
                absolute_timeout_secs = excluded.absolute_timeout_secs,
                armed_by = excluded.armed_by,
                updated_at = excluded.updated_at",
        )
        .bind(&now)
        .bind(timeout_secs)
        .bind(armed_by)
        .execute(self.db.pool())
        .await
        .map_err(|e| PersonaError::Database(e.to_string()))?;
        Ok(())
    }

    /// Write the locked state (ruling 3 write path). Only an active→locked
    /// transition bumps the epoch — the `WHERE locked = 0` guard makes
    /// repeated lock calls idempotent no-ops (V1-SESSION-004's contract).
    pub async fn mark_session_locked(&self) -> Result<()> {
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "UPDATE vault_sessions
             SET unlock_epoch = unlock_epoch + 1, locked = 1, updated_at = ?1
             WHERE id = 1 AND locked = 0",
        )
        .bind(&now)
        .execute(self.db.pool())
        .await
        .map_err(|e| PersonaError::Database(e.to_string()))?;
        Ok(())
    }
}
