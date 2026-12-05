//! Inactivity auto-lock surfaces of [`super::PersonaService`] (LAY-087):
//! timeout configuration, background monitoring, and per-session
//! activity/sensitive refresh.

use super::*;

impl PersonaService {
    /// Configure auto-lock timeout (seconds).
    ///
    /// Single-source discipline (V1-SESSION-005): the plain duration setter
    /// and [`Self::configure_auto_lock`] land in the same state — the
    /// manager-side monitor is synced here too (narrow update: only the
    /// inactivity field, the rest of the base config preserved), and the
    /// shared-row absolute cap derives from this same value at arm time.
    /// `Duration::MAX` (the "never" tier hosts pass, e.g. the CLI's
    /// 0→MAX mapping) maps to `u64::MAX`: the monitor's idle check can
    /// never fire, matching the local window that never expires.
    pub fn set_auto_lock_timeout(&mut self, timeout: std::time::Duration) {
        self.auto_lock_timeout = timeout;
        self.auto_lock_manager
            .set_inactivity_timeout_secs(timeout.as_secs());
    }

    /// Current inactivity auto-lock timeout in seconds.
    pub fn inactivity_timeout_secs(&self) -> u64 {
        self.auto_lock_timeout.as_secs()
    }

    /// Declare which host this process is, so a successful unlock arms the shared
    /// session row with the right `armed_by` tag (ruling 3 write path: `desktop` |
    /// `cli` | `bridge` | `agent`). Hosts call it right after construction, before
    /// the first authenticate. The default ("unknown") is honest but untagged —
    /// the contract's four hosts all declare themselves.
    pub fn set_session_armer(&mut self, source: &str) {
        self.session_armer = source.to_string();
    }

    /// Reset inactivity timer; call this after sensitive operations to keep the session alive.
    pub fn touch_activity(&self) {
        *self.last_activity.lock().unwrap() = Some(std::time::Instant::now());
    }

    /// Configure auto-lock settings
    pub async fn configure_auto_lock(&mut self, config: crate::auth::AutoLockConfig) -> Result<()> {
        // The "never" tier maps to Duration::MAX here too (V1-SESSION-005):
        // the plain-duration path (CLI's 0→MAX) and the config path must give
        // the same result for the same semantic value — 0 in the config means
        // "never auto-lock" (the manager keeps 0 = disabled, the monitor gate
        // never fires), while a 0 service-side duration would make
        // `is_unlocked` (elapsed < timeout) false forever: disabled becoming
        // always-locked is the trap both entry points must avoid.
        self.auto_lock_timeout = if config.inactivity_timeout_secs == 0 {
            Duration::MAX
        } else {
            Duration::from_secs(config.inactivity_timeout_secs)
        };
        // Sync into the manager (including require_reauth_sensitive / sensitive_operation_timeout_secs):
        // the manager cannot be rebuilt — a rebuild would drop the sessions it manages, its
        // background tasks, and its callbacks. Previously only the timeout copy was updated, so
        // the command layer's sensitive-operation re-auth toggle never took effect.
        self.auto_lock_manager.update_base_config(config);
        Ok(())
    }

    /// Register auto-lock event callback
    pub async fn register_auto_lock_callback(
        &self,
        callback: std::sync::Arc<dyn Fn(AutoLockEvent) + Send + Sync>,
    ) {
        self.auto_lock_manager.register_callback(callback).await;
    }

    /// Start background auto-lock monitoring
    pub async fn start_auto_lock_monitoring(&self) -> Result<()> {
        if let Some(user_id) = self.current_user {
            self.auto_lock_manager.set_current_user(user_id).await;
        }
        self.auto_lock_manager.start_background_monitoring().await;
        Ok(())
    }

    /// Stop background auto-lock monitoring
    pub async fn stop_auto_lock_monitoring(&self) {
        self.auto_lock_manager.stop_background_monitoring().await;
        self.auto_lock_manager.clear_current_user().await;
    }

    /// Force lock current session
    pub async fn force_lock_session(&self) -> Result<()> {
        let session_id_opt = {
            let current_session_id = self.current_session_id.read().await;
            current_session_id.clone()
        };

        if let Some(session_id) = session_id_opt {
            self.auto_lock_manager
                .lock_session(&session_id)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
        }
        Ok(())
    }

    /// Check if current session is auto-locked
    pub async fn is_session_locked(&self) -> bool {
        let session_id_opt = {
            let current_session_id = self.current_session_id.read().await;
            current_session_id.clone()
        };

        if let Some(session_id) = session_id_opt {
            !self.auto_lock_manager.is_session_valid(&session_id).await
        } else {
            // Legacy/bootstrapping flows can unlock the service without creating a session.
            // In that case we treat the service as "not auto-locked" and rely on the
            // in-memory `auto_lock_timeout` + `last_activity` checks.
            false
        }
    }

    /// Unlock current session after auto-lock
    pub async fn unlock_session(&self) -> Result<()> {
        let session_id_opt = {
            let current_session_id = self.current_session_id.read().await;
            current_session_id.clone()
        };

        if let Some(session_id) = session_id_opt {
            self.auto_lock_manager
                .unlock_session(&session_id)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
        }
        Ok(())
    }

    /// Get auto-lock statistics
    pub async fn get_auto_lock_statistics(&self) -> Result<crate::auth::AutoLockStatistics> {
        Ok(self.auto_lock_manager.get_statistics().await)
    }

    /// Get all sessions for current user
    pub async fn get_user_sessions(&self) -> Result<Vec<Session>> {
        if let Some(user_id) = self.current_user {
            let sessions = self
                .auto_lock_manager
                .get_user_sessions(&user_id.to_string())
                .await;
            Ok(sessions)
        } else {
            Ok(Vec::new())
        }
    }

    /// Update activity for auto-lock tracking
    pub(crate) async fn update_auto_lock_activity(&self) -> Result<()> {
        let session_id_opt = {
            let current_session_id = self.current_session_id.read().await;
            current_session_id.clone()
        };

        if let Some(session_id) = session_id_opt {
            self.auto_lock_manager
                .update_activity(&session_id)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
        }
        Ok(())
    }

    /// Sensitive-activity refresh on the Connect token surface (called per request by the
    /// connect-server auth middleware).
    ///
    /// A scoped token counts as re-auth: refreshes the sensitive and activity timers and lifts
    /// the sensitive timeout lock ([`AutoLockManager::refresh_sensitive`], no force-lock
    /// decision). A no-op when there is no session — an opportunistic refresh that changes no
    /// denial semantics. Without it, an unattended serve hits the `force_lock_sensitive` lock
    /// on its first ciphertext read 5 minutes after login, and the token surface has no
    /// re-auth entry point (observed as a 500).
    pub async fn mark_authorized_request(&self) -> Result<()> {
        let session_id = self.current_session_id.read().await.clone();
        let Some(session_id) = session_id else {
            return Ok(());
        };
        self.auto_lock_manager
            .refresh_sensitive(&session_id)
            .await
            .map_err(|e| anyhow::anyhow!(e))
    }

    /// Update sensitive activity for auto-lock tracking
    pub(crate) async fn update_sensitive_auto_lock_activity(&self) -> Result<()> {
        let session_id_opt = {
            let current_session_id = self.current_session_id.read().await;
            current_session_id.clone()
        };

        if let Some(session_id) = session_id_opt {
            self.auto_lock_manager
                .update_sensitive_activity(&session_id)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
        }
        Ok(())
    }
}
