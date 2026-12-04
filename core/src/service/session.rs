use super::*;

impl PersonaService {
    /// Create a new Persona service instance
    pub async fn new(db: Database) -> Result<Self> {
        let audit_repo = AuditLogRepository::new(db.clone());
        let auto_lock_manager =
            AutoLockManager::with_basic_config(crate::auth::AutoLockConfig::default())
                .with_audit_repo(audit_repo.clone());

        Ok(Self {
            auth_service: AuthService::new(),
            master_key_service: MasterKeyService::new(),
            identity_repo: IdentityRepository::new(db.clone()),
            credential_repo: CredentialRepository::new(db.clone()),
            passkey_repo: PasskeyRepository::new(Arc::new(db.clone())),
            user_auth_repo: UserAuthRepository::new(db.clone()),
            audit_repo,
            change_history_repo: ChangeHistoryRepository::new(db.clone()),
            favicon_repo: FaviconRepository::new(db.clone()),
            workspace_repo: WorkspaceRepository::new(db.clone()),
            db,
            attachment_manager: None,
            master_encryption: None,
            biometric_provider: Arc::new(MockBiometricProvider::default()),
            remote_auth_provider: Arc::new(MockRemoteAuthProvider),
            auto_lock_timeout: Duration::from_secs(300),
            last_activity: Mutex::new(None),
            current_user: None,
            auto_lock_manager,
            current_session_id: Arc::new(RwLock::new(None)),
            event_emitter: None,
            connect_audit_marks: Mutex::new(HashMap::new()),
            sync_capture: RwLock::new(None),
            session_armer: String::from("unknown"),
            tier_policies: std::sync::Mutex::new(std::collections::HashMap::new()),
            operation_verifications: std::sync::Mutex::new(std::collections::HashMap::new()),
            root_secrets_unlocked: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Read the effective protection policy for a tier (`V1-SEC-002`): an
    /// unset tier falls back to the shipped per-tier default (every knob
    /// granted; the Sensitive tier carries the `V1-SEC-003` re-auth window).
    pub fn tier_protection_policy(&self, tier: ProtectionTier) -> TierProtectionPolicy {
        self.tier_policies
            .lock()
            .unwrap()
            .get(&tier)
            .cloned()
            .unwrap_or_else(|| TierProtectionPolicy::for_tier(tier))
    }

    /// Record a fresh verification for `action` (`V1-SEC-003`). The calling
    /// edge invokes this right after it authenticates the user for that
    /// operation (master-password re-auth, or a bridge user gesture): gates
    /// whose tier carries a re-auth window then accept the action until the
    /// window expires. The grant binds to the action only — not to a
    /// credential and not to other actions.
    ///
    /// The acceptance itself is the success outcome of the verification
    /// lifecycle (`V1-AUDIT-003`), so it records an `authz_reauth_granted`
    /// row alongside the in-memory grant — it is the single edge every face
    /// reaches, hence the one place the outcome needs recording.
    pub async fn record_operation_verification(&self, action: AuthzAction) {
        self.operation_verifications
            .lock()
            .unwrap()
            .insert(action.label(), std::time::Instant::now());
        self.log_reauth_ruling(
            &AuthzPrincipal::LocalSession,
            AuditAction::AuthzReauthGranted,
            action,
            None,
            None,
        )
        .await;
    }

    /// Whether `action` carries a verification no older than `window_secs`.
    pub(crate) fn operation_verification_fresh(
        &self,
        action: AuthzAction,
        window_secs: u64,
    ) -> bool {
        self.operation_verifications
            .lock()
            .unwrap()
            .get(action.label())
            .is_some_and(|t| t.elapsed() <= std::time::Duration::from_secs(window_secs))
    }

    /// Drop every operation verification (the lock path): a locked vault has
    /// no valid verification.
    fn clear_operation_verifications(&self) {
        self.operation_verifications.lock().unwrap().clear();
    }

    /// Configure a tier's protection policy (`V1-SEC-002`). In-memory: the
    /// v1 default grants every tier the full action set the ruling allows,
    /// and hosts with a settings surface re-apply their stored config after
    /// construction. Partial overrides: `None` fields keep their defaults.
    pub fn configure_tier_protection(&self, tier: ProtectionTier, policy: TierProtectionPolicy) {
        self.tier_policies.lock().unwrap().insert(tier, policy);
    }

    /// Reset a tier to the v1 uniform default.
    pub fn reset_tier_protection(&self, tier: ProtectionTier) {
        self.tier_policies.lock().unwrap().remove(&tier);
    }

    /// Whether the root-secret layer is lifted (`V1-SEC-005`). `false` until
    /// an independent master-password verification lifts it; a full vault
    /// lock sweeps it back down.
    pub fn root_secrets_unlocked(&self) -> bool {
        self.root_secrets_unlocked
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Lift the root-secret layer (`V1-SEC-005`). The calling edge invokes
    /// this right after a successful master-password verification at a
    /// re-auth surface — the main login path never calls it, so an ordinary
    /// vault session cannot unlock root-secret material.
    pub fn record_root_secret_unlock(&self) {
        self.root_secrets_unlocked
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Re-seal the root-secret layer (`V1-SEC-005`): the explicit re-lock
    /// edge. After it, the plaintext faces refuse again until the next
    /// independent verification.
    pub fn lock_root_secrets(&self) {
        self.root_secrets_unlocked
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }

    /// Root-secret tier gate (`V1-SEC-005`): Critical-tier material stays
    /// sealed even in an open session until the independent verification
    /// lifted the layer. Fail-closed for every principal — a locked root
    /// layer denies the plaintext faces outright, so no token or agent can
    /// bypass through an automation face. `action` names the refused face
    /// ("reveal" / "copy" / "fill" / "export") for the error message.
    pub(crate) fn ensure_root_secret_tier_open(
        &self,
        tier: ProtectionTier,
        action: &str,
    ) -> Result<()> {
        if matches!(tier, ProtectionTier::RootSecret) && !self.root_secrets_unlocked() {
            return Err(PersonaError::RootSecretLocked(format!(
                "{action} on {} material requires the independent root-secret verification",
                tier.label()
            ))
            .into());
        }
        Ok(())
    }

    /// Initialize attachment storage
    pub async fn init_attachment_storage<P: AsRef<Path>>(
        &mut self,
        storage_path: P,
        db: Database,
    ) -> Result<()> {
        let blob_store = BlobStore::new(storage_path);
        let attachment_repo = AttachmentRepository::new(db);
        let manager = AttachmentManager::new(attachment_repo, blob_store);
        manager.init().await?;
        self.attachment_manager = Some(manager);
        Ok(())
    }

    /// Initialize the service with a master password
    pub fn unlock(&mut self, master_password: &str, salt: &[u8]) -> Result<()> {
        let encryption_service = self
            .master_key_service
            .create_encryption_service(master_password, salt);
        self.master_encryption = Some(encryption_service);
        *self.last_activity.lock().unwrap() = Some(std::time::Instant::now());

        // Session management will be handled in authenticate method
        // For direct unlock, we don't create a session

        Ok(())
    }

    /// Lock the service — the single cleanup point hosts call into
    /// (V1-SESSION-004). One call sweeps everything a lock must clear:
    /// the manager-side session (Locked event + audit while the handle is
    /// still known), background monitoring, the session handle itself, the
    /// sync capture seam (it holds the group key), the shared cross-process
    /// row, and the local crypto context. Idempotent: on an already-locked
    /// service every step is a no-op (the shared row only transitions on
    /// active→locked, so a re-lock never bumps the epoch).
    ///
    /// Best-effort except the last step: a storage failure while writing the
    /// shared row is logged, never allowed to keep key material alive — the
    /// local clears at the bottom run unconditionally.
    pub async fn lock(&mut self) {
        let _ = self.force_lock_session().await;
        self.stop_auto_lock_monitoring().await;
        *self.current_session_id.write().await = None;
        self.attach_sync_capture(None).await;
        if let Err(e) = self.mark_session_locked().await {
            tracing::warn!("shared session row lock write failed: {e}");
        }
        self.master_encryption = None;
        *self.last_activity.lock().unwrap() = None;
        self.current_user = None;
        self.clear_operation_verifications();
        // A locked vault re-seals the root-secret layer (`V1-SEC-005`):
        // after the next unlock the material stays refused until the
        // independent verification happens again.
        self.lock_root_secrets();
    }

    /// Check if the service is unlocked
    pub fn is_unlocked(&self) -> bool {
        if let (Some(_), Some(last)) =
            (&self.master_encryption, *self.last_activity.lock().unwrap())
        {
            return last.elapsed() < self.auto_lock_timeout;
        }
        false
    }

    /// Replace the remote authentication provider (e.g., use the server implementation).
    pub fn set_remote_auth_provider(&mut self, provider: Arc<dyn RemoteAuthProvider>) {
        self.remote_auth_provider = provider;
    }

    /// Replace the biometric provider (desktop/mobile apps can inject real hooks).
    pub fn set_biometric_provider(&mut self, provider: Arc<dyn BiometricProvider>) {
        self.biometric_provider = provider;
    }

    /// Inject/remove the audit event reporter (`None` turns reporting off). The caller owns the
    /// emitter's `start()`/`stop()` lifecycle; `log_audit` only enqueues synchronously and never
    /// blocks.
    ///
    /// Propagates to [`AutoLockManager`] as well — its SessionLocked/Unlocked audits go through
    /// the same reporting chain once written to the database; hosts only deal with the service
    /// and need no separate wiring.
    pub fn set_event_emitter(&mut self, emitter: Option<Emitter>) {
        self.event_emitter = emitter.clone();
        self.auto_lock_manager.set_event_emitter(emitter);
    }

    /// Inject the sync capture seam (E2EE_SYNC_DESIGN §5). Called by the assembly layer
    /// (host/integration tests) after unlock: the service hands item-level write changes to the
    /// implementor, which wraps the group envelope and records them in the oplog. `None` = sync
    /// not enabled, and the write path skips with zero cost.
    ///
    /// No `&mut` needed: the capture seam is a runtime-swappable runtime attachment, with a
    /// different lifecycle from [`Self::set_event_emitter`] (which only needs to be injected at
    /// construction time).
    pub async fn attach_sync_capture(&self, capture: Option<Arc<dyn SyncCapture>>) {
        *self.sync_capture.write().await = capture;
    }

    /// Begin the SRP-like remote authentication handshake for a username.
    pub fn begin_remote_auth(&self, username: &str) -> Result<RemoteAuthChallenge> {
        self.remote_auth_provider.begin(username)
    }

    /// Finalize the remote authentication handshake, returning the remote result.
    pub fn finalize_remote_auth(
        &self,
        challenge: &RemoteAuthChallenge,
        client_proof: &str,
    ) -> Result<RemoteAuthResult> {
        self.remote_auth_provider.finalize(challenge, client_proof)
    }

    /// Check if a biometric unlock is possible on the active platform.
    pub fn biometric_available(&self, platform: Option<BiometricPlatform>) -> bool {
        self.biometric_provider.is_available(platform)
    }

    /// Attempt a biometric unlock flow (caller decides how to bind the result).
    pub fn authenticate_biometric(&self, prompt: &BiometricPrompt) -> Result<bool> {
        let result = self.biometric_provider.authenticate(prompt)?;
        Ok(result.verified)
    }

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

    /// Enhanced ensure unlocked with auto-lock check
    pub(crate) async fn ensure_unlocked_with_auto_lock(&self) -> Result<()> {
        if !self.is_unlocked() {
            return Err(PersonaError::AuthenticationFailed("Service is locked".to_string()).into());
        }

        if self.is_session_locked().await {
            return Err(
                PersonaError::AuthenticationFailed("Session is auto-locked".to_string()).into(),
            );
        }

        Ok(())
    }

    /// Whether re-auth is required for a sensitive operation based on inactivity.
    pub async fn needs_reauth(&self) -> bool {
        let session_id_opt = {
            let current_session_id = self.current_session_id.read().await;
            current_session_id.clone()
        };

        if let Some(session_id) = session_id_opt {
            self.auto_lock_manager
                .requires_sensitive_auth(&session_id)
                .await
        } else {
            false
        }
    }

    /// Ensure sensitive operations can proceed without re-authentication.
    pub(crate) async fn ensure_sensitive_operation_allowed(&self) -> Result<()> {
        self.ensure_unlocked_with_auto_lock().await?;
        if self.needs_reauth().await {
            // Dedicated error variant: clients (desktop/CLI) use it to pop the re-auth flow,
            // distinguishing it from an ordinary authentication failure.
            return Err(PersonaError::ReauthRequired(
                "Re-authentication required for sensitive operation".to_string(),
            )
            .into());
        }
        Ok(())
    }

    /// Unified authorization entry point (local session data plane). Pure policy decisions go
    /// through [`authz::authorize`]: Denied fails immediately; Export's `InteractionRequired` is
    /// fulfilled at the call edge (CLI confirmation / desktop dialog), and core does not prompt
    /// again. Stateful gates then keep guarding session lock / auto-lock / sensitive re-auth as
    /// before — the mechanism layer is unchanged; only the decision vocabulary is unified.
    ///
    /// Admin-surface operations (token creation/revocation, travel mode enter/exit) keep their
    /// existing sensitive gate; no data-plane verbs are introduced (write verbs are not settled;
    /// see the authz module comments).
    pub(crate) async fn ensure_authorized(
        &self,
        resource: &AuthzResource,
        action: AuthzAction,
    ) -> Result<()> {
        self.ensure_authorized_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            resource,
            action,
        )
        .await
    }

    /// The shared gate taking the caller's principal and context
    /// (`V1-AUTHZ-002`): local sessions, connect tokens and agent keys go
    /// through the same policy decision point ([`authz::authorize`], so each
    /// principal keeps its own limits — token scope, agent sign-only) and then
    /// the stateful gate that matches the principal class: a local session
    /// carries the process-local auto-lock / sensitive re-auth gates, while
    /// token and agent principals are guarded by the shared cross-process
    /// session row (the contract's A2 — after any host locks, every client's
    /// next protected request refuses, even one still holding credentials).
    /// Every refusal, and every Allow ruling outside the hot Read face, is
    /// recorded as a structured audit row (`V1-AUDIT-002`, see
    /// [`Self::log_authz_ruling`]).
    pub(crate) async fn ensure_authorized_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        resource: &AuthzResource,
        action: AuthzAction,
    ) -> Result<()> {
        let decision = authorize(principal, resource, action, &ctx);
        if let Some(err) = denied_error(&decision) {
            // `V1-AUDIT-002`: the ruling's own refusal — recorded with the
            // ruling's reason before the caller sees the error.
            self.log_authz_ruling(
                principal,
                resource,
                action,
                false,
                decision.audit_reason().map(str::to_string),
            )
            .await;
            return Err(err.into());
        }
        let stateful = match principal {
            AuthzPrincipal::LocalSession => self.ensure_sensitive_operation_allowed().await,
            AuthzPrincipal::ConnectToken { .. } | AuthzPrincipal::AgentKey { .. } => {
                self.ensure_shared_session_unlocked().await
            }
        };
        match &stateful {
            Err(err) => {
                // The principal's stateful gate refused (locked vault /
                // re-auth window / expired shared session): recorded with the
                // stateful gate's message as the reason. A re-auth demand is
                // a verification trigger (`V1-AUDIT-003`), not a denial — it
                // records itself as `authz_reauth_requested` so the
                // verification lifecycle keeps its own action family.
                if matches!(
                    err.downcast_ref::<PersonaError>(),
                    Some(PersonaError::ReauthRequired(_))
                ) {
                    self.log_reauth_ruling(
                        principal,
                        AuditAction::AuthzReauthRequested,
                        action,
                        None,
                        Some(err.to_string()),
                    )
                    .await;
                } else {
                    self.log_authz_ruling(
                        principal,
                        resource,
                        action,
                        false,
                        Some(err.to_string()),
                    )
                    .await;
                }
            }
            Ok(()) => {
                // Plain Allow: recorded except the hot Read face (per-keystroke
                // suggestion/detail reads would flood the log; Read refusals
                // still land above, and the connect token plane keeps its own
                // throttled scope-denial rows).
                if matches!(decision, crate::authz::AuthzDecision::Allowed)
                    && action != AuthzAction::Read
                {
                    self.log_authz_ruling(principal, resource, action, true, None)
                        .await;
                }
            }
        }
        stateful
    }

    pub(crate) fn ensure_unlocked(&self) -> Result<()> {
        if !self.is_unlocked() {
            return Err(PersonaError::AuthenticationFailed("Service is locked".to_string()).into());
        }
        Ok(())
    }

    /// Master key encryption service (needed by host orchestration such as sync_now: backfill/run_cycle
    /// must unwrap item keys). Errs while the vault is locked.
    pub fn get_master_encryption_service(&self) -> Result<&EncryptionService> {
        self.master_encryption.as_ref().ok_or_else(|| {
            PersonaError::AuthenticationFailed("Service is locked".to_string()).into()
        })
    }
}

/// The shared cross-process session row (docs/src/design/session-contract.md,
/// ruling 3 / V1-SESSION-003). Session metadata only — no key material: the
/// local inactivity window stays process-local, this row is what every entry
/// point re-reads per request to agree on lock state, the transition epoch,
/// and the absolute deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    /// +1 on every state transition (unlock, or active→locked); re-locking an
    /// already-locked row is a no-op and must not bump it.
    pub unlock_epoch: i64,
    /// `false` = armed (active), `true` = locked.
    pub locked: bool,
    /// RFC3339 anchor of the last arm; the absolute deadline is
    /// `armed_at + absolute_timeout_secs` judged locally by every process's
    /// own clock (the armer does not need to stay alive).
    pub armed_at: Option<String>,
    /// Absolute cap copied from the configured timeout at arm time. The
    /// "never" tier is encoded as `i64::MAX` (the deadline never arrives).
    pub absolute_timeout_secs: i64,
    /// Observable snapshot of the active identity (semantic owner:
    /// V1-SESSION-002/006; the persistent authority stays
    /// `workspaces.active_identity_id`).
    pub identity_id: Option<String>,
    /// `desktop` | `cli` | `bridge` | `agent` — who last armed the session.
    pub armed_by: Option<String>,
    pub updated_at: String,
}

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

    /// V1-SESSION-006: set the active persona. Only a persona that exists in
    /// this vault is accepted; on a locked service or a validation failure the
    /// old value survives untouched (nothing has been written by then), and on
    /// success the workspace authority (`workspaces.active_identity_id`) and
    /// the shared-row snapshot (ruling 3, service layer is the only writer)
    /// move together in ONE transaction, followed by the contracted
    /// `identity_switched` audit — principal-tagged (V1-AUDIT-001) — whose
    /// emitter chain doubles as the state notification (the shared row itself
    /// is the cross-process observable).
    pub async fn set_active_identity(&self, identity_id: Uuid) -> Result<()> {
        self.ensure_unlocked_with_auto_lock().await?;
        self.touch_activity();
        self.update_auto_lock_activity().await?;

        if self.identity_repo.find_by_id(&identity_id).await?.is_none() {
            return Err(PersonaError::IdentityNotFound(identity_id.to_string()).into());
        }

        self.write_active_identity(Some(identity_id)).await?;
        self.log_audit_with_principal(
            AuditAction::IdentitySwitched,
            ResourceType::Identity,
            true,
            Some(identity_id),
            None,
            None,
            "local_session",
        )
        .await;
        Ok(())
    }

    /// V1-SESSION-006: clear the active persona — both surfaces in one
    /// transaction, audit + state notification as in
    /// [`Self::set_active_identity`].
    pub async fn clear_active_identity(&self) -> Result<()> {
        self.ensure_unlocked_with_auto_lock().await?;
        self.touch_activity();
        self.update_auto_lock_activity().await?;

        self.write_active_identity(None).await?;
        self.log_audit_with_principal(
            AuditAction::IdentitySwitched,
            ResourceType::Identity,
            true,
            None,
            None,
            None,
            "local_session",
        )
        .await;
        Ok(())
    }

    /// One-transaction write of both identity surfaces: the workspace
    /// authority row (current workspace = first workspace, the same
    /// convention auth/travel use) and the shared-row snapshot. Legacy vaults
    /// without the workspace v2 columns keep working: the workspace write is
    /// skipped and only the shared row moves.
    async fn write_active_identity(&self, identity_id: Option<Uuid>) -> Result<()> {
        let now = chrono::Utc::now().to_rfc3339();
        let workspace_id = Repository::find_all(&self.workspace_repo)
            .await?
            .first()
            .map(|ws| ws.id);
        let has_v2 = self.workspace_repo.has_workspace_v2().await?;

        let mut tx = self
            .db
            .pool()
            .begin()
            .await
            .map_err(|e| PersonaError::Database(e.to_string()))?;
        if has_v2 {
            if let Some(workspace_id) = workspace_id {
                sqlx::query(
                    "UPDATE workspaces SET active_identity_id = ?1, updated_at = ?2 WHERE id = ?3",
                )
                .bind(identity_id.map(|id| id.to_string()))
                .bind(&now)
                .bind(workspace_id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(|e| PersonaError::Database(e.to_string()))?;
            }
        }
        sqlx::query("UPDATE vault_sessions SET identity_id = ?1, updated_at = ?2 WHERE id = 1")
            .bind(identity_id.map(|id| id.to_string()))
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(|e| PersonaError::Database(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| PersonaError::Database(e.to_string()))?;
        Ok(())
    }
}
