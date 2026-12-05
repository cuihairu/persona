//! Construction, provider injection, and the unlock/lock lifecycle of
//! [`super::PersonaService`] (LAY-087). `lock` is the single cleanup point
//! hosts call into — its sweep order touches every sibling family and is
//! documented in the module root.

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
}
