use super::*;

/// Shared gate + session assembly for the sync command family (sync_now /
/// sync_conflicts_list / sync_conflict_resolve share the same order; factored
/// into a common helper since phase 3c): unlock check -> db_path -> local
/// device identity -> server credentials -> open database and migrate ->
/// travel-gate sampling -> open the local envelope to assemble the session.
/// Any failed step returns `Err(user-readable message)`; the command body
/// converts it at the boundary to `Ok(ApiResponse::error(...))` (it never
/// escapes).
///
/// The master key is not fetched here — it is a borrow tied to the service
/// guard and must stay in the command body in the same lock section as the
/// subsequent service calls; the lock is only briefly held here for the travel
/// sampling (the sampled value is Copy and independent of the session
/// lifetime).
///
/// Transport routing (Phase 2 cloud-drive dual track): `settings.sync.sync_transport`
/// decides which transport to assemble — `Server` = HTTP (the existing path is
/// unchanged), `Cloud` =
/// `open_cloud` (the cloud-drive folder is the transport; no server credentials needed).
pub(crate) async fn open_sync_session(
    state: &State<'_, AppState>,
) -> std::result::Result<HostSyncSession, String> {
    let (transport, cloud_dir) = sync_transport_config(state).await;
    match transport {
        persona_core::SyncTransport::Cloud => {
            let dir = cloud_dir.filter(|p| !p.trim().is_empty()).ok_or_else(|| {
                "Cloud drive folder is not configured; pick one in sync settings".to_string()
            })?;
            HostSyncSession::open_cloud(state, dir).await
        }
        persona_core::SyncTransport::Server => HostSyncSession::open_server(state).await,
    }
}

/// The transport choice from `settings.sync` (transport + cloud dir). A
/// config section that cannot be read (fresh vault) = default Server / no
/// cloud-drive folder.
pub(crate) async fn sync_transport_config(
    state: &State<'_, AppState>,
) -> (persona_core::SyncTransport, Option<String>) {
    match require_db_path(state).await {
        Some(db_path) => match read_sync_config(state, &db_path).await {
            Some(config) => (config.sync_transport, config.cloud_drive_dir),
            None => (persona_core::SyncTransport::default(), None),
        },
        None => (persona_core::SyncTransport::default(), None),
    }
}

/// Shared tail of session assembly: unlock gate -> db_path -> device identity
/// -> open DB and migrate -> travel-gate sampling. The only difference between
/// the two transports is the last step ("get remote + key_store"), which the
/// caller [`HostSyncSession`] supplies per variant.
async fn open_session_common(
    state: &State<'_, AppState>,
) -> std::result::Result<
    (
        String,
        persona_core::sync::device::DeviceIdentity,
        Database,
        Box<dyn Fn() -> bool + Send + Sync>,
    ),
    String,
> {
    if let Some(message) = require_unlocked(state).await {
        return Err(message);
    }
    let db_path = require_db_path(state)
        .await
        .ok_or_else(|| "Database path unavailable. Initialize the service first.".to_string())?;
    let identity = match local_device(state, &db_path).await {
        LocalDevice::Joined(identity) => identity,
        LocalDevice::Corrupted => {
            return Err("Stored device identity is corrupted; leave and re-join sync".to_string())
        }
        LocalDevice::NotJoined => return Err("This vault has not joined sync".to_string()),
    };
    let db = Database::from_file(&db_path)
        .await
        .map_err(|e| format!("Database connection failed: {e}"))?;
    db.migrate()
        .await
        .map_err(|e| format!("Database migration failed: {e}"))?;
    let service_guard = state.service.lock().await;
    let service = service_guard
        .as_ref()
        .ok_or_else(|| "Service not initialized".to_string())?;
    let travel_active = service
        .travel_mode_active()
        .await
        .map_err(|e| format!("Travel mode check failed: {e}"))?;
    drop(service_guard);
    Ok((db_path, identity, db, Box::new(move || travel_active)))
}

/// Host-side enum over the sessions assembled by either transport.
/// `SyncSession<R>` is a different concrete type per transport, while the four
/// commands sync_now/status/conflict-resolve do not care about the transport —
/// forward these methods, and route rotate (which needs the server admin plane)
/// separately via [`Self::into_server`].
pub(crate) enum HostSyncSession {
    Server(persona_core::sync::runtime::SyncSession<persona_core::sync::remote::HttpSyncRemote>),
    Cloud(persona_core::sync::runtime::SyncSession<persona_core::sync::remote::CloudDriveRemote>),
}

impl HostSyncSession {
    async fn open_server(state: &State<'_, AppState>) -> std::result::Result<Self, String> {
        let (_db_path, identity, db, travel) = open_session_common(state).await?;
        let (server_url, token) = sync_server_creds_for(state).await?;
        persona_core::sync::runtime::SyncSession::open(&db, &identity, &server_url, &token, travel)
            .await
            .map(Self::Server)
            .map_err(|e| format!("Sync session failed: {e}"))
    }

    async fn open_cloud(
        state: &State<'_, AppState>,
        dir: String,
    ) -> std::result::Result<Self, String> {
        let (_db_path, identity, db, travel) = open_session_common(state).await?;
        persona_core::sync::runtime::SyncSession::open_cloud(&db, &identity, dir, travel)
            .await
            .map(Self::Cloud)
            .map_err(|e| format!("Sync session failed: {e}"))
    }

    /// The server session (rotate-only: it needs the HTTP admin plane). A
    /// cloud-drive session cannot be produced here — the caller should check the
    /// transport choice before deciding whether to attempt rotate.
    fn into_server(
        self,
    ) -> std::result::Result<
        persona_core::sync::runtime::SyncSession<persona_core::sync::remote::HttpSyncRemote>,
        String,
    > {
        match self {
            Self::Server(session) => Ok(session),
            Self::Cloud(_) => Err("Group key rotation requires the server transport".to_string()),
        }
    }

    /// Which transport the session actually uses. Used for classifying failure
    /// reasons ([`sync_failure`]): when opening the session fails there is no
    /// session to ask, so the transport read from configuration is used;
    /// failures inside the cycle use the session itself.
    fn transport(&self) -> persona_core::SyncTransport {
        match self {
            Self::Server(_) => persona_core::SyncTransport::Server,
            Self::Cloud(_) => persona_core::SyncTransport::Cloud,
        }
    }

    async fn backfill_existing(
        &self,
        master: &persona_core::crypto::encryption::EncryptionService,
    ) -> persona_core::Result<u64> {
        match self {
            Self::Server(session) => session.backfill_existing(master).await,
            Self::Cloud(session) => session.backfill_existing(master).await,
        }
    }

    async fn run_cycle(
        &self,
        master: &persona_core::crypto::encryption::EncryptionService,
    ) -> persona_core::Result<persona_core::sync::runtime::SyncNowReport> {
        match self {
            Self::Server(session) => session.run_cycle(master).await,
            Self::Cloud(session) => session.run_cycle(master).await,
        }
    }

    async fn status(&self) -> persona_core::Result<persona_core::sync::engine::SyncStatusReport> {
        match self {
            Self::Server(session) => session.status().await,
            Self::Cloud(session) => session.status().await,
        }
    }

    async fn list_conflicts(
        &self,
    ) -> persona_core::Result<Vec<persona_core::sync::resolve::ConflictEntry>> {
        match self {
            Self::Server(session) => session.list_conflicts().await,
            Self::Cloud(session) => session.list_conflicts().await,
        }
    }

    async fn resolve_conflict(
        &self,
        master: &persona_core::crypto::encryption::EncryptionService,
        item_id: uuid::Uuid,
        adopt_op_id: uuid::Uuid,
    ) -> persona_core::Result<()> {
        match self {
            Self::Server(session) => session.resolve_conflict(master, item_id, adopt_op_id).await,
            Self::Cloud(session) => session.resolve_conflict(master, item_id, adopt_op_id).await,
        }
    }

    /// The capture seam (transport-agnostic: both sides' `OplogCapture<R>`
    /// implement the `SyncCapture` trait object, and the service slot only
    /// accepts a trait object).
    fn capture(&self) -> std::sync::Arc<dyn persona_core::sync::capture::SyncCapture> {
        match self {
            Self::Server(session) => session.capture(),
            Self::Cloud(session) => session.capture(),
        }
    }
}

/// The structured cause of a failed sync cycle (CLOUD_DRIVE_SYNC §9.4): the UI
/// must present "cloud folder unavailable" and "server unreachable" distinctly —
/// the two have different fixes (point at an existing cloud folder / check OS
/// cloud proxy distribution vs. check the server URL and token). The
/// discrimination is structural: on the sync path
/// [`persona_core::PersonaError::Io`] is the only transport-layer I/O failure
/// variant (cloud = folder read/write, server = HTTP request), and the host has
/// already read the transport choice — two axes to locate it. What is checked is
/// that variant's stable Display prefix (`#[error("IO operation failed: …")]`),
/// not arbitrary text parsing.
pub(crate) struct SyncFailure {
    /// Machine-readable error code (written into `ApiResponse.error_code`);
    /// None = no dedicated code.
    pub code: Option<&'static str>,
    pub message: String,
}

impl std::fmt::Display for SyncFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Build a [`SyncFailure`] from the transport choice + error message. The
/// stable display prefix of `PersonaError::Io` filters "transport-layer I/O
/// failure" out from other failures such as crypto/database/validation, and
/// the transport choice then decides which side it is attributed to.
pub(crate) fn sync_failure(transport: persona_core::SyncTransport, message: String) -> SyncFailure {
    let code = message
        .contains("IO operation failed")
        .then_some(match transport {
            persona_core::SyncTransport::Server => "SYNC_SERVER_UNREACHABLE",
            persona_core::SyncTransport::Cloud => "SYNC_CLOUD_FOLDER_UNAVAILABLE",
        });
    SyncFailure { code, message }
}

/// The host orchestration body of one sync cycle (shared by the `sync_now`
/// command and the cloud-drive watcher): assemble the session (per the current
/// transport) -> backfill existing data -> pull/materialize/push -> attach the
/// capture seam to the service. Protocol/cryptography/orchestration all live in
/// core `SyncSession`; this only does host orchestration. Returns
/// `Err(SyncFailure)` without converting to ApiResponse — the command body
/// converts at the boundary, and the watcher just logs it.
pub(crate) async fn sync_cycle_once(
    state: &State<'_, AppState>,
) -> std::result::Result<SyncNowReport, SyncFailure> {
    let transport = sync_transport_config(state).await.0;
    let session = open_sync_session(state)
        .await
        .map_err(|message| sync_failure(transport, message))?;
    let transport = session.transport();
    let service_guard = state.service.lock().await;
    let service = service_guard
        .as_ref()
        .ok_or_else(|| sync_failure(transport, "Service not initialized".to_string()))?;
    let master = service
        .get_master_encryption_service()
        .map_err(|e| sync_failure(transport, e.to_string()))?;

    let backfilled = session
        .backfill_existing(master)
        .await
        .map_err(|e| sync_failure(transport, format!("Sync backfill failed: {e}")))?;
    let mut report = session
        .run_cycle(master)
        .await
        .map_err(|e| sync_failure(transport, format!("Sync cycle failed: {e}")))?;
    report.backfilled = backfilled;

    service.attach_sync_capture(Some(session.capture())).await;
    Ok(SyncNowReport::from(report))
}

/// Sync now (the host entry point of E2EE sync phase 3b): open the local
/// envelope to assemble the session -> backfill existing data -> the
/// pull/materialize/push cycle -> attach the capture seam to the service
/// (after which local writes land in the oplog automatically).
/// Protocol/cryptography/orchestration all live in core `SyncSession`; this
/// only does host orchestration — the gate runs via `open_sync_session`, and the
/// master borrow plus capture-seam attachment stay inside this command's lock
/// section.
#[command]
pub async fn sync_now(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SyncNowReport>, String> {
    match sync_cycle_once(&state).await {
        Ok(report) => Ok(ApiResponse::success(report)),
        Err(failure) => Ok(match failure.code {
            Some(code) => ApiResponse::error_with_code(code.to_string(), failure.message),
            None => ApiResponse::error(failure.message),
        }),
    }
}

/// Sync status snapshot (sync-group-mode §2.5.5): group latest version /
/// local synced watermark / N entries behind / N entries pending push / last
/// sync time. Read-only and runs no cycle — "sync now" is still sync_now.
/// Same gate as sync_now (unlocked and joined; the head query goes to the
/// server, and when the server is unreachable the error is reported honestly
/// rather than falsely claiming "already up to date").
#[command]
pub async fn sync_status(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SyncStatusInfo>, String> {
    let session = match open_sync_session(&state).await {
        Ok(session) => session,
        Err(message) => return Ok(ApiResponse::error(message)),
    };
    match session.status().await {
        Ok(report) => Ok(ApiResponse::success(SyncStatusInfo::from(report))),
        Err(e) => Ok(ApiResponse::error(format!("Sync status failed: {e}"))),
    }
}

/// Group key rotation (E2EE sync phase 3d): swap envelopes + full re-wrap —
/// the safety operation that actually closes the loop for device revocation.
/// The core flow lives in core `SyncSession::rotate_group_key`; this only does
/// host orchestration. Honesty boundaries (the frontend confirm dialog must
/// state them; see the core docs): devices that are kept should "sync now"
/// before rotation; unresolved conflict replicas leave the resolution view along
/// with the re-wrap; concurrent rotations are mutually excluded by an epoch
/// optimistic lock (2026-09-24) — the later one gets the CONCURRENT_CONFLICT
/// error code and can retry after re-reading the status.
#[command]
pub async fn sync_rotate(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SyncRotateReport>, String> {
    if let Some(msg) = sync_ruling_denial(persona_core::authz::AuthzAction::Update) {
        return Ok(ApiResponse::error(format!("Sync rotation denied: {msg}")));
    }
    let session = match open_sync_session(&state).await {
        Ok(session) => session,
        Err(message) => return Ok(ApiResponse::error(message)),
    };
    // The cloud-drive transport has no admin plane to swap all envelopes
    // (rotation = envelope swap + full re-wrap, which the server arbitrates with
    // the epoch optimistic lock) — report this honestly; registered under
    // CLOUD_DRIVE_SYNC §9.
    let session = match session.into_server() {
        Ok(session) => session,
        Err(message) => return Ok(ApiResponse::error(message)),
    };
    let (server_url, token) = match sync_server_creds_for(&state).await {
        Ok(creds) => creds,
        Err(message) => return Ok(ApiResponse::error(message)),
    };
    let admin = match persona_core::sync::remote::SyncAdminApi::new(&server_url, &token) {
        Ok(admin) => admin,
        Err(e) => return Ok(ApiResponse::error(format!("Sync admin unavailable: {e}"))),
    };
    let service_guard = state.service.lock().await;
    let master = sync_master_or_return!(service_guard);

    match session.rotate_group_key(master, &admin).await {
        Ok(report) => Ok(ApiResponse::success(SyncRotateReport::from(report))),
        Err(e) => {
            // A concurrent-rotation 409 surfaces via
            // PersonaError::ConcurrentConflict as the CONCURRENT_CONFLICT code
            // (so the frontend can branch on it); everything else has no
            // dedicated code
            let (code, msg) = map_persona_error(&e);
            match code {
                Some(code) => Ok(ApiResponse::error_with_code(
                    code,
                    format!("Group key rotation failed: {msg}"),
                )),
                None => Ok(ApiResponse::error(format!(
                    "Group key rotation failed: {msg}"
                ))),
            }
        }
    }
}

/// Conflict resolution list (E2EE sync phase 3c): all entries awaiting
/// resolution (the primary copy plus a decrypted snapshot of each replica).
/// Read-only, changes no state; entries whose replica is corrupted are skipped
/// entirely (they stay in the oplog without blocking the rest of the display).
#[command]
pub async fn sync_conflicts_list(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<Vec<SyncConflictEntry>>, String> {
    let session = match open_sync_session(&state).await {
        Ok(session) => session,
        Err(message) => return Ok(ApiResponse::error(message)),
    };
    // No master borrow: list's decryption goes through the group key (obtained
    // by opening the envelope during session assembly) and only the unlock gate
    // is required; differs from resolve (which needs master to re-wrap the item key).

    match session.list_conflicts().await {
        Ok(entries) => Ok(ApiResponse::success(
            entries.into_iter().map(SyncConflictEntry::from).collect(),
        )),
        Err(e) => Ok(ApiResponse::error(format!(
            "Failed to list sync conflicts: {e}"
        ))),
    }
}

/// Resolve a conflict (E2EE sync phase 3c): adopt one replica — write it into
/// the main vault per the replica content (put reuses its payload bytes /
/// delete removes the row), then re-book it with a fresh local lamport, and
/// the remaining versions are evicted from the resolution view. Adopting an
/// already-resolved op_id again returns an error
/// (NotFound; it is already outside the view).
#[command]
pub async fn sync_conflict_resolve(
    item_id: String,
    adopt_op_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    let item = match uuid::Uuid::parse_str(item_id.trim()) {
        Ok(item) => item,
        Err(_) => return Ok(ApiResponse::error("Malformed item id".to_string())),
    };
    let adopt = match uuid::Uuid::parse_str(adopt_op_id.trim()) {
        Ok(adopt) => adopt,
        Err(_) => return Ok(ApiResponse::error("Malformed conflict op id".to_string())),
    };
    let session = match open_sync_session(&state).await {
        Ok(session) => session,
        Err(message) => return Ok(ApiResponse::error(message)),
    };
    let service_guard = state.service.lock().await;
    let master = sync_master_or_return!(service_guard);

    match session.resolve_conflict(master, item, adopt).await {
        Ok(()) => Ok(ApiResponse::success(true)),
        Err(e) => Ok(ApiResponse::error(format!(
            "Failed to resolve conflict: {e}"
        ))),
    }
}

#[cfg(test)]
mod sync_failure_tests {
    use super::sync_failure;

    /// Transport-layer I/O failures are attributed to the side chosen by the
    /// transport (CLOUD_DRIVE_SYNC §9.4)
    #[test]
    fn transport_io_failure_classifies_by_side() {
        let server = sync_failure(
            persona_core::SyncTransport::Server,
            "Sync cycle failed: IO operation failed: sync status request failed: timed out"
                .to_string(),
        );
        assert_eq!(server.code, Some("SYNC_SERVER_UNREACHABLE"));

        let cloud = sync_failure(
            persona_core::SyncTransport::Cloud,
            "Sync session failed: IO operation failed: create cloud drive dir failed: No such file"
                .to_string(),
        );
        assert_eq!(cloud.code, Some("SYNC_CLOUD_FOLDER_UNAVAILABLE"));
    }

    /// Gate-type failures (locked / not joined / folder not configured /
    /// service not initialized) get no classification: the UI keeps a generic
    /// message and does not falsely claim "server unreachable"
    #[test]
    fn non_transport_failures_have_no_code() {
        for message in [
            "Vault is locked: unlock to sync".to_string(),
            "Sync config not found".to_string(),
            "Service not initialized".to_string(),
        ] {
            for transport in [
                persona_core::SyncTransport::Server,
                persona_core::SyncTransport::Cloud,
            ] {
                let failure = sync_failure(transport, message.clone());
                assert_eq!(failure.code, None, "{message}");
            }
        }
    }

    /// The original message is kept for logging and generic display (Display prints only the message)
    #[test]
    fn failure_message_survives() {
        let failure = sync_failure(
            persona_core::SyncTransport::Cloud,
            "IO operation failed: read sync registry failed".to_string(),
        );
        assert_eq!(
            failure.to_string(),
            "IO operation failed: read sync registry failed"
        );
        assert_eq!(failure.code, Some("SYNC_CLOUD_FOLDER_UNAVAILABLE"));
    }
}
