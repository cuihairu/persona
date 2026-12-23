#[cfg(feature = "backup")]
use crate::travel::{TravelCounts, TravelStatus};
use crate::{
    auth::{
        AuthResult, AuthService, AutoLockEvent, AutoLockManager, BiometricPlatform,
        BiometricPrompt, BiometricProvider, MasterKeyService, MockBiometricProvider,
        MockRemoteAuthProvider, RemoteAuthChallenge, RemoteAuthProvider, RemoteAuthResult, Session,
        UserAuth,
    },
    authz::{
        authorize, denied_error, AuthzAction, AuthzContext, AuthzPrincipal, AuthzResource,
        ProtectionTier, TierProtectionPolicy,
    },
    breach::BreachChecker,
    connect::{ConnectItemType, ConnectTokenRow, ConnectTokenScope},
    crypto::{
        assert_passkey, random_bytes32, register_passkey, self_test_client_data, verify_assertion,
        EncryptionService, KeyHierarchy, Sha256Hasher, MASTER_KEY_PBKDF2_ITERATIONS,
    },
    custom_fields::{decode_custom_fields, encode_custom_fields, CUSTOM_FIELDS_METADATA_KEY},
    events::Emitter,
    health::{HealthIssue, HealthIssueKind, HealthReport, HealthScanConfig},
    models::{
        Attachment, AttachmentStats, AuditAction, AuditLog, ChangeHistory, ChangeHistoryQuery,
        ChangeHistoryStats, ChangeType, Credential, CredentialData, CredentialType, CustomField,
        EntityType, FaviconCacheEntry, Identity, IdentityType, PasskeyItem, ResourceType,
        SecurityLevel, MAX_HOSTS_PER_REQUEST,
    },
    password::{PasswordGenerator, PasswordGeneratorOptions},
    storage::{
        AttachmentManager, AttachmentRepository, AuditLogRepository, AuditLogStatistics, BlobStore,
        ChangeHistoryRepository, ConnectTokenRepository, CredentialRepository, Database,
        FaviconRepository, IdentityRepository, PasskeyRepository, Repository, UserAuthRepository,
        WorkspaceRepository, SECURITY_SENSITIVE_AUDIT_ACTIONS,
    },
    sync::capture::SyncCapture,
    sync::oplog::{ItemKind, OpType},
    sync::snapshot::{SyncItemSnapshot, SyncPasskeySnapshot},
    PersonaError, Result,
};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::RwLock;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use sqlx::Row;

mod account_key;
mod attachments;
mod audit;
mod auth;
mod connect;
mod credentials;
mod health;
mod history;
mod identity;
mod misc;
mod passkey;
mod session;
mod sync;
mod travel;

pub use self::audit::*;
#[allow(unused_imports)]
pub(crate) use self::auth::*;
pub use self::credentials::NewCredentialMetadata;
pub use self::misc::*;
pub use self::passkey::*;
pub use self::session::SessionRow;

/// High-level service for managing digital identities and credentials
pub struct PersonaService {
    auth_service: AuthService,
    master_key_service: MasterKeyService,
    identity_repo: IdentityRepository,
    credential_repo: CredentialRepository,
    passkey_repo: PasskeyRepository,
    user_auth_repo: UserAuthRepository,
    audit_repo: AuditLogRepository,
    change_history_repo: ChangeHistoryRepository,
    attachment_manager: Option<AttachmentManager>,
    /// favicon cache repository (not feature-gated: it only depends on sqlx; fetching needs `favicon`)
    favicon_repo: FaviconRepository,
    /// workspace settings repository (reads global configuration such as the password expiry policy)
    workspace_repo: WorkspaceRepository,
    /// database handle (cross-table transactions such as a master password change need a direct transaction)
    db: Database,
    /// AES-GCM service constructed from master key; used to wrap per-item keys
    master_encryption: Option<EncryptionService>,
    biometric_provider: Arc<dyn BiometricProvider>,
    remote_auth_provider: Arc<dyn RemoteAuthProvider>,
    auto_lock_timeout: Duration,
    last_activity: Mutex<Option<Instant>>,
    current_user: Option<Uuid>,
    /// Enhanced auto-lock manager
    auto_lock_manager: AutoLockManager,
    /// Current session ID for this service instance
    current_session_id: Arc<RwLock<Option<String>>>,
    /// Optional audit event reporter (`events::Emitter`; injected via `set_event_emitter`)
    event_emitter: Option<Emitter>,
    /// Connect token audit/`last_used` persistence throttle marks (key = token id or fingerprint
    /// prefix, value = window start). In-memory state, cleared on process restart — the
    /// semantics are anti-spam/bulk-write, not an access rate limit (limits belong to the host's
    /// HTTP layer).
    connect_audit_marks: Mutex<HashMap<String, Instant>>,
    /// Sync capture seam (E2EE_SYNC_DESIGN §5). `None` = sync not enabled, and the write path
    /// skips straight through (the same optional-component pattern as `attachment_manager`).
    sync_capture: RwLock<Option<Arc<dyn SyncCapture>>>,
    /// Which host arms the shared session row on a successful unlock (`desktop` | `cli` |
    /// `bridge` | `agent`; lands in `vault_sessions.armed_by`, ruling 3 write path). Hosts set
    /// it right after construction, before the first authenticate.
    session_armer: String,
    /// Per-tier protection policy (`V1-SEC-002`). In-memory, defaults to the
    /// v1 uniform baseline (every knob granted for every tier); hosts with a
    /// settings surface re-apply their stored config after construction.
    /// A sync mutex: the accessors are sync and the critical section is a
    /// single map operation (same shape as `connect_audit_marks`).
    tier_policies:
        std::sync::Mutex<std::collections::HashMap<ProtectionTier, TierProtectionPolicy>>,
    /// Fresh operation verifications for tier re-auth windows (`V1-SEC-003`):
    /// action label → the instant the caller authenticated for that action.
    /// The window check reads it, [`PersonaService::lock`] clears it — a
    /// locked vault carries no valid verification. Sync mutex, single map
    /// operations (same shape as `tier_policies`).
    operation_verifications:
        std::sync::Mutex<std::collections::HashMap<&'static str, std::time::Instant>>,
    /// Root-secret independent unlock state (`V1-SEC-005`): `false` until
    /// an independent master-password verification lifts the layer. An
    /// ordinary vault session never sets it — the main login path and the
    /// shared-row arm do not touch this flag; only
    /// [`PersonaService::unlock_root_secrets`] and the re-auth edges
    /// (verified password presentations after the session exists) do.
    /// Atomic: the accessors are sync single-flag operations, the same
    /// shape as the policy mutexes.
    root_secrets_unlocked: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
mod tests;
