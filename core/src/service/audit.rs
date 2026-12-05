use super::*;

/// Audit log query conditions.
///
/// All conditions are AND-combined: the service layer first fetches rows using the most
/// selective database query, then filters the remaining conditions in memory, and
/// finally truncates with `limit`.
#[derive(Debug, Clone, Default)]
pub struct AuditLogQuery {
    pub user_id: Option<String>,
    pub identity_id: Option<Uuid>,
    pub action: Option<AuditAction>,
    pub failures_only: bool,
    pub security_sensitive_only: bool,
    pub time_range: Option<(chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>)>,
    /// Maximum number of rows to return (the first N rows, newest first)
    pub limit: Option<usize>,
}

/// Payload of one Connect token lifecycle audit row (`V1-AUDIT-004`); grouped
/// so the single builder stays under the argument-count lint.
pub(crate) struct ConnectTokenAuditEvent<'a> {
    pub action: AuditAction,
    pub success: bool,
    pub actor: &'a str,
    pub token_id: Option<Uuid>,
    pub fingerprint: &'a str,
    pub bound_principal: Option<&'a str>,
    pub reason: Option<String>,
}

impl PersonaService {
    /// Query audit logs (descending by time). Requires the service to be unlocked.
    ///
    /// All conditions are AND-combined: the service layer first uses the most selective
    /// database query, then filters the remaining conditions in memory.
    pub async fn query_audit_logs(&self, query: AuditLogQuery) -> Result<Vec<AuditLog>> {
        self.ensure_unlocked_with_auto_lock().await?;

        let mut logs = if let Some(user_id) = query.user_id.clone() {
            self.audit_repo.find_by_user(&user_id).await?
        } else if let Some(identity_id) = query.identity_id {
            self.audit_repo.find_by_identity(&identity_id).await?
        } else if let Some(action) = query.action.clone() {
            self.audit_repo.find_by_action(&action).await?
        } else if query.failures_only {
            self.audit_repo.find_failures().await?
        } else if query.security_sensitive_only {
            self.audit_repo.find_security_sensitive().await?
        } else if let Some((start, end)) = query.time_range {
            self.audit_repo.find_by_time_range(start, end).await?
        } else {
            self.audit_repo.find_all().await?
        };

        logs.retain(|log| {
            query
                .user_id
                .as_ref()
                .is_none_or(|u| log.user_id.as_ref() == Some(u))
                && query
                    .identity_id
                    .is_none_or(|id| log.identity_id == Some(id))
                && query
                    .action
                    .as_ref()
                    .is_none_or(|a| log.action.to_string() == a.to_string())
                && (!query.failures_only || !log.success)
                && (!query.security_sensitive_only
                    || SECURITY_SENSITIVE_AUDIT_ACTIONS.contains(&log.action.to_string().as_str()))
        });

        if let Some((start, end)) = query.time_range {
            logs.retain(|log| log.timestamp >= start && log.timestamp <= end);
        }

        if let Some(limit) = query.limit {
            logs.truncate(limit);
        }

        Ok(logs)
    }

    /// Audit statistics (total count / failed operations / recent logins / active users)
    pub async fn audit_log_statistics(&self) -> Result<AuditLogStatistics> {
        self.ensure_unlocked_with_auto_lock().await?;
        self.audit_repo.get_statistics().await
    }

    /// Clean up audit logs older than the retention period, returning the number of deleted rows
    pub async fn cleanup_audit_logs(&self, retain_days: u32) -> Result<u64> {
        self.ensure_unlocked_with_auto_lock().await?;
        self.audit_repo.cleanup_old_logs(retain_days).await
    }

    pub(crate) async fn log_audit(
        &self,
        action: AuditAction,
        resource_type: ResourceType,
        success: bool,
        identity_or_cred: Option<Uuid>,
        identity_id: Option<Uuid>,
        error: Option<String>,
    ) {
        self.log_audit_with_metadata(
            action,
            resource_type,
            success,
            identity_or_cred,
            identity_id,
            error,
            None,
        )
        .await;
    }

    /// Same as [`Self::log_audit`] plus one free-form metadata pair (see
    /// [`AuditLog::with_metadata`]); used e.g. to distinguish which trust
    /// path performed a passkey assertion (`via=extension` / `os_provider`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn log_audit_with_metadata(
        &self,
        action: AuditAction,
        resource_type: ResourceType,
        success: bool,
        identity_or_cred: Option<Uuid>,
        identity_id: Option<Uuid>,
        error: Option<String>,
        metadata: Option<(&'static str, String)>,
    ) {
        let mut log = AuditLog::new(action.clone(), resource_type, success)
            .with_user_id(self.current_user.map(|u| u.to_string()))
            .with_error_message(error);
        if let Some((key, value)) = metadata {
            log = log.with_metadata(key.to_string(), value);
        }
        let log = apply_resource_reference(log, &action, identity_or_cred, identity_id);
        self.write_audit_row(log).await;
    }

    /// Same as [`Self::log_audit`] plus the structured ruling principal
    /// (V1-AUDIT-001): the caller-class label ("local_session", ...) is
    /// recorded with the event so authorization-relevant actions stay
    /// attributable (V1-SESSION-006 uses it for the persona switch surface).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn log_audit_with_principal(
        &self,
        action: AuditAction,
        resource_type: ResourceType,
        success: bool,
        identity_or_cred: Option<Uuid>,
        identity_id: Option<Uuid>,
        error: Option<String>,
        principal: &str,
    ) {
        let log = AuditLog::new(action.clone(), resource_type, success)
            .with_user_id(self.current_user.map(|u| u.to_string()))
            .with_error_message(error)
            .with_principal(Some(principal.to_string()));
        let log = apply_resource_reference(log, &action, identity_or_cred, identity_id);
        self.write_audit_row(log).await;
    }

    /// Shared audit tail: persist locally (source of record), then best-effort
    /// remote replication (see events::Emitter).
    async fn write_audit_row(&self, log: AuditLog) {
        let _ = self.audit_repo.create(&log).await;
        if let Some(emitter) = &self.event_emitter {
            emitter.emit(&log);
        }
    }

    /// The shared gate's own ruling row (`V1-AUDIT-002`): one row per
    /// [`Self::ensure_authorized_as`] outcome so a success and an overreach
    /// on the same resource are both attributable to the initiating
    /// principal. `AuthzDenied` (success=false, reason = the ruling's policy
    /// reason or the stateful gate's refusal message) for every refusal;
    /// `AuthzAllowed` (success=true) for plain Allow rulings except the hot
    /// Read face — suggestion/detail reads fire per keystroke and would
    /// flood the log, while Read refusals still land (the connect token
    /// plane additionally keeps its throttled `unauthorized_access` rows).
    /// The ruled action rides in metadata so a row correlates to the
    /// original operation; nothing at this layer touches secret material
    /// (principal labels and policy reason strings only).
    pub(crate) async fn log_authz_ruling(
        &self,
        principal: &crate::authz::AuthzPrincipal,
        resource: &crate::authz::AuthzResource,
        action: crate::authz::AuthzAction,
        allowed: bool,
        reason: Option<String>,
    ) {
        let (resource_type, resource_id, identity_id, credential_id) = authz_audit_refs(resource);
        let mut log = AuditLog::new(
            if allowed {
                AuditAction::AuthzAllowed
            } else {
                AuditAction::AuthzDenied
            },
            resource_type,
            allowed,
        )
        .with_user_id(self.current_user.map(|u| u.to_string()))
        .with_principal(Some(principal.principal_label()))
        .with_metadata("action".to_string(), action.label().to_string())
        // Ruling resources come from real rows at every gate caller, so the
        // FK-backed fields are populated directly (bypassing
        // `apply_resource_reference`, whose early return would drop the
        // identity of credential/passkey rulings that carry no credential id).
        .with_resource_id(resource_id.map(|id| id.to_string()))
        .with_identity_id(identity_id)
        .with_credential_id(credential_id);
        if let Some(reason) = reason {
            log = log.with_reason(Some(reason));
        }
        self.write_audit_row(log).await;
    }

    /// Extra-verification ruling row (`V1-AUDIT-003`): the re-auth demand
    /// (`AuthzReauthRequested`) and its outcome (`AuthzReauthGranted`,
    /// `AuthzReauthDenied`, `AuthzReauthTimedOut`), each correlated to the
    /// original operation through `metadata.action` — the ruled
    /// [`AuthzAction`] label — so a demand, its accepted/rejected/expired
    /// verification and the retry all sit in one trace.
    ///
    /// `resource` is `Some` only at the trigger sites (the tier re-auth
    /// window gates and the session-level sensitive gate know the ruled
    /// resource); the outcome edges hold an action-scoped grant or a consent
    /// deadline with no ruled resource, so they pass `None` and reference the
    /// demand row through the action label. A grant is the success outcome
    /// (`success = true`), everything else a refusal.
    pub(crate) async fn log_reauth_ruling(
        &self,
        principal: &crate::authz::AuthzPrincipal,
        outcome: AuditAction,
        action: crate::authz::AuthzAction,
        resource: Option<&crate::authz::AuthzResource>,
        reason: Option<String>,
    ) {
        let granted = matches!(outcome, AuditAction::AuthzReauthGranted);
        let (resource_type, resource_id, identity_id, credential_id) = match resource {
            Some(resource) => authz_audit_refs(resource),
            None => (ResourceType::System, None, None, None),
        };
        let mut log = AuditLog::new(outcome, resource_type, granted)
            .with_user_id(self.current_user.map(|u| u.to_string()))
            .with_principal(Some(principal.principal_label()))
            .with_metadata("action".to_string(), action.label().to_string())
            .with_resource_id(resource_id.map(|id| id.to_string()))
            .with_identity_id(identity_id)
            .with_credential_id(credential_id);
        if let Some(reason) = reason {
            log = log.with_reason(Some(reason));
        }
        self.write_audit_row(log).await;
    }

    /// Host edge reporting a rejected verification attempt (`V1-AUDIT-003`):
    /// the desktop re-auth command's failure arms, where the refusal is
    /// decided on the host side and core never sees it. Attributed to the
    /// local session — the GUI host is that principal — and correlated to the
    /// operation the request re-authorizes.
    pub async fn log_reauth_denied(&self, action: crate::authz::AuthzAction, reason: &str) {
        self.log_reauth_ruling(
            &crate::authz::AuthzPrincipal::LocalSession,
            AuditAction::AuthzReauthDenied,
            action,
            None,
            Some(reason.to_string()),
        )
        .await;
    }

    /// Host edge reporting an expired consent deadline (`V1-AUDIT-003`): the
    /// desktop approval registries (SSH signing, passkey consent) resolve to
    /// a timeout refusal on the host side, so the outcome is reported back
    /// here to sit in the same audit trace as the demand row.
    pub async fn log_reauth_timed_out(&self, action: crate::authz::AuthzAction) {
        self.log_reauth_ruling(
            &crate::authz::AuthzPrincipal::LocalSession,
            AuditAction::AuthzReauthTimedOut,
            action,
            None,
            Some("the consent deadline expired".to_string()),
        )
        .await;
    }

    /// Stable token-subject audit row (`V1-AUDIT-004`): the one builder for
    /// every Connect token lifecycle edge — grant, use, refusal and
    /// revocation — so an authorization change and the token's subsequent
    /// operations resolve to the same subject.
    ///
    /// `token_subject` metadata is always `connect_token:<fingerprint>` (the
    /// stable trace key, byte-identical on every edge of one token's
    /// lifetime); `bound_principal` metadata is the caller binding the token
    /// was created with, omitted for legacy rows with `None`. The structured
    /// `principal` field keeps its AUDIT-001 semantics — the acting subject:
    /// the calling principal on management edges (`local_session`, ...), the
    /// token itself (`connect_token:<fp>`) on data-plane edges. Resource
    /// identity stays the token row id. Secret material never lands in the
    /// row: no token plaintext, no stored hash (the fingerprint is a 16-hex
    /// prefix of the hash and does not reveal the token).
    pub(crate) async fn log_connect_token_event(&self, event: ConnectTokenAuditEvent<'_>) {
        let ConnectTokenAuditEvent {
            action,
            success,
            actor,
            token_id,
            fingerprint,
            bound_principal,
            reason,
        } = event;
        let mut log = AuditLog::new(action, ResourceType::Connect, success)
            .with_user_id(self.current_user.map(|u| u.to_string()))
            .with_principal(Some(actor.to_string()))
            .with_metadata(
                "token_subject".to_string(),
                format!("connect_token:{fingerprint}"),
            )
            .with_error_message(reason);
        if let Some(bound) = bound_principal {
            log = log.with_metadata("bound_principal".to_string(), bound.to_string());
        }
        if let Some(id) = token_id {
            // A token id is not an identity/credential FK: the log is built
            // directly carrying only resource_id (same policy as
            // `audit_scope_denied` and the deletion events).
            log = log.with_resource_id(Some(id.to_string()));
        }
        self.write_audit_row(log).await;
    }
}

/// Map the ruled resource onto audit-row references: the row's resource type
/// plus its (resource id, identity id, credential id) triple. Ruling
/// resources are identity/type-scoped, so a credential ruling records its
/// identity; an SSH key ruling records both the backing credential and its
/// identity; vault-level surfaces record no concrete reference.
fn authz_audit_refs(
    resource: &crate::authz::AuthzResource,
) -> (ResourceType, Option<Uuid>, Option<Uuid>, Option<Uuid>) {
    match resource {
        crate::authz::AuthzResource::Vault => (ResourceType::System, None, None, None),
        crate::authz::AuthzResource::Backup => (ResourceType::Backup, None, None, None),
        crate::authz::AuthzResource::Sync => (ResourceType::System, None, None, None),
        crate::authz::AuthzResource::Identity { id } => {
            (ResourceType::Identity, Some(*id), Some(*id), None)
        }
        crate::authz::AuthzResource::Credential { identity_id, .. } => {
            (ResourceType::Credential, None, Some(*identity_id), None)
        }
        crate::authz::AuthzResource::Passkey { identity_id } => {
            (ResourceType::Passkey, None, Some(*identity_id), None)
        }
        crate::authz::AuthzResource::SshKey {
            credential_id,
            identity_id,
        } => (
            ResourceType::Credential,
            Some(*credential_id),
            Some(*identity_id),
            Some(*credential_id),
        ),
    }
}

/// Shared resource-reference policy of the audit helpers: always store the raw
/// resource identifier so deletion events can still be recorded without
/// violating foreign key constraints, and attach FK-backed fields only where
/// the action semantics allow it.
fn apply_resource_reference(
    mut log: AuditLog,
    action: &AuditAction,
    identity_or_cred: Option<Uuid>,
    identity_id: Option<Uuid>,
) -> AuditLog {
    let Some(id) = identity_or_cred else {
        return log;
    };
    log = log.with_resource_id(Some(id.to_string()));

    match action {
        AuditAction::IdentityDeleted => {
            // Identity no longer exists; don't set FK-backed fields.
        }
        AuditAction::PasskeyCreated
        | AuditAction::PasskeyViewed
        | AuditAction::PasskeyAsserted
        | AuditAction::PasskeyExported
        | AuditAction::PasskeyDeleted
        | AuditAction::ConnectTokenCreated
        | AuditAction::ConnectTokenRevoked
        | AuditAction::ConnectTokenUsed => {
            // Passkey/Connect token ids are not credential/identity FKs;
            // resource_id carries the primary key, identity context only.
            if let Some(identity_id_val) = identity_id {
                log = log.with_identity_id(Some(identity_id_val));
            }
        }
        AuditAction::CredentialDeleted => {
            // Credential no longer exists; keep identity context if available.
            if let Some(identity_id_val) = identity_id {
                log = log.with_identity_id(Some(identity_id_val));
            }
        }
        _ => {
            // If identity_id provided, treat `id` as credential_id; else treat `id` as identity_id.
            if let Some(identity_id_val) = identity_id {
                log = log
                    .with_identity_id(Some(identity_id_val))
                    .with_credential_id(Some(id));
            } else {
                log = log.with_identity_id(Some(id));
            }
        }
    }
    log
}
