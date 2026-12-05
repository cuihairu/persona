//! The re-auth / authorization gate stack of [`super::PersonaService`]
//! (LAY-087): process-local lock and sensitive re-auth windows, the unified
//! authorization entry point, and the master-encryption accessor.

use super::*;

impl PersonaService {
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
