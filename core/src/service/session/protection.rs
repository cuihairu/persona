//! Protection-policy faces of [`super::PersonaService`] (LAY-087): tier
//! protection configuration (`V1-SEC-002`), operation verification grants
//! (`V1-SEC-003`) and the independent root-secret layer (`V1-SEC-005`).

use super::*;

impl PersonaService {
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
    pub(super) fn clear_operation_verifications(&self) {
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
}
