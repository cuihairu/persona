use super::*;

impl PersonaService {
    /// Shared by browser and desktop filling. An unselected workspace allows
    /// explicit selection across active identities, as in the browser picker.
    pub async fn local_fill_credential(&self, id: &Uuid) -> Result<Credential> {
        let item = self
            .authorized_fill_snapshot(&AuthzPrincipal::LocalSession, AuthzContext::LOCAL, id)
            .await?;
        let active = Repository::find_all(&self.workspace_repo)
            .await?
            .first()
            .and_then(|ws| ws.active_identity_id);
        if active.is_some_and(|owner| owner != item.identity_id) {
            anyhow::bail!("wrong_identity: switch active identity to access this credential");
        }
        if !self
            .get_identity(&item.identity_id)
            .await?
            .is_some_and(|owner| owner.is_active)
        {
            return Err(PersonaError::Forbidden("identity unavailable".into()).into());
        }
        Ok(item)
    }

    /// Recheck the workspace and the version whose origin and type the caller
    /// validated. Only disclose the authoritative row loaded by the service.
    pub async fn local_fill_data(&self, expected: &Credential) -> Result<CredentialData> {
        let item = self.local_fill_credential(&expected.id).await?;
        if item.updated_at != expected.updated_at
            || item.identity_id != expected.identity_id
            || item.credential_type != expected.credential_type
            || item.url != expected.url
            || item.username != expected.username
        {
            return Err(PersonaError::Forbidden("credential changed before fill".into()).into());
        }
        self.disclose_snapshot(&AuthzPrincipal::LocalSession, AuthzContext::LOCAL, item)
            .await
    }

    /// Check the live vault rows for a cached SSH Agent key reference.
    /// Agents keep signing material in memory, so they must revalidate both
    /// the credential and owning identity before advertising or using a key.
    pub async fn ssh_key_reference_is_active_on(
        db: &Database,
        identity_id: &Uuid,
        credential_id: &Uuid,
    ) -> Result<bool> {
        let row = sqlx::query(
            "SELECT c.identity_id, c.credential_type, c.is_active AS credential_active, \
             c.deleted_at AS deleted_at, i.is_active AS identity_active FROM credentials c \
             JOIN identities i ON i.id = c.identity_id WHERE c.id = ?",
        )
        .bind(credential_id.to_string())
        .fetch_optional(db.pool())
        .await
        .map_err(|err| PersonaError::Database(err.to_string()))?;
        let Some(row) = row else {
            return Ok(false);
        };
        let credential_identity_id: String = row.get("identity_id");
        let credential_type: String = row.get("credential_type");
        let credential_active: bool = row.get("credential_active");
        let identity_active: bool = row.get("identity_active");
        // Trashed rows are no longer advertised or usable by the agent (they
        // leave every normal face); the restore flow clears the marker first.
        let deleted_at: Option<String> = row.get("deleted_at");
        Ok(credential_identity_id == identity_id.to_string()
            && credential_type == CredentialType::SshKey.to_string()
            && credential_active
            && identity_active
            && deleted_at.is_none())
    }

    /// Decrypt and get credential data
    pub async fn get_credential_data(
        &self,
        credential_id: &Uuid,
    ) -> Result<Option<CredentialData>> {
        self.get_credential_data_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            credential_id,
        )
        .await
    }

    /// Principal-aware secret disclosure (`V1-AUTHZ-003`): the resource-level
    /// gate is built from the **actual row** (identity + credential type), so
    /// the decision matches the credential being opened, not the vault at
    /// large — locked rows and out-of-scope principals are refused before any
    /// decryption or access-time side effect.
    pub async fn get_credential_data_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential_id: &Uuid,
    ) -> Result<Option<CredentialData>> {
        // The lock gate stays first: a locked vault refuses the operation
        // outright, even for an id that does not exist (no existence oracle).
        if matches!(principal, AuthzPrincipal::LocalSession) {
            self.ensure_unlocked()?;
        }
        let credential = match self.credential_repo.find_by_id(credential_id).await? {
            Some(cred) => cred,
            None => return Ok(None),
        };
        if !credential.is_active || credential.is_deleted() {
            // A trashed row reads like a missing one: the Trash's restore
            // path works on the repository row directly, never through the
            // secret-disclosure faces.
            return Ok(None);
        }
        self.disclose_snapshot(principal, ctx, credential)
            .await
            .map(Some)
    }

    /// Check ownership and disclose the same version used for conditional rotation.
    pub async fn api_key_snapshot(
        &self,
        identity: Uuid,
        id: Uuid,
    ) -> Result<(crate::models::ApiKeyData, chrono::DateTime<chrono::Utc>)> {
        self.ensure_unlocked()?;
        let credential = self
            .credential_repo
            .find_by_id(&id)
            .await?
            .filter(|c| {
                c.is_active
                    && !c.is_deleted()
                    && c.identity_id == identity
                    && c.credential_type == CredentialType::ApiKey
            })
            .ok_or_else(|| PersonaError::NotFound("active API key unavailable".into()))?;
        if !self
            .get_identity(&identity)
            .await?
            .is_some_and(|owner| owner.is_active)
        {
            return Err(PersonaError::Forbidden("identity unavailable".into()).into());
        }
        let version = credential.updated_at;
        match self
            .disclose_snapshot(
                &AuthzPrincipal::LocalSession,
                AuthzContext::LOCAL,
                credential,
            )
            .await?
        {
            CredentialData::ApiKey(data) if !data.api_key.is_empty() => Ok((data, version)),
            _ => Err(PersonaError::InvalidInput("missing API key payload".into()).into()),
        }
    }

    /// Generic clients may receive a single unexpired key, never a bundled grant.
    pub async fn standalone_api_key(&self, identity: Uuid, id: Uuid) -> Result<String> {
        let (data, _) = self.api_key_snapshot(identity, id).await?;
        if data.api_secret.is_some() || data.token.is_some() {
            return Err(PersonaError::Forbidden(
                "API key has additional secret material. Use a dedicated provider profile".into(),
            )
            .into());
        }
        if data
            .expires_at
            .is_some_and(|expiry| expiry <= chrono::Utc::now())
        {
            return Err(PersonaError::Forbidden("API key expired".into()).into());
        }
        Ok(data.api_key)
    }

    async fn disclose_snapshot(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential: Credential,
    ) -> Result<CredentialData> {
        // Root-secret independent unlock (`V1-SEC-005`): Critical-tier
        // material stays sealed until the layer is lifted — fail-closed for
        // every principal, before the ruling and any decryption.
        self.ensure_root_secret_tier_open(
            ProtectionTier::for_level(&credential.security_level),
            "reveal",
        )?;
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id: credential.identity_id,
                credential_type: credential.credential_type.clone(),
            },
            AuthzAction::Read,
        )
        .await?;
        self.touch_activity();

        if !self.credential_repo.touch_if_current(&credential).await? {
            return Err(PersonaError::Forbidden("credential changed during access".into()).into());
        }

        let credential_data = self.decrypt_credential(&credential)?;
        self.log_audit(
            AuditAction::CredentialDecrypted,
            ResourceType::Credential,
            true,
            Some(credential.id),
            Some(credential.identity_id),
            None,
        )
        .await;

        self.update_sensitive_auto_lock_activity().await?;
        Ok(credential_data)
    }

    /// Copy-surface gate (`V1-AUTHZ-006`): judges [`AuthzAction::Copy`] on
    /// the credential's row-matched resource. This is the one check both
    /// clipboard faces share — the desktop copy command and the bridge
    /// `copy` command — so a "reveal but do not copy" policy has a single
    /// place to bite. Runs before any decryption or clipboard write.
    pub async fn ensure_credential_copy_allowed_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential_id: &Uuid,
    ) -> Result<()> {
        // The lock gate stays first (no existence oracle for a locked vault).
        if matches!(principal, AuthzPrincipal::LocalSession) {
            self.ensure_unlocked()?;
        }
        let credential = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::NotFound(format!("credential {credential_id} not found"))
            })?;
        if !credential.is_active || credential.is_deleted() {
            // A trashed row reads as missing to every read face (the Trash
            // restores it before anything else touches it again).
            return Err(
                PersonaError::NotFound(format!("credential {credential_id} not found")).into(),
            );
        }
        let tier = ProtectionTier::for_level(&credential.security_level);
        // Root-secret independent unlock (`V1-SEC-005`): the layer gate
        // fires before the policy knobs and the ruling.
        self.ensure_root_secret_tier_open(tier, AuthzAction::Copy.label())?;
        if !self.tier_protection_policy(tier).allow_copy {
            return Err(PersonaError::Forbidden(format!(
                "copy is not granted for {} credentials by the protection policy",
                tier.label()
            ))
            .into());
        }
        // Tier re-auth window (`V1-SEC-003`): local faces only — tokens and
        // agents keep their plain rulings (the bridge proves the user by
        // gesture per request; an unattended surface has no re-auth edge,
        // so demanding one there would strand it).
        if matches!(principal, AuthzPrincipal::LocalSession) {
            if let Some(window) = self.tier_protection_policy(tier).reauth_window_secs {
                if !self.operation_verification_fresh(AuthzAction::Copy, window) {
                    let reason = format!(
                        "{} on {} credentials requires re-authentication",
                        AuthzAction::Copy.label(),
                        tier.label()
                    );
                    // `V1-AUDIT-003`: the demand is its own audit event, so
                    // the verification lifecycle has a traceable trigger,
                    // resource-scoped to the credential that demanded it.
                    self.log_reauth_ruling(
                        principal,
                        AuditAction::AuthzReauthRequested,
                        AuthzAction::Copy,
                        Some(&AuthzResource::Credential {
                            identity_id: credential.identity_id,
                            credential_type: credential.credential_type.clone(),
                        }),
                        Some(reason.clone()),
                    )
                    .await;
                    return Err(PersonaError::ReauthRequired(reason).into());
                }
            }
        }
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id: credential.identity_id,
                credential_type: credential.credential_type.clone(),
            },
            AuthzAction::Copy,
        )
        .await?;
        // Stateful gating dispatches by principal class (same split as
        // `ensure_authorized_as`): only a local session owns the in-process
        // lock gate; remote principals already cleared the shared-row gate.
        match principal {
            AuthzPrincipal::LocalSession => self.ensure_unlocked()?,
            AuthzPrincipal::ConnectToken { .. } | AuthzPrincipal::AgentKey { .. } => {}
        }
        self.touch_activity();
        Ok(())
    }

    /// Fill-surface gate (`V1-AUTHZ-007`): judges [`AuthzAction::Use`] on
    /// the credential's row-matched resource. Both fill faces share this one
    /// ruling — the browser bridge `request_fill` and the desktop fill
    /// injection — while each entry point keeps its own origin/target
    /// validation (gesture + origin binding on the bridge, confirmed target
    /// snapshot on the desktop).
    pub async fn ensure_credential_fill_allowed_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential_id: &Uuid,
    ) -> Result<()> {
        self.authorized_fill_snapshot(principal, ctx, credential_id)
            .await
            .map(|_| ())
    }

    async fn authorized_fill_snapshot(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential_id: &Uuid,
    ) -> Result<Credential> {
        // The lock gate stays first (no existence oracle for a locked vault).
        if matches!(principal, AuthzPrincipal::LocalSession) {
            self.ensure_unlocked()?;
        }
        let credential = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::NotFound(format!("credential {credential_id} not found"))
            })?;
        if !credential.is_active || credential.is_deleted() {
            // A trashed row reads as missing to every read face (the Trash
            // restores it before anything else touches it again).
            return Err(
                PersonaError::NotFound(format!("credential {credential_id} not found")).into(),
            );
        }
        let tier = ProtectionTier::for_level(&credential.security_level);
        // Root-secret independent unlock (`V1-SEC-005`): the layer gate
        // fires before the policy knobs and the ruling.
        self.ensure_root_secret_tier_open(tier, AuthzAction::Use.label())?;
        if !self.tier_protection_policy(tier).allow_fill {
            return Err(PersonaError::Forbidden(format!(
                "fill is not granted for {} credentials by the protection policy",
                tier.label()
            ))
            .into());
        }
        // Tier re-auth window (`V1-SEC-003`): local faces only, the same
        // shape as the copy gate. The grant is action-scoped — a fresh copy
        // verification says nothing about fill.
        if matches!(principal, AuthzPrincipal::LocalSession) {
            if let Some(window) = self.tier_protection_policy(tier).reauth_window_secs {
                if !self.operation_verification_fresh(AuthzAction::Use, window) {
                    let reason = format!(
                        "{} on {} credentials requires re-authentication",
                        AuthzAction::Use.label(),
                        tier.label()
                    );
                    // `V1-AUDIT-003`: the demand is its own audit event,
                    // resource-scoped to the credential that demanded it.
                    self.log_reauth_ruling(
                        principal,
                        AuditAction::AuthzReauthRequested,
                        AuthzAction::Use,
                        Some(&AuthzResource::Credential {
                            identity_id: credential.identity_id,
                            credential_type: credential.credential_type.clone(),
                        }),
                        Some(reason.clone()),
                    )
                    .await;
                    return Err(PersonaError::ReauthRequired(reason).into());
                }
            }
        }
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id: credential.identity_id,
                credential_type: credential.credential_type.clone(),
            },
            AuthzAction::Use,
        )
        .await?;
        // Stateful gating dispatches by principal class (same split as
        // `ensure_authorized_as`).
        match principal {
            AuthzPrincipal::LocalSession => self.ensure_unlocked()?,
            AuthzPrincipal::ConnectToken { .. } | AuthzPrincipal::AgentKey { .. } => {}
        }
        self.touch_activity();
        Ok(credential)
    }

    /// Decrypt a credential's payload for a clipboard export (`V1-AUTHZ-006`):
    /// the `Copy` ruling fires before the `Read`-gated disclosure, so a
    /// principal allowed to reveal but not to copy never reaches plaintext.
    pub async fn copy_credential_data_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential_id: &Uuid,
    ) -> Result<Option<CredentialData>> {
        self.ensure_credential_copy_allowed_as(principal, ctx, credential_id)
            .await?;
        self.get_credential_data_as(principal, ctx, credential_id)
            .await
    }

    /// Export-surface gate (`V1-SEC-004`): judges the plaintext-export face
    /// of a credential — the tier's export knob first, then the row-matched
    /// [`AuthzAction::Export`] ruling. The plaintext export faces share this
    /// one check — the CLI `--include-sensitive` branch today — so a "use
    /// but do not export" protection policy has a single place to bite, and
    /// the refusal lands before any decryption or file write. The Export
    /// ruling comes back `InteractionRequired` under the local context:
    /// consent is fulfilled at the calling edge (the export confirmation
    /// prompt), exactly like the passkey private-key export.
    pub async fn ensure_credential_export_allowed_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential_id: &Uuid,
    ) -> Result<()> {
        // The lock gate stays first (no existence oracle for a locked vault).
        if matches!(principal, AuthzPrincipal::LocalSession) {
            self.ensure_unlocked()?;
        }
        let credential = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::NotFound(format!("credential {credential_id} not found"))
            })?;
        let tier = ProtectionTier::for_level(&credential.security_level);
        // Root-secret independent unlock (`V1-SEC-005`): the layer gate
        // fires before the policy knob and the ruling.
        self.ensure_root_secret_tier_open(tier, AuthzAction::Export.label())?;
        if !self.tier_protection_policy(tier).allow_export {
            return Err(PersonaError::Forbidden(format!(
                "export is not granted for {} credentials by the protection policy",
                tier.label()
            ))
            .into());
        }
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id: credential.identity_id,
                credential_type: credential.credential_type.clone(),
            },
            AuthzAction::Export,
        )
        .await?;
        // Stateful gating dispatches by principal class (same split as
        // `ensure_authorized_as`).
        match principal {
            AuthzPrincipal::LocalSession => self.ensure_unlocked()?,
            AuthzPrincipal::ConnectToken { .. } | AuthzPrincipal::AgentKey { .. } => {}
        }
        self.touch_activity();
        Ok(())
    }

    /// Local-session export gate (`V1-SEC-004`): the
    /// [`Self::ensure_credential_export_allowed_as`] shape for in-process
    /// faces (the CLI export command).
    pub async fn ensure_credential_export_allowed(&self, credential_id: &Uuid) -> Result<()> {
        self.ensure_credential_export_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            credential_id,
        )
        .await
    }

    /// Decrypt a credential's payload without side effects (no access-time
    /// update, no per-credential audit entry, no re-auth gate).
    ///
    /// The gated path is [`Self::get_credential_data`]; batch operations
    /// (health scan) use this one and record a single aggregate audit entry
    /// instead.
    pub(crate) fn decrypt_credential(&self, credential: &Credential) -> Result<CredentialData> {
        let master_encryption = self.get_master_encryption_service()?;
        let hierarchy = KeyHierarchy::new(master_encryption);

        let plaintext = match &credential.wrapped_item_key {
            Some(wrapped_key) => {
                hierarchy.decrypt_with_wrapped_key(wrapped_key, &credential.encrypted_data)?
            }
            None => master_encryption
                .decrypt(&credential.encrypted_data)
                .map_err(|e| {
                    PersonaError::CryptographicError(format!(
                        "Failed to decrypt legacy credential: {}",
                        e
                    ))
                })?,
        };

        let credential_data = CredentialData::from_bytes(&plaintext).map_err(|e| {
            PersonaError::CryptographicError(format!(
                "Failed to deserialize credential data: {}",
                e
            ))
        })?;
        Ok(credential_data)
    }
}
