use super::*;

impl PersonaService {
    /// Create a new credential
    pub async fn create_credential(
        &self,
        identity_id: Uuid,
        name: String,
        credential_type: CredentialType,
        security_level: SecurityLevel,
        credential_data: &CredentialData,
    ) -> Result<Credential> {
        self.create_credential_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            identity_id,
            name,
            credential_type,
            security_level,
            credential_data,
        )
        .await
    }

    /// Principal-aware create (`V1-AUTHZ-004`): the concrete target
    /// (identity + type) is judged by the unified ruling before any key
    /// material is derived or any row is written, so a refusal leaves no
    /// state change.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_credential_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        identity_id: Uuid,
        name: String,
        credential_type: CredentialType,
        security_level: SecurityLevel,
        credential_data: &CredentialData,
    ) -> Result<Credential> {
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id,
                credential_type: credential_type.clone(),
            },
            AuthzAction::Create,
        )
        .await?;
        self.ensure_unlocked()?;
        self.touch_activity();
        let master_encryption = self.get_master_encryption_service()?;
        let hierarchy = KeyHierarchy::new(master_encryption);

        // Serialize and encrypt the credential data
        let plaintext = credential_data.to_bytes().map_err(|e| {
            PersonaError::CryptographicError(format!("Failed to serialize credential data: {}", e))
        })?;

        let (envelope, item_key) = hierarchy.encrypt_with_new_item_key_revealed(&plaintext)?;

        let credential = Credential::new(
            identity_id,
            name,
            credential_type,
            security_level,
            envelope.ciphertext,
            Some(envelope.wrapped_key),
        );

        let created = self.credential_repo.create(&credential).await?;
        self.log_audit(
            AuditAction::CredentialCreated,
            ResourceType::Credential,
            true,
            Some(created.id),
            Some(identity_id),
            None,
        )
        .await;
        self.record_credential_history(ChangeType::Created, None, Some(&created), None)
            .await;
        // Sync payload = a sealed full item snapshot (metadata + CredentialData) — same item key
        // as the primary's `encrypted_data`, two different ciphertexts (see the `sync::snapshot`
        // module docs). A seal failure only skips the capture and never affects the primary write.
        match SyncItemSnapshot::from_credential(&created, credential_data).seal(&item_key) {
            Ok(sealed) => {
                self.capture_sync(
                    created.id,
                    ItemKind::Credential,
                    OpType::Put,
                    Some(sealed),
                    Some(item_key),
                )
                .await;
            }
            Err(e) => tracing::warn!(
                credential_id = %created.id,
                error = %e,
                "sync snapshot seal failed; capture skipped"
            ),
        }
        Ok(created)
    }

    /// Get credentials for an identity
    pub async fn get_credentials_for_identity(
        &self,
        identity_id: &Uuid,
    ) -> Result<Vec<Credential>> {
        self.ensure_unlocked()?;
        self.touch_activity();
        self.credential_repo.find_by_identity(identity_id).await
    }

    /// Get a specific credential by ID
    pub async fn get_credential(&self, id: &Uuid) -> Result<Option<Credential>> {
        self.ensure_unlocked()?;
        self.touch_activity();
        self.credential_repo.find_by_id(id).await
    }

    /// On-demand fetch of the favicon for the site in a credential's URL, cached (`favicon` feature).
    ///
    /// The only outbound-call trigger point: called through the command layer when the user clicks
    /// "Fetch icon" in the detail panel, never an automatic bulk fetch. A cache hit by host
    /// returns immediately without another outbound call.
    /// No audit log — favicons are public data; the log records only the host.
    #[cfg(feature = "favicon")]
    pub async fn fetch_favicon_for_credential(
        &self,
        credential_id: &Uuid,
        fetcher: &crate::favicon::FaviconFetcher,
    ) -> Result<FaviconCacheEntry> {
        use crate::favicon::extract_favicon_host;

        self.ensure_unlocked()?;
        self.touch_activity();

        let credential = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::InvalidInput(format!("credential {credential_id} not found"))
            })?;

        let url = credential
            .url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .ok_or_else(|| PersonaError::InvalidInput("credential has no url".to_string()))?;

        let host = extract_favicon_host(url)?;

        // Return on a cache hit: a cache miss is a precondition for fetching
        if let Some(entry) = self.favicon_repo.get(&host).await? {
            return Ok(entry);
        }

        let blob = fetcher.fetch(&host).await?;
        self.favicon_repo
            .upsert(&host, &blob.mime_type, &blob.data)
            .await?;

        let entry =
            self.favicon_repo.get(&host).await?.ok_or_else(|| {
                PersonaError::Database("favicon upsert did not persist".to_string())
            })?;
        tracing::info!(host = %host, "favicon fetched and cached");
        Ok(entry)
    }

    /// Batch-read cached favicons (pure local reads, never outbound).
    ///
    /// Hosts are deduplicated case-insensitively, then looked up one by one; only hits are
    /// returned, and the caller treats "absent = not cached". This method never triggers a fetch.
    pub async fn get_cached_favicons(&self, hosts: &[String]) -> Result<Vec<FaviconCacheEntry>> {
        self.ensure_unlocked()?;
        self.touch_activity();

        if hosts.len() > MAX_HOSTS_PER_REQUEST {
            return Err(PersonaError::InvalidInput(format!(
                "too many hosts requested: {} > {MAX_HOSTS_PER_REQUEST}",
                hosts.len()
            ))
            .into());
        }

        let unique: Vec<String> = hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();

        self.favicon_repo.get_many(&unique).await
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

        // Mark as accessed
        let mut credential = credential;
        credential.mark_accessed();
        self.credential_repo.update(&credential).await?;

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
        Ok(Some(credential_data))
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
        Ok(())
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

    /// Update a credential
    pub async fn update_credential(&self, credential: &Credential) -> Result<Credential> {
        self.update_credential_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            credential,
        )
        .await
    }

    /// Principal-aware metadata edit (`V1-AUTHZ-004`): the ruling judges the
    /// row's concrete target before the write, so a refusal changes nothing
    /// (no row write, no history record, no audit entry).
    pub async fn update_credential_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential: &Credential,
    ) -> Result<Credential> {
        // The lock gate stays first: a locked vault refuses the operation
        // outright, even for an id that does not exist (no existence oracle).
        self.ensure_unlocked()?;
        let existing_row = self
            .credential_repo
            .find_by_id(&credential.id)
            .await?
            .ok_or_else(|| {
                PersonaError::NotFound(format!("credential {} not found", credential.id))
            })?;
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id: existing_row.identity_id,
                credential_type: existing_row.credential_type.clone(),
            },
            AuthzAction::Update,
        )
        .await?;
        self.touch_activity();
        // Item history needs the pre-change snapshot for the field-level diff
        let existing = self.credential_repo.find_by_id(&credential.id).await?;
        let updated = self.credential_repo.update(credential).await?;
        if let Some(old) = existing.as_ref() {
            self.record_credential_history(ChangeType::Updated, Some(old), Some(&updated), None)
                .await;
        }
        self.log_audit(
            AuditAction::CredentialUpdated,
            ResourceType::Credential,
            true,
            Some(updated.id),
            Some(updated.identity_id),
            None,
        )
        .await;
        // Metadata edits also go into sync (the snapshot covers all metadata fields); legacy rows
        // are detected by the helper and skipped.
        if let Some((sealed, item_key)) = self.sync_put_payload_for(&updated).await {
            self.capture_sync(
                updated.id,
                ItemKind::Credential,
                OpType::Put,
                Some(sealed),
                Some(item_key),
            )
            .await;
        }
        Ok(updated)
    }

    /// Replace a credential's encrypted payload (edit secret data).
    ///
    /// Re-seals the new payload under the credential's **existing** item key —
    /// never a fresh one: attachments are sealed with that same key, so a new
    /// key would render them permanently undecryptable. The row's
    /// `wrapped_item_key` bytes are left untouched. Legacy rows (no wrapped
    /// key) are upgraded to a per-item key on edit, mirroring the attachment
    /// path. Gated like [`Self::get_credential_data`] (editing secret data is
    /// at least as sensitive as reading it) and recorded as an item-history
    /// `Updated` row plus an audit entry.
    pub async fn update_credential_data(
        &self,
        credential_id: &Uuid,
        credential_data: &CredentialData,
    ) -> Result<Credential> {
        self.update_credential_data_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            credential_id,
            credential_data,
        )
        .await
    }

    /// Principal-aware secret edit (`V1-AUTHZ-003`): same row-matched
    /// resource-level gate as [`Self::get_credential_data_as`], with the
    /// `Use` action — the gate fires before any write or history record.
    pub async fn update_credential_data_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential_id: &Uuid,
        credential_data: &CredentialData,
    ) -> Result<Credential> {
        // The lock gate stays first: a locked vault refuses the operation
        // outright, even for an id that does not exist (no existence oracle).
        if matches!(principal, AuthzPrincipal::LocalSession) {
            self.ensure_unlocked()?;
        }
        let existing_row = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::NotFound(format!("credential {credential_id} not found"))
            })?;
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id: existing_row.identity_id,
                credential_type: existing_row.credential_type.clone(),
            },
            AuthzAction::Use,
        )
        .await?;
        self.touch_activity();

        let mut credential = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::InvalidInput(format!("credential {credential_id} not found"))
            })?;
        let existing = credential.clone();

        let plaintext = credential_data.to_bytes().map_err(|e| {
            PersonaError::CryptographicError(format!("Failed to serialize credential data: {}", e))
        })?;
        let master_encryption = self.get_master_encryption_service()?;
        let hierarchy = KeyHierarchy::new(master_encryption);

        let (new_ciphertext, new_wrapped_key, sync_item_key) =
            match credential.wrapped_item_key.as_ref() {
                Some(wrapped) => {
                    // Re-seal with the existing item key; the wrapped key bytes stay put (the attachment invariant).
                    let item_key = hierarchy.unwrap_item_key(wrapped)?;
                    let ciphertext = hierarchy.encrypt_with_item_key(&item_key, &plaintext)?;
                    (ciphertext, None, Zeroizing::new(item_key))
                }
                None => {
                    // Legacy row (payload sealed directly with the master key): upgrade to a
                    // per-item key on edit, the same pattern as the attachment sealing path, so it
                    // no longer depends on legacy decryption after a password rotation.
                    let (envelope, item_key) =
                        hierarchy.encrypt_with_new_item_key_revealed(&plaintext)?;
                    (envelope.ciphertext, Some(envelope.wrapped_key), item_key)
                }
            };
        credential.encrypted_data = new_ciphertext;
        if let Some(wrapped) = new_wrapped_key {
            credential.wrapped_item_key = Some(wrapped);
            tracing::info!(credential_id = %credential.id, "legacy credential upgraded to per-item key on edit");
        }
        credential.touch();

        let updated = self.credential_repo.update(&credential).await?;
        self.record_credential_history(ChangeType::Updated, Some(&existing), Some(&updated), None)
            .await;
        // Sync payload = a sealed full item snapshot (same as create; the same item key).
        match SyncItemSnapshot::from_credential(&updated, credential_data).seal(&sync_item_key) {
            Ok(sealed) => {
                self.capture_sync(
                    updated.id,
                    ItemKind::Credential,
                    OpType::Put,
                    Some(sealed),
                    Some(sync_item_key),
                )
                .await;
            }
            Err(e) => tracing::warn!(
                credential_id = %updated.id,
                error = %e,
                "sync snapshot seal failed; capture skipped"
            ),
        }
        self.log_audit(
            AuditAction::CredentialUpdated,
            ResourceType::Credential,
            true,
            Some(updated.id),
            Some(updated.identity_id),
            None,
        )
        .await;
        self.update_sensitive_auto_lock_activity().await?;
        Ok(updated)
    }

    /// Delete a credential
    pub async fn delete_credential(&self, id: &Uuid) -> Result<bool> {
        self.delete_credential_as(&AuthzPrincipal::LocalSession, AuthzContext::LOCAL, id)
            .await
    }

    /// Principal-aware delete (`V1-AUTHZ-004`): the ruling judges the row's
    /// concrete target before any cascade starts, so a refusal leaves the
    /// credential, its attachments and its audit references untouched.
    pub async fn delete_credential_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        id: &Uuid,
    ) -> Result<bool> {
        // The lock gate stays first: a locked vault refuses the operation
        // outright, even for an id that does not exist (no existence oracle).
        self.ensure_unlocked()?;
        // Fetch the credential up-front so we can detach audit logs and keep useful context.
        let existing = self.credential_repo.find_by_id(id).await?;
        let Some(existing) = existing else {
            return Ok(false);
        };
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id: existing.identity_id,
                credential_type: existing.credential_type.clone(),
            },
            AuthzAction::Delete,
        )
        .await?;
        self.touch_activity();

        let _ = self.audit_repo.clear_credential_reference(id).await?;

        // Cascade-delete attachments: they are sealed under this credential's
        // item key, so orphaned blobs could never be decrypted again.
        if let Some(manager) = self.attachment_manager.as_ref() {
            let attachments = manager.list_for_credential(id).await?;
            for attachment in attachments {
                if let Err(e) = manager.delete(&attachment.id).await {
                    tracing::warn!(
                        attachment_id = %attachment.id,
                        error = %e,
                        "failed to delete attachment during credential deletion"
                    );
                }
            }
        }

        let ok = self.credential_repo.delete(id).await?;
        if ok {
            self.record_credential_history(ChangeType::Deleted, Some(&existing), None, None)
                .await;
            self.capture_sync(*id, ItemKind::Credential, OpType::Delete, None, None)
                .await;
        }
        self.log_audit(
            AuditAction::CredentialDeleted,
            ResourceType::Credential,
            ok,
            Some(*id),
            Some(existing.identity_id),
            None,
        )
        .await;
        Ok(ok)
    }

    /// Restore a credential's plaintext metadata to an earlier item-history version.
    ///
    /// Applies the `new_state` snapshot of `target_version` — the state after
    /// that version's change — over the live row's metadata fields (name, type,
    /// security level, username, url, notes, tags, favorite/active flags).
    ///
    /// The secret payload is **not** versioned: history snapshots are
    /// metadata-only by design (`encrypted_data` never enters a snapshot), so
    /// a restore never rolls back passwords or other `CredentialData` secrets —
    /// rotating a secret stays a forward-only action. Records a `Restored`
    /// item-history row (reason names the target version) plus an audit entry.
    /// Deletion rows carry no `new_state` and are not restorable.
    pub async fn restore_credential_version(
        &self,
        credential_id: &Uuid,
        target_version: u32,
    ) -> Result<Credential> {
        self.ensure_unlocked()?;
        self.touch_activity();
        let existing = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::InvalidInput(format!("credential {credential_id} not found"))
            })?;
        let row = self
            .change_history_repo
            .get_version(EntityType::Credential, credential_id, target_version)
            .await?
            .ok_or_else(|| {
                PersonaError::InvalidInput(format!(
                    "credential {credential_id} has no history version {target_version}"
                ))
            })?;
        let snapshot = row.new_state.as_ref().ok_or_else(|| {
            PersonaError::InvalidInput(format!(
                "history version {target_version} has no restorable state"
            ))
        })?;

        let mut restored = existing.clone();
        Self::apply_meta_snapshot(&mut restored, snapshot)?;
        restored.touch();
        let updated = self.credential_repo.update(&restored).await?;
        self.record_credential_history(
            ChangeType::Restored,
            Some(&existing),
            Some(&updated),
            Some(format!("restore to version {target_version}")),
        )
        .await;
        self.log_audit(
            AuditAction::CredentialRestored,
            ResourceType::Credential,
            true,
            Some(updated.id),
            Some(updated.identity_id),
            None,
        )
        .await;
        // A metadata rollback also changes the snapshot's semantic fields, so it goes into sync (legacy rows skipped as before).
        if let Some((sealed, item_key)) = self.sync_put_payload_for(&updated).await {
            self.capture_sync(
                updated.id,
                ItemKind::Credential,
                OpType::Put,
                Some(sealed),
                Some(item_key),
            )
            .await;
        }
        Ok(updated)
    }

    /// Search credentials by name / username / url
    pub async fn search_credentials(&self, query: &str) -> Result<Vec<Credential>> {
        self.ensure_unlocked()?;
        self.touch_activity();
        self.credential_repo.search_by_fields(query).await
    }

    /// Get favorite credentials
    pub async fn get_favorite_credentials(&self) -> Result<Vec<Credential>> {
        self.ensure_unlocked()?;
        self.touch_activity();
        self.credential_repo.find_favorites().await
    }

    /// Get credentials by type
    pub async fn get_credentials_by_type(
        &self,
        credential_type: &CredentialType,
    ) -> Result<Vec<Credential>> {
        self.ensure_unlocked()?;
        self.touch_activity();
        self.credential_repo.find_by_type(credential_type).await
    }

    /// Structured custom fields of a credential (1Password parity).
    ///
    /// The field list is sealed under the credential's per-item key and
    /// stored as one `metadata` blob, so this needs an unlocked vault.
    /// A credential without the blob has no custom fields.
    pub async fn custom_fields(&self, credential_id: &Uuid) -> Result<Vec<CustomField>> {
        self.ensure_unlocked()?;
        let credential = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::InvalidInput(format!("credential {credential_id} not found"))
            })?;
        let Some(blob) = credential.metadata.get(CUSTOM_FIELDS_METADATA_KEY) else {
            return Ok(Vec::new());
        };
        let key = self
            .credential_item_key_for_attachment(credential_id)
            .await?;
        decode_custom_fields(blob, &key)
    }

    /// Replace a credential's structured custom fields (empty list removes
    /// them). Seals under the per-item key into `metadata`, then goes
    /// through the regular update path so item history, audit and sync
    /// capture all see the change.
    pub async fn set_custom_fields(
        &self,
        credential_id: &Uuid,
        fields: Vec<CustomField>,
    ) -> Result<Credential> {
        self.ensure_unlocked()?;
        let mut credential = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::InvalidInput(format!("credential {credential_id} not found"))
            })?;

        if fields.is_empty() {
            credential.metadata.remove(CUSTOM_FIELDS_METADATA_KEY);
        } else {
            // Dedup ids so edits stay addressable; labels may repeat.
            let mut seen = std::collections::HashSet::new();
            if !fields.iter().all(|f| seen.insert(f.id.as_str())) {
                return Err(PersonaError::InvalidInput(
                    "custom field ids must be unique".to_string(),
                )
                .into());
            }
            let key = self
                .credential_item_key_for_attachment(credential_id)
                .await?;
            let blob = encode_custom_fields(&fields, &key)?;
            credential
                .metadata
                .insert(CUSTOM_FIELDS_METADATA_KEY.to_string(), blob);
        }

        self.update_credential(&credential).await
    }

    /// Item history (1Password parity): credential change snapshot, containing only plaintext
    /// metadata fields.
    /// `encrypted_data` / `wrapped_item_key` never enter a snapshot.
    pub(crate) fn credential_meta_snapshot(credential: &Credential) -> serde_json::Value {
        serde_json::json!({
            "name": credential.name,
            "credential_type": credential.credential_type.to_string(),
            "security_level": credential.security_level.to_string(),
            "username": credential.username,
            "url": credential.url,
            "notes": credential.notes,
            "tags": credential.tags,
            "is_favorite": credential.is_favorite,
            "is_active": credential.is_active,
        })
    }

    /// Apply a snapshot written by [`Self::credential_meta_snapshot`] back onto the credential's
    /// metadata (for restore-to-version). Fields are set only after the whole snapshot validates,
    /// so a bad snapshot is never half-applied; secret fields (`encrypted_data` /
    /// `wrapped_item_key`) are not in the snapshot and stay as they are.
    pub(crate) fn apply_meta_snapshot(
        credential: &mut Credential,
        snapshot: &serde_json::Value,
    ) -> Result<()> {
        let obj = snapshot.as_object().ok_or_else(|| {
            PersonaError::InvalidInput("history snapshot is not an object".to_string())
        })?;
        let required_str = |key: &str| -> Result<String> {
            obj.get(key)
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| {
                    PersonaError::InvalidInput(format!("history snapshot missing field {key}"))
                        .into()
                })
        };
        let optional_str = |key: &str| -> Option<String> {
            obj.get(key).and_then(|v| v.as_str()).map(str::to_string)
        };

        let name = required_str("name")?;
        let credential_type = required_str("credential_type")?
            .parse::<CredentialType>()
            .map_err(PersonaError::InvalidInput)?;
        let security_level = required_str("security_level")?
            .parse::<SecurityLevel>()
            .map_err(PersonaError::InvalidInput)?;
        let tags = match obj.get("tags") {
            Some(serde_json::Value::Array(items)) => {
                let mut tags = Vec::with_capacity(items.len());
                for item in items {
                    tags.push(item.as_str().map(str::to_string).ok_or_else(|| {
                        PersonaError::InvalidInput(
                            "history snapshot tag is not a string".to_string(),
                        )
                    })?);
                }
                tags
            }
            _ => {
                return Err(PersonaError::InvalidInput(
                    "history snapshot missing field tags".to_string(),
                )
                .into())
            }
        };
        let is_favorite = obj
            .get("is_favorite")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| {
                PersonaError::InvalidInput("history snapshot missing field is_favorite".to_string())
            })?;
        let is_active = obj
            .get("is_active")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| {
                PersonaError::InvalidInput("history snapshot missing field is_active".to_string())
            })?;

        credential.name = name;
        credential.credential_type = credential_type;
        credential.security_level = security_level;
        credential.username = optional_str("username");
        credential.url = optional_str("url");
        credential.notes = optional_str("notes");
        credential.tags = tags;
        credential.is_favorite = is_favorite;
        credential.is_active = is_active;
        Ok(())
    }

    /// Field-level metadata diff; a ciphertext change records only a placeholder marker (history
    /// shows the fact "the password was rotated" but never the content — matching 1Password's
    /// history display).
    pub(crate) fn diff_credential_metadata(
        old: &Credential,
        new: &Credential,
    ) -> Vec<(&'static str, String, String)> {
        let mut changes = Vec::new();
        let mut push = |field: &'static str, o: String, n: String| {
            if o != n {
                changes.push((field, o, n));
            }
        };
        push("name", old.name.clone(), new.name.clone());
        push(
            "credential_type",
            old.credential_type.to_string(),
            new.credential_type.to_string(),
        );
        push(
            "security_level",
            old.security_level.to_string(),
            new.security_level.to_string(),
        );
        push(
            "username",
            old.username.clone().unwrap_or_default(),
            new.username.clone().unwrap_or_default(),
        );
        push(
            "url",
            old.url.clone().unwrap_or_default(),
            new.url.clone().unwrap_or_default(),
        );
        push(
            "notes",
            old.notes.clone().unwrap_or_default(),
            new.notes.clone().unwrap_or_default(),
        );
        push("tags", old.tags.join(","), new.tags.join(","));
        push(
            "is_favorite",
            old.is_favorite.to_string(),
            new.is_favorite.to_string(),
        );
        push(
            "is_active",
            old.is_active.to_string(),
            new.is_active.to_string(),
        );
        if old.encrypted_data != new.encrypted_data {
            changes.push((
                "encrypted_data",
                "<encrypted>".to_string(),
                "<encrypted>".to_string(),
            ));
        }
        changes
    }
}
