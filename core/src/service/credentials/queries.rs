use super::*;

impl PersonaService {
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
        Ok(self
            .credential_repo
            .find_by_id(id)
            .await?
            .filter(|credential| credential.deleted_at.is_none()))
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
        if credential.deleted_at.is_some() {
            return Err(
                PersonaError::NotFound(format!("credential {credential_id} not found")).into(),
            );
        }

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
}
