//! CLI bindings for automation. Vault handles never leave this module.
use super::{open_unlocked, refs};
use crate::{config::CliConfig, utils::prompt::TerminalUi};
use anyhow::{ensure, Context, Result};
use chrono::{Duration, Utc};
use fs2::FileExt;
use persona_core::{
    models::{ApiKeyData, CredentialData, CredentialType, SecurityLevel},
    Identity, PersonaService,
};
pub(crate) struct Registration {
    pub client_id: String,
    pub subject: String,
}
pub(crate) struct Grant {
    pub account: Registration,
    pub access_token: String,
    pub refresh_token: String,
    pub permissions: Vec<String>,
    pub expires_at: chrono::DateTime<Utc>,
}
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
struct Metadata {
    version: u8,
    client_id: String,
    subject: String,
    refresh_token: String,
}

pub(crate) async fn api_keys(
    config: &CliConfig,
    specs: &[String],
) -> Result<Vec<(String, String)>> {
    let parsed = refs::parse_env_assignments(specs)?;
    for (_, reference) in &parsed {
        ensure!(
            reference.field == "api_key",
            "expected an api_key reference"
        );
    }
    let service = open_unlocked(config, &TerminalUi).await?;
    let mut keys = Vec::new();
    for (name, reference) in parsed {
        let credential = refs::lookup(&service, &reference).await?;
        let data = read_key(&service, credential.identity_id, credential.id).await?;
        ensure!(
            data.api_secret
                .as_deref()
                .and_then(|s| serde_json::from_str::<Metadata>(s).ok())
                .is_none(),
            "use a plan profile for OAuth credentials"
        );
        keys.push((name, data.api_key));
    }
    Ok(keys)
}

async fn read_key(service: &PersonaService, identity: Uuid, id: Uuid) -> Result<ApiKeyData> {
    ensure!(
        service
            .get_identity(&identity)
            .await?
            .is_some_and(|i| i.is_active),
        "identity unavailable"
    );
    let item = service
        .get_credential(&id)
        .await?
        .context("credential not found")?;
    ensure!(
        item.is_active
            && item.identity_id == identity
            && item.credential_type == CredentialType::ApiKey,
        "expected an active API key owned by this identity"
    );
    let Some(CredentialData::ApiKey(data)) = service.get_credential_data(&id).await? else {
        anyhow::bail!("missing API key payload")
    };
    ensure!(!data.api_key.is_empty(), "empty API key");
    Ok(data)
}

fn metadata(data: &ApiKeyData) -> Result<Metadata> {
    let meta: Metadata = serde_json::from_str(
        data.api_secret
            .as_deref()
            .context("missing OAuth metadata")?,
    )
    .context("invalid OAuth metadata")?;
    ensure!(
        meta.version == 1
            && !meta.client_id.is_empty()
            && !meta.subject.is_empty()
            && !meta.refresh_token.is_empty(),
        "invalid OAuth registration"
    );
    Ok(meta)
}

pub(crate) struct LoginTarget {
    identity: Uuid,
    existing: Option<(Uuid, Registration)>,
}

pub(crate) async fn login_target(
    config: &CliConfig,
    identity: &str,
    credential: Option<Uuid>,
) -> Result<LoginTarget> {
    let service = open_unlocked(config, &TerminalUi).await?;
    let selected = resolve_identity(&service, identity).await?;
    ensure!(selected.is_active, "identity unavailable");
    let identity = selected.id;
    let existing = if let Some(id) = credential {
        let meta = metadata(&read_key(&service, identity, id).await?)?;
        Some((
            id,
            Registration {
                client_id: meta.client_id,
                subject: meta.subject,
            },
        ))
    } else {
        None
    };
    Ok(LoginTarget { identity, existing })
}

impl LoginTarget {
    pub(crate) fn registration(&self) -> Option<&Registration> {
        self.existing.as_ref().map(|(_, account)| account)
    }
    pub(crate) async fn save(
        self,
        config: &CliConfig,
        grant: Grant,
        label: &str,
    ) -> Result<(Uuid, Uuid)> {
        let service = open_unlocked(config, &TerminalUi).await?;
        let _lock = acquire_refresh_lock().await?;
        ensure!(
            service
                .get_identity(&self.identity)
                .await?
                .is_some_and(|i| i.is_active),
            "identity unavailable after login"
        );
        let id = if let Some((id, _)) = self.existing {
            let current = metadata(&read_key(&service, self.identity, id).await?)?;
            ensure!(
                current.client_id == grant.account.client_id
                    && current.subject == grant.account.subject,
                "registration changed during sign-in"
            );
            service
                .update_credential_data(&id, &payload(grant)?)
                .await?
                .id
        } else {
            let fingerprint = hex::encode(Sha256::digest(grant.account.subject.as_bytes()));
            let name = format!("{label} {}", &fingerprint[..10]);
            service
                .create_credential(
                    self.identity,
                    name,
                    CredentialType::ApiKey,
                    SecurityLevel::Critical,
                    &payload(grant)?,
                )
                .await?
                .id
        };
        Ok((self.identity, id))
    }
}

fn payload(grant: Grant) -> Result<CredentialData> {
    let meta = Metadata {
        version: 1,
        client_id: grant.account.client_id,
        subject: grant.account.subject,
        refresh_token: grant.refresh_token,
    };
    Ok(CredentialData::ApiKey(ApiKeyData {
        api_key: grant.access_token,
        api_secret: Some(serde_json::to_string(&meta)?),
        token: None,
        permissions: grant.permissions,
        expires_at: Some(grant.expires_at),
    }))
}

pub(crate) async fn access_token<F: std::future::Future<Output = Result<Grant>>>(
    config: &CliConfig,
    identity: Uuid,
    id: Uuid,
    scopes: &[&str],
    renew: impl FnOnce(Registration, String, Vec<String>) -> F,
) -> Result<String> {
    let service = open_unlocked(config, &TerminalUi).await?;
    let _lock = acquire_refresh_lock().await?;
    let data = read_key(&service, identity, id).await?;
    let meta = metadata(&data)?;
    ensure!(
        scopes
            .iter()
            .all(|scope| data.permissions.iter().any(|p| p == scope)),
        "missing required permissions"
    );
    if data
        .expires_at
        .is_some_and(|expiry| expiry > Utc::now() + Duration::minutes(2))
    {
        return Ok(data.api_key);
    }
    let account = Registration {
        client_id: meta.client_id.clone(),
        subject: meta.subject.clone(),
    };
    let grant = renew(account, meta.refresh_token.clone(), data.permissions).await?;
    ensure!(
        grant.account.client_id == meta.client_id && grant.account.subject == meta.subject,
        "registration mismatch"
    );
    ensure!(
        scopes
            .iter()
            .all(|scope| grant.permissions.iter().any(|p| p == scope)),
        "required permissions revoked"
    );
    let latest = metadata(&read_key(&service, identity, id).await?)?;
    ensure!(
        latest.refresh_token == meta.refresh_token
            && latest.client_id == meta.client_id
            && latest.subject == meta.subject,
        "credential changed during renewal"
    );
    let token = grant.access_token.clone();
    service
        .update_credential_data(&id, &payload(grant)?)
        .await?;
    Ok(token)
}

async fn acquire_refresh_lock() -> Result<File> {
    tokio::task::spawn_blocking(|| {
        let home = dirs::home_dir().context("could not determine home directory")?;
        let directory = home.join(".persona");
        fs::create_dir_all(&directory)
            .with_context(|| format!("failed to create {}", directory.display()))?;
        // Keep the existing filename to serialize rotation with older CLI versions.
        let path = directory.join("chatgpt-refresh.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        file.lock_exclusive()
            .with_context(|| format!("failed to lock {}", path.display()))?;
        Ok::<File, anyhow::Error>(file)
    })
    .await
    .context("OAuth refresh lock task failed")?
}

async fn resolve_identity(service: &PersonaService, identity_ref: &str) -> Result<Identity> {
    let identity = if let Ok(id) = identity_ref.parse::<Uuid>() {
        service.get_identity(&id).await?
    } else {
        service.get_identity_by_name(identity_ref).await?
    };
    identity.with_context(|| format!("Persona identity {identity_ref:?} was not found"))
}
