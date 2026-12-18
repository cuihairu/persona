//! CLI bindings for automation. Vault handles never leave this module.
use super::{open_unlocked, refs};
use crate::{config::CliConfig, utils::prompt::TerminalUi};
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Duration, Utc};
use fs2::FileExt;
use persona_core::{
    models::{ApiKeyData, CredentialData, CredentialType, SecurityLevel},
    Identity, PersonaService,
};
use serde::{Deserialize, Serialize};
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

struct KeySnapshot {
    data: ApiKeyData,
    updated_at: DateTime<Utc>,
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
        let key = service
            .standalone_api_key(credential.identity_id, credential.id)
            .await?;
        keys.push((name, key));
    }
    Ok(keys)
}

async fn read_key(service: &PersonaService, identity: Uuid, id: Uuid) -> Result<KeySnapshot> {
    let (data, updated_at) = service.api_key_snapshot(identity, id).await?;
    Ok(KeySnapshot { data, updated_at })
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
    existing: Option<(Uuid, Registration, DateTime<Utc>)>,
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
        let snapshot = read_key(&service, identity, id).await?;
        let meta = metadata(&snapshot.data)?;
        Some((
            id,
            Registration {
                client_id: meta.client_id,
                subject: meta.subject,
            },
            snapshot.updated_at,
        ))
    } else {
        None
    };
    Ok(LoginTarget { identity, existing })
}

impl LoginTarget {
    pub(crate) fn registration(&self) -> Option<&Registration> {
        self.existing.as_ref().map(|(_, account, _)| account)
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
        let id = if let Some((id, _, expected_version)) = self.existing {
            let snapshot = read_key(&service, self.identity, id).await?;
            let current = metadata(&snapshot.data)?;
            ensure!(
                current.client_id == grant.account.client_id
                    && current.subject == grant.account.subject,
                "registration changed during sign-in"
            );
            service
                .update_credential_data_if_version(&id, &expected_version, &payload(grant)?)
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

fn require_scopes(permissions: &[String], scopes: &[&str]) -> Result<()> {
    ensure!(
        scopes
            .iter()
            .all(|scope| permissions.iter().any(|p| p == scope)),
        "missing required permissions"
    );
    Ok(())
}

fn concurrent_token(data: ApiKeyData, previous: &Metadata, scopes: &[&str]) -> Result<String> {
    require_scopes(&data.permissions, scopes)?;
    ensure!(
        data.expires_at
            .is_some_and(|expiry| expiry > Utc::now() + Duration::minutes(2)),
        "credential changed on another device while the provider token was renewing"
    );
    let latest = metadata(&data)?;
    ensure!(
        latest.client_id == previous.client_id && latest.subject == previous.subject,
        "provider account changed on another device during renewal"
    );
    Ok(data.api_key)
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
    let snapshot = read_key(&service, identity, id).await?;
    let data = &snapshot.data;
    let meta = metadata(data)?;
    require_scopes(&data.permissions, scopes)?;
    if data
        .expires_at
        .is_some_and(|expiry| expiry > Utc::now() + Duration::minutes(2))
    {
        return Ok(data.api_key.clone());
    }
    let account = Registration {
        client_id: meta.client_id.clone(),
        subject: meta.subject.clone(),
    };
    let grant = renew(
        account,
        meta.refresh_token.clone(),
        data.permissions.clone(),
    )
    .await?;
    ensure!(
        grant.account.client_id == meta.client_id && grant.account.subject == meta.subject,
        "registration mismatch"
    );
    require_scopes(&grant.permissions, scopes)?;
    ensure!(
        !grant.access_token.is_empty() && grant.expires_at > Utc::now(),
        "invalid renewed access token"
    );
    let latest = read_key(&service, identity, id).await?;
    if latest.updated_at != snapshot.updated_at {
        return concurrent_token(latest.data, &meta, scopes);
    }
    let token = grant.access_token.clone();
    service
        .update_credential_data_if_version(&id, &snapshot.updated_at, &payload(grant)?)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_renewal_rechecks_scope_account_and_expiry() {
        let meta = Metadata {
            version: 1,
            client_id: "app".into(),
            subject: "owner".into(),
            refresh_token: "refresh".into(),
        };
        let key = ApiKeyData {
            api_key: "new".into(),
            api_secret: Some(serde_json::to_string(&meta).unwrap()),
            token: None,
            permissions: vec!["required".into()],
            expires_at: Some(Utc::now() + Duration::hours(1)),
        };
        let check = |data| concurrent_token(data, &meta, &["required"]);
        assert_eq!(check(key.clone()).unwrap(), "new");
        assert!(check(ApiKeyData {
            permissions: vec![],
            ..key.clone()
        })
        .is_err());
        assert!(check(ApiKeyData {
            expires_at: Some(Utc::now()),
            ..key.clone()
        })
        .is_err());
        let mut other = metadata(&key).unwrap();
        other.subject = "other".into();
        assert!(check(ApiKeyData {
            api_secret: Some(serde_json::to_string(&other).unwrap()),
            ..key
        })
        .is_err());
    }
}
