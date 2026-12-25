//! MT-RT-001f (DR-11): org machine API keys — the `org_api_keys` management
//! surface behind `/{org_id}/api-keys`.
//!
//! A machine key is an org-level `client_id` + `client_secret` pair for external
//! automation to manage members, groups and collections. The secret is stored
//! as an Argon2id PHC (`secret_hash`) and is returned **exactly once** — in the
//! create / rotate response. Every list/rotate/revoke response carries metadata
//! only, so a leaked listing can never reveal a usable credential.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use persona_core::crypto::hashing::PasswordHasher;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{record_event, require_org_admin, ApiError, ErrorItem};
use crate::auth::AccountId;
use crate::db::dialect::Dialect;
use crate::db::repo::{OrgApiKeyRow, OrgApiKeyWrite, OrgApiKeysRepository};
use crate::state::AppState;

const MAX_KEY_NAME_LEN: usize = 100;
/// Scope allow-list a key may be created with (the automation surface only —
/// never vault content, envelopes, or the org key itself).
const SCOPES: [&str; 6] = [
    "members.read",
    "members.write",
    "collections.read",
    "collections.write",
    "groups.read",
    "groups.write",
];

/// Generate a `client_secret` (random 32 bytes, base64url). Returned once.
pub(crate) fn generate_client_secret() -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let raw: [u8; 32] = rand::random();
    URL_SAFE_NO_PAD.encode(raw)
}

/// Argon2id PHC of the secret (the only form that ever touches the database).
pub(crate) fn hash_secret(secret: &str) -> Result<String, ApiError> {
    PasswordHasher::new()
        .hash_password(secret)
        .map_err(|e| ApiError::internal(format!("api key hashing failed: {e}")))
}

/// Constant-time verification: Argon2's verifier compares the digest in constant
/// time; the PHC's random salt means equal secrets never hash equal.
pub fn verify_secret(secret_hash: &str, presented: &str) -> Result<bool, ApiError> {
    PasswordHasher::new()
        .verify_password(presented, secret_hash)
        .map_err(|e| ApiError::internal(format!("api key verify failed: {e}")))
}

/// A fixed Argon2id PHC used to make an unknown `client_id` cost the same
/// verification time as a wrong secret (the refusal responses are identical,
/// and this keeps the timing comparable too). Computed once per process.
pub fn dummy_phc() -> &'static str {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| {
        PasswordHasher::new()
            .hash_password("persona-org-api-key-dummy")
            .unwrap_or_default()
    })
}

#[derive(Debug, Deserialize)]
pub struct CreateApiKeyRequest {
    pub name: String,
    pub scopes: Vec<String>,
    /// Optional expiry (RFC3339). Omitted = no expiry.
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// A key's metadata (never the secret, never the hash).
#[derive(Debug, Serialize)]
pub struct ApiKeyMeta {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub created_by: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    pub expires_at: Option<String>,
}

impl From<&OrgApiKeyRow> for ApiKeyMeta {
    fn from(row: &OrgApiKeyRow) -> Self {
        Self {
            id: row.id.clone(),
            org_id: row.org_id.clone(),
            name: row.name.clone(),
            client_id: row.client_id.clone(),
            scopes: row.scope_list(),
            created_by: row.created_by.clone(),
            created_at: row.created_at.clone(),
            last_used_at: row.last_used_at.clone(),
            revoked_at: row.revoked_at.clone(),
            expires_at: row.expires_at.clone(),
        }
    }
}

fn validate_key_name(name: &str) -> Result<(), ApiError> {
    let name = name.trim();
    if name.is_empty() || name.len() > MAX_KEY_NAME_LEN {
        return Err(ApiError::validation(
            "invalid api key name",
            vec![ErrorItem::batch("name", "1-100 characters required")],
        ));
    }
    Ok(())
}

fn validate_scopes(scopes: &[String]) -> Result<Vec<String>, ApiError> {
    if scopes.is_empty() {
        return Err(ApiError::validation(
            "invalid scopes",
            vec![ErrorItem::batch("scopes", "at least one scope required")],
        ));
    }
    let mut seen: Vec<String> = Vec::new();
    let mut items = Vec::new();
    for (index, scope) in scopes.iter().enumerate() {
        if SCOPES.contains(&scope.as_str()) {
            if seen.contains(scope) {
                continue; // duplicate, not an error
            }
            seen.push(scope.clone());
        } else {
            items.push(ErrorItem::at(
                index,
                "scopes",
                format!("must be one of {}", SCOPES.join("/")),
            ));
        }
    }
    if !items.is_empty() {
        return Err(ApiError::validation("invalid scopes", items));
    }
    Ok(seen)
}

fn generate_client_id() -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let raw: [u8; 12] = rand::random();
    format!("ak_{}", URL_SAFE_NO_PAD.encode(raw))
}

/// Normalize an optional expiry to the RFC3339 UTC millisecond form the rest
/// of the schema uses, so the verifier's lexicographic comparison against
/// `now` is well defined. An unparseable value is a 422.
fn normalize_expires_at(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let parsed = chrono::DateTime::parse_from_rfc3339(raw).map_err(|_| {
        ApiError::validation(
            "invalid expires_at",
            vec![ErrorItem::batch(
                "expires_at",
                "must be an RFC3339 timestamp",
            )],
        )
    })?;
    Ok(Some(
        parsed
            .with_timezone(&chrono::Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    ))
}

/// POST /{org_id}/api-keys — create a machine key (confirmed owner/admin).
/// Returns the `client_secret` exactly once.
pub async fn create_api_key(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Json(req): Json<CreateApiKeyRequest>,
) -> Result<(StatusCode, Json<ApiKeyResponse>), ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    validate_key_name(&req.name)?;
    let scopes = validate_scopes(&req.scopes)?;
    let scope_str = scopes.join(",");
    let expires_at = normalize_expires_at(req.expires_at.as_deref())?;
    let secret = generate_client_secret();
    let secret_hash = hash_secret(&secret)?;
    let id = Uuid::new_v4().to_string();
    let client_id = generate_client_id();
    OrgApiKeysRepository::insert(
        &state.db,
        &OrgApiKeyWrite {
            id: &id,
            org_id: &org_id,
            name: req.name.trim(),
            client_id: &client_id,
            secret_hash: &secret_hash,
            scopes: &scope_str,
            created_by: &account.0,
            expires_at: expires_at.as_deref(),
        },
    )
    .await
    .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "api_key_created",
        Some("api_key"),
        Some(&id),
        Some(serde_json::json!({ "name": req.name.trim(), "scopes": scopes })),
    )
    .await?;
    let row = OrgApiKeysRepository::fetch_by_id(&state.db, &org_id, &id)
        .await
        .map_err(ApiError::internal)?
        .expect("row was just inserted");
    Ok((
        StatusCode::CREATED,
        Json(ApiKeyResponse {
            key: ApiKeyMeta::from(&row),
            client_secret: secret,
        }),
    ))
}

/// The one-time secret rides with the key metadata on create/rotate.
#[derive(Debug, Serialize)]
pub struct ApiKeyResponse {
    pub key: ApiKeyMeta,
    /// Returned exactly once (create/rotate). Never stored, logged or listed.
    pub client_secret: String,
}

/// GET /{org_id}/api-keys — metadata only (never the secret or its hash).
pub async fn list_api_keys(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let rows = OrgApiKeysRepository::list_for_org(&state.db, &org_id)
        .await
        .map_err(ApiError::internal)?;
    let keys: Vec<ApiKeyMeta> = rows.iter().map(ApiKeyMeta::from).collect();
    Ok(Json(serde_json::json!({ "keys": keys })))
}

/// POST /{org_id}/api-keys/{key_id}/rotate — replace the secret (the old one
/// dies immediately). Returns the new secret exactly once. Takes no body:
/// rotation is a secret replacement, not a metadata edit.
pub async fn rotate_api_key(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, key_id)): Path<(String, String)>,
) -> Result<Json<ApiKeyResponse>, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let Some(existing) = OrgApiKeysRepository::fetch_by_id(&state.db, &org_id, &key_id)
        .await
        .map_err(ApiError::internal)?
    else {
        return Err(ApiError::absent("api key not found"));
    };
    if existing.revoked_at.is_some() {
        return Err(ApiError::forbidden("a revoked api key cannot be rotated"));
    }
    let secret = generate_client_secret();
    let secret_hash = hash_secret(&secret)?;
    let changed = OrgApiKeysRepository::set_secret_hash(&state.db, &org_id, &key_id, &secret_hash)
        .await
        .map_err(ApiError::internal)?;
    if changed == 0 {
        return Err(ApiError::absent("api key not found"));
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "api_key_rotated",
        Some("api_key"),
        Some(&key_id),
        Some(serde_json::json!({ "client_id": existing.client_id })),
    )
    .await?;
    let row = OrgApiKeysRepository::fetch_by_id(&state.db, &org_id, &key_id)
        .await
        .map_err(ApiError::internal)?
        .expect("row was just updated");
    Ok(Json(ApiKeyResponse {
        key: ApiKeyMeta::from(&row),
        client_secret: secret,
    }))
}

/// POST /{org_id}/api-keys/{key_id}/revoke — one-way disable (idempotent).
pub async fn revoke_api_key(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, key_id)): Path<(String, String)>,
) -> Result<Json<ApiKeyMeta>, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let Some(existing) = OrgApiKeysRepository::fetch_by_id(&state.db, &org_id, &key_id)
        .await
        .map_err(ApiError::internal)?
    else {
        return Err(ApiError::absent("api key not found"));
    };
    if existing.revoked_at.is_none() {
        let changed =
            OrgApiKeysRepository::set_revoked(&state.db, &org_id, &key_id, &Dialect::now_rfc3339())
                .await
                .map_err(ApiError::internal)?;
        if changed == 0 {
            return Err(ApiError::absent("api key not found"));
        }
        record_event(
            &state,
            &org_id,
            Some(&account.0),
            "api_key_revoked",
            Some("api_key"),
            Some(&key_id),
            Some(serde_json::json!({ "client_id": existing.client_id })),
        )
        .await?;
    }
    let row = OrgApiKeysRepository::fetch_by_id(&state.db, &org_id, &key_id)
        .await
        .map_err(ApiError::internal)?
        .expect("row exists");
    Ok(Json(ApiKeyMeta::from(&row)))
}
