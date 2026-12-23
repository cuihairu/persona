use super::*;

// ---- Account Registration ----

#[derive(Deserialize)]
pub struct RegisterAccountRequest {
    /// Username (email or handle), unique
    username: String,
    /// Optional display name
    display_name: Option<String>,
    /// MT-003 (DR-2): the account's X25519 public key, base64 (STANDARD), 32 bytes.
    /// Optional at registration; a later one-shot PUT /accounts/{id}/public-key
    /// covers clients that initialize the keypair after account creation.
    public_key: Option<String>,
    /// ADMIN-001: invite code for instances whose `registration_mode` policy
    /// is `invite_only` (ignored in `open` / `domain_allowlist` modes).
    #[serde(default)]
    invite_code: Option<String>,
}

#[derive(Serialize)]
pub struct RegisterAccountResponse {
    pub account_id: String,
    pub username: String,
    pub display_name: Option<String>,
    /// Echo of the hosted X25519 public key (base64), when supplied.
    pub public_key: Option<String>,
}

/// Decodes a base64 X25519 public key (exactly 32 bytes).
pub(crate) fn parse_public_key(raw: &str) -> Result<Vec<u8>, ApiError> {
    match B64.decode(raw.trim()) {
        Ok(key) if key.len() == 32 => Ok(key),
        Ok(key) => Err(ApiError::validation(
            "invalid public_key",
            vec![ErrorItem::batch(
                "public_key",
                format!("must decode to 32 bytes, got {}", key.len()),
            )],
        )),
        Err(_) => Err(ApiError::validation(
            "invalid public_key",
            vec![ErrorItem::batch("public_key", "malformed base64")],
        )),
    }
}

/// POST /api/v1/accounts/register
/// Creates a new account. No auth required (public registration).
pub async fn register_account(
    State(state): State<AppState>,
    Json(req): Json<RegisterAccountRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let username = req.username.trim().to_ascii_lowercase();
    if username.is_empty() || username.len() > 256 {
        return Err(ApiError::validation(
            "invalid username",
            vec![ErrorItem::batch("username", "must be 1..=256 bytes")],
        ));
    }
    // ADMIN-001: instance registration policy (open / domain_allowlist / invite_only).
    crate::api::admin::governance::enforce_registration_policy(
        &state,
        &username,
        req.invite_code.as_deref(),
    )
    .await?;
    let display_name = req
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let public_key = req
        .public_key
        .as_deref()
        .map(|raw| parse_public_key(raw).map(|key| (raw.trim().to_string(), key)))
        .transpose()?;

    let account_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    let result = state.db.query(
        "INSERT INTO accounts (id, username, display_name, public_key, created_at, updated_at, status, version)
         VALUES (?, ?, ?, ?, ?, ?, 'active', 1)",
    )
    .bind(&account_id)
    .bind(&username)
    .bind(&display_name)
    .bind(public_key.as_ref().map(|(_, key)| key.clone()))
    .bind(&now)
    .bind(&now)
    .execute(state.db.pool())
    .await;

    match result {
        Ok(_) => Ok((
            StatusCode::CREATED,
            Json(RegisterAccountResponse {
                account_id,
                username,
                display_name: display_name.clone(),
                public_key: public_key.map(|(raw, _)| raw),
            }),
        )),
        Err(e) => {
            if crate::db::Dialect::is_unique_violation(&e) || format!("{e}").contains("UNIQUE") {
                Err(ApiError::conflict("username already exists"))
            } else {
                Err(ApiError::internal(e))
            }
        }
    }
}

// ---- Account info & hosted public key (MT-003, DR-2) ----

#[derive(Serialize)]
pub struct AccountInfoResponse {
    pub account_id: String,
    pub username: String,
    pub display_name: Option<String>,
    /// base64 (STANDARD) X25519 public key; null until initialized.
    pub public_key: Option<String>,
    pub status: String,
    pub created_at: String,
}

/// GET /api/v1/accounts/{account_id}: the account's public profile (incl. the hosted
/// public key). Behind require_account_bearer (own-account path only).
pub async fn get_account(
    State(state): State<AppState>,
    Path(account_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let row = state
        .db
        .query(
            "SELECT id, username, display_name, public_key, status, created_at \
             FROM accounts WHERE id = ?",
        )
        .bind(&account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let Some(row) = row else {
        return Err(ApiError::absent("account not found"));
    };
    let public_key: Option<Vec<u8>> = row.get("public_key");
    Ok(Json(AccountInfoResponse {
        account_id: row.get("id"),
        username: row.get("username"),
        display_name: row.get("display_name"),
        public_key: public_key.map(|key| B64.encode(key)),
        status: row.get("status"),
        created_at: row.get("created_at"),
    }))
}

#[derive(Deserialize)]
pub struct SetPublicKeyRequest {
    /// base64 (STANDARD) X25519 public key, 32 bytes.
    public_key: String,
}

/// PUT /api/v1/accounts/{account_id}/public-key: one-shot initialization of the
/// hosted public key. The key anchors the org two-step enrollment fingerprint check
/// (DR-2), so it is **immutable** through this surface: an existing key 409s (key
/// rotation with envelope re-wrapping is a later-phase flow).
pub async fn set_account_public_key(
    State(state): State<AppState>,
    Path(account_id): Path<String>,
    Json(req): Json<SetPublicKeyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let key = parse_public_key(&req.public_key)?;
    let now = Utc::now().to_rfc3339();
    let updated = state
        .db
        .query(
            "UPDATE accounts SET public_key = ?, updated_at = ?, version = version + 1 \
             WHERE id = ? AND public_key IS NULL",
        )
        .bind(&key)
        .bind(&now)
        .bind(&account_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if updated.rows_affected() == 1 {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    // 0 rows: unknown account (404) or already initialized (409) — distinguish
    // explicitly; both are client-visible but neither leaks beyond the owner path.
    let exists: Option<i64> = state
        .db
        .query_scalar("SELECT 1 FROM accounts WHERE id = ?")
        .bind(&account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if exists.is_none() {
        return Ok(ApiError::absent("account not found").into_response());
    }
    Ok(ApiError::conflict("public_key is already initialized and immutable").into_response())
}

// ---- Account Login (Passkey) ----
