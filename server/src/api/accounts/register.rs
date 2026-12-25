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
    /// MT-IAM-001a: optional SRP credential material bound in the same call.
    /// On a fresh account it is simply the first password credential; on a
    /// pre-provisioned (SCIM) account it is the claim's binding — the account
    /// becomes login-able in one round trip.
    #[serde(default)]
    srp: Option<RegisterSrpCredential>,
}

/// SRP credential material carried by a registration (device name + salt +
/// verifier, matching the account SRP register endpoint's bounds).
#[derive(Deserialize)]
pub struct RegisterSrpCredential {
    device_name: String,
    salt: String,     // base64
    verifier: String, // base64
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
///
/// MT-IAM-001a shadow-account claim: a registration for an existing account
/// that has **no credential rows at all** (a SCIM-provisioned shadow account,
/// or any account that never finished credential setup) claims it instead of
/// conflicting — one atomic conditional UPDATE flips `claimed_at` from NULL,
/// so exactly one claimant ever wins. A registration for an account that has
/// any credentials (passkeys, SRP, recovery codes, or any second factor) or
/// that was already claimed still conflicts — never overwrite existing
/// credentials (that would be account takeover). A locked / pending-recovery
/// account is not claimable either.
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
    let srp = req
        .srp
        .as_ref()
        .map(|srp| {
            let device_name = validate_device_name(&srp.device_name)?;
            let salt = decode_field("salt", &srp.salt, 64)?;
            let verifier = decode_field("verifier", &srp.verifier, 544)?;
            Ok::<_, ApiError>((device_name, salt, verifier))
        })
        .transpose()?;

    let account_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    let result = state.db.query(
        "INSERT INTO accounts (id, username, display_name, public_key, created_at, updated_at, status, version, claimed_at)
         VALUES (?, ?, ?, ?, ?, ?, 'active', 1, ?)",
    )
    .bind(&account_id)
    .bind(&username)
    .bind(&display_name)
    .bind(public_key.as_ref().map(|(_, key)| key.clone()))
    .bind(&now)
    .bind(&now)
    .bind(&now)
    .execute(state.db.pool())
    .await;

    match result {
        Ok(_) => {
            if let Some((device_name, salt, verifier)) = &srp {
                state
                    .db
                    .query(
                        "INSERT INTO account_srp_credentials (id, account_id, device_name, salt, verifier) \
                         VALUES (?, ?, ?, ?, ?)",
                    )
                    .bind(Uuid::new_v4().to_string())
                    .bind(&account_id)
                    .bind(device_name)
                    .bind(salt)
                    .bind(verifier)
                    .execute(state.db.pool())
                    .await
                    .map_err(ApiError::internal)?;
            }
            Ok((
                StatusCode::CREATED,
                Json(RegisterAccountResponse {
                    account_id,
                    username,
                    display_name: display_name.clone(),
                    public_key: public_key.map(|(raw, _)| raw),
                }),
            )
                .into_response())
        }
        Err(e) => {
            if !(crate::db::Dialect::is_unique_violation(&e) || format!("{e}").contains("UNIQUE")) {
                return Err(ApiError::internal(e));
            }
            claim_shadow_account(&state, &username, display_name, public_key, srp).await
        }
    }
}

/// MT-IAM-001a: claims a pre-provisioned (shadow) account — an existing
/// `accounts` row with zero credential rows and an unclaimed marker. The
/// conditional UPDATE is the single-use gate: it flips `claimed_at` from NULL
/// only while no credential rows exist in any credential table and the
/// account is `active`, so two concurrent claimants can never both win and an
/// account that has any credentials can never be claimed. The profile fill
/// (`COALESCE`) never overwrites an existing display name or public key —
/// claiming binds, it never replaces.
async fn claim_shadow_account(
    state: &AppState,
    username: &str,
    display_name: Option<String>,
    public_key: Option<(String, Vec<u8>)>,
    srp: Option<(String, Vec<u8>, Vec<u8>)>,
) -> Result<axum::response::Response, ApiError> {
    let Some(account_id): Option<String> = state
        .db
        .query_scalar("SELECT id FROM accounts WHERE username = ?")
        .bind(username)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?
    else {
        // Unique violation without a row (e.g. a constraint elsewhere) — same
        // conflict shape, never an existence oracle.
        return Err(ApiError::conflict("username already exists"));
    };
    let now = Utc::now().to_rfc3339();
    let mut tx = state.db.begin().await.map_err(ApiError::internal)?;
    let claimed = state
        .db
        .query(
            "UPDATE accounts SET claimed_at = ?, updated_at = ?, version = version + 1 \
             WHERE id = ? AND claimed_at IS NULL AND status = 'active' \
               AND NOT EXISTS (SELECT 1 FROM account_passkeys p WHERE p.account_id = accounts.id) \
               AND NOT EXISTS (SELECT 1 FROM account_srp_credentials s WHERE s.account_id = accounts.id) \
               AND NOT EXISTS (SELECT 1 FROM account_recovery_codes r WHERE r.account_id = accounts.id) \
               AND NOT EXISTS (SELECT 1 FROM account_two_factor t WHERE t.account_id = accounts.id) \
               AND NOT EXISTS (SELECT 1 FROM account_email_2fa e WHERE e.account_id = accounts.id) \
               AND NOT EXISTS (SELECT 1 FROM account_second_factor f WHERE f.account_id = accounts.id)",
        )
        .bind(&now)
        .bind(&now)
        .bind(&account_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
    if claimed != 1 {
        tx.rollback().await.map_err(ApiError::internal)?;
        return Err(ApiError::conflict("username already exists"));
    }
    state
        .db
        .query(
            "UPDATE accounts SET display_name = COALESCE(display_name, ?), \
             public_key = COALESCE(public_key, ?) WHERE id = ?",
        )
        .bind(&display_name)
        .bind(public_key.as_ref().map(|(_, key)| key.clone()))
        .bind(&account_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    if let Some((device_name, salt, verifier)) = &srp {
        let inserted = state
            .db
            .query(
                "INSERT INTO account_srp_credentials (id, account_id, device_name, salt, verifier) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&account_id)
            .bind(device_name)
            .bind(salt)
            .bind(verifier)
            .execute(&mut *tx)
            .await;
        match inserted {
            Ok(_) => {}
            Err(e) if crate::db::Dialect::is_unique_violation(&e) => {
                // A concurrent non-claim insert raced us — fail closed, the
                // whole claim rolls back.
                tx.rollback().await.map_err(ApiError::internal)?;
                return Err(ApiError::conflict("username already exists"));
            }
            Err(e) => return Err(ApiError::internal(e)),
        }
    }
    tx.commit().await.map_err(ApiError::internal)?;
    // Echo the hosted public key (not the request's) so a pre-hosted key is
    // never misreported as the one just bound.
    let hosted_key: Option<Vec<u8>> = state
        .db
        .query_scalar("SELECT public_key FROM accounts WHERE id = ?")
        .bind(&account_id)
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let display_name: Option<String> = state
        .db
        .query_scalar("SELECT display_name FROM accounts WHERE id = ?")
        .bind(&account_id)
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok((
        StatusCode::CREATED,
        Json(RegisterAccountResponse {
            account_id,
            username: username.to_owned(),
            display_name,
            public_key: hosted_key.map(|key| B64.encode(key)),
        }),
    )
        .into_response())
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
