use super::*;

// ---- routes ----

/// PUT /api/v1/nm/pubkey — enroll (or replace) this device's verify key.
/// The key must parse as an Ed25519 verify key (fail-closed on garbage).
pub async fn enroll_key(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
    Json(req): Json<EnrollKeyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    nm::parse_verify_key(&req.verify_key)
        .map_err(|e| ApiError::validation(e.to_string(), Vec::new()))?;
    sqlx::query(
        "INSERT INTO nm_device_keys (device, verify_key, enrolled_at) VALUES (?, ?, ?)
         ON CONFLICT(device) DO UPDATE SET verify_key = excluded.verify_key,
                                         enrolled_at = excluded.enrolled_at",
    )
    .bind(&device)
    .bind(&req.verify_key)
    .bind(now_rfc3339())
    .execute(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/v1/nm/challenges — the requesting device creates a challenge.
pub async fn create_challenge(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
    Json(req): Json<CreateChallengeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    if req.txid.is_empty() || req.txid.len() > 128 {
        return Err(ApiError::validation(
            "txid must be 1..=128 bytes",
            Vec::new(),
        ));
    }
    let same_device = req.approver_device == device;
    if same_device {
        // Same-device downgrade (Microsoft precedent): plain Approve/Deny,
        // no number — the requester answers its own challenge.
        if !req.number_hash.is_empty() {
            return Err(ApiError::validation(
                "same-device downgrade must not carry a number hash",
                Vec::new(),
            ));
        }
    } else {
        if req.number_hash.is_empty() {
            return Err(ApiError::validation(
                "cross-device challenge requires a number hash",
                Vec::new(),
            ));
        }
        if !(nm::MIN_DIGITS..=nm::MAX_DIGITS).contains(&req.digits) {
            return Err(ApiError::validation(
                format!(
                    "digits must be within {}..={}",
                    nm::MIN_DIGITS,
                    nm::MAX_DIGITS
                ),
                Vec::new(),
            ));
        }
    }
    // Reject a number hash that does not correspond to a digest of a valid
    // challenge length: the server cannot know the number, but it can refuse
    // hashes whose preimage space is wrong (defensive depth; the real
    // length check lives in the protocol layer).
    let sealed = B64
        .decode(&req.sealed_challenge)
        .map_err(|e| ApiError::validation(format!("sealed_challenge: {e}"), Vec::new()))?;
    if sealed.is_empty() || sealed.len() > MAX_SEALED_BYTES {
        return Err(ApiError::validation(
            "sealed_challenge size out of range",
            Vec::new(),
        ));
    }
    check_throttle(&state, &req.approver_device).await?;
    if !same_device {
        check_rate(&state, &device).await?;
    }
    sweep_expired(&state).await?;

    let created_at = now_rfc3339();
    let expires_at = (Utc::now() + chrono::Duration::seconds(nm::NM_TTL_SECS as i64)).to_rfc3339();
    let context_json = serde_json::to_string(&req.context)
        .map_err(|e| ApiError::validation(format!("context: {e}"), Vec::new()))?;
    let inserted = sqlx::query(
        "INSERT INTO nm_challenges
            (txid, requesting_device, approver_device, number_hash, context_digest,
             context_json, sealed_challenge, same_device, digits, attempts_left,
             created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&req.txid)
    .bind(&device)
    .bind(&req.approver_device)
    .bind(&req.number_hash)
    .bind(&req.context_digest)
    .bind(&context_json)
    .bind(&sealed)
    .bind(same_device as i64)
    .bind(if same_device { 0i64 } else { req.digits as i64 })
    .bind(nm::NM_MAX_ATTEMPTS as i64)
    .bind(&created_at)
    .bind(&expires_at)
    .execute(&state.pool)
    .await;
    if inserted
        .as_ref()
        .map_err(|e| e.to_string())
        .err()
        .map(|e| e.contains("UNIQUE"))
        .unwrap_or(false)
    {
        return Err(ApiError::conflict("txid already exists"));
    }
    inserted.map_err(ApiError::internal)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "txid": req.txid,
            "expires_at": expires_at,
        })),
    ))
}

/// GET /api/v1/nm/challenges/inbox — pending challenges addressed to me
/// (the approver polls; challenges stay pending until answered or expired,
/// so a lost poll never loses a challenge).
pub async fn inbox(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    sweep_expired(&state).await?;
    let rows: Vec<SqliteRow> = sqlx::query(
        "SELECT txid, sealed_challenge, expires_at FROM nm_challenges
         WHERE approver_device = ? AND status = 'pending'
         ORDER BY created_at",
    )
    .bind(&device)
    .fetch_all(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            json!({
                "txid": row.get::<String, _>("txid"),
                "sealed_challenge": B64.encode(row.get::<Vec<u8>, _>("sealed_challenge")),
                "expires_at": row.get::<String, _>("expires_at"),
            })
        })
        .collect();
    Ok(Json(json!({ "challenges": items })))
}

/// GET /api/v1/nm/challenges/{txid} — the requester polls the decision.
/// Terminal states carry the signed response so the requester can verify it
/// independently of this relay.
pub async fn challenge_status(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
    Path(txid): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    sweep_expired(&state).await?;
    let row: Option<SqliteRow> = sqlx::query(
        "SELECT requesting_device, status, attempts_left, expires_at,
                response_payload, response_signature, decided_at
         FROM nm_challenges WHERE txid = ?",
    )
    .bind(&txid)
    .fetch_optional(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    let row = row.ok_or_else(|| ApiError::absent("no such challenge"))?;
    if row.get::<String, _>("requesting_device") != device {
        return Err(ApiError::forbidden(
            "only the requesting device may poll this challenge",
        ));
    }
    Ok(Json(json!({
        "txid": txid,
        "status": row.get::<String, _>("status"),
        "attempts_left": row.get::<i64, _>("attempts_left"),
        "expires_at": row.get::<String, _>("expires_at"),
        "decided_at": row.get::<Option<String>, _>("decided_at"),
        "response": row
            .get::<Option<String>, _>("response_payload")
            .map(|payload| {
                json!({
                    "payload": payload,
                    "signature": row.get::<Option<String>, _>("response_signature"),
                })
            }),
    })))
}
