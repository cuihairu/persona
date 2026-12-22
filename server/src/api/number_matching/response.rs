use super::*;

/// POST /api/v1/nm/challenges/{txid}/response — the approver submits the
/// signed decision. The server verifies the signature against the enrolled
/// verify key, enforces one-time use (any second response for the same txid
/// is rejected), counts wrong numbers (three strikes fail the challenge) and
/// fans panic out as alerts to every enrolled device.
pub async fn submit_response(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
    Path(txid): Path<String>,
    Json(req): Json<RespondRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    sweep_expired(&state).await?;
    let row: Option<AnyRow> = state
        .db
        .query(
            "SELECT requesting_device, approver_device, number_hash, context_digest,
                same_device, status, attempts_left, expires_at
         FROM nm_challenges WHERE txid = ?",
        )
        .bind(&txid)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let row = row.ok_or_else(|| ApiError::absent("no such challenge"))?;
    if row.get::<String, _>("approver_device") != device {
        return Err(ApiError::forbidden(
            "only the targeted approver device may respond",
        ));
    }
    let status: String = row.get("status");
    if status != "pending" {
        // One-time use: a replayed response lands here (terminal state).
        // The sweep may have flipped an overdue row to 'expired' — name it.
        if status == "expired" {
            return Err(ApiError::conflict("challenge expired"));
        }
        return Err(ApiError::conflict(
            "challenge already decided (replay rejected)",
        ));
    }
    let expires_at: String = row.get("expires_at");
    if secs_since_rfc3339(&expires_at)? <= Utc::now().timestamp() {
        state
            .db
            .query("UPDATE nm_challenges SET status = 'expired' WHERE txid = ?")
            .bind(&txid)
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        return Err(ApiError::conflict("challenge expired"));
    }
    let same_device = row.get::<i64, _>("same_device") != 0;
    let stored_hash: String = row.get("number_hash");
    let stored_digest: String = row.get("context_digest");

    // Signature verification against the enrolled verify key.
    let enrolled: Option<String> = state
        .db
        .query_scalar("SELECT verify_key FROM nm_device_keys WHERE device = ?")
        .bind(&device)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let verify_key_b64 =
        enrolled.ok_or_else(|| ApiError::absent("this device has not enrolled a verify key"))?;
    let verify_key = nm::parse_verify_key(&verify_key_b64).map_err(ApiError::internal)?;
    let envelope = nm::NmResponseEnvelope {
        payload: req.payload,
        signature: req.signature,
    };
    let payload = nm::verify_response(&verify_key, &envelope)
        .map_err(|e| ApiError::validation(e.to_string(), Vec::new()))?;

    // Structural checks: txid binding, context digest binding, number hash.
    if payload.txid != txid {
        return Err(ApiError::validation("response txid mismatch", Vec::new()));
    }
    if payload.context_digest != stored_digest {
        return Err(ApiError::validation(
            "response context digest mismatch",
            Vec::new(),
        ));
    }
    if payload.same_device != same_device {
        return Err(ApiError::validation(
            "same-device flag mismatch",
            Vec::new(),
        ));
    }
    if !same_device {
        let attempts_left: i64 = row.get("attempts_left");
        if nm::number_hash(&payload.number) != stored_hash {
            if attempts_left <= 1 {
                state
                    .db
                    .query(
                        "UPDATE nm_challenges SET status = 'failed', attempts_left = 0,
                            decided_at = ? WHERE txid = ?",
                    )
                    .bind(now_rfc3339())
                    .bind(&txid)
                    .execute(state.db.pool())
                    .await
                    .map_err(ApiError::internal)?;
                return Err(ApiError::validation(
                    "challenge number mismatch: challenge invalidated",
                    Vec::new(),
                ));
            }
            state
                .db
                .query("UPDATE nm_challenges SET attempts_left = ? WHERE txid = ?")
                .bind(attempts_left - 1)
                .bind(&txid)
                .execute(state.db.pool())
                .await
                .map_err(ApiError::internal)?;
            return Err(ApiError::validation(
                format!(
                    "challenge number mismatch: {} attempts left",
                    attempts_left - 1
                ),
                Vec::new(),
            ));
        }
    }

    // Decision dispatch.
    let decision = payload.decision;
    let new_status = match decision {
        nm::NmDecision::Approve => "approved",
        nm::NmDecision::Deny => "denied",
        nm::NmDecision::Panic => "panicked",
    };
    state
        .db
        .query(
            "UPDATE nm_challenges
         SET status = ?, attempts_left = 0, response_payload = ?, response_signature = ?,
             decided_at = ?
         WHERE txid = ?",
        )
        .bind(new_status)
        .bind(&envelope.payload)
        .bind(&envelope.signature)
        .bind(now_rfc3339())
        .bind(&txid)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;

    if decision.is_rejection() {
        record_rejection_throttle(&state, &device).await?;
    } else {
        // Approve is a good-faith signal: the consecutive-rejection counter
        // resets. An armed silence window is left to run its course — it was
        // earned by the rejections, and a pending challenge approved during
        // the window does not un-ring that bell.
        state
            .db
            .query(&state.db.dialect().upsert_stmt(
                "nm_throttle",
                "device, consecutive_denials, silence_until, updated_at",
                "?, 0, NULL, ?",
                "device",
                "consecutive_denials = 0, updated_at = excluded.updated_at",
            ))
            .bind(&device)
            .bind(now_rfc3339())
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
    }
    if decision == nm::NmDecision::Panic {
        fan_out_panic_alerts(&state, &txid, &device, &stored_digest).await?;
    }

    Ok(Json(json!({ "status": new_status })))
}

/// Panic: broadcast an alert to every device the relay knows — all NM-enrolled
/// devices plus every device seen in a challenge — except the one that raised
/// it (it already knows). Each device consumes its own copy via GET /nm/alerts.
async fn fan_out_panic_alerts(
    state: &AppState,
    txid: &str,
    origin: &str,
    digest: &str,
) -> Result<(), ApiError> {
    let now = now_rfc3339();
    let rows: Vec<String> = state
        .db
        .query(
            "SELECT device FROM nm_device_keys
         UNION SELECT requesting_device FROM nm_challenges
         UNION SELECT approver_device FROM nm_challenges",
        )
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .into_iter()
        .map(|row: AnyRow| row.get::<String, _>(0))
        .collect();
    for device in rows {
        if device == origin {
            continue;
        }
        state.db.query(
            "INSERT INTO nm_alerts (txid, target_device, origin_device, context_digest, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(txid)
        .bind(&device)
        .bind(origin)
        .bind(digest)
        .bind(&now)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    }
    Ok(())
}

/// GET /api/v1/nm/alerts — pending panic alerts for me (fetch consumes,
/// mailbox semantics, same as the pairing relay's GET).
pub async fn alerts(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    let rows = NmRepository::take_alerts(&state.db, &device)
        .await
        .map_err(ApiError::internal)?;
    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            json!({
                "txid": row.txid,
                "origin_device": row.origin_device,
                "context_digest": row.context_digest,
                "created_at": row.created_at,
            })
        })
        .collect();
    Ok(Json(json!({ "alerts": items })))
}
