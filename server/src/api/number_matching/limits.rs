use super::*;

// ---- helpers ----

pub(super) fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

pub(super) fn secs_since_rfc3339(value: &str) -> Result<i64, ApiError> {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|t| t.timestamp())
        .map_err(ApiError::internal)
}

/// Lazily expires pending challenges whose deadline passed (the sweep runs on
/// every inbox poll; terminal states are never rewritten).
pub(super) async fn sweep_expired(state: &AppState) -> Result<(), ApiError> {
    let now = now_rfc3339();
    sqlx::query(
        "UPDATE nm_challenges SET status = 'expired'
         WHERE status = 'pending' AND expires_at <= ?",
    )
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    Ok(())
}

/// The throttle row for an approver device, applying an active silence window.
pub(super) async fn check_throttle(state: &AppState, approver: &str) -> Result<(), ApiError> {
    let row: Option<SqliteRow> =
        sqlx::query("SELECT silence_until FROM nm_throttle WHERE device = ?")
            .bind(approver)
            .fetch_optional(&state.pool)
            .await
            .map_err(ApiError::internal)?;
    let Some(row) = row else {
        return Ok(());
    };
    let silence_until: Option<String> = row.get("silence_until");
    if let Some(until) = silence_until {
        if secs_since_rfc3339(&until)? > Utc::now().timestamp() {
            return Err(ApiError::too_many_requests(format!(
                "approver device is in a rejection silence period until {until}"
            )));
        }
    }
    Ok(())
}

/// Rolling per-minute creation cap for the requesting device.
pub(super) async fn check_rate(state: &AppState, requester: &str) -> Result<(), ApiError> {
    let window_start = (Utc::now() - chrono::Duration::seconds(60)).to_rfc3339();
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM nm_challenges
         WHERE requesting_device = ? AND created_at > ?",
    )
    .bind(requester)
    .bind(&window_start)
    .fetch_one(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    if count >= nm::NM_MAX_CHALLENGES_PER_MINUTE as i64 {
        return Err(ApiError::too_many_requests(format!(
            "at most {} challenges per minute",
            nm::NM_MAX_CHALLENGES_PER_MINUTE
        )));
    }
    Ok(())
}

/// Deny/panic advance the consecutive-rejection counter; reaching the cap
/// arms the silence period and resets the counter (the silence window is the
/// punishment, not a permanent ban).
pub(super) async fn record_rejection_throttle(
    state: &AppState,
    approver: &str,
) -> Result<(), ApiError> {
    let now = now_rfc3339();
    let row: Option<i64> =
        sqlx::query_scalar("SELECT consecutive_denials FROM nm_throttle WHERE device = ?")
            .bind(approver)
            .fetch_optional(&state.pool)
            .await
            .map_err(ApiError::internal)?;
    let denials = row.unwrap_or(0) + 1;
    if denials >= nm::NM_MAX_CONSECUTIVE_DENIALS as i64 {
        let until = (Utc::now() + chrono::Duration::seconds(nm::NM_DENIAL_SILENCE_SECS as i64))
            .to_rfc3339();
        sqlx::query(
            "INSERT INTO nm_throttle (device, consecutive_denials, silence_until, updated_at)
             VALUES (?, 0, ?, ?)
             ON CONFLICT(device) DO UPDATE SET consecutive_denials = 0,
                                             silence_until = excluded.silence_until,
                                             updated_at = excluded.updated_at",
        )
        .bind(approver)
        .bind(&until)
        .bind(&now)
        .execute(&state.pool)
        .await
        .map_err(ApiError::internal)?;
    } else {
        sqlx::query(
            "INSERT INTO nm_throttle (device, consecutive_denials, silence_until, updated_at)
             VALUES (?, ?, NULL, ?)
             ON CONFLICT(device) DO UPDATE SET consecutive_denials = excluded.consecutive_denials,
                                             updated_at = excluded.updated_at",
        )
        .bind(approver)
        .bind(denials)
        .bind(&now)
        .execute(&state.pool)
        .await
        .map_err(ApiError::internal)?;
    }
    Ok(())
}
