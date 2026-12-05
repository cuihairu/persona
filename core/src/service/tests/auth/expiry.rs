use super::*;

/// Opt-in policy flags rotation at unlock; flag persists for the UI.
#[tokio::test]
async fn password_expiry_policy_flags_rotation_on_unlock() {
    let (db, mut service) = unlocked_service().await;
    set_password_expiry(&db, Some(90)).await;
    backdate_password_updated_at(&db, 91).await;

    let result = service.authenticate_user("master-pin").await.unwrap();
    assert_eq!(result, AuthResult::PasswordChangeRequired);

    let ua = UserAuthRepository::new(db.clone())
        .get_first()
        .await
        .unwrap()
        .unwrap();
    assert!(ua.password_change_required);
}

/// Fresh password inside the window still unlocks; no policy unlocks too.
#[tokio::test]
async fn password_expiry_policy_untouched_when_inside_window_or_absent() {
    let (db, mut service) = unlocked_service().await;
    set_password_expiry(&db, Some(90)).await;
    // password_updated_at == now (initialize_user stamped it)
    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    );

    // No policy at all (regression: default None never flags).
    let (db2, mut service2) = unlocked_service().await;
    assert_eq!(
        service2.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    );
    let ua = UserAuthRepository::new(db2.clone())
        .get_first()
        .await
        .unwrap()
        .unwrap();
    assert!(!ua.password_change_required);
}

/// Fail-open: unreadable workspace settings must never block unlock.
#[tokio::test]
async fn password_expiry_policy_fails_open_on_settings_error() {
    let (db, mut service) = unlocked_service().await;
    set_password_expiry(&db, Some(90)).await;
    backdate_password_updated_at(&db, 91).await;
    sqlx::query("DROP TABLE workspaces")
        .execute(db.pool())
        .await
        .unwrap();

    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    );
}

/// Defense arm for the expiry policy missing a timestamp: the policy is on but the row has no
/// password_updated_at (a pre-migration old row) -> the decision is skipped, never locking the
/// user out of unlocking over a missing timestamp (fail-open).
#[tokio::test]
async fn password_expiry_skips_rows_without_timestamp() {
    let (_dir, db, mut service) = travel_fixture().await;

    let ws_repo = crate::storage::WorkspaceRepository::new(db.clone());
    let mut ws = Repository::find_all(&ws_repo).await.unwrap().remove(0);
    ws.settings.password_expiry_days = Some(30);
    Repository::update(&ws_repo, &ws).await.unwrap();

    sqlx::query("UPDATE user_auth SET password_updated_at = NULL")
        .execute(db.pool())
        .await
        .unwrap();

    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    );
}
