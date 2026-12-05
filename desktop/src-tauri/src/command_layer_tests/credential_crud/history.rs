use super::*;

/// 1Password alignment batch B: item history — creating and toggling
/// favorite write history rows automatically, and get_credential_history returns
/// the timeline (newest first) with field-level diffs.
#[tokio::test]
async fn credential_history_tracks_create_and_favorite_toggle() {
    let (app, identity_id) = app_with_identity().await;

    let mut req = password_credential_request(&identity_id);
    req.name = "Historied".to_string();
    let resp = create_credential(req, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let cred = resp.data.expect("credential created");

    // Initially: created (v1) + the immediately following metadata top-up
    // updated (v2) — the desktop create command is create-then-update by
    // architecture, so two db writes are two real history entries
    let resp = get_credential_history(cred.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let history = resp.data.expect("history returned");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].change_type, "updated");
    assert_eq!(history[0].version, 2);
    // The top-up diff = the four metadata fields of the form: url/username/notes/tags
    assert_eq!(history[0].changes.len(), 4);
    assert!(history[0]
        .changes
        .iter()
        .all(|c| c.field != "encrypted_data"));
    assert_eq!(history[1].change_type, "created");
    assert_eq!(history[1].version, 1);

    // Toggling favorite -> an updated row whose diff contains only is_favorite
    let resp = toggle_credential_favorite(cred.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);

    let resp = get_credential_history(cred.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    let history = resp.data.expect("history returned");
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].change_type, "updated");
    assert_eq!(history[0].version, 3);
    assert_eq!(history[0].changes.len(), 1);
    assert_eq!(history[0].changes[0].field, "is_favorite");
    assert_eq!(history[0].changes[0].old_value, "false");
    assert_eq!(history[0].changes[0].new_value, "true");

    let resp = delete_credential(cred.id, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
}

/// restore-to-version: metadata rolls back to the target version and a
/// restored history row is written; secrets are not rolled back (the history
/// snapshot holds no ciphertext).
#[tokio::test]
async fn restore_credential_version_reverts_metadata() {
    let (app, identity_id) = app_with_identity().await;

    let mut req = password_credential_request(&identity_id);
    req.name = "Versioned".to_string();
    let resp = create_credential(req, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let cred = resp.data.expect("credential created");

    // Edit the metadata once more -> one more version
    let resp = update_credential(
        UpdateCredentialRequest {
            id: cred.id.clone(),
            name: "Renamed".to_string(),
            security_level: None,
            url: Some("https://renamed.example.com".to_string()),
            username: Some("bob".to_string()),
            notes: None,
            tags: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);

    // Restore to v1 (the created state): the form top-up and the rename roll back together
    let resp = restore_credential_version(cred.id.clone(), 1, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let restored = resp.data.expect("restored");
    assert_eq!(restored.name, "Versioned");
    assert_eq!(restored.username, None);
    assert_eq!(restored.url, None);

    let resp = get_credential_history(cred.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    let history = resp.data.expect("history returned");
    assert_eq!(history[0].change_type, "restored");
    assert!(
        history[0].restorable,
        "restore rows carry a restorable state"
    );
    assert!(history[1].restorable);

    // An unknown version -> a business error rather than a panic
    let resp = restore_credential_version(cred.id.clone(), 99, app.state::<AppState>())
        .await
        .unwrap();
    assert!(!resp.success);
    assert!(resp.error.unwrap_or_default().contains("99"));

    let resp = delete_credential(cred.id, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
}
