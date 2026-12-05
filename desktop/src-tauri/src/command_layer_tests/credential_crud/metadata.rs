use super::*;

/// Desktop stabilization: the credential-editing closed loop —
/// update_credential changes metadata and update_credential_data swaps the
/// ciphertext payload (reusing the original item key, the wrapped key stays
/// unchanged); both read back are verified verbatim; a nonexistent id errors.
#[tokio::test]
async fn update_credential_metadata_and_payload_round_trip() {
    let (app, identity_id) = app_with_identity().await;

    let req = password_credential_request(&identity_id);
    let resp = create_credential(req, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let created = resp.data.expect("credential created");
    assert_eq!(created.username.as_deref(), Some("alice"));

    // A metadata edit: rename + updating username/notes/tags (passing an empty string for url = clearing it).
    let resp = update_credential(
        UpdateCredentialRequest {
            id: created.id.clone(),
            name: "Renamed login".to_string(),
            security_level: Some("Critical".to_string()),
            url: Some("  ".to_string()),
            username: Some("newuser".to_string()),
            notes: Some("edited note".to_string()),
            tags: Some(vec!["work".to_string(), " ".to_string()]),
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let meta = resp.data.expect("metadata updated");
    assert_eq!(meta.name, "Renamed login");
    assert_eq!(meta.security_level, "Critical");
    assert_eq!(meta.url, None, "blank url must clear");
    assert_eq!(meta.username.as_deref(), Some("newuser"));
    assert_eq!(meta.notes.as_deref(), Some("edited note"));
    assert_eq!(meta.tags, vec!["work".to_string()]);

    // A payload edit: changing the password (re-sealed with the original item key).
    let resp = update_credential_data(
        UpdateCredentialDataRequest {
            credential_id: created.id.clone(),
            credential_data: CredentialDataRequest::Password {
                password: "rotated-secret".to_string(),
                email: Some("edited@example.com".to_string()),
                security_questions: vec![],
            },
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let payload = resp.data.expect("payload updated");
    assert_eq!(
        payload.name, "Renamed login",
        "metadata survives payload edit"
    );
    // The item-key reuse invariant (the wrapped key bytes stay put) is asserted
    // in a dedicated core-layer test; SerializableCredential does not send back
    // key material, so the command layer does not duplicate that coverage.

    // The Critical bump engaged the independent root-secret verification
    // (`V1-SEC-005`): the read-back is sealed until the re-auth edge lifts it.
    let resp = get_credential_data(created.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert_eq!(resp.error_code.as_deref(), Some("REAUTH_REQUIRED"));
    let resp = reauth_verify(
        ReauthRequest {
            action: None,
            master_password: "correct-horse".to_string(),
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);

    // Read back: the new password is kept verbatim and the metadata edits are all present.
    let resp = get_credential_data(created.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let data = resp
        .data
        .expect("credential data returned")
        .expect("present");
    assert_eq!(data.data["password"], "rotated-secret");
    assert_eq!(data.data["email"], "edited@example.com");

    let resp = get_credentials_for_identity(identity_id, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let creds = resp.data.expect("credentials returned");
    let stored = creds
        .iter()
        .find(|c| c.id == created.id)
        .expect("credential listed");
    assert_eq!(stored.name, "Renamed login");
    assert_eq!(stored.username.as_deref(), Some("newuser"));
    assert_eq!(stored.notes.as_deref(), Some("edited note"));

    // A nonexistent id: both commands error explicitly.
    let ghost = uuid::Uuid::new_v4().to_string();
    let resp = update_credential(
        UpdateCredentialRequest {
            id: ghost.clone(),
            name: "x".to_string(),
            security_level: None,
            url: None,
            username: None,
            notes: None,
            tags: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success);
    assert!(resp.error.unwrap().contains("not found"));

    let resp = update_credential_data(
        UpdateCredentialDataRequest {
            credential_id: ghost,
            credential_data: CredentialDataRequest::Password {
                password: "x".to_string(),
                email: None,
                security_questions: vec![],
            },
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success);

    let resp = delete_credential(created.id, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
}
