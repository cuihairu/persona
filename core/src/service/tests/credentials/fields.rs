use super::*;

#[tokio::test]
async fn custom_fields_set_read_roundtrip_seals_values() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("CF Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(
        &service,
        identity.id,
        "WithFields",
        CredentialType::Password,
    )
    .await;

    let fields = vec![
        crate::custom_fields::new_custom_field(
            "Server",
            "db.internal:5432",
            crate::models::credential::CustomFieldType::Text,
        ),
        crate::custom_fields::new_custom_field(
            "Recovery code",
            "abcd-efgh",
            crate::models::credential::CustomFieldType::Concealed,
        ),
    ];
    service
        .set_custom_fields(&cred.id, fields.clone())
        .await
        .unwrap();

    let read_back = service.custom_fields(&cred.id).await.unwrap();
    assert_eq!(read_back, fields);

    // The stored form is ciphertext: the metadata blob holds no plaintext label or value
    let stored = service.get_credential(&cred.id).await.unwrap().unwrap();
    let blob = stored
        .metadata
        .get(crate::custom_fields::CUSTOM_FIELDS_METADATA_KEY)
        .unwrap();
    assert!(!blob.contains("Recovery code"));
    assert!(!blob.contains("abcd-efgh"));
}

#[tokio::test]
async fn custom_fields_empty_list_removes_blob() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("CF Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "CF", CredentialType::Password).await;

    let fields = vec![crate::custom_fields::new_custom_field(
        "K",
        "V",
        crate::models::credential::CustomFieldType::Text,
    )];
    service.set_custom_fields(&cred.id, fields).await.unwrap();
    service
        .set_custom_fields(&cred.id, Vec::new())
        .await
        .unwrap();

    assert!(service.custom_fields(&cred.id).await.unwrap().is_empty());
    let stored = service.get_credential(&cred.id).await.unwrap().unwrap();
    assert!(!stored
        .metadata
        .contains_key(crate::custom_fields::CUSTOM_FIELDS_METADATA_KEY));
}

#[tokio::test]
async fn custom_fields_locked_vault_fails_closed() {
    let (_db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("CF Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "CF", CredentialType::Password).await;
    let fields = vec![crate::custom_fields::new_custom_field(
        "K",
        "V",
        crate::models::credential::CustomFieldType::Text,
    )];
    service.set_custom_fields(&cred.id, fields).await.unwrap();

    service.lock().await;
    assert!(service.custom_fields(&cred.id).await.is_err());
    assert!(service
        .set_custom_fields(&cred.id, Vec::new())
        .await
        .is_err());
}

#[tokio::test]
async fn custom_fields_duplicate_ids_rejected() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("CF Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "CF", CredentialType::Password).await;

    let mut a = crate::custom_fields::new_custom_field(
        "K",
        "V",
        crate::models::credential::CustomFieldType::Text,
    );
    let b = a.clone();
    a.label = "K2".to_string();
    assert!(service
        .set_custom_fields(&cred.id, vec![a, b])
        .await
        .is_err());
}
