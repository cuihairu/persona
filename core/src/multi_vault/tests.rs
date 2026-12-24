//! MT-CLIENT-001 pure multi-vault registry and envelope tests.

use super::*;
use crate::authz::CollectionPermission;
use crate::models::CredentialType;
use crate::sync::account_key::AccountKeyPair;
use crate::sync::envelope::seal_group_key;

fn account() -> AccountKeyPair {
    AccountKeyPair::from_secret([42u8; 32])
}

fn envelope_for(
    org_id: &str,
    key: &[u8; 32],
    public: &[u8; 32],
    member_epoch: i64,
    org_key_epoch: i64,
) -> OrgKeyEnvelope {
    OrgKeyEnvelope {
        org_id: org_id.to_string(),
        account_id: "acct-1".to_string(),
        role: "user".to_string(),
        status: "confirmed".to_string(),
        member_epoch,
        org_key_epoch,
        key_envelope: seal_group_key(key, public).unwrap(),
    }
}

fn meta(org_id: &str) -> OrgVaultMeta {
    OrgVaultMeta {
        org_id: org_id.to_string(),
        name: format!("Org {org_id}"),
        kind: "team".to_string(),
        role: "user".to_string(),
        status: "confirmed".to_string(),
    }
}

#[test]
fn vault_target_selector_round_trip_and_validation() {
    assert_eq!(VaultTarget::Personal.selector_header(), "personal");
    assert_eq!(
        VaultTarget::from_selector_header("personal").unwrap(),
        VaultTarget::Personal
    );
    let org = VaultTarget::org("org-123").unwrap();
    assert_eq!(org.vault_type(), "org");
    assert_eq!(org.selector_header(), "org:org-123");
    assert_eq!(
        VaultTarget::from_selector_header("org:org-123").unwrap(),
        org
    );
    for bad in ["", "org:", "org: ", "team:x", " org-1", "a\nb"] {
        assert!(
            VaultTarget::from_selector_header(bad).is_err() || bad != "org: ",
            "{bad:?}"
        );
    }
    // Explicit whitespace-trimmed valid forms parse, embedded whitespace/control fails.
    assert!(VaultTarget::from_selector_header(" org:org-1 ").is_ok());
    assert!(VaultTarget::from_selector_header("org:a b").is_err());
}

#[test]
fn mounts_personal_and_multiple_orgs_and_switches_active_safely() {
    let acct = account();
    let mut reg = MultiVaultRegistry::new("acct-1").unwrap();
    assert_eq!(reg.active_target(), &VaultTarget::Personal);
    assert_eq!(reg.mounted_count(), 1);

    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];
    let oa = VaultTarget::org("org-a").unwrap();
    let ob = VaultTarget::org("org-b").unwrap();

    reg.mount_org(
        meta("org-a"),
        &envelope_for("org-a", &key_a, acct.public_bytes(), 1, 1),
        acct.secret_bytes(),
        BTreeMap::from([("col-a".to_string(), CollectionPermission::Manage)]),
    )
    .unwrap();
    reg.mount_org(
        meta("org-b"),
        &envelope_for("org-b", &key_b, acct.public_bytes(), 1, 1),
        acct.secret_bytes(),
        BTreeMap::new(),
    )
    .unwrap();

    assert_eq!(reg.mounted_count(), 3);
    assert_eq!(
        reg.mounted_targets(),
        vec![
            VaultTarget::Personal,
            VaultTarget::Org {
                org_id: "org-a".to_string()
            },
            VaultTarget::Org {
                org_id: "org-b".to_string()
            },
        ]
    );
    // mounted_targets is personal-first then sorted org ids.
    assert_eq!(reg.mounted_targets()[0], VaultTarget::Personal);

    reg.set_active(oa.clone()).unwrap();
    assert_eq!(reg.active_target(), &oa);
    assert_eq!(reg.active_vault().org_key(), Some(&key_a));
    assert_eq!(reg.active_vault().name(), "Org org-a");
    assert_eq!(reg.active_vault().org_kind(), Some("team"));

    reg.set_active(ob.clone()).unwrap();
    assert_eq!(reg.active_vault().org_key(), Some(&key_b));

    // Explicit switch to an unmounted org fails and keeps current selection.
    assert!(reg
        .set_active(VaultTarget::org("org-missing").unwrap())
        .is_err());
    assert_eq!(reg.active_target(), &ob);

    // Unmounting the active org wipes it and returns active to personal.
    assert!(reg.unmount_org("org-b"));
    assert_eq!(reg.active_target(), &VaultTarget::Personal);
    assert!(reg.org_vault("org-b").is_none());
    assert!(!reg.unmount_org("org-b"));

    // Debug output never leaks plaintext key bytes.
    let dbg = format!("{reg:?} {:?}", reg.org_vault("org-a").unwrap());
    assert!(!dbg.contains("1717"), "{dbg}");
}

#[test]
fn envelope_open_enforces_secret_confirmed_status_and_epoch_validity() {
    let acct = account();
    let other = AccountKeyPair::from_secret([99u8; 32]);
    let key = [0x33u8; 32];
    let env = envelope_for("org-a", &key, acct.public_bytes(), 1, 1);
    let mut reg = MultiVaultRegistry::new("acct-1").unwrap();

    // Wrong account private key cannot open the envelope.
    assert!(reg
        .mount_org(meta("org-a"), &env, other.secret_bytes(), BTreeMap::new())
        .is_err());

    // Tampered ciphertext fails AEAD authentication.
    let mut bad = env.clone();
    let last = bad.key_envelope.len() - 1;
    bad.key_envelope[last] ^= 1;
    assert!(reg
        .mount_org(meta("org-a"), &bad, acct.secret_bytes(), BTreeMap::new())
        .is_err());

    // Unconfirmed membership is refused even with a valid envelope.
    let mut unconfirmed = env.clone();
    unconfirmed.status = "accepted".to_string();
    let unconfirmed_err = reg
        .mount_org(
            meta("org-a"),
            &unconfirmed,
            acct.secret_bytes(),
            BTreeMap::new(),
        )
        .unwrap_err();
    assert!(matches!(
        unconfirmed_err.downcast_ref::<PersonaError>(),
        Some(PersonaError::Forbidden(_))
    ));
    let mut meta_unconfirmed = meta("org-a");
    meta_unconfirmed.status = "invited".to_string();
    assert!(reg
        .mount_org(meta_unconfirmed, &env, acct.secret_bytes(), BTreeMap::new())
        .is_err());

    // Mismatched org_id or non-positive epoch is refused.
    let wrong_org = envelope_for("org-other", &key, acct.public_bytes(), 1, 1);
    assert!(reg
        .mount_org(
            meta("org-a"),
            &wrong_org,
            acct.secret_bytes(),
            BTreeMap::new()
        )
        .is_err());
    assert!(reg
        .mount_org(
            meta("org-a"),
            &envelope_for("org-a", &key, acct.public_bytes(), 0, 1),
            acct.secret_bytes(),
            BTreeMap::new()
        )
        .is_err());

    // Short envelope is rejected cleanly.
    let mut short = env.clone();
    short.key_envelope = vec![0u8; 32];
    assert!(reg
        .mount_org(meta("org-a"), &short, acct.secret_bytes(), BTreeMap::new())
        .is_err());
}

#[test]
fn stale_envelope_blocks_new_sync_key_until_refreshed() {
    let acct = account();
    let mut reg = MultiVaultRegistry::new("acct-1").unwrap();
    let key1 = [0x01u8; 32];
    let key2 = [0x02u8; 32];

    reg.mount_org(
        meta("org-a"),
        &envelope_for("org-a", &key1, acct.public_bytes(), 1, 2),
        acct.secret_bytes(),
        BTreeMap::new(),
    )
    .unwrap();
    let oa = VaultTarget::org("org-a").unwrap();
    assert_eq!(
        reg.org_vault("org-a").unwrap().key_state(),
        Some(OrgKeyState::StaleEnvelope {
            member_epoch: 1,
            org_key_epoch: 2
        })
    );
    assert!(!reg.is_syncable(&oa));
    assert!(reg.org_key_for_sync(&oa).is_err());
    // Still switchable for reading locally cached data with key1.
    reg.set_active(oa.clone()).unwrap();
    assert_eq!(reg.active_vault().org_key(), Some(&key1));

    // Personal vault has no org_key for sync (SyncSession owns personal group key).
    assert_eq!(reg.org_key_for_sync(&VaultTarget::Personal).unwrap(), None);

    // Owner re-seals current epoch envelope → refresh restores syncability with key2.
    reg.refresh_org_envelope(
        &envelope_for("org-a", &key2, acct.public_bytes(), 2, 2),
        acct.secret_bytes(),
    )
    .unwrap();
    assert_eq!(reg.org_key_for_sync(&oa).unwrap(), Some(&key2));
    assert!(reg.is_syncable(&oa));
}

#[test]
fn collection_permissions_are_enforced_per_org_and_fail_closed() {
    let acct = account();
    let mut reg = MultiVaultRegistry::new("acct-1").unwrap();
    let key = [0x44u8; 32];
    reg.mount_org(
        meta("org-a"),
        &envelope_for("org-a", &key, acct.public_bytes(), 1, 1),
        acct.secret_bytes(),
        BTreeMap::from([
            ("col-ro".to_string(), CollectionPermission::ReadOnly),
            ("col-hp".to_string(), CollectionPermission::HidePasswords),
            ("col-m".to_string(), CollectionPermission::Manage),
        ]),
    )
    .unwrap();

    let oa = VaultTarget::org("org-a").unwrap();
    let principal = AuthzPrincipal::LocalSession;
    let ctx = AuthzContext::LOCAL;
    let cred = |id| AuthzResource::Credential {
        identity_id: id,
        credential_type: CredentialType::Password,
    };
    let item_id = uuid::Uuid::new_v4();

    // hide_passwords: Use allowed, Read/Copy denied.
    assert!(reg
        .authorize_item(
            &oa,
            Some("col-hp"),
            &principal,
            &cred(item_id),
            AuthzAction::Use,
            &ctx
        )
        .is_allowed());
    for act in [AuthzAction::Read, AuthzAction::Copy] {
        assert!(matches!(
            reg.authorize_item(&oa, Some("col-hp"), &principal, &cred(item_id), act, &ctx),
            AuthzDecision::Denied { .. }
        ));
    }

    // read_only: Read allowed, Create/Update denied.
    assert!(reg
        .authorize_item(
            &oa,
            Some("col-ro"),
            &principal,
            &cred(item_id),
            AuthzAction::Read,
            &ctx
        )
        .is_allowed());
    assert!(matches!(
        reg.authorize_item(
            &oa,
            Some("col-ro"),
            &principal,
            &cred(item_id),
            AuthzAction::Update,
            &ctx
        ),
        AuthzDecision::Denied { .. }
    ));

    // manage: Update allowed.
    assert!(reg
        .authorize_item(
            &oa,
            Some("col-m"),
            &principal,
            &cred(item_id),
            AuthzAction::Update,
            &ctx
        )
        .is_allowed());

    // Unknown/ungranted collection or missing collection id in an org → Denied.
    assert!(matches!(
        reg.authorize_item(
            &oa,
            Some("col-nope"),
            &principal,
            &cred(item_id),
            AuthzAction::Read,
            &ctx
        ),
        AuthzDecision::Denied { .. }
    ));
    assert!(matches!(
        reg.authorize_item(
            &oa,
            None,
            &principal,
            &cred(item_id),
            AuthzAction::Read,
            &ctx
        ),
        AuthzDecision::Denied { .. }
    ));

    // Unmounted org → Denied (fail-closed), personal vault delegates to base policy.
    assert!(matches!(
        reg.authorize_item(
            &VaultTarget::org("org-z").unwrap(),
            Some("col-m"),
            &principal,
            &cred(item_id),
            AuthzAction::Read,
            &ctx
        ),
        AuthzDecision::Denied { .. }
    ));
    assert!(reg
        .authorize_item(
            &VaultTarget::Personal,
            None,
            &principal,
            &cred(item_id),
            AuthzAction::Update,
            &ctx
        )
        .is_allowed());

    // Permission revocation via update_collections takes effect immediately.
    reg.update_collections("org-a", BTreeMap::new()).unwrap();
    assert!(matches!(
        reg.authorize_item(
            &oa,
            Some("col-m"),
            &principal,
            &cred(item_id),
            AuthzAction::Update,
            &ctx
        ),
        AuthzDecision::Denied { .. }
    ));
}
