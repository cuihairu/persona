//! MT-CLIENT-001: `read_only` / `hide_passwords` / `manage` collection rulings.

use super::*;

fn cred(identity_id: Uuid) -> AuthzResource {
    AuthzResource::Credential {
        identity_id,
        credential_type: CredentialType::Password,
    }
}

fn all_actions() -> [AuthzAction; 8] {
    [
        AuthzAction::Read,
        AuthzAction::Copy,
        AuthzAction::Use,
        AuthzAction::Export,
        AuthzAction::Sign,
        AuthzAction::Create,
        AuthzAction::Update,
        AuthzAction::Delete,
    ]
}

#[test]
fn permission_labels_and_strength_ladder_match_server() {
    assert!(CollectionPermission::Manage > CollectionPermission::HidePasswords);
    assert!(CollectionPermission::HidePasswords > CollectionPermission::ReadOnly);
    for p in [
        CollectionPermission::ReadOnly,
        CollectionPermission::HidePasswords,
        CollectionPermission::Manage,
    ] {
        assert_eq!(CollectionPermission::from_label(p.label()), Some(p));
    }
    assert_eq!(CollectionPermission::from_label("owner"), None);
    assert_eq!(CollectionPermission::from_label("write"), None);

    // Effective permission mirrors server: implicit manage for confirmed
    // owner/admin; max of member+group grants otherwise; None without grants
    // or when revoked/unknown status.
    assert_eq!(
        CollectionPermission::effective("confirmed", "owner", []),
        Some(CollectionPermission::Manage)
    );
    assert_eq!(
        CollectionPermission::effective("confirmed", "admin", [CollectionPermission::ReadOnly]),
        Some(CollectionPermission::Manage)
    );
    assert_eq!(
        CollectionPermission::effective("accepted", "owner", [CollectionPermission::ReadOnly]),
        Some(CollectionPermission::ReadOnly)
    );
    assert_eq!(
        CollectionPermission::effective(
            "confirmed",
            "user",
            [
                CollectionPermission::ReadOnly,
                CollectionPermission::HidePasswords,
            ]
        ),
        Some(CollectionPermission::HidePasswords)
    );
    assert_eq!(
        CollectionPermission::effective("confirmed", "user", []),
        None
    );
    assert_eq!(
        CollectionPermission::effective("revoked", "owner", [CollectionPermission::Manage]),
        None
    );
    assert_eq!(CollectionPermission::effective("", "user", []), None);
}

#[test]
fn read_only_allows_view_and_copy_but_denies_every_write_and_export() {
    let id = Uuid::new_v4();
    let ctx = AuthzContext::LOCAL;
    let principal = AuthzPrincipal::LocalSession;

    for action in [AuthzAction::Read, AuthzAction::Copy, AuthzAction::Use] {
        assert!(
            CollectionPermission::ReadOnly
                .authorize(&principal, &cred(id), action, &ctx)
                .is_allowed(),
            "read_only must allow {action:?} on credential"
        );
    }
    assert!(CollectionPermission::ReadOnly
        .authorize(&principal, &AuthzResource::Vault, AuthzAction::Read, &ctx)
        .is_allowed());
    for action in [
        AuthzAction::Create,
        AuthzAction::Update,
        AuthzAction::Delete,
        AuthzAction::Export,
    ] {
        for res in [
            cred(id),
            AuthzResource::Identity { id },
            AuthzResource::Vault,
            AuthzResource::Passkey { identity_id: id },
        ] {
            assert!(
                matches!(
                    CollectionPermission::ReadOnly.authorize(&principal, &res, action, &ctx),
                    AuthzDecision::Denied { .. }
                ),
                "read_only must deny {action:?} on {res:?}"
            );
        }
    }
    // Interactive local export base ruling is InteractionRequired, yet read_only
    // collapses it to a plain Denied (no confirmation dialog can override RBAC).
    assert!(matches!(
        CollectionPermission::ReadOnly.authorize(
            &principal,
            &AuthzResource::Identity { id },
            AuthzAction::Export,
            &ctx,
        ),
        AuthzDecision::Denied { .. }
    ));
}

#[test]
fn hide_passwords_allows_autofill_but_denies_reveal_copy_export() {
    let id = Uuid::new_v4();
    let ctx = AuthzContext::LOCAL;
    let principal = AuthzPrincipal::LocalSession;

    // Autofill (`Use`) is explicitly allowed; reveal (`Read`), clipboard
    // (`Copy`) and `Export` are refused on credentials.
    assert!(CollectionPermission::HidePasswords
        .authorize(&principal, &cred(id), AuthzAction::Use, &ctx)
        .is_allowed());
    for action in [
        AuthzAction::Read,
        AuthzAction::Copy,
        AuthzAction::Export,
        AuthzAction::Create,
        AuthzAction::Update,
        AuthzAction::Delete,
        AuthzAction::Sign,
    ] {
        assert!(
            matches!(
                CollectionPermission::HidePasswords.authorize(&principal, &cred(id), action, &ctx),
                AuthzDecision::Denied { .. }
            ),
            "hide_passwords must deny {action:?} on credential"
        );
    }

    // Passkey assertion (`Use`) and SSH signing (`Sign`) use the key in place
    // without exposing secret bytes, so they stay allowed.
    assert!(CollectionPermission::HidePasswords
        .authorize(
            &principal,
            &AuthzResource::Passkey { identity_id: id },
            AuthzAction::Use,
            &ctx,
        )
        .is_allowed());
    let ssh = AuthzResource::SshKey {
        credential_id: Uuid::new_v4(),
        identity_id: id,
    };
    assert!(CollectionPermission::HidePasswords
        .authorize(&principal, &ssh, AuthzAction::Sign, &ctx)
        .is_allowed());
    for action in [AuthzAction::Read, AuthzAction::Copy, AuthzAction::Export] {
        assert!(matches!(
            CollectionPermission::HidePasswords.authorize(&principal, &ssh, action, &ctx),
            AuthzDecision::Denied { .. }
        ));
    }

    // Item metadata listing stays readable so the user knows what to autofill,
    // while identity plaintext export and item writes stay denied.
    assert!(CollectionPermission::HidePasswords
        .authorize(
            &principal,
            &AuthzResource::Identity { id },
            AuthzAction::Read,
            &ctx,
        )
        .is_allowed());
    for action in [AuthzAction::Export, AuthzAction::Update, AuthzAction::Copy] {
        assert!(matches!(
            CollectionPermission::HidePasswords.authorize(
                &principal,
                &AuthzResource::Identity { id },
                action,
                &ctx,
            ),
            AuthzDecision::Denied { .. }
        ));
    }

    // Backup/sync management is never part of a collection grant.
    for action in all_actions() {
        for res in [AuthzResource::Backup, AuthzResource::Sync] {
            assert!(matches!(
                CollectionPermission::HidePasswords.authorize(&principal, &res, action, &ctx),
                AuthzDecision::Denied { .. }
            ));
        }
    }
}

#[test]
fn collection_grants_never_widen_base_principal_policy() {
    // A read-only Connect token on `manage` collection still cannot write or
    // copy (its base ruling already denies it).
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![],
            item_types: vec![],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let id = Uuid::new_v4();
    for perm in [
        CollectionPermission::ReadOnly,
        CollectionPermission::HidePasswords,
        CollectionPermission::Manage,
    ] {
        assert!(matches!(
            perm.authorize(
                &token,
                &cred(id),
                AuthzAction::Update,
                &AuthzContext::CONNECT
            ),
            AuthzDecision::Denied { .. }
        ));
        assert!(matches!(
            perm.authorize(&token, &cred(id), AuthzAction::Copy, &AuthzContext::CONNECT),
            AuthzDecision::Denied { .. }
        ));
    }
    // Even with a token granted `read` verb (base Read = Allowed), hide_passwords
    // still refuses reveal while allowing fill.
    assert!(matches!(
        CollectionPermission::HidePasswords.authorize(
            &token,
            &cred(id),
            AuthzAction::Read,
            &AuthzContext::CONNECT,
        ),
        AuthzDecision::Denied { .. }
    ));

    // Non-interactive base InteractionRequired collapse stays intact under manage.
    let local = AuthzPrincipal::LocalSession;
    assert!(matches!(
        CollectionPermission::Manage.authorize(
            &local,
            &AuthzResource::Identity { id },
            AuthzAction::Export,
            &AuthzContext::LOCAL,
        ),
        AuthzDecision::InteractionRequired { .. }
    ));
}
