use super::*;

fn base_args() -> AddArgs {
    AddArgs {
        name: None,
        identity_type: None,
        description: None,
        email: None,
        phone: None,
        yes: true,
        from_file: None,
        set_active: false,
    }
}

#[test]
fn create_identity_non_interactive_requires_name() {
    let args = base_args();
    assert!(create_identity_non_interactive(&args).is_err());
}

#[test]
fn create_identity_non_interactive_defaults_type_to_personal() {
    let mut args = base_args();
    args.name = Some("Alice".to_string());
    let identity = create_identity_non_interactive(&args).unwrap();
    assert_eq!(identity.name, "Alice");
    assert!(matches!(identity.identity_type, IdentityType::Personal));
}

#[test]
fn validate_identity_rejects_empty_name() {
    let identity = Identity::new("".to_string(), IdentityType::Personal);
    assert!(validate_identity(&identity).is_err());
}

#[test]
fn validate_identity_rejects_invalid_email() {
    let mut identity = Identity::new("Alice".to_string(), IdentityType::Personal);
    identity.email = Some("invalid".to_string());
    assert!(validate_identity(&identity).is_err());
}

#[test]
fn validate_identity_rejects_short_phone() {
    let mut identity = Identity::new("Alice".to_string(), IdentityType::Personal);
    identity.phone = Some("123".to_string());
    assert!(validate_identity(&identity).is_err());
}

#[test]
fn validate_identity_accepts_basic_identity() {
    let mut identity = Identity::new("Alice".to_string(), IdentityType::Personal);
    identity.email = Some("alice@example.com".to_string());
    identity.phone = Some("1234567890".to_string());
    validate_identity(&identity).unwrap();
}
