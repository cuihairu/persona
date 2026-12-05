use super::*;

#[tokio::test]
async fn add_non_interactive_initializes_and_creates_identity() {
    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");

    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);

    // First add initializes the workspace master password from the env.
    std::env::set_var("PERSONA_MASTER_PASSWORD", "new-master-pin");
    execute(
        args(
            Some("alice"),
            Some("personal"),
            Some("first"),
            Some("a@b.c"),
            true,
        ),
        &config,
    )
    .await
    .expect("first add must initialize and create");

    // The identity landed and the second add authenticates instead.
    execute(args(Some("bob"), None, None, None, true), &config)
        .await
        .expect("second add must authenticate with env password");

    let db = Database::from_file(config.get_database_path())
        .await
        .unwrap();
    let repo = persona_core::storage::IdentityRepository::new(db);
    let alice = repo.find_by_name("alice").await.unwrap().unwrap();
    assert_eq!(alice.email.as_deref(), Some("a@b.c"));
    assert_eq!(alice.description.as_deref(), Some("first"));
    assert!(repo.find_by_name("bob").await.unwrap().is_some());

    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// Once a master user exists, a wrong `PERSONA_MASTER_PASSWORD` aborts
/// in `save_identity` before any identity is written.
#[tokio::test]
async fn add_with_wrong_master_password_fails_authentication() {
    let _guard = lock_process_env();

    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    std::env::set_var("PERSONA_MASTER_PASSWORD", "real-add-pin");
    execute(args(Some("alice"), None, None, None, true), &config)
        .await
        .expect("first add initializes the workspace");

    std::env::set_var("PERSONA_MASTER_PASSWORD", "wrong-add-pin");
    let err = execute(args(Some("bob"), None, None, None, true), &config)
        .await
        .expect_err("wrong password must fail");
    assert!(
        err.to_string().contains("Authentication failed"),
        "got: {err}"
    );

    let db = Database::from_file(config.get_database_path())
        .await
        .unwrap();
    let repo = persona_core::storage::IdentityRepository::new(db);
    assert!(repo.find_by_name("bob").await.unwrap().is_none());

    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

#[tokio::test]
async fn add_requires_name_in_non_interactive_mode() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    let err = execute(args(None, None, None, None, true), &config)
        .await
        .expect_err("missing name must fail");
    assert!(err.to_string().contains("Identity name is required"));
}

#[tokio::test]
async fn add_rejects_invalid_identity_data() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);

    // Bad email fails validation before any DB access.
    let err = execute(
        args(Some("x"), None, None, Some("not-an-email"), true),
        &config,
    )
    .await
    .expect_err("bad email must fail");
    assert!(err.to_string().contains("Invalid email format"));
}

#[tokio::test]
async fn add_interactive_flow_creates_identity_from_scripted_answers() {
    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");

    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    std::env::set_var("PERSONA_MASTER_PASSWORD", "interactive-pin");

    // Fully scripted wizard run: name → type → description → email →
    // phone → attributes (one pair) → tags.
    let ui = ScriptedUi::new()
        .input("ivy") // identity name
        .select(1) // type "work"
        .input("wizard description") // description
        .input("i@x.co") // email
        .input("") // phone (optional, left empty)
        .confirm(true) // add attributes?
        .input("role")
        .input("admin")
        .input("") // empty key ends the attribute loop
        .confirm(true) // add tags?
        .input("a, b");
    let mut wizard_args = args(None, None, None, None, false);
    wizard_args.set_active = false;
    execute_with(wizard_args, &config, &ui)
        .await
        .expect("interactive add creates the identity");
    assert!(ui.exhausted());

    let db = Database::from_file(config.get_database_path())
        .await
        .unwrap();
    let repo = persona_core::storage::IdentityRepository::new(db.clone());
    let ivy = repo.find_by_name("ivy").await.unwrap().unwrap();
    assert!(matches!(ivy.identity_type, IdentityType::Work));
    assert_eq!(ivy.description.as_deref(), Some("wizard description"));
    assert_eq!(ivy.email.as_deref(), Some("i@x.co"));
    assert!(ivy.phone.is_none());
    assert_eq!(ivy.tags, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(
        ivy.attributes.get("role").map(String::as_str),
        Some("admin")
    );

    // A second run that declines both optional collectors.
    let ui = ScriptedUi::new()
        .input("jon")
        .select(0) // personal
        .input("") // description
        .input("") // email
        .input("") // phone
        .confirm(false) // no attributes
        .confirm(false); // no tags
    let jon_args = args(None, None, None, None, false);
    execute_with(jon_args, &config, &ui)
        .await
        .expect("declined collectors still create the identity");
    assert!(ui.exhausted());

    // A third run types a non-empty phone number interactively.
    let ui = ScriptedUi::new()
        .input("kim")
        .select(0) // personal
        .input("") // description
        .input("") // email
        .input("+31123456789") // phone, typed at the prompt
        .confirm(false) // no attributes
        .confirm(false); // no tags
    let kim_args = args(None, None, None, None, false);
    execute_with(kim_args, &config, &ui)
        .await
        .expect("typed phone number is stored");
    assert!(ui.exhausted());

    let kim = persona_core::storage::IdentityRepository::new(
        Database::from_file(config.get_database_path())
            .await
            .unwrap(),
    )
    .find_by_name("kim")
    .await
    .unwrap()
    .unwrap();
    assert_eq!(kim.phone.as_deref(), Some("+31123456789"));

    let jon = persona_core::storage::IdentityRepository::new(
        Database::from_file(config.get_database_path())
            .await
            .unwrap(),
    )
    .find_by_name("jon")
    .await
    .unwrap()
    .unwrap();
    assert!(jon.tags.is_empty());
    assert!(jon.attributes.is_empty());

    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

#[tokio::test]
async fn add_interactive_skips_prompts_for_fields_given_on_cli() {
    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");

    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    std::env::set_var("PERSONA_MASTER_PASSWORD", "interactive-pin");

    // Name/type/description/email/phone all come from the CLI, so only
    // the two optional collectors prompt.
    let mut partial = args(
        Some("kara"),
        Some("Work"),
        Some("cli desc"),
        Some("k@x.co"),
        false,
    );
    partial.phone = Some("+49123456789".to_string());
    let ui = ScriptedUi::new()
        .confirm(false) // add attributes?
        .confirm(true) // add tags?
        .input("ops, sre");
    execute_with(partial, &config, &ui)
        .await
        .expect("interactive add with CLI-provided fields succeeds");
    assert!(ui.exhausted());

    let kara = persona_core::storage::IdentityRepository::new(
        Database::from_file(config.get_database_path())
            .await
            .unwrap(),
    )
    .find_by_name("kara")
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(kara.identity_type, IdentityType::Work));
    assert_eq!(kara.phone.as_deref(), Some("+49123456789"));
    assert_eq!(kara.tags, vec!["ops".to_string(), "sre".to_string()]);

    // An unknown --identity-type string becomes a Custom type.
    let mut custom = args(Some("myst"), Some("kubernetes-cluster"), None, None, true);
    custom.phone = None;
    execute(custom, &config)
        .await
        .expect("custom identity type is accepted");

    let myst = persona_core::storage::IdentityRepository::new(
        Database::from_file(config.get_database_path())
            .await
            .unwrap(),
    )
    .find_by_name("myst")
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(myst.identity_type, IdentityType::Custom(ref s) if s == "kubernetes-cluster"));

    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

#[tokio::test]
async fn add_rejects_short_phone_and_long_name() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);

    let mut short_phone = args(Some("p"), None, None, None, true);
    short_phone.phone = Some("123".to_string());
    let err = execute(short_phone, &config)
        .await
        .expect_err("short phone must fail validation");
    assert!(err.to_string().contains("Phone number too short"));

    let mut long_name = args(Some(&"x".repeat(51)), None, None, None, true);
    long_name.phone = None;
    let err = execute(long_name, &config)
        .await
        .expect_err("over-long name must fail validation");
    assert!(err.to_string().contains("cannot exceed 50"));
}

#[tokio::test]
async fn add_from_file_imports_through_the_generic_importer() {
    use persona_core::storage::IdentityRepository;

    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");

    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    let csv_path = dir.path().join("team_vault.csv");
    std::fs::write(
        &csv_path,
        "Title,Username,Password,URL,Notes,TOTP,Group\n\
         Site A,bob,hunter3,https://a.example.com,c1,,Personal\n",
    )
    .unwrap();

    std::env::set_var("PERSONA_MASTER_PASSWORD", "import-pin");
    // The importer expects an initialized workspace (same setup as the
    // import-generic tests): persona init runs before add --from-file.
    {
        let db = Database::from_file(config.get_database_path())
            .await
            .unwrap();
        db.migrate().await.unwrap();
        let mut service = crate::commands::service::new_service(db).await.unwrap();
        service.initialize_user("import-pin").await.unwrap();
    }
    let mut file_args = args(Some("unused"), None, None, None, true);
    file_args.from_file = Some(csv_path.display().to_string());
    execute_with(file_args, &config, &ScriptedUi::new().confirm(true))
        .await
        .expect("from-file imports through the generic importer");

    // The importer lands the file's credentials under an identity named
    // after the file stem.
    let db = Database::from_file(config.get_database_path())
        .await
        .unwrap();
    db.migrate().await.unwrap();
    IdentityRepository::new(db)
        .find_by_name("team_vault")
        .await
        .unwrap()
        .expect("import must create the file-stem identity");

    // A missing file is now an honest error, not a fake success line.
    let mut missing = args(Some("unused"), None, None, None, true);
    missing.from_file = Some("/nonexistent/export.json".to_string());
    let err = execute_with(missing, &config, &ScriptedUi::new())
        .await
        .expect_err("missing file must fail");
    assert!(err.to_string().contains("Failed to read"));

    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}
