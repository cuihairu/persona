use super::*;

#[tokio::test]
async fn generate_password_and_statistics_serve_values() {
    let app = mock_app();

    let resp = generate_password(16, true, app.state::<AppState>())
        .await
        .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Service not initialized"));

    init_service_ok(&app, "correct-horse").await;

    let resp = generate_password(16, true, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    assert_eq!(resp.data.unwrap().len(), 16);

    let resp = get_statistics(app.state::<AppState>()).await.unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let stats = resp.data.expect("statistics returned");
    assert!(stats.is_object(), "statistics is a JSON object: {stats}");
}

#[tokio::test]
async fn generate_password_advanced_works_without_unlocked_service() {
    // A pure-computation command: no app built, no unlocking, calling it
    // directly must already produce data (a precondition of the Quick Access /
    // lock-screen scenarios).
    let resp = generate_password_advanced(16, true, true, true, true, false, 3, None)
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let data = resp.data.expect("passwords returned");
    assert_eq!(data.passwords.len(), 3);
    assert!(data.passwords.iter().all(|p| p.len() == 16));
    // 26 + 26 + 10 + 24 = 86; entropy = log2(86) x 16
    assert_eq!(data.pool_size, 86);
    let expected = 86f64.log2() * 16.0;
    assert!((data.entropy_bits - expected).abs() < 1e-9);

    // Converged options: only the digit set is kept, the pool = 10 and every character comes from the digit set
    let resp = generate_password_advanced(12, false, false, true, false, false, 1, None)
        .await
        .unwrap();
    let data = resp.data.unwrap();
    assert_eq!(data.pool_size, 10);
    assert!(data
        .passwords
        .iter()
        .all(|p| p.chars().all(|c| c.is_ascii_digit())));
}

#[tokio::test]
async fn generate_password_advanced_pronounceable_entropy_and_clamps() {
    // Pronounceable (lowercase only): 21 consonants / 5 vowels alternating; length 20 -> 10*log2(21)+10*log2(5)
    let resp = generate_password_advanced(20, true, false, false, false, true, 1, None)
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let data = resp.data.unwrap();
    let expected = 10.0 * 21f64.log2() + 10.0 * 5f64.log2();
    assert!((data.entropy_bits - expected).abs() < 1e-9);
    assert_eq!(data.pool_size, 21);

    // count / length clamping: 0 -> 1 entry, a lower bound of 4; the upper bound guards against abuse
    let resp = generate_password_advanced(0, true, true, true, true, false, 0, None)
        .await
        .unwrap();
    let data = resp.data.unwrap();
    assert_eq!(data.passwords.len(), 1);
    assert_eq!(data.passwords[0].len(), 4);

    let resp = generate_password_advanced(10_000, true, true, true, true, false, 99, None)
        .await
        .unwrap();
    let data = resp.data.unwrap();
    assert_eq!(data.passwords.len(), 10);
    assert_eq!(data.passwords[0].len(), 256);
}

#[tokio::test]
async fn generate_password_advanced_surfaces_validation_errors() {
    // No character set / pronounceable without letters: core's validation error passes through — no panic, no silence
    let resp = generate_password_advanced(16, false, false, false, false, false, 1, None)
        .await
        .unwrap();
    assert!(!resp.success);
    assert!(
        resp.error.unwrap().contains("At least one character set"),
        "unexpected error"
    );

    let resp = generate_password_advanced(16, false, false, true, true, true, 1, None)
        .await
        .unwrap();
    assert!(!resp.success);
    assert!(
        resp.error
            .unwrap()
            .contains("Pronounceable passwords require lowercase and/or uppercase"),
        "unexpected error"
    );
}

#[tokio::test]
async fn generate_password_advanced_words_mode_entropy_and_validation() {
    // Words mode (Diceware-style): 6 words from 7772-word EFF list, hyphen-separated.
    // Entropy = 6 * log2(7772).
    let resp = generate_password_advanced(16, true, true, true, true, false, 1, Some(6))
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let data = resp.data.unwrap();
    assert_eq!(data.passwords.len(), 1);
    let passphrase = &data.passwords[0];
    // 6 words → 5 hyphens
    assert_eq!(passphrase.matches('-').count(), 5);
    let words: Vec<&str> = passphrase.split('-').collect();
    assert_eq!(words.len(), 6);
    // All words must be lowercase [a-z]+
    for word in &words {
        assert!(
            word.chars().all(|c| c.is_ascii_lowercase()),
            "word {word} not all lowercase"
        );
    }
    // Entropy: 6 * log2(7772)
    let expected = 6.0 * 7772f64.log2();
    assert!((data.entropy_bits - expected).abs() < 1e-9);
    assert_eq!(data.pool_size, 7772);

    // Word count bounds: 2 and 11 are rejected.
    for word_count in [2usize, 11] {
        let resp =
            generate_password_advanced(16, true, true, true, true, false, 1, Some(word_count))
                .await
                .unwrap();
        assert!(!resp.success, "word_count {word_count} should be rejected");
        assert!(
            resp.error.unwrap().contains("between 3 and 10"),
            "unexpected error"
        );
    }

    // Words mode ignores length and character sets (length=3, no sets).
    let resp = generate_password_advanced(3, false, false, false, false, false, 1, Some(5))
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let data = resp.data.unwrap();
    assert_eq!(data.passwords[0].matches('-').count(), 4);

    // Words + pronounceable is rejected.
    let resp = generate_password_advanced(16, true, true, true, true, true, 1, Some(6))
        .await
        .unwrap();
    assert!(!resp.success);
    assert!(
        resp.error
            .unwrap()
            .contains("cannot be combined with pronounceable"),
        "unexpected error"
    );
}
