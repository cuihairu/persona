use super::*;

fn context() -> NmContext {
    NmContext {
        device_name: "workstation".into(),
        operation: "export_credentials".into(),
        initiated_at: "2026-12-03T10:00:00Z".into(),
        relying_party: None,
    }
}

fn challenge(txid: &str, number: &str) -> NmChallengePayload {
    NmChallengePayload {
        txid: txid.into(),
        number: number.into(),
        digits: number.len() as u8,
        context: context(),
        expires_at: 1_800_000_000,
    }
}

#[test]
fn challenge_has_configured_length_and_no_leading_zero() {
    for digits in MIN_DIGITS..=MAX_DIGITS {
        for _ in 0..200 {
            let number = generate_challenge(digits).unwrap();
            assert_eq!(number.len(), digits as usize);
            assert!(!number.starts_with('0'), "{number} has a leading zero");
            assert!(number.chars().all(|c| c.is_ascii_digit()));
        }
    }
}

#[test]
fn challenge_rejects_out_of_range_digit_count() {
    assert!(generate_challenge(2).is_err());
    assert!(generate_challenge(7).is_err());
    assert!(generate_challenge(0).is_err());
}

#[test]
fn challenges_are_not_constant() {
    // 200 draws of a 3-digit number colliding on all values would mean the
    // generator is broken (space is 900; the probability is negligible).
    let mut seen = std::collections::HashSet::new();
    for _ in 0..200 {
        seen.insert(generate_challenge(3).unwrap());
    }
    assert!(seen.len() > 150);
}

#[test]
fn seal_open_roundtrip() {
    let group_key = [7u8; 32];
    let payload = challenge("tx-1", "482");
    let sealed = seal_challenge(&group_key, &payload).unwrap();
    let opened = open_challenge(&group_key, &sealed).unwrap();
    assert_eq!(opened, payload);
}

#[test]
fn open_with_wrong_group_key_fails() {
    let group_key = [1u8; 32];
    let payload = challenge("tx-1", "482");
    let sealed = seal_challenge(&group_key, &payload).unwrap();
    assert!(open_challenge(&[2u8; 32], &sealed).is_err());
}

#[test]
fn open_rejects_tampered_ciphertext() {
    let group_key = [7u8; 32];
    let payload = challenge("tx-1", "482");
    let mut sealed = seal_challenge(&group_key, &payload).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 0xff;
    assert!(open_challenge(&group_key, &sealed).is_err());
}

#[test]
fn open_rejects_txid_header_swap() {
    let group_key = [7u8; 32];
    let payload = challenge("tx-a", "482");
    let sealed = seal_challenge(&group_key, &payload).unwrap();
    // Same-length different txid: the derived key changes, decryption must fail.
    let mut swapped = sealed.clone();
    swapped[2] = b'z';
    assert!(open_challenge(&group_key, &swapped).is_err());
}

#[test]
fn response_roundtrip_approves() {
    let group_key = [9u8; 32];
    let key = derive_signing_key(&group_key, "phone");
    let envelope =
        sign_response(&key, "tx-1", "482", &context(), NmDecision::Approve, false).unwrap();
    let payload = verify_response(&key.verifying_key(), &envelope).unwrap();
    assert_eq!(payload.decision, NmDecision::Approve);

    let digest = context_digest(&context());
    let checked = payload
        .check_against(&NmExpectation {
            txid: "tx-1",
            context_digest: &digest,
            expires_at: 1_800_000_000,
            now_secs: 1_799_999_000,
            same_device: false,
            number_check: NumberCheck::Plain("482"),
        })
        .unwrap();
    assert_eq!(checked, NmDecision::Approve);
}

#[test]
fn wrong_number_is_refused() {
    let group_key = [9u8; 32];
    let key = derive_signing_key(&group_key, "phone");
    let envelope =
        sign_response(&key, "tx-1", "999", &context(), NmDecision::Approve, false).unwrap();
    let payload = verify_response(&key.verifying_key(), &envelope).unwrap();
    let digest = context_digest(&context());
    let err = payload
        .check_against(&NmExpectation {
            txid: "tx-1",
            context_digest: &digest,
            expires_at: 1_800_000_000,
            now_secs: 1_799_999_000,
            same_device: false,
            number_check: NumberCheck::Plain("482"),
        })
        .unwrap_err();
    assert!(err.to_string().contains("number mismatch"));
}

#[test]
fn expired_challenge_is_refused() {
    let group_key = [9u8; 32];
    let key = derive_signing_key(&group_key, "phone");
    let envelope =
        sign_response(&key, "tx-1", "482", &context(), NmDecision::Approve, false).unwrap();
    let payload = verify_response(&key.verifying_key(), &envelope).unwrap();
    let digest = context_digest(&context());
    let err = payload
        .check_against(&NmExpectation {
            txid: "tx-1",
            context_digest: &digest,
            expires_at: 1_800_000_000,
            now_secs: 1_800_000_001,
            same_device: false,
            number_check: NumberCheck::Plain("482"),
        })
        .unwrap_err();
    assert!(err.to_string().contains("expired"));
}

#[test]
fn signature_from_another_device_is_refused() {
    let group_key = [9u8; 32];
    let phone_key = derive_signing_key(&group_key, "phone");
    let laptop_key = derive_signing_key(&group_key, "laptop");
    let envelope = sign_response(
        &phone_key,
        "tx-1",
        "482",
        &context(),
        NmDecision::Approve,
        false,
    )
    .unwrap();
    // The laptop's derived key must not verify the phone's signature
    // (per-device subkeys, attributable approvals).
    assert!(verify_response(&laptop_key.verifying_key(), &envelope).is_err());
}

#[test]
fn tampered_payload_is_refused() {
    let group_key = [9u8; 32];
    let key = derive_signing_key(&group_key, "phone");
    let mut envelope =
        sign_response(&key, "tx-1", "111", &context(), NmDecision::Deny, false).unwrap();
    envelope.payload = envelope.payload.replace("\"deny\"", "\"approve\"");
    assert!(verify_response(&key.verifying_key(), &envelope).is_err());
}

#[test]
fn different_context_digest_is_refused() {
    let group_key = [9u8; 32];
    let key = derive_signing_key(&group_key, "phone");
    let envelope =
        sign_response(&key, "tx-1", "482", &context(), NmDecision::Approve, false).unwrap();
    let payload = verify_response(&key.verifying_key(), &envelope).unwrap();
    let mut other = context();
    other.operation = "device_pairing".into();
    let digest = context_digest(&other);
    let err = payload
        .check_against(&NmExpectation {
            txid: "tx-1",
            context_digest: &digest,
            expires_at: 1_800_000_000,
            now_secs: 1_799_999_000,
            same_device: false,
            number_check: NumberCheck::Plain("482"),
        })
        .unwrap_err();
    assert!(err.to_string().contains("digest mismatch"));
}

#[test]
fn server_hash_check_accepts_matching_number() {
    let group_key = [9u8; 32];
    let key = derive_signing_key(&group_key, "phone");
    let envelope =
        sign_response(&key, "tx-1", "482", &context(), NmDecision::Approve, false).unwrap();
    let payload = verify_response(&key.verifying_key(), &envelope).unwrap();
    let digest = context_digest(&context());
    let hash = number_hash("482");
    let checked = payload
        .check_against(&NmExpectation {
            txid: "tx-1",
            context_digest: &digest,
            expires_at: 1_800_000_000,
            now_secs: 1_799_999_000,
            same_device: false,
            number_check: NumberCheck::Hash(&hash),
        })
        .unwrap();
    assert_eq!(checked, NmDecision::Approve);
}

#[test]
fn same_device_downgrade_needs_no_number() {
    let group_key = [9u8; 32];
    let key = derive_signing_key(&group_key, "laptop");
    let envelope = sign_response(&key, "tx-1", "", &context(), NmDecision::Approve, true).unwrap();
    let payload = verify_response(&key.verifying_key(), &envelope).unwrap();
    let digest = context_digest(&context());
    let checked = payload
        .check_against(&NmExpectation {
            txid: "tx-1",
            context_digest: &digest,
            expires_at: 1_800_000_000,
            now_secs: 1_799_999_000,
            same_device: true,
            number_check: NumberCheck::NotRequired,
        })
        .unwrap();
    assert_eq!(checked, NmDecision::Approve);
}

#[test]
fn same_device_with_number_is_refused_at_signing() {
    let group_key = [9u8; 32];
    let key = derive_signing_key(&group_key, "laptop");
    assert!(sign_response(&key, "tx-1", "482", &context(), NmDecision::Approve, true).is_err());
}

#[test]
fn cross_device_without_number_check_is_refused() {
    let group_key = [9u8; 32];
    let key = derive_signing_key(&group_key, "phone");
    let envelope =
        sign_response(&key, "tx-1", "482", &context(), NmDecision::Approve, false).unwrap();
    let payload = verify_response(&key.verifying_key(), &envelope).unwrap();
    let digest = context_digest(&context());
    let err = payload
        .check_against(&NmExpectation {
            txid: "tx-1",
            context_digest: &digest,
            expires_at: 1_800_000_000,
            now_secs: 1_799_999_000,
            same_device: false,
            number_check: NumberCheck::NotRequired,
        })
        .unwrap_err();
    assert!(err.to_string().contains("requires a number check"));
}

#[test]
fn panic_decision_survives_verification() {
    let group_key = [9u8; 32];
    let key = derive_signing_key(&group_key, "phone");
    let envelope =
        sign_response(&key, "tx-1", "482", &context(), NmDecision::Panic, false).unwrap();
    let payload = verify_response(&key.verifying_key(), &envelope).unwrap();
    assert_eq!(payload.decision, NmDecision::Panic);
    assert!(payload.decision.is_rejection());
}

#[test]
fn verify_key_parsing_roundtrip_and_rejects_garbage() {
    let key = derive_signing_key(&[3u8; 32], "phone");
    let encoded = verify_key_base64(&key);
    let parsed = parse_verify_key(&encoded).unwrap();
    assert_eq!(parsed.to_bytes(), key.verifying_key().to_bytes());
    assert!(parse_verify_key("not-base64!!").is_err());
    assert!(parse_verify_key(&B64.encode([0u8; 31])).is_err());
}

// ---- RP context binding (OIDC) + canonical-format stability ----

#[test]
fn context_without_rp_keeps_canonical_bytes_and_digest() {
    // The digest is cross-checked against an independent Python reference:
    // base64(sha256(canonical JSON)). The canonical bytes of a context without
    // a relying-party block must stay byte-identical to the pre-extension
    // format, so pre-existing challenges/digests remain valid.
    let canonical = serde_json::to_vec(&context()).expect("serialize");
    assert_eq!(
        String::from_utf8(canonical).unwrap(),
        r#"{"device_name":"workstation","operation":"export_credentials","initiated_at":"2026-12-03T10:00:00Z"}"#
    );
    assert_eq!(
        context_digest(&context()),
        "ADqYdnnDDG2Dh0myWijHodOhe5ypekEHU11fM7YeCCE="
    );
}

#[test]
fn pre_extension_json_parses_with_no_relying_party() {
    // Wire shape sent by builds before the relying_party field existed.
    let ctx: NmContext = serde_json::from_str(
        r#"{"device_name":"workstation","operation":"export_credentials","initiated_at":"2026-12-03T10:00:00Z"}"#,
    )
    .expect("old wire shape must parse");
    assert_eq!(ctx, context());
    assert!(ctx.relying_party.is_none());
}

#[test]
fn rp_context_is_bound_into_the_digest() {
    let rp = || NmRpContext {
        client_id: "cli_abc".into(),
        client_name: "Test RP".into(),
        originating_ip: "203.0.113.7".into(),
    };
    let with_rp = NmContext {
        operation: "oidc_authorize".into(),
        relying_party: Some(rp()),
        ..context()
    };
    assert_eq!(
        context_digest(&with_rp),
        "ZSH9HHzO6ixD9oB3wriWSbfPqg8naEK6KNXwv7FG0M0="
    );

    // Any RP field change flips the digest: a phishing relay cannot swap the
    // client shown on the approver screen behind a matching signature.
    for mutate in [
        |mut c: NmRpContext| {
            c.client_id = "cli_other".into();
            c
        },
        |mut c: NmRpContext| {
            c.client_name = "Evil RP".into();
            c
        },
        |mut c: NmRpContext| {
            c.originating_ip = "198.51.100.9".into();
            c
        },
    ] {
        let mutated = NmContext {
            relying_party: Some(mutate(rp())),
            ..with_rp.clone()
        };
        assert_ne!(
            context_digest(&with_rp),
            context_digest(&mutated),
            "digest must be sensitive to RP field changes"
        );
    }
}
