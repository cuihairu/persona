use super::*;
use ed25519_dalek::{SigningKey, VerifyingKey};

/// Python `cryptography` reference (the same three-pin spirit as the Steam
/// Guard vectors): an independent implementation produced this JWS over this
/// signing input with this key; the Rust side must be byte-identical.
const VECTOR_SK_HEX: &str = "d5c24adc1caa9ef8ebb58fc4dac6699ce8d60dfbe00e02c017546587fc60f403";
const VECTOR_PK_HEX: &str = "a8ab9c40fcf7b78dc4ab21e7bb81fe520e50d4f52571dc8915aa6c42d91ce724";
const VECTOR_PAYLOAD: &str = r#"{"iss":"https://id.example","sub":"acct-1","aud":"cli_x"}"#;
const VECTOR_JWS: &str = "eyJhbGciOiJFZERTQSIsImtpZCI6ImsxMjMifQ.eyJpc3MiOiJodHRwczovL2lkLmV4YW1wbGUiLCJzdWIiOiJhY2N0LTEiLCJhdWQiOiJjbGlfeCJ9.7-HzEqtXI-jm-I8tkE5Dt1Ir9XWrpCa2nJg15z2ZciW7gWGm739x_eXFWYPZpH9guwOh3ukUWTttqs6Ej8CEDQ";

fn vector_key() -> SigningKey {
    let sk_bytes: [u8; 32] = hex::decode(VECTOR_SK_HEX)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    SigningKey::from_bytes(&sk_bytes)
}

#[test]
fn eddsa_jws_matches_the_python_reference_vector() {
    let jws = sign_eddsa(&vector_key(), "k123", VECTOR_PAYLOAD);
    assert_eq!(jws, VECTOR_JWS);
}

#[test]
fn eddsa_jws_verifies_and_rejects_tampering() {
    let vkey = vector_key().verifying_key();
    assert_eq!(verify_eddsa(&vkey, VECTOR_JWS).unwrap(), VECTOR_PAYLOAD);

    // Hex public key must round-trip through dalek (key-derivation sanity).
    let pk: [u8; 32] = hex::decode(VECTOR_PK_HEX)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    let from_hex = VerifyingKey::from_bytes(&pk).expect("valid point");
    assert_eq!(verify_eddsa(&from_hex, VECTOR_JWS).unwrap(), VECTOR_PAYLOAD);

    // Any flipped payload byte invalidates the signature.
    let mut parts: Vec<String> = VECTOR_JWS.split('.').map(str::to_string).collect();
    let payload = B64URL.decode(&parts[1]).unwrap();
    let mut flipped = payload.clone();
    flipped[4] ^= 0x01;
    parts[1] = B64URL.encode(flipped);
    assert!(verify_eddsa(&vkey, &parts.join(".")).is_err());

    // A wrong key fails closed.
    let other = SigningKey::from_bytes(&[9u8; 32]);
    assert!(verify_eddsa(&other.verifying_key(), VECTOR_JWS).is_err());

    // Structural garbage is a loud error, not a panic.
    assert!(verify_eddsa(&vkey, "not-a-jws").is_err());
    assert!(verify_eddsa(&vkey, "a.b").is_err());
    assert!(verify_eddsa(&vkey, "!!.$$..**").is_err());
}

/// Throwaway RSA-2048 test keypair (base64url components, generated for the
/// SSO relying-party tests and carrying no value outside them): the mock IdP
/// path needs a real RS256 signature, and `rsa` 0.10 ships no keygen.
const RSA_N: &str = "ALzC0piiIPonFMEBi2IXF5s0q5OfwlTuf-7XyYRxNef1s-IXN-h8qzQAmee2190Iz4eYyei7sBvnaX5dYofIFwW9A-pct7LemgCnuz2aoClKirrcu3MaVPHeDUniGX-AOwqKBYKPokXVEDQ1BzrzcyfgAAEDkuy1kLXtRaaKVH1lsgUu5ht8SuD0a9n1dYL5UMpVZZD7dt5dUVWJkmt-_Vpj-jIGCgndjTb1arvSNR_mpVQM9OvNewq2vnIFA7bMEQvQZxL0jtHwASSgnnzdPz8qetX3Yi8pZTHZ-2wEHVRybK_UmVmrP3_4Ucq5yLUywKb7rgoHLdRxigKv6gGNmSM";
const RSA_E: &str = "AQAB";
const RSA_D: &str = "AaD2uz1u5mmu6qluP_buC7dNIbV3sk7qiK-Q_BUT_3_lwPYtU9K7kXPN4Ct6OlyImeVuHJV-BAefp-j7YCuQU0rZvUx2g1MbZhUMbxAmAKU1hD5CWdBo2jttxuzuBmUfXUxqlsFRh6O6g5DPkqkmHbp3lYqn2mYIrSEygCjiaMCTmNCvFbNWb2aXb3kimdtGUtlXln4b-g9gn87G0eZJGH-3ZyegMKqCAtV67l2GgOkfpacX9lTQyz3NX-eSC78jlTMM-9Ahz8dReWg0gh5Kc75l5VylYcfIER84Flkb4Zd22vj1rdGSXY-9aLXhtN5cnsvknzBoKWwGbtfA_k-1lQ";
const RSA_P: &str = "AOAHgOQk0lXs58UQ19o9ZYNE02U74Xkic0ICnFN-fJn3rwxc856KCMDS5FUpHou2vC1EZ_CLboLNDgwuSxZv0VXMgMl9wxx85_ZVrUyJukN51ZBCdD39pgqirxVr1aekR6IRGzR-AftSp-V19T8dHdKryaHcIZdArinhRksz0FW3";
const RSA_Q: &str = "ANey24yKgScYQMkpSCBeTjt4h-o5n8bhjdpGS804G_e9yKpwVX0_r17o7-rc9rhg9bQlCeqbUna-aFxiiNTqF8f-97WjLKMJmT5QVy2WbL28WHmCvlWSFwCELGNeBvinLuPF91hIa9eyIgj8lixzm9aYgGaucx-Ybo9_QzcbSPf1";

fn rsa_private_key() -> rsa::PrivateKey {
    fn decode(raw: &str) -> rsa::BoxedUint {
        rsa::BoxedUint::from_be_slice_vartime(&B64URL.decode(raw).unwrap())
    }
    rsa::PrivateKey::from_components(
        decode(RSA_N),
        decode(RSA_E),
        decode(RSA_D),
        vec![decode(RSA_P), decode(RSA_Q)],
    )
    .expect("valid RSA test keypair")
}

/// Signs `payload_json` as a compact RS256 JWS with the throwaway keypair —
/// the mock-IdP side of the verification tests.
fn sign_rs256(payload_json: &str) -> String {
    use rsa::pkcs1v15::SigningKey as RsaSigningKey;
    use rsa::signature::{SignatureEncoding, Signer};
    let header = B64URL.encode(br#"{"alg":"RS256","kid":"rsa-test-1"}"#);
    let payload = B64URL.encode(payload_json.as_bytes());
    let signing_input = format!("{header}.{payload}");
    let signer = RsaSigningKey::<sha2::Sha256>::new(rsa_private_key());
    let signature = signer.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        B64URL.encode(signature.to_bytes().as_ref())
    )
}

#[test]
fn rs256_jws_verifies_and_rejects_tampering() {
    let jws = sign_rs256(VECTOR_PAYLOAD);
    assert_eq!(verify_rs256(RSA_N, RSA_E, &jws).unwrap(), VECTOR_PAYLOAD);

    // Any flipped payload byte invalidates the signature.
    let mut parts: Vec<String> = jws.split('.').map(str::to_string).collect();
    let payload = B64URL.decode(&parts[1]).unwrap();
    let mut flipped = payload.clone();
    flipped[4] ^= 0x01;
    parts[1] = B64URL.encode(flipped);
    assert!(verify_rs256(RSA_N, RSA_E, &parts.join(".")).is_err());

    // A flipped signature byte fails too.
    let mut parts: Vec<String> = jws.split('.').map(str::to_string).collect();
    let sig = B64URL.decode(&parts[2]).unwrap();
    let mut flipped = sig.clone();
    flipped[10] ^= 0x01;
    parts[2] = B64URL.encode(flipped);
    assert!(verify_rs256(RSA_N, RSA_E, &parts.join(".")).is_err());

    // The wrong alg in the header is refused before any crypto runs.
    let eddsa = sign_eddsa(&vector_key(), "k123", VECTOR_PAYLOAD);
    assert!(verify_rs256(RSA_N, RSA_E, &eddsa).is_err());

    // Garbage key material and structural garbage are loud errors, never panics.
    assert!(verify_rs256("not-b64!", RSA_E, &jws).is_err());
    assert!(verify_rs256(RSA_N, "!!", &jws).is_err());
    assert!(verify_rs256(RSA_N, RSA_E, "not-a-jws").is_err());
}

#[test]
fn kid_is_derivable_from_public_material() {
    let key = vector_key();
    let kid = kid_for(&key.verifying_key());
    assert_eq!(kid.len(), 16);
    // Stable across derivations and equal to the vector's pinned kid.
    assert_eq!(kid, kid_for(&key.verifying_key()));
    assert_eq!(
        kid,
        // SHA-256 of the vector public key, base64url, first 16 chars.
        B64URL.encode(sha2::Sha256::digest(hex::decode(VECTOR_PK_HEX).unwrap()))[..16].to_string()
    );
}

#[test]
fn jwk_shape_is_rfc8037_okp() {
    let key = vector_key();
    let kid = kid_for(&key.verifying_key());
    let jwk = ed25519_jwk(&kid, &key.verifying_key());
    assert_eq!(jwk["kty"], "OKP");
    assert_eq!(jwk["crv"], "Ed25519");
    assert_eq!(jwk["alg"], "EdDSA");
    assert_eq!(jwk["use"], "sig");
    assert_eq!(jwk["kid"], kid);
    assert_eq!(
        jwk["x"],
        B64URL.encode(key.verifying_key().to_bytes()).as_str()
    );
}

fn registration(name: &str, uris: &[&str]) -> RegistrationRequest {
    RegistrationRequest {
        client_name: name.into(),
        redirect_uris: uris.iter().map(|u| u.to_string()).collect(),
        token_endpoint_auth_method: None,
        grant_types: None,
        response_types: None,
        scope: None,
    }
}

#[test]
fn registration_accepts_https_and_loopback_http() {
    let client = validate_registration(&registration(
        "Test RP",
        &[
            "https://rp.example.com/callback",
            "http://127.0.0.1:8080/cb",
        ],
    ))
    .expect("valid registration");
    assert_eq!(client.client_name, "Test RP");
    assert_eq!(client.token_endpoint_auth_method, "client_secret_basic");
    assert_eq!(client.redirect_uris.len(), 2);
    assert_eq!(client.client_id.len(), 43); // 32 bytes base64url
                                            // The stored secret hash is not the plaintext secret: the plaintext only
                                            // ever exists in the registration response.
    assert!(!client.client_secret_hash.contains("secret"));
    assert_eq!(B64URL.decode(&client.client_id).unwrap().len(), 32);
}

#[test]
fn registration_rejects_the_zero_trust_violations() {
    // Non-loopback http.
    assert!(validate_registration(&registration("x", &["http://rp.example.com/cb"])).is_err());
    // Fragment.
    assert!(
        validate_registration(&registration("x", &["https://rp.example.com/cb#steal"])).is_err()
    );
    // Userinfo.
    assert!(
        validate_registration(&registration("x", &["https://evil@rp.example.com/cb"])).is_err()
    );
    // Not a URL / wrong scheme.
    assert!(validate_registration(&registration("x", &["not-a-uri"])).is_err());
    assert!(validate_registration(&registration("x", &["ftp://rp.example.com"])).is_err());
    // Empty list / no name / oversized name.
    assert!(validate_registration(&registration("x", &[] as &[&str])).is_err());
    assert!(validate_registration(&registration("", &["https://rp.example.com"])).is_err());
    assert!(
        validate_registration(&registration(&"a".repeat(129), &["https://rp.example.com"]))
            .is_err()
    );
    // >10 URIs.
    let many: Vec<String> = (0..11)
        .map(|i| format!("https://rp{i}.example.com/cb"))
        .collect();
    let many_refs: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(validate_registration(&registration("x", &many_refs)).is_err());

    // Grant/response/auth-method drift is rejected, not silently narrowed.
    let mut req = registration("x", &["https://rp.example.com/cb"]);
    req.grant_types = Some(vec!["authorization_code".into(), "refresh_token".into()]);
    assert!(validate_registration(&req).is_err());
    req.grant_types = Some(vec!["client_credentials".into()]);
    assert!(validate_registration(&req).is_err());
    req.grant_types = None;
    req.response_types = Some(vec!["code".into(), "id_token".into()]);
    assert!(validate_registration(&req).is_err());
    req.response_types = None;
    req.token_endpoint_auth_method = Some("tls_client_auth".into());
    assert!(validate_registration(&req).is_err());
    req.token_endpoint_auth_method = None;
    req.scope = Some("openid profile email".into());
    assert!(validate_registration(&req).is_err());
}

#[test]
fn scope_is_openid_or_nothing() {
    assert!(check_scope("openid").is_ok());
    assert!(check_scope("openid profile").is_err());
    assert!(check_scope("profile").is_err());
    assert!(check_scope("").is_err());
    assert!(check_scope("OpenID").is_err()); // scope names are case-sensitive
    assert!(check_scope("openid openid").is_err());
}

#[test]
fn pkce_follows_rfc7636_appendix_b_vector() {
    // The RFC's own test vector pins the S256 transform.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    assert_eq!(
        pkce_s256_challenge(verifier),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    assert!(check_pkce_verifier(verifier).is_ok());
    assert!(pkce_verifier_matches(
        verifier,
        &pkce_s256_challenge(verifier)
    ));

    // Charset and length boundaries.
    assert!(check_pkce_verifier(&"a".repeat(43)).is_ok());
    assert!(check_pkce_verifier(&"a".repeat(128)).is_ok());
    assert!(check_pkce_verifier(&"a".repeat(42)).is_err());
    assert!(check_pkce_verifier(&"a".repeat(129)).is_err());
    assert!(check_pkce_verifier("has space in it and more characters to reach 43 chars").is_err());
    // A verifier that fails validation never "matches".
    assert!(!pkce_verifier_matches(
        "short",
        &pkce_s256_challenge("short")
    ));
    // Wrong verifier fails closed.
    assert!(!pkce_verifier_matches(
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        &pkce_s256_challenge("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    ));
}

#[test]
fn secrets_are_csrng_and_hashed_not_stored() {
    let a = generate_secret();
    let b = generate_secret();
    assert_ne!(a, b);
    assert_eq!(a.len(), 43);
    assert_eq!(B64URL.decode(&a).unwrap().len(), 32);
    assert_eq!(hash_secret(&a), hash_secret(&a));
    assert_ne!(hash_secret(&a), hash_secret(&b));
    // Storage form leaks nothing about the plaintext length alphabet-wise
    // (it is a bare SHA-256).
    assert_eq!(B64URL.decode(hash_secret(&a)).unwrap().len(), 32);
}

#[test]
fn id_token_claims_serialize_in_pinned_field_order() {
    let claims = IdTokenClaims {
        iss: "https://id.example".into(),
        sub: "acct-1".into(),
        aud: "cli_x".into(),
        azp: "cli_x".into(),
        nonce: Some("n-0S6_WzA2Mj".into()),
        exp: 1_800_000_000,
        iat: 1_799_999_880,
        auth_time: "2026-12-03T10:00:00+00:00".into(),
        amr: vec!["nm".into()],
    };
    let json = serde_json::to_string(&claims).unwrap();
    assert_eq!(
        json,
        r#"{"iss":"https://id.example","sub":"acct-1","aud":"cli_x","azp":"cli_x","nonce":"n-0S6_WzA2Mj","exp":1800000000,"iat":1799999880,"auth_time":"2026-12-03T10:00:00+00:00","amr":["nm"]}"#
    );

    // nonce is optional (absent, not null).
    let claims = IdTokenClaims {
        nonce: None,
        amr: vec!["passkey".into(), "nm".into()],
        ..claims
    };
    let json = serde_json::to_string(&claims).unwrap();
    assert!(json.contains(r#""iat":1799999880,"auth_time""#));
    assert!(!json.contains("nonce"));
}

#[test]
fn discovery_document_advertises_the_single_supported_shape() {
    let doc = discovery_document("https://id.example");
    assert_eq!(doc["issuer"], "https://id.example");
    assert_eq!(
        doc["authorization_endpoint"],
        "https://id.example/oidc/authorize"
    );
    assert_eq!(doc["id_token_signing_alg_values_supported"][0], "EdDSA");
    assert_eq!(doc["scopes_supported"][0], "openid");
    assert_eq!(doc["response_types_supported"][0], "code");
    assert_eq!(doc["code_challenge_methods_supported"][0], "S256");
    assert_eq!(doc["token_endpoint_auth_methods_supported"][0], "none");
    assert_eq!(
        doc["registration_endpoint"],
        "https://id.example/oidc/register"
    );
    assert_eq!(doc["jwks_uri"], "https://id.example/.well-known/jwks.json");
}

#[test]
fn audit_vocabulary_is_a_fixed_alphabet() {
    // The server writes these verbatim into oidc_audit; tests key on the
    // constants, so renaming one must fail compilation there, not silently
    // change the audit trail.
    let alphabet = [
        AUDIT_CLIENT_REGISTERED,
        AUDIT_CLIENT_APPROVED,
        AUDIT_CLIENT_REVOKED,
        AUDIT_AUTHORIZE_START,
        AUDIT_AUTHORIZE_APPROVED,
        AUDIT_AUTHORIZE_DENIED,
        AUDIT_TOKEN_ISSUED,
        AUDIT_TOKEN_REJECTED,
        AUDIT_RATE_LIMITED,
    ];
    assert_eq!(alphabet.len(), 9);
    for event in alphabet {
        assert!(!event.is_empty());
    }
}
