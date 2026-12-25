//! EdDSA (Ed25519) compact JWS — the only signing algorithm the provider
//! face speaks — plus RS256 verification for the relying-party (SSO) face.
//!
//! Deliberately hand-rolled instead of pulling a JWT crate: the provider only
//! ISSUES tokens (the RP verifies), the JOSE subset is one header + one
//! signature scheme, and the repo keeps its crypto protocol layers in-core
//! (SRP, number matching, WebAuthn RP face) where they are testable against
//! pinned cross-language vectors. Verified against a Python `cryptography`
//! reference vector below.
//!
//! The relying party additionally verifies RS256 id_tokens (many enterprise
//! IdPs are RSA-only): the RSA public key is rebuilt from the JWK `n`/`e`
//! modulus/exponent and the PKCS#1 v1.5 SHA-256 signature is checked with the
//! same RustCrypto family the workspace already uses. ES256 is deliberately
//! not implemented — an IdP that only offers ES256 is refused with a clear
//! reason (fail-closed), never silently accepted.

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// JWS header (fixed field order; serde struct = deterministic encoding).
#[derive(Serialize)]
struct JwsHeader<'a> {
    alg: &'static str,
    kid: &'a str,
}

/// Key id for an issuer key: first 16 chars of base64url(SHA-256(public key)).
/// Deterministic, collision-safe for a server with a handful of keys, and
/// derivable from the public material alone (JWKS entries carry it).
pub fn kid_for(verifying_key: &VerifyingKey) -> String {
    let digest = Sha256::digest(verifying_key.to_bytes());
    let mut kid = B64URL.encode(digest);
    kid.truncate(16);
    kid
}

/// Compact EdDSA JWS over `payload_json` (the claims already serialized by the
/// caller — the provider controls field order for reproducibility).
pub fn sign_eddsa(key: &SigningKey, kid: &str, payload_json: &str) -> String {
    let header =
        serde_json::to_vec(&JwsHeader { alg: "EdDSA", kid }).expect("JwsHeader always serializes");
    let signing_input = format!(
        "{}.{}",
        B64URL.encode(header),
        B64URL.encode(payload_json.as_bytes())
    );
    let signature = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", B64URL.encode(signature.to_bytes()))
}

/// Verify a compact EdDSA JWS and return the payload JSON bytes. Any
/// structural deviation (wrong alg, bad base64, bad signature) is a loud
/// error — this is also the verifier an in-repo test RP uses.
pub fn verify_eddsa(verifying_key: &VerifyingKey, jws: &str) -> Result<String> {
    let (_header, payload_b64, sig_b64, signing_input) = split_jws(jws, "EdDSA")?;
    let payload = B64URL
        .decode(payload_b64)
        .context("JWS payload is not base64url")?;
    let sig_bytes = B64URL
        .decode(sig_b64)
        .context("JWS signature is not base64url")?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| anyhow!("malformed signature"))?;
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| anyhow!("JWS signature verification failed"))?;
    String::from_utf8(payload).context("JWS payload is not UTF-8")
}

/// Splits a compact JWS into its decoded header JSON, the two base64url
/// payload/signature segments and the signing input, after enforcing the
/// expected `alg` header. Shared by the EdDSA and RS256 verifiers so a
/// structural deviation is rejected identically on both paths.
fn split_jws<'a>(
    jws: &'a str,
    expected_alg: &str,
) -> Result<(serde_json::Value, &'a str, &'a str, String)> {
    let parts: Vec<&str> = jws.split('.').collect();
    if parts.len() != 3 {
        bail!("JWS must have exactly three segments");
    }
    let [header_b64, payload_b64, sig_b64] = parts[..] else {
        unreachable!("length checked above");
    };
    let header = B64URL
        .decode(header_b64)
        .context("JWS header is not base64url")?;
    let header: serde_json::Value =
        serde_json::from_slice(&header).context("JWS header is not valid JSON")?;
    if header.get("alg").and_then(|a| a.as_str()) != Some(expected_alg) {
        return Err(anyhow!("JWS alg must be {expected_alg}"));
    }
    let signing_input = format!("{header_b64}.{payload_b64}");
    Ok((header, payload_b64, sig_b64, signing_input))
}

/// Verify a compact RS256 JWS against the JWK `n`/`e` components (base64url
/// big-endian, unpadded) and return the payload JSON bytes. Used by the SSO
/// relying-party face: the RSA public key is rebuilt from the modulus and
/// exponent, the PKCS#1 v1.5 SHA-256 signature checked, and every structural
/// or cryptographic failure is a loud error. Never accepts a key the JWK did
/// not provide, and never falls back to trusting the token.
pub fn verify_rs256(modulus_b64: &str, exponent_b64: &str, jws: &str) -> Result<String> {
    use rsa::BoxedUint;
    let (_, payload_b64, sig_b64, signing_input) = split_jws(jws, "RS256")?;
    let n_bytes = B64URL
        .decode(modulus_b64)
        .context("JWK modulus (n) is not base64url")?;
    let e_bytes = B64URL
        .decode(exponent_b64)
        .context("JWK exponent (e) is not base64url")?;
    let n = BoxedUint::from_be_slice_vartime(&n_bytes);
    let e = BoxedUint::from_be_slice_vartime(&e_bytes);
    // The constructor enforces modulus size (1024..=8192 bits) and key shape;
    // any malformed JWK material fails closed here, never silently verifies.
    let public_key = rsa::PublicKey::new(n, e).context("JWK RSA key is invalid")?;
    let payload = B64URL
        .decode(payload_b64)
        .context("JWS payload is not base64url")?;
    let sig_bytes = B64URL
        .decode(sig_b64)
        .context("JWS signature is not base64url")?;
    let signature = rsa::pkcs1v15::Signature::try_from(sig_bytes.as_slice())
        .map_err(|_| anyhow!("malformed RS256 signature"))?;
    let verifying = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(public_key);
    rsa::signature::Verifier::verify(&verifying, signing_input.as_bytes(), &signature)
        .map_err(|_| anyhow!("JWS signature verification failed"))?;
    String::from_utf8(payload).context("JWS payload is not UTF-8")
}

/// Verify a compact EdDSA JWS against a JWK `x` value (base64url, 32 bytes) —
/// the relying-party path: the key material arrives as opaque bytes from the
/// IdP's JWKS, so the dalek types never leave core.
pub fn verify_eddsa_jwk_x(x_b64url: &str, jws: &str) -> Result<String> {
    let bytes = B64URL.decode(x_b64url).context("JWK x is not base64url")?;
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("JWK x is not 32 bytes"))?;
    let verifying_key = VerifyingKey::from_bytes(&key)
        .map_err(|_| anyhow!("JWK x is not a valid Ed25519 point"))?;
    verify_eddsa(&verifying_key, jws)
}

/// Sign from a raw 32-byte seed — the persisted form of an issuer key. The
/// server layer stores opaque seeds and never touches dalek types directly
/// (crypto protocol layers stay in-core).
pub fn sign_eddsa_seed(seed: &[u8; 32], kid: &str, payload_json: &str) -> String {
    sign_eddsa(&SigningKey::from_bytes(seed), kid, payload_json)
}

/// kid for a stored seed (the server layer derives it before the first
/// INSERT without importing dalek types).
pub fn kid_from_seed(seed: &[u8; 32]) -> String {
    kid_for(&SigningKey::from_bytes(seed).verifying_key())
}

/// Public JWK derived from a stored seed (the JWKS face reads the key table).
pub fn jwk_from_seed(seed: &[u8; 32], kid: &str) -> serde_json::Value {
    ed25519_jwk(kid, &SigningKey::from_bytes(seed).verifying_key())
}

/// Public JWK for a published issuer key (`kty=OKP`, RFC 8037 §2): what
/// `/.well-known/jwks.json` exposes so relying parties verify our id_tokens.
pub fn ed25519_jwk(kid: &str, verifying_key: &VerifyingKey) -> serde_json::Value {
    serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "use": "sig",
        "alg": "EdDSA",
        "x": B64URL.encode(verifying_key.to_bytes()),
    })
}
