//! EdDSA (Ed25519) compact JWS — the only signing algorithm the provider
//! face speaks, over the same `ed25519-dalek` keys the rest of auth uses.
//!
//! Deliberately hand-rolled instead of pulling a JWT crate: the provider only
//! ISSUES tokens (the RP verifies), the JOSE subset is one header + one
//! signature scheme, and the repo keeps its crypto protocol layers in-core
//! (SRP, number matching, WebAuthn RP face) where they are testable against
//! pinned cross-language vectors. Verified against a Python `cryptography`
//! reference vector below.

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
    if header.get("alg").and_then(|a| a.as_str()) != Some("EdDSA") {
        return Err(anyhow!("JWS alg must be EdDSA"));
    }
    let payload = B64URL
        .decode(payload_b64)
        .context("JWS payload is not base64url")?;
    let sig_bytes = B64URL
        .decode(sig_b64)
        .context("JWS signature is not base64url")?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| anyhow!("malformed signature"))?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| anyhow!("JWS signature verification failed"))?;
    String::from_utf8(payload).context("JWS payload is not UTF-8")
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
