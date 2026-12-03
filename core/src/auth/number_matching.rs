//! Number matching authorization (数字匹配授权).
//!
//! A second-device confirmation primitive in the spirit of Microsoft Entra
//! Authenticator number matching: a sensitive operation on one device shows a
//! short CSPRNG number on that device's screen, pushes the challenge to the
//! paired approver device over the E2EE sync channel, and only completes when
//! the approver types that exact number back and signs the decision. Typing
//! the number proves the human holding the approver device can see the
//! requesting device's screen — a blind "tap approve" cannot satisfy it.
//!
//! This module is the pure protocol layer (no I/O, no clock): challenge
//! generation, key derivation, E2EE challenge sealing, decision signing and
//! verification. The relay server keeps the stateful face (TTL, attempt
//! counting, one-time use, rate limits, alert fan-out) and the HTTP wiring
//! lives in the api layer.
//!
//! Security boundary (见 `docs/design/number-matching`): number matching
//! stops mis-approval and push bombing; it does **not** stop real-time
//! phishing (an attacker who relays the prompt to the victim and relays the
//! shown number back gets a valid approval). WebAuthn passkeys are the
//! anti-phishing upgrade path.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use crate::{PersonaError, PersonaResult};

// ---- Protocol constants ----

/// Default challenge length in digits.
pub const DEFAULT_DIGITS: u8 = 3;
/// Allowed challenge length range (inclusive).
pub const MIN_DIGITS: u8 = 3;
/// Allowed challenge length range (inclusive).
pub const MAX_DIGITS: u8 = 6;
/// Challenge lifetime from creation (CISA-aligned short window).
pub const NM_TTL_SECS: u64 = 120;
/// Wrong guesses accepted before the challenge is invalidated.
pub const NM_MAX_ATTEMPTS: u32 = 3;
/// Challenges a requesting device may create per rolling minute.
pub const NM_MAX_CHALLENGES_PER_MINUTE: u32 = 3;
/// Consecutive denials/panics on one approver device before a silence period.
pub const NM_MAX_CONSECUTIVE_DENIALS: u32 = 3;
/// Silence window applied after consecutive denials (anti push-bombing).
pub const NM_DENIAL_SILENCE_SECS: u64 = 300;

/// HKDF salt shared by every number-matching derivation.
const NM_HKDF_SALT: &[u8] = b"persona-nm-v1";
/// Domain separator for decision signatures (prevents cross-protocol reuse).
const RESPONSE_SIGN_CONTEXT: &[u8] = b"persona-nm-resp-1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

// ---- Challenge generation ----

/// Draws one uniform value in `0..n` from the OS CSPRNG using rejection
/// sampling (no modulo bias).
fn random_below(n: u32) -> u32 {
    debug_assert!(n > 0);
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf).expect("OS CSPRNG unavailable");
        let v = u32::from_le_bytes(buf);
        if v < zone {
            return v % n;
        }
    }
}

/// Generates a challenge number of `digits` digits from the OS CSPRNG.
///
/// The first digit is 1-9 (no leading zero — users type the number they see,
/// and a leading zero is the classic "did I miss a digit?" confusion), every
/// following digit is 0-9, all uniformly distributed.
pub fn generate_challenge(digits: u8) -> PersonaResult<String> {
    if !(MIN_DIGITS..=MAX_DIGITS).contains(&digits) {
        return Err(PersonaError::InvalidInput(format!(
            "digit count must be within {MIN_DIGITS}..={MAX_DIGITS}"
        )));
    }
    let mut out = String::with_capacity(digits as usize);
    out.push(char::from_digit(1 + random_below(9), 10).expect("digit"));
    for _ in 1..digits {
        out.push(char::from_digit(random_below(10), 10).expect("digit"));
    }
    Ok(out)
}

// ---- Context and digests ----

/// Relying-party block bound into the context digest when the sensitive
/// operation is an OIDC authorization: the approver must see WHICH third-party
/// client asked, from WHERE (peer IP of the authorization request), not just
/// that "a login was requested".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NmRpContext {
    /// Opaque client id issued by the provider's registration face.
    pub client_id: String,
    /// Registered display name shown on the approver screen.
    pub client_name: String,
    /// Peer IP the authorization request came from (provider-observed, not
    /// client-claimed).
    pub originating_ip: String,
}

/// Human-meaningful context shown on both devices and bound by the signature.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NmContext {
    /// Name of the device performing the sensitive operation.
    pub device_name: String,
    /// Operation description, e.g. `export_credentials` / `device_pairing`.
    pub operation: String,
    /// Initiation instant (RFC3339, UTC).
    pub initiated_at: String,
    /// The relying-party request behind the authorization, present only for
    /// OIDC authorizations. `None` serializes to nothing, so pre-existing
    /// contexts — and their digests — stay bit-identical: older senders and
    /// receivers interoperate unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relying_party: Option<NmRpContext>,
}

/// Canonical JSON of a context (struct field order is fixed, so serialization
/// is deterministic).
fn canonical_context_bytes(context: &NmContext) -> Vec<u8> {
    serde_json::to_vec(context).expect("NmContext always serializes")
}

/// SHA-256 over the canonical context bytes, base64 encoded. The approver
/// signs this digest; the server compares it against the challenge it stored.
pub fn context_digest(context: &NmContext) -> String {
    B64.encode(Sha256::digest(canonical_context_bytes(context)))
}

/// Base64 SHA-256 of a challenge number. The relay server stores this instead
/// of the number: it can verify a submitted response without ever learning
/// the number (E2EE — only the two paired devices see it).
pub fn number_hash(number: &str) -> String {
    B64.encode(Sha256::digest(number.as_bytes()))
}

// ---- Key derivation ----

fn hkdf_expand(group_key: &[u8], info: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha256>::new(Some(NM_HKDF_SALT), group_key);
    hk.expand(info, out)
        .expect("HKDF-SHA256 output length within bounds");
}

/// Per-device Ed25519 signing key derived from the E2EE sync group key.
///
/// `device_id` keeps every group member on its own subkey, so a signature is
/// attributable to the device that produced it. Members holding the group key
/// can derive each other's verification keys locally; the approver publishes
/// its verification key to the relay once (`enroll`) so the server can check
/// responses.
pub fn derive_signing_key(group_key: &[u8], device_id: &str) -> SigningKey {
    let mut seed = [0u8; KEY_LEN];
    let mut info = b"nm-sign-v1".to_vec();
    info.extend_from_slice(device_id.as_bytes());
    hkdf_expand(group_key, &info, &mut seed);
    SigningKey::from_bytes(&seed)
}

/// The verification key the approver device publishes to the relay.
pub fn verify_key_base64(key: &SigningKey) -> String {
    B64.encode(key.verifying_key().to_bytes())
}

/// Parses a base64 Ed25519 verification key (untrusted server-side input).
pub fn parse_verify_key(value: &str) -> PersonaResult<VerifyingKey> {
    let bytes = B64
        .decode(value)
        .map_err(|e| PersonaError::InvalidInput(format!("invalid verify key: {e}")))?;
    let arr: [u8; KEY_LEN] = bytes
        .try_into()
        .map_err(|_| PersonaError::InvalidInput("verify key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| PersonaError::InvalidInput(format!("invalid verify key: {e}")))
}

// ---- Challenge envelope (E2EE push leg) ----

/// Plaintext pushed to the approver device, sealed under the sync group key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NmChallengePayload {
    pub txid: String,
    pub number: String,
    pub digits: u8,
    pub context: NmContext,
    /// Challenge deadline (Unix epoch seconds).
    pub expires_at: u64,
}

/// Seals a challenge for the approver device.
///
/// Layout: `txid_len(2B BE) ‖ txid ‖ nonce(12B) ‖ AES-256-GCM ciphertext(incl.
/// 16B tag)`. The key is expanded from the group key via HKDF-SHA256 with the
/// txid in the info field, so every challenge has its own key; the txid rides
/// as a plain header (it is not secret) letting the opener derive the same
/// key, and the decrypted payload's txid is re-checked against the header.
pub fn seal_challenge(group_key: &[u8], payload: &NmChallengePayload) -> PersonaResult<Vec<u8>> {
    let mut okm = [0u8; KEY_LEN];
    let mut info = b"nm-chal-v1".to_vec();
    info.extend_from_slice(payload.txid.as_bytes());
    hkdf_expand(group_key, &info, &mut okm);

    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).expect("OS CSPRNG unavailable");
    let plaintext = serde_json::to_vec(payload).map_err(|e| {
        PersonaError::CryptographicError(format!("challenge serialization failed: {e}"))
    })?;

    let cipher = Aes256Gcm::new((&okm).into());
    let ciphertext = cipher
        .encrypt((&nonce).into(), plaintext.as_slice())
        .map_err(|_| PersonaError::CryptographicError("challenge seal failed".into()))?;

    let mut out = Vec::with_capacity(2 + payload.txid.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&(payload.txid.len() as u16).to_be_bytes());
    out.extend_from_slice(payload.txid.as_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Opens a sealed challenge on the approver device (fail-closed on any
/// authentication failure — wrong key or tampering are not distinguished).
pub fn open_challenge(group_key: &[u8], sealed: &[u8]) -> PersonaResult<NmChallengePayload> {
    if sealed.len() < 2 {
        return Err(PersonaError::InvalidInput(
            "sealed challenge too short".into(),
        ));
    }
    let txid_len = u16::from_be_bytes([sealed[0], sealed[1]]) as usize;
    let txid_end = 2usize
        .checked_add(txid_len)
        .ok_or_else(|| PersonaError::InvalidInput("sealed challenge header invalid".into()))?;
    if sealed.len() < txid_end + NONCE_LEN + 16 {
        return Err(PersonaError::InvalidInput(
            "sealed challenge truncated".into(),
        ));
    }
    let txid = std::str::from_utf8(&sealed[2..txid_end])
        .map_err(|_| PersonaError::InvalidInput("sealed txid not UTF-8".into()))?;

    let mut okm = [0u8; KEY_LEN];
    let mut info = b"nm-chal-v1".to_vec();
    info.extend_from_slice(txid.as_bytes());
    hkdf_expand(group_key, &info, &mut okm);

    let (header_and_nonce, ciphertext) = sealed.split_at(txid_end + NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = header_and_nonce[txid_end..]
        .try_into()
        .expect("nonce slice length checked above");

    let cipher = Aes256Gcm::new((&okm).into());
    let plaintext = cipher.decrypt((&nonce).into(), ciphertext).map_err(|_| {
        PersonaError::CryptographicError("challenge open failed (wrong key or tampered)".into())
    })?;
    let payload: NmChallengePayload = serde_json::from_slice(&plaintext)
        .map_err(|e| PersonaError::InvalidInput(format!("invalid challenge payload: {e}")))?;
    if payload.txid != txid {
        return Err(PersonaError::InvalidInput("challenge txid mismatch".into()));
    }
    Ok(payload)
}

// ---- Decision and response envelope ----

/// The approver's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NmDecision {
    /// Number matched; the operation may proceed.
    Approve,
    /// The user refused this specific operation.
    Deny,
    /// "It's not me" — the user did not initiate anything: refuse and raise a
    /// panic alert to every paired device.
    Panic,
}

impl NmDecision {
    pub fn is_rejection(self) -> bool {
        matches!(self, Self::Deny | Self::Panic)
    }
}

/// Signed decision payload. `payload` stays the exact received string so a
/// verifier can check the signature over the original bytes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NmResponseEnvelope {
    /// Canonical JSON of [`NmResponsePayload`], as signed.
    pub payload: String,
    /// Base64 Ed25519 signature over `RESPONSE_SIGN_CONTEXT ‖ payload`.
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NmResponsePayload {
    pub txid: String,
    /// Typed number; empty only for same-device downgraded confirmations.
    pub number: String,
    /// Base64 SHA-256 of the context the approver was shown.
    pub context_digest: String,
    pub decision: NmDecision,
    /// True when requester and approver are the same device (Microsoft
    /// same-device precedent: plain Approve/Deny, no number).
    pub same_device: bool,
}

/// Builds and signs a response on the approver device.
pub fn sign_response(
    signing_key: &SigningKey,
    txid: &str,
    number: &str,
    context: &NmContext,
    decision: NmDecision,
    same_device: bool,
) -> PersonaResult<NmResponseEnvelope> {
    if same_device && !number.is_empty() {
        return Err(PersonaError::InvalidInput(
            "same-device confirmation must not carry a number".into(),
        ));
    }
    let payload = NmResponsePayload {
        txid: txid.to_string(),
        number: number.to_string(),
        context_digest: context_digest(context),
        decision,
        same_device,
    };
    let payload_json = serde_json::to_string(&payload).map_err(|e| {
        PersonaError::CryptographicError(format!("response serialization failed: {e}"))
    })?;
    let mut message = RESPONSE_SIGN_CONTEXT.to_vec();
    message.extend_from_slice(payload_json.as_bytes());
    let signature = signing_key.sign(&message);
    Ok(NmResponseEnvelope {
        payload: payload_json,
        signature: B64.encode(signature.to_bytes()),
    })
}

/// Verifies the signature and returns the parsed payload. Structural checks
/// (txid, digest, TTL, number) are the caller's job — see
/// [`NmResponsePayload::check_against`].
pub fn verify_response(
    verify_key: &VerifyingKey,
    envelope: &NmResponseEnvelope,
) -> PersonaResult<NmResponsePayload> {
    let sig_bytes = B64
        .decode(&envelope.signature)
        .map_err(|e| PersonaError::InvalidInput(format!("invalid signature encoding: {e}")))?;
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|e| PersonaError::InvalidInput(format!("invalid signature: {e}")))?;
    let mut message = RESPONSE_SIGN_CONTEXT.to_vec();
    message.extend_from_slice(envelope.payload.as_bytes());
    verify_key
        .verify(&message, &signature)
        .map_err(|_| PersonaError::CryptographicError("response signature rejected".into()))?;
    serde_json::from_str(&envelope.payload)
        .map_err(|e| PersonaError::InvalidInput(format!("invalid response payload: {e}")))
}

/// What the verifier expects a response to say.
pub struct NmExpectation<'a> {
    pub txid: &'a str,
    /// Base64 SHA-256 of the context the server handed to the approver.
    pub context_digest: &'a str,
    /// Challenge deadline (Unix epoch seconds).
    pub expires_at: u64,
    /// Verifier's current time (Unix epoch seconds).
    pub now_secs: u64,
    /// Whether this challenge is a same-device downgraded confirmation.
    pub same_device: bool,
    /// Relayed verification settings: the server knows the number only as a
    /// hash; the requesting device knows the number itself.
    pub number_check: NumberCheck<'a>,
}

pub enum NumberCheck<'a> {
    /// Relay-server view: compare the hash it stored.
    Hash(&'a str),
    /// Requesting-device view: compare the number it displayed.
    Plain(&'a str),
    /// Same-device downgrade carries no number at all.
    NotRequired,
}

impl NmResponsePayload {
    /// Full acceptance check for a submitted response.
    pub fn check_against(&self, expected: &NmExpectation<'_>) -> PersonaResult<NmDecision> {
        if self.txid != expected.txid {
            return Err(PersonaError::InvalidInput("response txid mismatch".into()));
        }
        if self.context_digest != expected.context_digest {
            return Err(PersonaError::InvalidInput(
                "response context digest mismatch".into(),
            ));
        }
        if expected.now_secs >= expected.expires_at {
            return Err(PersonaError::InvalidInput("challenge expired".into()));
        }
        if self.same_device != expected.same_device {
            return Err(PersonaError::InvalidInput(
                "same-device flag mismatch".into(),
            ));
        }
        if expected.same_device {
            if !self.number.is_empty() {
                return Err(PersonaError::InvalidInput(
                    "same-device confirmation must not carry a number".into(),
                ));
            }
            if !matches!(expected.number_check, NumberCheck::NotRequired) {
                return Err(PersonaError::InvalidInput(
                    "same-device confirmation requires no number check".into(),
                ));
            }
        } else {
            match expected.number_check {
                NumberCheck::Hash(expected_hash) => {
                    if number_hash(&self.number) != expected_hash {
                        return Err(PersonaError::InvalidInput(
                            "challenge number mismatch".into(),
                        ));
                    }
                }
                NumberCheck::Plain(number) => {
                    if self.number != number {
                        return Err(PersonaError::InvalidInput(
                            "challenge number mismatch".into(),
                        ));
                    }
                }
                NumberCheck::NotRequired => {
                    return Err(PersonaError::InvalidInput(
                        "cross-device confirmation requires a number check".into(),
                    ));
                }
            }
            // An approval is only valid when the number matched; a rejection
            // is accepted regardless (the approver may have refused early).
            if self.number.is_empty() {
                return Err(PersonaError::InvalidInput("empty challenge number".into()));
            }
        }
        Ok(self.decision)
    }
}

#[cfg(test)]
mod tests;
