//! OIDC provider (OP) protocol layer — pure functions, no I/O, no HTTP.
//!
//! The HTTP face lives in `server/src/api/oidc*`; everything that must be
//! right (scope model, PKCE, redirect validation, id_token claims, dynamic
//! client registration rules) is defined and pinned here where it can be
//! tested against independent vectors.
//!
//! ## Zero-trust third-party posture
//!
//! The provider is **authentication-only**: the only scope that ever exists
//! is `openid`, userinfo carries nothing but `sub`, and there is no path
//! from an OIDC login to vault data (that stays behind the E2EE sync
//! surface). Third-party clients register via RFC 7591 but land in a
//! `pending` review state; PKCE S256 is mandatory; redirect URIs are
//! exact-match strings (https, or http only for loopback hosts).
//!
//! ## "基于 XX 构建" (what this is built on)
//!
//! Evaluated 2026-12-03: `openidconnect` 4.1 is client-first (its own docs:
//! "does not implement a complete OpenID Connect Provider"), `oxide-auth`
//! 0.6.1 has no OIDC face, no axum frontend and 2.5 years of no releases,
//! and `oauth-as` covers the OAuth 2.1 AS only (no id_token/userinfo/
//! discovery) while pinning an ed25519-dalek version that conflicts with
//! this workspace. The provider face is therefore hand-rolled following the
//! Kanidm precedent: axum handlers + this pure-protocol module + EdDSA
//! (Ed25519) compact JWS over the same `ed25519-dalek` keys used elsewhere
//! in auth ([`super::oidc::jws`]).

pub mod jws;
pub mod management_client;

pub use jws::{
    ed25519_jwk, jwk_from_seed, kid_for, kid_from_seed, sign_eddsa, sign_eddsa_seed, verify_eddsa,
    verify_eddsa_jwk_x, verify_rs256,
};
pub use management_client::{OidcDecisionOutcome, OidcManagementClient, OidcPendingItem};

use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The authorization code / client secret / access token byte length
/// (256 bits of CSPRNG, base64url — same shape as the existing session
/// tokens in the account layer).
const SECRET_BYTES: usize = 32;

/// PKCE verifier bounds per RFC 7636 §4.1.
const PKCE_VERIFIER_MIN: usize = 43;
const PKCE_VERIFIER_MAX: usize = 128;

// ---- RFC 6749 §5.2 error codes (the server surfaces these verbatim) ----

pub const ERR_INVALID_REQUEST: &str = "invalid_request";
pub const ERR_INVALID_CLIENT: &str = "invalid_client";
pub const ERR_INVALID_GRANT: &str = "invalid_grant";
pub const ERR_INVALID_SCOPE: &str = "invalid_scope";
pub const ERR_UNSUPPORTED_GRANT_TYPE: &str = "unsupported_grant_type";
pub const ERR_ACCESS_DENIED: &str = "access_denied";
pub const ERR_SERVER_ERROR: &str = "server_error";
/// RFC 6750 §3.1: bearer-token failure at userinfo.
pub const ERR_INVALID_TOKEN: &str = "invalid_token";

/// Audit event names — one vocabulary for `oidc_audit` rows so the audit
/// trail reads as a fixed alphabet (clients query/replay it deterministically).
pub const AUDIT_CLIENT_REGISTERED: &str = "client_registered";
pub const AUDIT_CLIENT_APPROVED: &str = "client_approved";
pub const AUDIT_CLIENT_REVOKED: &str = "client_revoked";
pub const AUDIT_AUTHORIZE_START: &str = "authorize_start";
pub const AUDIT_AUTHORIZE_APPROVED: &str = "authorize_approved";
pub const AUDIT_AUTHORIZE_DENIED: &str = "authorize_denied";
pub const AUDIT_TOKEN_ISSUED: &str = "token_issued";
pub const AUDIT_TOKEN_REJECTED: &str = "token_rejected";
pub const AUDIT_RATE_LIMITED: &str = "rate_limited";

// ---- Registration (RFC 7591) ----

/// RFC 7591 §2 dynamic client registration request — the subset the
/// provider accepts. Everything else in the RFC (software statements,
/// JWKS-by-value, request URIs) is rejected: a third party gets an
/// authentication-only client, nothing richer.
#[derive(Debug, Clone, Deserialize)]
pub struct RegistrationRequest {
    /// Human-readable name shown on the approver's phone (and the authorize
    /// page). Required — an anonymous client cannot be reviewed.
    pub client_name: String,
    /// Exact-match redirect URIs. No wildcards, no prefix matching.
    pub redirect_uris: Vec<String>,
    /// `client_secret_basic` (default), `client_secret_post`, or `none`
    /// (public client; PKCE then carries the proof).
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    /// Ignored fields the RFC allows but this provider does not grant:
    /// anything beyond the authorization-code + `openid` shape is a loud
    /// error, never a silent downgrade.
    #[serde(default)]
    pub grant_types: Option<Vec<String>>,
    #[serde(default)]
    pub response_types: Option<Vec<String>>,
    #[serde(default)]
    pub scope: Option<String>,
}

/// The reviewed, stored form of a client (what `oidc_clients` holds and what
/// the approver screen shows).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegisteredClient {
    pub client_id: String,
    pub client_name: String,
    /// Exact-match strings; compared byte-for-byte at authorize time.
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: String,
    /// SHA-256(base64url secret) — the plaintext secret exists only in the
    /// registration response.
    pub client_secret_hash: String,
}

/// Host is a loopback address (http is tolerated only there — RFC 8252 §7
/// loopback interface for native apps; dev/test RPs also live here).
fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

/// Validate a registration request and build the stored client shape.
/// Zero-trust rules, all loud:
/// - `client_name` 1..=128 chars (it is shown on the approver screen);
/// - 1..=10 redirect URIs, each https (http only for loopback hosts), no
///   fragment, no userinfo component — exact-match strings;
/// - grant types/response types must be exactly the authorization-code
///   shape (`["authorization_code"]` / `["code"]`) when present;
/// - scope, when present, must be exactly `openid`.
pub fn validate_registration(req: &RegistrationRequest) -> Result<RegisteredClient> {
    let name = req.client_name.trim();
    if name.is_empty() || name.chars().count() > 128 {
        bail!("client_name must be 1..=128 characters");
    }

    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 10 {
        bail!("redirect_uris must hold 1..=10 entries");
    }
    let mut uris = Vec::with_capacity(req.redirect_uris.len());
    for raw in &req.redirect_uris {
        let url = url::Url::parse(raw).map_err(|_| anyhow!("invalid redirect_uri: {raw}"))?;
        if url.fragment().is_some() {
            bail!("redirect_uri must not carry a fragment: {raw}");
        }
        if !url.username().is_empty() || url.password().is_some() {
            bail!("redirect_uri must not carry userinfo: {raw}");
        }
        let scheme_ok = match url.scheme() {
            "https" => true,
            "http" => url.host_str().map(is_loopback_host).unwrap_or(false),
            _ => false,
        };
        if !scheme_ok {
            bail!("redirect_uri must be https (http only for loopback hosts): {raw}");
        }
        uris.push(raw.trim().to_string());
    }

    let auth_method = req
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("client_secret_basic");
    if !matches!(
        auth_method,
        "client_secret_basic" | "client_secret_post" | "none"
    ) {
        bail!("unsupported token_endpoint_auth_method: {auth_method}");
    }

    if let Some(grants) = &req.grant_types {
        if grants.iter().any(|g| g != "authorization_code") {
            bail!("only the authorization_code grant is supported");
        }
    }
    if let Some(responses) = &req.response_types {
        if responses.iter().any(|r| r != "code") {
            bail!("only the code response type is supported");
        }
    }
    if let Some(scope) = &req.scope {
        check_scope(scope)?;
    }

    let secret = generate_secret();
    Ok(RegisteredClient {
        client_id: generate_secret(),
        client_name: name.to_string(),
        redirect_uris: uris,
        token_endpoint_auth_method: auth_method.to_string(),
        client_secret_hash: hash_secret(&secret),
    })
}

// ---- Scope model (authentication-only) ----

/// The only scope that exists. Anything else — profile, email, vault reads,
/// whatever an RP asks for — is `invalid_scope`: no data ever leaves persona
/// through the OIDC face.
pub const SUPPORTED_SCOPE: &str = "openid";

/// The scope parameter must denote exactly {openid} (single token, no
/// extras, no separators gymnastics).
pub fn check_scope(scope: &str) -> Result<()> {
    let mut tokens = scope.split_whitespace();
    match (tokens.next(), tokens.next()) {
        (Some(SUPPORTED_SCOPE), None) => Ok(()),
        _ => bail!("only the openid scope is supported"),
    }
}

// ---- PKCE (RFC 7636) ----

/// `plain` is dead by design; only S256 is accepted.
pub const PKCE_METHOD_S256: &str = "S256";

/// Validate a PKCE code verifier (charset and length per RFC 7636 §4.1).
pub fn check_pkce_verifier(verifier: &str) -> Result<()> {
    if !(PKCE_VERIFIER_MIN..=PKCE_VERIFIER_MAX).contains(&verifier.len()) {
        bail!("code_verifier must be 43..=128 characters");
    }
    if !verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        bail!("code_verifier carries characters outside the RFC 7636 alphabet");
    }
    Ok(())
}

/// `S256(verifier)` = base64url(SHA-256(ASCII verifier)), unpadded.
pub fn pkce_s256_challenge(verifier: &str) -> String {
    B64URL.encode(Sha256::digest(verifier.as_bytes()))
}

/// Compare the presented verifier against the stored challenge (the server
/// re-derives and compares in constant time; `subtle` lives in server deps).
pub fn pkce_verifier_matches(verifier: &str, stored_challenge: &str) -> bool {
    check_pkce_verifier(verifier).is_ok() && pkce_s256_challenge(verifier) == stored_challenge
}

// ---- Secrets ----

/// CSPRNG secret (authorization code, client secret, access token):
/// 256 bits, base64url, unpadded.
pub fn generate_secret() -> String {
    let mut bytes = [0u8; SECRET_BYTES];
    getrandom::fill(&mut bytes).expect("OS CSPRNG unavailable");
    B64URL.encode(bytes)
}

/// Storage form for codes/secrets: SHA-256 of the plaintext (base64). The
/// server stores only this — a database leak cannot mint tokens.
pub fn hash_secret(secret: &str) -> String {
    B64URL.encode(Sha256::digest(secret.as_bytes()))
}

// ---- id_token claims ----

/// id_token claims (OpenID Connect Core §2). Serialization order is fixed by
/// the struct — the provider output is reproducible, which keeps the
/// cross-language JWS vectors stable.
#[derive(Debug, Clone, Serialize)]
pub struct IdTokenClaims {
    pub iss: String,
    /// Persona account id (opaque UUID). No email, no username, no profile:
    /// the identity the RP gets is a number and nothing else.
    pub sub: String,
    pub aud: String,
    /// Authorized party — the client_id (set when aud == azp distinction
    /// matters; always present here for RPs that key on azp).
    pub azp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub exp: i64,
    pub iat: i64,
    /// When the number-matching approval happened (RFC 3339 UTC; OIDC's
    /// auth_time as a string keeps the server's existing RFC 3339 storage).
    pub auth_time: String,
    /// Authentication methods: `nm` (number matching approval) and/or
    /// `passkey` (WebAuthn assertion) — the passkey endgame slots in here
    /// without a protocol change.
    pub amr: Vec<String>,
}

// ---- Discovery ----

/// `/.well-known/openid-configuration`. The provider supports exactly one
/// flow shape: authorization code + PKCE S256 + EdDSA id_tokens.
pub fn discovery_document(issuer: &str) -> serde_json::Value {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oidc/authorize"),
        "token_endpoint": format!("{issuer}/oidc/token"),
        "userinfo_endpoint": format!("{issuer}/oidc/userinfo"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "registration_endpoint": format!("{issuer}/oidc/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_type_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "scopes_supported": [SUPPORTED_SCOPE],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": [PKCE_METHOD_S256],
        "claims_supported": ["sub", "iss", "aud", "azp", "exp", "iat", "auth_time", "nonce", "amr"],
        "response_modes_supported": ["query"],
    })
}

#[cfg(test)]
mod tests;
