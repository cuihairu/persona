//! MT-IAM-001b: enterprise OIDC / SSO relying party — the HTTP client persona
//! uses to speak to an external enterprise IdP (Entra / Okta / any OIDC
//! provider) on the authorization-code + PKCE flow. The axum handlers live in
//! `api/sso`; this module is the transport and configuration half, mirroring
//! `duo.rs` / `yubikey.rs` (config from env, loopback mock for tests).
//!
//! ## Fail-closed posture
//!
//! - The IdP being unreachable, answering a non-2xx to discovery/JWKS, or
//!   returning an unparseable document is [`SsoFailure::Unavailable`] → the
//!   login answers 503 and **never** falls back to any passwordless login.
//! - A token-endpoint error answer (the IdP refused the code exchange) or any
//!   id_token verification failure is [`SsoFailure::Refused`] → 401.
//! - The client secret is never logged, never included in a URL, and travels
//!   only in the `Authorization: Basic` header of the token request.
//! - TLS verification stays on (reqwest defaults); loopback plain-http exists
//!   only for the test mock, gated by the same rule the OIDC provider uses
//!   for redirect URIs.

use serde::Deserialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// Upstream call timeout: a slow IdP must not pin a login request.
const SSO_TIMEOUT: Duration = Duration::from_secs(10);
/// Discovery document cache lifetime (the IdP's endpoint layout is stable).
const DISCOVERY_CACHE_TTL: Duration = Duration::from_secs(3600);
/// JWKS cache lifetime; a `kid` miss forces one refetch regardless (key
/// rotation is exactly the case the cache must not hide).
const JWKS_CACHE_TTL: Duration = Duration::from_secs(3600);

/// Enterprise SSO configuration (`PERSONA_SSO_*`). Issuer, client id and
/// redirect URI are all-or-nothing: a partial set is a startup error, an
/// empty set disables the SSO surface (fail-closed, no fake endpoints).
#[derive(Debug, Clone)]
pub struct SsoConfig {
    /// IdP issuer URL (`PERSONA_SSO_ISSUER`, e.g. `https://id.corp.example`).
    /// Trailing slashes are stripped so `{issuer}/.well-known/...` is stable.
    pub issuer: String,
    /// OAuth client id (`PERSONA_SSO_CLIENT_ID`).
    pub client_id: String,
    /// OAuth client secret (`PERSONA_SSO_CLIENT_SECRET`, optional). When set,
    /// the token request authenticates with `client_secret_basic`. Never
    /// logged, never sent anywhere but the token endpoint's Authorization
    /// header.
    pub client_secret: Option<String>,
    /// The registered redirect URI (`PERSONA_SSO_REDIRECT_URI`) — the IdP
    /// sends the user's browser back here with the authorization code.
    pub redirect_uri: String,
}

impl SsoConfig {
    /// Reads `PERSONA_SSO_ISSUER` / `PERSONA_SSO_CLIENT_ID` /
    /// `PERSONA_SSO_CLIENT_SECRET` / `PERSONA_SSO_REDIRECT_URI` from the
    /// process environment. `Ok(None)` = SSO disabled (fail-closed).
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Config parsing from an arbitrary lookup function (testable without
    /// mutating process env).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let issuer = get("PERSONA_SSO_ISSUER").filter(|v| !v.trim().is_empty());
        let client_id = get("PERSONA_SSO_CLIENT_ID").filter(|v| !v.trim().is_empty());
        let client_secret = get("PERSONA_SSO_CLIENT_SECRET").filter(|v| !v.trim().is_empty());
        let redirect_uri = get("PERSONA_SSO_REDIRECT_URI").filter(|v| !v.trim().is_empty());
        let required_set =
            issuer.is_some() as u8 + client_id.is_some() as u8 + redirect_uri.is_some() as u8;
        match required_set {
            0 => return Ok(None),
            3 => {}
            _ => {
                return Err(
                    "PERSONA_SSO_ISSUER, PERSONA_SSO_CLIENT_ID and PERSONA_SSO_REDIRECT_URI must be set together"
                        .into(),
                )
            }
        }
        let issuer = issuer.unwrap().trim().trim_end_matches('/').to_string();
        check_url(&issuer, "PERSONA_SSO_ISSUER")?;
        let redirect_uri = redirect_uri.unwrap().trim().to_string();
        check_url(&redirect_uri, "PERSONA_SSO_REDIRECT_URI")?;
        Ok(Some(Self {
            issuer,
            client_id: client_id.unwrap().trim().to_string(),
            client_secret,
            redirect_uri,
        }))
    }

    /// Non-secret config summary for startup logging (never the secret).
    pub fn logged_config(&self) -> String {
        format!(
            "issuer={} client_id={} redirect_uri={} client_secret={}",
            self.issuer,
            self.client_id,
            self.redirect_uri,
            if self.client_secret.is_some() {
                "set"
            } else {
                "unset"
            }
        )
    }
}

/// Host is a loopback address (plain http is tolerated only there — the same
/// rule the OIDC provider applies to redirect URIs; the test mock lives here).
fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

fn check_url(raw: &str, name: &str) -> Result<(), String> {
    let url = url::Url::parse(raw).map_err(|_| format!("{name} is not a valid URL"))?;
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => url.host_str().map(is_loopback_host).unwrap_or(false),
        _ => false,
    };
    if !scheme_ok {
        return Err(format!(
            "{name} must be https (http only for loopback hosts)"
        ));
    }
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{name} must not carry a fragment or userinfo"));
    }
    Ok(())
}

/// The two failure classes a login must tell apart: an upstream that cannot
/// produce a trustworthy answer (503, never a fallback) versus an answer that
/// was produced and failed verification (401, uniform to the caller; the
/// reason is logged, never returned).
#[derive(Debug)]
pub enum SsoFailure {
    /// IdP unreachable, timed out, non-2xx on discovery/JWKS, or an
    /// unparseable/contradictory document. The login is refused with 503.
    Unavailable(String),
    /// The IdP answered but the exchange or the id_token failed verification
    /// (bad signature, wrong iss/aud/exp/nonce, refused code exchange).
    /// The login is refused with a uniform 401; the reason is logged only.
    Refused(String),
}

/// The discovered endpoint layout (`{issuer}/.well-known/openid-configuration`).
#[derive(Debug, Clone)]
pub struct DiscoveryDoc {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: Option<String>,
    pub jwks_uri: String,
}

/// One JWK from the IdP's key set (only the fields the verifier needs).
#[derive(Debug, Clone)]
pub struct Jwk {
    pub kid: Option<String>,
    pub kty: String,
    pub alg: Option<String>,
    /// OKP curve (`crv`) + public key (`x`).
    pub crv: Option<String>,
    pub x: Option<String>,
    /// RSA modulus (`n`) + exponent (`e`).
    pub n: Option<String>,
    pub e: Option<String>,
}

/// The token endpoint's answer (`application/json`): the id_token is the
/// identity assertion; the access token only authorizes the userinfo read.
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub id_token: String,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
}

/// The enterprise IdP client: configuration, an HTTP client with TLS
/// verification on, and short-lived caches for the discovery document and the
/// JWKS (both keyed misses and TTL expiry refetch — never a stale key accept).
pub struct SsoClient {
    config: SsoConfig,
    http: reqwest::Client,
    discovery: Mutex<Option<(Instant, Arc<DiscoveryDoc>)>>,
    jwks: Mutex<Option<(Instant, Arc<Vec<Jwk>>)>>,
}

impl SsoClient {
    pub fn new(config: SsoConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::new(),
            discovery: Mutex::new(None),
            jwks: Mutex::new(None),
        }
    }

    pub fn config(&self) -> &SsoConfig {
        &self.config
    }

    /// Fetch (or return the cached) discovery document. The document's own
    /// `issuer` must equal the configured issuer — a contradiction is a
    /// configuration/protocol break and fails closed.
    pub async fn discovery(&self) -> Result<Arc<DiscoveryDoc>, SsoFailure> {
        {
            let cache = self.discovery.lock().await;
            if let Some((at, doc)) = cache.as_ref() {
                if at.elapsed() < DISCOVERY_CACHE_TTL {
                    return Ok(Arc::clone(doc));
                }
            }
        }
        let url = format!("{}/.well-known/openid-configuration", self.config.issuer);
        let body: serde_json::Value = self
            .http
            .get(&url)
            .timeout(SSO_TIMEOUT)
            .send()
            .await
            .map_err(|e| SsoFailure::Unavailable(format!("idp discovery unreachable: {e}")))?
            .error_for_status()
            .map_err(|e| SsoFailure::Unavailable(format!("idp discovery answered: {e}")))?
            .json()
            .await
            .map_err(|e| SsoFailure::Unavailable(format!("idp discovery unreadable: {e}")))?;
        let doc = parse_discovery(&body, &self.config.issuer)?;
        let doc = Arc::new(doc);
        *self.discovery.lock().await = Some((Instant::now(), Arc::clone(&doc)));
        Ok(doc)
    }

    /// Fetch (or return the cached) JWKS. A cache hit whose key set does not
    /// contain `kid` forces exactly one refetch — key rotation must not be
    /// hidden by the cache, and a still-missing kid afterwards fails closed.
    pub async fn jwks(
        &self,
        jwks_uri: &str,
        kid: Option<&str>,
    ) -> Result<Arc<Vec<Jwk>>, SsoFailure> {
        let cached = {
            let cache = self.jwks.lock().await;
            cache
                .as_ref()
                .and_then(|(at, keys)| (at.elapsed() < JWKS_CACHE_TTL).then(|| Arc::clone(keys)))
        };
        if let Some(keys) = cached {
            let kid_known = match kid {
                Some(kid) => keys.iter().any(|k| k.kid.as_deref() == Some(kid)),
                None => true,
            };
            if kid_known {
                return Ok(keys);
            }
            tracing::info!("sso jwks cache miss on kid; refetching once");
        }
        let body: serde_json::Value = self
            .http
            .get(jwks_uri)
            .timeout(SSO_TIMEOUT)
            .send()
            .await
            .map_err(|e| SsoFailure::Unavailable(format!("idp jwks unreachable: {e}")))?
            .error_for_status()
            .map_err(|e| SsoFailure::Unavailable(format!("idp jwks answered: {e}")))?
            .json()
            .await
            .map_err(|e| SsoFailure::Unavailable(format!("idp jwks unreadable: {e}")))?;
        let keys = Arc::new(parse_jwks(&body)?);
        *self.jwks.lock().await = Some((Instant::now(), Arc::clone(&keys)));
        Ok(keys)
    }

    /// Exchange the authorization code at the token endpoint (PKCE: the
    /// `code_verifier` travels; with a configured secret the client
    /// authenticates `client_secret_basic`, otherwise the public client sends
    /// its `client_id` in the form). A transport failure is [`SsoFailure::Unavailable`]
    /// (503); an HTTP error answer is [`SsoFailure::Refused`] (401) — the IdP
    /// actively refused this exchange. The code, verifier and secret are
    /// never logged.
    pub async fn exchange_code(
        &self,
        token_endpoint: &str,
        code: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse, SsoFailure> {
        let mut form = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", self.config.redirect_uri.clone()),
            ("code_verifier", code_verifier.to_string()),
        ];
        let mut request = self.http.post(token_endpoint);
        match &self.config.client_secret {
            Some(secret) => {
                request = request.basic_auth(&self.config.client_id, Some(secret));
            }
            None => {
                form.push(("client_id", self.config.client_id.clone()));
            }
        }
        let response = request
            .form(&form)
            .timeout(SSO_TIMEOUT)
            .send()
            .await
            .map_err(|e| SsoFailure::Unavailable(format!("idp token endpoint unreachable: {e}")))?;
        if !response.status().is_success() {
            return Err(SsoFailure::Refused(format!(
                "idp refused the code exchange: HTTP {}",
                response.status()
            )));
        }
        let body: TokenResponse = response
            .json()
            .await
            .map_err(|e| SsoFailure::Refused(format!("idp token response unreadable: {e}")))?;
        if body
            .token_type
            .as_deref()
            .is_some_and(|t| !t.eq_ignore_ascii_case("bearer"))
        {
            return Err(SsoFailure::Refused(
                "idp token response carries a non-bearer token_type".into(),
            ));
        }
        Ok(body)
    }

    /// Read the userinfo endpoint with the access token. Only consulted when
    /// the id_token lacks claims the flow needs (email/groups); a failure
    /// here is an upstream failure (503), not a verification failure.
    pub async fn userinfo(
        &self,
        userinfo_endpoint: &str,
        access_token: &str,
    ) -> Result<serde_json::Value, SsoFailure> {
        let body: serde_json::Value = self
            .http
            .get(userinfo_endpoint)
            .bearer_auth(access_token)
            .timeout(SSO_TIMEOUT)
            .send()
            .await
            .map_err(|e| SsoFailure::Unavailable(format!("idp userinfo unreachable: {e}")))?
            .error_for_status()
            .map_err(|e| SsoFailure::Unavailable(format!("idp userinfo answered: {e}")))?
            .json()
            .await
            .map_err(|e| SsoFailure::Unavailable(format!("idp userinfo unreadable: {e}")))?;
        Ok(body)
    }
}

/// Parse + cross-check the discovery document (issuer must match exactly).
fn parse_discovery(
    body: &serde_json::Value,
    expected_issuer: &str,
) -> Result<DiscoveryDoc, SsoFailure> {
    let issuer = body
        .get("issuer")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SsoFailure::Unavailable("idp discovery has no issuer".into()))?;
    if issuer.trim_end_matches('/') != expected_issuer {
        return Err(SsoFailure::Unavailable(format!(
            "idp discovery issuer {issuer:?} does not match the configured issuer"
        )));
    }
    let endpoint = |field: &str| {
        body.get(field)
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| SsoFailure::Unavailable(format!("idp discovery has no {field}")))
    };
    Ok(DiscoveryDoc {
        authorization_endpoint: endpoint("authorization_endpoint")?,
        token_endpoint: endpoint("token_endpoint")?,
        userinfo_endpoint: body
            .get("userinfo_endpoint")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        jwks_uri: endpoint("jwks_uri")?,
    })
}

/// Parse the JWKS key list. A document with no usable keys fails closed.
fn parse_jwks(body: &serde_json::Value) -> Result<Vec<Jwk>, SsoFailure> {
    let keys = body
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or_else(|| SsoFailure::Unavailable("idp jwks has no keys array".into()))?;
    let mut out = Vec::new();
    for key in keys {
        let get = |field: &str| key.get(field).and_then(|v| v.as_str()).map(str::to_string);
        let Some(kty) = get("kty") else {
            continue;
        };
        // An explicitly non-signature key (`use: "enc"`) is never a token
        // verification key; a key without `use` is kept (the kty + alg checks
        // and the signature itself still gate it).
        if key
            .get("use")
            .and_then(|v| v.as_str())
            .is_some_and(|usage| usage != "sig")
        {
            continue;
        }
        out.push(Jwk {
            kid: get("kid"),
            kty,
            alg: get("alg"),
            crv: get("crv"),
            x: get("x"),
            n: get("n"),
            e: get("e"),
        });
    }
    if out.is_empty() {
        return Err(SsoFailure::Unavailable(
            "idp jwks carries no usable keys".into(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Loopback mock IdP (mirrors `duo::test_support::spawn_mock_duo`): serves
    //! discovery, a JWKS with a test Ed25519 or RSA key, a token endpoint that
    //! validates the code + PKCE verifier, userinfo, and a test-only
    //! `/authorize` that mints a code for a state the login endpoint issued.

    use axum::extract::{Form, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
    use base64::Engine as _;
    use persona_core::auth::oidc as proto;
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex as StdMutex};

    pub(crate) const MOCK_CLIENT_ID: &str = "persona-mock-client";
    pub(crate) const MOCK_CLIENT_SECRET: &str = "mock-secret-0123456789abcdef";
    pub(crate) const MOCK_REDIRECT_URI: &str =
        "https://persona.example.com/api/v1/auth/sso/callback";
    /// The good Ed25519 signing seed (JWKS serves its public half).
    pub(crate) const ED_SEED: [u8; 32] = [11u8; 32];
    /// The "attacker" seed: tokens signed with it must fail verification.
    const WRONG_ED_SEED: [u8; 32] = [22u8; 32];

    /// Throwaway RSA-2048 test keypair (base64url components) for the RS256
    /// mock mode — generated for these tests, worthless outside them.
    pub(crate) const RSA_N: &str = "ALzC0piiIPonFMEBi2IXF5s0q5OfwlTuf-7XyYRxNef1s-IXN-h8qzQAmee2190Iz4eYyei7sBvnaX5dYofIFwW9A-pct7LemgCnuz2aoClKirrcu3MaVPHeDUniGX-AOwqKBYKPokXVEDQ1BzrzcyfgAAEDkuy1kLXtRaaKVH1lsgUu5ht8SuD0a9n1dYL5UMpVZZD7dt5dUVWJkmt-_Vpj-jIGCgndjTb1arvSNR_mpVQM9OvNewq2vnIFA7bMEQvQZxL0jtHwASSgnnzdPz8qetX3Yi8pZTHZ-2wEHVRybK_UmVmrP3_4Ucq5yLUywKb7rgoHLdRxigKv6gGNmSM";
    pub(crate) const RSA_E: &str = "AQAB";
    const RSA_D: &str = "AaD2uz1u5mmu6qluP_buC7dNIbV3sk7qiK-Q_BUT_3_lwPYtU9K7kXPN4Ct6OlyImeVuHJV-BAefp-j7YCuQU0rZvUx2g1MbZhUMbxAmAKU1hD5CWdBo2jttxuzuBmUfXUxqlsFRh6O6g5DPkqkmHbp3lYqn2mYIrSEygCjiaMCTmNCvFbNWb2aXb3kimdtGUtlXln4b-g9gn87G0eZJGH-3ZyegMKqCAtV67l2GgOkfpacX9lTQyz3NX-eSC78jlTMM-9Ahz8dReWg0gh5Kc75l5VylYcfIER84Flkb4Zd22vj1rdGSXY-9aLXhtN5cnsvknzBoKWwGbtfA_k-1lQ";
    const RSA_P: &str = "AOAHgOQk0lXs58UQ19o9ZYNE02U74Xkic0ICnFN-fJn3rwxc856KCMDS5FUpHou2vC1EZ_CLboLNDgwuSxZv0VXMgMl9wxx85_ZVrUyJukN51ZBCdD39pgqirxVr1aekR6IRGzR-AftSp-V19T8dHdKryaHcIZdArinhRksz0FW3";
    const RSA_Q: &str = "ANey24yKgScYQMkpSCBeTjt4h-o5n8bhjdpGS804G_e9yKpwVX0_r17o7-rc9rhg9bQlCeqbUna-aFxiiNTqF8f-97WjLKMJmT5QVy2WbL28WHmCvlWSFwCELGNeBvinLuPF91hIa9eyIgj8lixzm9aYgGaucx-Ybo9_QzcbSPf1";

    /// Which key signs the next id_token.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Signing {
        /// The good Ed25519 key (JWKS serves it).
        EdDsa,
        /// The wrong Ed25519 key (JWKS serves the good one — the signature must fail).
        WrongKey,
        /// The RSA-2048 test key (JWKS serves the RSA JWK).
        Rs256,
    }

    /// Programmable mock behavior (mutated between login and callback).
    #[derive(Debug, Clone)]
    pub(crate) struct Behavior {
        pub signing: Signing,
        /// `None` = the real issuer; `Some` = sign a wrong iss.
        pub iss: Option<String>,
        /// `None` = the client id; `Some` = sign a wrong aud.
        pub aud: Option<String>,
        /// id_token lifetime offset from now (negative = already expired).
        pub exp_offset_secs: i64,
        /// `Some` = sign this nonce instead of the real one.
        pub nonce_override: Option<String>,
        /// `Some` = put this alg in the JWS header (e.g. "ES256"; the
        /// signature is garbage — verification must refuse at the alg check).
        pub alg_header: Option<String>,
        /// `Some` = put this kid in the JWS header (e.g. an unknown kid).
        pub kid_override: Option<String>,
        /// The email the id_token/userinfo carries (`None` = omit from the
        /// id_token; userinfo still serves it unless `userinfo_email` is None too).
        pub email: Option<String>,
        /// `Some(false)` = an explicit email_verified:false (must refuse).
        pub email_verified: Option<bool>,
        pub groups: Vec<String>,
        /// `None` = userinfo answers the same groups as the id_token.
        pub userinfo_groups: Option<Vec<String>>,
        pub name: Option<String>,
        /// `Some` = the token endpoint answers this RFC 6749 error instead.
        pub token_error: Option<String>,
    }

    impl Default for Behavior {
        fn default() -> Self {
            Self {
                signing: Signing::EdDsa,
                iss: None,
                aud: None,
                exp_offset_secs: 600,
                nonce_override: None,
                alg_header: None,
                kid_override: None,
                email: Some("sso-alice@example.com".into()),
                email_verified: Some(true),
                groups: Vec::new(),
                userinfo_groups: None,
                name: Some("SSO Alice".into()),
                token_error: None,
            }
        }
    }

    /// One authorization code the mock minted at `/authorize`, awaiting exchange.
    #[derive(Debug, Clone)]
    struct PendingCode {
        nonce: String,
        code_challenge: String,
        redirect_uri: String,
    }

    /// The captured token-endpoint requests (tests assert the secret only
    /// travels in the Authorization header, never in the form or a URL).
    #[derive(Debug, Clone, Default)]
    pub(crate) struct CapturedTokenRequest {
        pub has_basic_auth: bool,
        pub form_keys: Vec<String>,
    }

    struct MockState {
        issuer: String,
        behavior: StdMutex<Behavior>,
        codes: StdMutex<HashMap<String, PendingCode>>,
        access_tokens: StdMutex<Vec<String>>,
        token_requests: StdMutex<Vec<CapturedTokenRequest>>,
    }

    pub(crate) struct MockIdp {
        /// The IdP issuer (= `http://{addr}`) the client is configured with.
        pub issuer: String,
        state: Arc<MockState>,
    }

    impl MockIdp {
        pub(crate) fn set_behavior(&self, f: impl FnOnce(&mut Behavior)) {
            let mut behavior = self.state.behavior.lock().unwrap();
            f(&mut behavior);
        }

        pub(crate) fn token_requests(&self) -> Vec<CapturedTokenRequest> {
            self.state.token_requests.lock().unwrap().clone()
        }
    }

    /// The SHA-256 digest of a pending-state string — for tests that need to
    /// insert a synthetic `sso_pending` row (e.g. an expired state).
    pub(crate) fn hash_for_test(s: &str) -> String {
        proto::hash_secret(s)
    }

    /// Spawns the loopback mock IdP on an ephemeral port.
    pub(crate) async fn spawn_mock_idp() -> MockIdp {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let state = Arc::new(MockState {
            issuer: issuer.clone(),
            behavior: StdMutex::new(Behavior::default()),
            codes: StdMutex::new(HashMap::new()),
            access_tokens: StdMutex::new(Vec::new()),
            token_requests: StdMutex::new(Vec::new()),
        });
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .route("/userinfo", get(userinfo))
            .route("/authorize", post(authorize))
            .with_state(Arc::clone(&state));
        tokio::spawn(async move {
            axum::serve(listener, router).await.ok();
        });
        MockIdp { issuer, state }
    }

    async fn discovery(State(state): State<Arc<MockState>>) -> Json<Value> {
        let issuer = &state.issuer;
        Json(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "userinfo_endpoint": format!("{issuer}/userinfo"),
            "jwks_uri": format!("{issuer}/jwks"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["EdDSA", "RS256"],
        }))
    }

    async fn jwks(State(state): State<Arc<MockState>>) -> Json<Value> {
        let behavior = state.behavior.lock().unwrap().clone();
        let key = match behavior.signing {
            Signing::Rs256 => json!({
                "kty": "RSA",
                "kid": "mock-rsa-1",
                "use": "sig",
                "alg": "RS256",
                "n": RSA_N,
                "e": RSA_E,
            }),
            _ => proto::jwk_from_seed(&ED_SEED, &proto::kid_from_seed(&ED_SEED)),
        };
        Json(json!({ "keys": [key] }))
    }

    /// The test-only consent leg: mint an authorization code bound to the
    /// state/nonce/PKCE challenge the login redirect carried.
    async fn authorize(
        State(state): State<Arc<MockState>>,
        Json(req): Json<Value>,
    ) -> Result<Json<Value>, StatusCode> {
        let nonce = req["nonce"].as_str().ok_or(StatusCode::BAD_REQUEST)?;
        let challenge = req["code_challenge"]
            .as_str()
            .ok_or(StatusCode::BAD_REQUEST)?;
        let redirect_uri = req["redirect_uri"]
            .as_str()
            .ok_or(StatusCode::BAD_REQUEST)?;
        if req["client_id"].as_str() != Some(MOCK_CLIENT_ID) || redirect_uri != MOCK_REDIRECT_URI {
            return Err(StatusCode::BAD_REQUEST);
        }
        let code = proto::generate_secret();
        state.codes.lock().unwrap().insert(
            code.clone(),
            PendingCode {
                nonce: nonce.to_string(),
                code_challenge: challenge.to_string(),
                redirect_uri: redirect_uri.to_string(),
            },
        );
        Ok(Json(json!({ "code": code })))
    }

    fn sign_rs256(payload_json: &str, kid: &str) -> String {
        use rsa::signature::{SignatureEncoding, Signer};
        fn decode(raw: &str) -> rsa::BoxedUint {
            rsa::BoxedUint::from_be_slice_vartime(&B64URL.decode(raw).unwrap())
        }
        let private = rsa::PrivateKey::from_components(
            decode(RSA_N),
            decode(RSA_E),
            decode(RSA_D),
            vec![decode(RSA_P), decode(RSA_Q)],
        )
        .expect("valid RSA test keypair");
        let header = B64URL.encode(
            serde_json::to_vec(&json!({ "alg": "RS256", "kid": kid })).expect("header serializes"),
        );
        let payload = B64URL.encode(payload_json.as_bytes());
        let signing_input = format!("{header}.{payload}");
        let signer = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(private);
        let signature = signer.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            B64URL.encode(signature.to_bytes().as_ref())
        )
    }

    async fn token(
        State(state): State<Arc<MockState>>,
        headers: HeaderMap,
        Form(params): Form<HashMap<String, String>>,
    ) -> (StatusCode, Json<Value>) {
        let authorization = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        state
            .token_requests
            .lock()
            .unwrap()
            .push(CapturedTokenRequest {
                has_basic_auth: authorization.starts_with("Basic "),
                form_keys: params.keys().cloned().collect(),
            });
        let behavior = state.behavior.lock().unwrap().clone();
        let refuse = |error: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": error })));
        if let Some(error) = &behavior.token_error {
            return refuse(error);
        }
        if params.get("grant_type").map(String::as_str) != Some("authorization_code") {
            return refuse("unsupported_grant_type");
        }
        // Client authentication: a Basic header must carry the mock secret;
        // a public client identifies itself by client_id in the form.
        if authorization.starts_with("Basic ") {
            let expected = format!(
                "Basic {}",
                B64.encode(format!("{MOCK_CLIENT_ID}:{MOCK_CLIENT_SECRET}"))
            );
            if authorization != expected {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": "invalid_client" })),
                );
            }
        } else if params.get("client_id").map(String::as_str) != Some(MOCK_CLIENT_ID) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid_client" })),
            );
        }
        let Some(code) = params.get("code").cloned() else {
            return refuse("invalid_request");
        };
        let Some(pending) = state.codes.lock().unwrap().remove(&code) else {
            return refuse("invalid_grant");
        };
        if params.get("redirect_uri").map(String::as_str) != Some(pending.redirect_uri.as_str()) {
            return refuse("invalid_grant");
        }
        let verifier = params.get("code_verifier").cloned().unwrap_or_default();
        if !proto::pkce_verifier_matches(&verifier, &pending.code_challenge) {
            return refuse("invalid_grant");
        }

        let now = chrono::Utc::now().timestamp();
        let mut claims = json!({
            "iss": behavior.iss.clone().unwrap_or_else(|| state.issuer.clone()),
            "sub": "idp-user-42",
            "aud": behavior.aud.clone().unwrap_or_else(|| MOCK_CLIENT_ID.to_string()),
            "exp": now + behavior.exp_offset_secs,
            "iat": now,
            "nonce": behavior.nonce_override.clone().unwrap_or(pending.nonce.clone()),
        });
        let object = claims.as_object_mut().expect("claims object");
        if let Some(email) = &behavior.email {
            object.insert("email".into(), json!(email));
        }
        if let Some(verified) = behavior.email_verified {
            object.insert("email_verified".into(), json!(verified));
        }
        if !behavior.groups.is_empty() {
            object.insert("groups".into(), json!(behavior.groups));
        }
        if let Some(name) = &behavior.name {
            object.insert("name".into(), json!(name));
        }
        let payload_json = claims.to_string();

        let id_token = if let Some(alg) = &behavior.alg_header {
            // A deliberately wrong alg header with a garbage signature — the
            // RP must refuse at the alg check, before any signature math.
            let header = B64URL.encode(
                serde_json::to_vec(&json!({ "alg": alg, "kid": "mock-1" })).expect("header"),
            );
            let payload = B64URL.encode(payload_json.as_bytes());
            format!("{header}.{payload}.Z2FyYmFnZS1zaWduYXR1cmU")
        } else {
            match behavior.signing {
                Signing::EdDsa => proto::sign_eddsa_seed(
                    &ED_SEED,
                    behavior
                        .kid_override
                        .as_deref()
                        .unwrap_or(&proto::kid_from_seed(&ED_SEED)),
                    &payload_json,
                ),
                Signing::WrongKey => proto::sign_eddsa_seed(
                    &WRONG_ED_SEED,
                    &proto::kid_from_seed(&WRONG_ED_SEED),
                    &payload_json,
                ),
                Signing::Rs256 => sign_rs256(&payload_json, "mock-rsa-1"),
            }
        };

        let access_token = proto::generate_secret();
        state
            .access_tokens
            .lock()
            .unwrap()
            .push(access_token.clone());
        (
            StatusCode::OK,
            Json(json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": 600,
                "id_token": id_token,
            })),
        )
    }

    async fn userinfo(
        State(state): State<Arc<MockState>>,
        headers: HeaderMap,
    ) -> Result<Json<Value>, StatusCode> {
        let bearer = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if !state
            .access_tokens
            .lock()
            .unwrap()
            .iter()
            .any(|t| t == bearer)
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let behavior = state.behavior.lock().unwrap().clone();
        let mut body = json!({ "sub": "idp-user-42" });
        let object = body.as_object_mut().expect("userinfo object");
        if let Some(email) = &behavior.email {
            object.insert("email".into(), json!(email));
        }
        let groups = behavior
            .userinfo_groups
            .clone()
            .unwrap_or_else(|| behavior.groups.clone());
        if behavior.userinfo_groups.is_some() || !behavior.groups.is_empty() {
            object.insert("groups".into(), json!(groups));
        }
        if let Some(name) = &behavior.name {
            object.insert("name".into(), json!(name));
        }
        Ok(Json(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_is_all_or_nothing_and_redacts_the_secret() {
        assert!(SsoConfig::from_lookup(|_| None).unwrap().is_none());
        let partial = SsoConfig::from_lookup(|key| {
            (key == "PERSONA_SSO_ISSUER").then(|| "https://id.corp.example".to_string())
        });
        assert!(partial.is_err());
        let config = SsoConfig::from_lookup(|key| {
            Some(
                match key {
                    "PERSONA_SSO_ISSUER" => "https://id.corp.example/",
                    "PERSONA_SSO_CLIENT_ID" => "persona",
                    "PERSONA_SSO_CLIENT_SECRET" => "s3cret",
                    "PERSONA_SSO_REDIRECT_URI" => "https://persona.example.com/cb",
                    _ => return None,
                }
                .to_string(),
            )
        })
        .unwrap()
        .unwrap();
        assert_eq!(config.issuer, "https://id.corp.example");
        assert_eq!(config.client_secret.as_deref(), Some("s3cret"));
        let logged = config.logged_config();
        assert!(logged.contains("client_secret=set"));
        assert!(!logged.contains("s3cret"));
    }

    #[test]
    fn config_refuses_non_https_except_loopback() {
        let with_issuer = |issuer: &str| {
            SsoConfig::from_lookup(|key| {
                Some(
                    match key {
                        "PERSONA_SSO_ISSUER" => issuer,
                        "PERSONA_SSO_CLIENT_ID" => "persona",
                        "PERSONA_SSO_REDIRECT_URI" => "https://persona.example.com/cb",
                        _ => return None,
                    }
                    .to_string(),
                )
            })
        };
        assert!(with_issuer("http://id.corp.example").is_err());
        assert!(with_issuer("http://127.0.0.1:9000").unwrap().is_some());
        assert!(with_issuer("ftp://id.corp.example").is_err());
        assert!(with_issuer("https://user:pw@id.corp.example").is_err());
    }
}
