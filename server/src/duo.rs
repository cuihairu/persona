//! MT-RT-001e (DR-10): Duo Security second factor — the Duo Auth API v2
//! client behind `POST .../2fa/duo/enroll` and `.../2fa/duo/challenge`.
//!
//! ## What this surface is
//!
//! Enrollment maps the account to a Duo `username` (default: the account
//! email); the stored row is just that mapping. At login the server signs an
//! Auth API v2 request (HMAC-SHA512 over the canonical string, Basic-auth
//! header) and Duo's verdict decides the session:
//!
//! - `factor=passcode` — the user types a code from the Duo app; `POST
//!   /auth/v2/auth` answers `allow`/`deny` synchronously. This is the
//!   primary, fully synchronous flow.
//! - `factor=push` — Duo push is inherently asynchronous: the API wants the
//!   client to poll `/auth/v2/auth_status` until the user answers. This
//!   module implements exactly one bounded status poll (`async=1` → one
//!   short wait → one `auth_status` call). A production client that wants a
//!   smooth push UX must keep polling client-side (or over SSE) — the honest
//!   boundary of this ticket; a still-outstanding push is a refusal, never a
//!   silent pass.
//!
//! ## Signing
//!
//! Every request carries `Date` (RFC 2822) and `Authorization: Basic
//! base64(ikey:hex(HMAC-SHA512(skey, canon)))` where `canon` is
//! `date\nMETHOD\nhost\npath\nparams` with `params` the RFC 3986-encoded,
//! alphabetically sorted parameter string. The secret key is never logged,
//! never stored, and never sent — only its HMAC travels.
//!
//! ## Fail closed
//!
//! `allow` issues the session; `deny` is a uniform 401; anything else — a
//! transport error, a timeout, `stat != OK`, or a push still waiting after
//! the bounded poll — is a refusal with a clear reason, never a fallback.
//!
//! Zero-knowledge boundary: nothing vault-related crosses this surface.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use std::time::Duration;

/// Upstream call timeout: a slow Duo must not pin a login request.
const DUO_TIMEOUT: Duration = Duration::from_secs(10);
/// The grace period between starting an async push and the single bounded
/// status poll. Production push UX needs real client-side polling; this is
/// only the honest one-shot check the ticket delivers.
const DUO_PUSH_GRACE: Duration = Duration::from_millis(500);

/// Duo Auth API v2 configuration (`PERSONA_DUO_*`). All three are required
/// together; partial configuration is a startup error.
#[derive(Debug, Clone)]
pub struct DuoConfig {
    /// Integration key (`PERSONA_DUO_IKEY`). Travels inside the Basic header.
    pub ikey: String,
    /// Secret key (`PERSONA_DUO_SKEY`). Never logged, never sent — only its
    /// HMAC-SHA512 output travels in the Authorization header.
    pub skey: String,
    /// API hostname as signed (`PERSONA_DUO_HOST`, e.g.
    /// `api-xxxxxxxx.duosecurity.com`; tests use `127.0.0.1:port`).
    pub host: String,
    /// Request base URL: `https://{host}` from env; tests point it at the
    /// loopback mock over plain HTTP.
    pub base_url: String,
}

impl DuoConfig {
    /// Reads `PERSONA_DUO_IKEY` / `PERSONA_DUO_SKEY` / `PERSONA_DUO_HOST`
    /// from the process environment. `Ok(None)` = Duo disabled (fail-closed).
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Config parsing from an arbitrary lookup function (testable without
    /// mutating process env).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let ikey = get("PERSONA_DUO_IKEY").filter(|v| !v.trim().is_empty());
        let skey = get("PERSONA_DUO_SKEY").filter(|v| !v.trim().is_empty());
        let host = get("PERSONA_DUO_HOST").filter(|v| !v.trim().is_empty());
        let set_count = ikey.is_some() as u8 + skey.is_some() as u8 + host.is_some() as u8;
        match set_count {
            0 => return Ok(None),
            3 => {}
            _ => {
                return Err(
                    "PERSONA_DUO_IKEY, PERSONA_DUO_SKEY and PERSONA_DUO_HOST must be set together"
                        .into(),
                )
            }
        }
        let host = host.unwrap().trim().to_string();
        Ok(Some(Self {
            ikey: ikey.unwrap(),
            skey: skey.unwrap(),
            base_url: format!("https://{host}"),
            host,
        }))
    }

    /// Non-secret config summary for startup logging (never the secret key).
    pub fn logged_config(&self) -> String {
        format!("host={} ikey=set", self.host)
    }
}

/// The verdict of one Duo authentication round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuoVerdict {
    /// Duo approved the login (`result == "allow"`).
    Allow,
    /// Duo refused the login (`result == "deny"`).
    Deny,
    /// A push was still outstanding after the single bounded status poll.
    /// This is a refusal — production push UX needs real client-side polling.
    Waiting,
}

/// The Duo Auth API v2 client.
pub struct DuoClient {
    config: DuoConfig,
    client: reqwest::Client,
}

/// RFC 2822 date for the `Date` header and the signature canon (Duo's own
/// examples use `-0000`).
fn duo_date(now: chrono::DateTime<chrono::Utc>) -> String {
    now.format("%a, %d %b %Y %H:%M:%S -0000").to_string()
}

/// RFC 3986 percent-encoding (Duo's canonical parameter encoding): the
/// unreserved set passes through, everything else becomes `%XX` uppercase.
fn duo_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// The canonical parameter string: encoded keys/values, sorted by encoded
/// key, joined with `&`.
fn canonical_params(params: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (duo_encode(k), duo_encode(v)))
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

impl DuoClient {
    pub fn new(config: DuoConfig) -> Self {
        Self {
            config,
            client: reqwest::Client::new(),
        }
    }

    /// The signed headers for one API call: `Date` plus `Authorization:
    /// Basic base64(ikey:hex(HMAC-SHA512(skey, canon)))`.
    fn signed_headers(
        &self,
        method: &str,
        path: &str,
        params: &[(String, String)],
        now: chrono::DateTime<chrono::Utc>,
    ) -> (String, String) {
        let date = duo_date(now);
        let canon = format!(
            "{date}\n{}\n{}\n{path}\n{}",
            method.to_ascii_uppercase(),
            self.config.host.to_ascii_lowercase(),
            canonical_params(params),
        );
        let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(self.config.skey.as_bytes())
            .expect("HMAC-SHA512 accepts any key length");
        mac.update(canon.as_bytes());
        let signature = hex::encode(mac.finalize().into_bytes());
        let authorization = format!(
            "Basic {}",
            B64.encode(format!("{}:{signature}", self.config.ikey))
        );
        (date, authorization)
    }

    /// One POST against the JSON API, returning the parsed body. Any
    /// non-2xx, unreadable body, or `stat != "OK"` is an `Err` — callers fail
    /// closed.
    async fn call(
        &self,
        method: &str,
        path: &str,
        params: Vec<(String, String)>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<serde_json::Value, String> {
        let (date, authorization) = self.signed_headers(method, path, &params, now);
        let url = format!("{}{}", self.config.base_url, path);
        let request = match method {
            "GET" => self.client.get(&url).query(&params),
            _ => self.client.post(&url).form(&params),
        };
        let response = request
            .header("Date", date)
            .header("Authorization", authorization)
            .timeout(DUO_TIMEOUT)
            .send()
            .await
            .map_err(|e| format!("duo api unreachable: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("duo api responded HTTP {}", response.status()));
        }
        let body: serde_json::Value = response
            .json()
            .await
            .map_err(|e| format!("duo api body unreadable: {e}"))?;
        if body.get("stat").and_then(|v| v.as_str()) != Some("OK") {
            let message = body
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(format!("duo api refused the request: {message}"));
        }
        Ok(body)
    }

    /// Maps a `/auth` (or `/auth_status`) response body to a verdict.
    fn verdict_of(body: &serde_json::Value) -> DuoVerdict {
        match body
            .get("response")
            .and_then(|r| r.get("result"))
            .and_then(|v| v.as_str())
        {
            Some("allow") => DuoVerdict::Allow,
            Some("deny") => DuoVerdict::Deny,
            _ => DuoVerdict::Waiting,
        }
    }

    /// Synchronous passcode authentication (`factor=passcode`): the user
    /// types the code from their Duo app.
    pub async fn auth_passcode(
        &self,
        username: &str,
        passcode: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<DuoVerdict, String> {
        let body = self
            .call(
                "POST",
                "/auth/v2/auth",
                vec![
                    ("username".to_string(), username.to_string()),
                    ("factor".to_string(), "passcode".to_string()),
                    ("passcode".to_string(), passcode.to_string()),
                ],
                now,
            )
            .await?;
        Ok(Self::verdict_of(&body))
    }

    /// Async push authentication with **one bounded status poll**:
    /// `POST /auth/v2/auth?async=1` starts the push, then after a short
    /// grace period a single `GET /auth/v2/auth_status` reads the outcome.
    /// A push still waiting after that one poll is [`DuoVerdict::Waiting`] —
    /// a refusal. Production push UX needs real client-side polling (or
    /// SSE); this ticket deliberately does not fake a synchronous push.
    pub async fn auth_push_bounded(
        &self,
        username: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<DuoVerdict, String> {
        let body = self
            .call(
                "POST",
                "/auth/v2/auth",
                vec![
                    ("username".to_string(), username.to_string()),
                    ("factor".to_string(), "push".to_string()),
                    ("async".to_string(), "1".to_string()),
                ],
                now,
            )
            .await?;
        let txid = body
            .get("response")
            .and_then(|r| r.get("txid"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| "duo api push response carried no txid".to_string())?
            .to_string();
        tokio::time::sleep(DUO_PUSH_GRACE).await;
        let status = self
            .call(
                "GET",
                "/auth/v2/auth_status",
                vec![("txid".to_string(), txid)],
                now,
            )
            .await?;
        Ok(Self::verdict_of(&status))
    }
}

/// Test-only helpers: a loopback mock Duo API host (axum on an ephemeral
/// port) that captures requests and answers per a programmable behavior.
/// Mirrors `mail::test_support::spawn_mock_smtp` in spirit.
#[cfg(test)]
pub(crate) mod test_support {
    use super::DuoConfig;
    use axum::extract::{Form, Query, State};
    use axum::http::HeaderMap;
    use axum::routing::{get, post};
    use axum::Json;
    use axum::Router;
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};

    /// The passcode the mock approves.
    pub(crate) const GOOD_PASSCODE: &str = "123456";
    /// The passcode the mock denies.
    pub(crate) const BAD_PASSCODE: &str = "000000";
    /// The passcode that makes the mock answer `stat=FAIL` (upstream error).
    pub(crate) const ERROR_PASSCODE: &str = "654321";

    /// One captured request: the form/query parameters plus the
    /// Authorization header, so tests can assert the secret key never
    /// travels in plaintext.
    #[derive(Debug, Clone)]
    pub(crate) struct CapturedRequest {
        pub params: HashMap<String, String>,
        pub authorization: Option<String>,
        pub date: Option<String>,
    }

    /// Captured mock-server state. The auth-status answers walk a fixed
    /// script: the first `auth_status` call reports `waiting`, every later
    /// call reports `allow` — a push the user approved "a moment later".
    pub(crate) struct DuoCapture {
        pub addr: SocketAddr,
        pub requests: Arc<StdMutex<Vec<CapturedRequest>>>,
    }

    impl DuoCapture {
        /// Config pointing the client at this mock.
        pub(crate) fn config(&self) -> DuoConfig {
            DuoConfig {
                ikey: "DIXXXXXXXXXXXXXXXXXX".to_string(),
                skey: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string(),
                host: format!("{}", self.addr),
                base_url: format!("http://{}", self.addr),
            }
        }

        /// The captured requests, in order.
        pub(crate) fn captured(&self) -> Vec<CapturedRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    type MockState = (Arc<StdMutex<Vec<CapturedRequest>>>, Arc<AtomicUsize>);

    fn record(state: &MockState, params: HashMap<String, String>, headers: &HeaderMap) {
        state.0.lock().unwrap().push(CapturedRequest {
            params,
            authorization: headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            date: headers
                .get("date")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
        });
    }

    async fn auth(
        State(state): State<MockState>,
        headers: HeaderMap,
        Form(params): Form<HashMap<String, String>>,
    ) -> Json<Value> {
        record(&state, params.clone(), &headers);
        match params.get("factor").map(String::as_str) {
            Some("passcode") => match params.get("passcode").map(String::as_str) {
                Some(GOOD_PASSCODE) => Json(json!({
                    "stat": "OK",
                    "response": {"result": "allow", "status": "allow", "status_msg": "Welcome"},
                })),
                Some(ERROR_PASSCODE) => Json(json!({
                    "stat": "FAIL",
                    "message": "mock upstream failure",
                })),
                _ => Json(json!({
                    "stat": "OK",
                    "response": {"result": "deny", "status": "deny", "status_msg": "Wrong"},
                })),
            },
            Some("push") => {
                if params.get("async").map(String::as_str) == Some("1") {
                    Json(json!({
                        "stat": "OK",
                        "response": {"txid": "tx-mock-1"},
                    }))
                } else {
                    Json(json!({
                        "stat": "FAIL",
                        "message": "mock: sync push unsupported",
                    }))
                }
            }
            _ => Json(json!({
                "stat": "FAIL",
                "message": "mock: unknown factor",
            })),
        }
    }

    async fn auth_status(
        State(state): State<MockState>,
        headers: HeaderMap,
        Query(params): Query<HashMap<String, String>>,
    ) -> Json<Value> {
        record(&state, params, &headers);
        // First poll: still waiting. Every later poll: the user approved.
        let call = state.1.fetch_add(1, Ordering::SeqCst);
        if call == 0 {
            Json(json!({
                "stat": "OK",
                "response": {"result": "", "status": "waiting", "status_msg": "Waiting for approval"},
            }))
        } else {
            Json(json!({
                "stat": "OK",
                "response": {"result": "allow", "status": "allow", "status_msg": "Welcome"},
            }))
        }
    }

    /// Spawns the loopback mock Duo host on an ephemeral port.
    pub(crate) async fn spawn_mock_duo() -> DuoCapture {
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let status_calls = Arc::new(AtomicUsize::new(0));
        let state: MockState = (Arc::clone(&requests), Arc::clone(&status_calls));
        let router = Router::new()
            .route("/auth/v2/auth", post(auth))
            .route("/auth/v2/auth_status", get(auth_status))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.ok();
        });
        DuoCapture { addr, requests }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_is_rfc3986() {
        assert_eq!(duo_encode("user@example.com"), "user%40example.com");
        assert_eq!(duo_encode("a b+c/d"), "a%20b%2Bc%2Fd");
        assert_eq!(duo_encode("AZaz09-._~"), "AZaz09-._~");
    }

    #[test]
    fn canonical_params_are_sorted_and_encoded() {
        let params = vec![
            ("username".to_string(), "u@example.com".to_string()),
            ("factor".to_string(), "passcode".to_string()),
        ];
        assert_eq!(
            canonical_params(&params),
            "factor=passcode&username=u%40example.com"
        );
    }

    #[test]
    fn config_requires_all_three_vars() {
        assert!(DuoConfig::from_lookup(|_| None).unwrap().is_none());
        let partial =
            DuoConfig::from_lookup(|key| (key == "PERSONA_DUO_IKEY").then(|| "DI...".to_string()));
        assert!(partial.is_err());
        let full = DuoConfig::from_lookup(|key| {
            Some(
                match key {
                    "PERSONA_DUO_IKEY" => "DIXXXXXXXXXXXXXXXXXX",
                    "PERSONA_DUO_SKEY" => "s3cret",
                    "PERSONA_DUO_HOST" => "api-x.duosecurity.com",
                    _ => return None,
                }
                .to_string(),
            )
        })
        .unwrap()
        .unwrap();
        assert_eq!(full.base_url, "https://api-x.duosecurity.com");
        assert_eq!(full.host, "api-x.duosecurity.com");
        // The logged summary never carries the secret key.
        assert!(!full.logged_config().contains("s3cret"));
    }

    #[test]
    fn signature_uses_hmac_sha512_over_the_canon() {
        let config = DuoConfig {
            ikey: "DIXXXXXXXXXXXXXXXXXX".to_string(),
            skey: "s3cret".to_string(),
            host: "API-X.DUOSECURITY.COM".to_string(),
            base_url: "https://api-x.duosecurity.com".to_string(),
        };
        let client = DuoClient::new(config);
        let now = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let params = vec![
            ("username".to_string(), "u@example.com".to_string()),
            ("factor".to_string(), "passcode".to_string()),
        ];
        let (date, authorization) = client.signed_headers("POST", "/auth/v2/auth", &params, now);
        assert_eq!(date, "Mon, 01 Jun 2026 12:00:00 -0000");
        // Independently recompute the expected signature.
        let canon = "Mon, 01 Jun 2026 12:00:00 -0000\nPOST\napi-x.duosecurity.com\n/auth/v2/auth\nfactor=passcode&username=u%40example.com";
        let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(b"s3cret").unwrap();
        mac.update(canon.as_bytes());
        let expected = format!(
            "Basic {}",
            B64.encode(format!(
                "DIXXXXXXXXXXXXXXXXXX:{}",
                hex::encode(mac.finalize().into_bytes())
            ))
        );
        assert_eq!(authorization, expected);
        // The secret key itself never appears in the header.
        assert!(!authorization.contains("s3cret"));
    }
}
