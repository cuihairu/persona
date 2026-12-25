//! MT-RT-001e (DR-10): YubiKey OTP second factor — the YubiCloud validation
//! client behind `POST .../2fa/yubikey/enroll` and `.../2fa/yubikey/challenge`.
//!
//! ## What this surface is
//!
//! A YubiKey OTP is 44 modhex characters: a 12-character **public ID** (the
//! key's identity — not a secret) followed by a 32-character one-time
//! password. Validation is outsourced to a YubiCloud-compatible service
//! (`POST /wsapi/2.0/verify`): the server forwards the OTP and accepts it
//! only when the validator answers `status=OK` **and** echoes back the exact
//! OTP and nonce it was sent (the echo check pins the response to this
//! request; a cached or swapped `OK` cannot be replayed across OTPs).
//!
//! Only the public ID is ever stored (`account_second_factor.factor_id`) —
//! the full OTP exists in memory for the duration of the validation request
//! and is then dropped. It never lands in a database row, a response body, or
//! a log line.
//!
//! ## Signing
//!
//! When `PERSONA_YUBIKEY_CLIENT_ID` + `PERSONA_YUBIKEY_SECRET_KEY` are both
//! configured, every validation request is signed per the YubiCloud protocol
//! (HMAC-SHA1 over the alphabetically sorted `key=value` parameter string,
//! base64'd into the `h` parameter). When neither is set the requests go out
//! unsigned — acceptable only because there is no key to misuse; the response
//! checks (status + echo) stay mandatory either way. A half-configured pair
//! (one set, one missing) is a startup configuration error.
//!
//! ## Fail closed
//!
//! A validator error, timeout, `status != OK`, or an echo mismatch is a
//! refusal — at login it burns the single-use MFA ticket and the user re-runs
//! the SRP handshake; there is never a local or offline fallback.
//!
//! Zero-knowledge boundary: nothing vault-related crosses this surface; the
//! OTP is an account-authentication assertion, not a credential.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use std::time::Duration;

/// Default validation endpoint (YubiCloud). Overridable via
/// `PERSONA_YUBIKEY_VERIFY_URL` for self-hosted validators and for tests.
pub const DEFAULT_VERIFY_URL: &str = "https://api.yubico.com/wsapi/2.0/verify";
/// Upstream call timeout: a slow validator must not pin a login request.
const VALIDATE_TIMEOUT: Duration = Duration::from_secs(10);
/// A full YubiKey OTP: 12-char public ID + 32-char OTP, all modhex.
pub const YUBIKEY_OTP_LEN: usize = 44;
/// The public ID prefix length — the only part of the OTP ever stored.
pub const YUBIKEY_PUBLIC_ID_LEN: usize = 12;
/// The modhex alphabet YubiKeys type in (USB-keyboard-friendly hex).
const MODHEX: &str = "cbdefghijklnrtuv";

/// YubiKey validation configuration (`PERSONA_YUBIKEY_*`).
///
/// `client_id`/`secret_key` are a pair: both set = signed requests, neither =
/// unsigned. The secret key is never logged, never stored, and never leaves
/// the process except inside an HMAC computation.
#[derive(Debug, Clone)]
pub struct YubikeyConfig {
    /// Validation endpoint (`PERSONA_YUBIKEY_VERIFY_URL`, default YubiCloud).
    pub verify_url: String,
    /// Yubico API client id (`PERSONA_YUBIKEY_CLIENT_ID`).
    pub client_id: Option<u64>,
    /// base64-decoded Yubico API secret key (`PERSONA_YUBIKEY_SECRET_KEY`).
    pub secret_key: Option<Vec<u8>>,
}

impl YubikeyConfig {
    /// Reads `PERSONA_YUBIKEY_*` from the process environment.
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Config parsing from an arbitrary lookup function (testable without
    /// mutating process env). Always `Ok(Some-shape)` — YubiKey has a sane
    /// keyless default (unsigned requests against YubiCloud), so there is no
    /// "unconfigured" variant; the error case is a half-set API key pair.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let verify_url = get("PERSONA_YUBIKEY_VERIFY_URL")
            .filter(|v| !v.trim().is_empty())
            .map(|v| v.trim().to_string())
            .unwrap_or_else(|| DEFAULT_VERIFY_URL.to_string());
        let client_id = get("PERSONA_YUBIKEY_CLIENT_ID")
            .filter(|v| !v.trim().is_empty())
            .map(|v| {
                v.trim()
                    .parse::<u64>()
                    .map_err(|_| format!("invalid PERSONA_YUBIKEY_CLIENT_ID: '{v}'"))
            })
            .transpose()?;
        let secret_key = get("PERSONA_YUBIKEY_SECRET_KEY")
            .filter(|v| !v.trim().is_empty())
            .map(|v| {
                B64.decode(v.trim())
                    .map_err(|_| "PERSONA_YUBIKEY_SECRET_KEY must be base64".to_string())
            })
            .transpose()?;
        // The API key is a pair: half a pair signs nothing and hides the
        // mistake, so it is a hard configuration error (same discipline as the
        // SMTP username/password pair).
        match (&client_id, &secret_key) {
            (Some(_), None) => {
                return Err(
                    "PERSONA_YUBIKEY_CLIENT_ID set but PERSONA_YUBIKEY_SECRET_KEY missing".into(),
                );
            }
            (None, Some(_)) => {
                return Err(
                    "PERSONA_YUBIKEY_SECRET_KEY set but PERSONA_YUBIKEY_CLIENT_ID missing".into(),
                );
            }
            _ => {}
        }
        Ok(Self {
            verify_url,
            client_id,
            secret_key,
        })
    }

    /// Non-secret config summary for startup logging (never the secret key).
    pub fn logged_config(&self) -> String {
        format!(
            "verify_url={} signed={}",
            self.verify_url,
            self.client_id.is_some()
        )
    }
}

/// The outcome of one validation round. Kept minimal on purpose: the caller
/// needs to know whether the validator vouched for *this* OTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YubikeyVerdict {
    /// `status=OK` with matching OTP and nonce echoes.
    Ok,
    /// The validator answered, but not `OK` (bad/replayed OTP, etc.).
    Rejected,
}

/// The YubiCloud-compatible validation client.
pub struct YubikeyValidator {
    config: YubikeyConfig,
    client: reqwest::Client,
}

/// Whether `raw` is exactly a well-formed YubiKey OTP (44 modhex chars).
pub fn is_valid_otp(raw: &str) -> bool {
    raw.len() == YUBIKEY_OTP_LEN && raw.bytes().all(|b| MODHEX.contains(b as char))
}

/// Splits a validated OTP into `(public_id, otp_body)`. Callers must run
/// [`is_valid_otp`] first; this never fails on its output.
pub fn split_otp(otp: &str) -> (&str, &str) {
    otp.split_at(YUBIKEY_PUBLIC_ID_LEN)
}

/// A fresh validation nonce (32 lowercase hex chars — inside the protocol's
/// 16..=40 alphanumeric window).
pub fn validation_nonce() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

/// HMAC-SHA1 over the sorted parameter string (YubiCloud signing spec).
fn hmac_sha1_base64(key: &[u8], data: &str) -> String {
    let mut mac =
        <Hmac<Sha1> as KeyInit>::new_from_slice(key).expect("HMAC-SHA1 accepts any key length");
    mac.update(data.as_bytes());
    B64.encode(mac.finalize().into_bytes())
}

impl YubikeyValidator {
    pub fn new(config: YubikeyConfig) -> Self {
        Self {
            config,
            client: reqwest::Client::new(),
        }
    }

    /// Builds the request parameter set: `otp` + `nonce` always, plus `id`
    /// and the `h` signature when an API key pair is configured. The
    /// signature is HMAC-SHA1 over the alphabetically sorted `key=value`
    /// pairs joined with `&` (values here are alnum/modhex, so no encoding
    /// ambiguity arises).
    fn signed_params(&self, otp: &str, nonce: &str) -> Vec<(String, String)> {
        let mut params: Vec<(String, String)> = vec![
            ("nonce".to_string(), nonce.to_string()),
            ("otp".to_string(), otp.to_string()),
        ];
        if let (Some(client_id), Some(secret_key)) =
            (&self.config.client_id, &self.config.secret_key)
        {
            params.push(("id".to_string(), client_id.to_string()));
            params.sort_by(|a, b| a.0.cmp(&b.0));
            let canonical = params
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            let signature = hmac_sha1_base64(secret_key, &canonical);
            params.push(("h".to_string(), signature));
        }
        params
    }

    /// Validates one OTP against the configured endpoint.
    ///
    /// `Err` means the validator could not produce a trustworthy answer at
    /// all (transport error, timeout, unparseable body) — callers fail
    /// closed. `Ok(Rejected)` is a definitive refusal: the validator answered
    /// but did not vouch for this OTP (any `status` other than `OK`, or an
    /// echo mismatch, which means the answer was not about this request).
    pub async fn verify(&self, otp: &str, nonce: &str) -> Result<YubikeyVerdict, String> {
        let params = self.signed_params(otp, nonce);
        let response = self
            .client
            .post(&self.config.verify_url)
            .form(&params)
            .timeout(VALIDATE_TIMEOUT)
            .send()
            .await
            .map_err(|e| format!("yubikey validator unreachable: {e}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "yubikey validator responded HTTP {}",
                response.status()
            ));
        }
        let body = response
            .text()
            .await
            .map_err(|e| format!("yubikey validator body unreadable: {e}"))?;
        let fields = parse_response(&body);
        let status = fields.get("status").map(String::as_str).unwrap_or("");
        if status != "OK" {
            return Ok(YubikeyVerdict::Rejected);
        }
        // The echo check: the answer must be about this exact OTP and nonce —
        // a replayed or cross-wired `OK` vouches for nothing.
        let echo_matches = fields.get("otp").map(String::as_str) == Some(otp)
            && fields.get("nonce").map(String::as_str) == Some(nonce);
        Ok(if echo_matches {
            YubikeyVerdict::Ok
        } else {
            YubikeyVerdict::Rejected
        })
    }
}

/// Parses the validator's `key=value` line protocol. Unknown keys are kept;
/// duplicate keys collapse to the last value (matching how the consumers read
/// the map).
fn parse_response(body: &str) -> std::collections::HashMap<String, String> {
    let mut fields = std::collections::HashMap::new();
    for line in body.lines() {
        let line = line.trim();
        if let Some((key, value)) = line.split_once('=') {
            fields.insert(key.to_string(), value.to_string());
        }
    }
    fields
}

/// Test-only helpers: a loopback mock YubiCloud that captures every request
/// body and answers per a programmable verdict. Mirrors
/// `mail::test_support::spawn_mock_smtp` in spirit (an in-test service the
/// real client talks to), but over HTTP, so it is a small axum app on an
/// ephemeral port.
#[cfg(test)]
pub(crate) mod test_support {
    use super::YubikeyConfig;
    use axum::extract::{Form, State};
    use axum::routing::post;
    use axum::Router;
    use base64::Engine as _;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex as StdMutex};

    /// The one OTP the mock vouches for: 12-char public ID + 32-char body.
    pub(crate) const GOOD_OTP: &str = "ccccccccccccvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv";
    /// The public ID half of [`GOOD_OTP`].
    pub(crate) const GOOD_PUBLIC_ID: &str = "cccccccccccc";

    /// How the mock answers the next validation request.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum MockVerdict {
        /// `status=OK` + correct echoes, but only for [`GOOD_OTP`].
        OkForGoodOtp,
        /// Always `status=BAD_OTP` (a definitive refusal).
        BadOtp,
        /// `status=OK` but with a wrong OTP echo (a cross-wired answer).
        WrongEcho,
    }

    /// Captured mock-server state.
    pub(crate) struct YubiCloudCapture {
        pub addr: SocketAddr,
        /// One entry per request: the parsed form parameters. Lets tests
        /// assert signed vs unsigned requests (`h` / `id` present or not) and
        /// that the secret key never travels in plaintext.
        pub requests: Arc<StdMutex<Vec<HashMap<String, String>>>>,
        pub verdict: Arc<StdMutex<MockVerdict>>,
    }

    impl YubiCloudCapture {
        /// Config pointing the validator client at this mock.
        pub(crate) fn config(&self, signed: bool) -> YubikeyConfig {
            YubikeyConfig {
                verify_url: format!("http://{}/wsapi/2.0/verify", self.addr),
                client_id: signed.then_some(12345),
                secret_key: signed.then(|| {
                    base64::engine::general_purpose::STANDARD
                        .decode("mG5be6ZJU1qBGz24yPh/ESM3UdU=")
                        .unwrap()
                }),
            }
        }

        /// Every `otp` parameter the mock has seen, in order.
        pub(crate) fn otps(&self) -> Vec<String> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter_map(|r| r.get("otp").cloned())
                .collect()
        }
    }

    /// The router state: captured requests plus the programmable verdict.
    type MockState = (
        Arc<StdMutex<Vec<HashMap<String, String>>>>,
        Arc<StdMutex<MockVerdict>>,
    );

    async fn verify(
        State(capture): State<MockState>,
        Form(params): Form<HashMap<String, String>>,
    ) -> String {
        let (requests, verdict) = capture;
        requests.lock().unwrap().push(params.clone());
        let otp = params.get("otp").cloned().unwrap_or_default();
        let nonce = params.get("nonce").cloned().unwrap_or_default();
        let (status, echo_otp) = match *verdict.lock().unwrap() {
            MockVerdict::OkForGoodOtp if otp == GOOD_OTP => ("OK", otp.clone()),
            MockVerdict::OkForGoodOtp => ("BAD_OTP", otp.clone()),
            MockVerdict::BadOtp => ("BAD_OTP", otp.clone()),
            MockVerdict::WrongEcho => ("OK", format!("{otp}x")),
        };
        format!(
            "h=fake\r\nt=2026-06-01T12:00:00Z0000\r\notp={echo_otp}\r\nnonce={nonce}\r\nsl=25\r\nstatus={status}\r\n\r\n"
        )
    }

    /// Spawns the loopback mock YubiCloud on an ephemeral port.
    pub(crate) async fn spawn_mock_yubicloud() -> YubiCloudCapture {
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let verdict = Arc::new(StdMutex::new(MockVerdict::OkForGoodOtp));
        let router = Router::new()
            .route("/wsapi/2.0/verify", post(verify))
            .with_state((Arc::clone(&requests), Arc::clone(&verdict)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.ok();
        });
        YubiCloudCapture {
            addr,
            requests,
            verdict,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otp_shape_is_modhex_44() {
        assert!(is_valid_otp("ccccccccccccvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"));
        assert!(!is_valid_otp("short"));
        assert!(!is_valid_otp("ccccccccccccvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"));
        // 'a' is not in the modhex alphabet.
        assert!(!is_valid_otp(
            "ccccccccccccvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvva"
        ));
        let (public_id, body) = split_otp("ccccccccccccvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv");
        assert_eq!(public_id, "cccccccccccc");
        assert_eq!(body, "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv");
    }

    #[test]
    fn hmac_sha1_matches_rfc2202_vector() {
        // RFC 2202 case 1: key = 0x0b x 20, data = "Hi There" ->
        // b617318655057264e28bc0b6fb378c8ef146be00 (hex).
        let expected_hex = "b617318655057264e28bc0b6fb378c8ef146be00";
        let expected = B64.encode(hex::decode(expected_hex).unwrap());
        assert_eq!(hmac_sha1_base64(&[0x0b; 20], "Hi There"), expected);
    }

    #[test]
    fn unsigned_config_has_no_api_key() {
        let config = YubikeyConfig::from_lookup(|_| None).unwrap();
        assert_eq!(config.verify_url, DEFAULT_VERIFY_URL);
        assert!(config.client_id.is_none());
        assert!(config.secret_key.is_none());
    }

    #[test]
    fn half_configured_api_key_is_an_error() {
        let only_id = YubikeyConfig::from_lookup(|key| {
            (key == "PERSONA_YUBIKEY_CLIENT_ID").then(|| "12345".to_string())
        });
        assert!(only_id.is_err());
        let only_key = YubikeyConfig::from_lookup(|key| {
            (key == "PERSONA_YUBIKEY_SECRET_KEY").then(|| "bG9yZW0gaXBzdW0=".to_string())
        });
        assert!(only_key.is_err());
    }

    #[test]
    fn signed_params_carry_id_and_signature() {
        let config = YubikeyConfig {
            verify_url: DEFAULT_VERIFY_URL.to_string(),
            client_id: Some(12345),
            secret_key: Some(b"0123456789abcdef0123".to_vec()),
        };
        let validator = YubikeyValidator::new(config);
        let params =
            validator.signed_params("ccccccccccccvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv", "abc123");
        let map: std::collections::HashMap<_, _> = params.iter().cloned().collect();
        assert_eq!(map.get("id").map(String::as_str), Some("12345"));
        assert_eq!(map.get("nonce").map(String::as_str), Some("abc123"));
        let signature = map.get("h").expect("signed request carries h");
        // Independently recompute: sorted key=value pairs joined with '&'.
        let canonical = "id=12345&nonce=abc123&otp=ccccccccccccvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv";
        assert_eq!(
            signature,
            &hmac_sha1_base64(b"0123456789abcdef0123", canonical)
        );
    }

    #[test]
    fn unsigned_params_carry_no_signature() {
        let config = YubikeyConfig::from_lookup(|_| None).unwrap();
        let validator = YubikeyValidator::new(config);
        let params =
            validator.signed_params("ccccccccccccvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv", "abc123");
        assert!(params.iter().all(|(k, _)| k != "h" && k != "id"));
    }

    #[test]
    fn response_parsing_tolerates_noise_and_duplicates() {
        let fields = parse_response("otp=a\nstatus=OK\ngarbage\nnonce=n\nstatus=REPLAYED_OTP\n");
        assert_eq!(
            fields.get("status").map(String::as_str),
            Some("REPLAYED_OTP")
        );
        assert_eq!(fields.get("otp").map(String::as_str), Some("a"));
        assert!(!fields.contains_key("garbage"));
    }
}
