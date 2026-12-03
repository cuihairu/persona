//! HTTP client face for the number-matching relay (`/api/v1/nm/*`, see
//! `docs/design/number-matching.md`). Shared by the desktop command layer and
//! the mobile bridge: one thin typed wrapper over the server routes so both
//! ends speak the identical wire shapes.
//!
//! Same shape as [`super::remote_http::HttpRemoteAuthProvider`]: fail-closed
//! client construction, bearer passed per call (the caller owns token
//! lifetime), errors carry the relay's status + message.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::Deserialize;

use crate::{PersonaError, PersonaResult};

use super::number_matching::{NmContext, NmResponseEnvelope};

/// Typed client for the number-matching routes.
pub struct NmHttpClient {
    base_url: String,
    http: reqwest::Client,
}

/// Wire shape for `POST /nm/challenges` (mirror of the server request struct).
pub struct NmCreateRequest<'a> {
    pub txid: &'a str,
    pub approver_device: &'a str,
    /// Base64 SHA-256 of the challenge number (empty for same-device).
    pub number_hash: &'a str,
    pub context_digest: &'a str,
    pub context: &'a NmContext,
    pub digits: u8,
    /// `seal_challenge` output bytes (encoded to base64 on the wire).
    pub sealed_challenge: &'a [u8],
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct NmInboxItem {
    pub txid: String,
    pub sealed_challenge: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NmSignedResponse {
    pub payload: String,
    pub signature: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NmStatusView {
    pub txid: String,
    pub status: String,
    pub attempts_left: i64,
    pub expires_at: String,
    pub decided_at: Option<String>,
    pub response: Option<NmSignedResponse>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct NmAlert {
    pub txid: String,
    pub origin_device: String,
    pub context_digest: String,
    pub created_at: String,
}

fn error_from_response(status: u16, body: &str) -> PersonaError {
    let message = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["error"]["message"].as_str().map(str::to_owned))
        .unwrap_or_else(|| body.chars().take(200).collect());
    PersonaError::InvalidInput(format!(
        "number-matching relay returned {status}: {message}"
    ))
}

impl NmHttpClient {
    pub fn new(base_url: impl Into<String>) -> PersonaResult<Self> {
        // Trim a trailing slash so `url()` never produces `//api/...`
        // (Url::parse("http://host") serializes with a trailing slash).
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let parsed = reqwest::Url::parse(&base_url)
            .map_err(|e| PersonaError::InvalidInput(format!("invalid base url: {e}")))?;
        Ok(Self {
            base_url: parsed.to_string().trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .map_err(|e| {
                    PersonaError::InvalidInput(format!("http client build failed: {e}"))
                })?,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn check(&self, resp: reqwest::Response) -> PersonaResult<String> {
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(error_from_response(status, &body));
        }
        Ok(body)
    }

    fn post(&self, path: &str, bearer: &str) -> reqwest::RequestBuilder {
        self.http
            .post(self.url(path))
            .bearer_auth(bearer)
            .header("content-type", "application/json")
    }

    fn get(&self, path: &str, bearer: &str) -> reqwest::RequestBuilder {
        self.http.get(self.url(path)).bearer_auth(bearer)
    }

    /// PUT /nm/pubkey — enroll (or replace) this device's Ed25519 verify key.
    pub async fn enroll(&self, bearer: &str, verify_key: &str) -> PersonaResult<()> {
        let resp = self
            .http
            .put(self.url("/api/v1/nm/pubkey"))
            .bearer_auth(bearer)
            .header("content-type", "application/json")
            .body(serde_json::json!({ "verify_key": verify_key }).to_string())
            .send()
            .await
            .map_err(|e| PersonaError::InvalidInput(format!("enroll failed: {e}")))?;
        self.check(resp).await.map(|_| ())
    }

    /// POST /nm/challenges — create a challenge (requesting device).
    pub async fn create(&self, bearer: &str, req: &NmCreateRequest<'_>) -> PersonaResult<()> {
        let body = serde_json::json!({
            "txid": req.txid,
            "approver_device": req.approver_device,
            "number_hash": req.number_hash,
            "context_digest": req.context_digest,
            "context": req.context,
            "digits": req.digits,
            "sealed_challenge": B64.encode(req.sealed_challenge),
        })
        .to_string();
        let resp = self
            .post("/api/v1/nm/challenges", bearer)
            .body(body)
            .send()
            .await
            .map_err(|e| PersonaError::InvalidInput(format!("create failed: {e}")))?;
        self.check(resp).await.map(|_| ())
    }

    /// GET /nm/challenges/inbox — pending challenges addressed to me.
    pub async fn inbox(&self, bearer: &str) -> PersonaResult<Vec<NmInboxItem>> {
        let resp = self
            .get("/api/v1/nm/challenges/inbox", bearer)
            .send()
            .await
            .map_err(|e| PersonaError::InvalidInput(format!("inbox failed: {e}")))?;
        let body = self.check(resp).await?;
        #[derive(Deserialize)]
        struct Items {
            challenges: Vec<NmInboxItem>,
        }
        let items: Items = serde_json::from_str(&body)
            .map_err(|e| PersonaError::InvalidInput(format!("inbox parse failed: {e}")))?;
        Ok(items.challenges)
    }

    /// POST /nm/challenges/{txid}/response — submit the signed decision;
    /// returns the relay-recorded outcome (`approved`/`denied`/`panicked`).
    pub async fn respond(
        &self,
        bearer: &str,
        txid: &str,
        envelope: &NmResponseEnvelope,
    ) -> PersonaResult<String> {
        let body = serde_json::json!({
            "payload": envelope.payload,
            "signature": envelope.signature,
        })
        .to_string();
        let resp = self
            .post(&format!("/api/v1/nm/challenges/{txid}/response"), bearer)
            .body(body)
            .send()
            .await
            .map_err(|e| PersonaError::InvalidInput(format!("respond failed: {e}")))?;
        let text = self.check(resp).await?;
        serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v["status"].as_str().map(str::to_owned))
            .ok_or_else(|| PersonaError::InvalidInput("respond: missing status".into()))
    }

    /// GET /nm/challenges/{txid} — the requester polls the decision.
    pub async fn status(&self, bearer: &str, txid: &str) -> PersonaResult<NmStatusView> {
        let resp = self
            .get(&format!("/api/v1/nm/challenges/{txid}"), bearer)
            .send()
            .await
            .map_err(|e| PersonaError::InvalidInput(format!("status failed: {e}")))?;
        let body = self.check(resp).await?;
        serde_json::from_str(&body)
            .map_err(|e| PersonaError::InvalidInput(format!("status parse failed: {e}")))
    }

    /// GET /nm/alerts — pending panic alerts for me (fetch consumes).
    pub async fn alerts(&self, bearer: &str) -> PersonaResult<Vec<NmAlert>> {
        let resp = self
            .get("/api/v1/nm/alerts", bearer)
            .send()
            .await
            .map_err(|e| PersonaError::InvalidInput(format!("alerts failed: {e}")))?;
        let body = self.check(resp).await?;
        #[derive(Deserialize)]
        struct Items {
            alerts: Vec<NmAlert>,
        }
        let items: Items = serde_json::from_str(&body)
            .map_err(|e| PersonaError::InvalidInput(format!("alerts parse failed: {e}")))?;
        Ok(items.alerts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::number_matching as nm;
    use std::sync::Arc as StdArc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// One request captured by the mock relay (path, authorization, JSON body).
    struct Captured {
        path: String,
        authorization: String,
        body: serde_json::Value,
    }

    type Handler = StdArc<dyn Fn(Captured) -> (u16, String) + Send + Sync>;

    /// Hand-written HTTP mock (same pattern as remote_http tests: one request
    /// per connection, a `Connection: close` reply per call).
    async fn spawn_mock(handler: Handler) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let Some(req) = read_one(&mut stream).await else {
                        return;
                    };
                    let (status, body) = handler(req);
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\n\
                         Content-Type: application/json\r\n\
                         Content-Length: {}\r\n\
                         Connection: close\r\n\
                         \r\n\
                         {body}",
                        body.len(),
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        format!("http://{addr}")
    }

    async fn read_one(stream: &mut TcpStream) -> Option<Captured> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end;
        loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }
        let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut parts = headers.split_whitespace();
        let _method = parts.next()?;
        let path = parts.next()?.to_string();
        let authorization = headers
            .lines()
            .find_map(|l| l.strip_prefix("authorization: ").map(str::to_owned))
            .unwrap_or_default();
        let content_length: usize = headers
            .to_ascii_lowercase()
            .lines()
            .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
            .unwrap_or(0);
        while buf.len() < header_end + content_length {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = serde_json::from_str(&String::from_utf8_lossy(&buf[header_end..]))
            .unwrap_or(serde_json::Value::Null);
        Some(Captured {
            path,
            authorization,
            body,
        })
    }

    fn context() -> NmContext {
        NmContext {
            device_name: "desktop".into(),
            operation: "export_credentials".into(),
            initiated_at: "2026-12-03T10:00:00Z".into(),
            relying_party: None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn client_roundtrip_against_the_mock_relay() {
        let enrolled = StdArc::new(std::sync::atomic::AtomicUsize::new(0));
        let enrolled_for_handler = enrolled.clone();
        let handler: Handler = StdArc::new(move |req: Captured| {
            match req.path.as_str() {
            "/api/v1/nm/pubkey" => {
                assert!(req.authorization.contains("tok-desktop"));
                assert!(req.body["verify_key"].is_string());
                enrolled_for_handler.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                (204, String::new())
            }
            "/api/v1/nm/challenges" => {
                assert!(req.body["txid"].is_string());
                assert!(req.body["sealed_challenge"].is_string());
                (201, r#"{"txid":"tx-1"}"#.into())
            }
            "/api/v1/nm/challenges/inbox" => (
                200,
                r#"{"challenges":[{"txid":"tx-1","sealed_challenge":"QUJD","expires_at":"2026-12-03T10:02:00+00:00"}]}"#.into(),
            ),
            "/api/v1/nm/challenges/tx-1/response" => (200, r#"{"status":"approved"}"#.into()),
            "/api/v1/nm/challenges/tx-1" => (
                200,
                r#"{"txid":"tx-1","status":"approved","attempts_left":0,
                    "expires_at":"2026-12-03T10:02:00+00:00","decided_at":null,
                    "response":{"payload":"{}","signature":"QUJD"}}"#
                    .replace('\n', ""),
            ),
            "/api/v1/nm/alerts" => (
                200,
                r#"{"alerts":[{"txid":"tx-1","origin_device":"phone",
                    "context_digest":"ZGlnZQ","created_at":"2026-12-03T10:01:00+00:00"}]}"#
                    .replace('\n', " "),
            ),
            _ => (404, String::new()),
        }
        });
        let base = spawn_mock(handler).await;
        let client = NmHttpClient::new(&base).unwrap();

        client.enroll("tok-desktop", "abc").await.unwrap();
        client
            .create(
                "tok-desktop",
                &NmCreateRequest {
                    txid: "tx-1",
                    approver_device: "phone",
                    number_hash: &nm::number_hash("123"),
                    context_digest: &nm::context_digest(&context()),
                    context: &context(),
                    digits: 3,
                    sealed_challenge: b"sealed",
                },
            )
            .await
            .unwrap();

        let inbox = client.inbox("tok-phone").await.unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].txid, "tx-1");

        let envelope = nm::NmResponseEnvelope {
            payload: "{}".into(),
            signature: "QUJD".into(),
        };
        let status = client
            .respond("tok-phone", "tx-1", &envelope)
            .await
            .unwrap();
        assert_eq!(status, "approved");

        let view = client.status("tok-desktop", "tx-1").await.unwrap();
        assert_eq!(view.status, "approved");
        assert_eq!(view.response.as_ref().unwrap().signature, "QUJD");

        let alerts = client.alerts("tok-desktop").await.unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].origin_device, "phone");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relay_errors_surface_status_and_message() {
        let handler: Handler = StdArc::new(|req: Captured| match req.path.as_str() {
            "/api/v1/nm/challenges" => (
                429,
                r#"{"error":{"code":"rate_limited","message":"at most 3 challenges per minute"}}"#
                    .into(),
            ),
            "/api/v1/nm/challenges/inbox" => (
                401,
                r#"{"error":{"code":"unauthorized","message":"missing or invalid bearer token"}}"#
                    .into(),
            ),
            _ => (404, String::new()),
        });
        let base = spawn_mock(handler).await;
        let client = NmHttpClient::new(&base).unwrap();

        let err = client
            .create(
                "tok-desktop",
                &NmCreateRequest {
                    txid: "tx-1",
                    approver_device: "phone",
                    number_hash: "x",
                    context_digest: "y",
                    context: &context(),
                    digits: 3,
                    sealed_challenge: b"sealed",
                },
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("429"), "{err}");
        assert!(err.to_string().contains("per minute"), "{err}");

        let err = client.inbox("bad-token").await.unwrap_err();
        assert!(err.to_string().contains("401"), "{err}");
    }

    #[test]
    fn bad_base_url_fails_closed() {
        assert!(NmHttpClient::new("not a url").is_err());
    }
}
