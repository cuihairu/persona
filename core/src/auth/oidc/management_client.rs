//! HTTP client face for the OIDC management routes (`/api/v1/oidc/*`, see
//! `docs/design/oidc-provider.md`): the desktop's pending-authorization
//! queue and the NM-bound decision post. Same shape as
//! [`crate::auth::nm_http::NmHttpClient`] — fail-closed construction, bearer
//! per call (the caller owns token lifetime), errors carry the relay's
//! status + message.

use serde::Deserialize;

use crate::{PersonaError, PersonaResult};

/// Typed client for the OIDC management face.
pub struct OidcManagementClient {
    base_url: String,
    http: reqwest::Client,
}

/// One pending row on the desktop's queue (mirror of the server JSON).
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct OidcPendingItem {
    pub id: String,
    pub client_id: String,
    pub client_name: String,
    pub requesting_ip: String,
    pub created_at: String,
    pub expires_at: String,
}

/// The decision response: `approved` carries the one-time code exactly once
/// (the browser's polling page then does the redirect; the plaintext is
/// never stored server-side).
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct OidcDecisionOutcome {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_expires_at: Option<String>,
}

fn error_from_response(status: u16, body: &str) -> PersonaError {
    let value = serde_json::from_str::<serde_json::Value>(body).ok();
    // Two response shapes exist on this face: the bearer middleware's
    // ApiError (`{"error":{"code","message"}}`) and the RFC 6749 error shape
    // (`{"error","error_description"}`) — surface whichever arrives.
    let message = value
        .as_ref()
        .and_then(|v| v["error"]["message"].as_str().map(str::to_owned))
        .or_else(|| {
            value
                .as_ref()
                .and_then(|v| v["error_description"].as_str().map(str::to_owned))
        })
        .unwrap_or_else(|| body.chars().take(200).collect());
    PersonaError::InvalidInput(format!("oidc management returned {status}: {message}"))
}

impl OidcManagementClient {
    pub fn new(base_url: impl Into<String>) -> PersonaResult<Self> {
        // Trim a trailing slash so `url()` never produces `//api/...`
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

    /// GET /api/v1/oidc/authorizations/pending — the operator's queue.
    /// `account_id = None` lists every pending request (the static device
    /// tokens belong to the operator, who approves or denies all of them
    /// anyway); a value filters one account.
    pub async fn pending(
        &self,
        bearer: &str,
        account_id: Option<&str>,
    ) -> PersonaResult<Vec<OidcPendingItem>> {
        let path = "/api/v1/oidc/authorizations/pending";
        let url = match account_id {
            Some(account_id) => {
                reqwest::Url::parse_with_params(&self.url(path), &[("account_id", account_id)])
                    .map_err(|e| PersonaError::InvalidInput(format!("query build failed: {e}")))?
                    .to_string()
            }
            None => self.url(path),
        };
        let resp = self
            .http
            .get(url)
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|e| PersonaError::InvalidInput(format!("pending failed: {e}")))?;
        let body = self.check(resp).await?;
        #[derive(Deserialize)]
        struct Items {
            pending: Vec<OidcPendingItem>,
        }
        let items: Items = serde_json::from_str(&body)
            .map_err(|e| PersonaError::InvalidInput(format!("pending parse failed: {e}")))?;
        Ok(items.pending)
    }

    /// POST /api/v1/oidc/authorizations/{id}/decision — the approval bridge.
    /// An `approve` must carry the number-matching evidence (challenge txid +
    /// signed receipt); the server cross-checks the challenge was approved
    /// AND requested by this very device before minting the code.
    pub async fn decide(
        &self,
        bearer: &str,
        authorization_id: &str,
        decision: &str,
        nm_txid: Option<&str>,
        nm_receipt: Option<serde_json::Value>,
    ) -> PersonaResult<OidcDecisionOutcome> {
        let body = serde_json::json!({
            "decision": decision,
            "nm_txid": nm_txid,
            "nm_receipt": nm_receipt,
        })
        .to_string();
        let resp = self
            .http
            .post(self.url(&format!(
                "/api/v1/oidc/authorizations/{authorization_id}/decision"
            )))
            .bearer_auth(bearer)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| PersonaError::InvalidInput(format!("decide failed: {e}")))?;
        let text = self.check(resp).await?;
        serde_json::from_str(&text)
            .map_err(|e| PersonaError::InvalidInput(format!("decide parse failed: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc as StdArc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// One request captured by the mock (path, authorization, JSON body).
    struct Captured {
        path: String,
        authorization: String,
        body: serde_json::Value,
    }

    type Handler = StdArc<dyn Fn(Captured) -> (u16, String) + Send + Sync>;

    /// Hand-written HTTP mock (one request per connection, `Connection:
    /// close` reply — same pattern as nm_http tests).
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

    #[tokio::test(flavor = "multi_thread")]
    async fn management_roundtrip_against_the_mock() {
        let handler: Handler = StdArc::new(|req: Captured| {
            // The raw target carries the query string; split it off for the
            // route match and keep it for the filter assertion.
            let (base, query) = req.path.split_once('?').unwrap_or((&req.path, ""));
            match base {
                "/api/v1/oidc/authorizations/pending" => {
                    assert!(req.authorization.contains("tok-desktop"));
                    if !query.is_empty() {
                        // Url::parse_with_params encodes form-style.
                        assert_eq!(query, "account_id=acc+with+space%26more");
                    }
                    (
                        200,
                        r#"{"pending":[{"id":"auth-1","client_id":"cid","client_name":"Test RP",
                            "requesting_ip":"203.0.113.7","created_at":"2026-12-03T10:00:00+00:00",
                            "expires_at":"2026-12-03T10:05:00+00:00"}]}"#
                            .replace('\n', " "),
                    )
                }
                "/api/v1/oidc/authorizations/auth-1/decision" => {
                    assert_eq!(req.body["decision"], "approve");
                    assert_eq!(req.body["nm_txid"], "tx-1");
                    assert!(req.body["nm_receipt"].is_object());
                    (
                        200,
                        r#"{"status":"approved","code":"one-time-code",
                            "code_expires_at":"2026-12-03T10:02:00+00:00"}"#
                            .into(),
                    )
                }
                _ => (404, String::new()),
            }
        });
        let base = spawn_mock(handler).await;
        let client = OidcManagementClient::new(&base).unwrap();

        // Unfiltered poll (account_id = None → no query string at all).
        let pending = client.pending("tok-desktop", None).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "auth-1");
        assert_eq!(pending[0].client_name, "Test RP");
        assert_eq!(pending[0].requesting_ip, "203.0.113.7");

        // Filtered poll percent-encodes into the query string.
        let filtered = client
            .pending("tok-desktop", Some("acc with space&more"))
            .await
            .unwrap();
        assert_eq!(filtered.len(), 1);

        let outcome = client
            .decide(
                "tok-desktop",
                "auth-1",
                "approve",
                Some("tx-1"),
                Some(serde_json::json!({"payload": "p", "signature": "s"})),
            )
            .await
            .unwrap();
        assert_eq!(outcome.status, "approved");
        assert_eq!(outcome.code.as_deref(), Some("one-time-code"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn management_errors_surface_both_response_shapes() {
        let handler: Handler = StdArc::new(|req: Captured| {
            match req.path.as_str() {
            // RFC 6749 shape from the decision handler.
            "/api/v1/oidc/authorizations/auth-1/decision" => (
                403,
                r#"{"error":"forbidden","error_description":"challenge was requested by another device"}"#.into(),
            ),
            // ApiError shape from the bearer middleware.
            "/api/v1/oidc/authorizations/pending" => (
                401,
                r#"{"error":{"code":"unauthorized","message":"missing or invalid bearer token"}}"#.into(),
            ),
            _ => (404, String::new()),
        }
        });
        let base = spawn_mock(handler).await;
        let client = OidcManagementClient::new(&base).unwrap();

        let err = client.pending("bad", None).await.unwrap_err().to_string();
        assert!(err.contains("401"), "got: {err}");
        assert!(
            err.contains("missing or invalid bearer token"),
            "got: {err}"
        );

        let err = client
            .decide("tok", "auth-1", "approve", Some("tx-1"), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("403"), "got: {err}");
        assert!(err.contains("requested by another device"), "got: {err}");
    }
}
