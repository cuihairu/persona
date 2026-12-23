use super::AccountsApi;
use crate::{PersonaError, Result};
use reqwest::Method;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
pub struct RegisterAccountRequest {
    pub username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// MT-003 (DR-2): base64 (STANDARD) X25519 account public key, 32 bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterAccountResponse {
    pub account_id: String,
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
}

impl AccountsApi {
    /// POST /accounts/register (public). A 201 returns the account's basic information.
    pub async fn register_account(
        &self,
        req: &RegisterAccountRequest,
    ) -> Result<RegisterAccountResponse> {
        let resp = self
            .http
            .request(Method::POST, "/register")
            .json(req)
            .send()
            .await
            .map_err(|e| PersonaError::Io(format!("account register request failed: {e}")))?;
        let resp = Self::ensure_success(resp, "register").await?;
        let value: RegisterAccountResponse = resp
            .json()
            .await
            .map_err(|e| PersonaError::Io(format!("account register response malformed: {e}")))?;
        Ok(value)
    }
}
