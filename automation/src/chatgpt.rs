use std::{process::Command, sync::Arc, time::Duration};

use anyhow::{bail, Context, Result};
use axum::{
    extract::{Query, State},
    response::Html,
    routing::get,
    Router,
};
use chrono::{Duration as ChronoDuration, Utc};
use openidconnect::{
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    AuthorizationCode, ClientId, CsrfToken, IssuerUrl, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, RedirectUrl, Scope, TokenResponse,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{oneshot, Mutex},
    time::timeout,
};
use uuid::Uuid;

const ISSUER: &str = "https://auth.openai.com";
const RESOURCE: &str = "https://api.openai.com/v1";
const DYNAMIC_CLIENT_ID: &str = "dynamic_agent_client";
const DIRECT_PLAN_SCOPE: &str = "chatgpt.tokens.use.direct";
pub const REQUIRED_SCOPES: &[&str] = &[DIRECT_PLAN_SCOPE, "offline_access"];
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Clone)]
struct CallbackState {
    expected_state: String,
    sender: Arc<Mutex<Option<oneshot::Sender<CallbackResult>>>>,
}

struct CallbackResult {
    code: Option<String>,
    client_id: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    client_id: Option<String>,
    error: Option<String>,
}

async fn receive_callback(
    State(state): State<CallbackState>,
    Query(query): Query<CallbackQuery>,
) -> (axum::http::StatusCode, Html<&'static str>) {
    let Some(received_state) = query.state.as_deref() else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Html("Missing OAuth state. Return to Persona and try again."),
        );
    };
    let expected_hash = Sha256::digest(state.expected_state.as_bytes());
    let received_hash = Sha256::digest(received_state.as_bytes());
    if expected_hash
        .as_slice()
        .ct_eq(received_hash.as_slice())
        .unwrap_u8()
        != 1
    {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Html("OAuth state did not match. Return to Persona and try again."),
        );
    }

    let mut sender = state.sender.lock().await;
    if let Some(sender) = sender.take() {
        let _ = sender.send(CallbackResult {
            code: query.code,
            client_id: query.client_id,
            error: query.error,
        });
        (
            axum::http::StatusCode::OK,
            Html("ChatGPT sign-in completed. You can close this page and return to Persona."),
        )
    } else {
        (
            axum::http::StatusCode::GONE,
            Html("This sign-in request has already been used."),
        )
    }
}

pub struct Registration {
    pub client_id: String,
    pub subject: String,
}

pub struct Grant {
    pub account: Registration,
    pub access_token: String,
    pub refresh_token: String,
    pub permissions: Vec<String>,
    pub expires_at: chrono::DateTime<Utc>,
}

#[derive(Deserialize)]
struct RefreshResponse {
    access_token: String,
    refresh_token: String,
    token_type: String,
    expires_in: u64,
    scope: Option<String>,
}

#[derive(Deserialize)]
struct OAuthErrorResponse {
    error: Option<String>,
}

pub async fn login(existing: Option<&Registration>) -> Result<Grant> {
    let host_id = load_or_create_host_id()?;
    let issuer = IssuerUrl::new(ISSUER.to_string())?;
    let http = openidconnect::reqwest::ClientBuilder::new()
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .context("failed to create ChatGPT OAuth HTTP client")?;
    let provider = CoreProviderMetadata::discover_async(issuer, &http)
        .await
        .context("failed to load OpenAI OAuth metadata")?;

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("failed to bind the local OAuth callback listener")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/auth/callback");
    let authorize_client_id = existing
        .as_ref()
        .map(|credential| credential.client_id.as_str())
        .unwrap_or(DYNAMIC_CLIENT_ID);
    let authorize_client = CoreClient::from_provider_metadata(
        provider.clone(),
        ClientId::new(authorize_client_id.to_string()),
        None,
    )
    .set_redirect_uri(RedirectUrl::new(redirect_uri.clone())?);

    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let mut authorize_request = authorize_client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("profile".into()))
        .add_scope(Scope::new("email".into()))
        .add_scope(Scope::new("offline_access".into()))
        .add_scope(Scope::new("resource.invoke".into()))
        .add_scope(Scope::new(DIRECT_PLAN_SCOPE.into()))
        .add_extra_param("resource", RESOURCE)
        .add_extra_param("ext_agent_host_id", &host_id);
    if existing.is_none() {
        authorize_request = authorize_request.add_extra_param("agent_name_hint", "Persona");
    }
    let (authorize_url, csrf_state, nonce) = authorize_request.set_pkce_challenge(challenge).url();

    let (callback_tx, callback_rx) = oneshot::channel();
    let state = CallbackState {
        expected_state: csrf_state.secret().to_string(),
        sender: Arc::new(Mutex::new(Some(callback_tx))),
    };
    let app = Router::new()
        .route("/auth/callback", get(receive_callback))
        .with_state(state);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
    });

    if !open_system_browser(authorize_url.as_str()) {
        println!(
            "Open this URL to authorize ChatGPT plan usage:\n{}",
            authorize_url
        );
    } else {
        println!("Complete ChatGPT sign-in in your browser, then return here.");
    }

    let callback = timeout(CALLBACK_TIMEOUT, callback_rx).await;
    let _ = shutdown_tx.send(());
    server
        .await
        .context("OAuth callback listener task failed")?
        .context("OAuth callback listener stopped unexpectedly")?;
    let callback = callback
        .context("timed out waiting for ChatGPT sign-in callback")?
        .context("OAuth callback listener closed before sign-in completed")?;
    if callback.error.is_some() {
        bail!("ChatGPT authorization was not completed; no credential was saved");
    }
    let code = callback
        .code
        .context("OAuth callback did not include an authorization code")?;
    let issued_client_id = if let Some(existing) = &existing {
        if callback
            .client_id
            .as_ref()
            .is_some_and(|client_id| client_id != &existing.client_id)
        {
            bail!("ChatGPT returned a different client ID than the selected credential; sign-in was rejected");
        }
        existing.client_id.clone()
    } else {
        callback
            .client_id
            .filter(|value| !value.trim().is_empty() && value != DYNAMIC_CLIENT_ID)
            .context("ChatGPT registration callback did not include an issued client ID")?
    };

    let token_client =
        CoreClient::from_provider_metadata(provider, ClientId::new(issued_client_id.clone()), None)
            .set_redirect_uri(RedirectUrl::new(redirect_uri)?);
    let tokens = token_client
        .exchange_code(AuthorizationCode::new(code))?
        .add_extra_param("resource", RESOURCE)
        .set_pkce_verifier(verifier)
        .request_async(&http)
        .await
        .map_err(|_| anyhow::anyhow!("failed to exchange ChatGPT authorization code"))?;

    let id_token = tokens
        .id_token()
        .context("ChatGPT token response did not include an ID token")?;
    let claims = id_token
        .claims(&token_client.id_token_verifier(), &nonce)
        .context("ChatGPT ID token validation failed")?;
    let subject = claims.subject().as_str().to_string();
    if existing
        .as_ref()
        .is_some_and(|credential| credential.subject != subject)
    {
        bail!("the ChatGPT account did not match the selected Persona credential; credentials were not changed");
    }
    let scopes = tokens
        .scopes()
        .context("ChatGPT token response did not report granted scopes")?;
    let scope_names: Vec<String> = scopes
        .iter()
        .map(|scope| scope.as_str().to_string())
        .collect();
    if !scope_names.iter().any(|scope| scope == DIRECT_PLAN_SCOPE) {
        bail!(
            "ChatGPT sign-in succeeded, but plan usage was not authorized; no credential was saved"
        );
    }
    if !scope_names.iter().any(|scope| scope == "offline_access") {
        bail!("ChatGPT sign-in did not grant offline access needed to renew the credential; no credential was saved");
    }
    let access_token = tokens.access_token().secret().to_string();
    let refresh_token = tokens
        .refresh_token()
        .context("ChatGPT token response did not include a refresh token")?
        .secret()
        .to_string();
    let expires_in = tokens
        .expires_in()
        .context("ChatGPT token response did not include an access-token lifetime")?;
    let expires_at = Utc::now()
        + ChronoDuration::from_std(expires_in)
            .context("ChatGPT returned an invalid access-token lifetime")?;

    Ok(Grant {
        account: Registration {
            client_id: issued_client_id,
            subject,
        },
        access_token,
        refresh_token,
        permissions: scope_names,
        expires_at,
    })
}

pub(crate) fn parse_stable_api_key_ref(value: &str) -> Result<(Uuid, Uuid)> {
    let parts: Vec<&str> = value.split('/').collect();
    if parts.len() != 3 || parts[2] != "api_key" {
        bail!("ChatGPT plan profiles require IDENTITY_UUID/CREDENTIAL_UUID/api_key references");
    }
    let identity_id = Uuid::parse_str(parts[0])
        .context("ChatGPT plan profile identity segment must be a UUID")?;
    let credential_id = Uuid::parse_str(parts[1])
        .context("ChatGPT plan profile credential segment must be a UUID")?;
    Ok((identity_id, credential_id))
}

pub async fn refresh(
    credential_id: Uuid,
    account: Registration,
    refresh_token: &str,
    mut permissions: Vec<String>,
) -> Result<Grant> {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .context("failed to create ChatGPT refresh client")?;
    let response = http
        .post("https://auth.openai.com/api/accounts/oauth/token")
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", account.client_id.as_str()),
            ("refresh_token", refresh_token),
            ("resource", RESOURCE),
        ])
        .send()
        .await
        .context("ChatGPT credential refresh request failed")?;
    if !response.status().is_success() {
        let status = response.status();
        let error = response
            .json::<OAuthErrorResponse>()
            .await
            .ok()
            .and_then(|body| body.error);
        if error.as_deref() == Some("invalid_grant") {
            bail!("ChatGPT authorization expired or was revoked; sign in again with `persona ai auth chatgpt login --identity <name> --credential {credential_id}`");
        }
        bail!(
            "ChatGPT credential refresh failed (HTTP {status}); no fallback billing path was used"
        );
    }
    let response: RefreshResponse = response
        .json()
        .await
        .context("ChatGPT refresh response was invalid")?;
    if !response.token_type.eq_ignore_ascii_case("bearer")
        || response.access_token.trim().is_empty()
        || response.refresh_token.trim().is_empty()
        || response.expires_in == 0
    {
        bail!("ChatGPT refresh response omitted required token fields");
    }
    if let Some(scope) = response.scope.as_deref() {
        let scopes: Vec<&str> = scope.split_ascii_whitespace().collect();
        if !scopes.contains(&DIRECT_PLAN_SCOPE) || !scopes.contains(&"offline_access") {
            bail!("ChatGPT refreshed credentials no longer grant plan usage; no credential update was saved");
        }
        permissions = scopes.into_iter().map(str::to_string).collect();
    } else if !permissions.iter().any(|scope| scope == DIRECT_PLAN_SCOPE)
        || !permissions.iter().any(|scope| scope == "offline_access")
    {
        bail!("ChatGPT credential does not record the required plan-use and refresh scopes");
    }

    let lifetime = ChronoDuration::from_std(Duration::from_secs(response.expires_in))?;
    Ok(Grant {
        account,
        refresh_token: response.refresh_token,
        access_token: response.access_token,
        expires_at: Utc::now()
            .checked_add_signed(lifetime)
            .context("invalid expiry")?,
        permissions,
    })
}

pub(crate) fn codex_app_server_command(
    command: &[std::ffi::OsString],
    model: Option<&str>,
) -> Result<Vec<std::ffi::OsString>> {
    let Some(program) = command.first() else {
        bail!("ChatGPT plan profile requires `codex app-server --listen stdio://`");
    };
    let program = std::path::Path::new(program);
    if !program
        .file_stem()
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| stem.eq_ignore_ascii_case("codex"))
        || command.get(1).and_then(|value| value.to_str()) != Some("app-server")
    {
        bail!("ChatGPT plan credentials are only passed to `codex app-server`, never to arbitrary child commands");
    }
    if command.len() != 2
        && !(command.len() == 4 && command[2] == "--listen" && command[3] == "stdio://")
    {
        bail!("ChatGPT plan profile accepts only `codex app-server [--listen stdio://]` arguments");
    }

    let mut result = command[..2].to_vec();
    result.push("--listen".into());
    result.push("stdio://".into());
    let settings = [
        (
            "model_provider",
            toml::Value::String("openai_chatgpt_plan".into()),
        ),
        (
            "model_providers.openai_chatgpt_plan.name",
            toml::Value::String("ChatGPT plan".into()),
        ),
        (
            "model_providers.openai_chatgpt_plan.base_url",
            toml::Value::String(RESOURCE.into()),
        ),
        (
            "model_providers.openai_chatgpt_plan.env_key",
            toml::Value::String("ACCESS_TOKEN".into()),
        ),
        (
            "model_providers.openai_chatgpt_plan.wire_api",
            toml::Value::String("responses".into()),
        ),
        (
            "model_providers.openai_chatgpt_plan.requires_openai_auth",
            toml::Value::Boolean(false),
        ),
        (
            "model_providers.openai_chatgpt_plan.supports_websockets",
            toml::Value::Boolean(false),
        ),
    ];
    for (key, value) in settings {
        result.push("-c".into());
        result.push(format!("{key}={value}").into());
    }
    if let Some(model) = model {
        result.push("-c".into());
        result.push(format!("model={}", toml::Value::String(model.to_string())).into());
    }
    Ok(result)
}

fn load_or_create_host_id() -> Result<String> {
    let home = dirs::home_dir().context("could not determine home directory")?;
    let directory = home.join(".persona");
    let path = directory.join("chatgpt-host-id");
    match fs::read_to_string(&path) {
        Ok(existing) => return validate_host_id(existing.trim()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", path.display()))
        }
    }

    fs::create_dir_all(&directory)
        .with_context(|| format!("failed to create {}", directory.display()))?;
    let id = format!("urn:uuid:{}", Uuid::new_v4());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(mut file) => {
            file.write_all(id.as_bytes())?;
            file.sync_all()?;
            Ok(id)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = fs::read_to_string(&path)?;
            validate_host_id(existing.trim())
        }
        Err(error) => Err(error).with_context(|| format!("failed to create {}", path.display())),
    }
}

fn validate_host_id(value: &str) -> Result<String> {
    let uuid = value
        .strip_prefix("urn:uuid:")
        .context("stored ChatGPT host ID has an unsupported format")?;
    Uuid::parse_str(uuid).context("stored ChatGPT host ID is invalid")?;
    Ok(value.to_string())
}

fn open_system_browser(url: &str) -> bool {
    #[cfg(target_os = "windows")]
    let result = Command::new("rundll32.exe")
        .arg("url.dll,FileProtocolHandler")
        .arg(url)
        .spawn();
    #[cfg(target_os = "macos")]
    let result = Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let result = Command::new("xdg-open").arg(url).spawn();
    result.is_ok()
}
