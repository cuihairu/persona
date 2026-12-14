use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    process::Command,
    sync::Arc,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use axum::{
    extract::{Query, State},
    response::Html,
    routing::get,
    Router,
};
use chrono::{Duration as ChronoDuration, Utc};
use fs2::FileExt;
use openidconnect::{
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    AuthorizationCode, ClientId, CsrfToken, IssuerUrl, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, RedirectUrl, Scope, TokenResponse,
};
use persona_core::{
    models::{ApiKeyData, CredentialData, CredentialType, SecurityLevel},
    Identity, PersonaService,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{oneshot, Mutex},
    time::timeout,
};
use uuid::Uuid;

use crate::{config::CliConfig, utils::prompt::PromptUi};

const ISSUER: &str = "https://auth.openai.com";
const RESOURCE: &str = "https://api.openai.com/v1";
const DYNAMIC_CLIENT_ID: &str = "dynamic_agent_client";
const DIRECT_PLAN_SCOPE: &str = "chatgpt.tokens.use.direct";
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
        return (axum::http::StatusCode::BAD_REQUEST, Html("Missing OAuth state. Return to Persona and try again."));
    };
    let expected_hash = Sha256::digest(state.expected_state.as_bytes());
    let received_hash = Sha256::digest(received_state.as_bytes());
    if expected_hash.as_slice().ct_eq(received_hash.as_slice()).unwrap_u8() != 1 {
        return (axum::http::StatusCode::BAD_REQUEST, Html("OAuth state did not match. Return to Persona and try again."));
    }

    let mut sender = state.sender.lock().await;
    if let Some(sender) = sender.take() {
        let _ = sender.send(CallbackResult {
            code: query.code,
            client_id: query.client_id,
            error: query.error,
        });
        (axum::http::StatusCode::OK, Html("ChatGPT sign-in completed. You can close this page and return to Persona."))
    } else {
        (axum::http::StatusCode::GONE, Html("This sign-in request has already been used."))
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct ChatGptPrivateMetadata {
    version: u8,
    client_id: String,
    refresh_token: String,
    subject: String,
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

struct ExistingCredential {
    id: Uuid,
    identity_id: Uuid,
    metadata: ChatGptPrivateMetadata,
}

pub(super) async fn login(
    config: &CliConfig,
    ui: &dyn PromptUi,
    identity_ref: &str,
    credential_id: Option<Uuid>,
) -> Result<()> {
    let existing = if let Some(id) = credential_id {
        let service = crate::commands::secrets::open_unlocked(config, ui).await?;
        let identity = resolve_identity(&service, identity_ref).await?;
        let credential = service
            .get_credential(&id)
            .await?
            .with_context(|| format!("credential {id} was not found"))?;
        if credential.identity_id != identity.id || credential.credential_type != CredentialType::ApiKey {
            bail!("the selected credential must be an API Key in the requested Persona identity");
        }
        let data = service
            .get_credential_data(&id)
            .await?
            .context("selected credential has no secret data")?;
        let CredentialData::ApiKey(data) = data else {
            bail!("selected credential is not an API Key payload");
        };
        let metadata: ChatGptPrivateMetadata = serde_json::from_str(
            data.api_secret
                .as_deref()
                .context("selected API Key is not a Persona ChatGPT authorization")?,
        )
        .context("selected credential contains invalid ChatGPT authorization metadata")?;
        if metadata.version != 1 {
            bail!("selected ChatGPT credential uses an unsupported metadata version");
        }
        Some(ExistingCredential {
            id,
            identity_id: identity.id,
            metadata,
        })
    } else {
        None
    };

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
        .map(|credential| credential.metadata.client_id.as_str())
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
        .add_scope(Scope::new("openid".into()))
        .add_scope(Scope::new("profile".into()))
        .add_scope(Scope::new("email".into()))
        .add_scope(Scope::new("offline_access".into()))
        .add_scope(Scope::new("resource.invoke".into()))
        .add_scope(Scope::new(DIRECT_PLAN_SCOPE.into()))
        .add_extra_param("resource", RESOURCE)
        .add_extra_param("ext_agent_host_id", &host_id);
    if existing.is_some() {
        // Omit id_token_hint so an ID token is never placed in the system-browser URL.
        // The user selects the account; the freshly validated subject must match below.
    } else {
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
        println!("Open this URL to authorize ChatGPT plan usage:\n{}", authorize_url);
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
    let code = callback.code.context("OAuth callback did not include an authorization code")?;
    let issued_client_id = if let Some(existing) = &existing {
        if callback
            .client_id
            .as_ref()
            .is_some_and(|client_id| client_id != &existing.metadata.client_id)
        {
            bail!("ChatGPT returned a different client ID than the selected credential; sign-in was rejected");
        }
        existing.metadata.client_id.clone()
    } else {
        callback
            .client_id
            .filter(|value| !value.trim().is_empty() && value != DYNAMIC_CLIENT_ID)
            .context("ChatGPT registration callback did not include an issued client ID")?
    };

    let token_client = CoreClient::from_provider_metadata(
        provider,
        ClientId::new(issued_client_id.clone()),
        None,
    )
    .set_redirect_uri(RedirectUrl::new(redirect_uri)?);
    let tokens = token_client
        .exchange_code(AuthorizationCode::new(code))?
        .set_pkce_verifier(verifier)
        .request_async(&http)
        .await
        .context("failed to exchange ChatGPT authorization code")?;

    let id_token = tokens
        .id_token()
        .context("ChatGPT token response did not include an ID token")?;
    let claims = id_token
        .claims(&token_client.id_token_verifier(), &nonce)
        .context("ChatGPT ID token validation failed")?;
    let subject = claims.subject().as_str().to_string();
    if existing
        .as_ref()
        .is_some_and(|credential| credential.metadata.subject != subject)
    {
        bail!("the ChatGPT account did not match the selected Persona credential; credentials were not changed");
    }
    let scopes = tokens
        .scopes()
        .context("ChatGPT token response did not report granted scopes")?;
    let scope_names: Vec<String> = scopes.iter().map(|scope| scope.as_str().to_string()).collect();
    if !scope_names.iter().any(|scope| scope == DIRECT_PLAN_SCOPE) {
        bail!("ChatGPT sign-in succeeded, but plan usage was not authorized; no credential was saved");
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
    let private_metadata = serde_json::to_string(&ChatGptPrivateMetadata {
        version: 1,
        client_id: issued_client_id,
        refresh_token,
        subject: subject.clone(),
    })?;
    let expires_at = Utc::now()
        + ChronoDuration::from_std(expires_in)
            .context("ChatGPT returned an invalid access-token lifetime")?;

    let service = crate::commands::secrets::open_unlocked(config, ui).await?;
    let identity = resolve_identity(&service, identity_ref).await?;
    if existing
        .as_ref()
        .is_some_and(|credential| credential.identity_id != identity.id)
    {
        bail!("the selected Persona identity changed during sign-in; credentials were not changed");
    }
    let subject_fingerprint = hex::encode(Sha256::digest(subject.as_bytes()));
    let credential_name = format!("ChatGPT plan {}", &subject_fingerprint[..10]);
    let data = CredentialData::ApiKey(ApiKeyData {
        api_key: access_token,
        api_secret: Some(private_metadata),
        token: None,
        permissions: scope_names,
        expires_at: Some(expires_at),
    });
    let credential_id = if let Some(existing) = existing {
        service
            .update_credential_data(&existing.id, &data)
            .await
            .context("failed to update ChatGPT authorization in the Persona vault")?
            .id
    } else {
        service
            .create_credential(
                identity.id,
                credential_name.clone(),
                CredentialType::ApiKey,
                SecurityLevel::Critical,
                &data,
            )
            .await
            .context("failed to save ChatGPT authorization in the Persona vault")?
            .id
    };

    println!("Saved ChatGPT plan authorization in identity {:?}.", identity.name);
    println!("Credential: {} ({})", credential_name, credential_id);
    println!("The access and refresh tokens are encrypted in Persona; no token was printed or written to the AI profile.");
    Ok(())
}

pub(super) async fn run_profile(
    config: &CliConfig,
    ui: &dyn PromptUi,
    credential_ref: &str,
    model: Option<&str>,
    command: &[std::ffi::OsString],
) -> Result<()> {
    let (identity_id, credential_id) = parse_stable_api_key_ref(credential_ref)?;
    let service = crate::commands::secrets::open_unlocked(config, ui).await?;
    let identity = service
        .get_identity(&identity_id)
        .await?
        .context("ChatGPT profile Persona identity was not found")?;
    let credential = service
        .get_credential(&credential_id)
        .await?
        .context("ChatGPT profile credential was not found")?;
    if credential.identity_id != identity.id || credential.credential_type != CredentialType::ApiKey {
        bail!("ChatGPT profile must reference an API Key credential in the selected Persona identity");
    }

    let access_token = fresh_access_token(&service, credential_id).await?;
    let command = codex_app_server_command(command, model)?;
    crate::commands::secrets::run_ai_with_resolved_env(
        &[("ACCESS_TOKEN".to_string(), access_token)],
        &command,
    )
    .await
}

fn parse_stable_api_key_ref(value: &str) -> Result<(Uuid, Uuid)> {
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

async fn fresh_access_token(service: &PersonaService, credential_id: Uuid) -> Result<String> {
    let current = read_chatgpt_data(service, credential_id).await?;
    if is_fresh(&current) {
        return Ok(current.api_key);
    }

    let _refresh_lock = acquire_refresh_lock().await?;
    // A competing Persona process may have refreshed the rotating token while this process waited.
    let mut current = read_chatgpt_data(service, credential_id).await?;
    if is_fresh(&current) {
        return Ok(current.api_key);
    }
    let mut metadata: ChatGptPrivateMetadata = serde_json::from_str(
        current
            .api_secret
            .as_deref()
            .context("ChatGPT credential is missing refresh metadata")?,
    )
    .context("ChatGPT credential refresh metadata is invalid")?;
    if metadata.version != 1 {
        bail!("ChatGPT credential uses an unsupported metadata version");
    }

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .context("failed to create ChatGPT refresh client")?;
    let response = http
        .post("https://auth.openai.com/api/accounts/oauth/token")
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", metadata.client_id.as_str()),
            ("refresh_token", metadata.refresh_token.as_str()),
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
        bail!("ChatGPT credential refresh failed (HTTP {status}); no fallback billing path was used");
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
        current.permissions = scopes.into_iter().map(str::to_string).collect();
    } else if !current.permissions.iter().any(|scope| scope == DIRECT_PLAN_SCOPE)
        || !current.permissions.iter().any(|scope| scope == "offline_access")
    {
        bail!("ChatGPT credential does not record the required plan-use and refresh scopes");
    }

    metadata.refresh_token = response.refresh_token;
    current.api_key = response.access_token;
    current.api_secret = Some(serde_json::to_string(&metadata)?);
    current.expires_at = Some(
        Utc::now()
            + ChronoDuration::seconds(
                i64::try_from(response.expires_in)
                    .context("ChatGPT returned an invalid token lifetime")?,
            ),
    );
    let updated = CredentialData::ApiKey(current);
    service
        .update_credential_data(&credential_id, &updated)
        .await
        .context("failed to store the rotated ChatGPT refresh token in Persona")?;
    read_chatgpt_data(service, credential_id)
        .await
        .map(|data| data.api_key)
}

async fn read_chatgpt_data(service: &PersonaService, credential_id: Uuid) -> Result<ApiKeyData> {
    let data = service
        .get_credential_data(&credential_id)
        .await?
        .context("ChatGPT API Key credential has no encrypted data")?;
    let CredentialData::ApiKey(data) = data else {
        bail!("ChatGPT profile credential payload is not an API Key");
    };
    if data.api_key.is_empty() {
        bail!("ChatGPT credential has an empty access token");
    }
    let metadata: ChatGptPrivateMetadata = serde_json::from_str(
        data.api_secret
            .as_deref()
            .context("ChatGPT credential is missing private metadata")?,
    )
    .context("ChatGPT credential private metadata is invalid")?;
    if metadata.version != 1 || metadata.client_id.trim().is_empty() || metadata.subject.trim().is_empty() {
        bail!("ChatGPT credential private metadata is incomplete");
    }
    Ok(data)
}

fn is_fresh(data: &ApiKeyData) -> bool {
    data.expires_at
        .is_some_and(|expires| expires > Utc::now() + ChronoDuration::minutes(2))
}

async fn acquire_refresh_lock() -> Result<File> {
    tokio::task::spawn_blocking(|| {
        let home = dirs::home_dir().context("could not determine home directory")?;
        let directory = home.join(".persona");
        fs::create_dir_all(&directory)
            .with_context(|| format!("failed to create {}", directory.display()))?;
        let path = directory.join("chatgpt-refresh.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        file.lock_exclusive()
            .with_context(|| format!("failed to lock {}", path.display()))?;
        Ok::<File, anyhow::Error>(file)
    })
    .await
    .context("ChatGPT refresh lock task failed")?
}

fn codex_app_server_command(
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
        ("model_provider", toml::Value::String("openai_chatgpt_plan".into())),
        ("model_providers.openai_chatgpt_plan.name", toml::Value::String("ChatGPT plan".into())),
        ("model_providers.openai_chatgpt_plan.base_url", toml::Value::String(RESOURCE.into())),
        ("model_providers.openai_chatgpt_plan.env_key", toml::Value::String("ACCESS_TOKEN".into())),
        ("model_providers.openai_chatgpt_plan.wire_api", toml::Value::String("responses".into())),
        ("model_providers.openai_chatgpt_plan.requires_openai_auth", toml::Value::Boolean(false)),
        ("model_providers.openai_chatgpt_plan.supports_websockets", toml::Value::Boolean(false)),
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

async fn resolve_identity(service: &PersonaService, identity_ref: &str) -> Result<Identity> {
    let identity = if let Ok(id) = identity_ref.parse::<Uuid>() {
        service.get_identity(&id).await?
    } else {
        service.get_identity_by_name(identity_ref).await?
    };
    identity.with_context(|| format!("Persona identity {identity_ref:?} was not found"))
}

fn load_or_create_host_id() -> Result<String> {
    let home = dirs::home_dir().context("could not determine home directory")?;
    let directory = home.join(".persona");
    let path = directory.join("chatgpt-host-id");
    match fs::read_to_string(&path) {
        Ok(existing) => return validate_host_id(existing.trim()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("failed to read {}", path.display())),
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
