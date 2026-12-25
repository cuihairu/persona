//! Server binary entry point: logging, bind address resolution and serving.
//!
//! Process startup cannot run under a test harness; this file is excluded
//! from coverage measurement via `--ignore-filename-regex`. Router and
//! handlers live in the library target and are unit-tested there.

use base64::Engine as _;
use persona_server::auth::AuthTokens;
use persona_server::build_router;
use persona_server::db::{DbConfig, DbEngine};
use persona_server::metrics::Metrics;
use persona_server::state::{self, AppState};
use persona_shared::logging::RedactedLoggerBuilder;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn, Level};

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();

    // Initialize tracing
    RedactedLoggerBuilder::new(Level::INFO)
        .include_target(true)
        .init()
        .expect("failed to initialize logging");

    // The server-side event database (unrelated to core's identity database); migrated
    // right at startup. PERSONA_SERVER_DB_URL selects sqlite/postgres/mysql;
    // PERSONA_SERVER_DB remains a backwards-compatible SQLite path alias.
    let db_config =
        DbConfig::from_env("./persona-server.db").expect("invalid server database configuration");
    db_config
        .ensure_backend_compiled()
        .expect("requested database backend is not compiled into this binary");
    let is_sqlite = db_config.engine == DbEngine::Sqlite;
    let db_path = db_config.url.clone();
    info!(url = %db_config.redacted_url(), "connecting to server database");
    let pool = state::connect_db(&db_config)
        .await
        .expect("failed to open server database");
    state::run_migrations(&pool)
        .await
        .expect("failed to run server migrations");

    // fail-closed: multi-device tokens take precedence
    // (PERSONA_SERVER_TOKENS="laptop:tok1,..."); the legacy PERSONA_SERVER_TOKEN is
    // accepted as the "default" device; with neither configured, /api is disabled
    // entirely. TOKENS configured but malformed => startup fails immediately (a
    // half-usable state is not allowed).
    let auth = match std::env::var("PERSONA_SERVER_TOKENS") {
        Ok(spec) if !spec.is_empty() => Some(
            AuthTokens::parse(&spec)
                .expect("PERSONA_SERVER_TOKENS 格式非法（应为 name:token,name:token）"),
        ),
        _ => match std::env::var("PERSONA_SERVER_TOKEN") {
            Ok(token) if !token.is_empty() => {
                warn!("PERSONA_SERVER_TOKEN 是 legacy 配置：建议迁移到多设备令牌 PERSONA_SERVER_TOKENS");
                Some(AuthTokens::single(&token))
            }
            _ => {
                warn!("PERSONA_SERVER_TOKENS / PERSONA_SERVER_TOKEN 均未设置：/api/v1 已禁用（fail-closed）");
                None
            }
        },
    };

    // Backup on-disk directory: defaults to backups/ next to the database (inside a
    // container, that is /data/backups).
    let backup_dir = std::env::var("PERSONA_SERVER_BACKUP_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if !is_sqlite {
                return PathBuf::from("./backups");
            }
            let path = db_path
                .strip_prefix("sqlite://")
                .or_else(|| db_path.strip_prefix("sqlite:"))
                .unwrap_or(&db_path)
                .split('?')
                .next()
                .unwrap_or(&db_path);
            Path::new(path)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default()
                .join("backups")
        });
    std::fs::create_dir_all(&backup_dir).expect("failed to create backup directory");
    let backup_max_versions: usize = std::env::var("PERSONA_SERVER_BACKUP_MAX_VERSIONS")
        .ok()
        .map(|value| {
            value
                .parse()
                .expect("PERSONA_SERVER_BACKUP_MAX_VERSIONS must be a non-negative integer")
        })
        .unwrap_or(0);
    // Retention policies (0 = no cleanup = the default): the oplog window must cover the
    // slowest device's offline cycle (E2EE_SYNC_DESIGN §11-3); the events window follows
    // the SIEM harvesting cadence.
    let oplog_retention_days: u32 = std::env::var("PERSONA_SERVER_OPS_RETENTION_DAYS")
        .ok()
        .map(|value| {
            value
                .parse()
                .expect("PERSONA_SERVER_OPS_RETENTION_DAYS must be a non-negative integer")
        })
        .unwrap_or(0);
    let events_retention_days: u32 = std::env::var("PERSONA_SERVER_EVENTS_RETENTION_DAYS")
        .ok()
        .map(|value| {
            value
                .parse()
                .expect("PERSONA_SERVER_EVENTS_RETENTION_DAYS must be a non-negative integer")
        })
        .unwrap_or(0);

    let app_state = AppState::new(
        pool,
        auth,
        Arc::new(Metrics::new(chrono::Utc::now().timestamp())),
    )
    .with_backup_settings(backup_dir, backup_max_versions)
    .with_retention_settings(oplog_retention_days, events_retention_days);

    // Instance admin surface (ADMIN-001): PERSONA_ADMIN_TOKEN guards
    // /api/v1/admin/*; unset/empty = the surface stays disabled (fail-closed).
    let app_state = match std::env::var("PERSONA_ADMIN_TOKEN") {
        Ok(token) if !token.trim().is_empty() => {
            info!("PERSONA_ADMIN_TOKEN set: /api/v1/admin/* enabled");
            app_state.with_admin_token(token.trim())
        }
        _ => {
            info!(
                "PERSONA_ADMIN_TOKEN unset: admin token rail off (OIDC/Passkey rail needs Super-Admin grants or PERSONA_ADMIN_ACCOUNTS)"
            );
            app_state
        }
    };
    let admin_accounts_raw = std::env::var("PERSONA_ADMIN_ACCOUNTS").unwrap_or_default();
    let admin_accounts: Vec<&str> = admin_accounts_raw.split(',').collect();
    let app_state = app_state.with_admin_accounts(&admin_accounts);

    // OIDC provider face (docs/src/zh/design/oidc-provider.md). Issuer unset
    // = the face stays disabled (fail-closed 503 on all /oidc + /.well-known
    // routes). Auto-approve defaults OFF: registrations wait for operator
    // review under the zero-trust posture.
    let app_state = match std::env::var("PERSONA_OIDC_ISSUER") {
        Ok(issuer) if !issuer.trim().is_empty() => {
            let auto_approve = std::env::var("PERSONA_OIDC_AUTO_APPROVE")
                .map(|v| v.eq_ignore_ascii_case("1") || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            info!(
                issuer = %issuer,
                auto_approve,
                "OIDC provider face enabled"
            );
            app_state.with_oidc(issuer.trim(), auto_approve)
        }
        _ => {
            info!("PERSONA_OIDC_ISSUER unset: OIDC provider face disabled (fail-closed)");
            app_state
        }
    };

    // Login awareness (PERSONA-DEVALERT-001): an optional Herald gateway for
    // NOTICE/ALERT fan-out. URL unset = ledger only, notifications off.
    let app_state = match std::env::var("PERSONA_HERALD_URL") {
        Ok(url) if !url.trim().is_empty() => {
            let channels = std::env::var("PERSONA_HERALD_CHANNELS")
                .unwrap_or_else(|_| "log".to_string())
                .split(',')
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect::<Vec<_>>();
            let api_key = std::env::var("PERSONA_HERALD_API_KEY")
                .ok()
                .filter(|k| !k.trim().is_empty());
            info!(
                herald = %url.trim(),
                channels = ?channels,
                "login-awareness notifications enabled (NOTICE/ALERT fan-out)"
            );
            app_state.with_herald(url.trim(), channels, api_key)
        }
        _ => {
            info!("PERSONA_HERALD_URL unset: login ledger active, notifications off");
            app_state
        }
    };

    // SMTP mail subsystem (DR-10, MT-RT-001b): PERSONA_SMTP_* configuration.
    // HOST unset = mail disabled (fail-closed). Invalid config = startup fails.
    let app_state = match persona_server::mail::SmtpConfig::from_env() {
        Ok(Some(config)) => {
            info!(config = %config.logged_config(), "SMTP mail subsystem enabled");
            app_state.with_smtp(config)
        }
        Ok(None) => {
            info!("PERSONA_SMTP_HOST unset: SMTP mail subsystem disabled (fail-closed)");
            app_state
        }
        Err(e) => {
            panic!("invalid SMTP configuration: {e}");
        }
    };

    // DR-10 TOTP 2FA (MT-RT-001c): PERSONA_SERVER_SECRET_KEY is the base64
    // AES-256-GCM key protecting stored TOTP shared secrets. Unset = TOTP
    // enrollment is refused (fail-closed, never plaintext); a set-but-invalid
    // value fails startup, matching the SMTP discipline.
    let app_state = match std::env::var("PERSONA_SERVER_SECRET_KEY") {
        Ok(raw) if !raw.trim().is_empty() => {
            let key: [u8; 32] = base64::engine::general_purpose::STANDARD
                .decode(raw.trim())
                .expect("PERSONA_SERVER_SECRET_KEY must be base64")
                .try_into()
                .expect("PERSONA_SERVER_SECRET_KEY must decode to exactly 32 bytes");
            info!("PERSONA_SERVER_SECRET_KEY set: server-side TOTP 2FA enabled");
            app_state.with_totp_key(&key)
        }
        _ => {
            info!("PERSONA_SERVER_SECRET_KEY unset: TOTP enrollment refused (fail-closed)");
            app_state
        }
    };

    // DR-10 YubiKey OTP 2FA (MT-RT-001e): YubiCloud-compatible validation.
    // Keyless configuration is a sane default (unsigned requests against
    // YubiCloud); a half-set API key pair fails startup, matching SMTP.
    let app_state = match persona_server::yubikey::YubikeyConfig::from_env() {
        Ok(config) => {
            info!(config = %config.logged_config(), "YubiKey OTP 2FA enabled");
            app_state.with_yubikey(config)
        }
        Err(e) => {
            panic!("invalid YubiKey configuration: {e}");
        }
    };

    // DR-10 Duo Security 2FA (MT-RT-001e): Duo Auth API v2. All three of
    // PERSONA_DUO_IKEY/SKEY/HOST set together = enabled; none = disabled
    // (fail-closed); a partial set fails startup, matching SMTP.
    let app_state = match persona_server::duo::DuoConfig::from_env() {
        Ok(Some(config)) => {
            info!(config = %config.logged_config(), "Duo Security 2FA enabled");
            app_state.with_duo(config)
        }
        Ok(None) => {
            info!("PERSONA_DUO_HOST unset: Duo Security 2FA disabled (fail-closed)");
            app_state
        }
        Err(e) => {
            panic!("invalid Duo configuration: {e}");
        }
    };

    // MT-IAM-001b enterprise SSO (the OIDC relying party): PERSONA_SSO_ISSUER
    // + PERSONA_SSO_CLIENT_ID + PERSONA_SSO_REDIRECT_URI must be set together
    // (a partial set is a startup error); PERSONA_SSO_CLIENT_SECRET is
    // optional (unset = a public client). All four unset = the SSO surface
    // stays disabled (fail-closed 503 on /api/v1/auth/sso/*).
    let app_state = match persona_server::sso::SsoConfig::from_env() {
        Ok(Some(config)) => {
            info!(
                config = %config.logged_config(),
                "enterprise SSO (OIDC relying party) enabled"
            );
            app_state.with_sso(persona_server::sso::SsoClient::new(config))
        }
        Ok(None) => {
            info!("PERSONA_SSO_ISSUER unset: enterprise SSO disabled (fail-closed 503)");
            app_state
        }
        Err(e) => panic!("invalid enterprise SSO configuration: {e}"),
    };

    // Send cleanup (MT-COLLAB-001, DR-7): the background task that expires Sends
    // past their deletion_date and removes their orphan files. Always on — an
    // expired link must not keep its ciphertext alive forever. The interval is
    // configurable for deployments that prefer a slower sweep.
    let send_cleanup_secs: u64 = std::env::var("PERSONA_SERVER_SEND_CLEANUP_INTERVAL_SECS")
        .ok()
        .map(|value| {
            value
                .parse()
                .expect("PERSONA_SERVER_SEND_CLEANUP_INTERVAL_SECS must be a positive integer")
        })
        .unwrap_or(300);
    persona_server::build_router_sends_cleanup(&app_state, send_cleanup_secs);

    // Configurable bind address (0.0.0.0 for containers, 127.0.0.1 for local dev)
    let host = std::env::var("PERSONA_SERVER_HOST").unwrap_or_else(|_| "0.0.0.0".into());
    let port: u16 = std::env::var("PERSONA_SERVER_PORT")
        .unwrap_or_else(|_| "3000".into())
        .parse()
        .expect("PERSONA_SERVER_PORT must be a valid port number");

    let addr: SocketAddr = format!("{}:{}", host, port)
        .parse()
        .expect("invalid bind address");

    info!("Persona server listening on {}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    // ConnectInfo is always present in this production entrypoint, so the
    // login-awareness ledger records the real socket peer address. The
    // X-Forwarded-For / X-Real-IP fallback inside the peer guard is only
    // reachable for embedded/test callers without connect info; behind a
    // reverse proxy the ledger sees the proxy's address (device-level
    // signal only — degradation registered in THREAT_MODEL.md).
    axum::serve(
        listener,
        build_router(app_state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}
