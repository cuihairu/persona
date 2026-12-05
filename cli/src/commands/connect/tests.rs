use super::serve::*;

use super::tokens::*;

use super::*;

use crate::utils::prompt::scripted::ScriptedUi;

use persona_core::models::{IdentityType, Workspace};

use persona_core::storage::WorkspaceRepository;

use persona_core::Repository;

/// The process env is a single slot: serialized through the global lock shared
/// with the env tests of bridge/switch/ssh/backup/travel (poison recovery prevents cascades).
fn env_guard() -> std::sync::MutexGuard<'static, ()> {
    crate::commands::bridge::tests::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

struct EnvVar(&'static str);

impl EnvVar {
    fn set(name: &'static str, value: &str) -> Self {
        std::env::set_var(name, value);
        Self(name)
    }
}

impl Drop for EnvVar {
    fn drop(&mut self) {
        std::env::remove_var(self.0);
    }
}

fn config_for(dir: &tempfile::TempDir) -> CliConfig {
    let mut config = CliConfig::default();
    config.workspace.path = dir.path().to_path_buf();
    config
}

/// Build a vault with a master user (one identity plus one password credential).
async fn seeded_workspace() -> (tempfile::TempDir, CliConfig) {
    let dir = tempfile::tempdir().unwrap();
    let config = config_for(&dir);
    let db = Database::from_file(config.get_database_path())
        .await
        .unwrap();
    db.migrate().await.unwrap();
    WorkspaceRepository::new(db.clone())
        .create(&Workspace::new(
            dir.path().to_path_buf(),
            "test".to_string(),
        ))
        .await
        .unwrap();
    let mut service = crate::commands::service::new_service(db).await.unwrap();
    service.initialize_user("master-pin").await.unwrap();
    let identity = service
        .create_identity("work".to_string(), IdentityType::Work)
        .await
        .unwrap();
    service
        .create_credential(
            identity.id,
            "login".to_string(),
            persona_core::models::CredentialType::Password,
            persona_core::models::SecurityLevel::High,
            &persona_core::models::CredentialData::Password(
                persona_core::models::PasswordCredentialData {
                    password: "secret".to_string(),
                    email: None,
                    security_questions: vec![],
                },
            ),
        )
        .await
        .unwrap();
    (dir, config)
}

fn create_args(label: &str, identities: &[&str], types: &[&str]) -> ConnectArgs {
    create_args_with_ttl(label, identities, types, None)
}

fn create_args_with_ttl(
    label: &str,
    identities: &[&str],
    types: &[&str],
    expires_in: Option<&str>,
) -> ConnectArgs {
    ConnectArgs {
        command: ConnectCommand::Token {
            command: TokenCommand::Create {
                label: label.to_string(),
                identities: identities.iter().map(|s| s.to_string()).collect(),
                item_types: types.iter().map(|s| s.to_string()).collect(),
                expires_in: expires_in.map(|s| s.to_string()),
            },
        },
    }
}

async fn token_rows(config: &CliConfig) -> Vec<persona_core::connect::ConnectTokenRow> {
    let db = Database::from_file(config.get_database_path())
        .await
        .unwrap();
    persona_core::storage::ConnectTokenRepository::new(db)
        .list_all()
        .await
        .unwrap()
}

async fn audit_count(config: &CliConfig, action: &str) -> i64 {
    let db = Database::from_file(config.get_database_path())
        .await
        .unwrap();
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(1) FROM audit_logs WHERE action = '{action}'"
    )))
    .fetch_one(db.pool())
    .await
    .unwrap()
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn create_shows_plaintext_once_and_persists_hashed_row() {
    let _guard = env_guard();
    let _pw = EnvVar::set("PERSONA_MASTER_PASSWORD", "master-pin");
    let (_dir, config) = seeded_workspace().await;

    let ui = ScriptedUi::new();
    execute_with(create_args("ci", &[], &[]), &config, &ui)
        .await
        .unwrap();

    // The vault holds only the hashed rows; the plaintext pconn_ is never stored
    let rows = token_rows(&config).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].hash.len(), 64);
    assert!(!rows[0].hash.contains("pconn_"));
    assert_eq!(rows[0].fingerprint.len(), 16);
    assert!(rows[0].scope.identities.is_empty(), "缺省 = 全部身份");
    assert!(rows[0].scope.item_types.is_empty(), "缺省 = 全部类型");
    assert_eq!(audit_count(&config, "connect_token_created").await, 1);
    assert!(rows[0].expires_at.is_none(), "缺省 = 永不过期");
}

/// `--expires-in` parsing: <positive integer><s|m|h|d>; zero/negative/empty digits/
/// unknown units/overflow are all rejected.
#[test]
fn expires_in_parses_units_and_rejects_bad_input() {
    assert_eq!(parse_expires_in("45s").unwrap().num_seconds(), 45);
    assert_eq!(parse_expires_in("30m").unwrap().num_seconds(), 1800);
    assert_eq!(parse_expires_in("12h").unwrap().num_seconds(), 43200);
    assert_eq!(parse_expires_in("30d").unwrap().num_seconds(), 2_592_000);

    for bad in ["", "d", "0d", "-5h", "1x", "1h30m", "99999999999999999999d"] {
        assert!(parse_expires_in(bad).is_err(), "{bad:?} must be rejected");
    }
}

/// Created with `--expires-in`: the row's expires_at lands about 1h in the future (± tolerance);
/// the plaintext-row-not-stored semantics are unchanged.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn create_with_expires_in_persists_future_expiry() {
    let _guard = env_guard();
    let _pw = EnvVar::set("PERSONA_MASTER_PASSWORD", "master-pin");
    let (_dir, config) = seeded_workspace().await;

    execute_with(
        create_args_with_ttl("ttl-ci", &[], &[], Some("1h")),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .unwrap();

    let rows = token_rows(&config).await;
    assert_eq!(rows.len(), 1);
    let expires_at = rows[0].expires_at.expect("expiry must be persisted");
    let delta = expires_at - chrono::Utc::now();
    assert!(
        delta.num_seconds() > 3500 && delta.num_seconds() <= 3600,
        "expiry should be ~1h ahead, got {delta:?}"
    );
}

/// A bad duration is rejected before unlocking (no PERSONA_MASTER_PASSWORD is set:
/// if execution actually reached unlock it would stall on ScriptedUi or fail with a
/// different error; an error containing invalid duration proves the parameter gate
/// precedes the password prompt).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn create_with_bad_duration_fails_before_prompt() {
    let _guard = env_guard();
    let (_dir, config) = seeded_workspace().await;

    let err = execute_with(
        create_args_with_ttl("bad", &[], &[], Some("1x")),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("invalid duration"), "{err}");
    assert!(
        token_rows(&config).await.is_empty(),
        "no row must be written"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn create_with_scopes_narrows_and_rejects_bad_input() {
    let _guard = env_guard();
    let _pw = EnvVar::set("PERSONA_MASTER_PASSWORD", "master-pin");
    let (_dir, config) = seeded_workspace().await;

    execute_with(
        create_args("scoped", &["work"], &["password", "totp"]),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .unwrap();
    let rows = token_rows(&config).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].scope.item_types.len(), 2);
    assert_eq!(rows[0].scope.identities.len(), 1);

    // Unknown identity: bail without leaving a half-built token
    let err = execute_with(
        create_args("x", &["ghost"], &[]),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("not found"), "{err}");
    assert_eq!(token_rows(&config).await.len(), 1);

    // Illegal type vocabulary
    let err = execute_with(
        create_args("y", &[], &["passkey"]),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("unknown item type"), "{err}");
    assert_eq!(token_rows(&config).await.len(), 1);
}

/// `connect token list`: the empty-list branch plus the full print paths of the
/// active/revoked and never-used/revoked-at status lines.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn list_tokens_renders_empty_and_populated_states() {
    let _guard = env_guard();
    let _pw = EnvVar::set("PERSONA_MASTER_PASSWORD", "master-pin");
    let (_dir, config) = seeded_workspace().await;

    let list_args = || ConnectArgs {
        command: ConnectCommand::Token {
            command: TokenCommand::List,
        },
    };

    // Empty vault: takes the "(none)" early-exit branch
    execute_with(list_args(), &config, &ScriptedUi::new())
        .await
        .unwrap();

    // Two tokens, one revoked: covers both the active and revoked status lines
    execute_with(create_args("alpha", &[], &[]), &config, &ScriptedUi::new())
        .await
        .unwrap();
    execute_with(create_args("beta", &[], &[]), &config, &ScriptedUi::new())
        .await
        .unwrap();
    let rows = token_rows(&config).await;
    assert_eq!(rows.len(), 2);
    execute_with(
        ConnectArgs {
            command: ConnectCommand::Token {
                command: TokenCommand::Revoke {
                    target: rows[0].fingerprint.clone(),
                },
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .unwrap();

    execute_with(list_args(), &config, &ScriptedUi::new())
        .await
        .unwrap();
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn list_and_revoke_by_id_or_fingerprint() {
    let _guard = env_guard();
    let _pw = EnvVar::set("PERSONA_MASTER_PASSWORD", "master-pin");
    let (_dir, config) = seeded_workspace().await;

    execute_with(create_args("a", &[], &[]), &config, &ScriptedUi::new())
        .await
        .unwrap();
    execute_with(create_args("b", &[], &[]), &config, &ScriptedUi::new())
        .await
        .unwrap();

    // Revoke by fingerprint (the list shows fingerprints)
    let fp = token_rows(&config).await[0].fingerprint.clone();
    execute_with(
        ConnectArgs {
            command: ConnectCommand::Token {
                command: TokenCommand::Revoke { target: fp },
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .unwrap();
    let rows = token_rows(&config).await;
    assert!(rows[0].revoked_at.is_some());
    assert!(rows[1].revoked_at.is_none());

    // Revoke by UUID + idempotency
    let id = rows[1].id;
    for _ in 0..2 {
        execute_with(
            ConnectArgs {
                command: ConnectCommand::Token {
                    command: TokenCommand::Revoke {
                        target: id.to_string(),
                    },
                },
            },
            &config,
            &ScriptedUi::new(),
        )
        .await
        .unwrap();
    }
    assert!(token_rows(&config).await[1].revoked_at.is_some());
    // An idempotent repeat (false) does not re-audit: 1 fingerprint entry + 1 first UUID entry
    assert_eq!(audit_count(&config, "connect_token_revoked").await, 2);

    // Unknown target
    let err = execute_with(
        ConnectArgs {
            command: ConnectCommand::Token {
                command: TokenCommand::Revoke {
                    target: "nope".to_string(),
                },
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("no token with id or fingerprint"),
        "{err}"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn token_commands_require_unlocked_vault() {
    let _guard = env_guard();
    let (_dir, config) = seeded_workspace().await;

    // Wrong master password → auth failure (the SERVICE-side gating semantics are already covered in core/desktop)
    std::env::set_var("PERSONA_MASTER_PASSWORD", "wrong");
    let err = execute_with(create_args("x", &[], &[]), &config, &ScriptedUi::new())
        .await
        .unwrap_err();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    assert!(err.to_string().contains("Authentication failed"), "{err}");
    assert!(token_rows(&config).await.is_empty());
}

/// SIGTERM goes through graceful shutdown (the entrypoint of systemd stop / kill):
/// `shutdown_signal()` installs the OS handler synchronously at construction time
/// (tokio `signal()` semantics), and any subsequent spontaneous SIGTERM is taken
/// over by tokio and returns Ok — instead of the default behavior killing the
/// process outright (which would leave a stale socket on unix). Ctrl-C is kept
/// deliberately lazy in registration (the password prompt's ISIG is still on;
/// taking it over early would swallow the user's cancel key — see the
/// shutdown_signal docs).
#[cfg(unix)]
#[tokio::test]
async fn shutdown_signal_returns_ok_on_sigterm() {
    let fut = shutdown_signal().expect("signal() 构造期应完成注册");
    // Registration finished at construction, so SIGTERM at this moment is taken over by tokio (it will not kill this test process)
    unsafe {
        libc::kill(std::process::id() as i32, libc::SIGTERM);
    }
    let result = fut.await;
    assert!(result.is_ok(), "SIGTERM 应触发关停信号: {result:?}");
}

mod transport;
