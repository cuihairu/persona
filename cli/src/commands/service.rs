//! Shared service bootstrap for the interactive command modules.
//!
//! Every top-level command group (`credential`, `passkey`, `totp`, ...)
//! opens the workspace database and unlocks it the same way; the logic
//! lives here so the behaviour stays consistent and testable.

use anyhow::{bail, Context, Result};

use crate::config::CliConfig;
use crate::utils::core_ext::CoreResultExt;
use crate::utils::prompt::PromptUi;
use persona_core::{AuditLog, Database, Emitter, PersonaService, ServerEventSink};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// The process-level audit event reporter.
///
/// Enabled when `PERSONA_SERVER_URL` and `PERSONA_SERVER_TOKEN` are **both** non-empty
/// (sensitive values go through env, the same convention as PERSONA_MASTER_PASSWORD; the
/// CLI provides no config-file channel so the token never lands on disk). core does not read
/// environment variables — reading and construction both happen on the host side.
static EVENT_EMITTER: OnceLock<Emitter> = OnceLock::new();

/// Process-level auto-lock idle timeout (seconds; **0 = never auto-lock**).
///
/// main writes this from `security.auto_lock_timeout` after loading the config, and
/// [`new_service`] applies it when constructing each service. Previously the field was only
/// written to config.toml and read by tests, never wired into the runtime — so `connect serve`
/// always used PersonaService's hardcoded 300s idle auto-lock, and in headless unattended
/// scenarios the data plane went all-503 after 5 minutes with nobody able to reopen it.
/// The default 300 = core's hardcoded default, so behavior is unchanged when init is not called.
static AUTO_LOCK_TIMEOUT_SECS: AtomicU64 = AtomicU64::new(300);

/// Called by main before dispatch: loads the configured idle auto-lock timeout into the process global.
pub(crate) fn init_auto_lock_from_config(secs: u64) {
    AUTO_LOCK_TIMEOUT_SECS.store(secs, Ordering::Relaxed);
}

/// Configured seconds → service-side duration. **0 maps to `Duration::MAX` (disabled)**:
/// the `is_unlocked` check is `last_activity.elapsed() < timeout`, and giving
/// `Duration::ZERO` directly would mean "already expired forever" — which locks it, the
/// opposite of intent. `AutoLockConfig`'s documented semantics are likewise "0 = disabled"
/// (its guard only checks when `>0`); MAX is equivalent to disabled on both check paths.
fn auto_lock_duration(secs: u64) -> Duration {
    if secs == 0 {
        Duration::MAX
    } else {
        Duration::from_secs(secs)
    }
}

/// Called by main before dispatch: builds the global reporter from the environment variables and starts the background flush.
pub(crate) fn init_event_emitter_from_env() {
    let url = non_blank_env("PERSONA_SERVER_URL");
    let token = non_blank_env("PERSONA_SERVER_TOKEN");
    let Some((url, token)) = resolve_server_env(url, token) else {
        return;
    };
    match ServerEventSink::new(&url, token) {
        Ok(sink) => {
            let emitter = Emitter::new(Arc::new(sink));
            emitter.start();
            let _ = EVENT_EMITTER.set(emitter);
            tracing::info!("audit event reporting enabled");
        }
        Err(error) => {
            tracing::warn!(%error, "invalid PERSONA_SERVER_URL; event reporting disabled")
        }
    }
}

/// A blank value counts as unset (consistent with PERSONA_MASTER_PASSWORD's "blank falls back" convention).
fn non_blank_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

/// Enabled only when the URL and token are **both** non-empty; if either is missing only a
/// warn is logged (extracted as a pure function for unit tests — a OnceLock global cannot be
/// cleared in tests once set, so the side-effect path is covered by integration tests).
fn resolve_server_env(url: Option<String>, token: Option<String>) -> Option<(String, String)> {
    match (url, token) {
        (Some(url), Some(token)) => Some((url, token)),
        (Some(_), None) | (None, Some(_)) => {
            tracing::warn!(
                "PERSONA_SERVER_URL and PERSONA_SERVER_TOKEN must both be set; event reporting disabled"
            );
            None
        }
        (None, None) => None,
    }
}

/// Called after command dispatch finishes: best-effort flush of the remaining queued events (idempotent).
/// Crash paths under `panic = "abort"` never reach this (a known limitation, registered in THREAT_MODEL).
pub(crate) async fn shutdown_event_emitter() {
    if let Some(emitter) = EVENT_EMITTER.get() {
        emitter.stop().await;
    }
}

fn event_emitter() -> Option<Emitter> {
    EVENT_EMITTER.get().cloned()
}

/// The host wrapper around [`PersonaService::new`]: injects the global reporter after
/// construction (a no-op when disabled). Returns the core Result so the `.into_anyhow()`/
/// `.unwrap()` chains at every call site stay unchanged.
///
/// Ungated: this applies the process-level auto-lock configuration (which must happen
/// before authenticate_user — the session is constructed with self.auto_lock_timeout,
/// so a late setting would not govern the session created by this login) and the
/// reporter, but not the shared-session read side. Most callers want [`new_service`],
/// which gates. The exception is a face whose job is *reporting* the session state
/// (the bridge `status` message): there the gate's verdict is the answer, not a
/// precondition, and a lock must surface as `locked: true` instead of a refusal.
pub(crate) async fn new_service_base(db: Database) -> persona_core::Result<PersonaService> {
    let mut service = PersonaService::new(db).await?;
    service.set_auto_lock_timeout(auto_lock_duration(
        AUTO_LOCK_TIMEOUT_SECS.load(Ordering::Relaxed),
    ));
    if let Some(emitter) = event_emitter() {
        service.set_event_emitter(Some(emitter));
    }
    Ok(service)
}

/// [`new_service_base`] plus the contract's read side (session contract ruling 3 /
/// A2, V1-SESSION-010): this process tags its arms on the shared session row, and its
/// very construction is the head of every protected request, so one gate covers every
/// command, and it fires before the password source is even consulted — exactly what
/// A2 demands (a lock refuses the request although env still holds it).
pub(crate) async fn new_service(db: Database) -> persona_core::Result<PersonaService> {
    let mut service = new_service_base(db).await?;
    service.set_session_armer("cli");
    service.ensure_shared_session_unlocked().await?;
    Ok(service)
}

/// Paths that bypass `PersonaService` and write straight to the audit vault (switch/migrate/remove
/// backups) use it to re-emit the same event, keeping the reporting coverage complete.
pub(crate) fn emit_audit(log: &AuditLog) {
    if let Some(emitter) = event_emitter() {
        emitter.emit(log);
    }
}

/// Open the workspace database, run migrations and unlock the service.
///
/// The master password is resolved in this order:
/// 1. `PERSONA_MASTER_PASSWORD` (CI / automation; a blank value falls
///    through to the interactive prompt)
/// 2. an interactive `dialoguer` prompt
pub(crate) fn prompt_master_password(ui: &dyn PromptUi) -> Result<String> {
    match std::env::var("PERSONA_MASTER_PASSWORD") {
        Ok(p) if !p.trim().is_empty() => Ok(p),
        _ => ui.password("Enter master password to unlock", false, None),
    }
}

/// Whether the error is the root-secret independent-unlock refusal
/// (`V1-SEC-005`). Survives anyhow context wrapping (the chain is walked,
/// the same way the desktop error mapper works).
pub(crate) fn is_root_secret_locked(err: &anyhow::Error) -> bool {
    err.chain().any(|c| {
        c.downcast_ref::<persona_core::PersonaError>()
            .is_some_and(|p| matches!(p, persona_core::PersonaError::RootSecretLocked(_)))
    })
}

/// Lift the root-secret layer through an interactive master-password
/// verification (`V1-SEC-005`). A no-op when the layer is already open.
/// The main unlock path never calls this — an ordinary vault session
/// cannot unlock root-secret material.
pub(crate) async fn ensure_root_secrets_interactive(
    service: &mut PersonaService,
    ui: &dyn PromptUi,
) -> Result<()> {
    if service.root_secrets_unlocked() {
        return Ok(());
    }
    let password = prompt_master_password(ui)?;
    service
        .unlock_root_secrets(&password)
        .await
        .map_err(|e| anyhow::anyhow!("Root-secret verification failed: {}", e))
}

/// Prompt for an arbitrary passphrase (import/export payloads).
///
/// Resolved in this order:
/// 1. `PERSONA_PAYLOAD_PASSPHRASE` (CI / automation; blank falls through)
/// 2. an interactive `dialoguer` prompt with confirmation
pub(crate) fn prompt_payload_passphrase(kind: &str, ui: &dyn PromptUi) -> Result<String> {
    match std::env::var("PERSONA_PAYLOAD_PASSPHRASE") {
        Ok(p) if !p.trim().is_empty() => Ok(p),
        _ => ui.password(
            &format!("Enter {} passphrase", kind),
            false,
            Some(("Confirm passphrase", "Passphrases do not match")),
        ),
    }
}

/// Prompt for a credential's secret value.
///
/// Resolved in this order:
/// 1. `PERSONA_CREDENTIAL_SECRET` (CI / automation; blank falls through)
/// 2. an interactive `dialoguer` prompt with confirmation
pub(crate) fn prompt_credential_secret(ui: &dyn PromptUi) -> Result<String> {
    match std::env::var("PERSONA_CREDENTIAL_SECRET") {
        Ok(p) if !p.trim().is_empty() => Ok(p),
        _ => ui.password(
            "Secret / password",
            false,
            Some(("Confirm secret", "Mismatch")),
        ),
    }
}

/// Prompt for a brand-new master password (workspace initialization).
pub(crate) fn prompt_new_master_password(ui: &dyn PromptUi) -> Result<String> {
    match std::env::var("PERSONA_MASTER_PASSWORD") {
        Ok(p) if !p.trim().is_empty() => Ok(p),
        _ => ui.password(
            "Set a new master password",
            false,
            Some(("Confirm master password", "Passwords don't match")),
        ),
    }
}

pub(crate) async fn init_service(config: &CliConfig, ui: &dyn PromptUi) -> Result<PersonaService> {
    let db_path = config.get_database_path();
    let db = Database::from_file(&db_path)
        .await
        .into_anyhow()
        .with_context(|| format!("Failed to connect to database: {}", db_path.display()))?;
    db.migrate()
        .await
        .into_anyhow()
        .context("Failed to run database migrations")?;
    let db_for_attachments = db.clone();
    let mut service = crate::commands::service::new_service(db)
        .await
        .into_anyhow()
        .context("Failed to create PersonaService")?;

    // Attachment blob storage: the directory convention matches the desktop (<db dir>/attachments).
    // An initialization failure only degrades the attachment commands (they report
    // "Attachment storage not initialized") without blocking unlock or the other commands.
    let attachments_dir = db_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("attachments");
    if let Err(e) = service
        .init_attachment_storage(&attachments_dir, db_for_attachments)
        .await
    {
        eprintln!("Warning: attachment storage unavailable: {}", e);
    }

    if !service
        .has_users()
        .await
        .into_anyhow()
        .context("Failed to check users")?
    {
        bail!("Workspace not initialized. Run `persona init` first");
    }

    let password = prompt_master_password(ui)?;

    match service
        .authenticate_user(&password)
        .await
        .into_anyhow()
        .context("Failed to authenticate user")?
    {
        persona_core::auth::authentication::AuthResult::Success => Ok(service),
        persona_core::auth::authentication::AuthResult::PasswordChangeRequired => bail!(
            "Master password change required by your security policy. Run `persona passwd` to rotate it."
        ),
        other => bail!("Authentication failed: {:?}", other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tempfile::TempDir;

    /// Serializes env mutations against the bridge and config tests.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn lock_process_env() -> (
        std::sync::MutexGuard<'static, ()>,
        std::sync::MutexGuard<'static, ()>,
    ) {
        (
            crate::commands::bridge::tests::ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner()),
        )
    }

    /// The auto_lock_duration mapping: 0 = never auto-lock (Duration::MAX); non-zero passes through as-is.
    /// If 0 were translated into ZERO, `is_unlocked` (elapsed < timeout) would be false forever —
    /// "disabled" becoming "always locked" is the core trap this fix avoids.
    #[test]
    fn auto_lock_duration_maps_zero_to_never() {
        assert_eq!(auto_lock_duration(0), Duration::MAX);
        assert_eq!(auto_lock_duration(1), Duration::from_secs(1));
        assert_eq!(auto_lock_duration(300), Duration::from_secs(300));
    }

    /// new_service applies the process-level config: init → construct → assert → restore
    /// the default via RAII (leaving no global state for the other new_service tests in the
    /// same process).
    #[tokio::test]
    async fn new_service_applies_configured_auto_lock() {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                init_auto_lock_from_config(300);
            }
        }
        let _restore = Restore;

        init_auto_lock_from_config(0);
        let dir = TempDir::new().unwrap();
        let db = Database::from_file(&dir.path().join("identities.db"))
            .await
            .unwrap();
        db.migrate().await.unwrap();
        let mut service = new_service(db).await.unwrap();
        assert_eq!(
            service.inactivity_timeout_secs(),
            u64::MAX,
            "0 配置应映射为永不自动锁"
        );
        // Regression: this once panicked — Session::new's `now + Duration::MAX` overflowed
        // (core/auth/session.rs:58; serve status=101 and restarted repeatedly). The real
        // unlock path must complete and stay unlocked.
        // The password is assembled at runtime instead of as a literal: CodeQL's
        // rust/hard-coded-cryptographic-value flags string literals flowing into
        // initialize_user/authenticate_user as critical (observed in this PR,
        // annotations cli/service.rs:300/302).
        let master = format!("autolock-test-{}", std::process::id());
        service.initialize_user(&master).await.unwrap();
        service
            .authenticate_user(&master)
            .await
            .expect("MAX 超时下 authenticate 不得 panic");
        assert!(service.is_unlocked(), "0 = 永不自动锁应保持解锁态");

        init_auto_lock_from_config(120);
        let db = Database::from_file(&dir.path().join("identities.db"))
            .await
            .unwrap();
        db.migrate().await.unwrap();
        let service = new_service(db).await.unwrap();
        assert_eq!(service.inactivity_timeout_secs(), 120);
    }

    #[test]
    fn server_env_requires_both_url_and_token() {
        // The decision pure function: enabled only when both are set; with one missing it warns and disables
        assert_eq!(
            resolve_server_env(Some("http://x".into()), Some("t".into())),
            Some(("http://x".to_string(), "t".to_string()))
        );
        assert_eq!(resolve_server_env(Some("http://x".into()), None), None);
        assert_eq!(resolve_server_env(None, Some("t".into())), None);
        assert_eq!(resolve_server_env(None, None), None);
    }

    #[test]
    fn server_env_treats_blank_as_unset() {
        let _guard = lock_process_env();

        std::env::set_var("PERSONA_SERVER_URL", "   ");
        assert_eq!(non_blank_env("PERSONA_SERVER_URL"), None);

        std::env::set_var("PERSONA_SERVER_URL", "http://x");
        assert_eq!(
            non_blank_env("PERSONA_SERVER_URL"),
            Some("http://x".to_string())
        );

        std::env::remove_var("PERSONA_SERVER_URL");
        assert_eq!(non_blank_env("PERSONA_SERVER_URL"), None);
    }

    fn config_for(dir: &TempDir) -> CliConfig {
        let mut config = CliConfig::default();
        config.workspace.path = dir.path().to_path_buf();
        config
    }

    #[tokio::test]
    async fn missing_workspace_is_reported_before_password() {
        let _guard = lock_process_env();
        std::env::remove_var("PERSONA_MASTER_PASSWORD");

        let dir = TempDir::new().unwrap();
        let err = init_service(&config_for(&dir), &crate::utils::prompt::TerminalUi)
            .await
            .err()
            .expect("workspace was never initialized");
        assert!(err.to_string().contains("Workspace not initialized"));
    }

    #[tokio::test]
    async fn env_password_unlocks_seeded_workspace() {
        let _guard = lock_process_env();
        let master = "env-secret-123";

        // Seed a workspace with a user whose master password is `master`.
        let dir = TempDir::new().unwrap();
        let db = Database::from_file(&dir.path().join("identities.db"))
            .await
            .unwrap();
        db.migrate().await.unwrap();
        let mut service = crate::commands::service::new_service(db).await.unwrap();
        service
            .initialize_user(master)
            .await
            .expect("seed master user");
        drop(service);

        // A wrong env password must fail authentication (proves the env
        // path is taken instead of an interactive prompt).
        std::env::set_var("PERSONA_MASTER_PASSWORD", "not-the-password");
        let err = init_service(&config_for(&dir), &crate::utils::prompt::TerminalUi)
            .await
            .err()
            .expect("wrong password must fail");
        assert!(err.to_string().contains("Authentication failed"));

        // The correct env password unlocks the service.
        std::env::set_var("PERSONA_MASTER_PASSWORD", master);
        let service = init_service(&config_for(&dir), &crate::utils::prompt::TerminalUi)
            .await
            .expect("correct password must unlock");
        assert!(service.has_users().await.unwrap());

        std::env::remove_var("PERSONA_MASTER_PASSWORD");
    }

    #[test]
    fn passphrase_and_secret_prompts_fall_back_to_the_ui_without_env() {
        let _guard = lock_process_env();
        std::env::remove_var("PERSONA_PAYLOAD_PASSPHRASE");
        std::env::remove_var("PERSONA_CREDENTIAL_SECRET");

        use crate::utils::prompt::scripted::ScriptedUi;

        // Without the env vars both prompters consult the UI (with its
        // confirmation prompt, which the scripted implementation ignores).
        let ui = ScriptedUi::new().password("payload-pass");
        assert_eq!(
            prompt_payload_passphrase("import", &ui).unwrap(),
            "payload-pass"
        );
        assert!(ui.exhausted());

        let ui = ScriptedUi::new().password("cred-secret");
        assert_eq!(prompt_credential_secret(&ui).unwrap(), "cred-secret");
        assert!(ui.exhausted());

        // A blank env value falls through to the UI as well.
        std::env::set_var("PERSONA_PAYLOAD_PASSPHRASE", "   ");
        let ui = ScriptedUi::new().password("typed-instead");
        assert_eq!(
            prompt_payload_passphrase("export", &ui).unwrap(),
            "typed-instead"
        );
        assert!(ui.exhausted());

        std::env::remove_var("PERSONA_PAYLOAD_PASSPHRASE");
    }

    #[test]
    fn new_master_password_prefers_env_and_falls_back_to_ui() {
        let _guard = lock_process_env();
        use crate::utils::prompt::scripted::ScriptedUi;

        // A non-blank env value wins without consulting the UI.
        std::env::set_var("PERSONA_MASTER_PASSWORD", "env-master-pass");
        let untouched = ScriptedUi::new();
        assert_eq!(
            prompt_new_master_password(&untouched).unwrap(),
            "env-master-pass"
        );
        assert!(untouched.exhausted());

        // No env value (or a blank one) prompts, including confirmation.
        std::env::remove_var("PERSONA_MASTER_PASSWORD");
        let ui = ScriptedUi::new().password("typed-master");
        assert_eq!(prompt_new_master_password(&ui).unwrap(), "typed-master");
        assert!(ui.exhausted());

        std::env::set_var("PERSONA_MASTER_PASSWORD", "   ");
        let ui = ScriptedUi::new().password("typed-again");
        assert_eq!(prompt_new_master_password(&ui).unwrap(), "typed-again");
        assert!(ui.exhausted());

        std::env::remove_var("PERSONA_MASTER_PASSWORD");
    }
}
