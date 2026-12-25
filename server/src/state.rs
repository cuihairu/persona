//! Shared application state and server-side database initialization.
//!
//! The `server` crate is fully independent of core's identity storage:
//! only the migrations under `server/migrations` are run here; it does not
//! reuse `persona_core::storage::Database` (which would pull in the entire
//! identity schema).

use crate::auth::AuthTokens;
#[cfg(feature = "full")]
use crate::auth::SrpAuthState;
use crate::db::{DbConfig, DbEngine, ServerDb};
use crate::metrics::Metrics;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Backup upload limit (wire bytes = bytes on disk: the backup sub-routes have no decompression layer).
pub const MAX_BACKUP_BYTES: usize = 256 * 1024 * 1024;

/// Globally shared state (Clone; everything inside is Arc/pools).
#[derive(Clone)]
pub struct AppState {
    pub db: ServerDb,
    pub metrics: Arc<Metrics>,
    /// `None` => the whole /api is disabled (fail-closed: no device tokens configured).
    pub auth: Option<Arc<AuthTokens>>,
    /// SRP session/short-lived token state. Shares `auth`'s lifetime (static
    /// tokens unconfigured = auth subsystem entirely disabled = SRP endpoints disabled too).
    #[cfg(feature = "full")]
    pub srp: Option<Arc<SrpAuthState>>,
    /// Account WebAuthn pending challenges (passkey registration/login ceremonies), in-memory with TTL 120s.
    /// Constructed unconditionally (not gated by `auth`): the account registration flow itself is Bearer-exempt.
    #[cfg(feature = "full")]
    pub account_webauthn: Arc<crate::api::AccountWebauthnState>,
    /// Login awareness (PERSONA-DEVALERT-001): in-memory login ledger +
    /// tiered new-device/unusual-location detection + optional Herald
    /// fan-out. Constructed unconditionally so the ledger works even when
    /// notifications are unconfigured.
    pub login_watch: Arc<crate::login_watch::LoginWatch>,
    /// DR-9 real-time notification hub (MT-RT-001a): the registry of bounded
    /// broadcast channels behind `GET /api/v1/notifications/hub`. Constructed
    /// unconditionally — the fan-out is process-local and configuration-free, so
    /// it exists whether or not anything else is enabled (a hub with no
    /// subscribers is a no-op publish, never an error).
    pub hub: Arc<crate::notifications::Hub>,
    /// DR-10 SMTP mail flow (MT-RT-001b): the optional mail transport.
    /// `None` = mail is not configured (fail-closed); every call site treats
    /// `None` as "mail is not configured" — no fake success.
    pub smtp: Option<Arc<crate::mail::Mailer>>,
    /// DR-10 server-side TOTP 2FA (MT-RT-001c): the AES-256-GCM key protecting
    /// the stored TOTP shared secrets (`PERSONA_SERVER_SECRET_KEY`, base64 of 32
    /// bytes). `None` = TOTP enrollment is refused with a clear error
    /// (fail-closed: never store the secret in the clear). The key is never
    /// logged, serialized or returned in a response.
    pub totp_key: Option<Arc<[u8; 32]>>,
    /// DR-10 YubiKey OTP 2FA (MT-RT-001e): the YubiCloud-compatible validation
    /// client (`PERSONA_YUBIKEY_*`). `None` = the YubiKey factor is disabled
    /// (enrollment refused, fail-closed). Production attaches it always —
    /// keyless YubiCloud validation is a sane default; tests attach a loopback
    /// mock or leave it `None` to cover the disabled path.
    pub yubikey: Option<Arc<crate::yubikey::YubikeyValidator>>,
    /// DR-10 Duo Security 2FA (MT-RT-001e): the Duo Auth API v2 client
    /// (`PERSONA_DUO_*`). `None` = the Duo factor is disabled (enrollment
    /// refused, fail-closed). The secret key lives only inside this client and
    /// is never logged, stored, or sent — only its HMAC travels.
    pub duo: Option<Arc<crate::duo::DuoClient>>,
    /// DR-11 favicon privacy proxy (MT-RT-001f): the in-memory icon cache +
    /// the per-caller upstream fetch budget behind
    /// `GET /api/v1/icons/{domain}/icon.png`. It has no external
    /// configuration, so an unconfigured deployment still refuses internal
    /// hosts (the guard chain is the point). Compiled only for the full server
    /// — the relay has no icon route.
    #[cfg(feature = "full")]
    pub icons: Arc<crate::icons::IconProxy>,
    /// MT-IAM-001b enterprise SSO (OIDC relying party): the client persona
    /// uses to speak to the external enterprise IdP. `None` = the SSO
    /// surface is disabled (fail-closed 503 on `/api/v1/auth/sso/*`, same
    /// discipline as `auth: None`). Compiled only for the full server.
    #[cfg(feature = "full")]
    pub sso: Option<Arc<crate::sso::SsoClient>>,
    /// Injectable wall clock (RFC3339) for server-side time gates (Emergency
    /// Access wait windows, DR-8). Production = the system clock; tests pin
    /// and advance it to exercise the wait gate deterministically.
    pub now: Arc<dyn Fn() -> String + Send + Sync>,
    /// Directory where backup files are written (POST writes, GET downloads; `{dir}/{id}.persenc`).
    pub backup_dir: PathBuf,
    /// Max number of retained versions; 0 = unlimited (PERSONA_SERVER_BACKUP_MAX_VERSIONS).
    pub backup_max_versions: usize,
    /// Backup upload byte limit (always [`MAX_BACKUP_BYTES`] in production; tests shrink it to cover
    /// the mid-stream abort path — generating 256 MiB per test is not practical).
    pub max_backup_bytes: usize,
    /// sync oplog retention in days (rolling cleanup by received_at); 0 = no cleanup
    /// (PERSONA_SERVER_OPS_RETENTION_DAYS). The default 0 preserves pure relay semantics —
    /// cleanup means giving up on re-sending history to devices "offline beyond the window", so it must be enabled explicitly.
    pub oplog_retention_days: u32,
    /// Audit event copy retention in days (rolling cleanup by received_at_ms); 0 = no cleanup
    /// (PERSONA_SERVER_EVENTS_RETENTION_DAYS).
    pub events_retention_days: u32,
    /// OIDC provider face (docs/src/zh/design/oidc-provider.md): the issuer
    /// base URL (`PERSONA_OIDC_ISSUER`, e.g. `https://id.example.com`).
    /// `None` = the whole OIDC face is disabled (fail-closed 503, same
    /// discipline as `auth: None`).
    pub oidc_issuer: Option<Arc<String>>,
    /// Auto-activate dynamically registered OIDC clients
    /// (PERSONA_OIDC_AUTO_APPROVE). Default false: registrations land in
    /// `pending` until an operator activates them — the zero-trust review
    /// toggle. Only sane for single-operator deployments that pre-share the
    /// device tokens; never enable on a multi-tenant server.
    pub oidc_auto_approve: bool,
    /// Instance admin token (ADMIN-001, `PERSONA_ADMIN_TOKEN`): guards the
    /// `/api/v1/admin/*` management surface. `None` = the surface is disabled
    /// (fail-closed 503, same discipline as `auth: None`).
    pub admin_token: Option<Arc<String>>,
    /// Bootstrap Super-Admin allowlist (ADMIN-001 rail 2, `PERSONA_ADMIN_ACCOUNTS`):
    /// account ids or lowercased usernames allowed to use the OIDC/Passkey admin
    /// rail alongside `accounts.is_super_admin = 1` grants in the database.
    pub admin_accounts: Vec<String>,
    /// Uptime origin (monotonic clock).
    pub started_at: Instant,
    /// Used for `process_start_time_seconds` (Unix seconds).
    pub start_time_unix: i64,
}

impl AppState {
    pub fn new(db: ServerDb, auth: Option<AuthTokens>, metrics: Arc<Metrics>) -> Self {
        // An empty set is equivalent to unconfigured: the API is disabled,
        // avoiding a half-open state from "configured but wrongly set to empty".
        let auth = auth.filter(|tokens| !tokens.is_empty()).map(Arc::new);
        #[cfg(feature = "full")]
        let srp = auth.as_ref().map(|_| Arc::new(SrpAuthState::new()));
        let start_time_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        Self {
            db,
            metrics,
            auth,
            #[cfg(feature = "full")]
            srp,
            #[cfg(feature = "full")]
            account_webauthn: Arc::new(crate::api::AccountWebauthnState::new()),
            login_watch: Arc::new(crate::login_watch::LoginWatch::new(None)),
            hub: Arc::new(crate::notifications::Hub::new()),
            smtp: None,
            totp_key: None,
            yubikey: None,
            duo: None,
            #[cfg(feature = "full")]
            icons: Arc::new(crate::icons::IconProxy::new()),
            #[cfg(feature = "full")]
            sso: None,
            now: Arc::new(crate::db::Dialect::now_rfc3339),
            backup_dir: PathBuf::from("./backups"),
            backup_max_versions: 0,
            max_backup_bytes: MAX_BACKUP_BYTES,
            oplog_retention_days: 0,
            events_retention_days: 0,
            oidc_issuer: None,
            oidc_auto_approve: false,
            admin_token: None,
            admin_accounts: Vec::new(),
            started_at: Instant::now(),
            start_time_unix,
        }
    }

    /// Enables the OIDC provider face (main reads PERSONA_OIDC_ISSUER /
    /// PERSONA_OIDC_AUTO_APPROVE from env; tests inject a loopback issuer).
    pub fn with_oidc(mut self, issuer: &str, auto_approve: bool) -> Self {
        self.oidc_issuer = Some(Arc::new(issuer.to_string()));
        self.oidc_auto_approve = auto_approve;
        self
    }

    /// Enables the admin management surface (main reads PERSONA_ADMIN_TOKEN
    /// from env; an empty token is treated as unconfigured — fail-closed).
    pub fn with_admin_token(mut self, token: &str) -> Self {
        self.admin_token = (!token.trim().is_empty()).then(|| Arc::new(token.to_string()));
        self
    }

    /// Seeds the OIDC/Passkey Super-Admin allowlist (main reads
    /// `PERSONA_ADMIN_ACCOUNTS`, comma-separated account ids or usernames).
    pub fn with_admin_accounts(mut self, entries: &[&str]) -> Self {
        let mut list: Vec<String> = entries
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        list.sort();
        list.dedup();
        self.admin_accounts = list;
        self
    }

    /// Overrides the backup directory and retention policy (main reads from env; tests use a tempdir).
    pub fn with_backup_settings(mut self, dir: PathBuf, max_versions: usize) -> Self {
        self.backup_dir = dir;
        self.backup_max_versions = max_versions;
        self
    }

    /// Overrides oplog/events retention in days (main reads from env; 0 = no cleanup).
    pub fn with_retention_settings(mut self, oplog_days: u32, events_days: u32) -> Self {
        self.oplog_retention_days = oplog_days;
        self.events_retention_days = events_days;
        self
    }

    /// Attaches a Herald gateway to the login watch (main reads
    /// PERSONA_HERALD_URL/CHANNELS/API_KEY from env; tests inject fakes via
    /// [`with_login_watch`]).
    pub fn with_herald(
        mut self,
        base_url: &str,
        channels: Vec<String>,
        api_key: Option<String>,
    ) -> Self {
        self.login_watch = Arc::new(crate::login_watch::LoginWatch::new(Some(Arc::new(
            crate::login_watch::HeraldNotifier::new(base_url, channels, api_key),
        ))));
        self
    }

    /// Replaces the whole login watch (test wiring with injected
    /// resolver/clock; prod wiring uses [`with_herald`]).
    pub fn with_login_watch(mut self, watch: Arc<crate::login_watch::LoginWatch>) -> Self {
        self.login_watch = watch;
        self
    }

    /// Attaches the SMTP mail subsystem (DR-10, MT-RT-001b). `main` reads
    /// `PERSONA_SMTP_*` from env; tests inject a loopback-configured mailer.
    pub fn with_smtp(mut self, config: crate::mail::SmtpConfig) -> Self {
        self.smtp = Some(Arc::new(crate::mail::Mailer::new(&config)));
        self
    }

    /// Attaches the DR-10 TOTP secret key (MT-RT-001c): exactly 32 bytes, so
    /// the type itself enforces the AES-256 key length. `main` reads
    /// `PERSONA_SERVER_SECRET_KEY`; leaving it unattached keeps TOTP
    /// enrollment refused (fail-closed).
    pub fn with_totp_key(mut self, key: &[u8; 32]) -> Self {
        self.totp_key = Some(Arc::new(*key));
        self
    }

    /// Replaces the server wall clock (test wiring: a pinned/advanceable
    /// RFC3339 source for the Emergency Access wait gate; prod keeps the
    /// default system clock).
    pub fn with_clock(mut self, now: Arc<dyn Fn() -> String + Send + Sync>) -> Self {
        self.now = now;
        self
    }

    /// Attaches the DR-10 YubiKey OTP validation client (MT-RT-001e). `main`
    /// reads `PERSONA_YUBIKEY_*`; tests attach a loopback mock config.
    pub fn with_yubikey(mut self, config: crate::yubikey::YubikeyConfig) -> Self {
        self.yubikey = Some(Arc::new(crate::yubikey::YubikeyValidator::new(config)));
        self
    }

    /// Attaches a favicon proxy with a loopback mock origin behind it (MT-RT-001f
    /// tests): `resolver` stands in for DNS and is still checked against the
    /// internal-IP blocklist, so only public-looking answers are fetched. `main`
    /// never calls this — production builds the proxy from [`IconProxy::new`].
    #[cfg(all(test, feature = "full"))]
    pub fn with_icons(
        mut self,
        origin: std::net::SocketAddr,
        resolver: impl Fn(&str) -> Vec<std::net::IpAddr> + Send + Sync + 'static,
    ) -> Self {
        self.icons = Arc::new(crate::icons::IconProxy::with_test_origin(origin, resolver));
        self
    }

    /// Attaches the DR-10 Duo Security client (MT-RT-001e). `main` reads
    /// `PERSONA_DUO_*`; tests attach a loopback mock config.
    pub fn with_duo(mut self, config: crate::duo::DuoConfig) -> Self {
        self.duo = Some(Arc::new(crate::duo::DuoClient::new(config)));
        self
    }

    /// Attaches the MT-IAM-001b enterprise SSO client (the OIDC relying
    /// party). `main` builds it from `PERSONA_SSO_*`; tests attach one
    /// pointed at a loopback mock IdP. Leaving it unattached keeps the whole
    /// SSO surface refused (fail-closed 503).
    #[cfg(feature = "full")]
    pub fn with_sso(mut self, client: crate::sso::SsoClient) -> Self {
        self.sso = Some(Arc::new(client));
        self
    }
}

/// Opens a `ServerDb` from a resolved [`DbConfig`] (`PERSONA_SERVER_DB_URL` /
/// `PERSONA_SERVER_DB`).
pub async fn connect_db(config: &DbConfig) -> anyhow::Result<ServerDb> {
    ServerDb::connect(config).await
}

/// Opens a SQLite-backed `ServerDb` at the given path: creates the database if
/// missing (mode=rwc), WAL + 5s busy_timeout.
pub async fn init_pool(path: &str) -> anyhow::Result<ServerDb> {
    let config = DbConfig::from_lookup(path, |_| None)?;
    ServerDb::connect(&config).await
}

/// Returns the engine-appropriate migrator (embedded by sqlx at compile
/// time from `server/migrations/{sqlite,postgres,mysql}/`; re-running is
/// idempotent). Each engine ships native DDL — see MT-DB-002.
fn migrator_for(engine: DbEngine) -> sqlx::migrate::Migrator {
    match engine {
        DbEngine::Sqlite => sqlx::migrate!("./migrations/sqlite"),
        DbEngine::Postgres => sqlx::migrate!("./migrations/postgres"),
        DbEngine::MySql => sqlx::migrate!("./migrations/mysql"),
    }
}

/// Runs the engine-appropriate migrations (embedded by sqlx at compile time;
/// re-running is idempotent).
pub async fn run_migrations(db: &ServerDb) -> anyhow::Result<()> {
    migrator_for(db.engine()).run(db.pool()).await?;
    Ok(())
}

/// Migration versions needed to build only the sync/pairing surfaces that
/// persona-relay requires (0004 devices/envelope/oplog, 0005 oplog indexes,
/// 0006 group epoch, 0009 pairing inbox, 0010 snapshots, 0011 device notes,
/// 0014 vault scope columns on the sync tables, 0016 per-vault unique
/// narrowing + per-vault snapshot/epoch rows, 0021 sync_oplog trash columns).
/// **Any new migration added to the sync/pairing surfaces must add its version here as well** —
/// [`crate::state::tests::relay_migration_versions_cover_every_sync_pairing_migration`]
/// enforces this (matched by SQL content, not by file name).
const RELAY_MIGRATION_VERSIONS: &[i64] = &[4, 5, 6, 9, 10, 11, 14, 16, 21];

/// Runs the relay subset of migrations: creates only the sync/pairing tables,
/// not the events/backups/auth/accounts surfaces (persona-relay is a dumb relay).
/// `ignore_missing` keeps compatibility with a db previously migrated by full
/// persona-server — those versions (1/2/3/7/8) are already recorded in
/// `_sqlx_migrations` but unknown to relay's set, and startup would fail without ignoring them.
pub async fn run_relay_migrations(db: &ServerDb) -> anyhow::Result<()> {
    let all = migrator_for(db.engine());
    let mut relay = sqlx::migrate::Migrator::with_migrations(
        all.iter()
            .filter(|m| RELAY_MIGRATION_VERSIONS.contains(&m.version))
            .cloned()
            .collect(),
    );
    relay.set_ignore_missing(true);
    relay.run(db.pool()).await?;
    Ok(())
}

#[cfg(test)]
pub(crate) async fn test_pool() -> ServerDb {
    // sqlx auto-generates a shared-cache random name for `sqlite::memory:`:
    // multiple connections in the pool share one database, and each pool is
    // independent (natural test isolation).
    let db = init_pool(":memory:").await.unwrap();
    run_migrations(&db).await.unwrap();
    db
}

#[cfg(all(test, feature = "full"))]
pub(crate) async fn test_state(token: Option<&str>) -> AppState {
    AppState::new(
        test_pool().await,
        token.filter(|t| !t.is_empty()).map(AuthTokens::single),
        Arc::new(Metrics::new(0)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Row;

    #[tokio::test]
    async fn empty_token_is_treated_as_disabled() {
        let state = AppState::new(
            test_pool().await,
            Some(AuthTokens::single("")),
            Arc::new(Metrics::new(0)),
        );
        assert!(state.auth.is_none());

        let state = AppState::new(
            test_pool().await,
            Some(AuthTokens::single("token")),
            Arc::new(Metrics::new(0)),
        );
        assert!(state.auth.is_some());
    }

    #[tokio::test]
    async fn migrations_are_idempotent() {
        let pool = test_pool().await;
        run_migrations(&pool).await.unwrap();
    }

    async fn table_exists(db: &ServerDb, table: &str) -> bool {
        let n: i64 = db
            .query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name = ?")
            .bind(table)
            .fetch_one(db.pool())
            .await
            .unwrap();
        n > 0
    }

    /// Relay migration subset: sync/pairing tables exist, events/backups/auth/accounts
    /// tables do not; re-running is idempotent.
    #[tokio::test]
    async fn relay_migrations_create_only_sync_and_pairing_tables() {
        let dir = tempfile::tempdir().unwrap();
        let pool = init_pool(dir.path().join("relay.db").to_str().unwrap())
            .await
            .unwrap();
        run_relay_migrations(&pool).await.unwrap();

        for table in [
            "sync_devices",
            "sync_group_keys",
            "sync_oplog",
            "sync_group_epoch",
            "sync_snapshots",
            "pairing_sessions",
            "pairing_messages",
        ] {
            assert!(
                table_exists(&pool, table).await,
                "{table} must exist for relay"
            );
        }
        for table in [
            "audit_events",
            "backups",
            "auth_devices",
            "accounts",
            "account_passkeys",
            "account_srp_credentials",
            "account_recovery_codes",
        ] {
            assert!(
                !table_exists(&pool, table).await,
                "{table} must NOT exist for relay"
            );
        }

        // idempotent
        run_relay_migrations(&pool).await.unwrap();
    }

    /// A db previously migrated by full persona-server (versions 1/2/3/7/8 already
    /// recorded in _sqlx_migrations) must not make relay's subset report missing —
    /// regression anchor for `ignore_missing` (compatibility path for database
    /// swaps / downgraded deployments).
    #[tokio::test]
    async fn relay_migrations_tolerate_a_full_server_db() {
        let dir = tempfile::tempdir().unwrap();
        let pool = init_pool(dir.path().join("mixed.db").to_str().unwrap())
            .await
            .unwrap();
        run_migrations(&pool).await.unwrap();
        run_relay_migrations(&pool).await.unwrap();
    }

    /// Whether a migration **defines** (CREATE/ALTER/DROP/indexes) a relay-surface table.
    /// Only DDL bodies count, not references: 0007's `REFERENCES sync_devices(id)` is an
    /// account-surface foreign key reference, not a relay-surface table definition — relay does not need it.
    fn defines_relay_table(sql: &str, table: &str) -> bool {
        sql.contains(&format!("create table if not exists {table}"))
            || sql.contains(&format!("create table {table}"))
            || sql.contains(&format!("alter table {table}"))
            || sql.contains(&format!(" on {table}"))
            || sql.contains(&format!("drop table if exists {table}"))
            || sql.contains(&format!("drop table {table}"))
    }

    /// Gate: any future migration that **defines** a sync/pairing table must also be added to
    /// [`RELAY_MIGRATION_VERSIONS`] (matched by DDL body, not by file name, and ignoring foreign key
    /// references); the reverse check verifies every version in the relay set exists in the full
    /// set and really does define a relay-surface table (a stale relay set is caught here).
    #[test]
    fn relay_migration_versions_cover_every_sync_pairing_migration() {
        let all = migrator_for(DbEngine::Sqlite);
        let surfaces = [
            "sync_devices",
            "sync_group_keys",
            "sync_oplog",
            "sync_group_epoch",
            "sync_snapshots",
            "pairing_sessions",
            "pairing_messages",
        ];
        for migration in all.iter() {
            let sql = migration.sql.as_str().to_lowercase();
            let defines_surface = surfaces
                .iter()
                .any(|table| defines_relay_table(&sql, table));
            let in_relay = RELAY_MIGRATION_VERSIONS.contains(&migration.version);
            if defines_surface {
                assert!(
                    in_relay,
                    "migration {} ({}) defines sync/pairing tables but is not in \
                     RELAY_MIGRATION_VERSIONS — persona-relay would miss this table",
                    migration.version, migration.description
                );
            }
        }
        for version in RELAY_MIGRATION_VERSIONS {
            let migration = all
                .iter()
                .find(|m| m.version == *version)
                .unwrap_or_else(|| panic!("RELAY version {version} no longer exists"));
            let sql = migration.sql.as_str().to_lowercase();
            assert!(
                surfaces
                    .iter()
                    .any(|table| defines_relay_table(&sql, table)),
                "RELAY lists migration {version} ({}) but it defines no relay-surface table \
                 — stale entry",
                migration.description
            );
        }
    }

    #[tokio::test]
    async fn in_memory_pool_shares_one_database_across_connections() {
        // Regression test for sqlx in-memory db semantics: two independent connections must see the same database.
        let db = init_pool(":memory:").await.unwrap();
        let mut first = db.pool().acquire().await.unwrap();
        let mut second = db.pool().acquire().await.unwrap();
        db.query("CREATE TABLE shared_check (x INTEGER)")
            .execute(&mut *first)
            .await
            .unwrap();
        db.query("INSERT INTO shared_check VALUES (42)")
            .execute(&mut *second)
            .await
            .unwrap();
        let value: i64 = db
            .query_scalar("SELECT x FROM shared_check")
            .fetch_one(&mut *first)
            .await
            .unwrap();
        assert_eq!(value, 42);
    }

    #[tokio::test]
    async fn file_db_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");

        let db = init_pool(path.to_str().unwrap()).await.unwrap();
        run_migrations(&db).await.unwrap();
        db.query("INSERT INTO audit_events (id, action, resource_type, success, metadata, client_timestamp, received_at, received_at_ms) VALUES ('e1', 'login', 'user', 1, '{}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z', 1000)")
            .execute(db.pool())
            .await
            .unwrap();
        db.close().await;

        let reopened = init_pool(path.to_str().unwrap()).await.unwrap();
        let count: i64 = reopened
            .query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(reopened.pool())
            .await
            .unwrap();
        assert_eq!(count, 1);
        let stored: String = reopened
            .query("SELECT action FROM audit_events WHERE id = 'e1'")
            .fetch_one(reopened.pool())
            .await
            .unwrap()
            .try_get("action")
            .unwrap();
        assert_eq!(stored, "login");
    }
}
