//! Server database configuration and URL resolution (MT-DB-001).
//!
//! `PERSONA_SERVER_DB_URL` selects the backend (`sqlite://`, `postgres://` /
//! `postgresql://`, `mysql://`). The legacy `PERSONA_SERVER_DB` variable is
//! still honored as a SQLite file path (or `sqlite:` URL) when
//! `PERSONA_SERVER_DB_URL` is unset, defaulting to a local SQLite file.

use std::time::Duration;

use anyhow::{bail, Context};

pub const DEFAULT_MAX_CONNECTIONS: u32 = 5;
pub const DEFAULT_ACQUIRE_TIMEOUT_SECS: u64 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbEngine {
    Sqlite,
    Postgres,
    MySql,
}

impl DbEngine {
    /// Detects the engine from an explicit URL scheme. Bare filesystem paths
    /// (including `:memory:` and Windows drive letters like `D:/data.db`) are
    /// treated as SQLite paths; unknown `scheme://` URLs are rejected.
    pub fn from_url(url: &str) -> anyhow::Result<Self> {
        let trimmed = url.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("sqlite:") {
            return Ok(Self::Sqlite);
        }
        if lower.starts_with("postgres:") || lower.starts_with("postgresql:") {
            return Ok(Self::Postgres);
        }
        if lower.starts_with("mysql:") || lower.starts_with("mariadb:") {
            return Ok(Self::MySql);
        }
        if let Some((scheme, _)) = trimmed.split_once("://") {
            bail!(
                "unsupported database URL scheme {scheme:?}; expected sqlite:, postgres://, postgresql:// or mysql://"
            );
        }
        Ok(Self::Sqlite)
    }

    pub const fn feature_name(self) -> &'static str {
        match self {
            Self::Sqlite => "db-sqlite",
            Self::Postgres => "db-postgres",
            Self::MySql => "db-mysql",
        }
    }

    pub const fn is_compiled(self) -> bool {
        match self {
            Self::Sqlite => cfg!(feature = "db-sqlite"),
            Self::Postgres => cfg!(feature = "db-postgres"),
            Self::MySql => cfg!(feature = "db-mysql"),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
            Self::MySql => "mysql",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbConfig {
    pub url: String,
    pub engine: DbEngine,
    pub max_connections: u32,
    pub acquire_timeout: Duration,
}

impl DbConfig {
    /// Resolves configuration from the process environment.
    ///
    /// `default_sqlite_path` is used when neither `PERSONA_SERVER_DB_URL` nor
    /// `PERSONA_SERVER_DB` is set (`./persona-server.db` for the server,
    /// `./persona-relay.db` for the relay).
    pub fn from_env(default_sqlite_path: &str) -> anyhow::Result<Self> {
        Self::from_lookup(default_sqlite_path, |key| std::env::var(key).ok())
    }

    /// Testable resolver with an injected environment lookup.
    pub fn from_lookup(
        default_sqlite_path: &str,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        let raw_url = non_empty(lookup("PERSONA_SERVER_DB_URL"));
        let legacy_db = non_empty(lookup("PERSONA_SERVER_DB"));
        let url = match (raw_url, legacy_db) {
            (Some(url), _) => normalize_url(&url)?,
            (None, Some(path)) => normalize_url(&path)?,
            (None, None) => normalize_url(default_sqlite_path)?,
        };
        let engine = DbEngine::from_url(&url)?;
        let max_connections = parse_positive_u32(
            lookup("PERSONA_SERVER_DB_MAX_CONNECTIONS"),
            "PERSONA_SERVER_DB_MAX_CONNECTIONS",
            DEFAULT_MAX_CONNECTIONS,
        )?;
        let acquire_timeout_secs = parse_positive_u64(
            lookup("PERSONA_SERVER_DB_ACQUIRE_TIMEOUT_SECS"),
            "PERSONA_SERVER_DB_ACQUIRE_TIMEOUT_SECS",
            DEFAULT_ACQUIRE_TIMEOUT_SECS,
        )?;
        Ok(Self {
            url,
            engine,
            max_connections,
            acquire_timeout: Duration::from_secs(acquire_timeout_secs),
        })
    }

    /// Validates that the selected backend was compiled into this binary.
    pub fn ensure_backend_compiled(&self) -> anyhow::Result<()> {
        if !self.engine.is_compiled() {
            bail!(
                "database backend '{}' requires Cargo feature '{}' which is not enabled in this build",
                self.engine.as_str(),
                self.engine.feature_name()
            );
        }
        Ok(())
    }

    /// Normalized URL safe for logs (credentials stripped from authority).
    pub fn redacted_url(&self) -> String {
        match url::Url::parse(&self.url) {
            Ok(mut parsed) => {
                if parsed.password().is_some() {
                    let _ = parsed.set_password(Some("***"));
                }
                parsed.to_string()
            }
            Err(_) => "<invalid-url>".to_owned(),
        }
    }
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

fn parse_positive_u32(raw: Option<String>, name: &str, default: u32) -> anyhow::Result<u32> {
    match non_empty(raw) {
        None => Ok(default),
        Some(value) => {
            let parsed: u32 = value
                .parse()
                .with_context(|| format!("{name} must be a positive integer"))?;
            if parsed == 0 {
                bail!("{name} must be >= 1");
            }
            Ok(parsed)
        }
    }
}

fn parse_positive_u64(raw: Option<String>, name: &str, default: u64) -> anyhow::Result<u64> {
    match non_empty(raw) {
        None => Ok(default),
        Some(value) => {
            let parsed: u64 = value
                .parse()
                .with_context(|| format!("{name} must be a positive integer"))?;
            if parsed == 0 {
                bail!("{name} must be >= 1");
            }
            Ok(parsed)
        }
    }
}

/// Normalizes a SQLite path/URL so `sqlx::Any` opens it with the same
/// semantics as the legacy `init_pool` (`mode=rwc` for file databases,
/// shared-cache in-memory database for `:memory:`).
pub fn normalize_url(raw: &str) -> anyhow::Result<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("database URL/path must not be empty");
    }
    let engine = DbEngine::from_url(raw)?;
    if engine != DbEngine::Sqlite {
        let parsed = url::Url::parse(raw).context("invalid database URL")?;
        if parsed.host_str().unwrap_or_default().is_empty() {
            bail!("database URL must include a host");
        }
        return Ok(raw.to_owned());
    }

    let rest = raw
        .strip_prefix("sqlite://")
        .or_else(|| raw.strip_prefix("sqlite:"))
        .unwrap_or(raw);
    let (path_part, query_part) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    let is_memory = path_part.is_empty()
        || path_part == ":memory:"
        || query_part.is_some_and(|q| q.split('&').any(|kv| kv == "mode=memory"));
    if is_memory {
        // Keep `:memory:` as the database segment: sqlx-sqlite assigns a unique
        // `file:sqlx-in-memory-N` name only for `:memory:`, which is what lets
        // pooled connections share one isolated in-memory database.
        let private = query_part.is_some_and(|q| q.split('&').any(|kv| kv == "cache=private"));
        return Ok(if private {
            "sqlite::memory:?cache=private".to_owned()
        } else {
            "sqlite::memory:".to_owned()
        });
    }

    let mut params: Vec<&str> = query_part
        .into_iter()
        .flat_map(|q| q.split('&'))
        .filter(|kv| !kv.is_empty())
        .collect();
    if !params.iter().any(|kv| kv.starts_with("mode=")) {
        params.push("mode=rwc");
    }
    let suffix = if params.is_empty() {
        String::new()
    } else {
        format!("?{}", params.join("&"))
    };
    let normalized = format!("sqlite:{path_part}{suffix}");
    url::Url::parse(&normalized).context("invalid SQLite database path/URL")?;
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn resolve(pairs: &[(&str, &str)], default_path: &str) -> anyhow::Result<DbConfig> {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        DbConfig::from_lookup(default_path, |k| map.get(k).map(|v| (*v).to_owned()))
    }

    #[test]
    fn defaults_to_local_sqlite_file_with_rwc() {
        let cfg = resolve(&[], "./persona-server.db").unwrap();
        assert_eq!(cfg.engine, DbEngine::Sqlite);
        assert_eq!(cfg.url, "sqlite:./persona-server.db?mode=rwc");
        assert_eq!(cfg.max_connections, DEFAULT_MAX_CONNECTIONS);
        assert_eq!(
            cfg.acquire_timeout,
            Duration::from_secs(DEFAULT_ACQUIRE_TIMEOUT_SECS)
        );
    }

    #[test]
    fn legacy_db_path_is_used_when_url_unset() {
        let cfg = resolve(
            &[("PERSONA_SERVER_DB", "D:/data/persona.db")],
            "./default.db",
        )
        .unwrap();
        assert_eq!(cfg.engine, DbEngine::Sqlite);
        assert_eq!(cfg.url, "sqlite:D:/data/persona.db?mode=rwc");
        let win_cfg = resolve(
            &[("PERSONA_SERVER_DB", r"C:\data\persona.db")],
            "./default.db",
        )
        .unwrap();
        assert_eq!(win_cfg.engine, DbEngine::Sqlite);
        assert_eq!(win_cfg.url, r"sqlite:C:\data\persona.db?mode=rwc");
        let abs_cfg = resolve(
            &[("PERSONA_SERVER_DB", "/var/lib/persona.db")],
            "./default.db",
        )
        .unwrap();
        assert_eq!(abs_cfg.url, "sqlite:/var/lib/persona.db?mode=rwc");
    }

    #[test]
    fn db_url_takes_precedence_over_legacy_db() {
        let cfg = resolve(
            &[
                (
                    "PERSONA_SERVER_DB_URL",
                    "postgres://user:secret@localhost:5432/persona",
                ),
                ("PERSONA_SERVER_DB", "legacy.db"),
            ],
            "./default.db",
        )
        .unwrap();
        assert_eq!(cfg.engine, DbEngine::Postgres);
        assert_eq!(cfg.url, "postgres://user:secret@localhost:5432/persona");
        assert!(!cfg.redacted_url().contains("secret"));
    }

    #[test]
    fn mysql_and_postgresql_aliases_are_recognized() {
        assert_eq!(
            DbEngine::from_url("postgresql://localhost/db").unwrap(),
            DbEngine::Postgres
        );
        assert_eq!(
            DbEngine::from_url("mysql://root@localhost/db").unwrap(),
            DbEngine::MySql
        );
        assert_eq!(
            DbEngine::from_url("mariadb://root@localhost/db").unwrap(),
            DbEngine::MySql
        );
        assert!(DbEngine::from_url("oracle://localhost/db").is_err());
    }

    #[test]
    fn sqlite_memory_variants_normalize_to_shared_memory() {
        for raw in [
            ":memory:",
            "sqlite::memory:",
            "sqlite://:memory:",
            "sqlite://?mode=memory",
        ] {
            assert_eq!(normalize_url(raw).unwrap(), "sqlite::memory:");
            assert_eq!(
                normalize_url("sqlite://?mode=memory&cache=private").unwrap(),
                "sqlite::memory:?cache=private"
            );
        }
    }

    #[test]
    fn explicit_sqlite_mode_and_query_params_are_preserved() {
        assert_eq!(
            normalize_url("sqlite://file.db?mode=ro").unwrap(),
            "sqlite:file.db?mode=ro"
        );
        assert_eq!(
            normalize_url("sqlite:file.db?cache=shared").unwrap(),
            "sqlite:file.db?cache=shared&mode=rwc"
        );
    }

    #[test]
    fn invalid_pool_settings_fail_fast() {
        assert!(resolve(&[("PERSONA_SERVER_DB_MAX_CONNECTIONS", "0")], "a.db").is_err());
        assert!(resolve(&[("PERSONA_SERVER_DB_MAX_CONNECTIONS", "abc")], "a.db").is_err());
        assert!(resolve(&[("PERSONA_SERVER_DB_ACQUIRE_TIMEOUT_SECS", "0")], "a.db").is_err());
    }

    #[test]
    fn disabled_backend_is_rejected_with_actionable_message() {
        let engine = DbEngine::Postgres;
        let cfg = DbConfig {
            url: "postgres://localhost/db".into(),
            engine,
            max_connections: 5,
            acquire_timeout: Duration::from_secs(5),
        };
        if engine.is_compiled() {
            assert!(cfg.ensure_backend_compiled().is_ok());
        } else {
            let err = cfg.ensure_backend_compiled().unwrap_err().to_string();
            assert!(err.contains("db-postgres"));
        }
    }
}
