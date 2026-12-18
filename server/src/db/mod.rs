//! Server-side database abstraction (MT-DB-001).
//!
//! [`ServerDb`] wraps `sqlx::AnyPool` with an explicit [`DbEngine`] and
//! [`Dialect`] so `persona-server` and `persona-relay` can run on SQLite,
//! PostgreSQL or MySQL selected at runtime via `PERSONA_SERVER_DB_URL` (with
//! `PERSONA_SERVER_DB` kept as a backwards-compatible SQLite path alias).
//!
//! Local-first client storage (`core`, `desktop`, `cli`, `mobile`) continues
//! to use SQLite directly; this abstraction is scoped to the server crates.

mod config;
pub mod dialect;
pub mod repo;

pub use config::{DbConfig, DbEngine};
pub use dialect::Dialect;

use sqlx::any::{AnyArguments, AnyPoolOptions, AnyRow};
use sqlx::query::Query;
use sqlx::{AnyPool, AssertSqlSafe, Executor, Transaction};

/// Shared server connection pool + engine descriptor (Clone; the pool is `Arc`-backed).
#[derive(Clone, Debug)]
pub struct ServerDb {
    pool: AnyPool,
    engine: DbEngine,
}

impl ServerDb {
    /// Connects using the given configuration, installing the compiled-in
    /// `sqlx::Any` drivers on first use. For SQLite, each connection applies
    /// the same pragmas as the legacy `init_pool` (WAL, 5s busy timeout,
    /// foreign keys off).
    pub async fn connect(config: &DbConfig) -> anyhow::Result<Self> {
        config.ensure_backend_compiled()?;
        sqlx::any::install_default_drivers();

        let engine = config.engine;
        // sqlx's `Any` driver re-parses the URL on every new connection; for
        // `:memory:` that would allocate a fresh `file:sqlx-in-memory-N` per
        // connection instead of per pool. Assign one pool-scoped URI up front
        // so pooled connections share a single isolated in-memory database.
        let is_memory = engine == DbEngine::Sqlite && is_memory_url(&config.url);
        let connect_url = if is_memory {
            format!(
                "sqlite:file:persona-server-{}?mode=memory&cache=shared",
                uuid::Uuid::new_v4().simple()
            )
        } else {
            config.url.clone()
        };
        let pool = AnyPoolOptions::new()
            .max_connections(config.max_connections)
            .acquire_timeout(config.acquire_timeout)
            .after_connect(move |conn, _meta| {
                Box::pin(async move {
                    if engine == DbEngine::Sqlite {
                        let pragmas = if is_memory {
                            "PRAGMA busy_timeout=5000; PRAGMA foreign_keys=OFF;"
                        } else {
                            "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=OFF;"
                        };
                        conn.execute(pragmas).await?;
                    }
                    Ok(())
                })
            })
            .connect(&connect_url)
            .await?;
        Ok(Self { pool, engine })
    }

    /// Wraps an existing `AnyPool` (used by tests and custom embedders).
    pub fn from_pool(pool: AnyPool, engine: DbEngine) -> Self {
        Self { pool, engine }
    }

    pub const fn engine(&self) -> DbEngine {
        self.engine
    }

    pub const fn dialect(&self) -> Dialect {
        Dialect::new(self.engine)
    }

    pub fn pool(&self) -> &AnyPool {
        &self.pool
    }

    /// Prepares a SQL statement with dialect-adjusted placeholders. Only the
    /// placeholder syntax is rewritten; every dynamic value is passed via
    /// `.bind(...)`, so `AssertSqlSafe` introduces no string-interpolated input.
    pub fn query(&self, sql: &str) -> Query<'static, sqlx::Any, AnyArguments> {
        sqlx::query(AssertSqlSafe(self.dialect().prepare(sql)))
    }

    pub fn query_as<T>(
        &self,
        sql: &str,
    ) -> sqlx::query::QueryAs<'static, sqlx::Any, T, AnyArguments>
    where
        T: for<'r> sqlx::FromRow<'r, AnyRow> + Send + Unpin,
    {
        sqlx::query_as(AssertSqlSafe(self.dialect().prepare(sql)))
    }

    pub fn query_scalar<O>(
        &self,
        sql: &str,
    ) -> sqlx::query::QueryScalar<'static, sqlx::Any, O, AnyArguments>
    where
        O: for<'r> sqlx::decode::Decode<'r, sqlx::Any>
            + sqlx::types::Type<sqlx::Any>
            + Send
            + Unpin,
    {
        sqlx::query_scalar(AssertSqlSafe(self.dialect().prepare(sql)))
    }

    pub async fn begin(&self) -> Result<Transaction<'_, sqlx::Any>, sqlx::Error> {
        self.pool.begin().await
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }
}

fn is_memory_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("sqlite://")
        .or_else(|| lower.strip_prefix("sqlite:"))
        .unwrap_or(&lower);
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    path.is_empty()
        || path == ":memory:"
        || query.is_some_and(|q| q.split('&').any(|kv| kv == "mode=memory"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Row;

    #[tokio::test]
    async fn sqlite_memory_pool_shares_one_database_across_connections() {
        let cfg = DbConfig::from_lookup(":memory:", |_| None).unwrap();
        let db = ServerDb::connect(&cfg).await.unwrap();
        assert_eq!(db.engine(), DbEngine::Sqlite);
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
    async fn separate_memory_pools_are_isolated_from_each_other() {
        let cfg = DbConfig::from_lookup(":memory:", |_| None).unwrap();
        let db1 = ServerDb::connect(&cfg).await.unwrap();
        let db2 = ServerDb::connect(&cfg).await.unwrap();
        db1.query("CREATE TABLE only_in_first (x INTEGER)")
            .execute(db1.pool())
            .await
            .unwrap();
        let visible_in_second: Result<i64, _> = db2
            .query_scalar("SELECT COUNT(*) FROM only_in_first")
            .fetch_one(db2.pool())
            .await;
        assert!(visible_in_second.is_err());
    }

    #[tokio::test]
    async fn sqlite_file_pool_creates_missing_db_and_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let cfg = DbConfig::from_lookup(path.to_str().unwrap(), |_| None).unwrap();

        let db = ServerDb::connect(&cfg).await.unwrap();
        db.query("CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER NOT NULL)")
            .execute(db.pool())
            .await
            .unwrap();
        db.query("INSERT INTO t (id, n) VALUES (?, ?)")
            .bind("a")
            .bind(7_i64)
            .execute(db.pool())
            .await
            .unwrap();
        let mode: String = db
            .query_scalar("PRAGMA journal_mode")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        db.close().await;

        let reopened = ServerDb::connect(&cfg).await.unwrap();
        let row: AnyRow = reopened
            .query("SELECT n FROM t WHERE id = ?")
            .bind("a")
            .fetch_one(reopened.pool())
            .await
            .unwrap();
        assert_eq!(row.get::<i64, _>("n"), 7);
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn postgres_url_selects_postgres_engine_before_connect() {
        let cfg =
            DbConfig::from_lookup("postgres://postgres:postgres@127.0.0.1:1/postgres", |_| {
                None
            })
            .unwrap();
        let err = ServerDb::connect(&DbConfig {
            acquire_timeout: std::time::Duration::from_millis(200),
            ..cfg
        })
        .await
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            !msg.contains("unsupported database URL scheme"),
            "postgres scheme must be handled by the installed driver: {msg}"
        );
    }
}
