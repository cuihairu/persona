//! SQL dialect helpers shared by the server repositories (MT-DB-001).
//!
//! Raw queries across the server use positional `?` / `?N` placeholders.
//! SQLite and MySQL accept `?` natively (SQLite also accepts `?N`), while
//! PostgreSQL requires `$N`. [`Dialect::prepare`] performs that rewrite while
//! skipping string literals, quoted identifiers and SQL comments.

use chrono::{SecondsFormat, Utc};

use super::DbEngine;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dialect {
    engine: DbEngine,
}

impl Dialect {
    pub const fn new(engine: DbEngine) -> Self {
        Self { engine }
    }

    pub const fn engine(self) -> DbEngine {
        self.engine
    }

    /// Rewrites `?` / `?N` placeholders for the target engine. Anonymous `?`
    /// placeholders are numbered sequentially; explicit `?N` placeholders keep
    /// their index (allowing a single bind to be referenced more than once on
    /// engines that support numbered parameters).
    pub fn prepare(self, sql: &str) -> String {
        match self.engine {
            DbEngine::Postgres => rewrite_postgres_placeholders(sql),
            DbEngine::MySql => rewrite_mysql_bigint_casts(sql),
            DbEngine::Sqlite => sql.to_owned(),
        }
    }

    /// Prefix and suffix for an idempotent insert that skips unique-key conflicts.
    pub const fn insert_ignore_parts(self) -> (&'static str, &'static str) {
        match self.engine {
            DbEngine::Sqlite => ("INSERT OR IGNORE INTO ", ""),
            DbEngine::Postgres => ("INSERT INTO ", " ON CONFLICT DO NOTHING"),
            DbEngine::MySql => ("INSERT IGNORE INTO ", ""),
        }
    }

    /// Builds an idempotent `INSERT` statement with `?` placeholders.
    pub fn insert_ignore_stmt(self, table: &str, columns: &str, placeholders: &str) -> String {
        let (prefix, suffix) = self.insert_ignore_parts();
        format!("{prefix}{table} ({columns}) VALUES ({placeholders}){suffix}")
    }

    /// Builds a plain `INSERT` statement with `?` placeholders.
    pub fn insert_stmt(self, table: &str, columns: &str, placeholders: &str) -> String {
        format!("INSERT INTO {table} ({columns}) VALUES ({placeholders})")
    }

    /// Whether a database error is a unique-key violation. MySQL call sites
    /// pair [`Dialect::insert_stmt`] with this mapping to implement idempotent
    /// inserts: the conflict surfaces as an error and is mapped to "0 rows,
    /// no-op", while CHECK / NOT NULL violations still fail loudly.
    ///
    /// (`ON DUPLICATE KEY UPDATE col = VALUES(col)` is NOT usable for this:
    /// sqlx's MySQL driver enables `CLIENT_FOUND_ROWS`, so the no-op update
    /// reports 1 affected row and is indistinguishable from a fresh insert —
    /// proven by CI run 51206103494 against mysql:8.0.)
    pub fn is_unique_violation(error: &sqlx::Error) -> bool {
        matches!(error, sqlx::Error::Database(e) if e.is_unique_violation())
    }

    /// Builds an idempotent `INSERT` that reports 0 affected rows on a unique-key
    /// conflict without swallowing CHECK / NOT NULL violations.
    ///
    /// SQLite and PostgreSQL express the no-op in SQL. MySQL has no
    /// statement-level equivalent that preserves the affected-rows signal (see
    /// [`Dialect::is_unique_violation`]), so for MySQL this emits a plain
    /// `INSERT` and the conflict arrives as an error the call site must map.
    pub fn insert_do_nothing_stmt(
        self,
        table: &str,
        columns: &str,
        placeholders: &str,
        _pk_column: &str,
    ) -> String {
        match self.engine {
            DbEngine::Sqlite => {
                format!("INSERT OR IGNORE INTO {table} ({columns}) VALUES ({placeholders})")
            }
            DbEngine::Postgres => format!(
                "INSERT INTO {table} ({columns}) VALUES ({placeholders}) ON CONFLICT DO NOTHING"
            ),
            DbEngine::MySql => self.insert_stmt(table, columns, placeholders),
        }
    }

    /// Builds an upsert statement. `assignments` uses PostgreSQL/SQLite
    /// `excluded.<col>` references, which are translated to MySQL's
    /// `VALUES(<col>)` form when targeting MySQL.
    pub fn upsert_stmt(
        self,
        table: &str,
        columns: &str,
        placeholders: &str,
        conflict_target: &str,
        assignments: &str,
    ) -> String {
        match self.engine {
            DbEngine::Sqlite | DbEngine::Postgres => format!(
                "INSERT INTO {table} ({columns}) VALUES ({placeholders}) \
                 ON CONFLICT({conflict_target}) DO UPDATE SET {assignments}"
            ),
            DbEngine::MySql => {
                let mysql_assignments = rewrite_excluded_as_values(assignments);
                format!(
                    "INSERT INTO {table} ({columns}) VALUES ({placeholders}) \
                     ON DUPLICATE KEY UPDATE {mysql_assignments}"
                )
            }
        }
    }

    /// Whether the engine supports `DELETE ... RETURNING`.
    pub const fn supports_delete_returning(self) -> bool {
        !matches!(self.engine, DbEngine::MySql)
    }

    /// RFC3339 UTC timestamp with millisecond precision (`YYYY-MM-DDTHH:MM:SS.mmmZ`),
    /// replacing SQLite's `strftime('%Y-%m-%dT%H:%M:%fZ', 'now')` in SQL.
    pub fn now_rfc3339() -> String {
        Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
    }
}

fn rewrite_excluded_as_values(assignments: &str) -> String {
    let mut out = String::with_capacity(assignments.len());
    let mut rest = assignments;
    while let Some(pos) = rest.find("excluded.") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + "excluded.".len()..];
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        let ident = &after[..end];
        if ident.is_empty() {
            out.push_str("excluded.");
            rest = after;
        } else {
            out.push_str("VALUES(");
            out.push_str(ident);
            out.push(')');
            rest = &after[end..];
        }
    }
    out.push_str(rest);
    out
}

/// MySQL's `CAST(expr AS type)` grammar accepts `SIGNED [INTEGER]` (which yields
/// `BIGINT`) but **not** the type keyword `BIGINT` itself — `CAST(x AS BIGINT)`
/// fails with error 1064 on MySQL while working on PostgreSQL and SQLite.
/// Rewriting `AS <ws> BIGINT` (outside string literals, quoted identifiers and
/// comments) to `AS SIGNED` lets cross-engine `COUNT`/`SUM`/flag/epoch casts
/// decode uniformly as `i64` through `sqlx::Any` on all three engines.
fn rewrite_mysql_bigint_casts(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    let mut block_depth = 0usize;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                out.push_str("/*");
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                out.push_str("*/");
                i += 2;
            } else {
                let ch = sql[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }

        let at_ident_boundary = i == 0 || {
            let prev = bytes[i - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_')
        };
        if at_ident_boundary
            && i + 2 <= bytes.len()
            && bytes[i].eq_ignore_ascii_case(&b'a')
            && bytes[i + 1].eq_ignore_ascii_case(&b's')
            && i + 2 < bytes.len()
            && bytes[i + 2].is_ascii_whitespace()
        {
            let mut p = i + 2;
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            if p + 6 <= bytes.len() && bytes[p..p + 6].eq_ignore_ascii_case(b"bigint") {
                let after = p + 6;
                let end_boundary = after == bytes.len()
                    || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
                if end_boundary {
                    out.push_str("AS SIGNED");
                    i = after;
                    continue;
                }
            }
        }

        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                let quote = bytes[i];
                out.push(quote as char);
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == quote {
                        out.push(quote as char);
                        i += 1;
                        if i < bytes.len() && bytes[i] == quote {
                            out.push(quote as char);
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    let ch = sql[i..].chars().next().unwrap_or('\0');
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                let end = sql[i..]
                    .find('\n')
                    .map(|rel| i + rel)
                    .unwrap_or(bytes.len());
                out.push_str(&sql[i..end]);
                i = end;
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                block_depth = 1;
                out.push_str("/*");
                i += 2;
            }
            _ => {
                let ch = sql[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

fn rewrite_postgres_placeholders(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 8);
    let mut i = 0;
    let mut anon_index = 1usize;
    let mut block_depth = 0usize;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                out.push_str("/*");
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                out.push_str("*/");
                i += 2;
            } else {
                let ch = sql[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }

        match bytes[i] {
            b'\'' => {
                out.push('\'');
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        out.push('\'');
                        if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                            out.push('\'');
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    let ch = sql[i..].chars().next().unwrap_or('\0');
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            b'"' => {
                out.push('"');
                i += 1;
                while i < bytes.len() {
                    let ch = sql[i..].chars().next().unwrap_or('\0');
                    out.push(ch);
                    i += ch.len_utf8();
                    if ch == '"' {
                        if i < bytes.len() && bytes[i] == b'"' {
                            out.push('"');
                            i += 1;
                            continue;
                        }
                        break;
                    }
                }
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                let end = sql[i..]
                    .find('\n')
                    .map(|rel| i + rel)
                    .unwrap_or(bytes.len());
                out.push_str(&sql[i..end]);
                i = end;
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                block_depth = 1;
                out.push_str("/*");
                i += 2;
            }
            b'?' => {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                if end > start {
                    let explicit: usize = sql[start..end].parse().unwrap_or(anon_index);
                    out.push('$');
                    out.push_str(&sql[start..end]);
                    anon_index = anon_index.max(explicit.saturating_add(1));
                    i = end;
                } else {
                    out.push('$');
                    out.push_str(&anon_index.to_string());
                    anon_index += 1;
                    i += 1;
                }
            }
            _ => {
                let ch = sql[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_rewrites_anonymous_and_numbered_placeholders() {
        let pg = Dialect::new(DbEngine::Postgres);
        assert_eq!(
            pg.prepare("SELECT * FROM t WHERE a = ? AND b = ?"),
            "SELECT * FROM t WHERE a = $1 AND b = $2"
        );
        assert_eq!(
            pg.prepare("SELECT * FROM t WHERE (?1 IS NULL OR x > (?1, ?2)) LIMIT ?3"),
            "SELECT * FROM t WHERE ($1 IS NULL OR x > ($1, $2)) LIMIT $3"
        );
        assert_eq!(pg.prepare("SELECT ?1, ?"), "SELECT $1, $2");
    }

    #[test]
    fn postgres_rewrite_skips_literals_identifiers_and_comments() {
        let pg = Dialect::new(DbEngine::Postgres);
        let sql = "SELECT '?', \"?\", ? -- ? comment\n/* ? /* nested ? */ still ? */ WHERE a = 'it''s ?' AND b = ?";
        assert_eq!(
            pg.prepare(sql),
            "SELECT '?', \"?\", $1 -- ? comment\n/* ? /* nested ? */ still ? */ WHERE a = 'it''s ?' AND b = $2"
        );
    }

    #[test]
    fn sqlite_and_mysql_keep_question_mark_placeholders() {
        for engine in [DbEngine::Sqlite, DbEngine::MySql] {
            let dialect = Dialect::new(engine);
            assert_eq!(dialect.prepare("SELECT ?1, ?"), "SELECT ?1, ?");
        }
    }

    #[test]
    fn mysql_rewrites_cast_bigint_outside_literals_and_comments() {
        let mysql = Dialect::new(DbEngine::MySql);
        assert_eq!(
            mysql.prepare("SELECT CAST(COUNT(*) AS BIGINT) FROM accounts WHERE id = ?"),
            "SELECT CAST(COUNT(*) AS SIGNED) FROM accounts WHERE id = ?"
        );
        assert_eq!(
            mysql.prepare("CAST(COALESCE(SUM(a.size_bytes), 0) as  bigint )"),
            "CAST(COALESCE(SUM(a.size_bytes), 0) AS SIGNED )"
        );
        // Column type declarations without AS are untouched.
        assert_eq!(
            mysql
                .prepare("SELECT seats_limit FROM t -- CAST(x AS BIGINT)\n/* CAST(x AS BIGINT) */"),
            "SELECT seats_limit FROM t -- CAST(x AS BIGINT)\n/* CAST(x AS BIGINT) */"
        );
        assert_eq!(
            mysql.prepare(
                "SELECT 'AS BIGINT)', \"AS BIGINT)\", `AS BIGINT)` , CAST(x AS INTEGER) FROM t"
            ),
            "SELECT 'AS BIGINT)', \"AS BIGINT)\", `AS BIGINT)` , CAST(x AS INTEGER) FROM t"
        );
        assert_eq!(
            mysql.prepare("SELECT CAST(x AS BIGINTS) FROM t"),
            "SELECT CAST(x AS BIGINTS) FROM t"
        );
        // Postgres and SQLite leave CAST(... AS BIGINT) unchanged.
        assert_eq!(
            Dialect::new(DbEngine::Postgres).prepare("SELECT CAST(COUNT(*) AS BIGINT) FROM t"),
            "SELECT CAST(COUNT(*) AS BIGINT) FROM t"
        );
        assert_eq!(
            Dialect::new(DbEngine::Sqlite).prepare("SELECT CAST(COUNT(*) AS BIGINT) FROM t"),
            "SELECT CAST(COUNT(*) AS BIGINT) FROM t"
        );
    }

    #[test]
    fn insert_ignore_matches_engine_syntax() {
        assert_eq!(
            Dialect::new(DbEngine::Sqlite).insert_ignore_stmt("t", "id", "?"),
            "INSERT OR IGNORE INTO t (id) VALUES (?)"
        );
        assert_eq!(
            Dialect::new(DbEngine::Postgres).insert_ignore_stmt("t", "id", "?"),
            "INSERT INTO t (id) VALUES (?) ON CONFLICT DO NOTHING"
        );
        assert_eq!(
            Dialect::new(DbEngine::MySql).insert_ignore_stmt("t", "id", "?"),
            "INSERT IGNORE INTO t (id) VALUES (?)"
        );
    }

    #[test]
    fn upsert_translates_excluded_references_for_mysql() {
        let assignments = "envelope = excluded.envelope, sealed_by = excluded.sealed_by, n = 0";
        assert_eq!(
            Dialect::new(DbEngine::Sqlite).upsert_stmt("t", "id, envelope", "?, ?", "id", assignments),
            "INSERT INTO t (id, envelope) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET envelope = excluded.envelope, sealed_by = excluded.sealed_by, n = 0"
        );
        assert_eq!(
            Dialect::new(DbEngine::MySql).upsert_stmt("t", "id, envelope", "?, ?", "id", assignments),
            "INSERT INTO t (id, envelope) VALUES (?, ?) ON DUPLICATE KEY UPDATE envelope = VALUES(envelope), sealed_by = VALUES(sealed_by), n = 0"
        );
    }

    #[test]
    fn delete_returning_support_matches_engines() {
        assert!(Dialect::new(DbEngine::Sqlite).supports_delete_returning());
        assert!(Dialect::new(DbEngine::Postgres).supports_delete_returning());
        assert!(!Dialect::new(DbEngine::MySql).supports_delete_returning());
    }
}
