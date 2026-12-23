use chrono::{DateTime, Utc};
use sqlx::any::AnyRow;
use sqlx::AnyPool;
use sqlx::Row;
use uuid::Uuid;

use crate::db::{DbEngine, Dialect, ServerDb};

pub struct NewAuditEvent {
    pub client_event_id: Option<String>,
    pub user_id: Option<String>,
    pub identity_id: Option<String>,
    pub credential_id: Option<String>,
    pub session_id: Option<String>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub success: bool,
    pub error_message: Option<String>,
    pub metadata: String,
    pub client_timestamp: String,
}

pub struct EventFilters<'a> {
    pub action: Option<&'a str>,
    pub success: Option<bool>,
    pub since: Option<&'a str>,
    pub cursor: Option<(i64, &'a str)>,
    pub limit: u32,
}

pub struct EventsRepository;

impl EventsRepository {
    pub async fn insert_batch(
        db: &ServerDb,
        events: Vec<NewAuditEvent>,
        received_at: DateTime<Utc>,
    ) -> Result<(u64, u64), sqlx::Error> {
        // Target only unique-key conflicts: CHECK/NOT NULL violations must still fail.
        let insert = match db.engine() {
            DbEngine::MySql => db.dialect().insert_do_nothing_stmt(
                "audit_events",
                "id, client_event_id, user_id, identity_id, credential_id, session_id, \
                 action, resource_type, resource_id, ip_address, user_agent, \
                 success, error_message, metadata, client_timestamp, received_at, received_at_ms",
                "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?",
                "id",
            ),
            DbEngine::Sqlite | DbEngine::Postgres => db.dialect().prepare(
                "INSERT INTO audit_events \
                 (id, client_event_id, user_id, identity_id, credential_id, session_id, \
                  action, resource_type, resource_id, ip_address, user_agent, \
                  success, error_message, metadata, client_timestamp, received_at, received_at_ms) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(client_event_id) WHERE client_event_id IS NOT NULL DO NOTHING",
            ),
        };

        let received_at = received_at.to_rfc3339();
        let received_at_ms = DateTime::parse_from_rfc3339(&received_at)
            .expect("to_rfc3339 output re-parses")
            .timestamp_millis();

        let mut transaction = db.begin().await?;
        let mut accepted = 0u64;
        let mut duplicates = 0u64;
        for event in events {
            let result = db
                .query(&insert)
                .bind(Uuid::new_v4().to_string())
                .bind(event.client_event_id)
                .bind(event.user_id)
                .bind(event.identity_id)
                .bind(event.credential_id)
                .bind(event.session_id)
                .bind(event.action)
                .bind(event.resource_type)
                .bind(event.resource_id)
                .bind(event.ip_address)
                .bind(event.user_agent)
                .bind(event.success as i64)
                .bind(event.error_message)
                .bind(event.metadata)
                .bind(event.client_timestamp)
                .bind(&received_at)
                .bind(received_at_ms)
                .execute(&mut *transaction)
                .await;
            // MySQL emits a plain INSERT (see Dialect::insert_do_nothing_stmt):
            // a duplicate client_event_id arrives as a unique-violation error
            // and counts as a duplicate, while CHECK/NOT NULL violations fail.
            match result {
                Ok(done) => {
                    if done.rows_affected() == 1 {
                        accepted += 1;
                    } else {
                        duplicates += 1;
                    }
                }
                Err(error)
                    if db.engine() == DbEngine::MySql && Dialect::is_unique_violation(&error) =>
                {
                    duplicates += 1;
                }
                Err(error) => return Err(error),
            }
        }
        transaction.commit().await?;
        Ok((accepted, duplicates))
    }

    pub async fn query_page(
        db: &ServerDb,
        filters: EventFilters<'_>,
    ) -> Result<Vec<AnyRow>, sqlx::Error> {
        const COLUMNS: &str =
            "id, client_event_id, user_id, identity_id, credential_id, session_id, \
             action, resource_type, resource_id, ip_address, user_agent, \
             success, error_message, metadata, client_timestamp, received_at, received_at_ms";
        let query = if db.engine() == DbEngine::MySql {
            let sql = format!(
                "SELECT {COLUMNS} FROM audit_events \
                 WHERE (? IS NULL OR action = ?) \
                   AND (? IS NULL OR success = ?) \
                   AND (? IS NULL OR received_at >= ?) \
                   AND (? IS NULL OR (received_at_ms, id) > (?, ?)) \
                 ORDER BY received_at_ms ASC, id ASC \
                 LIMIT ?"
            );
            let mut q = db.query(&sql);
            for _ in 0..2 {
                q = q.bind(filters.action);
            }
            for _ in 0..2 {
                q = q.bind(filters.success.map(|v| v as i64));
            }
            for _ in 0..2 {
                q = q.bind(filters.since);
            }
            for _ in 0..2 {
                q = q.bind(filters.cursor.map(|(ms, _)| ms));
            }
            for _ in 0..2 {
                q = q.bind(filters.cursor.map(|(_, id)| id));
            }
            q.bind(i64::from(filters.limit) + 1)
        } else {
            let sql = format!(
                "SELECT {COLUMNS} FROM audit_events \
                 WHERE (?1 IS NULL OR action = ?1) \
                   AND (?2 IS NULL OR success = ?2) \
                   AND (?3 IS NULL OR received_at >= ?3) \
                   AND (?4 IS NULL OR (received_at_ms, id) > (?4, ?5)) \
                 ORDER BY received_at_ms ASC, id ASC \
                 LIMIT ?6"
            );
            db.query(&sql)
                .bind(filters.action)
                .bind(filters.success.map(|v| v as i64))
                .bind(filters.since)
                .bind(filters.cursor.map(|(ms, _)| ms))
                .bind(filters.cursor.map(|(_, id)| id))
                .bind(i64::from(filters.limit) + 1)
        };
        query.fetch_all(db.pool()).await
    }

    pub async fn prune_before(db: &ServerDb, cutoff_ms: i64) -> Result<u64, sqlx::Error> {
        let done = db
            .query("DELETE FROM audit_events WHERE received_at_ms < ?")
            .bind(cutoff_ms)
            .execute(db.pool())
            .await?;
        Ok(done.rows_affected())
    }

    pub fn success_from_row(row: &AnyRow) -> Result<bool, sqlx::Error> {
        Ok(row.try_get::<i64, _>("success")? != 0)
    }

    pub async fn count(pool: &AnyPool) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(pool)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn duplicate_client_event_id_counts_as_duplicate_only_for_conflicts() {
        let db =
            ServerDb::connect(&crate::db::DbConfig::from_lookup(":memory:", |_| None).unwrap())
                .await
                .unwrap();
        crate::state::run_migrations(&db).await.unwrap();

        let event = |id: &str| NewAuditEvent {
            client_event_id: Some(id.to_owned()),
            user_id: None,
            identity_id: None,
            credential_id: None,
            session_id: None,
            action: "login".into(),
            resource_type: "user".into(),
            resource_id: None,
            ip_address: None,
            user_agent: None,
            success: true,
            error_message: None,
            metadata: "{}".into(),
            client_timestamp: "2026-01-01T00:00:00Z".into(),
        };
        let now = Utc::now();
        let (accepted, duplicates) = EventsRepository::insert_batch(
            &db,
            vec![event("dup"), event("dup"), event("fresh")],
            now,
        )
        .await
        .unwrap();
        assert_eq!((accepted, duplicates), (2, 1));

        let rows = EventsRepository::query_page(
            &db,
            EventFilters {
                action: None,
                success: Some(true),
                since: None,
                cursor: None,
                limit: 10,
            },
        )
        .await
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert!(EventsRepository::success_from_row(&rows[0]).unwrap());
    }
}
