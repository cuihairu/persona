use crate::db::ServerDb;

pub struct AuthRepository;

impl AuthRepository {
    pub async fn insert_device_ignore(
        db: &ServerDb,
        id: &str,
        device_name: &str,
        salt: &[u8],
        verifier: &[u8],
    ) -> Result<u64, sqlx::Error> {
        let sql = db.dialect().insert_ignore_stmt(
            "auth_devices",
            "id, device_name, salt, verifier",
            "?, ?, ?, ?",
        );
        let done = db
            .query(&sql)
            .bind(id)
            .bind(device_name)
            .bind(salt)
            .bind(verifier)
            .execute(db.pool())
            .await?;
        Ok(done.rows_affected())
    }

    pub async fn insert_account_srp_ignore(
        db: &ServerDb,
        id: &str,
        account_id: &str,
        device_name: &str,
        salt: &[u8],
        verifier: &[u8],
    ) -> Result<u64, sqlx::Error> {
        let sql = db.dialect().insert_ignore_stmt(
            "account_srp_credentials",
            "id, account_id, device_name, salt, verifier",
            "?, ?, ?, ?, ?",
        );
        let done = db
            .query(&sql)
            .bind(id)
            .bind(account_id)
            .bind(device_name)
            .bind(salt)
            .bind(verifier)
            .execute(db.pool())
            .await?;
        Ok(done.rows_affected())
    }
}
