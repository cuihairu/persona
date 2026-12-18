use crate::db::ServerDb;

pub struct OidcRepository;

impl OidcRepository {
    pub async fn insert_key_ignore(
        db: &ServerDb,
        kid: &str,
        secret_seed: &[u8],
        created_at: &str,
    ) -> Result<(), sqlx::Error> {
        let sql =
            db.dialect()
                .insert_ignore_stmt("oidc_keys", "kid, secret_seed, created_at", "?, ?, ?");
        db.query(&sql)
            .bind(kid)
            .bind(secret_seed)
            .bind(created_at)
            .execute(db.pool())
            .await?;
        Ok(())
    }
}
