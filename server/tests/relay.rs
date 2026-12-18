use axum::body::Body;
use axum::http::{Request, StatusCode};
use persona_server::auth::AuthTokens;
use persona_server::metrics::Metrics;
use persona_server::state::{init_pool, run_relay_migrations};
use persona_server::{build_relay_router, AppState};
use std::sync::Arc;
use tower::ServiceExt;

#[tokio::test]
async fn relay_revokes_a_device_with_only_its_own_schema() {
    let db = init_pool(":memory:").await.unwrap();
    run_relay_migrations(&db).await.unwrap();
    let device = uuid::Uuid::new_v4().to_string();
    db.query("INSERT INTO sync_devices (id, device_name, public_key) VALUES (?, 'phone', ?)")
        .bind(&device)
        .bind(&[4u8; 32][..])
        .execute(db.pool())
        .await
        .unwrap();
    db.query("INSERT INTO sync_group_keys (device_id, envelope, sealed_by) VALUES (?, ?, 'host')")
        .bind(&device)
        .bind(&[0u8; 80][..])
        .execute(db.pool())
        .await
        .unwrap();

    let state = AppState::new(
        db.clone(),
        Some(AuthTokens::single("relay-test-token")),
        Arc::new(Metrics::new(0)),
    );
    let response = build_relay_router(state)
        .oneshot(
            Request::delete(format!("/api/v1/sync/devices/{device}"))
                .header("authorization", "Bearer relay-test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let remaining: i64 = db
        .query_scalar(
            "SELECT (SELECT COUNT(*) FROM sync_devices) + (SELECT COUNT(*) FROM sync_group_keys)",
        )
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(remaining, 0);
}
