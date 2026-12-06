use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_store::PgStoreRepository;
use tower::ServiceExt;
use uuid::Uuid;

fn test_config() -> ApiConfig {
    let db_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    });
    let mut vars = HashMap::new();
    vars.insert("FERQORA_ENV".to_string(), "test".to_string());
    vars.insert("DATABASE_URL".to_string(), db_url);
    vars.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "test_master_key_with_32_bytes_minimum_entropy_012345".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "test_session_secret_with_32_bytes_minimum_entropy_01".to_string(),
    );
    vars.insert("FERQORA_DB_MAX_CONNECTIONS".to_string(), "64".to_string());
    ApiConfig::from_map(&vars).expect("valid test ApiConfig")
}

async fn setup_state() -> ApiAppState {
    let config = test_config();
    let pool = config.db_pool_config().connect_pool().await.unwrap();
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();
    ApiAppState {
        pool,
        config: Arc::new(config),
    }
}

#[tokio::test]
async fn p3_01_catalog_advanced_operations() {
    let state = setup_state().await;
    let app: Router = build_api_router(state.clone());

    let (store, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p3-store-{}", Uuid::new_v4().simple()),
        "P3 Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let api_key = format!("admin_secret_{}", Uuid::new_v4());
    let staff_email = format!("admin-{}@ferqora.test", Uuid::new_v4());
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store,
        &staff_email,
        SystemRole::StoreAdmin,
        &api_key,
        true,
        false,
    )
    .await
    .unwrap();

    // Create a product via Admin API
    let product_input = serde_json::json!({
        "title": "Test Product",
        "handle": format!("test-product-{}", Uuid::new_v4()),
        "status": "draft",
        "variants": [{
            "sku": format!("sku-{}", Uuid::new_v4()),
            "title": "Variant 1",
            "price": {"currency": "USD", "amount_minor": 1000}
        }]
    });

    let req = Request::post("/api/v1/admin/products")
        .header("Authorization", format!("Bearer {}", api_key))
        .header("Idempotency-Key", Uuid::new_v4().to_string())
        .header("Content-Type", "application/json")
        .body(Body::from(product_input.to_string()))
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let product: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let product_id = product["id"].as_str().unwrap();

    // Test Media Upload
    let media_input = serde_json::json!({
        "storage_key": "prod/1.jpg",
        "public_url": "https://cdn.example.com/1.jpg",
        "mime_type": "image/jpeg",
        "byte_size": 1024,
        "alt_text": "Test Media",
        "sha256_hex": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    });

    let req = Request::post(format!("/api/v1/admin/products/{}/media", product_id))
        .header("Authorization", format!("Bearer {}", api_key))
        .header("Content-Type", "application/json")
        .body(Body::from(media_input.to_string()))
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Test Attribute Assignment
    let attr_input = serde_json::json!({
        "attributes": []
    });

    let req = Request::put(format!("/api/v1/admin/products/{}/attributes", product_id))
        .header("Authorization", format!("Bearer {}", api_key))
        .header("Content-Type", "application/json")
        .body(Body::from(attr_input.to_string()))
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // Test Category Association
    let cat_input = serde_json::json!({
        "category_ids": []
    });

    let req = Request::post(format!("/api/v1/admin/products/{}/categories", product_id))
        .header("Authorization", format!("Bearer {}", api_key))
        .header("Content-Type", "application/json")
        .body(Body::from(cat_input.to_string()))
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
}
