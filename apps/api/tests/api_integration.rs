//! Comprehensive Phase 1 Integration, Contract, Migration, Isolation, Security & Graceful Shutdown Tests for `ferqora-api`.

mod common;

use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use ferqora_api::{build_api_router, serve_with_shutdown, ApiAppState, ApiConfig};
use ferqora_foundation::{
    CurrencyCode, DomainError, MigrationRunner, Money, OrderId, PaymentIntentId,
    LATEST_SCHEMA_VERSION, MIGRATION_0001_UP_SQL,
};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_payment::{PaymentProvider, PgPaymentRepository};
use ferqora_store::PgStoreRepository;
use sqlx::{postgres::PgPoolOptions, PgPool};
use tokio::{net::TcpListener, sync::oneshot};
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
    vars.insert("FERQORA_DB_MAX_CONNECTIONS".to_string(), "8".to_string());
    vars.insert("FERQORA_MAX_BODY_BYTES".to_string(), "4096".to_string());
    vars.insert(
        "FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
        "https://admin.ferqora.app,https://shop.ferqora.app".to_string(),
    );
    ApiConfig::from_map(&vars).expect("valid test ApiConfig")
}

async fn setup_migrated_state() -> ApiAppState {
    let config = test_config();
    let pool = config.db_pool_config().connect_pool().await.unwrap();
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();
    // Test-only isolated disposable-DB synthetic fixture (P5-12B-R1):
    // Production migrations ALWAYS seed 0 SUPPORTED countries; legacy commerce lifecycle tests
    // explicitly opt in synthetic readiness only inside their isolated test DB.
    common::promote_synthetic_test_countries(
        &pool,
        &["US", "VN", "GB", "DE", "FR", "JP", "KW", "CA", "AU", "SG"],
        "synthetic_test_fixture_only",
    )
    .await;
    // P5-12C: disposable-test-DB-only tax jurisdiction fixture (production migrations seed 0 active/test_only jurisdictions)
    sqlx::raw_sql(r#"DO $fixture$ BEGIN
  CREATE OR REPLACE FUNCTION p5_12c_seed_test_tax_jurisdictions() RETURNS trigger AS $fn$
  BEGIN
    INSERT INTO tax_jurisdiction_configs (store_id, country_code, region_code, status, tax_regime, notes)
    SELECT NEW.id, c.code, '', 'test_only', 'vat', 'synthetic_test_fixture_only (P5-12C disposable test DB)'
      FROM countries c WHERE c.code IN ('US','VN','GB','DE','FR','JP','KW','CA','AU','SG','HK')
    ON CONFLICT (store_id, country_code, region_code) DO NOTHING;
    RETURN NEW;
  END $fn$ LANGUAGE plpgsql;
  DROP TRIGGER IF EXISTS trg_p5_12c_seed_test_tax ON stores;
  CREATE TRIGGER trg_p5_12c_seed_test_tax AFTER INSERT ON stores
    FOR EACH ROW EXECUTE FUNCTION p5_12c_seed_test_tax_jurisdictions();
END $fixture$"#)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(r#"INSERT INTO tax_jurisdiction_configs (store_id, country_code, region_code, status, tax_regime, notes)
SELECT s.id, c.code, '', 'test_only', 'vat', 'synthetic_test_fixture_only (P5-12C disposable test DB)'
  FROM stores s CROSS JOIN countries c WHERE c.code IN ('US','VN','GB','DE','FR','JP','KW','CA','AU','SG','HK')
ON CONFLICT (store_id, country_code, region_code) DO NOTHING"#)
        .execute(&pool)
        .await
        .unwrap();
    ApiAppState {
        pool,
        config: Arc::new(config),
    }
}

#[tokio::test]
async fn healthz_and_readyz_and_security_headers_verified() {
    let state = setup_migrated_state().await;
    let app = build_api_router(state.clone());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .header("x-request-id", "550e8400-e29b-41d4-a716-446655440000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-request-id").unwrap(),
        "550e8400-e29b-41d4-a716-446655440000"
    );
    assert!(resp.headers().get("x-correlation-id").is_some());
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");

    let ready_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready_resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(ready_resp.into_body(), 4096)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(json["status"], "ready");
    assert_eq!(json["schema_version"], LATEST_SCHEMA_VERSION);

    state.pool.close().await;
}

#[tokio::test]
async fn storefront_catalog_and_cart_and_cross_store_isolation_verified() {
    let state = setup_migrated_state().await;
    let app = build_api_router(state.clone());

    let slug_a = format!("store-a-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let slug_b = format!("store-b-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug_a,
        "Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug_b,
        "Store B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let pk_a = format!("pk_live_{}", Uuid::new_v4().simple());
    let pk_b = format!("pk_live_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_a,
        "Storefront A",
        &pk_a,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_b,
        "Storefront B",
        &pk_b,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    // Seed 1 active product and 1 draft product in Store A
    let prod_active = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO products (id, store_id, handle, title, status) VALUES ($1, $2, 'active-pack', 'Active Pack', 'active')",
    )
    .bind(prod_active)
    .bind(store_a.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO products (id, store_id, handle, title, status) VALUES ($1, $2, 'draft-pack', 'Draft Pack', 'draft')",
    )
    .bind(Uuid::new_v4())
    .bind(store_a.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();

    // 1. Storefront A sees only active product, never draft product
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/storefront/products")
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(list_resp.into_body(), 16384)
        .await
        .unwrap();
    let list_json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(list_json["items"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["items"][0]["handle"], "active-pack");

    // 2. Storefront B cannot see Store A's product
    let cross_prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/storefront/products/active-pack")
                .header("x-ferqora-publishable-key", &pk_b)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_prod_resp.status(), StatusCode::NOT_FOUND);

    // 3. Create Cart in Store A and verify Store B cannot read it
    let create_cart_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/carts")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"currency":"USD","locale":"en-US"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_cart_resp.status(), StatusCode::CREATED);
    let cart_bytes = axum::body::to_bytes(create_cart_resp.into_body(), 8192)
        .await
        .unwrap();
    let cart_json: serde_json::Value = serde_json::from_slice(&cart_bytes).unwrap();
    let cart_id = cart_json["id"].as_str().unwrap();
    let cart_token = cart_json["cart_access_token"].as_str().unwrap();

    // Store A reads its own cart with X-Ferqora-Cart-Token -> 200 OK
    let own_cart_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/storefront/carts/{cart_id}"))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", cart_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(own_cart_resp.status(), StatusCode::OK);

    // Store A attempts to read guest cart without X-Ferqora-Cart-Token -> 403 Forbidden
    let missing_token_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/storefront/carts/{cart_id}"))
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_token_resp.status(), StatusCode::FORBIDDEN);

    // Store B attempts to read Store A's cart -> 404 Not Found
    let cross_cart_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/storefront/carts/{cart_id}"))
                .header("x-ferqora-publishable-key", &pk_b)
                .header("x-ferqora-cart-token", cart_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_cart_resp.status(), StatusCode::NOT_FOUND);

    state.pool.close().await;
}

#[tokio::test]
async fn admin_rbac_step_up_refund_idempotency_gdpr_and_audit_verified() {
    let state = setup_migrated_state().await;
    let app = build_api_router(state.clone());

    let slug = format!("store-adm-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, channel_id) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug,
        "Admin Test Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let owner_token = format!("adm_owner_{}", Uuid::new_v4().simple());
    let catalog_token = format!("adm_cat_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-{}@example.com", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &owner_token,
        true,
        true,
    )
    .await
    .unwrap();
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("cat-{}@example.com", Uuid::new_v4().simple()),
        SystemRole::CatalogManager,
        &catalog_token,
        true,
        false,
    )
    .await
    .unwrap();

    // 1. GET /api/v1/admin/store returns store profile + 6-item onboarding checklist
    let store_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {owner_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(store_resp.status(), StatusCode::OK);
    assert_eq!(
        store_resp.headers().get("cache-control").unwrap(),
        "no-store"
    );

    // 2. Seed an order and captured payment intent ($100.00 = 10000 minor units)
    let order_id = OrderId::new();
    sqlx::query(
        r#"
        INSERT INTO orders (
            id, store_id, channel_id, customer_email, order_number, currency,
            subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
            order_status, payment_status, fulfillment_status
        ) VALUES ($1, $2, $3, 'customer@example.com', 'FQ-P1-100', 'USD', 10000, 0, 0, 0, 10000, 'confirmed', 'paid', 'unfulfilled')
        "#,
    )
    .bind(order_id.as_uuid())
    .bind(store_id.as_uuid())
    .bind(channel_id.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();

    let mut tx = state.pool.begin().await.unwrap();
    let intent_id: PaymentIntentId = PgPaymentRepository::create_intent_in_tx(
        &mut tx,
        ferqora_store::StoreScopeGuard::new(store_id),
        order_id,
        PaymentProvider::StripeV1,
        "acct_p1",
        Money::new(10_000, CurrencyCode::USD).unwrap(),
    )
    .await
    .unwrap();
    sqlx::query(
        "UPDATE payment_intents SET authorized_amount_minor = 10000, captured_amount_minor = 10000, status = 'captured' WHERE id = $1",
    )
    .bind(intent_id.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // 3. CatalogManager attempting to issue a refund -> 403 Forbidden
    let refund_body = serde_json::json!({
        "payment_intent_id": intent_id.to_string(),
        "amount": { "amount_minor": 4000, "currency": "USD" },
        "reason": "Partial refund"
    });
    let forbidden_refund = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {catalog_token}"))
                .header("idempotency-key", "idem-refund-cat-01")
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(refund_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden_refund.status(), StatusCode::FORBIDDEN);

    // 4. Owner with Step-Up MFA issues $40.00 refund -> 201 Created, and replay returns identical refund ID
    let ok_refund = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-refund-owner-01")
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(refund_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_refund.status(), StatusCode::CREATED);
    let r1_bytes = axum::body::to_bytes(ok_refund.into_body(), 4096)
        .await
        .unwrap();
    let r1_json: serde_json::Value = serde_json::from_slice(&r1_bytes).unwrap();

    // Replay same Idempotency-Key -> returns exact same refund ID
    let replay_refund = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-refund-owner-01")
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(refund_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_refund.status(), StatusCode::CREATED);
    let r2_bytes = axum::body::to_bytes(replay_refund.into_body(), 4096)
        .await
        .unwrap();
    let r2_json: serde_json::Value = serde_json::from_slice(&r2_bytes).unwrap();
    assert_eq!(r1_json["id"], r2_json["id"]);

    // 5. GDPR Customer Anonymization & Audit Log Verification
    let cust_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO customers (id, store_id, email, first_name, last_name, status) VALUES ($1, $2, 'pii@example.com', 'Alice', 'Secret', 'active')",
    )
    .bind(cust_id)
    .bind(store_id.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();

    let anon_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/customers/{cust_id}/anonymize"))
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-gdpr-anon-01")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon_resp.status(), StatusCode::OK);

    let audit_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/audit-events")
                .header("authorization", format!("Bearer {owner_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_bytes = axum::body::to_bytes(audit_resp.into_body(), 16384)
        .await
        .unwrap();
    let audit_json: serde_json::Value = serde_json::from_slice(&audit_bytes).unwrap();
    assert!(audit_json["items"].as_array().unwrap().len() >= 2);

    state.pool.close().await;
}

#[tokio::test]
async fn security_negative_tests_cors_body_limit_unauthenticated_and_explicit_501() {
    let state = setup_migrated_state().await;
    let app = build_api_router(state.clone());

    // 1. Untrusted CORS Origin -> 403 CORS_ORIGIN_DENIED
    let cors_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .header("origin", "https://attacker.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cors_bad.status(), StatusCode::FORBIDDEN);

    // 2. Trusted CORS Origin -> 200 OK with Access-Control-Allow-Origin echoed
    let cors_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .header("origin", "https://admin.ferqora.app")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cors_ok.status(), StatusCode::OK);
    assert_eq!(
        cors_ok
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "https://admin.ferqora.app"
    );

    // 3. Unauthenticated admin request -> 401 Unauthorized (Deny-by-default)
    let unauth_admin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/store")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_admin.status(), StatusCode::UNAUTHORIZED);

    // 4. Phase 2 checkout confirm without Idempotency-Key -> 400; without publishable key -> 401
    let co_id = Uuid::new_v4();
    let no_idem = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/checkouts/{co_id}/confirm"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"quote_fingerprint":"fp","payment_provider":"stripe_v1"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_idem.status(), StatusCode::BAD_REQUEST);

    let no_pub_key = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/checkouts/{co_id}/confirm"))
                .header("idempotency-key", "idem-phase2-check-001")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"quote_fingerprint":"fp","payment_provider":"stripe_v1"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_pub_key.status(), StatusCode::UNAUTHORIZED);

    // 5. Payload exceeding max_body_bytes (4096 in test config) -> 413 Payload Too Large
    let huge_body = "x".repeat(8192);
    let too_large = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/carts")
                .header("content-type", "application/json")
                .body(Body::from(huge_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);

    state.pool.close().await;
}

#[tokio::test]
async fn migration_runner_validates_upgrade_from_v1_to_v2_and_detects_checksum_tampering() {
    let config = test_config();
    let admin_pool: PgPool = PgPoolOptions::new()
        .max_connections(2)
        .connect(config.database_url.expose_secret())
        .await
        .unwrap();

    // Create an isolated disposable test database to test v0 -> v1 -> v2 upgrade with live data
    let upgrade_db = format!("ferqora_upg_{}", &Uuid::new_v4().simple().to_string()[..8]);
    sqlx::query(&format!("CREATE DATABASE {upgrade_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();

    let base_url = config
        .database_url
        .expose_secret()
        .rsplit_once('/')
        .unwrap()
        .0;
    let upgrade_url = format!("{base_url}/{upgrade_db}");
    let upg_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&upgrade_url)
        .await
        .unwrap();

    // Step 1: Apply ONLY Phase 0 migration (v1: 0001_initial_schema.up.sql)
    sqlx::raw_sql(MIGRATION_0001_UP_SQL)
        .execute(&upg_pool)
        .await
        .unwrap();
    assert_eq!(
        MigrationRunner::current_version(&upg_pool).await.unwrap(),
        1
    );

    // Step 2: Insert live merchant data at schema v1
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &upg_pool,
        "v1-existing-store",
        "V1 Existing Merchant",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    // Step 3: Run MigrationRunner -> upgrades v1 -> latest without touching existing data!
    let applied = MigrationRunner::run_pending_migrations(&upg_pool)
        .await
        .unwrap();
    assert_eq!(
        applied,
        vec![
            2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
            26, 27, 28
        ]
    );
    assert_eq!(
        MigrationRunner::current_version(&upg_pool).await.unwrap(),
        LATEST_SCHEMA_VERSION
    );

    // Verify existing store row survived the upgrade intact
    let (surviving_name,): (String,) = sqlx::query_as("SELECT name FROM stores WHERE id = $1")
        .bind(store_id.as_uuid())
        .fetch_one(&upg_pool)
        .await
        .unwrap();
    assert_eq!(surviving_name, "V1 Existing Merchant");

    // Step 4: Tamper with schema_version checksum -> MigrationRunner must refuse to proceed
    sqlx::query("UPDATE schema_version SET checksum_sha256 = 'tampered' WHERE version = 1")
        .execute(&upg_pool)
        .await
        .unwrap();
    let tampered_err = MigrationRunner::run_pending_migrations(&upg_pool).await;
    assert!(matches!(
        tampered_err,
        Err(DomainError::Conflict {
            code: "MIGRATION_CHECKSUM_MISMATCH",
            ..
        })
    ));

    upg_pool.close().await;
    sqlx::query(&format!("DROP DATABASE {upgrade_db} WITH (FORCE)"))
        .execute(&admin_pool)
        .await
        .unwrap();
    admin_pool.close().await;
}

#[tokio::test]
async fn tcp_server_graceful_shutdown_completes_cleanly() {
    let state = setup_migrated_state().await;
    let app = build_api_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = listener.local_addr().unwrap();

    let (tx, rx) = oneshot::channel::<()>();
    let server_handle = tokio::spawn(async move {
        serve_with_shutdown(listener, app, async {
            let _ = rx.await;
        })
        .await
    });

    // Verify TCP listener is accepting connections before shutdown
    let stream = tokio::net::TcpStream::connect(local_addr).await;
    assert!(stream.is_ok());
    drop(stream);

    // Signal graceful shutdown
    let _ = tx.send(());
    let join_res = tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("server exited within 5s")
        .expect("server task did not panic");
    assert!(join_res.is_ok());

    state.pool.close().await;
}
