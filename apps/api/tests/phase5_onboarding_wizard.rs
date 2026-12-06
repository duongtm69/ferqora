//! Phase 5 Wave 1 Milestone 1.3: Guided 6-Step Store Onboarding Progress Engine
//! PG16 Integration Tests (`apps/api/tests/phase5_onboarding_wizard.rs`).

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
use sqlx::{postgres::PgPoolOptions, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

const DEFAULT_BASE_URL: &str = "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test";

fn base_db_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| DEFAULT_BASE_URL.to_string())
}

fn admin_postgres_url(url: &str) -> String {
    if let Some((prefix, _)) = url.rsplit_once('/') {
        format!("{prefix}/postgres")
    } else {
        url.to_string()
    }
}

fn db_url_for(base: &str, db_name: &str) -> String {
    if let Some((prefix, _)) = base.rsplit_once('/') {
        format!("{prefix}/{db_name}")
    } else {
        base.to_string()
    }
}

async fn create_isolated_db(prefix: &str) -> (String, String, PgPool) {
    let base = base_db_url();
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_postgres_url(&base))
        .await
        .expect("connect postgres admin db");
    let db_name = format!("{prefix}_{}", &Uuid::new_v4().simple().to_string()[..10]);
    sqlx::query(&format!("CREATE DATABASE {db_name}"))
        .execute(&admin_pool)
        .await
        .expect("create isolated test db");
    admin_pool.close().await;

    let url = db_url_for(&base, &db_name);
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&url)
        .await
        .expect("connect isolated test db");
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("run migrations");
    (db_name, url, pool)
}

async fn drop_isolated_db(db_name: &str, pool: PgPool) {
    pool.close().await;
    let base = base_db_url();
    if let Ok(admin_pool) = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_postgres_url(&base))
        .await
    {
        let _ = sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
        )
        .bind(db_name)
        .execute(&admin_pool)
        .await;
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {db_name}"))
            .execute(&admin_pool)
            .await;
        admin_pool.close().await;
    }
}

fn make_api_config(db_url: &str) -> ApiConfig {
    let mut vars = HashMap::new();
    vars.insert("FERQORA_ENV".to_string(), "test".to_string());
    vars.insert("DATABASE_URL".to_string(), db_url.to_string());
    vars.insert("FERQORA_BIND_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "test_master_key_32_bytes_min_onboard19".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "test_session_secret_32_bytes_onboard19".to_string(),
    );
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_test_onboard19_32_bytes_0000".to_string(),
    );
    vars.insert(
        "FERQORA_RUN_MIGRATIONS_ON_STARTUP".to_string(),
        "false".to_string(),
    );
    ApiConfig::from_map(&vars).expect("valid ApiConfig")
}

async fn send_json(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = match body {
        Some(json) => builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&json).unwrap()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 262_144)
        .await
        .unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}));
    (status, parsed)
}

#[tokio::test]
async fn onboarding_wizard_evaluates_zero_to_six_steps_from_live_pg16_state() {
    let (db_name, db_url, pool) = create_isolated_db("fq_p5_onboard").await;
    let app = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: Arc::new(make_api_config(&db_url)),
    });

    let (store_id, _channel_id) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "onb-shop",
        "Onboard Shop",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let token = format!("adm_onb_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &pool,
        store_id,
        "owner-onb@ferqora.test",
        SystemRole::Owner,
        &token,
        true,
        true,
    )
    .await
    .unwrap();
    let auth = format!("Bearer {token}");

    // 1. Freshly provisioned default store evaluates to 2/6 (store_profile + shipping_and_tax seeded)
    let (st, s0) = send_json(
        &app,
        "GET",
        "/api/v1/admin/onboarding",
        &[("authorization", auth.as_str())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(s0["completed_steps"], 2);
    assert_eq!(s0["total_steps"], 6);
    assert_eq!(s0["percent_complete"], 33);
    assert_eq!(s0["is_complete"], false);

    // 2. Step 1: Activate store profile
    let (st, _) = send_json(
        &app,
        "PATCH",
        "/api/v1/admin/store",
        &[
            ("authorization", auth.as_str()),
            ("x-step-up-verified", "true"),
        ],
        Some(serde_json::json!({ "status": "active" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 3. Step 2: Publish an active product
    let (st, prod) = send_json(
        &app,
        "POST",
        "/api/v1/admin/products",
        &[
            ("authorization", auth.as_str()),
            ("idempotency-key", "idem-onb-prod-1"),
        ],
        Some(serde_json::json!({
            "title": "Onboarding Mug",
            "handle": "onboarding-mug",
            "tax_class": "standard",
            "status": "active",
            "variants": [{
                "sku": "ONB-MUG-1",
                "title": "Standard",
                "price": { "amount_minor": 1800, "currency": "USD" },
                "requires_shipping": true,
                "track_inventory": true
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create product: {prod}");
    let variant_id = prod["variants"][0]["id"].as_str().unwrap();

    // 4. Step 3: Ensure active warehouse location exists + set initial inventory
    let (st, locs) = send_json(
        &app,
        "GET",
        "/api/v1/admin/inventory/locations",
        &[("authorization", auth.as_str())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "list locations: {locs}");
    let _loc_id = locs["items"][0]["id"].as_str().unwrap();

    let (st, inv_adj) = send_json(
        &app,
        "POST",
        "/api/v1/admin/inventory/adjustments",
        &[
            ("authorization", auth.as_str()),
            ("idempotency-key", "idem-onb-inv-1"),
        ],
        Some(serde_json::json!({
            "variant_id": variant_id,
            "quantity_delta": 25,
            "reason": "initial_stock"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "adjust inventory: {inv_adj}");

    // 5. Step 4: Create shipping zone/method/rate & tax zone/rule
    let (st, sz) = send_json(
        &app,
        "POST",
        "/api/v1/admin/shipping/zones",
        &[
            ("authorization", auth.as_str()),
            ("idempotency-key", "idem-onb-sz-1"),
        ],
        Some(serde_json::json!({ "name": "US", "country_codes": ["US"] })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, sm) = send_json(
        &app,
        "POST",
        "/api/v1/admin/shipping/methods",
        &[
            ("authorization", auth.as_str()),
            ("idempotency-key", "idem-onb-sm-1"),
        ],
        Some(serde_json::json!({ "zone_id": sz["id"], "code": "us-std", "name": "US Standard" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/admin/shipping/rates",
        &[
            ("authorization", auth.as_str()),
            ("idempotency-key", "idem-onb-sr-1"),
        ],
        Some(serde_json::json!({ "method_id": sm["id"], "currency": "USD", "amount_minor": 500 })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, tz) = send_json(
        &app,
        "POST",
        "/api/v1/admin/tax/zones",
        &[
            ("authorization", auth.as_str()),
            ("idempotency-key", "idem-onb-tz-1"),
        ],
        Some(serde_json::json!({
            "code": "us-onb-tax",
            "name": "US Tax",
            "country_code": "US",
            "region_code": null
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create tax zone: {tz}");
    let (st, tr) = send_json(
        &app,
        "POST",
        "/api/v1/admin/tax/rules",
        &[
            ("authorization", auth.as_str()),
            ("idempotency-key", "idem-onb-tr-1"),
        ],
        Some(serde_json::json!({
            "tax_zone_id": tz["id"],
            "code": "us-std-8",
            "name": "US 8%",
            "tax_class": "standard",
            "rate_bps": 800,
            "priority": 10,
            "active": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create tax rule: {tr}");

    // 6. Step 5: Acknowledge manual payment readiness via PUT /api/v1/admin/onboarding
    let (st, s5) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/onboarding",
        &[("authorization", auth.as_str())],
        Some(serde_json::json!({ "acknowledge_step": "payments_configured" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(s5["completed_steps"], 5);
    assert_eq!(s5["is_complete"], false);

    // Invalid step key rejected fail-closed
    let (st_bad, _) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/onboarding",
        &[("authorization", auth.as_str())],
        Some(serde_json::json!({ "acknowledge_step": "bogus_step" })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // 7. Step 6: Create storefront key + enable console_sink transactional email -> 6/6 complete!
    let pk = format!("pk_test_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        &pool,
        store_id,
        "Storefront",
        &pk,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    let (st, _) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/settings/notifications/email",
        &[
            ("authorization", auth.as_str()),
            ("x-step-up-verified", "true"),
        ],
        Some(serde_json::json!({
            "provider_kind": "console_sink",
            "enabled": true,
            "from_name": "Onboard Shop",
            "from_email": "orders@onb.example"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, s6) = send_json(
        &app,
        "GET",
        "/api/v1/admin/onboarding",
        &[("authorization", auth.as_str())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(s6["completed_steps"], 6);
    assert_eq!(s6["percent_complete"], 100);
    assert_eq!(s6["is_complete"], true);

    // Verify audit event written on onboarding mutation
    let (audit_cnt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_events WHERE store_id = $1 AND action = 'store.onboarding.updated'",
    )
    .bind(store_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_cnt, 1);

    drop_isolated_db(&db_name, pool).await;
}
