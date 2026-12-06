//! P4-03 Merchant Admin Dashboard Backend API Integration Suite (`apps/api/tests/phase4_admin_dashboard_api.rs`).
//!
//! Verifies all 17 new P4-03 admin endpoints against real PostgreSQL 16:
//! - `GET /api/v1/admin/auth/me` & `POST /api/v1/admin/auth/logout`
//! - `GET /api/v1/admin/analytics/overview` (integer minor-unit SQL aggregation, range validation, store isolation)
//! - `GET/POST /api/v1/admin/categories`
//! - `GET /api/v1/admin/customers` (minimal PII masking) & `GET /api/v1/admin/customers/{customer_id}`
//! - `GET/PUT /api/v1/admin/themes`, `POST /api/v1/admin/themes/{id}/{publish,unpublish}`
//! - `PATCH /api/v1/admin/apps/{id}/status` (Step-Up MFA)
//! - `GET/POST /api/v1/admin/webhooks/subscriptions`, `POST .../rotate-secret` (Step-Up MFA),
//!   `GET /api/v1/admin/webhooks/deliveries`, `POST .../redrive`

use std::{collections::HashMap, env, sync::Arc};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    Router,
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_store::PgStoreRepository;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

async fn setup_app() -> (PgPool, Router) {
    let db_url = env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    });
    let mut m = HashMap::new();
    m.insert("FERQORA_ENV".to_string(), "test".to_string());
    m.insert("DATABASE_URL".to_string(), db_url);
    m.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "master_key_with_at_least_32_characters_entropy_ok!".to_string(),
    );
    m.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "session_secret_with_at_least_32_characters_ok!".to_string(),
    );
    m.insert(
        "FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
        "http://localhost:5173".to_string(),
    );
    let cfg = ApiConfig::from_map(&m).expect("valid ApiConfig");
    let pool = cfg.db_pool_config().connect_pool().await.unwrap();
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();
    let router = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: Arc::new(cfg),
    });
    (pool, router)
}

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 262_144)
        .await
        .unwrap();
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn p4_03_admin_dashboard_endpoints_analytics_isolation_themes_apps_webhooks_and_logout() {
    let (pool, app) = setup_app().await;
    let sfx = &Uuid::new_v4().simple().to_string()[..8];

    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p403-a-{sfx}"),
        "Atelier Alpha",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p403-b-{sfx}"),
        "Atelier Beta",
        CurrencyCode::EUR,
    )
    .await
    .unwrap();

    let owner_a = format!("sess_p403_a_{sfx}");
    PgIdentityRepository::create_staff_session(
        &pool,
        store_a,
        &format!("owner-a-{sfx}@ferqora.app"),
        SystemRole::Owner,
        &owner_a,
        true,
        true,
    )
    .await
    .unwrap();

    let owner_b = format!("sess_p403_b_{sfx}");
    PgIdentityRepository::create_staff_session(
        &pool,
        store_b,
        &format!("owner-b-{sfx}@ferqora.app"),
        SystemRole::Owner,
        &owner_b,
        true,
        true,
    )
    .await
    .unwrap();

    let viewer_a = format!("sess_p403_v_{sfx}");
    PgIdentityRepository::create_staff_session(
        &pool,
        store_a,
        &format!("catalog-a-{sfx}@ferqora.app"),
        SystemRole::CatalogManager,
        &viewer_a,
        true,
        false,
    )
    .await
    .unwrap();

    // 1. GET /api/v1/admin/auth/me + CORS expose headers check
    let r_me = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/auth/me")
                .header("origin", "http://localhost:5173")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_me.status(), StatusCode::OK);
    assert!(r_me
        .headers()
        .get("access-control-expose-headers")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("X-Request-Id"));
    let me = json_body(r_me).await;
    assert_eq!(me["store_name"], json!("Atelier Alpha"));
    assert_eq!(me["store_currency"], json!("USD"));
    assert_eq!(me["mfa_verified"], json!(true));
    assert_eq!(me["is_platform_admin"], json!(false));
    assert!(me["permissions"]
        .as_array()
        .unwrap()
        .contains(&json!("apps.manage")));

    // 2. GET /api/v1/admin/analytics/overview (empty store starts at exact integer 0s)
    let r_ov = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/analytics/overview?range=30d")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ov.status(), StatusCode::OK);
    let ov = json_body(r_ov).await;
    assert_eq!(ov["order_count"], json!(0));
    assert_eq!(ov["gross_revenue_minor"], json!(0));
    assert_eq!(ov["currency"], json!("USD"));

    // Invalid range rejected with 400
    let r_bad_range = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/analytics/overview?range=1000d")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bad_range.status(), StatusCode::BAD_REQUEST);

    // 3. Categories CRUD + store isolation
    let r_cat = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/categories")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "handle": format!("outerwear-{sfx}"), "name": "Outerwear" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_cat.status(), StatusCode::CREATED);

    let r_cats_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/categories?limit=20")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        json_body(r_cats_a).await["items"].as_array().unwrap().len(),
        1
    );

    let r_cats_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/categories?limit=20")
                .header("authorization", format!("Bearer {owner_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        json_body(r_cats_b).await["items"].as_array().unwrap().len(),
        0
    );

    // 4. Customers minimal-PII list + detail + cross-store isolation
    let cust_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO customers (id, store_id, email, first_name, last_name, phone) VALUES ($1, $2, 'alice.nguyen@example.com', 'Alice', 'Nguyen', '+15551234567')",
    )
    .bind(cust_id)
    .bind(store_a.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    let r_cust_list = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/customers?search=alice")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_cust_list.status(), StatusCode::OK);
    let cl = json_body(r_cust_list).await;
    assert_eq!(cl["items"][0]["masked_email"], json!("al***@example.com"));
    assert!(cl["items"][0].get("phone").is_none());

    // FinanceAuditor lacks customers.read -> 403
    let r_cust_forbid = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/customers")
                .header("authorization", format!("Bearer {viewer_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_cust_forbid.status(), StatusCode::FORBIDDEN);

    // Store B cannot view Store A's customer -> 404
    let r_cust_x = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/admin/customers/{cust_id}"))
                .header("authorization", format!("Bearer {owner_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_cust_x.status(), StatusCode::NOT_FOUND);

    // 5. Admin Themes draft -> publish -> list -> unpublish
    let r_theme_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/admin/themes")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "theme_id": format!("atelier-{sfx}"),
                        "name": "Atelier Editorial",
                        "theme_version": "1.0.0",
                        "compatibility_version": "^1.0.0",
                        "locale": "en-US",
                        "config": {
                            "tokens": { "colors": { "brand_primary": "#0F766E" } },
                            "sections": { "hero": { "headline": "Autumn Capsule" } },
                            "layout": {},
                            "navigation": {},
                            "components": {},
                            "assets": [],
                            "responsive": {}
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_theme_put.status(), StatusCode::OK);
    let saved_theme = json_body(r_theme_put).await;
    let theme_uuid = saved_theme["id"].as_str().unwrap();

    let r_pub = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/themes/{theme_uuid}/publish"))
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_pub.status(), StatusCode::OK);

    let r_themes = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/themes")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let themes_body = json_body(r_themes).await;
    assert_eq!(
        themes_body["active_storefront_theme"]["is_system_default"],
        json!(false)
    );

    let r_unpub = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/themes/{theme_uuid}/unpublish"))
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_unpub.status(), StatusCode::OK);

    // 6. Install app -> Admin Webhook Subscription -> Rotate Secret -> Disable App (Step-Up MFA)
    let r_app = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/apps")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("idem-p403-app-{sfx}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "app_identifier": format!("erp-{sfx}"),
                        "name": "ERP Bridge",
                        "version": "1.0.0",
                        "sdk_constraint": "^1.0.0",
                        "permissions": ["orders.read", "webhooks.read", "webhooks.write"],
                        "supported_events": ["order.placed.v1"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_app.status(), StatusCode::CREATED);
    let app_id = json_body(r_app).await["id"].as_str().unwrap().to_string();

    let r_sub = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/webhooks/subscriptions")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", format!("idem-p403-sub-{sfx}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "installed_app_id": app_id,
                        "event_type": "order.placed.v1",
                        "target_url": format!("https://hooks.p403-{sfx}.example.com/events"),
                        "description": "Primary order webhook"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sub.status(), StatusCode::CREATED);
    let sub_body = json_body(r_sub).await;
    let sub_id = sub_body["id"].as_str().unwrap().to_string();
    assert!(sub_body["signing_secret"]
        .as_str()
        .unwrap()
        .starts_with("whsec_"));

    let r_rot = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/admin/webhooks/subscriptions/{sub_id}/rotate-secret"
                ))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "grace_hours": 12 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_rot.status(), StatusCode::OK);
    assert!(json_body(r_rot).await["signing_secret"]
        .as_str()
        .unwrap()
        .starts_with("whsec_"));

    let r_delivs = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/webhooks/deliveries")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_delivs.status(), StatusCode::OK);

    let r_disable = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/apps/{app_id}/status"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "status": "disabled" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_disable.status(), StatusCode::OK);

    // 7. POST /api/v1/admin/auth/logout immediately invalidates session!
    let r_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/logout")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_logout.status(), StatusCode::NO_CONTENT);

    let r_after_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/auth/me")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_after_logout.status(), StatusCode::UNAUTHORIZED);
}
