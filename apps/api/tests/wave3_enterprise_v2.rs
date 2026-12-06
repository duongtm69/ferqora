//! Wave 3 (`FERQORA Enterprise v2.0`) Live PostgreSQL 16 Gate Verification Suite (`M3.1`–`M3.6`).

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{HeaderMap, Request, StatusCode},
    Router,
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner, RequestId, StoreId, UserId};
use ferqora_identity::{PgEnterpriseIdentityRepository, PgIdentityRepository, SystemRole};
use ferqora_migrator::{import_legacy_orders_idempotent, SourcePlatform};
use ferqora_store::{PgStoreRepository, StoreScopeGuard};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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
        .max_connections(16)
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
        "test_master_key_32_bytes_minimum_wave3!".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "test_session_secret_32_bytes_min_wave3!".to_string(),
    );
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_test_local_wave3_32_bytes_000".to_string(),
    );
    vars.insert(
        "FERQORA_RUN_MIGRATIONS_ON_STARTUP".to_string(),
        "false".to_string(),
    );
    vars.insert(
        "FERQORA_REQUEST_TIMEOUT_MS".to_string(),
        "30000".to_string(),
    );
    vars.insert("FERQORA_MAX_BODY_BYTES".to_string(), "2097152".to_string());
    vars.insert(
        "FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
        "https://admin.ferqora.app,https://shop.ferqora.app".to_string(),
    );
    ApiConfig::from_map(&vars).expect("valid ApiConfig")
}

async fn seed_store_owner_and_pk(
    pool: &PgPool,
    slug: &str,
) -> (StoreId, Uuid, UserId, String, String) {
    let (store_id, channel_id) = PgStoreRepository::create_store_with_default_channel(
        pool,
        slug,
        "Wave3 Enterprise",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let owner_token = format!("adm_w3_{}", Uuid::new_v4().simple());
    let session = PgIdentityRepository::create_staff_session(
        pool,
        store_id,
        &format!("owner-{slug}-{}@ferqora.test", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &owner_token,
        true,
        true,
    )
    .await
    .unwrap();
    let pk = format!("pk_test_w3_{}", &Uuid::new_v4().simple().to_string()[..12]);
    PgIdentityRepository::create_api_key(
        pool,
        store_id,
        "Wave3 Storefront Key",
        &pk,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();
    (store_id, channel_id.as_uuid(), session.0, owner_token, pk)
}

async fn send_json(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = match body {
        Some(val) => builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&val).unwrap()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }))
    };
    (status, resp_headers, val)
}

fn wasm_eval_le_module() -> Vec<u8> {
    // eval_policy(arg0, arg1) -> i64: return (arg0 <= arg1) ? 1 : 0
    vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + v1
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7e, 0x7e, 0x01, 0x7e, // type (i64, i64) -> i64
        0x03, 0x02, 0x01, 0x00, // func idx 0 -> type 0
        0x05, 0x03, 0x01, 0x00, 0x01, // memory: min 1 page
        0x07, 0x0f, 0x01, 0x0b, b'e', b'v', b'a', b'l', b'_', b'p', b'o', b'l', b'i', b'c', b'y',
        0x00, 0x00, // export eval_policy func 0
        0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x57, 0x0b, // code
    ]
}

fn wasm_infinite_loop_module() -> Vec<u8> {
    vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x07, 0x01, 0x60, 0x02, 0x7e, 0x7e,
        0x01, 0x7e, 0x03, 0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x0f, 0x01, 0x0b,
        b'e', b'v', b'a', b'l', b'_', b'p', b'o', b'l', b'i', b'c', b'y', 0x00, 0x00, 0x0a, 0x0b,
        0x01, 0x09, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x42, 0x01, 0x0b,
    ]
}

fn wasm_forbidden_import_module() -> Vec<u8> {
    vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x07, 0x01, 0x60, 0x02, 0x7e, 0x7e,
        0x01, 0x7e, 0x02, 0x08, 0x01, 0x01, b'w', 0x01, b'f', 0x00,
        0x00, // host import section!
        0x03, 0x02, 0x01, 0x00, 0x07, 0x0f, 0x01, 0x0b, b'e', b'v', b'a', b'l', b'_', b'p', b'o',
        b'l', b'i', b'c', b'y', 0x00, 0x00, 0x0a, 0x06, 0x01, 0x04, 0x00, 0x42, 0x01, 0x0b,
    ]
}

#[tokio::test]
async fn wave3_m3_1_to_m3_6_enterprise_gates_on_pg16() {
    let (db_name, db_url, pool) = create_isolated_db("fq_wave3").await;
    let cfg = Arc::new(make_api_config(&db_url));
    let app = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: cfg.clone(),
    });
    let (store_id, channel_id, _staff_id, owner_tok, pk_key) =
        seed_store_owner_and_pk(&pool, "wave3-enterprise").await;
    let auth = format!("Bearer {owner_tok}");

    // Seed product + component variants + inventory location
    let prod_id = Uuid::new_v4();
    let var_bundle = Uuid::new_v4();
    let var_a = Uuid::new_v4();
    let var_b = Uuid::new_v4();
    let item_a = Uuid::new_v4();
    let item_b = Uuid::new_v4();
    let loc_id = Uuid::new_v4();
    sqlx::query("INSERT INTO products (id, store_id, title, handle, status, tax_class, version) VALUES ($1, $2, 'Pro Kit', 'pro-kit', 'active', 'standard', 1)")
        .bind(prod_id).bind(store_id.as_uuid()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO product_variants (id, store_id, product_id, sku, title) VALUES ($1, $2, $3, 'KIT-PARENT', 'Kit'), ($4, $2, $3, 'COMP-A', 'Comp A'), ($5, $2, $3, 'COMP-B', 'Comp B')")
        .bind(var_bundle).bind(store_id.as_uuid()).bind(prod_id).bind(var_a).bind(var_b).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO inventory_items (id, store_id, variant_id, sku_snapshot, tracked) VALUES ($1, $2, $3, 'COMP-A', true), ($4, $2, $5, 'COMP-B', true)")
        .bind(item_a).bind(store_id.as_uuid()).bind(var_a).bind(item_b).bind(var_b).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO inventory_locations (id, store_id, code, name, country_code, priority, active) VALUES ($1, $2, 'dc-1', 'Primary DC', 'US', 1, true)")
        .bind(loc_id).bind(store_id.as_uuid()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO inventory_balances (store_id, item_id, variant_id, location_id, on_hand, reserved, allocated) VALUES ($1, $2, $3, $4, 10, 0, 0), ($1, $5, $6, $4, 3, 0, 0)")
        .bind(store_id.as_uuid()).bind(item_a).bind(var_a).bind(loc_id).bind(item_b).bind(var_b).execute(&pool).await.unwrap();

    // =========================================================================
    // M3.1: B2B Organization, Net-30 Credit Limit Enforcement & Quote -> Order
    // =========================================================================
    let (st_org, _, org_body) = send_json(
        &app,
        "POST",
        "/api/v1/admin/b2b/organizations",
        &[("authorization", &auth)],
        Some(json!({
            "slug": "acme-wholesale",
            "name": "Acme Wholesale LLC",
            "payment_terms": "net_30",
            "credit_limit_minor": 10000,
            "currency": "USD"
        })),
    )
    .await;
    assert_eq!(st_org, StatusCode::CREATED);
    let org_id = org_body["id"].as_str().unwrap().to_string();

    // Create excessive quote (12000 > 10000 credit limit) -> conversion MUST fail 409
    let (st_q_big, _, q_big) = send_json(
        &app,
        "POST",
        "/api/v1/admin/b2b/quotes",
        &[("authorization", &auth)],
        Some(json!({
            "organization_id": org_id,
            "tax_minor": 0,
            "lines": [{ "variant_id": var_a, "quantity": 2, "unit_price_minor": 6000 }]
        })),
    )
    .await;
    assert_eq!(st_q_big, StatusCode::CREATED);
    let (st_conv_fail, _, _) = send_json(
        &app,
        "POST",
        &format!(
            "/api/v1/admin/b2b/quotes/{}/convert",
            q_big["id"].as_str().unwrap()
        ),
        &[("authorization", &auth)],
        Some(json!({ "customer_email": "buyer@acme.test" })),
    )
    .await;
    assert_eq!(st_conv_fail, StatusCode::CONFLICT);

    // Valid quote (7500 <= 10000) -> converts cleanly & increments credit_used_minor
    let (st_q_ok, _, q_ok) = send_json(
        &app,
        "POST",
        "/api/v1/admin/b2b/quotes",
        &[("authorization", &auth)],
        Some(json!({
            "organization_id": org_id,
            "tax_minor": 500,
            "lines": [{ "variant_id": var_a, "quantity": 1, "unit_price_minor": 7000 }]
        })),
    )
    .await;
    assert_eq!(st_q_ok, StatusCode::CREATED);
    let (st_conv_ok, _, conv_body) = send_json(
        &app,
        "POST",
        &format!(
            "/api/v1/admin/b2b/quotes/{}/convert",
            q_ok["id"].as_str().unwrap()
        ),
        &[("authorization", &auth)],
        Some(json!({ "customer_email": "buyer@acme.test" })),
    )
    .await;
    assert_eq!(st_conv_ok, StatusCode::OK);
    assert_eq!(conv_body["status"], "converted");
    let b2b_order_id = conv_body["converted_order_id"]
        .as_str()
        .unwrap()
        .to_string();

    // =========================================================================
    // M3.2: Composite Bundles & Atomic Component Deduction (Zero Partial Deduction)
    // =========================================================================
    let (st_bnd, _, _) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/catalog/bundles",
        &[("authorization", &auth)],
        Some(json!({
            "parent_product_id": prod_id,
            "parent_variant_id": var_bundle,
            "bundle_kind": "fixed_bundle",
            "pricing_mode": "fixed_bundle_price",
            "components": [
                { "component_variant_id": var_a, "quantity_per_unit": 2 },
                { "component_variant_id": var_b, "quantity_per_unit": 2 }
            ]
        })),
    )
    .await;
    assert_eq!(st_bnd, StatusCode::OK);

    // Reserve 2 bundles -> needs var_a=4 (have 10), var_b=4 (have 3) -> MUST fail 409 with ZERO reservation on var_a!
    let (st_bnd_fail, _, _) = send_json(
        &app,
        "POST",
        "/api/v1/admin/inventory/bundles/reserve",
        &[("authorization", &auth)],
        Some(json!({ "parent_variant_id": var_bundle, "quantity": 2 })),
    )
    .await;
    assert_eq!(st_bnd_fail, StatusCode::CONFLICT);
    let (res_a_after_fail,): (i64,) = sqlx::query_as(
        "SELECT reserved FROM inventory_balances WHERE store_id = $1 AND variant_id = $2",
    )
    .bind(store_id.as_uuid())
    .bind(var_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        res_a_after_fail, 0,
        "Failed bundle reserve must leave ZERO partial reservations"
    );

    // Reserve 1 bundle -> needs 2 of each -> succeeds cleanly
    let (st_bnd_ok, _, _) = send_json(
        &app,
        "POST",
        "/api/v1/admin/inventory/bundles/reserve",
        &[("authorization", &auth)],
        Some(json!({ "parent_variant_id": var_bundle, "quantity": 1 })),
    )
    .await;
    assert_eq!(st_bnd_ok, StatusCode::OK);

    // =========================================================================
    // M3.3: Sandboxed WASM Policy Runtime (valid allow/deny, fuel limit, forbidden WASI import)
    // =========================================================================
    let bad_wasm = wasm_forbidden_import_module();
    let bad_sha = hex::encode(Sha256::digest(&bad_wasm));
    let (st_wasm_imp, _, _) = send_json(
        &app,
        "POST",
        "/api/v1/admin/extensions/wasm-hooks",
        &[("authorization", &auth)],
        Some(json!({
            "hook_point": "checkout_discount_cap",
            "name": "bad-wasi",
            "wasm_bytecode": bad_wasm,
            "wasm_sha256": bad_sha
        })),
    )
    .await;
    assert_eq!(
        st_wasm_imp,
        StatusCode::BAD_REQUEST,
        "Host/WASI imports must fail closed"
    );

    let ok_wasm = wasm_eval_le_module();
    let ok_sha = hex::encode(Sha256::digest(&ok_wasm));
    let (st_wasm_ok, _, wasm_hook) = send_json(
        &app,
        "POST",
        "/api/v1/admin/extensions/wasm-hooks",
        &[("authorization", &auth)],
        Some(json!({
            "hook_point": "checkout_discount_cap",
            "name": "max-cap",
            "wasm_bytecode": ok_wasm,
            "wasm_sha256": ok_sha,
            "fuel_budget": 10000
        })),
    )
    .await;
    assert_eq!(st_wasm_ok, StatusCode::CREATED);
    let hook_id = wasm_hook["id"].as_str().unwrap();

    let (st_ex1, _, ex1) = send_json(
        &app,
        "POST",
        &format!("/api/v1/admin/extensions/wasm-hooks/{hook_id}/execute"),
        &[("authorization", &auth)],
        Some(json!({ "arg0": 15, "arg1": 20 })),
    )
    .await;
    assert_eq!(st_ex1, StatusCode::OK);
    assert_eq!(ex1["outcome"], "allow");

    let loop_wasm = wasm_infinite_loop_module();
    let loop_sha = hex::encode(Sha256::digest(&loop_wasm));
    let (_, _, loop_hook) = send_json(
        &app,
        "POST",
        "/api/v1/admin/extensions/wasm-hooks",
        &[("authorization", &auth)],
        Some(json!({
            "hook_point": "tax_override_guard",
            "name": "loop-bomb",
            "wasm_bytecode": loop_wasm,
            "wasm_sha256": loop_sha,
            "fuel_budget": 2000
        })),
    )
    .await;
    let (st_ex_loop, _, ex_loop) = send_json(
        &app,
        "POST",
        &format!(
            "/api/v1/admin/extensions/wasm-hooks/{}/execute",
            loop_hook["id"].as_str().unwrap()
        ),
        &[("authorization", &auth)],
        Some(json!({ "arg0": 1, "arg1": 1 })),
    )
    .await;
    assert_eq!(st_ex_loop, StatusCode::OK);
    assert_eq!(ex_loop["outcome"], "fuel_exhausted");

    // =========================================================================
    // M3.4: POS Register, Offline Sync Idempotency, Shift Close & GraphQL v2 Guards
    // =========================================================================
    let (st_reg, _, reg) = send_json(
        &app,
        "POST",
        "/api/v1/admin/pos/registers",
        &[("authorization", &auth)],
        Some(json!({ "location_id": loc_id, "code": "pos-01", "name": "Counter 1" })),
    )
    .await;
    assert_eq!(st_reg, StatusCode::CREATED);
    let (st_sh, _, shift) = send_json(
        &app,
        "POST",
        "/api/v1/admin/pos/shifts",
        &[("authorization", &auth)],
        Some(json!({ "register_id": reg["id"], "currency": "USD", "opening_float_minor": 10000 })),
    )
    .await;
    assert_eq!(st_sh, StatusCode::CREATED);
    let shift_id = shift["id"].as_str().unwrap();

    let sync_body = json!({
        "items": [
            { "client_idempotency_key": "pos-tx-001", "payment_method": "cash", "currency": "USD", "total_minor": 2500 },
            { "client_idempotency_key": "pos-tx-002", "payment_method": "card_present", "currency": "USD", "total_minor": 4000 }
        ]
    });
    let (st_sync1, _, sy1) = send_json(
        &app,
        "POST",
        &format!("/api/v1/admin/pos/shifts/{shift_id}/offline-sync"),
        &[("authorization", &auth)],
        Some(sync_body.clone()),
    )
    .await;
    assert_eq!(st_sync1, StatusCode::OK);
    assert_eq!(sy1["synced_count"], 2);

    // Replay same batch -> replayed=2, synced=0
    let (st_sync2, _, sy2) = send_json(
        &app,
        "POST",
        &format!("/api/v1/admin/pos/shifts/{shift_id}/offline-sync"),
        &[("authorization", &auth)],
        Some(sync_body),
    )
    .await;
    assert_eq!(st_sync2, StatusCode::OK);
    assert_eq!(sy2["synced_count"], 0);
    assert_eq!(sy2["replayed_count"], 2);

    let (st_cls, _, cls) = send_json(
        &app,
        "POST",
        &format!("/api/v1/admin/pos/shifts/{shift_id}/close"),
        &[("authorization", &auth)],
        Some(json!({ "counted_cash_minor": 12500 })),
    )
    .await;
    assert_eq!(st_cls, StatusCode::OK);
    assert_eq!(cls["variance_minor"], 0);

    // GraphQL v2 read query vs blocked mutation / introspection / deep nesting
    let (st_gql_ok, _, gql_ok) = send_json(
        &app,
        "POST",
        "/api/v2/storefront/graphql",
        &[("X-Ferqora-Publishable-Key", &pk_key)],
        Some(
            json!({ "query": "query { store { slug name currency } products { handle title } }" }),
        ),
    )
    .await;
    assert_eq!(st_gql_ok, StatusCode::OK);
    assert_eq!(gql_ok["data"]["store"]["slug"], "wave3-enterprise");

    for bad_q in [
        "mutation { deleteStore { ok } }",
        "{ __schema { types { name } } }",
        "{ a { b { c { d { e { f { g { h { i } } } } } } } } }",
    ] {
        let (st_bad_gql, _, _) = send_json(
            &app,
            "POST",
            "/api/v2/storefront/graphql",
            &[("X-Ferqora-Publishable-Key", &pk_key)],
            Some(json!({ "query": bad_q })),
        )
        .await;
        assert_eq!(st_bad_gql, StatusCode::BAD_REQUEST);
    }

    // =========================================================================
    // M3.5: 10,000-Order Shopify Parity Import + Idempotent Re-run
    // =========================================================================
    let _ = channel_id;
    let mut csv = String::from("external_id,customer_email,currency,subtotal_minor,tax_minor,shipping_minor,discount_minor\n");
    for i in 0..10_000 {
        csv.push_str(&format!("S{i:05},cust{i}@shop.test,USD,2500,250,500,100\n"));
    }
    let scope = StoreScopeGuard::new(store_id);
    let rep1 = import_legacy_orders_idempotent(
        &pool,
        scope,
        None,
        RequestId::new(),
        SourcePlatform::Shopify,
        &csv,
    )
    .await
    .unwrap();
    assert_eq!(rep1.rows_parsed, 10_000);
    assert_eq!(rep1.rows_inserted, 10_000);
    assert!(rep1.financial_parity_verified);
    assert_eq!(rep1.source_total_minor, 10_000 * 3150);

    let rep2 = import_legacy_orders_idempotent(
        &pool,
        scope,
        None,
        RequestId::new(),
        SourcePlatform::Shopify,
        &csv,
    )
    .await
    .unwrap();
    assert_eq!(rep2.rows_inserted, 0);
    assert_eq!(rep2.rows_skipped_idempotent, 10_000);
    assert!(rep2.financial_parity_verified);

    // =========================================================================
    // M3.6: SSO FQMF2, SCIM Instant Session Revocation, E-Invoicing & SIEM NDJSON
    // =========================================================================
    let (st_sso, _, sso_body) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/enterprise/sso-providers",
        &[("authorization", &auth), ("X-Step-Up-Verified", "true")],
        Some(json!({
            "provider_kind": "oidc",
            "slug": "okta-prod",
            "issuer_url": "https://id.acme.example.com",
            "client_id": "ferqora-ent-client",
            "client_secret": "oidc_secret_w3_9988",
            "enabled": true
        })),
    )
    .await;
    assert_eq!(st_sso, StatusCode::OK);
    assert_eq!(sso_body["has_secret"], true);
    let dec_sso = PgEnterpriseIdentityRepository::decrypt_sso_secret(
        &pool,
        scope,
        cfg.master_key.expose_secret().as_bytes(),
        "okta-prod",
    )
    .await
    .unwrap();
    assert_eq!(dec_sso.as_deref(), Some("oidc_secret_w3_9988"));

    // Create federated staff session -> SCIM deactivate MUST immediately revoke session!
    let scim_email = "federated.staff@acme.example.com";
    let fed_tok = format!("adm_fed_{}", Uuid::new_v4().simple());
    let (fed_uid, fed_sess_id) = PgIdentityRepository::create_staff_session(
        &pool,
        store_id,
        scim_email,
        SystemRole::OrderFulfillmentStaff,
        &fed_tok,
        true,
        false,
    )
    .await
    .unwrap();
    let _ = fed_uid;
    let (st_scim_off, _, _) = send_json(
        &app,
        "POST",
        "/api/v1/admin/enterprise/scim/users",
        &[("authorization", &auth)],
        Some(json!({
            "external_id": "okta-u-777",
            "email": scim_email,
            "full_name": "Federated Staff",
            "role_slug": "orders_agent",
            "active": false
        })),
    )
    .await;
    assert_eq!(st_scim_off, StatusCode::OK);
    let (revoked_at,): (Option<chrono::DateTime<chrono::Utc>>,) =
        sqlx::query_as("SELECT revoked_at FROM sessions WHERE id = $1")
            .bind(fed_sess_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        revoked_at.is_some(),
        "SCIM deactivation must revoke active sessions immediately"
    );

    // E-Invoicing (VN Decree 70 & EU Peppol UBL 2.1)
    let (st_vn, _, einv_vn) = send_json(
        &app,
        "POST",
        "/api/v1/admin/tax/einvoices",
        &[("authorization", &auth)],
        Some(json!({
            "order_id": b2b_order_id,
            "standard": "vn_decree_70",
            "seller_tax_id": "0312345678",
            "buyer_tax_id": "0109998887"
        })),
    )
    .await;
    assert_eq!(st_vn, StatusCode::CREATED);
    assert!(einv_vn["payload_xml"].as_str().unwrap().contains("<HDon>"));

    // SIEM sink FQMF2 + NDJSON export
    let (st_siem, _, siem_cfg) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/enterprise/siem/sinks/webhook_ndjson",
        &[("authorization", &auth), ("X-Step-Up-Verified", "true")],
        Some(json!({
            "endpoint_url": "https://siem.acme.example.com/ingest",
            "enabled": true,
            "auth_token": "siem_bearer_w3_4411"
        })),
    )
    .await;
    assert_eq!(st_siem, StatusCode::OK);
    assert_eq!(siem_cfg["has_token"], true);

    let (st_ndj, _, ndj_body) = send_json(
        &app,
        "GET",
        "/api/v1/admin/enterprise/siem/audit-export",
        &[("authorization", &auth)],
        None,
    )
    .await;
    assert_eq!(st_ndj, StatusCode::OK);
    assert!(ndj_body["raw"]
        .as_str()
        .unwrap()
        .contains("b2b.quote.converted"));

    drop_isolated_db(&db_name, pool).await;
}
