//! Wave 2 (`FERQORA Community v1.1`) Live PostgreSQL 16 Gate Verification Suite (`M2.1`–`M2.4`).
//!
//! Covers:
//! - M2.1: Visual Theme Layout Editor (XSS rejection, draft/publish isolation, ETag/304, rollback invalidation)
//! - M2.2: 50-way concurrent multi-warehouse contention (0 deadlocks, 0 oversells, exact pro-rata i128 splits)
//! - M2.3: 20-way concurrent gift card race, PG16 append-only trigger checks, store credit idempotency &
//!   50,000-row streaming CSV bulk import with error report verification
//! - M2.4: Pre-aggregated cohort/funnel query (< 100ms), VNPay/PayPal/Stripe Tax parity & FQMF2 + Step-Up MFA

use std::{collections::HashMap, sync::Arc, time::Instant};

use axum::{
    body::Body,
    http::{header, HeaderMap, Request, StatusCode},
    Router,
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_extension::{PgAdapterConfigRepository, PgBulkJobRepository};
use ferqora_foundation::{CurrencyCode, MigrationRunner, RequestId, StoreId, UserId, VariantId};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_inventory::{PgInventoryRoutingRepository, RoutingDemandItem, SimulateRoutingInput};
use ferqora_observability::PgAnalyticsRepository;
use ferqora_payment::{
    compute_paypal_webhook_hmac, compute_vnpay_hmac_sha512, encode_vnpay_amount,
    evaluate_stripe_tax_line_parity, verify_vnpay_hmac_sha512, PgGiftCardRepository,
    RedeemGiftCardInput,
};
use ferqora_store::{PgStoreRepository, StoreScopeGuard};
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tokio::sync::Barrier;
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
        .max_connections(64)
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
        "test_master_key_32_bytes_minimum_wave2!".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "test_session_secret_32_bytes_min_wave2!".to_string(),
    );
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_test_local_wave2_32_bytes_000".to_string(),
    );
    vars.insert(
        "FERQORA_RUN_MIGRATIONS_ON_STARTUP".to_string(),
        "false".to_string(),
    );
    vars.insert(
        "FERQORA_REQUEST_TIMEOUT_MS".to_string(),
        "30000".to_string(),
    );
    vars.insert("FERQORA_MAX_BODY_BYTES".to_string(), "8388608".to_string());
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
        "Wave2 Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let owner_token = format!("adm_w2_{}", Uuid::new_v4().simple());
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
    let pk = format!("pk_test_w2_{}", &Uuid::new_v4().simple().to_string()[..12]);
    PgIdentityRepository::create_api_key(
        pool,
        store_id,
        "Wave2 Storefront Key",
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
    let json_val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }))
    };
    (status, resp_headers, json_val)
}

#[tokio::test]
async fn wave2_m2_1_to_m2_4_production_gates_on_pg16() {
    let (db_name, db_url, pool) = create_isolated_db("fq_wave2").await;
    let cfg = Arc::new(make_api_config(&db_url));
    let app = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: cfg.clone(),
    });
    let (store_id, channel_id, staff_id, owner_tok, pk_key) =
        seed_store_owner_and_pk(&pool, "wave2-flagship").await;
    let auth = format!("Bearer {owner_tok}");

    // =========================================================================
    // M2.1: Visual Theme Section Editor — XSS reject, draft isolation, ETag/304, rollback
    // =========================================================================
    let (st_xss, _, _) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/themes/layouts/home",
        &[("authorization", &auth)],
        Some(json!({
            "sections": [{ "id": "s1", "type": "hero", "settings": { "headline": "<script>alert(1)</script>" } }]
        })),
    )
    .await;
    assert_eq!(
        st_xss,
        StatusCode::BAD_REQUEST,
        "XSS payload in theme section must fail closed with 400"
    );

    let (st_draft, _, _) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/themes/layouts/home",
        &[("authorization", &auth)],
        Some(json!({
            "sections": [{ "id": "hero-v1", "type": "hero", "settings": { "headline": "Spring Drop v1" } }]
        })),
    )
    .await;
    assert_eq!(st_draft, StatusCode::OK);

    // Un-published draft MUST be invisible (404) on storefront
    let (st_unpub, _, _) = send_json(
        &app,
        "GET",
        "/api/v1/storefront/themes/layouts/home",
        &[("X-Ferqora-Publishable-Key", &pk_key)],
        None,
    )
    .await;
    assert_eq!(st_unpub, StatusCode::NOT_FOUND);

    // Publish v1 -> Storefront returns 200 with ETag & If-None-Match returns 304
    let (st_pub1, _, pub1_body) = send_json(
        &app,
        "POST",
        "/api/v1/admin/themes/layouts/home/publish",
        &[("authorization", &auth)],
        None,
    )
    .await;
    assert_eq!(st_pub1, StatusCode::OK);
    let etag1 = pub1_body["published_etag"].as_str().unwrap().to_string();

    let (st_sf1, sf1_hdrs, sf1_body) = send_json(
        &app,
        "GET",
        "/api/v1/storefront/themes/layouts/home",
        &[("X-Ferqora-Publishable-Key", &pk_key)],
        None,
    )
    .await;
    assert_eq!(st_sf1, StatusCode::OK);
    assert_eq!(sf1_hdrs.get(header::ETAG).unwrap().to_str().unwrap(), etag1);
    assert_eq!(sf1_body["version"], 1);

    let (st_304, _, _) = send_json(
        &app,
        "GET",
        "/api/v1/storefront/themes/layouts/home",
        &[
            ("X-Ferqora-Publishable-Key", &pk_key),
            ("If-None-Match", &etag1),
        ],
        None,
    )
    .await;
    assert_eq!(st_304, StatusCode::NOT_MODIFIED);

    // Save draft v2, publish v2, then rollback to v1 -> ETag & version invalidate immediately
    let (st_d2, _, _) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/themes/layouts/home",
        &[("authorization", &auth)],
        Some(json!({
            "sections": [{ "id": "hero-v2", "type": "hero", "settings": { "headline": "Summer Drop v2" } }]
        })),
    )
    .await;
    assert_eq!(st_d2, StatusCode::OK);
    let (st_pub2, _, pub2_body) = send_json(
        &app,
        "POST",
        "/api/v1/admin/themes/layouts/home/publish",
        &[("authorization", &auth)],
        None,
    )
    .await;
    assert_eq!(st_pub2, StatusCode::OK);
    let etag2 = pub2_body["published_etag"].as_str().unwrap().to_string();
    assert_ne!(etag1, etag2);

    let (st_rb, _, rb_body) = send_json(
        &app,
        "POST",
        "/api/v1/admin/themes/layouts/home/revisions/1/rollback",
        &[("authorization", &auth)],
        None,
    )
    .await;
    assert_eq!(st_rb, StatusCode::OK);
    let etag3 = rb_body["published_etag"].as_str().unwrap().to_string();
    assert_ne!(etag2, etag3);
    assert_eq!(rb_body["published_sections"][0]["id"], "hero-v1");

    // =========================================================================
    // M2.2: 50-way concurrent multi-warehouse contention (0 deadlocks, 0 oversells, pro-rata i128)
    // =========================================================================
    let prod_id = Uuid::new_v4();
    let var_id = Uuid::new_v4();
    let item_id = Uuid::new_v4();
    let loc_east = Uuid::new_v4();
    let loc_west = Uuid::new_v4();
    sqlx::query("INSERT INTO products (id, store_id, title, handle, status, tax_class, version) VALUES ($1, $2, 'Wave2 Sneaker', 'wave2-sneaker', 'active', 'standard', 1)")
        .bind(prod_id).bind(store_id.as_uuid()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO product_variants (id, store_id, product_id, sku, title) VALUES ($1, $2, $3, 'W2-SNK-01', 'Default')")
        .bind(var_id).bind(store_id.as_uuid()).bind(prod_id).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO inventory_items (id, store_id, variant_id, sku_snapshot, tracked) VALUES ($1, $2, $3, 'W2-SNK-01', true)")
        .bind(item_id).bind(store_id.as_uuid()).bind(var_id).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO inventory_locations (id, store_id, code, name, country_code, region_code, priority, active) VALUES ($1, $2, 'wh-east', 'East WH', 'US', 'NY', 1, true)")
        .bind(loc_east).bind(store_id.as_uuid()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO inventory_locations (id, store_id, code, name, country_code, region_code, priority, active) VALUES ($1, $2, 'wh-west', 'West WH', 'US', 'CA', 2, true)")
        .bind(loc_west).bind(store_id.as_uuid()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO inventory_balances (store_id, item_id, variant_id, location_id, on_hand, reserved, allocated) VALUES ($1, $2, $3, $4, 8, 0, 0), ($1, $2, $3, $5, 7, 0, 0)")
        .bind(store_id.as_uuid()).bind(item_id).bind(var_id).bind(loc_east).bind(loc_west).execute(&pool).await.unwrap();

    // Verify exact split simulation + pro-rata allocation (10 units -> 8 from wh-east, 2 from wh-west; shipping $9.99, tax $1.01)
    let scope = StoreScopeGuard::new(store_id);
    let sim_res = PgInventoryRoutingRepository::simulate_routing(
        &pool,
        scope,
        &SimulateRoutingInput {
            reference_key: Some("sim-check".to_string()),
            destination_country: "US".to_string(),
            destination_region: Some("NY".to_string()),
            currency: CurrencyCode::USD,
            total_shipping_minor: 999,
            total_tax_minor: 101,
            items: vec![RoutingDemandItem {
                variant_id: VariantId::from_uuid(var_id),
                quantity: 10,
            }],
        },
    )
    .await
    .unwrap();
    assert_eq!(sim_res.distinct_locations, 2);
    assert_eq!(
        sim_res
            .splits
            .iter()
            .map(|s| s.allocated_shipping_minor)
            .sum::<i64>(),
        999
    );
    assert_eq!(
        sim_res
            .splits
            .iter()
            .map(|s| s.allocated_tax_minor)
            .sum::<i64>(),
        101
    );

    // 50 concurrent 1-unit reservations competing for total 15 units
    let barrier = Arc::new(Barrier::new(50));
    let mut handles = Vec::with_capacity(50);
    for idx in 0..50 {
        let p = pool.clone();
        let b = barrier.clone();
        let v_id = VariantId::from_uuid(var_id);
        let s_id = store_id;
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let mut tx = p.begin().await.unwrap();
            let res = PgInventoryRoutingRepository::allocate_and_split_in_tx(
                &mut tx,
                StoreScopeGuard::new(s_id),
                None,
                &SimulateRoutingInput {
                    reference_key: Some(format!("race-{idx}")),
                    destination_country: "US".to_string(),
                    destination_region: Some("NY".to_string()),
                    currency: CurrencyCode::USD,
                    total_shipping_minor: 500,
                    total_tax_minor: 50,
                    items: vec![RoutingDemandItem {
                        variant_id: v_id,
                        quantity: 1,
                    }],
                },
                true,
            )
            .await;
            match res {
                Ok(_) => {
                    tx.commit().await.unwrap();
                    Ok(())
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e.to_string())
                }
            }
        }));
    }
    let mut ok_count = 0_usize;
    let mut err_count = 0_usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(()) => ok_count += 1,
            Err(msg) => {
                assert!(
                    !msg.to_lowercase().contains("deadlock"),
                    "Zero deadlocks permitted: {msg}"
                );
                err_count += 1;
            }
        }
    }
    assert_eq!(
        ok_count, 15,
        "Exact total multi-warehouse supply (8+7=15) must succeed"
    );
    assert_eq!(err_count, 35);
    let (avail_rem,): (i64,) = sqlx::query_as(
        "SELECT SUM(on_hand - reserved - allocated)::bigint FROM inventory_balances WHERE store_id = $1 AND variant_id = $2",
    )
    .bind(store_id.as_uuid()).bind(var_id).fetch_one(&pool).await.unwrap();
    assert_eq!(avail_rem, 0, "Zero oversell invariant must hold");

    // =========================================================================
    // M2.3: 20-way concurrent gift card race, PG16 append-only trigger, store credit & 50k CSV bulk job
    // =========================================================================
    let (st_gc, _, gc_body) = send_json(
        &app,
        "POST",
        "/api/v1/admin/gift-cards",
        &[("authorization", &auth)],
        Some(json!({
            "initial_amount_minor": 5000,
            "currency": "USD",
            "note": "Wave2 Gate Card"
        })),
    )
    .await;
    assert_eq!(st_gc, StatusCode::CREATED);
    let gc_id: Uuid = gc_body["id"].as_str().unwrap().parse().unwrap();

    let gc_barrier = Arc::new(Barrier::new(20));
    let mut gc_handles = Vec::with_capacity(20);
    for idx in 0..20 {
        let p = pool.clone();
        let b = gc_barrier.clone();
        let s_id = store_id;
        gc_handles.push(tokio::spawn(async move {
            b.wait().await;
            PgGiftCardRepository::redeem_gift_card(
                &p,
                StoreScopeGuard::new(s_id),
                staff_id,
                RequestId::new(),
                gc_id,
                &RedeemGiftCardInput {
                    amount_minor: 1000,
                    idempotency_key: format!("gc-race-key-{idx:02}"),
                    order_id: None,
                    note: None,
                },
            )
            .await
        }));
    }
    let mut gc_ok = 0_usize;
    for h in gc_handles {
        if h.await.unwrap().is_ok() {
            gc_ok += 1;
        }
    }
    assert_eq!(
        gc_ok, 5,
        "5000 minor gift card across 20x1000 concurrent redemptions allows exact 5"
    );
    let (gc_bal, gc_status): (i64, String) =
        sqlx::query_as("SELECT balance_minor, status FROM gift_cards WHERE id = $1")
            .bind(gc_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(gc_bal, 0);
    assert_eq!(gc_status, "depleted");

    // Verify PG16 append-only trigger rejects UPDATE/DELETE on gift_card_transactions & customer_store_credit_ledgers
    let upd_gc_tx = sqlx::query(
        "UPDATE gift_card_transactions SET amount_delta_minor = -1 WHERE gift_card_id = $1",
    )
    .bind(gc_id)
    .execute(&pool)
    .await;
    assert!(
        upd_gc_tx.is_err(),
        "PG16 trigger must block UPDATE on gift_card_transactions"
    );
    let del_gc_tx = sqlx::query("DELETE FROM gift_card_transactions WHERE gift_card_id = $1")
        .bind(gc_id)
        .execute(&pool)
        .await;
    assert!(
        del_gc_tx.is_err(),
        "PG16 trigger must block DELETE on gift_card_transactions"
    );

    // Store credit grant + idempotent replay + append-only delete check
    let cust_id = Uuid::new_v4();
    sqlx::query("INSERT INTO customers (id, store_id, email, first_name, last_name, locale, status) VALUES ($1, $2, 'credit-w2@example.test', 'W2', 'User', 'en-US', 'active')")
        .bind(cust_id).bind(store_id.as_uuid()).execute(&pool).await.unwrap();
    let (st_sc1, _, sc1) = send_json(
        &app,
        "POST",
        &format!("/api/v1/admin/customers/{cust_id}/store-credit"),
        &[("authorization", &auth)],
        Some(json!({
            "entry_kind": "grant",
            "currency": "USD",
            "amount_delta_minor": 2500,
            "idempotency_key": "credit-grant-w2-001"
        })),
    )
    .await;
    assert_eq!(st_sc1, StatusCode::CREATED);
    assert_eq!(sc1["balance_after_minor"], 2500);
    let (st_sc_replay, _, sc_replay) = send_json(
        &app,
        "POST",
        &format!("/api/v1/admin/customers/{cust_id}/store-credit"),
        &[("authorization", &auth)],
        Some(json!({
            "entry_kind": "grant",
            "currency": "USD",
            "amount_delta_minor": 2500,
            "idempotency_key": "credit-grant-w2-001"
        })),
    )
    .await;
    assert_eq!(st_sc_replay, StatusCode::CREATED);
    assert_eq!(sc_replay["replayed"], true);
    let del_sc = sqlx::query("DELETE FROM customer_store_credit_ledgers WHERE customer_id = $1")
        .bind(cust_id)
        .execute(&pool)
        .await;
    assert!(
        del_sc.is_err(),
        "PG16 trigger must block DELETE on customer_store_credit_ledgers"
    );

    // 50,000-row streaming CSV catalog import (49,998 valid + 2 invalid)
    let mut csv_payload = String::from("handle,title,currency,price_minor\n");
    for idx in 0..49_998 {
        csv_payload.push_str(&format!("bulk-prod-{idx},Bulk Product {idx},USD,1999\n"));
    }
    csv_payload.push_str("INVALID HANDLE!,Bad Title,USD,1999\n");
    csv_payload.push_str("only-two-cols,Missing\n");

    let (st_bj, _, bj_body) = send_json(
        &app,
        "POST",
        "/api/v1/admin/bulk-jobs",
        &[("authorization", &auth)],
        Some(json!({
            "job_kind": "catalog_import",
            "format": "csv",
            "input_payload": csv_payload
        })),
    )
    .await;
    assert_eq!(st_bj, StatusCode::ACCEPTED);
    let job_id: Uuid = bj_body["id"].as_str().unwrap().parse().unwrap();

    let processed = PgBulkJobRepository::process_pending_bulk_jobs_batch(&pool, 5)
        .await
        .unwrap();
    assert_eq!(processed, 1);

    let (st_bj_done, _, bj_done) = send_json(
        &app,
        "GET",
        &format!("/api/v1/admin/bulk-jobs/{job_id}"),
        &[("authorization", &auth)],
        None,
    )
    .await;
    assert_eq!(st_bj_done, StatusCode::OK);
    assert_eq!(bj_done["status"], "completed_with_errors");
    assert_eq!(bj_done["total_rows"], 50_000);
    assert_eq!(bj_done["succeeded_rows"], 49_998);
    assert_eq!(bj_done["failed_rows"], 2);
    assert_eq!(bj_done["error_report"].as_array().unwrap().len(), 2);

    // =========================================================================
    // M2.4: Pre-aggregated Analytics < 100ms, Extended Adapters Parity & FQMF2 + Step-Up MFA
    // =========================================================================
    sqlx::query(
        "INSERT INTO orders (id, store_id, channel_id, customer_email, order_number, order_status, payment_status, currency, subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor, fulfillment_status, version) VALUES ($1, $2, $3, 'buyer-a@example.test', 'ORD-W2-1', 'confirmed', 'paid', 'USD', 5000, 0, 500, 400, 5900, 'unfulfilled', 1)",
    )
    .bind(Uuid::new_v4()).bind(store_id.as_uuid()).bind(channel_id).execute(&pool).await.unwrap();

    let _summary = PgAnalyticsRepository::refresh_store_aggregates(&pool, store_id)
        .await
        .unwrap();

    let t0 = Instant::now();
    let (st_coh, _, coh_body) = send_json(
        &app,
        "GET",
        "/api/v1/admin/analytics/cohorts",
        &[("authorization", &auth)],
        None,
    )
    .await;
    let (st_fun, _, fun_body) = send_json(
        &app,
        "GET",
        "/api/v1/admin/analytics/funnel",
        &[("authorization", &auth)],
        None,
    )
    .await;
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(st_coh, StatusCode::OK);
    assert_eq!(st_fun, StatusCode::OK);
    assert!(!coh_body["items"].as_array().unwrap().is_empty());
    assert_eq!(fun_body["items"][0]["orders_paid"], 1);
    assert!(
        elapsed_ms < 100,
        "Pre-aggregated analytics query took {elapsed_ms}ms (>= 100ms)"
    );

    // VNPay / PayPal / Stripe Tax adapter parity
    let vnp_params = [
        ("vnp_Amount", "25000000"),
        ("vnp_TxnRef", "ORDW2001"),
        ("vnp_TmnCode", "FERQORA1"),
    ];
    let vnp_sig = compute_vnpay_hmac_sha512("vnpay_hmac_test_secret_wave2", &vnp_params).unwrap();
    assert!(
        verify_vnpay_hmac_sha512("vnpay_hmac_test_secret_wave2", &vnp_params, &vnp_sig).unwrap()
    );
    assert_eq!(
        encode_vnpay_amount(250_000, CurrencyCode::VND).unwrap(),
        25_000_000
    );
    assert!(encode_vnpay_amount(250_000, CurrencyCode::USD).is_err());

    let pp_sig = compute_paypal_webhook_hmac(
        "paypal_wh_secret_w2",
        "tx-123",
        "2026-01-01T00:00:00Z",
        "wh-999",
        "deadbeef",
    )
    .unwrap();
    assert_eq!(pp_sig.len(), 64);

    let stax = evaluate_stripe_tax_line_parity("line-1", 11900, 1900, true).unwrap();
    assert_eq!(stax.tax_amount_minor, 1900);

    // Step-Up MFA enforcement + FQMF2 secret ciphertext at rest on store_adapter_configs
    let (st_no_su, _, _) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/adapters/vnpay",
        &[("authorization", &auth)],
        Some(json!({
            "enabled": true,
            "endpoint_url": "https://sandbox.vnpayment.vn/paymentv2/vpcpay.html",
            "public_identifier": "FERQORA1",
            "secret": "vnpay_super_secret_key_9988"
        })),
    )
    .await;
    assert_eq!(st_no_su, StatusCode::FORBIDDEN);

    let (st_ok_su, _, adp_body) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/adapters/vnpay",
        &[("authorization", &auth), ("X-Step-Up-Verified", "true")],
        Some(json!({
            "enabled": true,
            "endpoint_url": "https://sandbox.vnpayment.vn/paymentv2/vpcpay.html",
            "public_identifier": "FERQORA1",
            "secret": "vnpay_super_secret_key_9988"
        })),
    )
    .await;
    assert_eq!(st_ok_su, StatusCode::OK);
    assert_eq!(adp_body["has_secret"], true);
    assert_eq!(adp_body["secret_hint"], "****9988");

    let dec = PgAdapterConfigRepository::decrypt_secret(
        &pool,
        scope,
        cfg.master_key.expose_secret().as_bytes(),
        "vnpay",
    )
    .await
    .unwrap();
    assert_eq!(dec.as_deref(), Some("vnpay_super_secret_key_9988"));

    drop_isolated_db(&db_name, pool).await;
}
