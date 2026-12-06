//! P3-06 Admin Inventory, Fulfillment, Shipments, Returns, Refund Reconciliation,
//! and Cycle Count HTTP handlers (`apps/api/src/inventory_handlers.rs`).

use std::str::FromStr;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::Utc;
use ferqora_foundation::{
    CycleCountId, DomainError, FulfillmentId, IdempotencyOutcome, LocationId, OrderId,
    PaginationLimit, PgIdempotencyStore, RefundId, ReturnId, ShipmentId, VariantId,
};
use ferqora_identity::{PermissionScope, RbacPolicyEnforcer};
use ferqora_inventory::{
    ApproveCycleCountInput, CreateCycleCountInput, CreateFulfillmentOrderInput,
    CreateReturnLineInput, CreateReturnRequestInput, CreateShipmentInput, CreateStockLocationInput,
    InspectReturnLineInput, MovementType, PgInventoryRepository, SubmitCycleCountInput,
    UpdateFulfillmentStatusInput, UpdateReturnStatusInput, UpdateShipmentInput,
    UpdateStockLocationInput,
};
use ferqora_observability::RequestTraceContext;
use ferqora_orders::PgOrderRepository;
use ferqora_payment::PgPaymentRepository;
use serde::Deserialize;

use crate::{
    extract_idempotency_key, extract_staff_principal, staff_user_id, ApiAppState, HttpAppError,
};

// =============================================================================
// QUERY PARAMETER DTOs
// =============================================================================

#[derive(Debug, Deserialize)]
pub(crate) struct LocationQueryParams {
    pub active: Option<bool>,
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct StockQueryParams {
    pub variant_id: Option<String>,
    pub location_id: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MovementQueryParams {
    pub variant_id: Option<String>,
    pub location_id: Option<String>,
    pub movement_type: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct OrderStatusFilterParams {
    pub order_id: Option<String>,
    pub status: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CycleCountFilterParams {
    pub location_id: Option<String>,
    pub status: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct OrderScopedReturnBody {
    pub reason: String,
    #[serde(default = "default_refund_res")]
    pub resolution_type: String,
    pub lines: Vec<CreateReturnLineInput>,
}

fn default_refund_res() -> String {
    "refund".to_string()
}

#[derive(Debug, Deserialize)]
pub(crate) struct RequestReturnRefundBody {
    pub amount_minor: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ReconcileRefundBody {
    pub succeeded: bool,
    pub provider_refund_ref: Option<String>,
    pub failure_reason: Option<String>,
}

// =============================================================================
// 1. INVENTORY LOCATIONS
// =============================================================================

pub(crate) async fn handle_admin_list_inventory_locations(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<LocationQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgInventoryRepository::list_locations_bounded(
        &state.pool,
        scope,
        params.active,
        limit.get(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

pub(crate) async fn handle_admin_create_inventory_location(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateStockLocationInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/inventory/locations";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    if let IdempotencyOutcome::Replay {
        status_code,
        response_json,
    } = PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_inv_loc",
        route_key,
        &idem_key,
        &payload_bytes,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
    {
        tx.commit()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
        return Ok((status, Json(response_json)).into_response());
    }

    let loc = PgInventoryRepository::create_location_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&loc).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_inv_loc",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(loc)).into_response())
}

pub(crate) async fn handle_admin_update_inventory_location(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(loc_id_str): Path<String>,
    Json(body): Json<UpdateStockLocationInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let loc_id = LocationId::from_str(&loc_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_LOCATION_ID",
                message: "location_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    let loc = PgInventoryRepository::update_location_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        loc_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(loc)))
}

// =============================================================================
// 2. STOCK LEVELS, MOVEMENTS & RECONCILIATION EXCEPTIONS
// =============================================================================

pub(crate) async fn handle_admin_list_stock_levels(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<StockQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let variant_id = params
        .variant_id
        .as_deref()
        .map(|s| {
            VariantId::from_str(s).map_err(|_| {
                HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_VARIANT_ID",
                        message: "variant_id must be a valid UUID".to_string(),
                    },
                    trace.request_id,
                )
            })
        })
        .transpose()?;
    let location_id = params
        .location_id
        .as_deref()
        .map(|s| {
            LocationId::from_str(s).map_err(|_| {
                HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_LOCATION_ID",
                        message: "location_id must be a valid UUID".to_string(),
                    },
                    trace.request_id,
                )
            })
        })
        .transpose()?;

    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgInventoryRepository::list_stock_levels_bounded(
        &state.pool,
        scope,
        variant_id,
        location_id,
        limit.get(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

pub(crate) async fn handle_admin_list_stock_movements(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<MovementQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let variant_id = params
        .variant_id
        .as_deref()
        .map(|s| {
            VariantId::from_str(s).map_err(|_| {
                HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_VARIANT_ID",
                        message: "variant_id must be a valid UUID".to_string(),
                    },
                    trace.request_id,
                )
            })
        })
        .transpose()?;
    let location_id = params
        .location_id
        .as_deref()
        .map(|s| {
            LocationId::from_str(s).map_err(|_| {
                HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_LOCATION_ID",
                        message: "location_id must be a valid UUID".to_string(),
                    },
                    trace.request_id,
                )
            })
        })
        .transpose()?;
    let movement_type = params
        .movement_type
        .as_deref()
        .map(|s| {
            MovementType::from_str(s).map_err(|e| HttpAppError::from_domain(e, trace.request_id))
        })
        .transpose()?;

    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgInventoryRepository::list_stock_movements(
        &state.pool,
        scope,
        variant_id,
        location_id,
        movement_type,
        limit.get(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

pub(crate) async fn handle_admin_list_reconciliation_exceptions(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<OrderStatusFilterParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let order_id = params
        .order_id
        .as_deref()
        .map(|s| {
            OrderId::from_str(s).map_err(|_| {
                HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_ORDER_ID",
                        message: "order_id must be a valid UUID".to_string(),
                    },
                    trace.request_id,
                )
            })
        })
        .transpose()?;

    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgInventoryRepository::list_reconciliation_exceptions_bounded(
        &state.pool,
        scope,
        order_id,
        limit.get(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

// =============================================================================
// 3. FULFILLMENTS & SHIPMENTS
// =============================================================================

pub(crate) async fn handle_admin_list_fulfillments(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<OrderStatusFilterParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::OrdersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let order_id = params
        .order_id
        .as_deref()
        .map(|s| {
            OrderId::from_str(s).map_err(|_| {
                HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_ORDER_ID",
                        message: "order_id must be a valid UUID".to_string(),
                    },
                    trace.request_id,
                )
            })
        })
        .transpose()?;

    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgInventoryRepository::list_fulfillment_orders_bounded(
        &state.pool,
        scope,
        order_id,
        params.status.as_deref(),
        limit.get(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

pub(crate) async fn handle_admin_create_fulfillment_order(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateFulfillmentOrderInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::FulfillmentsWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/fulfillments";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    if let IdempotencyOutcome::Replay {
        status_code,
        response_json,
    } = PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_fulfillment_v2",
        route_key,
        &idem_key,
        &payload_bytes,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
    {
        tx.commit()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
        return Ok((status, Json(response_json)).into_response());
    }

    let fo = PgInventoryRepository::create_fulfillment_order_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        Some(&idem_key),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&fo).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_fulfillment_v2",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(fo)).into_response())
}

pub(crate) async fn handle_admin_get_fulfillment_order(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(ful_id_str): Path<String>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::OrdersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let ful_id = FulfillmentId::from_str(&ful_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_FULFILLMENT_ID",
                message: "fulfillment_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let fo = PgInventoryRepository::get_fulfillment_order(&state.pool, scope, ful_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(fo)))
}

pub(crate) async fn handle_admin_update_fulfillment_order(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(ful_id_str): Path<String>,
    Json(body): Json<UpdateFulfillmentStatusInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::FulfillmentsWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let ful_id = FulfillmentId::from_str(&ful_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_FULFILLMENT_ID",
                message: "fulfillment_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    let fo = PgInventoryRepository::update_fulfillment_status_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        ful_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(fo)))
}

pub(crate) async fn handle_admin_create_shipment(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(ful_id_str): Path<String>,
    Json(body): Json<CreateShipmentInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::FulfillmentsWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let ful_id = FulfillmentId::from_str(&ful_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_FULFILLMENT_ID",
                message: "fulfillment_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = format!("POST /admin/fulfillments/{ful_id}/shipments");
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    if let IdempotencyOutcome::Replay {
        status_code,
        response_json,
    } = PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_shipment",
        &route_key,
        &idem_key,
        &payload_bytes,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
    {
        tx.commit()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
        return Ok((status, Json(response_json)).into_response());
    }

    let shipment = PgInventoryRepository::create_shipment_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        ful_id,
        Some(&idem_key),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&shipment).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_shipment",
        &route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(shipment)).into_response())
}

pub(crate) async fn handle_admin_update_shipment(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path((_ful_id_str, ship_id_str)): Path<(String, String)>,
    Json(body): Json<UpdateShipmentInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::FulfillmentsWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let ship_id = ShipmentId::from_str(&ship_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_SHIPMENT_ID",
                message: "shipment_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    let shipment = PgInventoryRepository::update_shipment_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        ship_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(shipment)))
}

// =============================================================================
// 4. RETURNS, INSPECTION & REFUND RECONCILIATION
// =============================================================================

pub(crate) async fn handle_admin_list_returns(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<OrderStatusFilterParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::OrdersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let order_id = params
        .order_id
        .as_deref()
        .map(|s| {
            OrderId::from_str(s).map_err(|_| {
                HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_ORDER_ID",
                        message: "order_id must be a valid UUID".to_string(),
                    },
                    trace.request_id,
                )
            })
        })
        .transpose()?;

    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgInventoryRepository::list_return_requests_bounded(
        &state.pool,
        scope,
        order_id,
        params.status.as_deref(),
        limit.get(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

pub(crate) async fn handle_admin_create_return(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateReturnRequestInput>,
) -> Result<Response, HttpAppError> {
    create_return_common(state, trace, headers, body, "POST /admin/returns").await
}

pub(crate) async fn handle_admin_create_order_return(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(order_id_str): Path<String>,
    Json(body): Json<OrderScopedReturnBody>,
) -> Result<Response, HttpAppError> {
    let order_id = OrderId::from_str(&order_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_ORDER_ID",
                message: "order_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;
    let input = CreateReturnRequestInput {
        order_id,
        reason: body.reason,
        resolution_type: body.resolution_type,
        lines: body.lines,
    };
    let route_key = format!("POST /admin/orders/{order_id}/returns");
    create_return_common(state, trace, headers, input, &route_key).await
}

async fn create_return_common(
    state: ApiAppState,
    trace: RequestTraceContext,
    headers: HeaderMap,
    body: CreateReturnRequestInput,
    route_key: &str,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::ReturnsWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    if let IdempotencyOutcome::Replay {
        status_code,
        response_json,
    } = PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_return",
        route_key,
        &idem_key,
        &payload_bytes,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
    {
        tx.commit()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
        return Ok((status, Json(response_json)).into_response());
    }

    let ret = PgInventoryRepository::create_return_request_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        Some(&idem_key),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&ret).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_return",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(ret)).into_response())
}

pub(crate) async fn handle_admin_get_return(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(ret_id_str): Path<String>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::OrdersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let ret_id = ReturnId::from_str(&ret_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_RETURN_ID",
                message: "return_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let ret = PgInventoryRepository::get_return_request(&state.pool, scope, ret_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(ret)))
}

pub(crate) async fn handle_admin_update_return(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(ret_id_str): Path<String>,
    Json(body): Json<UpdateReturnStatusInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::ReturnsWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let ret_id = ReturnId::from_str(&ret_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_RETURN_ID",
                message: "return_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    let ret = PgInventoryRepository::update_return_status_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        ret_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(ret)))
}

pub(crate) async fn handle_admin_inspect_return_line(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(ret_id_str): Path<String>,
    Json(body): Json<InspectReturnLineInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::ReturnsWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let ret_id = ReturnId::from_str(&ret_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_RETURN_ID",
                message: "return_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    let ret = PgInventoryRepository::inspect_return_line_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        ret_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(ret)))
}

pub(crate) async fn handle_admin_request_return_refund(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(ret_id_str): Path<String>,
    Json(body): Json<RequestReturnRefundBody>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::RefundsApprove,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let ret_id = ReturnId::from_str(&ret_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_RETURN_ID",
                message: "return_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    let refund = PgOrderRepository::request_return_refund_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        ret_id,
        &idem_key,
        body.amount_minor,
        body.reason.as_deref(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::ACCEPTED, Json(refund)).into_response())
}

pub(crate) async fn handle_admin_reconcile_refund(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(refund_id_str): Path<String>,
    Json(body): Json<ReconcileRefundBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::RefundsApprove,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let refund_id = RefundId::from_str(&refund_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_REFUND_ID",
                message: "refund_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    let view = PgPaymentRepository::reconcile_refund_outcome_in_tx(
        &mut tx,
        scope,
        Some(staff_user_id(&principal)),
        trace.request_id,
        refund_id,
        body.succeeded,
        body.provider_refund_ref.as_deref(),
        body.failure_reason.as_deref(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(view)))
}

// =============================================================================
// 5. CYCLE COUNTS
// =============================================================================

pub(crate) async fn handle_admin_list_cycle_counts(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<CycleCountFilterParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let location_id = params
        .location_id
        .as_deref()
        .map(|s| {
            LocationId::from_str(s).map_err(|_| {
                HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_LOCATION_ID",
                        message: "location_id must be a valid UUID".to_string(),
                    },
                    trace.request_id,
                )
            })
        })
        .transpose()?;

    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgInventoryRepository::list_cycle_counts_bounded(
        &state.pool,
        scope,
        location_id,
        params.status.as_deref(),
        limit.get(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

pub(crate) async fn handle_admin_create_cycle_count(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateCycleCountInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/inventory/cycle-counts";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    if let IdempotencyOutcome::Replay {
        status_code,
        response_json,
    } = PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_cycle_count",
        route_key,
        &idem_key,
        &payload_bytes,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
    {
        tx.commit()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
        return Ok((status, Json(response_json)).into_response());
    }

    let cc = PgInventoryRepository::create_cycle_count_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        Some(&idem_key),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&cc).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_cycle_count",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(cc)).into_response())
}

pub(crate) async fn handle_admin_submit_cycle_count(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(count_id_str): Path<String>,
    Json(body): Json<SubmitCycleCountInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let count_id = CycleCountId::from_str(&count_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_CYCLE_COUNT_ID",
                message: "count_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    let cc = PgInventoryRepository::submit_cycle_count_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        count_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(cc)))
}

pub(crate) async fn handle_admin_approve_cycle_count(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(count_id_str): Path<String>,
    Json(body): Json<ApproveCycleCountInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let count_id = CycleCountId::from_str(&count_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_CYCLE_COUNT_ID",
                message: "count_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    let cc = PgInventoryRepository::approve_cycle_count_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        count_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(cc)))
}
