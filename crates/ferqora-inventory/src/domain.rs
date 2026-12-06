//! Pure domain types, state machines, and deterministic multi-location allocation engine
//! for `ferqora-inventory` (`P3-06-01` .. `P3-06-06`).

use std::str::FromStr;

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    CheckoutId, CycleCountId, DomainError, FulfillmentId, InventoryBalanceId, LocationId,
    MovementId, OrderId, OrderLineId, PaymentIntentId, RefundId, ReservationId, ReturnId,
    ShipmentId, StoreId, UserId, VariantId,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// =============================================================================
// 1. STOCK LOCATIONS & CAPABILITIES
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationType {
    Warehouse,
    RetailStore,
    DistributionCenter,
    Virtual,
}

impl LocationType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warehouse => "warehouse",
            Self::RetailStore => "retail_store",
            Self::DistributionCenter => "distribution_center",
            Self::Virtual => "virtual",
        }
    }
}

impl FromStr for LocationType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "warehouse" => Ok(Self::Warehouse),
            "retail_store" => Ok(Self::RetailStore),
            "distribution_center" => Ok(Self::DistributionCenter),
            "virtual" => Ok(Self::Virtual),
            other => Err(DomainError::Validation {
                code: "INVALID_LOCATION_TYPE",
                message: format!(
                    "Unknown location_type '{other}' (expected warehouse, retail_store, distribution_center, or virtual)"
                ),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StockLocation {
    pub id: LocationId,
    pub store_id: StoreId,
    pub code: String,
    pub name: String,
    pub location_type: LocationType,
    pub country_code: String,
    pub region_code: Option<String>,
    pub postal_code: Option<String>,
    pub priority: i32,
    pub active: bool,
    pub capabilities: Vec<String>,
    pub shipping_zone_ids: Vec<Uuid>,
    pub allow_split_fulfillment: bool,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateStockLocationInput {
    pub code: String,
    pub name: String,
    #[serde(default = "default_location_type_str")]
    pub location_type: String,
    pub country_code: String,
    pub region_code: Option<String>,
    pub postal_code: Option<String>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default = "default_capabilities")]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub shipping_zone_ids: Vec<Uuid>,
    #[serde(default = "default_true")]
    pub allow_split_fulfillment: bool,
}

fn default_location_type_str() -> String {
    "warehouse".to_string()
}

const fn default_true() -> bool {
    true
}

fn default_capabilities() -> Vec<String> {
    vec!["ship_to_customer".to_string()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStockLocationInput {
    pub name: Option<String>,
    pub location_type: Option<String>,
    pub region_code: Option<Option<String>>,
    pub postal_code: Option<Option<String>>,
    pub priority: Option<i32>,
    pub active: Option<bool>,
    pub capabilities: Option<Vec<String>>,
    pub shipping_zone_ids: Option<Vec<Uuid>>,
    pub allow_split_fulfillment: Option<bool>,
    pub expected_version: i64,
}

// =============================================================================
// 2. STOCK LEVEL & MOVEMENTS LEDGER
// =============================================================================

/// Authoritative per-(location, variant) stock accounting:
/// `available_to_sell = on_hand - reserved - allocated`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InventoryBalanceView {
    pub id: InventoryBalanceId,
    pub variant_id: VariantId,
    pub location_id: LocationId,
    pub on_hand: i64,
    pub reserved: i64,
    pub allocated: i64,
    pub available_to_sell: i64,
    pub allow_backorder: bool,
    pub version: i64,
}

pub type StockLevel = InventoryBalanceView;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdjustInventoryInput {
    pub variant_id: VariantId,
    pub location_id: Option<LocationId>,
    pub quantity_delta: i64,
    pub reason: String,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncInventoryBalanceInput {
    pub sku: String,
    pub location_code: String,
    pub on_hand: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MovementType {
    InitialSeed,
    ManualAdjustment,
    Reserve,
    ReleaseReserve,
    Allocate,
    FulfillDeduct,
    ReturnRestock,
    CycleCountAdjustment,
    QuarantineIn,
    DamagedWriteOff,
    ScrapWriteOff,
}

impl MovementType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InitialSeed => "initial_seed",
            Self::ManualAdjustment => "manual_adjustment",
            Self::Reserve => "reserve",
            Self::ReleaseReserve => "release_reserve",
            Self::Allocate => "allocate",
            Self::FulfillDeduct => "fulfill_deduct",
            Self::ReturnRestock => "return_restock",
            Self::CycleCountAdjustment => "cycle_count_adjustment",
            Self::QuarantineIn => "quarantine_in",
            Self::DamagedWriteOff => "damaged_write_off",
            Self::ScrapWriteOff => "scrap_write_off",
        }
    }
}

impl FromStr for MovementType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "initial_seed" => Ok(Self::InitialSeed),
            "manual_adjustment" => Ok(Self::ManualAdjustment),
            "reserve" => Ok(Self::Reserve),
            "release_reserve" => Ok(Self::ReleaseReserve),
            "allocate" => Ok(Self::Allocate),
            "fulfill_deduct" => Ok(Self::FulfillDeduct),
            "return_restock" => Ok(Self::ReturnRestock),
            "cycle_count_adjustment" => Ok(Self::CycleCountAdjustment),
            "quarantine_in" => Ok(Self::QuarantineIn),
            "damaged_write_off" => Ok(Self::DamagedWriteOff),
            "scrap_write_off" => Ok(Self::ScrapWriteOff),
            other => Err(DomainError::Validation {
                code: "INVALID_MOVEMENT_TYPE",
                message: format!("Unknown inventory movement_type '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StockMovement {
    pub id: MovementId,
    pub store_id: StoreId,
    pub balance_id: InventoryBalanceId,
    pub variant_id: VariantId,
    pub location_id: LocationId,
    pub movement_type: MovementType,
    pub quantity_delta: i64,
    pub reference_type: String,
    pub reference_id: Uuid,
    pub reason_code: Option<String>,
    pub actor_id: Option<UserId>,
    pub order_id: Option<OrderId>,
    pub reservation_id: Option<ReservationId>,
    pub return_id: Option<ReturnId>,
    pub idempotency_key: Option<String>,
    pub reason: Option<String>,
    pub occurred_at: DateTime<Utc>,
}

// =============================================================================
// 3. RESERVATIONS & RECONCILIATION EXCEPTIONS
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationStatus {
    /// Stored as `'held'` in PostgreSQL for schema compatibility; represents `Reserved`.
    Held,
    Committed,
    Fulfilled,
    Released,
    Expired,
}

impl ReservationStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Committed => "committed",
            Self::Fulfilled => "fulfilled",
            Self::Released => "released",
            Self::Expired => "expired",
        }
    }

    /// Validates reservation transitions:
    /// - `Held -> Committed | Released | Expired`
    /// - `Committed -> Fulfilled | Released`
    /// - Terminal states (`Fulfilled`, `Released`, `Expired`) cannot transition except via explicit late-payment recovery.
    pub fn validate_transition(self, target: Self) -> Result<(), DomainError> {
        let valid = matches!(
            (self, target),
            (Self::Held, Self::Committed | Self::Released | Self::Expired)
                | (Self::Committed, Self::Fulfilled | Self::Released)
        );
        if valid {
            Ok(())
        } else {
            Err(DomainError::Conflict {
                code: "INVALID_RESERVATION_TRANSITION",
                message: format!(
                    "Invalid reservation transition from '{}' to '{}'",
                    self.as_str(),
                    target.as_str()
                ),
            })
        }
    }
}

impl FromStr for ReservationStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "held" | "reserved" => Ok(Self::Held),
            "committed" => Ok(Self::Committed),
            "fulfilled" => Ok(Self::Fulfilled),
            "released" => Ok(Self::Released),
            "expired" => Ok(Self::Expired),
            other => Err(DomainError::Validation {
                code: "INVALID_RESERVATION_STATUS",
                message: format!("Unknown reservation status '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StockReservation {
    pub id: ReservationId,
    pub store_id: StoreId,
    pub balance_id: InventoryBalanceId,
    pub checkout_session_id: CheckoutId,
    pub order_id: Option<OrderId>,
    pub location_id: LocationId,
    pub variant_id: VariantId,
    pub quantity: i32,
    pub fulfilled_quantity: i32,
    pub status: ReservationStatus,
    pub expires_at: DateTime<Utc>,
    pub idempotency_key: Option<String>,
    pub release_reason: Option<String>,
    pub committed_at: Option<DateTime<Utc>>,
    pub released_at: Option<DateTime<Utc>>,
    pub expired_at: Option<DateTime<Utc>>,
    pub fulfilled_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiredReservationRelease {
    pub reservation_id: ReservationId,
    pub store_id: StoreId,
    pub variant_id: VariantId,
    pub location_id: LocationId,
    pub quantity_released: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconciliationShortageItem {
    pub exception_id: Uuid,
    pub reservation_id: ReservationId,
    pub variant_id: VariantId,
    pub location_id: LocationId,
    pub requested_quantity: i32,
    pub available_quantity: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitReservationsOutcome {
    Committed {
        count: usize,
    },
    /// Late payment arrived after reservation expiration and stock is no longer available.
    /// Payment evidence MUST be preserved; reconciliation exceptions have been persisted.
    ShortageReconciliationRequired {
        committed_count: usize,
        shortages: Vec<ReconciliationShortageItem>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InventoryReconciliationException {
    pub id: Uuid,
    pub store_id: StoreId,
    pub order_id: Option<OrderId>,
    pub payment_intent_id: Option<PaymentIntentId>,
    pub reservation_id: Option<ReservationId>,
    pub variant_id: VariantId,
    pub location_id: LocationId,
    pub requested_quantity: i32,
    pub available_quantity: i64,
    pub exception_type: String,
    pub resolution_status: String,
    pub details: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

// =============================================================================
// 4. DETERMINISTIC MULTI-LOCATION ALLOCATION ENGINE (P3-06-03)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationPolicy {
    pub allow_split_fulfillment: bool,
    pub allow_backorder: bool,
    pub shipping_zone_id: Option<Uuid>,
    pub required_capability: Option<String>,
}

impl Default for AllocationPolicy {
    fn default() -> Self {
        Self {
            allow_split_fulfillment: true,
            allow_backorder: false,
            shipping_zone_id: None,
            required_capability: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationCandidate {
    pub store_id: StoreId,
    pub location_id: LocationId,
    pub balance_id: InventoryBalanceId,
    pub variant_id: VariantId,
    pub active: bool,
    pub priority: i32,
    pub allow_split_fulfillment: bool,
    pub allow_backorder: bool,
    pub capabilities: Vec<String>,
    pub shipping_zone_ids: Vec<Uuid>,
    pub on_hand: i64,
    pub reserved: i64,
    pub allocated: i64,
}

impl AllocationCandidate {
    #[must_use]
    pub const fn available(&self) -> i64 {
        self.on_hand - self.reserved - self.allocated
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationSlice {
    pub location_id: LocationId,
    pub balance_id: InventoryBalanceId,
    pub variant_id: VariantId,
    pub quantity: u32,
    pub backordered: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationPlan {
    pub variant_id: VariantId,
    pub requested_quantity: u32,
    pub slices: Vec<AllocationSlice>,
    pub is_split: bool,
}

pub struct AllocationEngine;

impl AllocationEngine {
    /// Deterministically resolves location allocation for a single variant using:
    /// 1. Store ownership
    /// 2. Location active status
    /// 3. Required capability & shipping zone eligibility (if configured)
    /// 4. Priority ASC, then stable `location_id ASC` tie-breaking
    /// 5. Prefers single-location fulfillment when a single eligible location can satisfy the full
    ///    request; otherwise splits deterministically across eligible locations if `allow_split_fulfillment`.
    pub fn allocate(
        store_id: StoreId,
        variant_id: VariantId,
        requested_quantity: u32,
        candidates: &[AllocationCandidate],
        policy: &AllocationPolicy,
    ) -> Result<AllocationPlan, DomainError> {
        if requested_quantity == 0 {
            return Err(DomainError::Validation {
                code: "INVALID_RESERVATION_QUANTITY",
                message: "Requested allocation quantity must be > 0".to_string(),
            });
        }

        let mut eligible: Vec<&AllocationCandidate> = candidates
            .iter()
            .filter(|c| {
                if c.store_id != store_id || c.variant_id != variant_id || !c.active {
                    return false;
                }
                if let Some(ref cap) = policy.required_capability {
                    if !c.capabilities.iter().any(|x| x == cap) {
                        return false;
                    }
                }
                if let Some(zone_id) = policy.shipping_zone_id {
                    if !c.shipping_zone_ids.is_empty() && !c.shipping_zone_ids.contains(&zone_id) {
                        return false;
                    }
                }
                true
            })
            .collect();

        // Deterministic priority ASC -> location_id ASC tie-breaking
        eligible.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.location_id.cmp(&b.location_id))
        });

        let req_i64 = i64::from(requested_quantity);

        // 1. Prefer highest-priority single location that can satisfy the entire request without splitting
        if let Some(single) = eligible.iter().find(|c| c.available() >= req_i64) {
            return Ok(AllocationPlan {
                variant_id,
                requested_quantity,
                slices: vec![AllocationSlice {
                    location_id: single.location_id,
                    balance_id: single.balance_id,
                    variant_id,
                    quantity: requested_quantity,
                    backordered: false,
                }],
                is_split: false,
            });
        }

        // 2. If split fulfillment is allowed, allocate deterministically across eligible locations
        if policy.allow_split_fulfillment {
            let mut remaining = req_i64;
            let mut slices = Vec::new();
            for cand in &eligible {
                if !cand.allow_split_fulfillment {
                    continue;
                }
                let avail = cand.available();
                if avail <= 0 {
                    continue;
                }
                let take = avail.min(remaining);
                let take_u32 = u32::try_from(take).map_err(|_| DomainError::ArithmeticOverflow)?;
                slices.push(AllocationSlice {
                    location_id: cand.location_id,
                    balance_id: cand.balance_id,
                    variant_id,
                    quantity: take_u32,
                    backordered: false,
                });
                remaining -= take;
                if remaining == 0 {
                    break;
                }
            }

            if remaining == 0 {
                let is_split = slices.len() > 1;
                return Ok(AllocationPlan {
                    variant_id,
                    requested_quantity,
                    slices,
                    is_split,
                });
            }

            // If backorder is explicitly enabled (both policy and candidate), assign remainder to highest-priority backorder-enabled location
            if policy.allow_backorder {
                if let Some(bo_cand) = eligible.iter().find(|c| c.allow_backorder) {
                    let rem_u32 =
                        u32::try_from(remaining).map_err(|_| DomainError::ArithmeticOverflow)?;
                    if let Some(existing) = slices
                        .iter_mut()
                        .find(|s| s.location_id == bo_cand.location_id)
                    {
                        existing.quantity = existing
                            .quantity
                            .checked_add(rem_u32)
                            .ok_or(DomainError::ArithmeticOverflow)?;
                        existing.backordered = true;
                    } else {
                        slices.push(AllocationSlice {
                            location_id: bo_cand.location_id,
                            balance_id: bo_cand.balance_id,
                            variant_id,
                            quantity: rem_u32,
                            backordered: true,
                        });
                    }
                    let is_split = slices.len() > 1;
                    return Ok(AllocationPlan {
                        variant_id,
                        requested_quantity,
                        slices,
                        is_split,
                    });
                }
            }
        } else if policy.allow_backorder {
            if let Some(bo_cand) = eligible.iter().find(|c| c.allow_backorder) {
                return Ok(AllocationPlan {
                    variant_id,
                    requested_quantity,
                    slices: vec![AllocationSlice {
                        location_id: bo_cand.location_id,
                        balance_id: bo_cand.balance_id,
                        variant_id,
                        quantity: requested_quantity,
                        backordered: true,
                    }],
                    is_split: false,
                });
            }
        }

        let total_available: i64 = eligible.iter().map(|c| c.available().max(0)).sum();
        Err(DomainError::Conflict {
            code: "INSUFFICIENT_STOCK",
            message: format!(
                "Insufficient stock for variant {variant_id}: requested {requested_quantity}, available {total_available} (allow_split={})",
                policy.allow_split_fulfillment
            ),
        })
    }
}

// =============================================================================
// 5. FULFILLMENT & SHIPMENT DOMAIN MODELS (P3-06-04)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FulfillmentStatus {
    Pending,
    Allocated,
    Picking,
    Packed,
    PartiallyFulfilled,
    Shipped,
    Delivered,
    OnHold,
    Cancelled,
}

impl FulfillmentStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Allocated => "allocated",
            Self::Picking => "picking",
            Self::Packed => "packed",
            Self::PartiallyFulfilled => "partially_fulfilled",
            Self::Shipped => "shipped",
            Self::Delivered => "delivered",
            Self::OnHold => "on_hold",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn validate_transition(self, target: Self) -> Result<(), DomainError> {
        let valid = matches!(
            (self, target),
            (
                Self::Pending,
                Self::Allocated | Self::OnHold | Self::Cancelled
            ) | (
                Self::Allocated,
                Self::Picking
                    | Self::Packed
                    | Self::PartiallyFulfilled
                    | Self::Shipped
                    | Self::OnHold
                    | Self::Cancelled
            ) | (
                Self::Picking,
                Self::Packed
                    | Self::PartiallyFulfilled
                    | Self::Shipped
                    | Self::OnHold
                    | Self::Cancelled
            ) | (
                Self::Packed,
                Self::PartiallyFulfilled | Self::Shipped | Self::OnHold | Self::Cancelled
            ) | (
                Self::OnHold,
                Self::Pending | Self::Allocated | Self::Picking | Self::Packed | Self::Cancelled
            ) | (
                Self::PartiallyFulfilled,
                Self::Shipped | Self::Delivered | Self::PartiallyFulfilled
            ) | (Self::Shipped, Self::Delivered)
        );
        if valid {
            Ok(())
        } else {
            Err(DomainError::Conflict {
                code: "INVALID_FULFILLMENT_TRANSITION",
                message: format!(
                    "Invalid fulfillment transition from '{}' to '{}'",
                    self.as_str(),
                    target.as_str()
                ),
            })
        }
    }
}

impl FromStr for FulfillmentStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "allocated" => Ok(Self::Allocated),
            "picking" => Ok(Self::Picking),
            "packed" => Ok(Self::Packed),
            "partially_fulfilled" => Ok(Self::PartiallyFulfilled),
            "shipped" => Ok(Self::Shipped),
            "delivered" => Ok(Self::Delivered),
            "on_hold" => Ok(Self::OnHold),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(DomainError::Validation {
                code: "INVALID_FULFILLMENT_STATUS",
                message: format!("Unknown fulfillment status '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShipmentStatus {
    Pending,
    InTransit,
    OutForDelivery,
    Delivered,
    Exception,
    Cancelled,
}

impl ShipmentStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InTransit => "in_transit",
            Self::OutForDelivery => "out_for_delivery",
            Self::Delivered => "delivered",
            Self::Exception => "exception",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn validate_transition(self, target: Self) -> Result<(), DomainError> {
        let valid = matches!(
            (self, target),
            (Self::Pending, Self::InTransit | Self::Cancelled)
                | (
                    Self::InTransit,
                    Self::OutForDelivery | Self::Delivered | Self::Exception
                )
                | (Self::OutForDelivery, Self::Delivered | Self::Exception)
                | (Self::Exception, Self::InTransit | Self::Delivered)
        );
        if valid {
            Ok(())
        } else {
            Err(DomainError::Conflict {
                code: "INVALID_SHIPMENT_TRANSITION",
                message: format!(
                    "Invalid shipment transition from '{}' to '{}'",
                    self.as_str(),
                    target.as_str()
                ),
            })
        }
    }
}

impl FromStr for ShipmentStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "in_transit" => Ok(Self::InTransit),
            "out_for_delivery" => Ok(Self::OutForDelivery),
            "delivered" => Ok(Self::Delivered),
            "exception" => Ok(Self::Exception),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(DomainError::Validation {
                code: "INVALID_SHIPMENT_STATUS",
                message: format!("Unknown shipment status '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FulfillmentLine {
    pub id: Uuid,
    pub fulfillment_id: FulfillmentId,
    pub order_line_id: OrderLineId,
    pub variant_id: Option<VariantId>,
    pub ordered_quantity: i32,
    pub allocated_quantity: i32,
    pub fulfilled_quantity: i32,
    pub cancelled_quantity: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShipmentLine {
    pub id: Uuid,
    pub shipment_id: ShipmentId,
    pub fulfillment_line_id: Uuid,
    pub order_line_id: OrderLineId,
    pub variant_id: Option<VariantId>,
    pub quantity: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Shipment {
    pub id: ShipmentId,
    pub store_id: StoreId,
    pub fulfillment_id: FulfillmentId,
    pub carrier: String,
    pub tracking_number: String,
    pub tracking_url: Option<String>,
    pub status: ShipmentStatus,
    pub stock_deducted: bool,
    pub shipped_at: Option<DateTime<Utc>>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub version: i64,
    pub lines: Vec<ShipmentLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FulfillmentOrder {
    pub id: FulfillmentId,
    pub store_id: StoreId,
    pub order_id: OrderId,
    pub location_id: LocationId,
    pub status: FulfillmentStatus,
    pub version: i64,
    pub notes: Option<String>,
    pub shipped_at: Option<DateTime<Utc>>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub lines: Vec<FulfillmentLine>,
    pub shipments: Vec<Shipment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateFulfillmentOrderLineInput {
    pub order_line_id: OrderLineId,
    pub quantity: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateFulfillmentOrderInput {
    pub order_id: OrderId,
    pub location_id: LocationId,
    pub notes: Option<String>,
    pub lines: Vec<CreateFulfillmentOrderLineInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateFulfillmentStatusInput {
    pub status: String,
    pub notes: Option<String>,
    pub expected_version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateShipmentLineInput {
    pub fulfillment_line_id: Uuid,
    pub quantity: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateShipmentInput {
    pub carrier: String,
    pub tracking_number: String,
    pub tracking_url: Option<String>,
    #[serde(default)]
    pub lines: Vec<CreateShipmentLineInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateShipmentInput {
    pub status: String,
    pub tracking_url: Option<String>,
    pub expected_version: i64,
}

// =============================================================================
// 6. RETURNS, INSPECTION & DISPOSITION DOMAIN MODELS (P3-06-05)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnStatus {
    Requested,
    Approved,
    InTransit,
    Received,
    Inspected,
    Resolved,
    Rejected,
    Cancelled,
}

impl ReturnStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Approved => "approved",
            Self::InTransit => "in_transit",
            Self::Received => "received",
            Self::Inspected => "inspected",
            Self::Resolved => "resolved",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn validate_transition(self, target: Self) -> Result<(), DomainError> {
        let valid = matches!(
            (self, target),
            (
                Self::Requested,
                Self::Approved | Self::Rejected | Self::Cancelled
            ) | (
                Self::Approved,
                Self::InTransit | Self::Received | Self::Cancelled
            ) | (Self::InTransit, Self::Received)
                | (Self::Received, Self::Inspected)
                | (Self::Inspected, Self::Resolved)
        );
        if valid {
            Ok(())
        } else {
            Err(DomainError::Conflict {
                code: "INVALID_RETURN_TRANSITION",
                message: format!(
                    "Invalid return transition from '{}' to '{}'",
                    self.as_str(),
                    target.as_str()
                ),
            })
        }
    }
}

impl FromStr for ReturnStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "requested" => Ok(Self::Requested),
            "approved" => Ok(Self::Approved),
            "in_transit" => Ok(Self::InTransit),
            "received" => Ok(Self::Received),
            "inspected" => Ok(Self::Inspected),
            "resolved" | "completed" => Ok(Self::Resolved),
            "rejected" => Ok(Self::Rejected),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(DomainError::Validation {
                code: "INVALID_RETURN_STATUS",
                message: format!("Unknown return status '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnDisposition {
    Pending,
    Restock,
    Quarantine,
    Damaged,
    Scrap,
    Other,
}

impl ReturnDisposition {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Restock => "restock",
            Self::Quarantine => "quarantine",
            Self::Damaged => "damaged",
            Self::Scrap => "scrap",
            Self::Other => "other",
        }
    }

    #[must_use]
    pub const fn increases_sellable_stock(self) -> bool {
        matches!(self, Self::Restock)
    }
}

impl FromStr for ReturnDisposition {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "restock" => Ok(Self::Restock),
            "quarantine" => Ok(Self::Quarantine),
            "damaged" => Ok(Self::Damaged),
            "scrap" | "write_off" => Ok(Self::Scrap),
            "other" => Ok(Self::Other),
            other => Err(DomainError::Validation {
                code: "INVALID_RETURN_DISPOSITION",
                message: format!("Unknown return disposition '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemCondition {
    Unopened,
    LikeNew,
    Opened,
    Damaged,
    Defective,
    MissingParts,
}

impl ItemCondition {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unopened => "unopened",
            Self::LikeNew => "like_new",
            Self::Opened => "opened",
            Self::Damaged => "damaged",
            Self::Defective => "defective",
            Self::MissingParts => "missing_parts",
        }
    }
}

impl FromStr for ItemCondition {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "unopened" => Ok(Self::Unopened),
            "like_new" => Ok(Self::LikeNew),
            "opened" => Ok(Self::Opened),
            "damaged" => Ok(Self::Damaged),
            "defective" => Ok(Self::Defective),
            "missing_parts" => Ok(Self::MissingParts),
            other => Err(DomainError::Validation {
                code: "INVALID_ITEM_CONDITION",
                message: format!("Unknown item_condition '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnResolutionType {
    Refund,
    StoreCredit,
    Exchange,
}

impl ReturnResolutionType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Refund => "refund",
            Self::StoreCredit => "store_credit",
            Self::Exchange => "exchange",
        }
    }
}

impl FromStr for ReturnResolutionType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "refund" => Ok(Self::Refund),
            "store_credit" => Ok(Self::StoreCredit),
            "exchange" => Ok(Self::Exchange),
            other => Err(DomainError::Validation {
                code: "INVALID_RETURN_RESOLUTION_TYPE",
                message: format!("Unknown resolution_type '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReturnLine {
    pub id: Uuid,
    pub return_id: ReturnId,
    pub order_line_id: OrderLineId,
    pub variant_id: Option<VariantId>,
    pub location_id: Option<LocationId>,
    pub quantity: i32,
    pub item_condition: Option<ItemCondition>,
    pub disposition: ReturnDisposition,
    pub inspected_by: Option<UserId>,
    pub inspected_at: Option<DateTime<Utc>>,
    pub inspection_note: Option<String>,
    pub restocked: bool,
    pub restocked_at: Option<DateTime<Utc>>,
    pub restock_movement_id: Option<MovementId>,
    pub refundable_amount_minor: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReturnRequest {
    pub id: ReturnId,
    pub store_id: StoreId,
    pub order_id: OrderId,
    pub rma_number: String,
    pub status: ReturnStatus,
    pub resolution_type: ReturnResolutionType,
    pub reason: String,
    pub refund_id: Option<RefundId>,
    pub refund_amount_minor: Option<i64>,
    pub currency: Option<String>,
    pub requested_by: Option<UserId>,
    pub approved_by: Option<UserId>,
    pub approved_at: Option<DateTime<Utc>>,
    pub received_at: Option<DateTime<Utc>>,
    pub inspected_at: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub lines: Vec<ReturnLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateReturnLineInput {
    pub order_line_id: OrderLineId,
    pub quantity: u32,
    pub location_id: Option<LocationId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateReturnRequestInput {
    pub order_id: OrderId,
    pub reason: String,
    #[serde(default = "default_resolution_type_str")]
    pub resolution_type: String,
    pub lines: Vec<CreateReturnLineInput>,
}

fn default_resolution_type_str() -> String {
    "refund".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateReturnStatusInput {
    pub status: String,
    pub expected_version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectReturnLineInput {
    pub return_line_id: Uuid,
    pub item_condition: String,
    pub disposition: String,
    pub location_id: Option<LocationId>,
    pub inspection_note: Option<String>,
    #[serde(default = "default_true")]
    pub execute_restock: bool,
}

// =============================================================================
// 7. CYCLE COUNTS & RECONCILIATION DOMAIN MODELS (P3-06-06)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CycleCountStatus {
    Open,
    Submitted,
    Approved,
    Closed,
    Cancelled,
}

impl CycleCountStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Submitted => "submitted",
            Self::Approved => "approved",
            Self::Closed => "closed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn validate_transition(self, target: Self) -> Result<(), DomainError> {
        let valid = matches!(
            (self, target),
            (Self::Open, Self::Submitted | Self::Cancelled)
                | (Self::Submitted, Self::Approved | Self::Cancelled)
                | (Self::Approved, Self::Closed)
        );
        if valid {
            Ok(())
        } else {
            Err(DomainError::Conflict {
                code: "INVALID_CYCLE_COUNT_TRANSITION",
                message: format!(
                    "Invalid cycle count transition from '{}' to '{}'",
                    self.as_str(),
                    target.as_str()
                ),
            })
        }
    }
}

impl FromStr for CycleCountStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(Self::Open),
            "submitted" => Ok(Self::Submitted),
            "approved" => Ok(Self::Approved),
            "closed" => Ok(Self::Closed),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(DomainError::Validation {
                code: "INVALID_CYCLE_COUNT_STATUS",
                message: format!("Unknown cycle count status '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycleCountLine {
    pub id: Uuid,
    pub cycle_count_id: CycleCountId,
    pub balance_id: InventoryBalanceId,
    pub variant_id: VariantId,
    pub expected_on_hand: i64,
    pub reserved_snapshot: i64,
    pub allocated_snapshot: i64,
    pub counted_on_hand: Option<i64>,
    pub variance: Option<i64>,
    pub adjustment_applied: bool,
    pub adjustment_movement_id: Option<MovementId>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycleCount {
    pub id: CycleCountId,
    pub store_id: StoreId,
    pub location_id: LocationId,
    pub status: CycleCountStatus,
    pub reason_code: String,
    pub discrepancy_threshold: i64,
    pub requires_escalation: bool,
    pub notes: Option<String>,
    pub started_by: Option<UserId>,
    pub submitted_by: Option<UserId>,
    pub approved_by: Option<UserId>,
    pub started_at: DateTime<Utc>,
    pub submitted_at: Option<DateTime<Utc>>,
    pub approved_at: Option<DateTime<Utc>>,
    pub closed_at: Option<DateTime<Utc>>,
    pub version: i64,
    pub lines: Vec<CycleCountLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCycleCountInput {
    pub location_id: LocationId,
    pub variant_ids: Vec<VariantId>,
    #[serde(default = "default_cycle_reason")]
    pub reason_code: String,
    #[serde(default)]
    pub discrepancy_threshold: i64,
    pub notes: Option<String>,
}

fn default_cycle_reason() -> String {
    "scheduled_cycle_count".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitCycleCountLineInput {
    pub variant_id: VariantId,
    pub counted_on_hand: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitCycleCountInput {
    pub lines: Vec<SubmitCycleCountLineInput>,
    pub expected_version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveCycleCountInput {
    pub expected_version: i64,
    pub notes: Option<String>,
}

// =============================================================================
// 8. PURE DOMAIN UNIT TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_cand(
        store_id: StoreId,
        loc_id: LocationId,
        variant_id: VariantId,
        priority: i32,
        on_hand: i64,
        reserved: i64,
        allocated: i64,
    ) -> AllocationCandidate {
        AllocationCandidate {
            store_id,
            location_id: loc_id,
            balance_id: InventoryBalanceId::new(),
            variant_id,
            active: true,
            priority,
            allow_split_fulfillment: true,
            allow_backorder: false,
            capabilities: vec!["ship_to_customer".to_string()],
            shipping_zone_ids: vec![],
            on_hand,
            reserved,
            allocated,
        }
    }

    #[test]
    fn allocation_engine_prefers_single_location_then_splits_deterministically() {
        let store = StoreId::new();
        let var = VariantId::new();
        let loc_a = LocationId::new();
        let loc_b = LocationId::new();

        let cands = vec![
            mk_cand(store, loc_b, var, 20, 4, 0, 0),
            mk_cand(store, loc_a, var, 10, 3, 1, 0), // available = 2
        ];

        // Request 2 -> single location loc_a (priority 10)
        let p1 = AllocationEngine::allocate(store, var, 2, &cands, &AllocationPolicy::default())
            .unwrap();
        assert!(!p1.is_split);
        assert_eq!(p1.slices.len(), 1);
        assert_eq!(p1.slices[0].location_id, loc_a);
        assert_eq!(p1.slices[0].quantity, 2);

        // Request 4 -> single location loc_b (can fulfill alone without split!)
        let p2 = AllocationEngine::allocate(store, var, 4, &cands, &AllocationPolicy::default())
            .unwrap();
        assert!(!p2.is_split);
        assert_eq!(p2.slices[0].location_id, loc_b);
        assert_eq!(p2.slices[0].quantity, 4);

        // Request 5 -> splits across loc_a (2) + loc_b (3)
        let p3 = AllocationEngine::allocate(store, var, 5, &cands, &AllocationPolicy::default())
            .unwrap();
        assert!(p3.is_split);
        assert_eq!(p3.slices.len(), 2);
        assert_eq!(p3.slices[0].location_id, loc_a);
        assert_eq!(p3.slices[0].quantity, 2);
        assert_eq!(p3.slices[1].location_id, loc_b);
        assert_eq!(p3.slices[1].quantity, 3);

        // Split disabled -> rejects request 5 with INSUFFICIENT_STOCK
        let no_split = AllocationPolicy {
            allow_split_fulfillment: false,
            ..Default::default()
        };
        let err = AllocationEngine::allocate(store, var, 5, &cands, &no_split).unwrap_err();
        assert!(matches!(
            err,
            DomainError::Conflict {
                code: "INSUFFICIENT_STOCK",
                ..
            }
        ));
    }

    #[test]
    fn state_machines_reject_invalid_transitions() {
        assert!(ReservationStatus::Held
            .validate_transition(ReservationStatus::Committed)
            .is_ok());
        assert!(ReservationStatus::Expired
            .validate_transition(ReservationStatus::Committed)
            .is_err());
        assert!(ReservationStatus::Fulfilled
            .validate_transition(ReservationStatus::Released)
            .is_err());

        assert!(FulfillmentStatus::Pending
            .validate_transition(FulfillmentStatus::Allocated)
            .is_ok());
        assert!(FulfillmentStatus::Delivered
            .validate_transition(FulfillmentStatus::Cancelled)
            .is_err());

        assert!(ReturnStatus::Requested
            .validate_transition(ReturnStatus::Approved)
            .is_ok());
        assert!(ReturnStatus::Requested
            .validate_transition(ReturnStatus::Inspected)
            .is_err());
        assert!(ReturnStatus::Rejected
            .validate_transition(ReturnStatus::Approved)
            .is_err());

        assert!(CycleCountStatus::Open
            .validate_transition(CycleCountStatus::Submitted)
            .is_ok());
        assert!(CycleCountStatus::Open
            .validate_transition(CycleCountStatus::Approved)
            .is_err());
    }
}
