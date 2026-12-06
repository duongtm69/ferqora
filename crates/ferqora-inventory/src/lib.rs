//! `ferqora-inventory` — Layer 2 (`L2`) inventory accounting, multi-location deterministic
//! allocation, concurrency-safe reservations, fulfillment & shipment stock deduction,
//! inspected return restocking, and physical cycle-count reconciliation.
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `inventory_locations`, `inventory_items`, `inventory_balances`, `inventory_reservations`,
//!   `inventory_movements`, `inventory_reconciliation_exceptions`, `cycle_counts`, `cycle_count_lines`
//!   plus fulfillment/shipment/return stock lifecycle helpers.
//! - Allowed internal crate dependencies: `L0`, `ferqora-store`, `ferqora-catalog`

pub mod bundles;
pub mod domain;
pub mod fulfillment_repo;
pub mod repo;
pub mod routing;

pub use bundles::*;
pub use domain::*;
pub use repo::{run_with_serialization_retry, PgInventoryRepository};
pub use routing::*;
