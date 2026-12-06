//! Wave 3 M3.4: Read-Only Storefront GraphQL v2 Gateway (`POST /api/v2/storefront/graphql`).
//!
//! Enforces strict pre-database AST guards:
//! - Query-only (blocks `mutation`, `subscription`)
//! - Blocks introspection (`__schema`, `__type`)
//! - Maximum nesting depth `<= 8`
//! - Maximum field complexity `<= 64`

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use ferqora_foundation::DomainError;
use ferqora_observability::RequestTraceContext;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{extract_storefront_principal, ApiAppState, HttpAppError};

pub const MAX_GRAPHQL_DEPTH: usize = 8;
pub const MAX_GRAPHQL_COMPLEXITY: usize = 64;

#[derive(Debug, Deserialize)]
pub(crate) struct GraphqlV2Request {
    pub query: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct GraphqlErrorEntry {
    pub message: String,
    pub code: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct GraphqlV2Response {
    pub data: serde_json::Value,
    pub errors: Vec<GraphqlErrorEntry>,
    pub meta: serde_json::Value,
}

pub fn validate_readonly_graphql_query(
    raw: &str,
) -> Result<(usize, usize, bool, bool), (&'static str, String)> {
    let q = raw.trim();
    if q.is_empty() {
        return Err((
            "GRAPHQL_EMPTY_QUERY",
            "Query string cannot be empty".to_string(),
        ));
    }
    if q.len() > 16_384 {
        return Err((
            "GRAPHQL_QUERY_TOO_LARGE",
            "Query exceeds 16 KiB limit".to_string(),
        ));
    }
    let lower = q.to_ascii_lowercase();
    let trimmed_start = lower.trim_start();
    if trimmed_start.starts_with("mutation")
        || trimmed_start.starts_with("subscription")
        || lower.contains("mutation ")
        || lower.contains("subscription ")
    {
        return Err((
            "GRAPHQL_MUTATION_FORBIDDEN",
            "Storefront GraphQL v2 is strictly read-only; mutations and subscriptions are forbidden"
                .to_string(),
        ));
    }
    if lower.contains("__schema") || lower.contains("__type") {
        return Err((
            "GRAPHQL_INTROSPECTION_DISABLED",
            "Introspection fields (__schema, __type) are disabled in production".to_string(),
        ));
    }

    let mut depth = 0_usize;
    let mut max_depth = 0_usize;
    let mut complexity = 0_usize;
    let mut in_word = false;

    for ch in q.chars() {
        match ch {
            '{' => {
                if in_word {
                    in_word = false;
                }
                depth += 1;
                if depth > max_depth {
                    max_depth = depth;
                }
                if max_depth > MAX_GRAPHQL_DEPTH {
                    return Err((
                        "GRAPHQL_DEPTH_EXCEEDED",
                        format!("Query depth exceeds maximum allowed depth {MAX_GRAPHQL_DEPTH}"),
                    ));
                }
            }
            '}' => {
                if in_word {
                    in_word = false;
                }
                depth = depth.saturating_sub(1);
            }
            c if c.is_ascii_alphanumeric() || c == '_' => {
                if !in_word {
                    in_word = true;
                    if depth >= 1 {
                        complexity += 1;
                        if complexity > MAX_GRAPHQL_COMPLEXITY {
                            return Err((
                                "GRAPHQL_COMPLEXITY_EXCEEDED",
                                format!(
                                    "Query complexity exceeds maximum {MAX_GRAPHQL_COMPLEXITY}"
                                ),
                            ));
                        }
                    }
                }
            }
            _ => {
                in_word = false;
            }
        }
    }

    if depth != 0 || max_depth == 0 {
        return Err((
            "GRAPHQL_SYNTAX_ERROR",
            "Unbalanced braces or empty selection set".to_string(),
        ));
    }

    let wants_products = lower.contains("products");
    let wants_store = lower.contains("store");
    Ok((max_depth, complexity, wants_products, wants_store))
}

/// `POST /api/v2/storefront/graphql`
pub(crate) async fn handle_storefront_graphql_v2(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<GraphqlV2Request>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let (depth, complexity, wants_products, wants_store) =
        match validate_readonly_graphql_query(&body.query) {
            Ok(v) => v,
            Err((code, msg)) => {
                return Ok((
                    StatusCode::BAD_REQUEST,
                    Json(GraphqlV2Response {
                        data: serde_json::Value::Null,
                        errors: vec![GraphqlErrorEntry {
                            message: msg,
                            code: code.to_string(),
                        }],
                        meta: serde_json::json!({
                            "max_depth": MAX_GRAPHQL_DEPTH,
                            "max_complexity": MAX_GRAPHQL_COMPLEXITY,
                        }),
                    }),
                ));
            }
        };

    let store_uuid = principal.store_scope().store_id().as_uuid();
    let mut data = serde_json::Map::new();

    if wants_store {
        let srow: Option<(String, String, String)> =
            sqlx::query_as("SELECT slug, name, trim(default_currency) FROM stores WHERE id = $1")
                .bind(store_uuid)
                .fetch_optional(&state.pool)
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        if let Some((slug, name, currency)) = srow {
            data.insert(
                "store".to_string(),
                serde_json::json!({ "id": store_uuid, "slug": slug, "name": name, "currency": currency }),
            );
        }
    }

    if wants_products {
        let prows: Vec<(Uuid, String, String, String)> = sqlx::query_as(
            "SELECT id, handle, title, status FROM products WHERE store_id = $1 AND status = 'active' ORDER BY created_at DESC LIMIT 20",
        )
        .bind(store_uuid)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        let items: Vec<_> = prows
            .into_iter()
            .map(|(id, handle, title, status)| {
                serde_json::json!({ "id": id, "handle": handle, "title": title, "status": status })
            })
            .collect();
        data.insert("products".to_string(), serde_json::Value::Array(items));
    }

    Ok((
        StatusCode::OK,
        Json(GraphqlV2Response {
            data: serde_json::Value::Object(data),
            errors: Vec::new(),
            meta: serde_json::json!({
                "depth": depth,
                "complexity": complexity,
                "read_only": true,
            }),
        }),
    ))
}
