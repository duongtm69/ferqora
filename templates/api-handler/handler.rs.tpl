// Template Axum Admin Handler — RBAC + StoreScopeGuard + Uniform ApiErrorEnvelope
// Register route in `apps/api/src/lib.rs`, document in `specs/openapi-v1.yaml`,
// add typed method in `packages/sdk-ts/src/index.ts`, and verify with `validate_openapi.py`.
/*
pub(crate) async fn handle_admin_example_read(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    RbacPolicyEnforcer::require_permission(&principal, PermissionScope::StoreRead)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "store_id": principal.store_id() }))))
}
*/
