//! Template L2 domain crate — enforce `StoreScopeGuard` and integer minor-unit `Money`.
use ferqora_foundation::{DomainError, RequestId};
use ferqora_store::StoreScopeGuard;
use sqlx::PgPool;

pub async fn health_check_store_scope(
    pool: &PgPool,
    scope: StoreScopeGuard,
    _request_id: RequestId,
) -> Result<bool, DomainError> {
    let (exists,): (bool,) =
        sqlx::query_as("SELECT EXISTS(SELECT 1 FROM stores WHERE id = $1)")
            .bind(scope.store_id().as_uuid())
            .fetch_one(pool)
            .await?;
    Ok(exists)
}
