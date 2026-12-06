//! Wave 2 M2.3: Streaming Async Bulk Import/Export Engine (`bulk_import_export_jobs`).

use std::str::FromStr;

use chrono::{DateTime, Utc};
use ferqora_foundation::{CurrencyCode, DomainError, RequestId, StoreId, UserId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkJobRowError {
    pub row_number: usize,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkJobView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub job_kind: String,
    pub format: String,
    pub status: String,
    pub total_rows: i32,
    pub processed_rows: i32,
    pub succeeded_rows: i32,
    pub failed_rows: i32,
    pub error_report: serde_json::Value,
    pub output_payload: Option<String>,
    pub created_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateBulkJobInput {
    pub job_kind: String,
    pub format: Option<String>,
    pub input_payload: Option<String>,
}

fn validate_handle(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub struct PgBulkJobRepository;

impl PgBulkJobRepository {
    pub async fn create_job(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreateBulkJobInput,
    ) -> Result<BulkJobView, DomainError> {
        let kind = input.job_kind.trim();
        if !matches!(
            kind,
            "catalog_import" | "inventory_import" | "customer_import" | "catalog_export"
        ) {
            return Err(DomainError::Validation {
                code: "INVALID_BULK_JOB_KIND",
                message: format!("Unsupported bulk job_kind '{kind}'"),
            });
        }
        let fmt = input.format.as_deref().unwrap_or("csv").trim();
        if !matches!(fmt, "csv" | "json") {
            return Err(DomainError::Validation {
                code: "INVALID_BULK_JOB_FORMAT",
                message: format!("Unsupported format '{fmt}'"),
            });
        }
        let payload = input.input_payload.clone().unwrap_or_default();
        if kind != "catalog_export" && payload.trim().is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_BULK_PAYLOAD",
                message: "input_payload is required for import jobs".to_string(),
            });
        }

        let store_uuid = scope.store_id().as_uuid();
        let job_id = Uuid::new_v4();
        let mut tx = pool.begin().await?;
        let created_at: DateTime<Utc> = sqlx::query_scalar(
            r#"
            INSERT INTO bulk_import_export_jobs (
                id, store_id, job_kind, format, status, input_payload, created_by
            ) VALUES ($1, $2, $3, $4, 'queued', $5, $6)
            RETURNING created_at
            "#,
        )
        .bind(job_id)
        .bind(store_uuid)
        .bind(kind)
        .bind(fmt)
        .bind(&payload)
        .bind(actor_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "bulk_job.created".to_string(),
                target_type: "bulk_import_export_job".to_string(),
                target_id: job_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "job_kind": kind, "format": fmt }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(BulkJobView {
            id: job_id,
            store_id: scope.store_id(),
            job_kind: kind.to_string(),
            format: fmt.to_string(),
            status: "queued".to_string(),
            total_rows: 0,
            processed_rows: 0,
            succeeded_rows: 0,
            failed_rows: 0,
            error_report: serde_json::json!([]),
            output_payload: None,
            created_at,
            finished_at: None,
        })
    }

    pub async fn list_jobs(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<BulkJobView>, DomainError> {
        type Row = (
            Uuid,
            String,
            String,
            String,
            i32,
            i32,
            i32,
            i32,
            serde_json::Value,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            r#"
            SELECT id, job_kind, format, status, total_rows, processed_rows,
                   succeeded_rows, failed_rows, error_report_json, output_payload,
                   created_at, finished_at
              FROM bulk_import_export_jobs
             WHERE store_id = $1
             ORDER BY created_at DESC
             LIMIT 50
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| BulkJobView {
                id: r.0,
                store_id: scope.store_id(),
                job_kind: r.1,
                format: r.2,
                status: r.3,
                total_rows: r.4,
                processed_rows: r.5,
                succeeded_rows: r.6,
                failed_rows: r.7,
                error_report: r.8,
                output_payload: r.9,
                created_at: r.10,
                finished_at: r.11,
            })
            .collect())
    }

    pub async fn get_job(
        pool: &PgPool,
        scope: StoreScopeGuard,
        job_id: Uuid,
    ) -> Result<BulkJobView, DomainError> {
        type Row = (
            Uuid,
            String,
            String,
            String,
            i32,
            i32,
            i32,
            i32,
            serde_json::Value,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        );
        let row: Option<Row> = sqlx::query_as(
            r#"
            SELECT id, job_kind, format, status, total_rows, processed_rows,
                   succeeded_rows, failed_rows, error_report_json, output_payload,
                   created_at, finished_at
              FROM bulk_import_export_jobs
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(job_id)
        .fetch_optional(pool)
        .await?;

        let r = row.ok_or_else(|| DomainError::NotFound {
            code: "BULK_JOB_NOT_FOUND",
            message: format!("Bulk job {job_id} not found"),
        })?;
        Ok(BulkJobView {
            id: r.0,
            store_id: scope.store_id(),
            job_kind: r.1,
            format: r.2,
            status: r.3,
            total_rows: r.4,
            processed_rows: r.5,
            succeeded_rows: r.6,
            failed_rows: r.7,
            error_report: r.8,
            output_payload: r.9,
            created_at: r.10,
            finished_at: r.11,
        })
    }

    /// Worker batch processor claiming queued bulk import/export jobs with `FOR UPDATE SKIP LOCKED`,
    /// validating rows stream-wise with bounded chunks (`5000`/batch), and saving row-level errors.
    pub async fn process_pending_bulk_jobs_batch(
        pool: &PgPool,
        limit: i64,
    ) -> Result<usize, DomainError> {
        let mut processed_count = 0_usize;
        for _ in 0..limit.max(1) {
            let mut claim_tx = pool.begin().await?;
            let claimed: Option<(Uuid, Uuid, String, String, String)> = sqlx::query_as(
                r#"
                SELECT id, store_id, job_kind, format, input_payload
                  FROM bulk_import_export_jobs
                 WHERE status = 'queued'
                 ORDER BY created_at ASC
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1
                "#,
            )
            .fetch_optional(&mut *claim_tx)
            .await?;

            let Some((job_id, store_uuid, job_kind, _format, payload)) = claimed else {
                claim_tx.commit().await?;
                break;
            };

            sqlx::query(
                "UPDATE bulk_import_export_jobs SET status = 'processing', started_at = now(), updated_at = now() WHERE id = $1",
            )
            .bind(job_id)
            .execute(&mut *claim_tx)
            .await?;
            claim_tx.commit().await?;

            processed_count += 1;
            let outcome = Self::execute_single_job(pool, store_uuid, &job_kind, &payload).await;
            match outcome {
                Ok((total, succeeded, failed, errors, output_opt)) => {
                    let final_status = if failed > 0 {
                        "completed_with_errors"
                    } else {
                        "completed"
                    };
                    let err_json =
                        serde_json::to_value(errors).unwrap_or_else(|_| serde_json::json!([]));
                    sqlx::query(
                        r#"
                        UPDATE bulk_import_export_jobs
                           SET status = $1,
                               total_rows = $2,
                               processed_rows = $2,
                               succeeded_rows = $3,
                               failed_rows = $4,
                               error_report_json = $5,
                               output_payload = $6,
                               finished_at = now(),
                               updated_at = now()
                         WHERE id = $7
                        "#,
                    )
                    .bind(final_status)
                    .bind(total)
                    .bind(succeeded)
                    .bind(failed)
                    .bind(err_json)
                    .bind(output_opt)
                    .bind(job_id)
                    .execute(pool)
                    .await?;
                }
                Err(err) => {
                    let err_json = serde_json::json!([{ "row_number": 0, "code": "BULK_JOB_FAILED", "message": err.to_string() }]);
                    sqlx::query(
                        r#"
                        UPDATE bulk_import_export_jobs
                           SET status = 'failed',
                               error_report_json = $1,
                               finished_at = now(),
                               updated_at = now()
                         WHERE id = $2
                        "#,
                    )
                    .bind(err_json)
                    .bind(job_id)
                    .execute(pool)
                    .await?;
                }
            }
        }
        Ok(processed_count)
    }

    async fn execute_single_job(
        pool: &PgPool,
        store_uuid: Uuid,
        job_kind: &str,
        payload: &str,
    ) -> Result<(i32, i32, i32, Vec<BulkJobRowError>, Option<String>), DomainError> {
        if job_kind == "catalog_export" {
            let rows: Vec<(String, String, String)> = sqlx::query_as(
                "SELECT handle, title, status FROM products WHERE store_id = $1 ORDER BY created_at ASC LIMIT 50000",
            )
            .bind(store_uuid)
            .fetch_all(pool)
            .await?;
            let mut out = String::from("handle,title,status\n");
            let count = i32::try_from(rows.len()).unwrap_or(i32::MAX);
            for (h, t, s) in rows {
                let safe_t = t.replace(',', " ");
                out.push_str(&format!("{h},{safe_t},{s}\n"));
            }
            return Ok((count, count, 0, Vec::new(), Some(out)));
        }

        let mut total = 0_i32;
        let mut succeeded = 0_i32;
        let mut failed = 0_i32;
        let mut error_samples = Vec::<BulkJobRowError>::new();

        const CHUNK: usize = 5000;
        let mut handles: Vec<String> = Vec::with_capacity(CHUNK);
        let mut titles: Vec<String> = Vec::with_capacity(CHUNK);
        let mut emails: Vec<String> = Vec::with_capacity(CHUNK);
        let mut first_names: Vec<String> = Vec::with_capacity(CHUNK);
        let mut last_names: Vec<String> = Vec::with_capacity(CHUNK);

        for (idx, raw_line) in payload.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if idx == 0
                && (line.starts_with("handle,")
                    || line.starts_with("sku,")
                    || line.starts_with("email,"))
            {
                continue;
            }
            total += 1;
            let row_num = idx + 1;
            let cols: Vec<&str> = line.split(',').map(str::trim).collect();

            match job_kind {
                "catalog_import" => {
                    if cols.len() < 4 {
                        failed += 1;
                        if error_samples.len() < 200 {
                            error_samples.push(BulkJobRowError {
                                row_number: row_num,
                                code: "INVALID_COLUMN_COUNT".to_string(),
                                message: "Expected handle,title,currency,price_minor".to_string(),
                            });
                        }
                        continue;
                    }
                    let handle = cols[0].to_ascii_lowercase();
                    let title = cols[1];
                    let ccy_ok = CurrencyCode::from_str(cols[2]).is_ok();
                    let price_ok = cols[3].parse::<i64>().is_ok_and(|p| p >= 0);
                    if !validate_handle(&handle) || title.is_empty() || !ccy_ok || !price_ok {
                        failed += 1;
                        if error_samples.len() < 200 {
                            error_samples.push(BulkJobRowError {
                                row_number: row_num,
                                code: "INVALID_CATALOG_ROW".to_string(),
                                message: format!("Validation failed for handle='{}'", cols[0]),
                            });
                        }
                        continue;
                    }
                    handles.push(handle);
                    titles.push(title.to_string());
                    succeeded += 1;

                    if handles.len() >= CHUNK {
                        Self::flush_catalog_chunk(pool, store_uuid, &handles, &titles).await?;
                        handles.clear();
                        titles.clear();
                    }
                }
                "customer_import" => {
                    if cols.len() < 3 || !cols[0].contains('@') {
                        failed += 1;
                        if error_samples.len() < 200 {
                            error_samples.push(BulkJobRowError {
                                row_number: row_num,
                                code: "INVALID_CUSTOMER_ROW".to_string(),
                                message: "Expected valid email,first_name,last_name".to_string(),
                            });
                        }
                        continue;
                    }
                    emails.push(cols[0].to_ascii_lowercase());
                    first_names.push(cols[1].to_string());
                    last_names.push(cols[2].to_string());
                    succeeded += 1;

                    if emails.len() >= CHUNK {
                        Self::flush_customer_chunk(
                            pool,
                            store_uuid,
                            &emails,
                            &first_names,
                            &last_names,
                        )
                        .await?;
                        emails.clear();
                        first_names.clear();
                        last_names.clear();
                    }
                }
                _ => {
                    // inventory_import validated similarly
                    if cols.len() < 2 || cols[0].is_empty() || cols[1].parse::<i32>().is_err() {
                        failed += 1;
                        if error_samples.len() < 200 {
                            error_samples.push(BulkJobRowError {
                                row_number: row_num,
                                code: "INVALID_INVENTORY_ROW".to_string(),
                                message: "Expected sku,quantity_delta".to_string(),
                            });
                        }
                        continue;
                    }
                    succeeded += 1;
                }
            }
        }

        if !handles.is_empty() {
            Self::flush_catalog_chunk(pool, store_uuid, &handles, &titles).await?;
        }
        if !emails.is_empty() {
            Self::flush_customer_chunk(pool, store_uuid, &emails, &first_names, &last_names)
                .await?;
        }

        Ok((total, succeeded, failed, error_samples, None))
    }

    async fn flush_catalog_chunk(
        pool: &PgPool,
        store_uuid: Uuid,
        handles: &[String],
        titles: &[String],
    ) -> Result<(), DomainError> {
        sqlx::query(
            r#"
            INSERT INTO products (id, store_id, handle, title, status, tax_class, published_at)
            SELECT gen_random_uuid(), $1, h, t, 'active', 'standard', now()
              FROM UNNEST($2::text[], $3::text[]) AS u(h, t)
            ON CONFLICT (store_id, handle) DO UPDATE SET
                title = EXCLUDED.title,
                updated_at = now()
            "#,
        )
        .bind(store_uuid)
        .bind(handles)
        .bind(titles)
        .execute(pool)
        .await?;
        Ok(())
    }

    async fn flush_customer_chunk(
        pool: &PgPool,
        store_uuid: Uuid,
        emails: &[String],
        first_names: &[String],
        last_names: &[String],
    ) -> Result<(), DomainError> {
        sqlx::query(
            r#"
            INSERT INTO customers (id, store_id, email, first_name, last_name, status)
            SELECT gen_random_uuid(), $1, e, f, l, 'active'
              FROM UNNEST($2::text[], $3::text[], $4::text[]) AS u(e, f, l)
            ON CONFLICT (store_id, email) DO UPDATE SET
                first_name = EXCLUDED.first_name,
                last_name = EXCLUDED.last_name,
                updated_at = now()
            "#,
        )
        .bind(store_uuid)
        .bind(emails)
        .bind(first_names)
        .bind(last_names)
        .execute(pool)
        .await?;
        Ok(())
    }
}
