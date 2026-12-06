//! Wave 3 M3.3: Pure-Rust `#![forbid(unsafe_code)]` Sandboxed WASM MVP Policy Runtime (`wasm_sandbox.rs`).
//!
//! Enforces:
//! - Magic (`\0asm`) & Version (`1`) header validation + SHA-256 integrity verification
//! - Zero WASI / filesystem / network / arbitrary host imports (fails closed on ANY import)
//! - Bounded linear memory (`<= 256` pages = `16 MiB`)
//! - Strict instruction fuel budget & wall-clock cutoff (`<= 50ms`) on stack VM execution

use std::time::Instant;

use chrono::{DateTime, Utc};
use ferqora_foundation::{DomainError, RequestId, StoreId, UserId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

pub const MAX_WASM_MEMORY_PAGES: u32 = 256; // 16 MiB
pub const MAX_WASM_WALL_MILLIS: u128 = 50;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmPolicyHookView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub hook_point: String,
    pub name: String,
    pub wasm_sha256: String,
    pub fuel_budget: i64,
    pub max_memory_pages: i32,
    pub enabled: bool,
    pub version: i32,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmPolicyExecutionView {
    pub execution_id: Uuid,
    pub hook_id: Uuid,
    pub hook_point: String,
    pub outcome: String,
    pub decision_code: String,
    pub return_value: i64,
    pub fuel_consumed: u64,
    pub duration_micros: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegisterWasmPolicyInput {
    pub hook_point: String,
    pub name: String,
    pub wasm_bytecode: Vec<u8>,
    pub wasm_sha256: String,
    pub fuel_budget: Option<i64>,
    pub max_memory_pages: Option<i32>,
}

fn read_u32_leb(bytes: &[u8], pos: &mut usize) -> Result<u32, DomainError> {
    let mut res = 0_u32;
    let mut shift = 0_u32;
    for _ in 0..5 {
        let b = *bytes.get(*pos).ok_or_else(|| DomainError::Validation {
            code: "WASM_TRUNCATED_LEB",
            message: "Unexpected EOF decoding LEB128".to_string(),
        })?;
        *pos += 1;
        res |= u32::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(res);
        }
        shift += 7;
    }
    Err(DomainError::Validation {
        code: "WASM_INVALID_LEB",
        message: "Malformed ULEB128 integer".to_string(),
    })
}

fn read_i64_sleb(bytes: &[u8], pos: &mut usize) -> Result<i64, DomainError> {
    let mut res = 0_i64;
    let mut shift = 0_u32;
    for _ in 0..10 {
        let b = *bytes.get(*pos).ok_or_else(|| DomainError::Validation {
            code: "WASM_TRUNCATED_LEB",
            message: "Unexpected EOF decoding SLEB128".to_string(),
        })?;
        *pos += 1;
        res |= i64::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            if shift < 64 && (b & 0x40) != 0 {
                res |= !0_i64 << shift;
            }
            return Ok(res);
        }
    }
    Err(DomainError::Validation {
        code: "WASM_INVALID_LEB",
        message: "Malformed SLEB128 integer".to_string(),
    })
}

struct ParsedWasmModule<'a> {
    code_bodies: Vec<&'a [u8]>,
    exported_eval_idx: usize,
}

fn parse_and_verify_wasm<'a>(
    bytes: &'a [u8],
    max_allowed_pages: u32,
) -> Result<ParsedWasmModule<'a>, DomainError> {
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" || bytes[4..8] != [1, 0, 0, 0] {
        return Err(DomainError::Validation {
            code: "WASM_INVALID_HEADER",
            message: "Invalid WASM binary header (expected \\0asm v1)".to_string(),
        });
    }
    let mut pos = 8;
    let mut exports: Vec<(String, u8, u32)> = Vec::new();
    let mut code_bodies: Vec<&'a [u8]> = Vec::new();

    while pos < bytes.len() {
        let sec_id = bytes[pos];
        pos += 1;
        let sec_len = read_u32_leb(bytes, &mut pos)? as usize;
        let end = pos
            .checked_add(sec_len)
            .ok_or_else(|| DomainError::Validation {
                code: "WASM_SECTION_OVERFLOW",
                message: "WASM section length overflow".to_string(),
            })?;
        let sec = bytes.get(pos..end).ok_or_else(|| DomainError::Validation {
            code: "WASM_SECTION_TRUNCATED",
            message: "WASM section truncated".to_string(),
        })?;
        pos = end;

        match sec_id {
            2 => {
                // Import section MUST be empty — zero WASI FS/net/host capabilities permitted!
                let mut sp = 0;
                let count = read_u32_leb(sec, &mut sp)?;
                if count > 0 {
                    return Err(DomainError::Validation {
                        code: "WASM_FORBIDDEN_HOST_IMPORT",
                        message: "WASM policy modules cannot import any host or WASI functions"
                            .to_string(),
                    });
                }
            }
            5 => {
                // Memory section limits check
                let mut sp = 0;
                let count = read_u32_leb(sec, &mut sp)?;
                for _ in 0..count {
                    let flags = *sec.get(sp).ok_or_else(|| DomainError::Validation {
                        code: "WASM_MALFORMED_MEMORY",
                        message: "Truncated memory limit".to_string(),
                    })?;
                    sp += 1;
                    let init_pages = read_u32_leb(sec, &mut sp)?;
                    let max_pages = if flags & 0x01 != 0 {
                        read_u32_leb(sec, &mut sp)?
                    } else {
                        init_pages
                    };
                    if init_pages > max_allowed_pages || max_pages > max_allowed_pages {
                        return Err(DomainError::Validation {
                            code: "WASM_MEMORY_LIMIT_EXCEEDED",
                            message: format!(
                                "WASM memory pages ({init_pages}/{max_pages}) exceed cap {max_allowed_pages}"
                            ),
                        });
                    }
                }
            }
            7 => {
                let mut sp = 0;
                let count = read_u32_leb(sec, &mut sp)?;
                for _ in 0..count {
                    let nlen = read_u32_leb(sec, &mut sp)? as usize;
                    let name_bytes =
                        sec.get(sp..sp + nlen)
                            .ok_or_else(|| DomainError::Validation {
                                code: "WASM_MALFORMED_EXPORT",
                                message: "Truncated export name".to_string(),
                            })?;
                    sp += nlen;
                    let kind = *sec.get(sp).ok_or_else(|| DomainError::Validation {
                        code: "WASM_MALFORMED_EXPORT",
                        message: "Missing export kind".to_string(),
                    })?;
                    sp += 1;
                    let idx = read_u32_leb(sec, &mut sp)?;
                    exports.push((String::from_utf8_lossy(name_bytes).to_string(), kind, idx));
                }
            }
            10 => {
                let mut sp = 0;
                let count = read_u32_leb(sec, &mut sp)?;
                for _ in 0..count {
                    let body_len = read_u32_leb(sec, &mut sp)? as usize;
                    let body =
                        sec.get(sp..sp + body_len)
                            .ok_or_else(|| DomainError::Validation {
                                code: "WASM_MALFORMED_CODE",
                                message: "Truncated code body".to_string(),
                            })?;
                    sp += body_len;
                    code_bodies.push(body);
                }
            }
            _ => {}
        }
    }

    let eval_fn = exports
        .into_iter()
        .find(|(name, kind, _)| *kind == 0x00 && name == "eval_policy")
        .ok_or_else(|| DomainError::Validation {
            code: "WASM_MISSING_EVAL_EXPORT",
            message: "WASM module must export function `eval_policy`".to_string(),
        })?;

    let fn_idx = eval_fn.2 as usize;
    if fn_idx >= code_bodies.len() {
        return Err(DomainError::Validation {
            code: "WASM_INVALID_EXPORT_INDEX",
            message: "Exported eval_policy index out of code section bounds".to_string(),
        });
    }

    Ok(ParsedWasmModule {
        code_bodies,
        exported_eval_idx: fn_idx,
    })
}

/// Executes a parsed WASM MVP function body (`eval_policy(arg0: i64, arg1: i64) -> i64`)
/// with deterministic fuel accounting & 50ms wall-clock guardrail.
pub fn execute_wasm_eval(
    bytes: &[u8],
    fuel_budget: u64,
    max_allowed_pages: u32,
    arg0: i64,
    arg1: i64,
) -> Result<(i64, u64, u64), DomainError> {
    let t0 = Instant::now();
    let parsed = parse_and_verify_wasm(bytes, max_allowed_pages)?;
    let body = parsed.code_bodies[parsed.exported_eval_idx];

    let mut pc = 0_usize;
    let local_groups = read_u32_leb(body, &mut pc)?;
    let mut locals = vec![arg0, arg1];
    for _ in 0..local_groups {
        let cnt = read_u32_leb(body, &mut pc)?;
        let _val_type = *body.get(pc).ok_or_else(|| DomainError::Validation {
            code: "WASM_MALFORMED_LOCALS",
            message: "Missing local value type".to_string(),
        })?;
        pc += 1;
        locals.extend(std::iter::repeat_n(0, cnt.min(4096) as usize));
    }

    let mut stack: Vec<i64> = Vec::with_capacity(32);
    let mut loops: Vec<usize> = Vec::new();
    let mut fuel_used = 0_u64;

    while pc < body.len() {
        fuel_used += 1;
        if fuel_used > fuel_budget || t0.elapsed().as_millis() > MAX_WASM_WALL_MILLIS {
            return Err(DomainError::Conflict {
                code: "WASM_FUEL_EXHAUSTED",
                message: format!(
                    "WASM execution exceeded safety budget (fuel={fuel_used}/{fuel_budget})"
                ),
            });
        }
        let op = body[pc];
        pc += 1;
        match op {
            0x01 => {} // nop
            0x02 => {
                let _bt = body.get(pc).copied().unwrap_or(0x40);
                pc += 1;
            }
            0x03 => {
                // loop blocktype -> remember loop header pc for `br`
                let _bt = body.get(pc).copied().unwrap_or(0x40);
                pc += 1;
                loops.push(pc);
            }
            0x0b => {
                // end: if at end of code body, return top of stack
                if pc >= body.len() {
                    break;
                }
            }
            0x0c => {
                // br depth -> jump back to enclosing loop header
                let depth = read_u32_leb(body, &mut pc)? as usize;
                if let Some(&target_pc) = loops.iter().rev().nth(depth) {
                    pc = target_pc;
                }
            }
            0x0d => {
                // br_if depth
                let depth = read_u32_leb(body, &mut pc)? as usize;
                let cond = stack.pop().unwrap_or(0);
                if cond != 0 {
                    if let Some(&target_pc) = loops.iter().rev().nth(depth) {
                        pc = target_pc;
                    }
                }
            }
            0x0f => break, // return
            0x1a => {
                let _ = stack.pop(); // drop
            }
            0x20 => {
                let idx = read_u32_leb(body, &mut pc)? as usize;
                stack.push(*locals.get(idx).unwrap_or(&0));
            }
            0x21 => {
                let idx = read_u32_leb(body, &mut pc)? as usize;
                let val = stack.pop().unwrap_or(0);
                if idx < locals.len() {
                    locals[idx] = val;
                }
            }
            0x41 => stack.push(read_i64_sleb(body, &mut pc)?), // i32.const
            0x42 => stack.push(read_i64_sleb(body, &mut pc)?), // i64.const
            0x51 => {
                let b = stack.pop().unwrap_or(0);
                let a = stack.pop().unwrap_or(0);
                stack.push(i64::from(a == b));
            }
            0x53 | 0x48 => {
                // i64.lt_s / i32.lt_s
                let b = stack.pop().unwrap_or(0);
                let a = stack.pop().unwrap_or(0);
                stack.push(i64::from(a < b));
            }
            0x55 | 0x4a => {
                // i64.gt_s / i32.gt_s
                let b = stack.pop().unwrap_or(0);
                let a = stack.pop().unwrap_or(0);
                stack.push(i64::from(a > b));
            }
            0x57 | 0x4c => {
                // i64.le_s
                let b = stack.pop().unwrap_or(0);
                let a = stack.pop().unwrap_or(0);
                stack.push(i64::from(a <= b));
            }
            0x7c | 0x6a => {
                // i64.add / i32.add
                let b = stack.pop().unwrap_or(0);
                let a = stack.pop().unwrap_or(0);
                stack.push(a.wrapping_add(b));
            }
            0x7d | 0x6b => {
                // i64.sub / i32.sub
                let b = stack.pop().unwrap_or(0);
                let a = stack.pop().unwrap_or(0);
                stack.push(a.wrapping_sub(b));
            }
            0x7e | 0x6c => {
                // i64.mul / i32.mul
                let b = stack.pop().unwrap_or(0);
                let a = stack.pop().unwrap_or(0);
                stack.push(a.wrapping_mul(b));
            }
            other => {
                return Err(DomainError::Validation {
                    code: "WASM_UNSUPPORTED_OPCODE",
                    message: format!("Unsupported WASM opcode 0x{other:02x}"),
                });
            }
        }
    }

    let ret = stack.pop().unwrap_or(0);
    let micros = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    Ok((ret, fuel_used, micros))
}

pub struct PgWasmPolicyRepository;

impl PgWasmPolicyRepository {
    pub async fn register_hook(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &RegisterWasmPolicyInput,
    ) -> Result<WasmPolicyHookView, DomainError> {
        let hp = input.hook_point.trim();
        if !matches!(
            hp,
            "checkout_discount_cap" | "tax_override_guard" | "shipping_filter" | "b2b_credit_guard"
        ) {
            return Err(DomainError::Validation {
                code: "INVALID_WASM_HOOK_POINT",
                message: format!("Unsupported hook_point '{hp}'"),
            });
        }
        let fuel = input.fuel_budget.unwrap_or(50_000).clamp(1_000, 1_000_000);
        let max_pages = input
            .max_memory_pages
            .unwrap_or(16)
            .clamp(1, i32::try_from(MAX_WASM_MEMORY_PAGES).unwrap_or(256));

        let actual_sha = hex::encode(Sha256::digest(&input.wasm_bytecode));
        if !actual_sha.eq_ignore_ascii_case(input.wasm_sha256.trim()) {
            return Err(DomainError::Validation {
                code: "WASM_SHA256_MISMATCH",
                message: format!(
                    "Expected SHA-256 '{}', computed '{actual_sha}'",
                    input.wasm_sha256
                ),
            });
        }
        parse_and_verify_wasm(&input.wasm_bytecode, u32::try_from(max_pages).unwrap_or(16))?;

        let store_uuid = scope.store_id().as_uuid();
        let name = input.name.trim().to_ascii_lowercase();
        let mut tx = pool.begin().await?;
        let (hook_id, ver, updated_at): (Uuid, i32, DateTime<Utc>) = sqlx::query_as(
            r#"
            INSERT INTO wasm_policy_hooks (
                id, store_id, hook_point, name, wasm_sha256, wasm_bytecode,
                fuel_budget, max_memory_pages, enabled, version, created_by, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, 1, $9, now())
            ON CONFLICT (store_id, hook_point, name) DO UPDATE SET
                wasm_sha256 = EXCLUDED.wasm_sha256,
                wasm_bytecode = EXCLUDED.wasm_bytecode,
                fuel_budget = EXCLUDED.fuel_budget,
                max_memory_pages = EXCLUDED.max_memory_pages,
                enabled = true,
                version = wasm_policy_hooks.version + 1,
                updated_at = now()
            RETURNING id, version, updated_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(hp)
        .bind(&name)
        .bind(&actual_sha)
        .bind(&input.wasm_bytecode)
        .bind(fuel)
        .bind(max_pages)
        .bind(actor_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "wasm.policy_hook.registered".to_string(),
                target_type: "wasm_policy_hook".to_string(),
                target_id: hook_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "hook_point": hp,
                    "name": name,
                    "wasm_sha256": actual_sha,
                    "version": ver,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(WasmPolicyHookView {
            id: hook_id,
            store_id: scope.store_id(),
            hook_point: hp.to_string(),
            name,
            wasm_sha256: actual_sha,
            fuel_budget: fuel,
            max_memory_pages: max_pages,
            enabled: true,
            version: ver,
            updated_at,
        })
    }

    pub async fn execute_hook(
        pool: &PgPool,
        scope: StoreScopeGuard,
        hook_id: Uuid,
        arg0: i64,
        arg1: i64,
    ) -> Result<WasmPolicyExecutionView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type Row = (String, String, Vec<u8>, i64, i32, bool);
        let row: Option<Row> = sqlx::query_as(
            "SELECT hook_point, wasm_sha256, wasm_bytecode, fuel_budget, max_memory_pages, enabled FROM wasm_policy_hooks WHERE store_id = $1 AND id = $2",
        )
        .bind(store_uuid)
        .bind(hook_id)
        .fetch_optional(pool)
        .await?;

        let (hook_point, expected_sha, bytecode, fuel_budget, max_pages, enabled) = row
            .ok_or_else(|| DomainError::NotFound {
                code: "WASM_HOOK_NOT_FOUND",
                message: format!("WASM policy hook {hook_id} not found"),
            })?;
        if !enabled {
            return Err(DomainError::Conflict {
                code: "WASM_HOOK_DISABLED",
                message: "WASM policy hook is disabled".to_string(),
            });
        }
        let actual_sha = hex::encode(Sha256::digest(&bytecode));
        if actual_sha != expected_sha {
            return Err(DomainError::Conflict {
                code: "WASM_INTEGRITY_FAILED",
                message: "Stored WASM digest verification failed".to_string(),
            });
        }

        let exec_id = Uuid::new_v4();
        let vm_res = execute_wasm_eval(
            &bytecode,
            u64::try_from(fuel_budget).unwrap_or(50_000),
            u32::try_from(max_pages).unwrap_or(16),
            arg0,
            arg1,
        );

        let (outcome, decision_code, ret_val, fuel_consumed, micros) = match vm_res {
            Ok((val, f, us)) => {
                let oc = if val > 0 { "allow" } else { "deny" };
                let dc = if val > 0 {
                    "POLICY_ALLOW"
                } else {
                    "POLICY_DENY"
                };
                (oc.to_string(), dc.to_string(), val, f, us)
            }
            Err(DomainError::Conflict { code, .. }) if code == "WASM_FUEL_EXHAUSTED" => (
                "fuel_exhausted".to_string(),
                code.to_string(),
                0,
                u64::try_from(fuel_budget).unwrap_or(0),
                50_000,
            ),
            Err(e) => return Err(e),
        };

        sqlx::query(
            r#"
            INSERT INTO wasm_policy_executions (
                id, store_id, hook_id, hook_point, fuel_consumed, duration_micros, outcome, decision_code
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(exec_id)
        .bind(store_uuid)
        .bind(hook_id)
        .bind(&hook_point)
        .bind(i64::try_from(fuel_consumed).unwrap_or(i64::MAX))
        .bind(i32::try_from(micros).unwrap_or(i32::MAX))
        .bind(&outcome)
        .bind(&decision_code)
        .execute(pool)
        .await?;

        Ok(WasmPolicyExecutionView {
            execution_id: exec_id,
            hook_id,
            hook_point,
            outcome,
            decision_code,
            return_value: ret_val,
            fuel_consumed,
            duration_micros: micros,
        })
    }
}
