BEGIN;
DROP TABLE IF EXISTS wasm_policy_executions;
DROP TABLE IF EXISTS wasm_policy_hooks;
DELETE FROM schema_version WHERE version = 26;
COMMIT;
