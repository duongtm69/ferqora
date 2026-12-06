-- =============================================================================
-- FERQORA Schema Migration 0022 Down (DEV / CI ROLLBACK ONLY)
-- =============================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        REVOKE ALL ON TABLE
            bulk_import_export_jobs,
            customer_store_credit_ledgers,
            gift_card_transactions,
            gift_cards
        FROM ferqora_runtime_role;
    END IF;
END
$$;

DROP TRIGGER IF EXISTS trg_customer_store_credit_ledgers_append_only ON customer_store_credit_ledgers;
DROP TRIGGER IF EXISTS trg_gift_card_transactions_append_only ON gift_card_transactions;
DROP FUNCTION IF EXISTS forbid_wave2_ledger_mutation();

DROP TABLE IF EXISTS bulk_import_export_jobs;
DROP TABLE IF EXISTS customer_store_credit_ledgers;
DROP TABLE IF EXISTS gift_card_transactions;
DROP TABLE IF EXISTS gift_cards;

DELETE FROM schema_version WHERE version = 22;

COMMIT;
