-- Dev/test down-migration only. NEVER run destructive down migrations on production databases;
-- use forward-fix migrations instead (see docs/18-self-hosted-operations-and-runbooks.md).
DROP TABLE IF EXISTS example_records;
