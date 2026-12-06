BEGIN;
DROP TABLE IF EXISTS siem_sink_configs;
DROP TABLE IF EXISTS einvoice_submissions;
DROP TABLE IF EXISTS scim_directory_users;
DROP TABLE IF EXISTS enterprise_sso_providers;
DELETE FROM schema_version WHERE version = 28;
COMMIT;
