-- Account Vault migration 004: Per-grant full credential reveal perm + encrypted proxy overrides
-- Idempotent migration (PostgreSQL 16+, zero contrib extensions required).

ALTER TABLE vault.account_grants
    ALTER COLUMN perms SET DEFAULT ARRAY['view', 'launch_cloud', 'reveal_credentials']::TEXT[];

UPDATE vault.account_grants
SET perms = array_append(perms, 'reveal_credentials')
WHERE revoked_at IS NULL
  AND NOT ('reveal_credentials' = ANY(perms));

ALTER TABLE vault.account_grants
    ADD COLUMN IF NOT EXISTS allow_proxy_geo_mismatch BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS proxy_override_enc BYTEA,
    ADD COLUMN IF NOT EXISTS proxy_override_meta_json JSONB,
    ADD COLUMN IF NOT EXISTS proxy_override_kek_version INTEGER,
    ADD COLUMN IF NOT EXISTS proxy_override_updated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS proxy_override_updated_by TEXT;
