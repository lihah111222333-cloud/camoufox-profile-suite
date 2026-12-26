-- Account Vault migration 006: Generic multi-platform account payload for non-Google workloads
-- Idempotent migration (PostgreSQL 16+, zero contrib extensions required).

ALTER TABLE vault.accounts
    ADD COLUMN IF NOT EXISTS platform_type TEXT NOT NULL DEFAULT 'google',
    ADD COLUMN IF NOT EXISTS payload_jsonb JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS vault_accounts_tenant_platform_idx
    ON vault.accounts (tenant_id, platform_type);
