-- Account Vault migration 005: Execution policy enforcement + multi-tenant / product scoping
-- Idempotent migration (PostgreSQL 16+, zero contrib extensions required).

ALTER TABLE vault.account_grants
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default',
    ADD COLUMN IF NOT EXISTS product_id TEXT NOT NULL DEFAULT 'platform-studio';

-- Add execution_policy once and backfill pre-existing active Studio/operator grants to 'hybrid'
-- so existing grants are never disrupted on upgrade, while all newly inserted grants default to 'cloud_only'.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = 'vault'
          AND table_name = 'account_grants'
          AND column_name = 'execution_policy'
    ) THEN
        ALTER TABLE vault.account_grants
            ADD COLUMN execution_policy TEXT NOT NULL DEFAULT 'cloud_only'
            CONSTRAINT vault_account_grants_execution_policy_chk
            CHECK (execution_policy IN ('cloud_only', 'local_sync', 'hybrid'));

        UPDATE vault.account_grants
        SET execution_policy = 'hybrid'
        WHERE revoked_at IS NULL;
    END IF;
END $$;

ALTER TABLE vault.account_grants
    ALTER COLUMN execution_policy SET DEFAULT 'cloud_only';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'vault_account_grants_execution_policy_chk'
          AND conrelid = to_regclass('vault.account_grants')
    ) THEN
        ALTER TABLE vault.account_grants
            ADD CONSTRAINT vault_account_grants_execution_policy_chk
            CHECK (execution_policy IN ('cloud_only', 'local_sync', 'hybrid'));
    END IF;
END $$;

-- Restore least-privilege default perms for newly created grants (no auto reveal_credentials).
-- Existing active grants keep their current perms untouched.
ALTER TABLE vault.account_grants
    ALTER COLUMN perms SET DEFAULT ARRAY['view', 'launch_cloud']::TEXT[];

CREATE INDEX IF NOT EXISTS vault_account_grants_tenant_product_idx
    ON vault.account_grants (tenant_id, product_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS vault_account_grants_execution_policy_idx
    ON vault.account_grants (execution_policy)
    WHERE revoked_at IS NULL;

ALTER TABLE vault.accounts
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default',
    ADD COLUMN IF NOT EXISTS product_id TEXT NOT NULL DEFAULT 'platform-studio';

CREATE INDEX IF NOT EXISTS vault_accounts_tenant_product_idx
    ON vault.accounts (tenant_id, product_id);

ALTER TABLE vault.cloud_stream_sessions
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default',
    ADD COLUMN IF NOT EXISTS product_id TEXT NOT NULL DEFAULT 'platform-studio';

CREATE INDEX IF NOT EXISTS vault_cloud_stream_tenant_product_idx
    ON vault.cloud_stream_sessions (tenant_id, product_id)
    WHERE status IN ('starting', 'running', 'stopping');
