-- Account Vault migration 003: Subaccount workspace grants + cloud stream sessions
-- Idempotent migration (PostgreSQL 16+, zero contrib extensions required).

CREATE TABLE IF NOT EXISTS vault.account_grants (
    id UUID PRIMARY KEY,
    user_id TEXT NOT NULL,
    username_snapshot TEXT NOT NULL DEFAULT '',
    account_id UUID NOT NULL REFERENCES vault.accounts(id) ON DELETE RESTRICT,
    perms TEXT[] NOT NULL DEFAULT ARRAY['view', 'launch_cloud']::TEXT[],
    execution_mode TEXT NOT NULL DEFAULT 'cloud_stream' CHECK (execution_mode IN ('cloud_stream')),
    max_session_minutes INTEGER NOT NULL DEFAULT 240 CHECK (max_session_minutes BETWEEN 5 AND 1440),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoked_by TEXT,
    granted_by TEXT NOT NULL,
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS vault_account_grants_active_uq
    ON vault.account_grants (user_id, account_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS vault_account_grants_user_idx
    ON vault.account_grants (user_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS vault_account_grants_account_idx
    ON vault.account_grants (account_id)
    WHERE revoked_at IS NULL;

REVOKE ALL ON TABLE vault.account_grants FROM PUBLIC;

CREATE TABLE IF NOT EXISTS vault.cloud_stream_sessions (
    session_id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES vault.accounts(id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL REFERENCES vault.devices(device_id) ON DELETE RESTRICT,
    user_id TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    display_num INTEGER NOT NULL,
    lease_fencing_token BIGINT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('starting', 'running', 'stopping', 'stopped', 'failed')),
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    stopped_at TIMESTAMPTZ,
    stop_reason TEXT,
    snapshot_revision_in BIGINT,
    snapshot_revision_out BIGINT
);

CREATE INDEX IF NOT EXISTS vault_cloud_stream_active_idx
    ON vault.cloud_stream_sessions (account_id)
    WHERE status IN ('starting', 'running', 'stopping');

CREATE INDEX IF NOT EXISTS vault_cloud_stream_user_idx
    ON vault.cloud_stream_sessions (user_id)
    WHERE status IN ('starting', 'running', 'stopping');

REVOKE ALL ON TABLE vault.cloud_stream_sessions FROM PUBLIC;
