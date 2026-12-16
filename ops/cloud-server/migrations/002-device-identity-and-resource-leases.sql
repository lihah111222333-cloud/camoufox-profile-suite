-- Account Vault migration 002: Device immutable identity + cross-host resource leases
-- Idempotent migration (PostgreSQL 16+, zero contrib extensions required).

ALTER TABLE vault.devices
    ADD COLUMN IF NOT EXISTS identity_sha256 CHAR(64);

ALTER TABLE vault.devices
    ADD COLUMN IF NOT EXISTS spec_schema_version INTEGER NOT NULL DEFAULT 1;

CREATE INDEX IF NOT EXISTS vault_devices_identity_sha256_idx
    ON vault.devices (identity_sha256)
    WHERE identity_sha256 IS NOT NULL;

CREATE TABLE IF NOT EXISTS vault.resource_leases (
    resource_key TEXT PRIMARY KEY,
    lease_token_hash CHAR(64) NOT NULL,
    fencing_token BIGINT NOT NULL DEFAULT 1,
    holder_machine_id TEXT NOT NULL,
    holder_hostname TEXT,
    holder_pid INTEGER,
    holder_actor TEXT NOT NULL DEFAULT 'system',
    meta_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    acquired_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS vault_resource_leases_expires_idx
    ON vault.resource_leases (expires_at);

REVOKE ALL ON TABLE vault.resource_leases FROM PUBLIC;
