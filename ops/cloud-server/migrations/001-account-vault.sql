-- Account Vault PostgreSQL schema (PostgreSQL 16+, zero contrib extensions required)
-- Idempotent migration executed by runMigrations() or test harness.

CREATE SCHEMA IF NOT EXISTS vault;
REVOKE ALL ON SCHEMA vault FROM PUBLIC;

CREATE TABLE IF NOT EXISTS vault.accounts (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL,
    acct_id TEXT NOT NULL UNIQUE,
    stage TEXT NOT NULL DEFAULT 'created',
    last_event TEXT,
    gmail_ok BOOLEAN,
    primary_device_id TEXT,
    exit_sn TEXT,
    exit_ip TEXT,
    exit_org TEXT,
    exit_city TEXT,
    exit_country TEXT,
    exit_carrier TEXT,
    tunnel_lost_since TIMESTAMPTZ,
    recovery_phone_enc BYTEA,
    recovery_phone_iv BYTEA CHECK (recovery_phone_iv IS NULL OR octet_length(recovery_phone_iv) = 12),
    recovery_phone_auth_tag BYTEA CHECK (recovery_phone_auth_tag IS NULL OR octet_length(recovery_phone_auth_tag) = 16),
    recovery_phone_wrapped_dek BYTEA,
    recovery_phone_kek_version INTEGER,
    recovery_phone_mask TEXT,
    recovery_email TEXT,
    eligibility TEXT,
    validation_required BOOLEAN NOT NULL DEFAULT FALSE,
    project_id TEXT,
    models_count INTEGER,
    risk TEXT,
    risk_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
    cooldown_until TIMESTAMPTZ,
    last_checked_at TIMESTAMPTZ,
    row_version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS vault_accounts_email_lower_uq
    ON vault.accounts (lower(email));
CREATE INDEX IF NOT EXISTS vault_accounts_stage_gmail_idx
    ON vault.accounts (stage, gmail_ok);
CREATE INDEX IF NOT EXISTS vault_accounts_exit_sn_idx
    ON vault.accounts (exit_sn);
CREATE INDEX IF NOT EXISTS vault_accounts_cooldown_idx
    ON vault.accounts (cooldown_until) WHERE cooldown_until IS NOT NULL;

CREATE TABLE IF NOT EXISTS vault.account_credentials (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES vault.accounts(id) ON DELETE RESTRICT,
    cred_type TEXT NOT NULL CHECK (cred_type IN ('password', 'totp_secret', 'otpauth_uri')),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    is_current BOOLEAN NOT NULL DEFAULT TRUE,
    ciphertext BYTEA NOT NULL,
    iv BYTEA NOT NULL CHECK (octet_length(iv) = 12),
    auth_tag BYTEA NOT NULL CHECK (octet_length(auth_tag) = 16),
    wrapped_dek BYTEA NOT NULL,
    kek_version INTEGER NOT NULL,
    fingerprint_sha256 CHAR(64) NOT NULL,
    source_via TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, cred_type, version)
);

CREATE UNIQUE INDEX IF NOT EXISTS vault_account_credentials_current_uq
    ON vault.account_credentials (account_id, cred_type)
    WHERE is_current;

CREATE TABLE IF NOT EXISTS vault.account_oauth_tokens (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES vault.accounts(id) ON DELETE RESTRICT,
    provider TEXT NOT NULL DEFAULT 'antigravity',
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    is_current BOOLEAN NOT NULL DEFAULT TRUE,
    payload_enc BYTEA NOT NULL,
    iv BYTEA NOT NULL CHECK (octet_length(iv) = 12),
    auth_tag BYTEA NOT NULL CHECK (octet_length(auth_tag) = 16),
    wrapped_dek BYTEA NOT NULL,
    kek_version INTEGER NOT NULL,
    fingerprint_sha256 CHAR(64),
    scope TEXT,
    tier_id TEXT,
    project_id TEXT,
    eligibility TEXT,
    validation_required BOOLEAN NOT NULL DEFAULT FALSE,
    models_count INTEGER,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, provider, version)
);

CREATE UNIQUE INDEX IF NOT EXISTS vault_account_oauth_tokens_current_uq
    ON vault.account_oauth_tokens (account_id, provider)
    WHERE is_current;

CREATE TABLE IF NOT EXISTS vault.devices (
    device_id TEXT PRIMARY KEY CHECK (device_id ~ '^[a-zA-Z0-9._-]{3,128}$'),
    account_id UUID REFERENCES vault.accounts(id) ON DELETE RESTRICT,
    storage_mode TEXT NOT NULL DEFAULT 'snapshot' CHECK (storage_mode IN ('snapshot', 'persistent_bundle')),
    device_model TEXT,
    os TEXT,
    resolved_locale TEXT,
    resolved_timezone TEXT,
    exit_sn_origin TEXT,
    camoufox_version TEXT,
    profile_spec_enc BYTEA NOT NULL,
    iv BYTEA NOT NULL CHECK (octet_length(iv) = 12),
    auth_tag BYTEA NOT NULL CHECK (octet_length(auth_tag) = 16),
    wrapped_dek BYTEA NOT NULL,
    kek_version INTEGER NOT NULL,
    spec_sha256 CHAR(64) NOT NULL,
    spec_version INTEGER NOT NULL DEFAULT 1,
    latest_snapshot_id UUID,
    good_snapshot_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS vault_devices_account_idx
    ON vault.devices (account_id);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'vault_accounts_primary_device_fk'
    ) THEN
        ALTER TABLE vault.accounts
            ADD CONSTRAINT vault_accounts_primary_device_fk
            FOREIGN KEY (primary_device_id)
            REFERENCES vault.devices(device_id)
            ON DELETE SET NULL
            DEFERRABLE INITIALLY DEFERRED;
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS vault.device_snapshots (
    id UUID PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES vault.devices(device_id) ON DELETE RESTRICT,
    revision BIGINT NOT NULL CHECK (revision > 0),
    snapshot_kind TEXT NOT NULL CHECK (snapshot_kind IN ('storage_state', 'good_storage_state', 'native_bundle')),
    blob_key TEXT NOT NULL,
    content_sha256 CHAR(64) NOT NULL,
    raw_bytes BIGINT NOT NULL,
    cipher_bytes BIGINT NOT NULL,
    wrapped_dek BYTEA NOT NULL,
    iv BYTEA NOT NULL CHECK (octet_length(iv) = 12),
    auth_tag BYTEA NOT NULL CHECK (octet_length(auth_tag) = 16),
    kek_version INTEGER NOT NULL,
    total_cookie_count INTEGER NOT NULL DEFAULT 0,
    login_cookie_count INTEGER NOT NULL DEFAULT 0,
    uploaded_by_machine_id TEXT NOT NULL,
    lease_fencing_token BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, revision)
);

CREATE INDEX IF NOT EXISTS vault_device_snapshots_device_rev_idx
    ON vault.device_snapshots (device_id, revision DESC);

CREATE TABLE IF NOT EXISTS vault.account_events (
    id BIGSERIAL PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES vault.accounts(id) ON DELETE RESTRICT,
    client_event_id TEXT UNIQUE,
    event_type TEXT NOT NULL,
    stage TEXT,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    machine_id TEXT,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS vault_account_events_account_time_idx
    ON vault.account_events (account_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS vault.phone_usage_events (
    id BIGSERIAL PRIMARY KEY,
    client_event_id TEXT UNIQUE,
    phone_e164 TEXT NOT NULL,
    account_id UUID REFERENCES vault.accounts(id) ON DELETE RESTRICT,
    kind TEXT NOT NULL,
    device_id TEXT,
    carrier TEXT,
    ok BOOLEAN NOT NULL DEFAULT TRUE,
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS vault_phone_usage_phone_kind_ok_idx
    ON vault.phone_usage_events (phone_e164, kind, ok);

CREATE TABLE IF NOT EXISTS vault.account_leases (
    account_id UUID PRIMARY KEY REFERENCES vault.accounts(id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL,
    lease_token_hash CHAR(64),
    fencing_token BIGINT NOT NULL DEFAULT 1,
    holder_machine_id TEXT NOT NULL,
    holder_hostname TEXT,
    holder_pid INTEGER,
    holder_actor TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'released', 'expired', 'force_released')),
    acquired_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    released_at TIMESTAMPTZ,
    unclean_exit_flag BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS vault.machine_tokens (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    machine_id TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash CHAR(64) NOT NULL UNIQUE,
    scopes TEXT[] NOT NULL,
    owner_user_id TEXT,
    allowed_cidrs TEXT[],
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    last_used_ip TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS vault.audit_logs (
    id BIGSERIAL PRIMARY KEY,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_type TEXT NOT NULL DEFAULT 'system',
    token_id UUID,
    machine_id TEXT,
    account_id UUID,
    device_id TEXT,
    ip TEXT,
    ok BOOLEAN NOT NULL DEFAULT TRUE,
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS vault_audit_logs_created_idx
    ON vault.audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS vault_audit_logs_action_idx
    ON vault.audit_logs (action, created_at DESC);
CREATE INDEX IF NOT EXISTS vault_audit_logs_account_idx
    ON vault.audit_logs (account_id, created_at DESC);

REVOKE ALL ON TABLE
    vault.accounts,
    vault.account_credentials,
    vault.account_oauth_tokens,
    vault.devices,
    vault.device_snapshots,
    vault.account_events,
    vault.phone_usage_events,
    vault.account_leases,
    vault.machine_tokens,
    vault.audit_logs
FROM PUBLIC;
