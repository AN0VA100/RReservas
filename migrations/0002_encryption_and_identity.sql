-- SPEC §7: cifrado e identidad (tablas globales, sin RLS).

CREATE TABLE encryption_keys (
    id UUID PRIMARY KEY,
    scope_type TEXT CHECK (scope_type IN ('tenant_integration','platform_account','tenant_subject','guest_booking')),
    scope_id UUID NOT NULL,
    kek_version INT NOT NULL,
    wrapped_dek BYTEA NULL,
    algorithm TEXT NOT NULL CHECK (algorithm IN ('aes-256-gcm','xchacha20-poly1305')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    shredded_at TIMESTAMPTZ NULL,
    CHECK ((shredded_at IS NULL AND wrapped_dek IS NOT NULL) OR (shredded_at IS NOT NULL AND wrapped_dek IS NULL))
);

CREATE TABLE accounts (
    id UUID PRIMARY KEY,
    key_id UUID NOT NULL REFERENCES encryption_keys(id),
    email_enc BYTEA NULL,
    email_bidx BYTEA NULL UNIQUE,
    phone_e164_enc BYTEA NULL,
    phone_bidx BYTEA NULL UNIQUE,
    email_verified_at TIMESTAMPTZ NULL,
    phone_verified_at TIMESTAMPTZ NULL,
    auth_version INT NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN ('active','suspended','deleted')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (status = 'deleted' OR email_bidx IS NOT NULL OR phone_bidx IS NOT NULL)
);

CREATE TABLE password_credentials (
    account_id UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE passkey_credentials (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL UNIQUE,
    public_key BYTEA NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    transports TEXT[] NOT NULL DEFAULT '{}',
    device_label TEXT NOT NULL,
    last_used_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE mfa_factors (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    factor_type TEXT NOT NULL CHECK (factor_type IN ('totp','recovery_code_set')),
    key_id UUID NOT NULL REFERENCES encryption_keys(id),
    secret_enc BYTEA NULL,
    recovery_hashes BYTEA[] NULL,
    verified_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, factor_type)
);

CREATE TABLE auth_sessions (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    family_id UUID NOT NULL,
    refresh_token_hash BYTEA NOT NULL UNIQUE,
    audience TEXT NOT NULL CHECK (audience IN ('customer','staff','platform_admin')),
    active_tenant_id UUID NULL,
    device_label TEXT NULL,
    ip_prefix TEXT NULL,
    user_agent_hash BYTEA NULL,
    amr TEXT[] NOT NULL,
    auth_time TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    rotated_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE platform_admins (
    account_id UUID PRIMARY KEY REFERENCES accounts(id),
    status TEXT NOT NULL CHECK (status IN ('active','suspended')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_encryption_keys_scope ON encryption_keys (scope_type, scope_id);
CREATE INDEX idx_passkey_account ON passkey_credentials (account_id);
CREATE INDEX idx_sessions_family ON auth_sessions (family_id);
CREATE INDEX idx_sessions_account ON auth_sessions (account_id, revoked_at);
