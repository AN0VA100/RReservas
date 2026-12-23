-- SPEC §7: locales, integrantes, clientes y break-glass.

CREATE TABLE tenants (
    id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('hair_salon','beauty_salon','tattoo_studio')),
    description TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT '',
    commune TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    location GEOGRAPHY(Point,4326) NULL,
    timezone TEXT NOT NULL DEFAULT 'America/Santiago',
    default_hold_minutes INT NOT NULL DEFAULT 15 CHECK (default_hold_minutes BETWEEN 10 AND 15),
    default_buffer_before_min INT NOT NULL DEFAULT 0 CHECK (default_buffer_before_min >= 0),
    default_buffer_after_min INT NOT NULL DEFAULT 0 CHECK (default_buffer_after_min >= 0),
    approval_payment_ttl_hours INT NOT NULL DEFAULT 24 CHECK (approval_payment_ttl_hours BETWEEN 1 AND 168),
    dpa_version_accepted TEXT NULL,
    dpa_accepted_at TIMESTAMPTZ NULL,
    dpa_accepted_by_account_id UUID NULL REFERENCES accounts(id),
    onboarding_status TEXT NOT NULL DEFAULT 'draft' CHECK (onboarding_status IN ('draft','published')),
    is_published BOOL NOT NULL DEFAULT FALSE,
    subscription_status TEXT NOT NULL DEFAULT 'trial' CHECK (subscription_status IN ('trial','active','past_due','cancelled')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','closed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE tenant_members (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    account_id UUID NOT NULL REFERENCES accounts(id),
    role TEXT NOT NULL CHECK (role IN ('owner','admin','staff')),
    can_approve BOOL NOT NULL DEFAULT FALSE,
    auth_version INT NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN ('active','invited','disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, account_id)
);

CREATE TABLE tenant_integrations (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    provider TEXT NOT NULL CHECK (provider IN ('mock','mercadopago','webpay','google_calendar','whatsapp','email')),
    status TEXT NOT NULL CHECK (status IN ('unconfigured','verified','error','disabled')),
    key_id UUID NOT NULL REFERENCES encryption_keys(id),
    credentials_enc BYTEA NOT NULL,
    webhook_secret_enc BYTEA NULL,
    external_account_id TEXT NULL,
    last_verified_at TIMESTAMPTZ NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, provider),
    UNIQUE (tenant_id, id)
);

CREATE TABLE customers (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL UNIQUE REFERENCES accounts(id),
    key_id UUID NOT NULL REFERENCES encryption_keys(id),
    full_name_enc BYTEA NULL,
    email_enc BYTEA NULL,
    phone_e164_enc BYTEA NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE tenant_customers (
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    customer_id UUID NOT NULL REFERENCES customers(id),
    key_id UUID NOT NULL REFERENCES encryption_keys(id),
    internal_notes_enc BYTEA NULL,
    no_show_count INT NOT NULL DEFAULT 0,
    completed_count INT NOT NULL DEFAULT 0,
    is_blocked BOOL NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, customer_id)
);

CREATE TABLE break_glass_grants (
    id UUID PRIMARY KEY,
    platform_admin_account_id UUID NOT NULL REFERENCES platform_admins(account_id),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    ticket_ref TEXT NOT NULL,
    reason TEXT NOT NULL,
    approved_by_owner_id UUID NULL REFERENCES accounts(id),
    legal_order_ref TEXT NULL,
    scopes TEXT[] NOT NULL,
    starts_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (approved_by_owner_id IS NOT NULL OR legal_order_ref IS NOT NULL),
    CHECK (expires_at > starts_at),
    CHECK (NOT ('integrations:write' = ANY(scopes))),
    UNIQUE (tenant_id, id)
);

CREATE INDEX idx_tenants_location ON tenants USING gist (location);
CREATE INDEX idx_tenants_name_trgm ON tenants USING gin (name gin_trgm_ops);
CREATE INDEX idx_tenants_directory ON tenants (category, commune) WHERE is_published AND status = 'active';
CREATE INDEX idx_members_account ON tenant_members (account_id);
CREATE INDEX idx_tenant_customers_customer ON tenant_customers (customer_id);
CREATE INDEX idx_break_glass_tenant ON break_glass_grants (tenant_id, expires_at);
