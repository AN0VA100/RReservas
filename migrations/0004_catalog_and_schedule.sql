-- SPEC §7: catálogo, horarios, bloqueos y calendario externo.

CREATE TABLE resources (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    resource_type TEXT NOT NULL CHECK (resource_type IN ('space','chair','box','station','professional')),
    public_name TEXT NOT NULL,
    public_avatar_url TEXT NULL,
    allocation_mode TEXT NOT NULL CHECK (allocation_mode IN ('exclusive','pooled')),
    max_capacity INT NOT NULL DEFAULT 1,
    assigned_member_id UUID NULL,
    is_active BOOL NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, assigned_member_id) REFERENCES tenant_members(tenant_id, id),
    CHECK ((allocation_mode = 'exclusive' AND max_capacity = 1) OR (allocation_mode = 'pooled' AND max_capacity >= 2))
);

-- buffer_*_min NULL = usa el valor por defecto del local (tenants.default_buffer_*).
CREATE TABLE services (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    duration_mode TEXT NOT NULL CHECK (duration_mode IN ('fixed','range')),
    min_duration_min INT NOT NULL CHECK (min_duration_min > 0),
    max_duration_min INT NOT NULL,
    step_min INT NOT NULL DEFAULT 15 CHECK (step_min > 0),
    buffer_before_min INT NULL CHECK (buffer_before_min >= 0),
    buffer_after_min INT NULL CHECK (buffer_after_min >= 0),
    price_clp BIGINT NOT NULL CHECK (price_clp >= 0),
    deposit_type TEXT NOT NULL CHECK (deposit_type IN ('fixed_clp','percentage')),
    deposit_value BIGINT NOT NULL,
    allow_full_payment BOOL NOT NULL DEFAULT TRUE,
    requires_approval BOOL NOT NULL DEFAULT FALSE,
    requires_age_consent BOOL NOT NULL DEFAULT FALSE,
    allows_reference_images BOOL NOT NULL DEFAULT FALSE,
    max_reference_images INT NOT NULL DEFAULT 0 CHECK (max_reference_images BETWEEN 0 AND 5),
    may_collect_sensitive_data BOOL NOT NULL DEFAULT FALSE,
    is_active BOOL NOT NULL DEFAULT TRUE,
    UNIQUE (tenant_id, id),
    CHECK ((duration_mode = 'fixed' AND min_duration_min = max_duration_min) OR (duration_mode = 'range' AND min_duration_min <= max_duration_min)),
    CHECK ((deposit_type = 'percentage' AND deposit_value BETWEEN 1 AND 100) OR (deposit_type = 'fixed_clp' AND deposit_value >= 0 AND deposit_value <= price_clp))
);

CREATE TABLE service_addons (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    service_id UUID NOT NULL,
    name TEXT NOT NULL,
    duration_delta_min INT NOT NULL DEFAULT 0 CHECK (duration_delta_min >= 0),
    price_delta_clp BIGINT NOT NULL DEFAULT 0 CHECK (price_delta_clp >= 0),
    is_active BOOL NOT NULL DEFAULT TRUE,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, service_id) REFERENCES services(tenant_id, id)
);

CREATE TABLE service_resource_requirements (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    service_id UUID NOT NULL,
    resource_id UUID NULL,
    resource_type TEXT NOT NULL CHECK (resource_type IN ('space','chair','box','station','professional')),
    quantity INT NOT NULL DEFAULT 1 CHECK (quantity > 0),
    FOREIGN KEY (tenant_id, service_id) REFERENCES services(tenant_id, id),
    FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id),
    UNIQUE (tenant_id, id)
);

CREATE TABLE availability_rules (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    resource_id UUID NULL,
    rule_type TEXT NOT NULL CHECK (rule_type IN ('slot_template','open_window')),
    day_of_week SMALLINT NOT NULL CHECK (day_of_week BETWEEN 0 AND 6),
    local_start TIME NOT NULL,
    local_end TIME NOT NULL,
    valid_from DATE NULL,
    valid_until DATE NULL,
    is_active BOOL NOT NULL DEFAULT TRUE,
    FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id),
    CHECK (local_end > local_start),
    UNIQUE (tenant_id, id)
);

CREATE TABLE blackouts (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    resource_id UUID NULL,
    blocked_range TSTZRANGE NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_by_member_id UUID NULL,
    FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by_member_id) REFERENCES tenant_members(tenant_id, id),
    UNIQUE (tenant_id, id)
);

CREATE TABLE calendar_sync_states (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    resource_id UUID NULL,
    provider TEXT NOT NULL CHECK (provider IN ('google_calendar')),
    external_calendar_id TEXT NOT NULL,
    sync_token TEXT NULL,
    watch_channel_id TEXT NULL UNIQUE,
    watch_resource_id TEXT NULL,
    watch_token_hash BYTEA NULL,
    watch_expires_at TIMESTAMPTZ NULL,
    last_synced_at TIMESTAMPTZ NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, provider, external_calendar_id),
    FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id)
);

CREATE TABLE external_busy_blocks (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    sync_state_id UUID NOT NULL,
    resource_id UUID NULL,
    external_event_id TEXT NOT NULL,
    busy_range TSTZRANGE NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, sync_state_id, external_event_id),
    FOREIGN KEY (tenant_id, sync_state_id) REFERENCES calendar_sync_states(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id),
    UNIQUE (tenant_id, id)
);

CREATE TABLE tenant_next_availability (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    local_date DATE NOT NULL,
    has_available_slot BOOL NOT NULL,
    earliest_slot_at TIMESTAMPTZ NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, local_date)
);

CREATE INDEX idx_resources_member ON resources (tenant_id, assigned_member_id);
CREATE INDEX idx_services_tenant ON services (tenant_id) WHERE is_active;
CREATE INDEX idx_services_name_trgm ON services USING gin (name gin_trgm_ops);
CREATE INDEX idx_addons_service ON service_addons (tenant_id, service_id);
CREATE INDEX idx_addons_name_trgm ON service_addons USING gin (name gin_trgm_ops);
CREATE INDEX idx_requirements_service ON service_resource_requirements (tenant_id, service_id);
CREATE INDEX idx_availability_day ON availability_rules (tenant_id, day_of_week) WHERE is_active;
CREATE INDEX idx_blackouts_range ON blackouts USING gist (tenant_id, blocked_range);
CREATE INDEX idx_busy_range ON external_busy_blocks USING gist (tenant_id, busy_range);
CREATE INDEX idx_next_availability ON tenant_next_availability (local_date, has_available_slot, tenant_id);
