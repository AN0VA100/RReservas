-- SPEC §7: privacidad, auditoría, mensajería y outbox.

CREATE TABLE privacy_consents (
    id UUID PRIMARY KEY,
    tenant_id UUID NULL REFERENCES tenants(id),
    account_id UUID NULL REFERENCES accounts(id),
    booking_id UUID NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('booking_contract','operational_reminders','sensitive_data_processing','marketing_communications')),
    granted BOOL NOT NULL,
    supersedes_id UUID NULL REFERENCES privacy_consents(id),
    policy_version TEXT NOT NULL,
    text_sha256 BYTEA NOT NULL,
    channel TEXT NOT NULL CHECK (channel IN ('web','whatsapp','admin')),
    recorded_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id),
    UNIQUE (tenant_id, id)
);

CREATE TABLE data_subject_requests (
    id UUID PRIMARY KEY,
    tenant_id UUID NULL REFERENCES tenants(id),
    account_id UUID NULL REFERENCES accounts(id),
    key_id UUID NOT NULL REFERENCES encryption_keys(id),
    requester_email_enc BYTEA NULL,
    request_type TEXT NOT NULL CHECK (request_type IN ('access','rectification','suppression','opposition','portability','restriction')),
    status TEXT NOT NULL CHECK (status IN ('received','verifying','in_progress','completed','partially_completed_legal_retention','rejected')),
    received_at TIMESTAMPTZ NOT NULL,
    legal_due_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NULL,
    resolution_summary TEXT NOT NULL DEFAULT '',
    export_storage_key TEXT NULL,
    UNIQUE (tenant_id, id)
);

CREATE TABLE retention_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID NULL REFERENCES tenants(id),
    data_category TEXT NOT NULL CHECK (data_category IN ('reference_attachments','sensitive_notes','expired_drafts','whatsapp_sessions','audit_logs','accounting_records')),
    retention_days INT NOT NULL CHECK (retention_days > 0),
    max_allowed_days INT NOT NULL CHECK (retention_days <= max_allowed_days),
    UNIQUE (tenant_id, data_category),
    UNIQUE (tenant_id, id)
);

CREATE TABLE data_processors (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    purpose TEXT NOT NULL,
    data_categories TEXT[] NOT NULL,
    hosting_country TEXT NOT NULL,
    transfer_mechanism TEXT NOT NULL,
    dpa_signed_at DATE NULL,
    is_active BOOL NOT NULL DEFAULT TRUE
);

CREATE TABLE security_incidents (
    id UUID PRIMARY KEY,
    severity TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    summary TEXT NOT NULL,
    affected_tenant_ids UUID[] NOT NULL DEFAULT '{}',
    affected_data_categories TEXT[] NOT NULL DEFAULT '{}',
    detected_at TIMESTAMPTZ NOT NULL,
    contained_at TIMESTAMPTZ NULL,
    authority_notified_at TIMESTAMPTZ NULL,
    subjects_notified_at TIMESTAMPTZ NULL,
    status TEXT NOT NULL CHECK (status IN ('open','contained','closed'))
);

CREATE TABLE audit_chain_heads (
    scope_key TEXT PRIMARY KEY,
    tenant_id UUID NULL,
    last_seq BIGINT NOT NULL DEFAULT 0,
    last_hash BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CHECK (scope_key = COALESCE('tenant:' || tenant_id::text, 'platform'))
);

CREATE TABLE audit_events (
    id UUID PRIMARY KEY,
    scope_key TEXT NOT NULL,
    seq_num BIGINT NOT NULL,
    tenant_id UUID NULL,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('account','guest','system','webhook','platform_admin')),
    actor_id UUID NULL,
    break_glass_grant_id UUID NULL REFERENCES break_glass_grants(id),
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id UUID NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash BYTEA NOT NULL,
    entry_hash BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (scope_key, seq_num),
    CHECK (scope_key = COALESCE('tenant:' || tenant_id::text, 'platform')),
    UNIQUE (tenant_id, id)
);

CREATE TABLE whatsapp_inbound_events (
    wamid TEXT PRIMARY KEY,
    tenant_id UUID NULL,
    received_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE whatsapp_sessions (
    id UUID PRIMARY KEY,
    tenant_id UUID NULL REFERENCES tenants(id),
    phone_bidx BYTEA NOT NULL,
    phone_e164_enc BYTEA NULL,
    key_id UUID NOT NULL REFERENCES encryption_keys(id),
    state TEXT NOT NULL,
    draft_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_message_id TEXT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);

CREATE TABLE outbox_jobs (
    id UUID PRIMARY KEY,
    tenant_id UUID NULL REFERENCES tenants(id),
    job_type TEXT NOT NULL,
    dedupe_key TEXT NOT NULL UNIQUE,
    payload JSONB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','processing','done','dead_letter')),
    attempts INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    locked_at TIMESTAMPTZ NULL,
    locked_by TEXT NULL,
    run_at TIMESTAMPTZ NOT NULL,
    last_error TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);

-- Los valores por defecto globales (tenant_id NULL) tampoco pueden duplicarse.
ALTER TABLE retention_policies DROP CONSTRAINT retention_policies_tenant_id_data_category_key;
ALTER TABLE retention_policies ADD CONSTRAINT retention_policies_scope_category_key
    UNIQUE NULLS NOT DISTINCT (tenant_id, data_category);

CREATE INDEX idx_privacy_consents_account ON privacy_consents (account_id);
CREATE INDEX idx_privacy_consents_booking ON privacy_consents (tenant_id, booking_id);
CREATE INDEX idx_dsr_tenant ON data_subject_requests (tenant_id, status);
CREATE INDEX idx_dsr_account ON data_subject_requests (account_id);
CREATE INDEX idx_audit_tenant ON audit_events (tenant_id, created_at);
CREATE UNIQUE INDEX uq_wa_session_central ON whatsapp_sessions (phone_bidx) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX uq_wa_session_tenant ON whatsapp_sessions (tenant_id, phone_bidx)
    WHERE tenant_id IS NOT NULL;
CREATE INDEX idx_outbox_pending ON outbox_jobs (status, run_at) WHERE status = 'pending';
