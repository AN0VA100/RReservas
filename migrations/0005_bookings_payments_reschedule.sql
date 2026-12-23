-- SPEC §7: reservas, reagendamiento, consentimientos, pagos y reembolsos.

CREATE TABLE bookings (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    customer_id UUID NULL REFERENCES customers(id),
    subject_key_id UUID NOT NULL REFERENCES encryption_keys(id),
    guest_name_enc BYTEA NULL,
    guest_email_enc BYTEA NULL,
    guest_email_bidx BYTEA NULL,
    guest_phone_e164_enc BYTEA NULL,
    guest_phone_bidx BYTEA NULL,
    channel TEXT NOT NULL CHECK (channel IN ('web','whatsapp','admin')),
    service_id UUID NOT NULL,
    requested_start_at TIMESTAMPTZ NOT NULL,
    requested_end_at TIMESTAMPTZ NOT NULL,
    approved_by_member_id UUID NULL,
    total_price_clp BIGINT NOT NULL CHECK (total_price_clp >= 0),
    deposit_amount_clp BIGINT NOT NULL CHECK (deposit_amount_clp >= 0 AND deposit_amount_clp <= total_price_clp),
    amount_due_now_clp BIGINT NOT NULL CHECK (amount_due_now_clp >= 0 AND amount_due_now_clp <= total_price_clp),
    currency TEXT NOT NULL DEFAULT 'CLP' CHECK (currency = 'CLP'),
    payment_mode TEXT NOT NULL CHECK (payment_mode IN ('deposit','full')),
    status TEXT NOT NULL CHECK (status IN ('pending_approval','pending_payment','confirmed','checked_in','completed','no_show','cancelled_by_client','cancelled_by_tenant','rejected','expired','expired_refund_required')),
    hold_expires_at TIMESTAMPTZ NULL,
    manage_token_hash BYTEA NOT NULL UNIQUE,
    customer_notes_enc BYTEA NULL,
    idempotency_key TEXT NOT NULL,
    external_calendar_event_id TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key),
    FOREIGN KEY (tenant_id, service_id) REFERENCES services(tenant_id, id),
    FOREIGN KEY (tenant_id, approved_by_member_id) REFERENCES tenant_members(tenant_id, id),
    CHECK (requested_end_at > requested_start_at),
    CHECK (status <> 'pending_payment' OR hold_expires_at IS NOT NULL)
);

CREATE TABLE booking_items (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    booking_id UUID NOT NULL,
    item_type TEXT NOT NULL CHECK (item_type IN ('base_service','addon')),
    source_id UUID NOT NULL,
    name_snapshot TEXT NOT NULL,
    duration_delta_min INT NOT NULL,
    price_delta_clp BIGINT NOT NULL,
    FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, id)
);

-- Además del esquema de SPEC §7 se admite la asignación TENTATIVA
-- (holds_slot = FALSE sin liberación) para reservas en pending_approval.
CREATE TABLE booking_allocations (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    booking_id UUID NOT NULL,
    resource_id UUID NOT NULL,
    allocation_mode TEXT NOT NULL CHECK (allocation_mode IN ('exclusive', 'pooled')),
    service_range TSTZRANGE NOT NULL,
    blocked_range TSTZRANGE NOT NULL,
    seats_reserved INT NOT NULL DEFAULT 1 CHECK (seats_reserved > 0),
    holds_slot BOOLEAN NOT NULL DEFAULT TRUE,
    released_at TIMESTAMPTZ NULL,
    released_reason TEXT NULL CHECK (released_reason IN
        ('expired','cancelled_by_client','cancelled_by_tenant','no_show','rescheduled')),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id),
    CHECK ((released_at IS NULL) = (released_reason IS NULL)),
    CHECK (NOT holds_slot OR released_at IS NULL),
    -- Preparación y limpieza forman parte de lo que se bloquea.
    CHECK (blocked_range @> service_range),
    CONSTRAINT no_overlap_exclusive_resource
        EXCLUDE USING gist (
            tenant_id WITH =,
            resource_id WITH =,
            blocked_range WITH &&
        )
        WHERE (allocation_mode = 'exclusive' AND holds_slot = TRUE)
);

CREATE TABLE booking_sensitive_notes (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    booking_id UUID NOT NULL,
    key_id UUID NOT NULL REFERENCES encryption_keys(id),
    content_enc BYTEA NULL,
    created_by_account_id UUID NULL REFERENCES accounts(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    shredded_at TIMESTAMPTZ NULL,
    FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, id)
);

CREATE TABLE reschedule_requests (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    booking_id UUID NOT NULL,
    origin TEXT NOT NULL CHECK (origin IN ('client_request','tenant_cancelled_recovery','staff_direct')),
    proposed_start_at TIMESTAMPTZ NOT NULL,
    proposed_end_at TIMESTAMPTZ NOT NULL,
    proposed_resource_ids UUID[] NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','withdrawn','expired')),
    requested_by_customer_id UUID NULL REFERENCES customers(id),
    requested_by_member_id UUID NULL,
    reviewed_by_member_id UUID NULL,
    reviewed_at TIMESTAMPTZ NULL,
    resolution_notes TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, requested_by_member_id) REFERENCES tenant_members(tenant_id, id),
    FOREIGN KEY (tenant_id, reviewed_by_member_id) REFERENCES tenant_members(tenant_id, id),
    CHECK (proposed_end_at > proposed_start_at),
    UNIQUE (tenant_id, id)
);

CREATE TABLE booking_consents (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    booking_id UUID NOT NULL,
    consent_type TEXT NOT NULL CHECK (consent_type IN ('payment_non_refundable','age_18_plus','tattoo_terms')),
    document_version TEXT NOT NULL,
    statement_text_sha256 BYTEA NOT NULL,
    key_id UUID NOT NULL REFERENCES encryption_keys(id),
    accepted_by_name_enc BYTEA NULL,
    client_ip_enc BYTEA NULL,
    user_agent_enc BYTEA NULL,
    signature_storage_key TEXT NULL,
    declared_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id),
    UNIQUE (tenant_id, id)
);

CREATE TABLE booking_attachments (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    booking_id UUID NOT NULL,
    storage_key TEXT NOT NULL UNIQUE,
    mime_type TEXT NOT NULL CHECK (mime_type IN ('image/jpeg','image/png','image/webp')),
    size_bytes INT NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 5242880),
    width_px INT NULL,
    height_px INT NULL,
    sha256 BYTEA NULL,
    status TEXT NOT NULL CHECK (status IN ('pending_upload','processing','ready','rejected','deleted')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ NULL,
    FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, id)
);

CREATE TABLE payments (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    booking_id UUID NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('mock','mercadopago','webpay')),
    external_payment_id TEXT NULL,
    payment_type TEXT NOT NULL CHECK (payment_type IN ('deposit','full')),
    amount_clp BIGINT NOT NULL CHECK (amount_clp > 0),
    status TEXT NOT NULL CHECK (status IN ('initiated','paid','failed','forfeited','partially_refunded','refunded')),
    idempotency_key TEXT NOT NULL,
    paid_at TIMESTAMPTZ NULL,
    forfeited_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key),
    FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id),
    CHECK (status <> 'forfeited' OR forfeited_at IS NOT NULL)
);

CREATE TABLE payment_webhook_events (
    provider TEXT NOT NULL,
    external_event_id TEXT NOT NULL,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    payment_id UUID NULL,
    payload_sha256 BYTEA NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (provider, external_event_id),
    FOREIGN KEY (tenant_id, payment_id) REFERENCES payments(tenant_id, id)
);

CREATE TABLE refund_records (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    payment_id UUID NOT NULL,
    booking_id UUID NOT NULL,
    amount_clp BIGINT NOT NULL CHECK (amount_clp > 0),
    reason TEXT NOT NULL CHECK (reason IN ('tenant_cancelled','late_payment_slot_taken')),
    status TEXT NOT NULL CHECK (status IN ('required','pending','processed','failed')),
    provider_refund_id TEXT NULL,
    resolved_by_member_id UUID NULL,
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, payment_id) REFERENCES payments(tenant_id, id),
    FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id),
    FOREIGN KEY (tenant_id, resolved_by_member_id) REFERENCES tenant_members(tenant_id, id),
    UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX uq_one_pending_reschedule ON reschedule_requests (tenant_id, booking_id)
    WHERE status = 'pending';
CREATE INDEX idx_bookings_start ON bookings (tenant_id, requested_start_at);
CREATE INDEX idx_bookings_customer ON bookings (customer_id);
CREATE INDEX idx_bookings_expiring ON bookings (tenant_id, hold_expires_at)
    WHERE status = 'pending_payment';
CREATE INDEX idx_items_booking ON booking_items (tenant_id, booking_id);
CREATE INDEX idx_allocations_booking ON booking_allocations (tenant_id, booking_id);
CREATE INDEX idx_allocations_range ON booking_allocations
    USING gist (tenant_id, resource_id, blocked_range) WHERE holds_slot;
CREATE INDEX idx_notes_booking ON booking_sensitive_notes (tenant_id, booking_id);
CREATE INDEX idx_reschedule_booking ON reschedule_requests (tenant_id, booking_id);
CREATE INDEX idx_consents_booking ON booking_consents (tenant_id, booking_id);
CREATE INDEX idx_attachments_booking ON booking_attachments (tenant_id, booking_id);
CREATE INDEX idx_payments_booking ON payments (tenant_id, booking_id);
CREATE INDEX idx_refunds_payment ON refund_records (tenant_id, payment_id);

-- Lo retenido es definitivo: ni cambia de estado ni de monto, ni admite reembolso.
CREATE FUNCTION forbid_forfeited_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status <> 'forfeited' OR NEW.amount_clp <> OLD.amount_clp THEN
        RAISE EXCEPTION 'un pago retenido es definitivo' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER payments_forfeited_is_final BEFORE UPDATE ON payments
    FOR EACH ROW WHEN (OLD.status = 'forfeited') EXECUTE FUNCTION forbid_forfeited_change();

CREATE FUNCTION forbid_refund_of_forfeited() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- Falla cerrado: si el pago no es visible o está retenido, no hay reembolso.
    PERFORM 1 FROM public.payments p
     WHERE p.tenant_id = NEW.tenant_id AND p.id = NEW.payment_id
       AND p.booking_id = NEW.booking_id AND p.status <> 'forfeited';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'un pago retenido no se devuelve' USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        -- Bloquea la reserva para no competir con un reagendamiento simultáneo.
        PERFORM 1 FROM public.bookings b
         WHERE b.tenant_id = NEW.tenant_id AND b.id = NEW.booking_id
           AND b.status = CASE NEW.reason
                   WHEN 'tenant_cancelled' THEN 'cancelled_by_tenant'
                   ELSE 'expired_refund_required' END
           FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'la reserva no admite este reembolso' USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER refunds_require_refundable_payment BEFORE INSERT OR UPDATE ON refund_records
    FOR EACH ROW EXECUTE FUNCTION forbid_refund_of_forfeited();

-- Tras cancelar el local, el cliente elige: reembolso O reagendar con lo pagado, no ambos.
CREATE FUNCTION forbid_reschedule_after_refund() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM public.refund_records r
     WHERE r.tenant_id = OLD.tenant_id AND r.booking_id = OLD.id;
    IF FOUND THEN
        RAISE EXCEPTION 'la reserva ya tiene un reembolso' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER bookings_refund_excludes_reschedule BEFORE UPDATE ON bookings
    FOR EACH ROW WHEN (OLD.status = 'cancelled_by_tenant' AND NEW.status <> OLD.status)
    EXECUTE FUNCTION forbid_reschedule_after_refund();
