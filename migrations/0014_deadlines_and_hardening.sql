-- Auditoría 2026-12: plazos que no superan la hora de la cita (M-04, M-05) y refuerzos de la
-- base (B-04, B-05, B-15 a B-19).

-- ── Vencimientos ────────────────────────────────────────────────────────────
-- Una reserva sin pagar o sin aprobar deja de tener sentido cuando su hora ya empezó.
CREATE FUNCTION app.is_overdue(status text, hold_expires_at timestamptz, start_at timestamptz)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT (status = 'pending_payment' AND (hold_expires_at <= now() OR start_at <= now()))
        OR (status = 'pending_approval' AND start_at <= now())
$$;

DROP POLICY bookings_expiry_read ON bookings;
CREATE POLICY bookings_expiry_read ON bookings FOR SELECT TO app_migrator USING (
    status IN ('pending_payment','pending_approval','expired')
    AND (hold_expires_at <= now() OR requested_start_at <= now()));
DROP POLICY bookings_expiry_update ON bookings;
CREATE POLICY bookings_expiry_update ON bookings FOR UPDATE TO app_migrator
    USING (tenant_id = app.tenant_id()
           AND app.is_overdue(status, hold_expires_at, requested_start_at))
    WITH CHECK (tenant_id = app.tenant_id() AND status = 'expired');

-- Devuelve las reservas vencidas, para que quien llama las deje auditadas.
DROP FUNCTION app.expire_stale_holds();
CREATE FUNCTION app.expire_stale_holds() RETURNS SETOF uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF app.tenant_id() IS NULL OR app.scope() IS NULL
       OR app.scope() NOT IN ('tenant','booking_create','system_worker') THEN
        RAISE EXCEPTION 'contexto sin permiso para vencer holds'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY
    WITH gone AS (
        UPDATE bookings b SET status = 'expired', updated_at = now()
         WHERE b.tenant_id = app.tenant_id()
           AND b.status IN ('pending_payment','pending_approval')
           AND app.is_overdue(b.status, b.hold_expires_at, b.requested_start_at)
        RETURNING b.id
    ), released AS (
        -- Incluye las tentativas de una solicitud sin aprobar.
        UPDATE booking_allocations a
           SET holds_slot = false, released_at = now(), released_reason = 'expired'
          FROM gone
         WHERE a.tenant_id = app.tenant_id() AND a.booking_id = gone.id
           AND a.released_at IS NULL
    )
    SELECT gone.id FROM gone;
END $$;
REVOKE EXECUTE ON FUNCTION app.expire_stale_holds() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.expire_stale_holds() TO app_runtime;

CREATE OR REPLACE FUNCTION app.tenants_with_expirable_items() RETURNS SETOF uuid
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT tenant_id FROM bookings
     WHERE app.scope() = 'system_worker' AND status IN ('pending_payment','pending_approval')
       AND app.is_overdue(status, hold_expires_at, requested_start_at)
    UNION
    SELECT tenant_id FROM reschedule_requests
     WHERE app.scope() = 'system_worker' AND status = 'pending' AND proposed_start_at <= now()
$$;
CREATE INDEX idx_bookings_overdue ON bookings (requested_start_at)
    WHERE status IN ('pending_payment','pending_approval');
-- Sin uso desde la Fase 8 (`app.tenants_with_outbox_work`).
DROP FUNCTION app.tenants_with_pending_work();

-- ── Solo un pago confirma (B-16) ────────────────────────────────────────────
CREATE FUNCTION app.only_payment_confirms() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'solo un pago verificado confirma la reserva'
        USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER bookings_only_payment_confirms BEFORE UPDATE OF status ON bookings
    FOR EACH ROW
    WHEN (NEW.status = 'confirmed' AND app.scope() = 'tenant'
          AND OLD.status NOT IN ('confirmed','cancelled_by_tenant'))
    EXECUTE FUNCTION app.only_payment_confirms();

-- ── Privilegios que el código no usa (B-17) ─────────────────────────────────
REVOKE DELETE ON bookings, booking_items, booking_sensitive_notes, booking_attachments
    FROM app_runtime;

-- ── Integridad (B-04, B-05, B-15) ───────────────────────────────────────────
ALTER TABLE encryption_keys ALTER COLUMN scope_type SET NOT NULL;
ALTER TABLE payment_webhook_events DROP CONSTRAINT payment_webhook_events_pkey;
ALTER TABLE payment_webhook_events ADD PRIMARY KEY (tenant_id, provider, external_event_id);
-- Un mismo cargo del proveedor no puede acreditar dos reservas.
CREATE UNIQUE INDEX uq_payments_external ON payments (tenant_id, provider, external_payment_id)
    WHERE external_payment_id IS NOT NULL;

-- ── Índices (B-18) ──────────────────────────────────────────────────────────
CREATE INDEX idx_bookings_guest_email ON bookings (tenant_id, guest_email_bidx)
    WHERE guest_email_bidx IS NOT NULL;
CREATE INDEX idx_sessions_expires ON auth_sessions (expires_at);
CREATE INDEX idx_wa_inbound_expires ON whatsapp_inbound_events (expires_at);
-- Lo cubre `uq_one_refund_per_payment`.
DROP INDEX idx_refunds_payment;

-- ── La agenda pública no nombra integrantes (B-19) ──────────────────────────
DROP FUNCTION public_agenda_resources(uuid);
CREATE FUNCTION public_agenda_resources(p_tenant uuid)
RETURNS TABLE (id uuid, resource_type text, allocation_mode text, max_capacity int)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT r.id, r.resource_type, r.allocation_mode, r.max_capacity FROM resources r
     WHERE r.tenant_id = p_tenant AND r.is_active AND app.is_listed(r.tenant_id)
$$;
REVOKE EXECUTE ON FUNCTION public_agenda_resources(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public_agenda_resources(uuid) TO app_runtime;
