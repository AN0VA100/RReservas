-- Fase 9: bot de WhatsApp.

-- Un número propio identifica a un solo local (el MVP usa el número central, que no va aquí).
CREATE UNIQUE INDEX uq_whatsapp_number ON tenant_integrations (external_account_id)
    WHERE provider = 'whatsapp' AND external_account_id IS NOT NULL;

CREATE INDEX idx_bookings_whatsapp_phone ON bookings (guest_phone_bidx)
    WHERE channel = 'whatsapp';

-- ── Las citas de un número ──────────────────────────────────────────────────
-- Solo las hechas por WhatsApp: ahí el número quedó probado por Meta. Con el número central
-- abarcan varios locales, así que devuelve identificadores y nada más.
CREATE POLICY bookings_whatsapp_lookup ON bookings FOR SELECT TO app_migrator
    USING (channel = 'whatsapp' AND app.scope() = 'system_worker');

CREATE FUNCTION app.whatsapp_bookings(p_phone_bidx bytea)
RETURNS TABLE (tenant_id uuid, booking_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT b.tenant_id, b.id FROM bookings b
     WHERE app.scope() = 'system_worker' AND b.channel = 'whatsapp'
       AND b.guest_phone_bidx = p_phone_bidx AND b.requested_start_at > now()
       AND b.status IN ('pending_approval','pending_payment','confirmed','cancelled_by_tenant')
     ORDER BY b.requested_start_at, b.id
     LIMIT 10
$$;

-- ── Tope de reservas sin pagar por número y local ───────────────────────────
CREATE POLICY bookings_whatsapp_unpaid ON bookings FOR SELECT TO app_migrator
    USING (channel = 'whatsapp' AND app.scope() = 'booking_create' AND tenant_id = app.tenant_id());

-- El bloqueo serializa a quien reserva dos veces a la vez: sin él ambas verían el mismo conteo.
-- `plpgsql` volátil: el conteo se lee después de obtener el bloqueo.
CREATE FUNCTION app.unpaid_whatsapp_bookings(p_phone_bidx bytea) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF app.scope() IS DISTINCT FROM 'booking_create' THEN
        RETURN 0;
    END IF;
    PERFORM pg_advisory_xact_lock(
        hashtextextended(app.tenant_id()::text || encode(p_phone_bidx, 'hex'), 0));
    RETURN (SELECT count(*)::int FROM bookings b
             WHERE b.tenant_id = app.tenant_id() AND b.channel = 'whatsapp'
               AND b.guest_phone_bidx = p_phone_bidx AND b.id IS DISTINCT FROM app.booking_id()
               AND b.requested_start_at > now()
               AND (b.status = 'pending_approval'
                    OR (b.status = 'pending_payment' AND b.hold_expires_at > now())));
END $$;

REVOKE ALL ON FUNCTION app.whatsapp_bookings(bytea), app.unpaid_whatsapp_bookings(bytea)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.whatsapp_bookings(bytea), app.unpaid_whatsapp_bookings(bytea)
    TO app_runtime;
