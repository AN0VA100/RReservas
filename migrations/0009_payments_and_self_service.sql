-- Fase 4: resolver un enlace de gestión sin contexto previo y un reembolso por pago.

-- ── Magic link ───────────────────────────────────────────────────────────────
-- El contexto `guest` exige conocer local y reserva, y eso sale del token. La política solo
-- deja ver la fila cuyo hash se presenta.
CREATE POLICY bookings_token_lookup ON bookings FOR SELECT TO app_migrator USING (
    app.scope() = 'guest_lookup'
    AND manage_token_hash = decode(app.ctx('manage_token_hash'), 'hex'));

CREATE FUNCTION app.booking_by_manage_token()
RETURNS TABLE (tenant_id uuid, booking_id uuid, token_hash bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT b.tenant_id, b.id, b.manage_token_hash FROM bookings b
     WHERE app.scope() = 'guest_lookup'
       AND b.manage_token_hash = decode(app.ctx('manage_token_hash'), 'hex')
$$;
REVOKE ALL ON FUNCTION app.booking_by_manage_token() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.booking_by_manage_token() TO app_runtime;

-- ── Reembolsos ───────────────────────────────────────────────────────────────
-- Ambos motivos devuelven el pago completo: nunca dos registros por pago.
CREATE UNIQUE INDEX uq_one_refund_per_payment ON refund_records (tenant_id, payment_id);
