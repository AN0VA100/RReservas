-- Lecturas mínimas que necesita el motor de reservas sin ampliar privilegios (SPEC §3).

-- ── Disponibilidad pública en vivo ───────────────────────────────────────────
-- El directorio solo lee funciones SECURITY DEFINER acotadas a locales publicados. Ninguna
-- devuelve PII: horarios, capacidades y rangos ocupados.
CREATE FUNCTION app.is_listed(t uuid) RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT EXISTS (SELECT 1 FROM public.tenants k
                   WHERE k.id = t AND k.is_published AND k.status = 'active') $$;

CREATE POLICY requirements_public ON service_resource_requirements FOR SELECT TO app_migrator
    USING (app.is_listed(tenant_id));
CREATE POLICY rules_public ON availability_rules FOR SELECT TO app_migrator
    USING (is_active AND app.is_listed(tenant_id));
CREATE POLICY blackouts_public ON blackouts FOR SELECT TO app_migrator
    USING (app.is_listed(tenant_id));
CREATE POLICY busy_public ON external_busy_blocks FOR SELECT TO app_migrator
    USING (app.is_listed(tenant_id));
CREATE POLICY allocations_public ON booking_allocations FOR SELECT TO app_migrator
    USING (holds_slot AND app.is_listed(tenant_id));

CREATE FUNCTION public_tenant_timing(p_tenant uuid)
RETURNS TABLE (timezone text, buffer_before_min int, buffer_after_min int)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT timezone, default_buffer_before_min, default_buffer_after_min
      FROM tenants WHERE id = p_tenant AND app.is_listed(id)
$$;

CREATE FUNCTION public_service_config(p_tenant uuid, p_service uuid)
RETURNS SETOF services
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT * FROM services
     WHERE tenant_id = p_tenant AND id = p_service AND is_active AND app.is_listed(tenant_id)
$$;

CREATE FUNCTION public_service_requirements(p_tenant uuid, p_service uuid)
RETURNS SETOF service_resource_requirements
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT * FROM service_resource_requirements
     WHERE tenant_id = p_tenant AND service_id = p_service AND app.is_listed(tenant_id)
$$;

CREATE FUNCTION public_agenda_resources(p_tenant uuid)
RETURNS SETOF resources
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT * FROM resources WHERE tenant_id = p_tenant AND is_active AND app.is_listed(tenant_id)
$$;

CREATE FUNCTION public_agenda_rules(p_tenant uuid)
RETURNS SETOF availability_rules
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT * FROM availability_rules
     WHERE tenant_id = p_tenant AND is_active AND app.is_listed(tenant_id)
$$;

-- `seats` NULL = bloqueo o evento externo. Un hold vencido aún sin limpiar no ocupa.
CREATE FUNCTION public_agenda_busy(p_tenant uuid, p_from timestamptz, p_to timestamptz)
RETURNS TABLE (resource_id uuid, starts_at timestamptz, ends_at timestamptz, seats int)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT b.resource_id, lower(b.blocked_range), upper(b.blocked_range), NULL::int
      FROM blackouts b
     WHERE b.tenant_id = p_tenant AND app.is_listed(b.tenant_id)
       AND b.blocked_range && tstzrange(p_from, p_to)
    UNION ALL
    SELECT e.resource_id, lower(e.busy_range), upper(e.busy_range), NULL::int
      FROM external_busy_blocks e
     WHERE e.tenant_id = p_tenant AND app.is_listed(e.tenant_id)
       AND e.busy_range && tstzrange(p_from, p_to)
    UNION ALL
    SELECT a.resource_id, lower(a.blocked_range), upper(a.blocked_range), a.seats_reserved
      FROM booking_allocations a
     WHERE a.tenant_id = p_tenant AND a.holds_slot AND app.is_listed(a.tenant_id)
       AND a.blocked_range && tstzrange(p_from, p_to)
       AND NOT EXISTS (SELECT 1 FROM bookings k
                        WHERE k.tenant_id = a.tenant_id AND k.id = a.booking_id
                          AND k.status = 'pending_payment' AND k.hold_expires_at <= now())
$$;

-- ── Asignaciones que un `staff` no ve ────────────────────────────────────────
-- RLS oculta al `staff` los recursos de un colega: sin este conteo podría mover solo su parte
-- de una cita compuesta. Devuelve un número, nunca filas.
CREATE FUNCTION app.live_allocation_count(b uuid) RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT count(*)::int FROM booking_allocations
     WHERE app.scope() = 'tenant' AND tenant_id = app.tenant_id()
       AND booking_id = b AND released_at IS NULL
$$;

-- ── Worker de expiración ─────────────────────────────────────────────────────
-- Una solicitud pendiente vence cuando su horario propuesto ya pasó.
CREATE POLICY reschedule_expiry_read ON reschedule_requests FOR SELECT TO app_migrator
    USING (status = 'pending' AND proposed_start_at <= now());

CREATE FUNCTION app.tenants_with_expirable_items() RETURNS SETOF uuid
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT tenant_id FROM bookings
     WHERE app.scope() = 'system_worker' AND status = 'pending_payment' AND hold_expires_at <= now()
    UNION
    SELECT tenant_id FROM reschedule_requests
     WHERE app.scope() = 'system_worker' AND status = 'pending' AND proposed_start_at <= now()
$$;

REVOKE EXECUTE ON FUNCTION
    public_tenant_timing(uuid), public_service_config(uuid, uuid),
    public_service_requirements(uuid, uuid), public_agenda_resources(uuid),
    public_agenda_rules(uuid), public_agenda_busy(uuid, timestamptz, timestamptz),
    app.live_allocation_count(uuid), app.tenants_with_expirable_items()
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    public_tenant_timing(uuid), public_service_config(uuid, uuid),
    public_service_requirements(uuid, uuid), public_agenda_resources(uuid),
    public_agenda_rules(uuid), public_agenda_busy(uuid, timestamptz, timestamptz),
    app.live_allocation_count(uuid), app.tenants_with_expirable_items()
    TO app_runtime;

-- ── Clientes bloqueados por el local ─────────────────────────────────────────
-- La creación de reservas no puede leer `accounts`: solo pregunta sí o no. Un invitado cuyo
-- correo o teléfono sea el de una cuenta bloqueada tampoco puede reservar.
CREATE POLICY crm_block_check ON tenant_customers FOR SELECT TO app_migrator
    USING (is_blocked AND app.scope() = 'booking_create' AND tenant_id = app.tenant_id());
CREATE POLICY customers_block_check ON customers FOR SELECT TO app_migrator
    USING (app.scope() = 'booking_create' AND EXISTS (
        SELECT 1 FROM tenant_customers tc
         WHERE tc.tenant_id = app.tenant_id() AND tc.customer_id = customers.id
           AND tc.is_blocked));

CREATE FUNCTION app.is_booking_blocked(p_email_bidx bytea, p_phone_bidx bytea) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM tenant_customers tc
          JOIN customers c ON c.id = tc.customer_id
          JOIN accounts a ON a.id = c.account_id
         WHERE app.scope() = 'booking_create' AND tc.tenant_id = app.tenant_id()
           AND tc.is_blocked
           AND (tc.customer_id = app.customer_id()
                OR a.email_bidx = p_email_bidx OR a.phone_bidx = p_phone_bidx))
$$;
REVOKE ALL ON FUNCTION app.is_booking_blocked(bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.is_booking_blocked(bytea, bytea) TO app_runtime;

-- ── Abono mínimo: 20 % del precio ────────────────────────────────────────────
-- El primer pago compromete al cliente: nunca cero ni simbólico. `numeric` evita desbordes.
ALTER TABLE services ADD CONSTRAINT services_min_deposit CHECK (
    price_clp > 0 AND CASE deposit_type
        WHEN 'percentage' THEN deposit_value >= 20
        ELSE deposit_value::numeric * 5 >= price_clp
    END);
ALTER TABLE bookings ADD CONSTRAINT bookings_min_deposit CHECK (
    deposit_amount_clp > 0 AND deposit_amount_clp::numeric * 5 >= total_price_clp);
