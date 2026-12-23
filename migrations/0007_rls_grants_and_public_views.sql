-- RLS + ABAC, privilegios, triggers append-only, funciones y vistas públicas (SPEC §3 y §7).
-- app_migrator es dueño de las tablas y con FORCE RLS también queda sujeto a las políticas.

CREATE SCHEMA app;

-- ── Contexto de sesión (fail-closed: variable ausente = NULL = sin acceso) ────
CREATE FUNCTION app.ctx(name text) RETURNS text LANGUAGE sql STABLE AS
$$ SELECT NULLIF(current_setting('app.' || name, true), '') $$;

CREATE FUNCTION app.scope() RETURNS text LANGUAGE sql STABLE AS $$ SELECT app.ctx('scope') $$;
CREATE FUNCTION app.tenant_id() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT app.ctx('tenant_id')::uuid $$;
CREATE FUNCTION app.account_id() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT app.ctx('account_id')::uuid $$;
CREATE FUNCTION app.member_id() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT app.ctx('member_id')::uuid $$;
CREATE FUNCTION app.member_role() RETURNS text LANGUAGE sql STABLE AS $$ SELECT app.ctx('member_role') $$;
CREATE FUNCTION app.can_approve() RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT COALESCE(app.ctx('member_can_approve') = 'true', false) $$;
CREATE FUNCTION app.customer_id() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT app.ctx('customer_id')::uuid $$;
CREATE FUNCTION app.booking_id() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT app.ctx('booking_id')::uuid $$;
CREATE FUNCTION app.break_glass_grant_id() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT app.ctx('break_glass_grant_id')::uuid $$;

CREATE FUNCTION app.in_tenant(scope text, t uuid) RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT COALESCE(app.scope() = scope AND t = app.tenant_id(), false) $$;
CREATE FUNCTION app.is_manager(t uuid) RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT app.in_tenant('tenant', t) AND COALESCE(app.member_role() IN ('owner','admin'), false) $$;
CREATE FUNCTION app.is_owner(t uuid) RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT app.in_tenant('tenant', t) AND COALESCE(app.member_role() = 'owner', false) $$;
CREATE FUNCTION app.is_staff(t uuid) RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT app.in_tenant('tenant', t) AND COALESCE(app.member_role() = 'staff', false) $$;
CREATE FUNCTION app.is_worker(t uuid) RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT app.in_tenant('system_worker', t) $$;
CREATE FUNCTION app.is_creating(t uuid) RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT app.in_tenant('booking_create', t) $$;

-- Las funciones que leen tablas son plpgsql (no se expanden dentro de la política) y salen
-- antes de consultar si el scope no corresponde; así no hay recursión entre políticas.
CREATE FUNCTION app.is_break_glass(t uuid, permission text DEFAULT NULL) RETURNS boolean
LANGUAGE plpgsql STABLE AS $$
BEGIN
    IF app.scope() IS DISTINCT FROM 'break_glass' OR t IS DISTINCT FROM app.tenant_id() THEN
        RETURN false;
    END IF;
    RETURN EXISTS (
        SELECT 1 FROM public.break_glass_grants g
          JOIN public.platform_admins p ON p.account_id = g.platform_admin_account_id
         WHERE g.id = app.break_glass_grant_id()
           AND g.tenant_id = t
           AND g.platform_admin_account_id = app.account_id()
           AND p.status = 'active'
           AND g.revoked_at IS NULL
           AND now() BETWEEN g.starts_at AND g.expires_at
           AND (permission IS NULL OR permission = ANY (g.scopes))
           AND (permission IS DISTINCT FROM 'booking:sensitive_read' OR g.legal_order_ref IS NOT NULL));
END $$;

-- ABAC staff. Cuenta asignaciones activas, tentativas, liberadas por el local y las liberadas
-- en la transacción en curso (para poder cerrar o mover la propia cita).
CREATE FUNCTION app.staff_can_see_booking(b uuid) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
BEGIN
    IF app.scope() IS DISTINCT FROM 'tenant' OR app.member_role() IS DISTINCT FROM 'staff' THEN
        RETURN false;
    END IF;
    RETURN EXISTS (
        SELECT 1 FROM public.booking_allocations a
          JOIN public.resources r ON r.tenant_id = a.tenant_id AND r.id = a.resource_id
         WHERE a.tenant_id = app.tenant_id() AND a.booking_id = b
           AND r.assigned_member_id = app.member_id()
           AND (a.released_at IS NULL OR a.released_reason = 'cancelled_by_tenant'
                OR a.released_at = now()));
END $$;

-- Recurso propio o sin integrante asignado (boxes, sillones).
CREATE FUNCTION app.staff_may_use_resource(res uuid) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
BEGIN
    IF app.scope() IS DISTINCT FROM 'tenant' OR app.member_role() IS DISTINCT FROM 'staff' THEN
        RETURN false;
    END IF;
    RETURN EXISTS (
        SELECT 1 FROM public.resources r
         WHERE r.tenant_id = app.tenant_id() AND r.id = res
           AND (r.assigned_member_id IS NULL OR r.assigned_member_id = app.member_id()));
END $$;

-- Ningún profesional propuesto pertenece a otra persona.
CREATE FUNCTION app.keeps_professional(ids uuid[]) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
BEGIN
    RETURN NOT EXISTS (
        SELECT 1 FROM public.resources r
         WHERE r.tenant_id = app.tenant_id() AND r.id = ANY (ids)
           AND r.resource_type = 'professional'
           AND r.assigned_member_id IS DISTINCT FROM app.member_id());
END $$;

-- Reserva propia del invitado o del cliente global.
CREATE FUNCTION app.own_booking(t uuid, b uuid) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
BEGIN
    IF app.scope() = 'guest' THEN
        RETURN COALESCE(t = app.tenant_id() AND b = app.booking_id(), false);
    ELSIF app.scope() = 'customer' THEN
        RETURN EXISTS (SELECT 1 FROM public.bookings k
                        WHERE k.tenant_id = t AND k.id = b AND k.customer_id = app.customer_id());
    END IF;
    RETURN false;
END $$;

CREATE FUNCTION app.customer_has_booking_at(t uuid) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
BEGIN
    IF app.scope() IS DISTINCT FROM 'customer' THEN
        RETURN false;
    END IF;
    RETURN EXISTS (SELECT 1 FROM public.bookings k
                    WHERE k.tenant_id = t AND k.customer_id = app.customer_id());
END $$;

-- Quién puede anotar en la cadena de auditoría y encolar trabajos de un local (o de plataforma).
CREATE FUNCTION app.may_record(t uuid) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
BEGIN
    IF app.scope() IS NULL THEN
        RETURN false;
    END IF;
    IF t IS NULL THEN
        RETURN true;
    END IF;
    RETURN COALESCE(app.scope() IN ('tenant','guest','booking_create','system_worker')
                    AND t = app.tenant_id(), false)
        OR app.scope() = 'platform'
        OR app.is_break_glass(t)
        OR app.customer_has_booking_at(t);
END $$;

-- ── RLS habilitado y forzado ─────────────────────────────────────────────────
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'tenants','tenant_members','tenant_integrations','customers','tenant_customers',
        'break_glass_grants','resources','services','service_addons',
        'service_resource_requirements','availability_rules','blackouts','calendar_sync_states',
        'external_busy_blocks','tenant_next_availability','bookings','booking_items',
        'booking_allocations','booking_sensitive_notes','reschedule_requests','booking_consents',
        'booking_attachments','payments','payment_webhook_events','refund_records',
        'privacy_consents','data_subject_requests','retention_policies','audit_chain_heads',
        'audit_events','whatsapp_sessions','outbox_jobs']
    LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t);
    END LOOP;
END $$;

-- ── Locales e integrantes ────────────────────────────────────────────────────
CREATE POLICY tenants_read ON tenants FOR SELECT USING (
    app.is_manager(id) OR app.is_staff(id) OR app.is_worker(id) OR app.is_creating(id)
    OR app.in_tenant('guest', id) OR app.scope() = 'platform'
    OR app.is_break_glass(id, 'booking:read') OR app.customer_has_booking_at(id));
-- Alta de un local: el propietario fija de antemano su identificador.
CREATE POLICY tenants_insert ON tenants FOR INSERT WITH CHECK (
    app.is_owner(id) AND NOT is_published AND onboarding_status = 'draft' AND status = 'active');
CREATE POLICY tenants_manage ON tenants FOR UPDATE USING (app.is_manager(id));
CREATE POLICY tenants_platform ON tenants FOR UPDATE USING (app.scope() = 'platform');

CREATE POLICY members_read ON tenant_members FOR SELECT USING (
    app.is_manager(tenant_id) OR app.is_staff(tenant_id) OR app.is_worker(tenant_id)
    OR app.is_break_glass(tenant_id, 'booking:read') OR account_id = app.account_id());
CREATE POLICY members_owner ON tenant_members FOR ALL USING (app.is_owner(tenant_id));
CREATE POLICY members_admin ON tenant_members FOR ALL
    USING (app.is_manager(tenant_id) AND role = 'staff');

CREATE POLICY integrations_read ON tenant_integrations FOR SELECT USING (
    app.is_manager(tenant_id) OR app.is_worker(tenant_id) OR app.is_creating(tenant_id));
CREATE POLICY integrations_owner ON tenant_integrations FOR ALL USING (app.is_owner(tenant_id));
CREATE POLICY integrations_worker ON tenant_integrations FOR UPDATE USING (app.is_worker(tenant_id));

CREATE POLICY customers_self ON customers FOR ALL
    USING (app.scope() = 'customer' AND id = app.customer_id())
    WITH CHECK (app.scope() = 'customer' AND id = app.customer_id()
                AND account_id = app.account_id());
CREATE POLICY customers_login ON customers FOR SELECT USING (account_id = app.account_id()
    AND app.scope() = 'customer');
CREATE POLICY customers_of_tenant ON customers FOR SELECT USING (
    (app.is_manager(app.tenant_id()) OR app.is_worker(app.tenant_id()))
    AND EXISTS (SELECT 1 FROM tenant_customers tc
                 WHERE tc.tenant_id = app.tenant_id() AND tc.customer_id = customers.id));

CREATE POLICY crm_manage ON tenant_customers FOR ALL
    USING (app.is_manager(tenant_id) OR app.is_worker(tenant_id));
CREATE POLICY crm_create_read ON tenant_customers FOR SELECT
    USING (app.is_creating(tenant_id) AND customer_id = app.customer_id());
CREATE POLICY crm_create ON tenant_customers FOR INSERT
    WITH CHECK (app.is_creating(tenant_id) AND customer_id = app.customer_id());

CREATE POLICY grants_platform_read ON break_glass_grants FOR SELECT USING (
    app.scope() IN ('platform','break_glass') AND platform_admin_account_id = app.account_id());
-- Sin owner, la plataforma solo puede abrir una concesión amparada en una orden legal.
CREATE POLICY grants_platform_insert ON break_glass_grants FOR INSERT WITH CHECK (
    app.scope() = 'platform' AND platform_admin_account_id = app.account_id()
    AND approved_by_owner_id IS NULL);
CREATE POLICY grants_platform_revoke ON break_glass_grants FOR UPDATE
    USING (app.scope() = 'platform' AND platform_admin_account_id = app.account_id())
    WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY grants_manager_read ON break_glass_grants FOR SELECT USING (app.is_manager(tenant_id));
CREATE POLICY grants_owner_insert ON break_glass_grants FOR INSERT WITH CHECK (
    app.is_owner(tenant_id) AND approved_by_owner_id = app.account_id());
CREATE POLICY grants_owner_update ON break_glass_grants FOR UPDATE
    USING (app.is_owner(tenant_id))
    WITH CHECK (approved_by_owner_id = app.account_id() OR revoked_at IS NOT NULL);

-- ── Catálogo y agenda ────────────────────────────────────────────────────────
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['resources','services','service_addons',
        'service_resource_requirements','availability_rules','blackouts','external_busy_blocks']
    LOOP
        EXECUTE format($p$CREATE POLICY %1$s_read ON public.%1$I FOR SELECT USING (
            app.is_manager(tenant_id) OR app.is_staff(tenant_id) OR app.is_worker(tenant_id)
            OR app.is_creating(tenant_id) OR app.in_tenant('guest', tenant_id)
            OR app.is_break_glass(tenant_id, 'booking:read'))$p$, t);
        EXECUTE format($p$CREATE POLICY %1$s_manage ON public.%1$I FOR ALL
            USING (app.is_manager(tenant_id))$p$, t);
    END LOOP;
END $$;

-- SELECT ... FOR UPDATE exige política de UPDATE: permite bloquear la fila, no modificarla.
CREATE POLICY resources_lock ON resources FOR UPDATE
    USING (app.is_staff(tenant_id) OR app.is_worker(tenant_id) OR app.is_creating(tenant_id))
    WITH CHECK (false);

CREATE POLICY blackouts_own ON blackouts FOR ALL
    USING (app.is_staff(tenant_id) AND EXISTS (
        SELECT 1 FROM resources r WHERE r.tenant_id = blackouts.tenant_id
           AND r.id = blackouts.resource_id AND r.assigned_member_id = app.member_id()));

CREATE POLICY busy_worker ON external_busy_blocks FOR ALL USING (app.is_worker(tenant_id));
CREATE POLICY calendar_sync_manage ON calendar_sync_states FOR ALL
    USING (app.is_manager(tenant_id) OR app.is_worker(tenant_id));
CREATE POLICY next_availability_read ON tenant_next_availability FOR SELECT
    USING (app.is_manager(tenant_id));
CREATE POLICY next_availability_worker ON tenant_next_availability FOR ALL
    USING (app.is_worker(tenant_id));

-- ── Reservas ─────────────────────────────────────────────────────────────────
CREATE POLICY bookings_manage ON bookings FOR ALL
    USING (app.is_manager(tenant_id) OR app.is_worker(tenant_id));
CREATE POLICY bookings_staff_read ON bookings FOR SELECT
    USING (app.is_staff(tenant_id) AND app.staff_can_see_booking(id));
CREATE POLICY bookings_staff_update ON bookings FOR UPDATE
    USING (app.is_staff(tenant_id) AND app.staff_can_see_booking(id))
    WITH CHECK (app.is_staff(tenant_id) AND app.staff_can_see_booking(id)
                AND (app.can_approve() OR status NOT IN ('pending_payment','rejected')));
CREATE POLICY bookings_break_glass ON bookings FOR SELECT
    USING (app.is_break_glass(tenant_id, 'booking:read'));
CREATE POLICY bookings_customer_read ON bookings FOR SELECT
    USING (app.scope() = 'customer' AND customer_id = app.customer_id());
CREATE POLICY bookings_customer_cancel ON bookings FOR UPDATE
    USING (app.scope() = 'customer' AND customer_id = app.customer_id()
           AND status IN ('pending_approval','pending_payment','confirmed'))
    WITH CHECK (app.scope() = 'customer' AND customer_id = app.customer_id()
                AND status = 'cancelled_by_client');
CREATE POLICY bookings_guest_read ON bookings FOR SELECT
    USING (app.in_tenant('guest', tenant_id) AND id = app.booking_id());
CREATE POLICY bookings_guest_cancel ON bookings FOR UPDATE
    USING (app.in_tenant('guest', tenant_id) AND id = app.booking_id()
           AND status IN ('pending_approval','pending_payment','confirmed'))
    WITH CHECK (app.in_tenant('guest', tenant_id) AND id = app.booking_id()
                AND status = 'cancelled_by_client');
CREATE POLICY bookings_create_read ON bookings FOR SELECT
    USING (app.is_creating(tenant_id) AND id = app.booking_id());
CREATE POLICY bookings_create ON bookings FOR INSERT WITH CHECK (
    app.is_creating(tenant_id) AND id = app.booking_id()
    AND status IN ('pending_approval','pending_payment')
    AND (customer_id IS NULL OR customer_id = app.customer_id()));

CREATE POLICY items_manage ON booking_items FOR ALL
    USING (app.is_manager(tenant_id) OR app.is_worker(tenant_id));
CREATE POLICY items_read ON booking_items FOR SELECT USING (
    (app.is_staff(tenant_id) AND app.staff_can_see_booking(booking_id))
    OR app.own_booking(tenant_id, booking_id)
    OR (app.is_creating(tenant_id) AND booking_id = app.booking_id())
    OR app.is_break_glass(tenant_id, 'booking:read'));
CREATE POLICY items_create ON booking_items FOR INSERT
    WITH CHECK (app.is_creating(tenant_id) AND booking_id = app.booking_id());

-- Las asignaciones no tienen PII: la creación necesita ver la ocupación del local.
CREATE POLICY allocations_manage ON booking_allocations FOR ALL
    USING (app.is_manager(tenant_id) OR app.is_worker(tenant_id));
CREATE POLICY allocations_read ON booking_allocations FOR SELECT USING (
    app.is_creating(tenant_id)
    OR (app.is_staff(tenant_id) AND app.staff_may_use_resource(resource_id))
    OR app.own_booking(tenant_id, booking_id)
    OR app.is_break_glass(tenant_id, 'booking:read'));
CREATE POLICY allocations_create ON booking_allocations FOR INSERT
    WITH CHECK (app.is_creating(tenant_id) AND booking_id = app.booking_id());
CREATE POLICY allocations_staff_insert ON booking_allocations FOR INSERT WITH CHECK (
    app.is_staff(tenant_id) AND app.can_approve() AND app.staff_can_see_booking(booking_id)
    AND app.staff_may_use_resource(resource_id));
CREATE POLICY allocations_staff_update ON booking_allocations FOR UPDATE
    USING (app.is_staff(tenant_id) AND app.staff_can_see_booking(booking_id)
           AND app.staff_may_use_resource(resource_id))
    WITH CHECK (app.is_staff(tenant_id) AND app.staff_may_use_resource(resource_id)
                AND (app.can_approve() OR NOT holds_slot));
CREATE POLICY allocations_client_cancel ON booking_allocations FOR UPDATE
    USING (app.own_booking(tenant_id, booking_id) AND released_at IS NULL)
    WITH CHECK (app.own_booking(tenant_id, booking_id) AND NOT holds_slot
                AND released_reason = 'cancelled_by_client');

-- Notas sensibles y adjuntos.
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['booking_sensitive_notes','booking_attachments']
    LOOP
        EXECUTE format($p$CREATE POLICY %1$s_manage ON public.%1$I FOR ALL
            USING (app.is_manager(tenant_id) OR app.is_worker(tenant_id))$p$, t);
        EXECUTE format($p$CREATE POLICY %1$s_staff ON public.%1$I FOR ALL
            USING (app.is_staff(tenant_id) AND app.staff_can_see_booking(booking_id))$p$, t);
        EXECUTE format($p$CREATE POLICY %1$s_read ON public.%1$I FOR SELECT USING (
            app.own_booking(tenant_id, booking_id)
            OR (app.is_creating(tenant_id) AND booking_id = app.booking_id())
            OR app.is_break_glass(tenant_id, 'booking:sensitive_read'))$p$, t);
        EXECUTE format($p$CREATE POLICY %1$s_client_insert ON public.%1$I FOR INSERT WITH CHECK (
            app.own_booking(tenant_id, booking_id)
            OR (app.is_creating(tenant_id) AND booking_id = app.booking_id()))$p$, t);
    END LOOP;
END $$;

CREATE POLICY reschedule_manage ON reschedule_requests FOR ALL
    USING (app.is_manager(tenant_id) OR app.is_worker(tenant_id));
CREATE POLICY reschedule_staff_read ON reschedule_requests FOR SELECT
    USING (app.is_staff(tenant_id) AND app.staff_can_see_booking(booking_id));
CREATE POLICY reschedule_staff_resolve ON reschedule_requests FOR UPDATE
    USING (app.is_staff(tenant_id) AND app.can_approve() AND status = 'pending'
           AND app.staff_can_see_booking(booking_id))
    WITH CHECK (app.is_staff(tenant_id) AND status IN ('approved','rejected')
                AND origin <> 'staff_direct' AND reviewed_by_member_id = app.member_id()
                AND (status = 'rejected' OR app.keeps_professional(proposed_resource_ids)));
CREATE POLICY reschedule_client_read ON reschedule_requests FOR SELECT
    USING (app.own_booking(tenant_id, booking_id));
CREATE POLICY reschedule_client_request ON reschedule_requests FOR INSERT WITH CHECK (
    app.own_booking(tenant_id, booking_id) AND status = 'pending'
    AND origin IN ('client_request','tenant_cancelled_recovery')
    AND requested_by_member_id IS NULL AND reviewed_by_member_id IS NULL);
CREATE POLICY reschedule_client_withdraw ON reschedule_requests FOR UPDATE
    USING (app.own_booking(tenant_id, booking_id) AND status = 'pending')
    WITH CHECK (app.own_booking(tenant_id, booking_id) AND status = 'withdrawn'
                AND reviewed_by_member_id IS NULL);

CREATE POLICY consents_read ON booking_consents FOR SELECT USING (
    app.is_manager(tenant_id) OR app.is_worker(tenant_id)
    OR (app.is_staff(tenant_id) AND app.staff_can_see_booking(booking_id))
    OR app.own_booking(tenant_id, booking_id)
    OR (app.is_creating(tenant_id) AND booking_id = app.booking_id())
    OR app.is_break_glass(tenant_id, 'booking:read'));
CREATE POLICY consents_insert ON booking_consents FOR INSERT WITH CHECK (
    app.is_manager(tenant_id) OR app.is_worker(tenant_id)
    OR app.own_booking(tenant_id, booking_id)
    OR (app.is_creating(tenant_id) AND booking_id = app.booking_id()));

-- ── Pagos ────────────────────────────────────────────────────────────────────
CREATE POLICY payments_manage ON payments FOR ALL
    USING (app.is_manager(tenant_id) OR app.is_worker(tenant_id));
-- Quien registra una falta del cliente debe poder retener el pago, y nada más.
CREATE POLICY payments_staff_read ON payments FOR SELECT
    USING (app.is_staff(tenant_id) AND app.staff_can_see_booking(booking_id));
CREATE POLICY payments_staff_forfeit ON payments FOR UPDATE
    USING (app.is_staff(tenant_id) AND app.staff_can_see_booking(booking_id) AND status = 'paid')
    WITH CHECK (app.is_staff(tenant_id) AND status = 'forfeited');
CREATE POLICY payments_client_read ON payments FOR SELECT
    USING (app.own_booking(tenant_id, booking_id));
CREATE POLICY payments_client_forfeit ON payments FOR UPDATE
    USING (app.own_booking(tenant_id, booking_id) AND status = 'paid')
    WITH CHECK (app.own_booking(tenant_id, booking_id) AND status = 'forfeited');
CREATE POLICY payments_create_read ON payments FOR SELECT
    USING (app.is_creating(tenant_id) AND booking_id = app.booking_id());
CREATE POLICY payments_create ON payments FOR INSERT WITH CHECK (
    app.is_creating(tenant_id) AND booking_id = app.booking_id() AND status = 'initiated');

CREATE POLICY webhook_events_worker ON payment_webhook_events FOR ALL
    USING (app.is_worker(tenant_id));
CREATE POLICY webhook_events_read ON payment_webhook_events FOR SELECT
    USING (app.is_manager(tenant_id));

CREATE POLICY refunds_manage ON refund_records FOR ALL
    USING (app.is_manager(tenant_id) OR app.is_worker(tenant_id));
-- Quien aprueba un reagendamiento debe ver si la cita ya fue reembolsada.
CREATE POLICY refunds_staff_read ON refund_records FOR SELECT
    USING (app.is_staff(tenant_id) AND app.staff_can_see_booking(booking_id));
CREATE POLICY refunds_client_read ON refund_records FOR SELECT
    USING (app.own_booking(tenant_id, booking_id));

-- ── Privacidad ───────────────────────────────────────────────────────────────
CREATE POLICY privacy_consents_read ON privacy_consents FOR SELECT USING (
    app.is_manager(tenant_id) OR app.is_worker(tenant_id)
    OR (app.scope() = 'customer' AND account_id = app.account_id())
    OR app.own_booking(tenant_id, booking_id));
CREATE POLICY privacy_consents_insert ON privacy_consents FOR INSERT WITH CHECK (
    app.is_manager(tenant_id) OR app.is_worker(tenant_id)
    OR (app.scope() = 'customer' AND account_id = app.account_id())
    OR app.own_booking(tenant_id, booking_id)
    OR (app.is_creating(tenant_id) AND booking_id = app.booking_id()));

CREATE POLICY dsr_manage ON data_subject_requests FOR ALL
    USING (app.is_manager(tenant_id) OR app.is_worker(tenant_id)
           OR (app.scope() = 'platform' AND tenant_id IS NULL));
CREATE POLICY dsr_customer_read ON data_subject_requests FOR SELECT
    USING (app.scope() = 'customer' AND account_id = app.account_id());
CREATE POLICY dsr_customer_insert ON data_subject_requests FOR INSERT WITH CHECK (
    app.scope() = 'customer' AND account_id = app.account_id() AND status = 'received');

CREATE POLICY retention_read ON retention_policies FOR SELECT USING (
    tenant_id IS NULL OR app.is_manager(tenant_id) OR app.is_worker(tenant_id));
CREATE POLICY retention_manage ON retention_policies FOR ALL USING (
    app.is_manager(tenant_id) OR (app.scope() = 'platform' AND tenant_id IS NULL));

-- ── Auditoría, mensajería y outbox ───────────────────────────────────────────
CREATE POLICY chain_read ON audit_chain_heads FOR SELECT USING (app.may_record(tenant_id));
CREATE POLICY chain_insert ON audit_chain_heads FOR INSERT WITH CHECK (app.may_record(tenant_id));
CREATE POLICY chain_update ON audit_chain_heads FOR UPDATE USING (app.may_record(tenant_id));

CREATE POLICY audit_read ON audit_events FOR SELECT USING (
    app.is_manager(tenant_id) OR app.is_worker(tenant_id)
    OR app.is_break_glass(tenant_id, 'audit:read')
    OR (app.scope() = 'platform' AND tenant_id IS NULL));
CREATE POLICY audit_insert ON audit_events FOR INSERT WITH CHECK (
    app.may_record(tenant_id)
    AND (app.scope() <> 'break_glass' OR break_glass_grant_id = app.break_glass_grant_id()));

CREATE POLICY whatsapp_worker ON whatsapp_sessions FOR ALL USING (
    app.scope() = 'system_worker' AND tenant_id IS NOT DISTINCT FROM app.tenant_id());

CREATE POLICY outbox_insert ON outbox_jobs FOR INSERT WITH CHECK (app.may_record(tenant_id));
CREATE POLICY outbox_worker ON outbox_jobs FOR ALL USING (
    app.scope() = 'system_worker' AND tenant_id IS NOT DISTINCT FROM app.tenant_id());

-- ── Funciones SECURITY DEFINER mínimas ───────────────────────────────────────
CREATE POLICY bookings_expiry_read ON bookings FOR SELECT TO app_migrator USING (
    status IN ('pending_payment','expired') AND hold_expires_at <= now());
CREATE POLICY bookings_expiry_update ON bookings FOR UPDATE TO app_migrator
    USING (tenant_id = app.tenant_id() AND status = 'pending_payment' AND hold_expires_at <= now())
    WITH CHECK (tenant_id = app.tenant_id() AND status = 'expired');
CREATE POLICY allocations_expiry_read ON booking_allocations FOR SELECT TO app_migrator
    USING (tenant_id = app.tenant_id());
CREATE POLICY allocations_expiry_update ON booking_allocations FOR UPDATE TO app_migrator
    USING (tenant_id = app.tenant_id())
    WITH CHECK (tenant_id = app.tenant_id() AND NOT holds_slot AND released_reason = 'expired');
CREATE POLICY outbox_discovery ON outbox_jobs FOR SELECT TO app_migrator
    USING (status = 'pending');

-- Vence solo los holds ya expirados del local en contexto.
CREATE FUNCTION app.expire_stale_holds() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE expired integer;
BEGIN
    IF app.tenant_id() IS NULL OR app.scope() IS NULL
       OR app.scope() NOT IN ('tenant','booking_create','system_worker') THEN
        RAISE EXCEPTION 'contexto sin permiso para vencer holds'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    WITH gone AS (
        UPDATE bookings SET status = 'expired', updated_at = now()
         WHERE tenant_id = app.tenant_id() AND status = 'pending_payment'
           AND hold_expires_at <= now()
        RETURNING id
    ), released AS (
        UPDATE booking_allocations a
           SET holds_slot = false, released_at = now(), released_reason = 'expired'
          FROM gone
         WHERE a.tenant_id = app.tenant_id() AND a.booking_id = gone.id AND a.holds_slot
    )
    SELECT count(*) INTO expired FROM gone;
    RETURN expired;
END $$;

-- Solo identificadores de locales con trabajo pendiente.
CREATE FUNCTION app.tenants_with_pending_work() RETURNS SETOF uuid
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT tenant_id FROM outbox_jobs
     WHERE app.scope() = 'system_worker' AND status = 'pending' AND run_at <= now()
       AND tenant_id IS NOT NULL
    UNION
    SELECT tenant_id FROM bookings
     WHERE app.scope() = 'system_worker' AND status = 'pending_payment' AND hold_expires_at <= now()
$$;

-- ── Directorio público ───────────────────────────────────────────────────────
CREATE POLICY tenants_public ON tenants FOR SELECT TO app_migrator
    USING (is_published AND status = 'active');
CREATE POLICY services_public ON services FOR SELECT TO app_migrator USING (
    is_active AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = services.tenant_id
                             AND t.is_published AND t.status = 'active'));
CREATE POLICY addons_public ON service_addons FOR SELECT TO app_migrator USING (
    is_active AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = service_addons.tenant_id
                             AND t.is_published AND t.status = 'active'));
CREATE POLICY resources_public ON resources FOR SELECT TO app_migrator USING (
    is_active AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = resources.tenant_id
                             AND t.is_published AND t.status = 'active'));
CREATE POLICY next_availability_public ON tenant_next_availability FOR SELECT TO app_migrator
    USING (EXISTS (SELECT 1 FROM tenants t WHERE t.id = tenant_next_availability.tenant_id
                      AND t.is_published AND t.status = 'active'));

-- Los filtros se repiten en cada vista: el dueño también evalúa las políticas del contexto
-- de la sesión y, sin ellos, un propietario vería aquí su local sin publicar.
CREATE VIEW public_tenant_catalog WITH (security_invoker = false, security_barrier = true) AS
    SELECT id, slug, name, category, description, address, commune, region, timezone, location,
           ST_Y(location::geometry) AS lat, ST_X(location::geometry) AS lng
      FROM tenants WHERE is_published AND status = 'active';

CREATE VIEW public_services WITH (security_invoker = false, security_barrier = true) AS
    SELECT s.id, s.tenant_id, s.name, s.description, s.duration_mode, s.min_duration_min,
           s.max_duration_min, s.step_min, s.price_clp, s.deposit_type, s.deposit_value,
           s.allow_full_payment, s.requires_approval, s.requires_age_consent,
           s.allows_reference_images, s.max_reference_images, s.may_collect_sensitive_data
      FROM services s JOIN tenants t ON t.id = s.tenant_id
     WHERE s.is_active AND t.is_published AND t.status = 'active';

CREATE VIEW public_service_addons WITH (security_invoker = false, security_barrier = true) AS
    SELECT a.id, a.tenant_id, a.service_id, a.name, a.duration_delta_min, a.price_delta_clp
      FROM service_addons a
      JOIN services s ON s.tenant_id = a.tenant_id AND s.id = a.service_id
      JOIN tenants t ON t.id = a.tenant_id
     WHERE a.is_active AND s.is_active AND t.is_published AND t.status = 'active';

CREATE VIEW public_resources WITH (security_invoker = false, security_barrier = true) AS
    SELECT r.id, r.tenant_id, r.resource_type, r.public_name, r.public_avatar_url
      FROM resources r JOIN tenants t ON t.id = r.tenant_id
     WHERE r.is_active AND t.is_published AND t.status = 'active';

CREATE FUNCTION get_public_tenant_by_slug(p_slug text) RETURNS SETOF public_tenant_catalog
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS
$$ SELECT * FROM public_tenant_catalog WHERE slug = p_slug $$;

-- El filtro por ventana de disponibilidad se agrega en la Fase 5.
CREATE FUNCTION search_public_tenants(
    p_category text DEFAULT NULL, p_commune text DEFAULT NULL, p_region text DEFAULT NULL,
    p_query text DEFAULT NULL, p_lat double precision DEFAULT NULL,
    p_lng double precision DEFAULT NULL, p_radius_m double precision DEFAULT NULL,
    p_limit integer DEFAULT 20, p_offset integer DEFAULT 0
) RETURNS SETOF public_tenant_catalog
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT c.* FROM public_tenant_catalog c
     WHERE (p_category IS NULL OR c.category = p_category)
       AND (p_commune IS NULL OR c.commune = p_commune)
       AND (p_region IS NULL OR c.region = p_region)
       AND (p_query IS NULL OR c.name % p_query
            OR EXISTS (SELECT 1 FROM public_services s
                        WHERE s.tenant_id = c.id AND s.name % p_query)
            OR EXISTS (SELECT 1 FROM public_service_addons a
                        WHERE a.tenant_id = c.id AND a.name % p_query))
       AND (p_radius_m IS NULL OR p_lat IS NULL OR p_lng IS NULL
            OR ST_DWithin(c.location, ST_MakePoint(p_lng, p_lat)::geography, p_radius_m))
     ORDER BY CASE WHEN p_lat IS NOT NULL AND p_lng IS NOT NULL
                   THEN ST_Distance(c.location, ST_MakePoint(p_lng, p_lat)::geography) END,
              c.name
     LIMIT LEAST(GREATEST(p_limit, 0), 100) OFFSET GREATEST(p_offset, 0)
$$;

-- ── Append-only ──────────────────────────────────────────────────────────────
CREATE FUNCTION app.forbid_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'la tabla % es append-only', TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END $$;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['audit_events','booking_consents','privacy_consents']
    LOOP
        EXECUTE format('CREATE TRIGGER %1$s_append_only BEFORE UPDATE OR DELETE ON public.%1$I
                        FOR EACH ROW EXECUTE FUNCTION app.forbid_mutation()', t);
        EXECUTE format('CREATE TRIGGER %1$s_no_truncate BEFORE TRUNCATE ON public.%1$I
                        FOR EACH STATEMENT EXECUTE FUNCTION app.forbid_mutation()', t);
    END LOOP;
END $$;

-- ── Bloqueo de columnas ─────────────────────────────────────────────────────
-- RLS decide qué filas se tocan; esto decide qué columnas. Argumentos del trigger:
-- primero las columnas inmutables para todos, después 'actor:columnas permitidas'.
-- Un actor con '*:' definido queda limitado a lo que liste.
CREATE FUNCTION app.guard_columns() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    actor text := CASE
        WHEN app.scope() IN ('customer','guest') THEN 'client'
        WHEN app.scope() = 'tenant' THEN app.member_role()
        ELSE app.scope()
    END;
    changed text[];
    rule text;
    extra text[];
BEGIN
    SELECT array_agg(n.key) INTO changed
      FROM jsonb_each(to_jsonb(NEW)) n
     WHERE n.value IS DISTINCT FROM to_jsonb(OLD) -> n.key;
    IF changed IS NULL THEN
        RETURN NEW;
    END IF;

    extra := ARRAY(SELECT unnest(changed) INTERSECT
                   SELECT unnest(string_to_array(TG_ARGV[0], ',')));
    FOR i IN 1 .. TG_NARGS - 1 LOOP
        rule := TG_ARGV[i];
        IF split_part(rule, ':', 1) = actor THEN
            extra := extra || ARRAY(SELECT unnest(changed) EXCEPT
                                    SELECT unnest(string_to_array(split_part(rule, ':', 2), ',')));
        END IF;
    END LOOP;

    IF cardinality(extra) > 0 THEN
        RAISE EXCEPTION 'columnas protegidas en %: %', TG_TABLE_NAME, array_to_string(extra, ', ')
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER bookings_guard_columns BEFORE UPDATE ON bookings FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,tenant_id,service_id,channel,subject_key_id,total_price_clp,deposit_amount_clp,amount_due_now_clp,currency,payment_mode,idempotency_key,created_at',
        'client:status,updated_at',
        'staff:status,hold_expires_at,approved_by_member_id,requested_start_at,requested_end_at,updated_at');

CREATE TRIGGER allocations_guard_columns BEFORE UPDATE ON booking_allocations FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,tenant_id,booking_id,resource_id,allocation_mode,service_range,blocked_range,seats_reserved',
        'client:holds_slot,released_at,released_reason',
        'staff:holds_slot,released_at,released_reason');

CREATE TRIGGER payments_guard_columns BEFORE UPDATE ON payments FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,tenant_id,booking_id,provider,payment_type,amount_clp,idempotency_key,created_at',
        'client:status,forfeited_at,updated_at',
        'staff:status,forfeited_at,updated_at');

CREATE TRIGGER refunds_guard_columns BEFORE UPDATE ON refund_records FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,tenant_id,payment_id,booking_id,amount_clp,reason,created_at');

CREATE TRIGGER reschedule_guard_columns BEFORE UPDATE ON reschedule_requests FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,tenant_id,booking_id,origin,proposed_start_at,proposed_end_at,proposed_resource_ids,reason,requested_by_customer_id,requested_by_member_id,created_at',
        'client:status',
        'staff:status,reviewed_by_member_id,reviewed_at,resolution_notes');

CREATE TRIGGER notes_guard_columns BEFORE UPDATE ON booking_sensitive_notes FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,tenant_id,booking_id,created_by_account_id,created_at',
        'staff:content_enc,updated_at');

CREATE TRIGGER attachments_guard_columns BEFORE UPDATE ON booking_attachments FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,tenant_id,booking_id,storage_key,created_at',
        'staff:status,deleted_at');

-- Publicar y aceptar el DPA es del owner; suspender, de la plataforma.
CREATE TRIGGER tenants_guard_columns BEFORE UPDATE ON tenants FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,created_at',
        'admin:name,slug,category,description,address,commune,region,location,timezone,default_hold_minutes,default_buffer_before_min,default_buffer_after_min,approval_payment_ttl_hours,updated_at',
        'owner:name,slug,category,description,address,commune,region,location,timezone,default_hold_minutes,default_buffer_before_min,default_buffer_after_min,approval_payment_ttl_hours,updated_at,dpa_version_accepted,dpa_accepted_at,dpa_accepted_by_account_id,onboarding_status,is_published',
        'platform:status,subscription_status,updated_at');

-- Una concesión break-glass no se amplía ni se extiende: se revoca y se pide otra.
CREATE TRIGGER grants_guard_columns BEFORE UPDATE ON break_glass_grants FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,platform_admin_account_id,tenant_id,ticket_ref,reason,legal_order_ref,scopes,starts_at,expires_at,created_at',
        'platform:revoked_at',
        'owner:revoked_at,approved_by_owner_id');

-- ── Privilegios ──────────────────────────────────────────────────────────────
GRANT USAGE ON SCHEMA app TO app_runtime;
REVOKE EXECUTE ON FUNCTION app.expire_stale_holds(), app.tenants_with_pending_work(),
    get_public_tenant_by_slug(text),
    search_public_tenants(text, text, text, text, double precision, double precision,
                          double precision, integer, integer)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.expire_stale_holds(), app.tenants_with_pending_work(),
    get_public_tenant_by_slug(text),
    search_public_tenants(text, text, text, text, double precision, double precision,
                          double precision, integer, integer)
    TO app_runtime;

DO $$
DECLARE t text;
BEGIN
    -- Solo las tablas propias (excluye las de extensiones y la de control de sqlx).
    FOR t IN SELECT tablename FROM pg_tables
              WHERE schemaname = 'public' AND tableowner = current_user
                AND tablename <> '_sqlx_migrations'
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO app_runtime', t);
    END LOOP;
END $$;

GRANT SELECT ON public_tenant_catalog, public_services, public_service_addons, public_resources
    TO app_runtime;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events, booking_consents, privacy_consents FROM app_runtime;
-- Los ítems son la foto de lo contratado.
REVOKE UPDATE ON booking_items FROM app_runtime;
REVOKE DELETE ON booking_allocations, payments, refund_records, payment_webhook_events,
    audit_chain_heads, encryption_keys FROM app_runtime;
-- Dar de alta administradores de plataforma es una operación fuera de la aplicación.
REVOKE INSERT, UPDATE, DELETE ON platform_admins FROM app_runtime;
