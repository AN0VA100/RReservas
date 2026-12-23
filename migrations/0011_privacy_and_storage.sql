-- Fase 6: adjuntos, derechos ARSOP, *crypto-shredding* y retención (SPEC §8 y §9).

-- ── Solicitudes ARSOP ───────────────────────────────────────────────────────
-- Un invitado no tiene cuenta: su solicitud apunta a la reserva.
ALTER TABLE data_subject_requests ADD COLUMN subject_booking_id UUID NULL;
ALTER TABLE data_subject_requests ADD CONSTRAINT dsr_booking_fk
    FOREIGN KEY (tenant_id, subject_booking_id) REFERENCES bookings(tenant_id, id);
ALTER TABLE data_subject_requests ADD CONSTRAINT dsr_booking_needs_tenant
    CHECK (subject_booking_id IS NULL OR tenant_id IS NOT NULL);

-- Worker sin local: solicitudes de la cuenta global.
CREATE POLICY dsr_system ON data_subject_requests FOR ALL USING (
    app.scope() = 'system_worker' AND app.tenant_id() IS NULL AND tenant_id IS NULL);

-- Una revocación por consentimiento.
CREATE UNIQUE INDEX uq_privacy_consent_supersedes ON privacy_consents (supersedes_id)
    WHERE supersedes_id IS NOT NULL;

-- ── Adjuntos ────────────────────────────────────────────────────────────────
-- Confirmar la subida es del titular de la cita.
CREATE POLICY booking_attachments_client_confirm ON booking_attachments FOR UPDATE
    USING (app.own_booking(tenant_id, booking_id) AND status IN ('pending_upload','processing'))
    WITH CHECK (app.own_booking(tenant_id, booking_id)
                AND status IN ('pending_upload','processing','ready','rejected'));

DROP TRIGGER attachments_guard_columns ON booking_attachments;
CREATE TRIGGER attachments_guard_columns BEFORE UPDATE ON booking_attachments FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,tenant_id,booking_id,storage_key,created_at',
        'client:status,mime_type,size_bytes,width_px,height_px,sha256,deleted_at',
        'staff:status,deleted_at');

-- El cliente global consulta los límites de imágenes del servicio que reservó.
CREATE POLICY services_of_customer ON services FOR SELECT USING (
    app.scope() = 'customer' AND EXISTS (
        SELECT 1 FROM bookings b
         WHERE b.tenant_id = services.tenant_id AND b.service_id = services.id
           AND b.customer_id = app.customer_id()));

-- ── Supresión ───────────────────────────────────────────────────────────────
-- El motivo de un reagendamiento es texto libre del titular: solo el worker lo borra.
DROP TRIGGER reschedule_guard_columns ON reschedule_requests;
CREATE TRIGGER reschedule_guard_columns BEFORE UPDATE ON reschedule_requests FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,tenant_id,booking_id,origin,proposed_start_at,proposed_end_at,proposed_resource_ids,requested_by_customer_id,requested_by_member_id,created_at',
        'client:status',
        'staff:status,reviewed_by_member_id,reviewed_at,resolution_notes',
        'admin:status,reviewed_by_member_id,reviewed_at,resolution_notes',
        'owner:status,reviewed_by_member_id,reviewed_at,resolution_notes');

-- Quien vuelve a reservar tras una supresión estrena clave en ese local.
CREATE POLICY crm_rekey ON tenant_customers FOR UPDATE
    USING (app.is_creating(tenant_id) AND customer_id = app.customer_id()
           AND EXISTS (SELECT 1 FROM encryption_keys k
                        WHERE k.id = key_id AND k.shredded_at IS NOT NULL))
    WITH CHECK (app.is_creating(tenant_id) AND customer_id = app.customer_id());

-- ── Retención ───────────────────────────────────────────────────────────────
-- El máximo de un local es siempre el global: no puede ampliarlo.
CREATE FUNCTION app.retention_bounds() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_id IS NOT NULL THEN
        SELECT p.max_allowed_days INTO NEW.max_allowed_days FROM public.retention_policies p
         WHERE p.tenant_id IS NULL AND p.data_category = NEW.data_category;
        IF NEW.max_allowed_days IS NULL THEN
            RAISE EXCEPTION 'categoría sin política global' USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER retention_policies_bounds BEFORE INSERT OR UPDATE ON retention_policies
    FOR EACH ROW EXECUTE FUNCTION app.retention_bounds();

-- Valores provisionales, a validar con asesoría legal. `audit_logs` y `accounting_records`
-- no llevan política: nunca se borran automáticamente.
SELECT set_config('app.scope', 'platform', true);
INSERT INTO retention_policies (id, tenant_id, data_category, retention_days, max_allowed_days)
VALUES (gen_random_uuid(), NULL, 'reference_attachments', 30, 180),
       (gen_random_uuid(), NULL, 'sensitive_notes', 180, 730),
       (gen_random_uuid(), NULL, 'expired_drafts', 7, 30),
       (gen_random_uuid(), NULL, 'whatsapp_sessions', 1, 7);
SELECT set_config('app.scope', '', true);

-- ── Descubrimiento de trabajo (solo identificadores) ────────────────────────
CREATE POLICY tenants_worker_discovery ON tenants FOR SELECT TO app_migrator
    USING (app.scope() = 'system_worker');
CREATE POLICY outbox_privacy_discovery ON outbox_jobs FOR SELECT TO app_migrator
    USING (job_type LIKE 'privacy.%');

CREATE FUNCTION app.tenants_for_retention() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT id FROM tenants WHERE app.scope() = 'system_worker' ORDER BY id
$$;

CREATE FUNCTION app.tenants_with_privacy_work() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT DISTINCT tenant_id FROM outbox_jobs
     WHERE app.scope() = 'system_worker' AND job_type LIKE 'privacy.%' AND tenant_id IS NOT NULL
       AND ((status = 'pending' AND run_at <= now())
            OR (status = 'processing' AND locked_at < now() - interval '5 minutes'))
$$;

REVOKE EXECUTE ON FUNCTION app.tenants_for_retention(), app.tenants_with_privacy_work()
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.tenants_for_retention(), app.tenants_with_privacy_work()
    TO app_runtime;
