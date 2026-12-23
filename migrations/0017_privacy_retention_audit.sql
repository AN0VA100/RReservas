-- Auditoría 2026-12: retención del contacto de invitados (M-09), limpieza técnica (M-10),
-- revocación que corta la lectura (M-13), borrado de archivos en cola (M-02) y verificación de
-- la auditoría (M-14).

-- ── Contacto de invitados: 12 meses después de la cita ──────────────────────
ALTER TABLE retention_policies DROP CONSTRAINT retention_policies_data_category_check;
ALTER TABLE retention_policies ADD CONSTRAINT retention_policies_data_category_check
    CHECK (data_category IN ('reference_attachments','sensitive_notes','expired_drafts',
        'whatsapp_sessions','guest_contacts','audit_logs','accounting_records'));
SELECT set_config('app.scope', 'platform', true);
INSERT INTO retention_policies (id, tenant_id, data_category, retention_days, max_allowed_days)
VALUES (gen_random_uuid(), NULL, 'guest_contacts', 365, 365);
SELECT set_config('app.scope', '', true);

-- ── Quien lee datos sensibles comprueba que el consentimiento siga vigente ──
CREATE POLICY privacy_consents_staff_read ON privacy_consents FOR SELECT USING (
    (app.is_staff(tenant_id) AND app.staff_can_see_booking(booking_id))
    OR app.is_break_glass(tenant_id, 'booking:sensitive_read'));

-- ── Limpieza técnica, sin datos de negocio ──────────────────────────────────
CREATE POLICY outbox_purge ON outbox_jobs FOR DELETE TO app_migrator
    USING (app.scope() = 'system_worker' AND status IN ('done','dead_letter'));
CREATE POLICY outbox_purge_read ON outbox_jobs FOR SELECT TO app_migrator
    USING (app.scope() = 'system_worker' AND status IN ('done','dead_letter'));
CREATE POLICY webhook_events_purge ON payment_webhook_events FOR DELETE TO app_migrator
    USING (app.scope() = 'system_worker');
CREATE POLICY webhook_events_purge_read ON payment_webhook_events FOR SELECT TO app_migrator
    USING (app.scope() = 'system_worker');
CREATE INDEX idx_outbox_finished ON outbox_jobs (updated_at)
    WHERE status IN ('done','dead_letter');

CREATE FUNCTION app.purge_technical() RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE total bigint := 0; n bigint;
BEGIN
    IF app.scope() IS DISTINCT FROM 'system_worker' THEN
        RAISE EXCEPTION 'solo el worker' USING ERRCODE = 'insufficient_privilege';
    END IF;
    DELETE FROM auth_sessions WHERE expires_at < now() - interval '30 days';
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM account_tokens WHERE expires_at < now() - interval '7 days';
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM login_throttles WHERE updated_at < now() - interval '1 day';
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM whatsapp_inbound_events WHERE expires_at < now();
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM outbox_jobs WHERE status = 'done' AND updated_at < now() - interval '30 days';
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM outbox_jobs
     WHERE status = 'dead_letter' AND updated_at < now() - interval '90 days';
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM payment_webhook_events WHERE processed_at < now() - interval '24 months';
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    RETURN total;
END $$;

-- ── Mensajes de WhatsApp a medio procesar (B-21) ────────────────────────────
-- Sin `processed_at`, un reintento de Meta posterior a una caída vuelve a tomarse.
ALTER TABLE whatsapp_inbound_events ADD COLUMN processed_at TIMESTAMPTZ NULL;

-- ── Sesiones de WhatsApp: su clave se va con ellas (B-20) ───────────────────
CREATE FUNCTION app.drop_session_key() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    -- `scope_id` es el de la sesión: nunca es la clave de una reserva o cuenta.
    DELETE FROM encryption_keys WHERE id = OLD.key_id AND scope_id = OLD.id;
    RETURN NULL;
END $$;
CREATE TRIGGER whatsapp_sessions_drop_key AFTER DELETE ON whatsapp_sessions
    FOR EACH ROW EXECUTE FUNCTION app.drop_session_key();

-- ── Cadenas de auditoría existentes ─────────────────────────────────────────
CREATE POLICY audit_heads_discovery ON audit_chain_heads FOR SELECT TO app_migrator
    USING (app.scope() = 'system_worker');
CREATE FUNCTION app.audit_scopes() RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT scope_key FROM audit_chain_heads
     WHERE app.scope() = 'system_worker' ORDER BY scope_key
$$;

REVOKE EXECUTE ON FUNCTION app.purge_technical(), app.audit_scopes(), app.drop_session_key()
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.purge_technical(), app.audit_scopes() TO app_runtime;

-- ── Google Calendar: ventana de 12 meses que avanza (B-11) ──────────────────
-- El token incremental conserva la ventana con que nació: se renueva una vez al mes.
ALTER TABLE calendar_sync_states ADD COLUMN full_synced_at TIMESTAMPTZ NULL;
