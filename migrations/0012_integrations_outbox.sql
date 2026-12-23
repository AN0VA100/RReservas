-- Fase 8: despachador de `outbox_jobs`, enlaces en correos y Google Calendar.

-- ── Enlace de gestión en correos ────────────────────────────────────────────
-- El hash sigue siendo lo que autentica; esta copia cifrada con la clave del titular solo sirve
-- para escribirle. Destruir la clave (supresión) la deja ilegible.
ALTER TABLE bookings ADD COLUMN manage_token_enc BYTEA NULL;

-- ── Calendario externo ──────────────────────────────────────────────────────
ALTER TABLE bookings ADD COLUMN external_calendar_state_id UUID NULL;
ALTER TABLE bookings ADD CONSTRAINT bookings_calendar_state_fk
    FOREIGN KEY (tenant_id, external_calendar_state_id)
    REFERENCES calendar_sync_states(tenant_id, id)
    ON DELETE SET NULL (external_calendar_state_id);
CREATE INDEX idx_bookings_external_event ON bookings (tenant_id, external_calendar_event_id)
    WHERE external_calendar_event_id IS NOT NULL;
-- Un solo calendario general por local y uno por recurso.
CREATE UNIQUE INDEX uq_calendar_general ON calendar_sync_states (tenant_id, provider)
    WHERE resource_id IS NULL;
CREATE UNIQUE INDEX uq_calendar_resource ON calendar_sync_states (tenant_id, provider, resource_id)
    WHERE resource_id IS NOT NULL;

-- ── Descubrimiento de trabajo (solo identificadores) ────────────────────────
-- `outbox_discovery` (0007) cubre los pendientes; faltan los que dejó un proceso caído.
CREATE POLICY outbox_stale_discovery ON outbox_jobs FOR SELECT TO app_migrator
    USING (status = 'processing' AND app.scope() = 'system_worker');
CREATE POLICY calendar_discovery ON calendar_sync_states FOR SELECT TO app_migrator
    USING (app.scope() = 'system_worker');

CREATE FUNCTION app.tenants_with_outbox_work(p_types text[]) RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT DISTINCT tenant_id FROM outbox_jobs
     WHERE app.scope() = 'system_worker' AND tenant_id IS NOT NULL AND job_type = ANY (p_types)
       AND ((status = 'pending' AND run_at <= now())
            OR (status = 'processing' AND locked_at < now() - interval '5 minutes'))
$$;

CREATE FUNCTION app.tenants_with_calendars() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT DISTINCT tenant_id FROM calendar_sync_states WHERE app.scope() = 'system_worker'
$$;

REVOKE EXECUTE ON FUNCTION app.tenants_with_outbox_work(text[]), app.tenants_with_calendars()
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.tenants_with_outbox_work(text[]), app.tenants_with_calendars()
    TO app_runtime;
