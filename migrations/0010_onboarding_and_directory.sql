-- Fase 5: proyector `tenant_next_availability` y búsqueda del directorio por ventana.

-- ── Cola del proyector ──────────────────────────────────────────────────────
-- Un solo job por local: los cambios se acumulan hasta que vence `run_at`.
CREATE POLICY outbox_availability_read ON outbox_jobs FOR SELECT TO app_migrator
    USING (job_type = 'availability.recompute');
CREATE POLICY outbox_availability_insert ON outbox_jobs FOR INSERT TO app_migrator
    WITH CHECK (job_type = 'availability.recompute');
CREATE POLICY outbox_availability_update ON outbox_jobs FOR UPDATE TO app_migrator
    USING (job_type = 'availability.recompute')
    WITH CHECK (job_type = 'availability.recompute');

CREATE FUNCTION app.queue_availability(t uuid, delay interval) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    INSERT INTO outbox_jobs AS j (id, tenant_id, job_type, dedupe_key, payload, status, run_at)
    VALUES (gen_random_uuid(), t, 'availability.recompute', 'availability.recompute:' || t,
            jsonb_build_object('tenant_id', t), 'pending', now() + delay)
    ON CONFLICT (dedupe_key) DO UPDATE SET
        status = 'pending', attempts = 0, locked_at = NULL, locked_by = NULL, last_error = NULL,
        -- Un job ya pendiente no se posterga: un local muy activo nunca quedaría sin recálculo.
        run_at = CASE WHEN j.status = 'pending' THEN LEAST(j.run_at, excluded.run_at)
                      ELSE excluded.run_at END,
        updated_at = now()
$$;

CREATE FUNCTION app.availability_changed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE changed jsonb;
BEGIN
    IF TG_OP = 'DELETE' THEN
        changed := to_jsonb(OLD);
    ELSE
        changed := to_jsonb(NEW);
    END IF;
    PERFORM app.queue_availability(
        COALESCE(changed ->> 'tenant_id', changed ->> 'id')::uuid, interval '5 seconds');
    RETURN NULL;
END $$;

-- Diferidos: la fila del job se bloquea al confirmar, después de todos los demás candados,
-- así no puede formar un interbloqueo con la cadena de auditoría ni con los recursos.
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['bookings','booking_allocations','availability_rules','blackouts',
        'external_busy_blocks','services','service_resource_requirements','resources']
    LOOP
        EXECUTE format('CREATE CONSTRAINT TRIGGER %1$s_availability
            AFTER INSERT OR UPDATE OR DELETE ON public.%1$I DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW EXECUTE FUNCTION app.availability_changed()', t);
    END LOOP;
END $$;

CREATE CONSTRAINT TRIGGER tenants_availability
    AFTER UPDATE OF timezone, default_buffer_before_min, default_buffer_after_min,
        is_published, status
    ON tenants DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.availability_changed();

-- Cron diario y refresco de "hoy": encola los locales publicados cuyo horizonte quedó corto
-- (cambió el día local) o cuya primera hora libre ya pasó. Es idempotente.
CREATE FUNCTION app.schedule_availability(horizon_days int) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF app.scope() IS DISTINCT FROM 'system_worker' THEN
        RAISE EXCEPTION 'contexto sin permiso' USING ERRCODE = 'insufficient_privilege';
    END IF;
    PERFORM app.queue_availability(t.id, interval '0')
      FROM tenants t
     WHERE t.is_published AND t.status = 'active'
       AND (NOT EXISTS (SELECT 1 FROM tenant_next_availability n
                         WHERE n.tenant_id = t.id
                           AND n.local_date =
                               (now() AT TIME ZONE t.timezone)::date + (horizon_days - 1))
            OR EXISTS (SELECT 1 FROM tenant_next_availability n
                        WHERE n.tenant_id = t.id
                          AND n.local_date = (now() AT TIME ZONE t.timezone)::date
                          AND n.earliest_slot_at <= now()))
       AND NOT EXISTS (SELECT 1 FROM outbox_jobs j
                        WHERE j.dedupe_key = 'availability.recompute:' || t.id
                          AND j.status <> 'done');
END $$;

-- Solo identificadores. Incluye los que quedaron tomados por un proceso caído.
CREATE FUNCTION app.tenants_with_due_availability() RETURNS SETOF uuid
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT tenant_id FROM outbox_jobs
     WHERE app.scope() = 'system_worker' AND job_type = 'availability.recompute'
       AND tenant_id IS NOT NULL
       AND ((status = 'pending' AND run_at <= now())
            OR (status = 'processing' AND locked_at < now() - interval '5 minutes'))
$$;

-- ── Directorio público ──────────────────────────────────────────────────────
DROP FUNCTION search_public_tenants(text, text, text, text, double precision, double precision,
                                    double precision, integer, integer);

-- `p_from_day` / `p_to_day`: días a partir del "hoy" de cada local (NULL = sin filtro).
CREATE FUNCTION search_public_tenants(
    p_category text DEFAULT NULL, p_commune text DEFAULT NULL, p_region text DEFAULT NULL,
    p_query text DEFAULT NULL, p_lat double precision DEFAULT NULL,
    p_lng double precision DEFAULT NULL, p_radius_m double precision DEFAULT NULL,
    p_from_day integer DEFAULT NULL, p_to_day integer DEFAULT NULL,
    p_limit integer DEFAULT 20, p_offset integer DEFAULT 0
) RETURNS TABLE (
    id uuid, slug text, name text, category text, description text, address text,
    commune text, region text, timezone text, lat double precision, lng double precision,
    distance_m double precision, next_slot_at timestamptz
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT c.id, c.slug, c.name, c.category, c.description, c.address, c.commune, c.region,
           c.timezone, c.lat, c.lng,
           CASE WHEN p_lat IS NOT NULL AND p_lng IS NOT NULL
                THEN ST_Distance(c.location, ST_MakePoint(p_lng, p_lat)::geography) END,
           (SELECT min(n.earliest_slot_at) FROM tenant_next_availability n
             WHERE n.tenant_id = c.id AND n.has_available_slot AND n.earliest_slot_at > now()
               AND (p_from_day IS NULL OR n.local_date BETWEEN
                        (now() AT TIME ZONE c.timezone)::date + p_from_day
                    AND (now() AT TIME ZONE c.timezone)::date + p_to_day))
      FROM public_tenant_catalog c
     WHERE (p_category IS NULL OR c.category = p_category)
       AND (p_commune IS NULL OR lower(c.commune) = lower(p_commune))
       AND (p_region IS NULL OR lower(c.region) = lower(p_region))
       AND (p_query IS NULL OR c.name % p_query OR p_query <% c.name
            OR EXISTS (SELECT 1 FROM public_services s
                        WHERE s.tenant_id = c.id AND (s.name % p_query OR p_query <% s.name))
            OR EXISTS (SELECT 1 FROM public_service_addons a
                        WHERE a.tenant_id = c.id AND (a.name % p_query OR p_query <% a.name)))
       AND (p_radius_m IS NULL OR p_lat IS NULL OR p_lng IS NULL
            OR ST_DWithin(c.location, ST_MakePoint(p_lng, p_lat)::geography, p_radius_m))
       AND (p_from_day IS NULL OR EXISTS (
            SELECT 1 FROM tenant_next_availability n
             WHERE n.tenant_id = c.id AND n.has_available_slot
               AND n.local_date BETWEEN (now() AT TIME ZONE c.timezone)::date + p_from_day
                                    AND (now() AT TIME ZONE c.timezone)::date + p_to_day))
     ORDER BY 12 NULLS LAST, c.name, c.id
     LIMIT LEAST(GREATEST(p_limit, 0), 100) OFFSET GREATEST(p_offset, 0)
$$;

REVOKE EXECUTE ON FUNCTION
    app.queue_availability(uuid, interval), app.availability_changed(),
    app.schedule_availability(int), app.tenants_with_due_availability(),
    search_public_tenants(text, text, text, text, double precision, double precision,
                          double precision, integer, integer, integer, integer)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    app.schedule_availability(int), app.tenants_with_due_availability(),
    search_public_tenants(text, text, text, text, double precision, double precision,
                          double precision, integer, integer, integer, integer)
    TO app_runtime;
