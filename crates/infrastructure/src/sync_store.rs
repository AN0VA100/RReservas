//! [`SyncStore`] sobre PostgreSQL. El worker escribe bloques externos; las reservas nunca se
//! tocan salvo para anotar dónde se publicaron.

use std::collections::HashSet;

use application::{
    AppError,
    audit::{AuditEntry, AuditMetadata},
    booking_ports::StoreResult,
    onboarding::{OnboardingContext, StoredIntegration},
    outbox::{JOB_CALENDAR_CONFLICT, JOB_CALENDAR_SYNC, JOB_CALENDAR_WATCH, NewJob},
    ports::WrappedKey,
    sync::*,
};
use domain::{BookingId, EncryptionKeyId, ResourceId, TenantId, types::ActorType};
use jiff_sqlx::ToSqlx;
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    app_error, audit,
    booking_store::{corrupt, parse, scope_of_key},
    db::{Scope, ScopedTx},
    outbox_store::{insert_once, worker_tx},
};

pub struct PgSyncStore {
    pool: PgPool,
}

impl PgSyncStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn member_tx(&self, c: OnboardingContext) -> Result<ScopedTx, AppError> {
        ScopedTx::begin(
            &self.pool,
            Scope::Tenant {
                tenant_id: c.staff.tenant_id,
                account_id: c.account_id,
                member_id: c.staff.member_id,
                role: c.staff.role,
                can_approve: c.staff.can_approve,
            },
        )
        .await
        .map_err(app_error)
    }
}

async fn states_of(conn: &mut PgConnection, tenant: Uuid) -> Result<Vec<SyncState>, AppError> {
    Ok(sqlx::query!(
        r#"SELECT id, resource_id, external_calendar_id, sync_token, watch_channel_id,
                  watch_resource_id,
                  watch_expires_at AS "watch_expires_at: jiff_sqlx::Timestamp",
                  last_synced_at AS "last_synced_at: jiff_sqlx::Timestamp",
                  full_synced_at AS "full_synced_at: jiff_sqlx::Timestamp"
             FROM calendar_sync_states WHERE tenant_id = $1 ORDER BY id"#,
        tenant,
    )
    .fetch_all(conn)
    .await
    .map_err(app_error)?
    .into_iter()
    .map(|r| SyncState {
        id: r.id,
        resource_id: r.resource_id.map(ResourceId::from_uuid),
        calendar_id: r.external_calendar_id,
        sync_token: r.sync_token,
        channel_id: r.watch_channel_id,
        watch_resource_id: r.watch_resource_id,
        watch_expires_at: r.watch_expires_at.map(jiff_sqlx::Timestamp::to_jiff),
        last_synced_at: r.last_synced_at.map(jiff_sqlx::Timestamp::to_jiff),
        full_synced_at: r.full_synced_at.map(jiff_sqlx::Timestamp::to_jiff),
    })
    .collect())
}

/// Citas confirmadas que pisa cada bloque externo: posición del bloque y reserva.
async fn conflicts_of(
    conn: &mut PgConnection,
    tenant: Uuid,
    resource: Option<Uuid>,
    from: &[jiff_sqlx::Timestamp],
    to: &[jiff_sqlx::Timestamp],
) -> Result<Vec<(usize, Uuid)>, AppError> {
    sqlx::query!(
        r#"SELECT DISTINCT e.n AS "n!", b.id
             FROM unnest($2::timestamptz[], $3::timestamptz[]) WITH ORDINALITY AS e(s, f, n)
             JOIN booking_allocations a ON a.blocked_range && tstzrange(e.s, e.f)
             JOIN bookings b ON b.tenant_id = a.tenant_id AND b.id = a.booking_id
            WHERE a.tenant_id = $1 AND a.holds_slot AND b.status IN ('confirmed', 'checked_in')
              AND ($4::uuid IS NULL OR a.resource_id = $4)
            ORDER BY 1, b.id"#,
        tenant,
        from as _,
        to as _,
        resource,
    )
    .fetch_all(conn)
    .await
    .map_err(app_error)?
    .into_iter()
    .map(|r| {
        let position = usize::try_from(r.n - 1).map_err(|_| corrupt("position"))?;
        Ok((position, r.id))
    })
    .collect()
}

impl SyncStore for PgSyncStore {
    async fn calendar_integration(
        &self,
        tenant: TenantId,
    ) -> StoreResult<Option<StoredIntegration>> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        sqlx::query!(
            "SELECT i.id, i.credentials_enc, k.id AS key_id, k.scope_type, k.scope_id,
                    k.kek_version, k.algorithm, k.wrapped_dek
               FROM tenant_integrations i JOIN encryption_keys k ON k.id = i.key_id
              WHERE i.tenant_id = $1 AND i.provider = 'google_calendar' AND i.status = 'verified'",
            tenant.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?
        .map(|r| {
            Ok(StoredIntegration {
                id: r.id,
                key: WrappedKey {
                    id: EncryptionKeyId::from_uuid(r.key_id),
                    scope: scope_of_key(Some(r.scope_type.as_str()))?,
                    scope_id: r.scope_id,
                    kek_version: r.kek_version,
                    algorithm: r.algorithm,
                    wrapped: r.wrapped_dek,
                },
                credentials_enc: r.credentials_enc,
                webhook_secret_enc: None,
            })
        })
        .transpose()
    }

    async fn states(&self, tenant: TenantId) -> StoreResult<Vec<SyncState>> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        states_of(&mut tx, tenant.as_uuid()).await
    }

    async fn tenants_with_calendars(&self) -> StoreResult<Vec<TenantId>> {
        let mut tx = ScopedTx::begin(&self.pool, Scope::System)
            .await
            .map_err(app_error)?;
        let ids = sqlx::query_scalar!(r#"SELECT app.tenants_with_calendars() AS "id!""#)
            .fetch_all(&mut *tx)
            .await
            .map_err(app_error)?;
        Ok(ids.into_iter().map(TenantId::from_uuid).collect())
    }

    async fn timezone(&self, tenant: TenantId) -> StoreResult<String> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        sqlx::query_scalar!(
            "SELECT timezone FROM tenants WHERE id = $1",
            tenant.as_uuid()
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(app_error)
    }

    async fn calendar_booking(
        &self,
        tenant: TenantId,
        booking: BookingId,
    ) -> StoreResult<Option<CalendarBooking>> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        let Some(row) = sqlx::query!(
            r#"SELECT b.status, b.requested_start_at AS "start: jiff_sqlx::Timestamp",
                      b.requested_end_at AS "end: jiff_sqlx::Timestamp",
                      b.external_calendar_event_id, b.external_calendar_state_id,
                      (SELECT i.name_snapshot FROM booking_items i
                        WHERE i.tenant_id = b.tenant_id AND i.booking_id = b.id
                          AND i.item_type = 'base_service' LIMIT 1) AS "service_name?"
                 FROM bookings b WHERE b.tenant_id = $1 AND b.id = $2"#,
            tenant.as_uuid(),
            booking.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?
        else {
            return Ok(None);
        };
        // Sin las filas que dejó un reagendamiento o un hold vencido.
        let resources = sqlx::query_scalar!(
            "SELECT a.resource_id FROM booking_allocations a
               JOIN resources r ON r.tenant_id = a.tenant_id AND r.id = a.resource_id
              WHERE a.tenant_id = $1 AND a.booking_id = $2
                AND (a.released_reason IS NULL
                     OR a.released_reason NOT IN ('rescheduled', 'expired'))
              ORDER BY (r.resource_type <> 'professional'), a.resource_id",
            tenant.as_uuid(),
            booking.as_uuid(),
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?;
        Ok(Some(CalendarBooking {
            status: parse(&row.status)?,
            start: row.start.to_jiff(),
            end: row.end.to_jiff(),
            service_name: row.service_name.unwrap_or_default(),
            resources: resources.into_iter().map(ResourceId::from_uuid).collect(),
            event_id: row.external_calendar_event_id,
            state_id: row.external_calendar_state_id,
        }))
    }

    async fn record_event(
        &self,
        tenant: TenantId,
        booking: BookingId,
        event: Option<(&str, Uuid)>,
    ) -> StoreResult<()> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        sqlx::query!(
            "UPDATE bookings
                SET external_calendar_event_id = $3, external_calendar_state_id = $4
              WHERE tenant_id = $1 AND id = $2",
            tenant.as_uuid(),
            booking.as_uuid(),
            event.map(|e| e.0),
            event.map(|e| e.1),
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)
    }

    async fn own_events(
        &self,
        tenant: TenantId,
        events: &[(String, Option<Uuid>)],
    ) -> StoreResult<HashSet<String>> {
        let ids: Vec<String> = events.iter().map(|e| e.0.clone()).collect();
        let bookings: Vec<Uuid> = events.iter().filter_map(|e| e.1).collect();
        let mut tx = worker_tx(&self.pool, tenant).await?;
        let rows = sqlx::query!(
            "SELECT id, external_calendar_event_id FROM bookings
              WHERE tenant_id = $1
                AND (external_calendar_event_id = ANY($2) OR id = ANY($3))",
            tenant.as_uuid(),
            &ids,
            &bookings,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?;
        let known: HashSet<Uuid> = rows.iter().map(|r| r.id).collect();
        let published: HashSet<String> = rows
            .into_iter()
            .filter_map(|r| r.external_calendar_event_id)
            .collect();
        Ok(events
            .iter()
            .filter(|(id, booking)| {
                published.contains(id) || booking.is_some_and(|b| known.contains(&b))
            })
            .map(|(id, _)| id.clone())
            .collect())
    }

    async fn apply_changes(
        &self,
        tenant: TenantId,
        state: &SyncState,
        changes: &SyncChanges,
    ) -> StoreResult<u32> {
        let tenant_uuid = tenant.as_uuid();
        let resource = state.resource_id.map(ResourceId::as_uuid);
        let mut tx = worker_tx(&self.pool, tenant).await?;
        // Primero: bloquea el calendario y descarta el resultado si otro ya avanzó.
        let advanced = sqlx::query!(
            "UPDATE calendar_sync_states SET sync_token = $3, last_synced_at = now(),
                    full_synced_at = CASE WHEN $5 THEN now() ELSE full_synced_at END
              WHERE tenant_id = $1 AND id = $2 AND sync_token IS NOT DISTINCT FROM $4",
            tenant_uuid,
            state.id,
            changes.sync_token,
            state.sync_token,
            changes.full,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        if advanced.rows_affected() == 0 {
            return Ok(0);
        }
        if changes.full {
            sqlx::query!(
                "DELETE FROM external_busy_blocks WHERE tenant_id = $1 AND sync_state_id = $2",
                tenant_uuid,
                state.id,
            )
            .execute(&mut *tx)
            .await
            .map_err(app_error)?;
        } else if !changes.removed.is_empty() {
            sqlx::query!(
                "DELETE FROM external_busy_blocks
                  WHERE tenant_id = $1 AND sync_state_id = $2 AND external_event_id = ANY($3)",
                tenant_uuid,
                state.id,
                &changes.removed,
            )
            .execute(&mut *tx)
            .await
            .map_err(app_error)?;
        }
        let mut raised = 0;
        let from: Vec<_> = changes
            .busy
            .iter()
            .map(|b| b.range.start().to_sqlx())
            .collect();
        let to: Vec<_> = changes
            .busy
            .iter()
            .map(|b| b.range.end().to_sqlx())
            .collect();
        let events: Vec<String> = changes.busy.iter().map(|b| b.event_id.clone()).collect();
        // `DISTINCT ON`: una misma respuesta puede traer dos veces un evento; vale la última.
        sqlx::query!(
            "INSERT INTO external_busy_blocks (id, tenant_id, sync_state_id, resource_id,
                 external_event_id, busy_range)
             SELECT gen_random_uuid(), $1, $2, $3, e.id, tstzrange(e.s, e.f)
               FROM (SELECT DISTINCT ON (id) id, s, f
                       FROM unnest($4::text[], $5::timestamptz[], $6::timestamptz[])
                            WITH ORDINALITY AS u(id, s, f, n)
                      ORDER BY id, n DESC) e
             ON CONFLICT (tenant_id, sync_state_id, external_event_id) DO UPDATE SET
                 busy_range = excluded.busy_range, resource_id = excluded.resource_id,
                 updated_at = now()",
            tenant_uuid,
            state.id,
            resource,
            &events,
            &from as _,
            &to as _,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        let conflicts = conflicts_of(&mut tx, tenant_uuid, resource, &from, &to).await?;
        for (position, booking) in conflicts {
            let block = changes
                .busy
                .get(position)
                .ok_or_else(|| corrupt("position"))?;
            {
                let key = format!(
                    "{JOB_CALENDAR_CONFLICT}:{booking}:{}:{}:{}:{}",
                    state.id,
                    block.event_id,
                    block.range.start().as_second(),
                    block.range.end().as_second(),
                );
                let job = NewJob {
                    job_type: JOB_CALENDAR_CONFLICT,
                    dedupe_key: key,
                    payload: json!({ "id": booking }),
                    run_at: None,
                };
                if !insert_once(&mut tx, tenant, &job).await? {
                    continue;
                }
                raised += 1;
                audit::append(
                    &mut tx,
                    &AuditEntry {
                        tenant_id: Some(tenant),
                        actor_type: ActorType::System,
                        actor_id: None,
                        break_glass_grant_id: None,
                        action: "calendar.conflict",
                        resource_type: "booking",
                        resource_id: Some(booking),
                        metadata: AuditMetadata::default(),
                    },
                )
                .await
                .map_err(app_error)?;
            }
        }
        tx.commit().await.map_err(app_error)?;
        Ok(raised)
    }

    async fn reset_sync_token(&self, tenant: TenantId, state: Uuid) -> StoreResult<()> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        sqlx::query!(
            "UPDATE calendar_sync_states SET sync_token = NULL WHERE tenant_id = $1 AND id = $2",
            tenant.as_uuid(),
            state,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)
    }

    async fn prepare_watch(
        &self,
        tenant: TenantId,
        state: Uuid,
        channel_id: &str,
        token_hash: [u8; 32],
    ) -> StoreResult<()> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        sqlx::query!(
            "UPDATE calendar_sync_states
                SET watch_channel_id = $3, watch_token_hash = $4, watch_resource_id = NULL,
                    watch_expires_at = NULL
              WHERE tenant_id = $1 AND id = $2",
            tenant.as_uuid(),
            state,
            channel_id,
            &token_hash[..],
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)
    }

    async fn confirm_watch(
        &self,
        tenant: TenantId,
        state: Uuid,
        channel: Option<&WatchChannel>,
    ) -> StoreResult<()> {
        let Some(channel) = channel else {
            return Ok(());
        };
        let mut tx = worker_tx(&self.pool, tenant).await?;
        sqlx::query!(
            "UPDATE calendar_sync_states SET watch_resource_id = $3, watch_expires_at = $4
              WHERE tenant_id = $1 AND id = $2",
            tenant.as_uuid(),
            state,
            channel.resource_id,
            channel.expires_at.to_sqlx() as _,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)
    }

    async fn state_by_channel(
        &self,
        tenant: TenantId,
        channel_id: &str,
        token_hash: [u8; 32],
    ) -> StoreResult<Option<Uuid>> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        let row = sqlx::query!(
            "SELECT id, watch_token_hash FROM calendar_sync_states
              WHERE tenant_id = $1 AND watch_channel_id = $2",
            tenant.as_uuid(),
            channel_id,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?;
        Ok(row
            .filter(|r| {
                r.watch_token_hash
                    .as_deref()
                    .is_some_and(|stored| bool::from(stored.ct_eq(&token_hash)))
            })
            .map(|r| r.id))
    }

    async fn calendars(&self, context: OnboardingContext) -> StoreResult<Vec<SyncState>> {
        let mut tx = self.member_tx(context).await?;
        states_of(&mut tx, context.staff.tenant_id.as_uuid()).await
    }

    async fn add_calendar(
        &self,
        context: OnboardingContext,
        calendar: NewCalendar,
        entry: AuditEntry,
    ) -> StoreResult<()> {
        let tenant = context.staff.tenant_id;
        let mut tx = self.member_tx(context).await?;
        sqlx::query!(
            "INSERT INTO calendar_sync_states (id, tenant_id, resource_id, provider,
                 external_calendar_id) VALUES ($1, $2, $3, 'google_calendar', $4)",
            calendar.id,
            tenant.as_uuid(),
            calendar.resource_id.map(ResourceId::as_uuid),
            calendar.calendar_id,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        for job_type in [JOB_CALENDAR_SYNC, JOB_CALENDAR_WATCH] {
            // Sin `RETURNING` ni `ON CONFLICT`: quien encola no puede leer la cola.
            sqlx::query!(
                "INSERT INTO outbox_jobs (id, tenant_id, job_type, dedupe_key, payload, status,
                     run_at) VALUES ($1, $2, $3, $4, $5, 'pending', now())",
                Uuid::new_v4(),
                tenant.as_uuid(),
                job_type,
                format!("{job_type}:{}", calendar.id),
                json!({ "id": calendar.id }),
            )
            .execute(&mut *tx)
            .await
            .map_err(app_error)?;
        }
        audit::append(&mut tx, &entry).await.map_err(app_error)?;
        tx.commit().await.map_err(app_error)
    }

    async fn remove_calendar(
        &self,
        context: OnboardingContext,
        id: Uuid,
        entry: AuditEntry,
    ) -> StoreResult<Option<SyncState>> {
        let tenant = context.staff.tenant_id.as_uuid();
        let mut tx = self.member_tx(context).await?;
        let Some(found) = states_of(&mut tx, tenant)
            .await?
            .into_iter()
            .find(|s| s.id == id)
        else {
            return Ok(None);
        };
        sqlx::query!(
            "DELETE FROM calendar_sync_states WHERE tenant_id = $1 AND id = $2",
            tenant,
            id,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        audit::append(&mut tx, &entry).await.map_err(app_error)?;
        tx.commit().await.map_err(app_error)?;
        Ok(Some(found))
    }
}
