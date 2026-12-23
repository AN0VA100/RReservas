//! Proyector `tenant_next_availability` (SPEC §6.3): qué días tiene horas cada local, para
//! que el directorio filtre sin calcular agendas. El detalle `/{slug}` siempre calcula en vivo.

use std::sync::Arc;

use domain::{
    TenantId,
    agenda::service_duration,
    onboarding::{HORIZON_DAYS, horizon},
    slots::{Buffers, ServiceTiming, TimeRange},
};
use jiff::{Timestamp, civil::Time, tz::TimeZone};

use crate::{
    AppError,
    booking::{shift, timezone},
    booking_ports::{BookingStore, BookingTx, TxContext},
};

pub struct AvailabilityProjector<S> {
    store: Arc<S>,
    /// Identifica a quien toma cada job (`outbox_jobs.locked_by`).
    worker: Arc<str>,
}

impl<S> Clone for AvailabilityProjector<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            worker: Arc::clone(&self.worker),
        }
    }
}

/// Resultado de una pasada.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Projected {
    pub done: u64,
    pub failed: u64,
}

impl<S: BookingStore> AvailabilityProjector<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self {
            store,
            worker: format!("availability-{}", uuid::Uuid::new_v4().simple()).into(),
        }
    }

    /// Programa lo que el paso del tiempo dejó viejo y procesa los jobs vencidos. El fallo de
    /// un local no detiene a los demás.
    pub async fn run_once(&self) -> Result<Projected, AppError> {
        self.store.schedule_availability(HORIZON_DAYS).await?;
        let mut total = Projected::default();
        for tenant_id in self.store.tenants_with_due_availability().await? {
            let context = TxContext::Worker { tenant_id };
            let mut claim = self.store.begin(context).await?;
            let claimed = claim.claim_availability(&self.worker).await?;
            claim.commit().await?;
            if !claimed {
                continue;
            }
            match self.project(tenant_id).await {
                Ok(()) => total.done += 1,
                Err(error) => {
                    let mut tx = self.store.begin(context).await?;
                    tx.fail_availability(&self.worker, &error.to_string())
                        .await?;
                    tx.commit().await?;
                    total.failed += 1;
                }
            }
        }
        Ok(total)
    }

    async fn project(&self, tenant_id: TenantId) -> Result<(), AppError> {
        let mut tx = self.store.begin(TxContext::Worker { tenant_id }).await?;
        tx.lock_availability().await?;
        // Un hold vencido aún sin limpiar no ocupa agenda.
        tx.expire_stale_holds().await?;
        let settings = tx.tenant_settings().await?;
        let tz = timezone(&settings.timezone)?;
        let now = Timestamp::now();
        let dates = horizon(now.to_zoned_datetime(tz.clone()).date())?;
        let (Some(&first), Some(&last)) = (dates.first(), dates.last()) else {
            return Ok(());
        };
        let utc = |date: jiff::civil::Date| {
            date.to_datetime(Time::midnight())
                .to_zoned_datetime(TimeZone::UTC)
                .map(|z| z.timestamp())
                .map_err(|_| AppError::InvalidInput("rango de fechas"))
        };
        let window = TimeRange::new(
            shift(utc(first)?, -2 * 86_400)?,
            shift(utc(last)?, 3 * 86_400)?,
        )?;
        let agenda = tx.agenda(window, None).await?;

        let mut days: Vec<(jiff::civil::Date, Option<Timestamp>)> =
            dates.into_iter().map(|date| (date, None)).collect();
        let required = tx.active_requirements().await?;
        for service in tx.active_services().await? {
            let requirements: Vec<_> = required
                .iter()
                .filter(|(id, _)| *id == service.id)
                .map(|(_, r)| *r)
                .collect();
            // La atención más corta del servicio, sin extras.
            let timing = ServiceTiming {
                duration_min: service_duration(
                    service.duration_mode,
                    service.min_duration_min,
                    service.max_duration_min,
                    service.step_min,
                    Some(service.min_duration_min),
                )?,
                buffers: Buffers::resolve(
                    service.buffer_before_min,
                    service.buffer_after_min,
                    settings.buffers,
                ),
                step_min: service.step_min,
            };
            for (date, earliest) in &mut days {
                let first_open = agenda
                    .open_slots(&tz, *date, timing, &requirements, &[])?
                    .into_iter()
                    .map(|slot| slot.service.start())
                    .find(|start| *start > now);
                *earliest = match (*earliest, first_open) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
            }
        }
        tx.replace_next_availability(&days).await?;
        tx.finish_availability(&self.worker).await?;
        tx.commit().await
    }
}
