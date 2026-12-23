//! Despachador de `outbox_jobs`: toma con `SKIP LOCKED`, reintenta con espera exponencial y
//! deja en `dead_letter` lo que no tiene arreglo. Los logs llevan solo identificadores y
//! códigos técnicos.

use std::sync::Arc;

use application::{
    AppError,
    booking::{JOB_BOOKING_APPROVED, JOB_BOOKING_CREATED, JOB_BOOKING_REJECTED},
    notifications::{Related, Template},
    outbox::*,
    payments::{
        JOB_BOOKING_CANCELLED_BY_CLIENT, JOB_BOOKING_CANCELLED_BY_TENANT, JOB_BOOKING_CONFIRMED,
        JOB_LATE_PAYMENT_ALERT, JOB_PAYMENT_RECONCILE, JOB_PAYMENT_REVIEW_ALERT,
        JOB_REFUND_DUPLICATE, JOB_REFUND_REQUESTED,
    },
    reschedule::{JOB_RESCHEDULE_APPROVED, JOB_RESCHEDULE_REJECTED, JOB_RESCHEDULE_REQUESTED},
};
use domain::{BookingId, TenantId};
use infrastructure::outbox_store::PgOutboxStore;
use serde_json::json;

use crate::{Notifications, Payments, Sync, WhatsAppBot};

/// Trabajos por local y pasada: deben terminar antes de darse por abandonados.
const BATCH: u32 = 10;

/// Resultado de una pasada.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dispatched {
    pub done: u64,
    pub retried: u64,
    pub dead: u64,
    /// Locales cuya tanda no se pudo procesar.
    pub failed: u64,
}

#[derive(Clone)]
pub struct OutboxDispatcher {
    outbox: Arc<PgOutboxStore>,
    notifications: Notifications,
    sync: Sync,
    payments: Payments,
    whatsapp: Option<WhatsAppBot>,
    worker: Arc<str>,
}

impl OutboxDispatcher {
    pub fn new(
        outbox: Arc<PgOutboxStore>,
        notifications: Notifications,
        sync: Sync,
        payments: Payments,
        whatsapp: Option<WhatsAppBot>,
    ) -> Self {
        Self {
            outbox,
            notifications,
            sync,
            payments,
            whatsapp,
            worker: format!("outbox-{}", uuid::Uuid::new_v4().simple()).into(),
        }
    }

    /// Procesa lo vencido de cada local.
    pub async fn run_once(&self) -> Result<Dispatched, AppError> {
        let mut total = Dispatched::default();
        for tenant in self.outbox.tenants_with_work(DISPATCHED).await? {
            match self.run_tenant(tenant).await {
                Ok(pass) => {
                    total.done += pass.done;
                    total.retried += pass.retried;
                    total.dead += pass.dead;
                }
                // El fallo de un local no detiene la cola de los demás.
                Err(error) => {
                    total.failed += 1;
                    tracing::error!(%tenant, %error, "outbox de un local falló");
                }
            }
        }
        Ok(total)
    }

    /// Una tanda de un local. El fallo de un trabajo no detiene a los demás.
    pub async fn run_tenant(&self, tenant: TenantId) -> Result<Dispatched, AppError> {
        let mut total = Dispatched::default();
        let jobs = self
            .outbox
            .claim(tenant, DISPATCHED, &self.worker, BATCH)
            .await?;
        for job in jobs {
            match self.handle(&job).await {
                Ok(()) => {
                    self.outbox.complete(tenant, job.id, &self.worker).await?;
                    total.done += 1;
                }
                Err(failure) => {
                    let retry_in = (!failure.permanent && job.attempts < job.max_attempts)
                        .then(|| backoff(job.attempts));
                    self.outbox
                        .fail(tenant, job.id, &self.worker, &failure.code, retry_in)
                        .await?;
                    if retry_in.is_some() {
                        total.retried += 1;
                    } else {
                        total.dead += 1;
                    }
                    tracing::warn!(
                        job = %job.id,
                        kind = %job.job_type,
                        attempts = job.attempts,
                        dead_letter = retry_in.is_none(),
                        code = %failure.code,
                        "trabajo fallido"
                    );
                }
            }
        }
        Ok(total)
    }

    async fn email(
        &self,
        job: &OutboxJob,
        template: Template,
        booking: Option<BookingId>,
    ) -> Result<(), JobFailure> {
        match booking {
            Some(booking) => self.notifications.queue(job, template, booking).await,
            None => Ok(()),
        }
    }

    async fn calendar(&self, job: &OutboxJob, booking: BookingId) -> Result<(), JobFailure> {
        self.outbox
            .enqueue_once(
                job.tenant_id,
                NewJob {
                    job_type: JOB_CALENDAR_PUSH,
                    dedupe_key: format!("{JOB_CALENDAR_PUSH}:{}", job.id),
                    payload: json!({ "id": booking.as_uuid() }),
                    run_at: None,
                },
            )
            .await?;
        Ok(())
    }

    /// Un hecho del negocio solo se reparte en trabajos propios: cada uno falla y se
    /// reintenta por separado.
    async fn handle(&self, job: &OutboxJob) -> Result<(), JobFailure> {
        let tenant = job.tenant_id;
        let booking = || job.entity().map(BookingId::from_uuid);
        match job.job_type.as_str() {
            JOB_BOOKING_CREATED => {
                let id = Some(booking()?);
                self.email(job, Template::MagicLink, id).await?;
                // Se descarta al enviarla si la reserva no necesita aprobación.
                self.email(job, Template::AlertApprovalRequested, id).await
            }
            JOB_BOOKING_APPROVED => self.email(job, Template::MagicLink, Some(booking()?)).await,
            JOB_BOOKING_REJECTED => {
                self.email(job, Template::BookingRejected, Some(booking()?))
                    .await
            }
            JOB_RESCHEDULE_REQUESTED => {
                let found = self
                    .notifications
                    .booking_of(tenant, Related::Reschedule(job.entity()?))
                    .await?;
                self.email(job, Template::AlertRescheduleRequested, found)
                    .await
            }
            JOB_PAYMENT_RECONCILE => self.payments.reconcile(job).await,
            JOB_REFUND_DUPLICATE => self.payments.refund_duplicate(job).await,
            JOB_BOOKING_CONFIRMED => {
                let id = booking()?;
                self.email(job, Template::Confirmation, Some(id)).await?;
                self.calendar(job, id).await?;
                self.notifications.schedule_reminder(tenant, id).await
            }
            JOB_BOOKING_CANCELLED_BY_CLIENT => self.calendar(job, booking()?).await,
            JOB_BOOKING_CANCELLED_BY_TENANT => {
                let id = booking()?;
                self.email(job, Template::CancelledByTenant, Some(id))
                    .await?;
                self.calendar(job, id).await
            }
            JOB_RESCHEDULE_APPROVED => {
                let id = booking()?;
                self.email(job, Template::RescheduleApproved, Some(id))
                    .await?;
                self.calendar(job, id).await?;
                self.notifications.schedule_reminder(tenant, id).await
            }
            JOB_RESCHEDULE_REJECTED => {
                let found = self
                    .notifications
                    .booking_of(tenant, Related::Reschedule(job.entity()?))
                    .await?;
                self.email(job, Template::RescheduleRejected, found).await
            }
            JOB_LATE_PAYMENT_ALERT => {
                let found = self
                    .notifications
                    .booking_of(tenant, Related::Refund(job.entity()?))
                    .await?;
                self.email(job, Template::LatePayment, found).await?;
                self.email(job, Template::AlertLatePayment, found).await
            }
            JOB_PAYMENT_REVIEW_ALERT => {
                let found = self
                    .notifications
                    .booking_of(tenant, Related::Payment(job.entity()?))
                    .await?;
                self.email(job, Template::AlertPaymentReview, found).await
            }
            JOB_CALENDAR_CONFLICT => {
                self.email(job, Template::AlertCalendarConflict, Some(booking()?))
                    .await
            }
            JOB_REFUND_REQUESTED => {
                let found = self
                    .notifications
                    .booking_of(tenant, Related::Refund(job.entity()?))
                    .await?;
                self.email(job, Template::AlertRefundRequested, found).await
            }
            JOB_EMAIL => self.notifications.send(job).await,
            // Sin WhatsApp en este despliegue no queda a quién avisar.
            JOB_WHATSAPP => match &self.whatsapp {
                Some(bot) => bot.notify(job).await,
                None => Ok(()),
            },
            JOB_CALENDAR_PUSH => self.sync.push(tenant, booking()?).await,
            JOB_CALENDAR_SYNC => self.sync.sync_job(job).await,
            JOB_CALENDAR_WATCH => self.sync.watch_job(job).await,
            _ => Err(JobFailure {
                code: "unknown_job".to_owned(),
                permanent: true,
            }),
        }
    }

    /// Programa lo periódico del calendario y vacía la cola. Las dos partes se intentan siempre.
    pub async fn pass(&self) -> Result<(), AppError> {
        let scheduled = self.sync.schedule().await;
        self.run_once().await?;
        scheduled
    }
}
