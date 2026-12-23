//! Correos transaccionales. Lo que un correo puede decir está acotado por [`Notice`]: no hay
//! dónde poner notas sensibles ni fotos (SPEC §8).

use std::{future::Future, sync::Arc};

use domain::{BookingId, TenantId, booking::BookingStatus};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    booking::JOB_BOOKING_CREATED,
    booking_ports::StoreResult,
    outbox::{JOB_EMAIL, JOB_WHATSAPP, JobFailure, NewJob, OutboxJob, OutboxStore},
    ports::{Toolkit, WrappedKey},
};

/// Antelación del recordatorio.
pub const REMINDER_LEAD: SignedDuration = SignedDuration::from_hours(24);

macro_rules! templates {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Template {
            $($variant),+
        }

        impl Template {
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $name),+
                }
            }

            pub(crate) fn parse(value: &str) -> Option<Self> {
                match value {
                    $($name => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

templates!(
    MagicLink => "magic_link",
    Confirmation => "confirmation",
    Reminder => "reminder",
    LatePayment => "late_payment",
    CancelledByTenant => "cancelled_by_tenant",
    RescheduleApproved => "reschedule_approved",
    RescheduleRejected => "reschedule_rejected",
    AlertLatePayment => "alert_late_payment",
    AlertPaymentReview => "alert_payment_review",
    AlertCalendarConflict => "alert_calendar_conflict",
    BookingRejected => "booking_rejected",
    AlertApprovalRequested => "alert_approval_requested",
    AlertRescheduleRequested => "alert_reschedule_requested",
    AlertRefundRequested => "alert_refund_requested",
);

impl Template {
    /// Va a quienes administran el local, no al cliente.
    #[must_use]
    pub fn is_alert(self) -> bool {
        matches!(
            self,
            Self::AlertLatePayment
                | Self::AlertPaymentReview
                | Self::AlertCalendarConflict
                | Self::AlertApprovalRequested
                | Self::AlertRescheduleRequested
                | Self::AlertRefundRequested
        )
    }

    /// El estado de la reserva todavía justifica enviarlo.
    fn still_applies(self, status: BookingStatus) -> bool {
        use BookingStatus as S;
        match self {
            Self::MagicLink => matches!(status, S::PendingApproval | S::PendingPayment),
            Self::Confirmation | Self::Reminder | Self::RescheduleApproved => {
                matches!(status, S::Confirmed | S::CheckedIn)
            }
            Self::CancelledByTenant => status == S::CancelledByTenant,
            Self::LatePayment => status == S::ExpiredRefundRequired,
            Self::BookingRejected => status == S::Rejected,
            Self::AlertApprovalRequested => status == S::PendingApproval,
            Self::RescheduleRejected
            | Self::AlertLatePayment
            | Self::AlertPaymentReview
            | Self::AlertCalendarConflict
            | Self::AlertRescheduleRequested
            | Self::AlertRefundRequested => true,
        }
    }
}

/// Contenido de un correo. Todos los campos son del local o de la propia cita.
pub struct Notice {
    pub template: Template,
    pub booking: BookingId,
    pub tenant_name: String,
    pub tenant_address: String,
    pub timezone: String,
    pub service_name: String,
    pub start: Timestamp,
    pub end: Timestamp,
    /// Token del enlace de gestión; nunca en alertas.
    pub manage_token: Option<Zeroizing<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailError {
    pub code: String,
    pub permanent: bool,
}

pub trait Mailer: Send + Sync + 'static {
    /// Repetirlo con la misma `idempotency_key` no debería duplicar el correo.
    fn deliver(
        &self,
        to: &str,
        notice: &Notice,
        idempotency_key: &str,
    ) -> impl Future<Output = Result<(), MailError>> + Send;
}

/// Columna cifrada con lo necesario para abrirla.
pub struct SealedField {
    pub key: WrappedKey,
    pub context: String,
    pub sealed: Vec<u8>,
}

pub struct BookingNotice {
    pub status: BookingStatus,
    pub start: Timestamp,
    pub end: Timestamp,
    pub service_name: String,
    pub tenant_name: String,
    pub tenant_address: String,
    pub timezone: String,
    /// Correo del invitado o de la cuenta.
    pub recipient: Option<SealedField>,
    pub manage_token: Option<SealedField>,
    /// `operational_reminders` otorgado y no revocado.
    pub reminder_consent: bool,
    /// Solo en citas hechas por WhatsApp: el número quedó probado al reservar.
    pub whatsapp: Option<WhatsappContact>,
}

pub struct WhatsappContact {
    pub phone: SealedField,
    pub phone_bidx: [u8; 32],
}

impl BookingNotice {
    /// El aviso encolado todavía tiene sentido. El recordatorio exige además consentimiento y
    /// que la cita siga a la hora para la que se programó.
    pub(crate) fn still_due(&self, template: Template, job: &OutboxJob) -> bool {
        template.still_applies(self.status)
            && (template != Template::Reminder
                || (self.reminder_consent
                    && self.start > Timestamp::now()
                    && job.payload.get("start").and_then(Value::as_i64)
                        == Some(self.start.as_second())))
    }
}

/// Plantilla y cita de un trabajo `notify.*`.
pub(crate) fn job_notice(job: &OutboxJob) -> Result<(Template, BookingId), JobFailure> {
    let template = job
        .payload
        .get("template")
        .and_then(Value::as_str)
        .and_then(Template::parse)
        .ok_or_else(|| JobFailure {
            code: "template".to_owned(),
            permanent: true,
        })?;
    Ok((template, BookingId::from_uuid(job.entity()?)))
}

/// Qué entidad trae el trabajo cuando no es la reserva.
#[derive(Debug, Clone, Copy)]
pub enum Related {
    Reschedule(Uuid),
    Refund(Uuid),
    Payment(Uuid),
}

pub trait NotificationStore: Send + Sync + 'static {
    fn booking_notice(
        &self,
        tenant: TenantId,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<Option<BookingNotice>>> + Send;
    fn booking_of(
        &self,
        tenant: TenantId,
        related: Related,
    ) -> impl Future<Output = StoreResult<Option<BookingId>>> + Send;
    /// Correos de `owner` y `admin` activos.
    fn admin_recipients(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<Vec<SealedField>>> + Send;
}

pub struct NotificationService<N, T, M, O> {
    store: Arc<N>,
    tools: Arc<T>,
    mailer: Arc<M>,
    outbox: Arc<O>,
}

impl<N, T, M, O> Clone for NotificationService<N, T, M, O> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            tools: Arc::clone(&self.tools),
            mailer: Arc::clone(&self.mailer),
            outbox: Arc::clone(&self.outbox),
        }
    }
}

impl<N, T, M, O> NotificationService<N, T, M, O>
where
    N: NotificationStore,
    T: Toolkit,
    M: Mailer,
    O: OutboxStore,
{
    pub fn new(store: Arc<N>, tools: Arc<T>, mailer: Arc<M>, outbox: Arc<O>) -> Self {
        Self {
            store,
            tools,
            mailer,
            outbox,
        }
    }

    /// Encola un correo derivado de `source`.
    pub async fn queue(
        &self,
        source: &OutboxJob,
        template: Template,
        booking: BookingId,
    ) -> Result<(), JobFailure> {
        self.outbox
            .enqueue_once(
                source.tenant_id,
                NewJob {
                    job_type: JOB_EMAIL,
                    dedupe_key: format!("{JOB_EMAIL}:{}:{}", template.as_str(), source.id),
                    payload: json!({ "id": booking.as_uuid(), "template": template.as_str() }),
                    run_at: None,
                },
            )
            .await?;
        // Al reservar por WhatsApp el bot ya respondió en la conversación.
        let answered = template == Template::MagicLink && source.job_type == JOB_BOOKING_CREATED;
        if !template.is_alert()
            && !answered
            && self
                .store
                .booking_notice(source.tenant_id, booking)
                .await?
                .is_some_and(|n| n.whatsapp.is_some())
        {
            self.outbox
                .enqueue_once(
                    source.tenant_id,
                    NewJob {
                        job_type: JOB_WHATSAPP,
                        dedupe_key: format!("{JOB_WHATSAPP}:{}:{}", template.as_str(), source.id),
                        payload: json!({ "id": booking.as_uuid(), "template": template.as_str() }),
                        run_at: None,
                    },
                )
                .await?;
        }
        Ok(())
    }

    /// Programa el recordatorio de una cita confirmada. Si falta menos que la antelación, no
    /// hay recordatorio. El consentimiento se comprueba al enviarlo.
    pub async fn schedule_reminder(
        &self,
        tenant: TenantId,
        booking: BookingId,
    ) -> Result<(), JobFailure> {
        let Some(found) = self.store.booking_notice(tenant, booking).await? else {
            return Ok(());
        };
        let Ok(at) = found.start.checked_sub(REMINDER_LEAD) else {
            return Ok(());
        };
        if at <= Timestamp::now() || !Template::Reminder.still_applies(found.status) {
            return Ok(());
        }
        let start = found.start.as_second();
        let mut channels = vec![(JOB_EMAIL, "reminder")];
        if found.whatsapp.is_some() {
            channels.push((JOB_WHATSAPP, "reminder:whatsapp"));
        }
        for (job_type, key) in channels {
            self.outbox
                .enqueue_once(
                    tenant,
                    NewJob {
                        job_type,
                        dedupe_key: format!("{key}:{}:{start}", booking.as_uuid()),
                        payload: json!({ "id": booking.as_uuid(), "template": "reminder",
                                         "start": start }),
                        run_at: Some(at),
                    },
                )
                .await?;
        }
        Ok(())
    }

    pub async fn booking_of(
        &self,
        tenant: TenantId,
        related: Related,
    ) -> Result<Option<BookingId>, JobFailure> {
        Ok(self.store.booking_of(tenant, related).await?)
    }

    fn open(&self, field: &SealedField) -> Result<Option<Zeroizing<String>>, JobFailure> {
        // Clave destruida: no queda a quién escribir.
        if field.key.wrapped.is_none() {
            return Ok(None);
        }
        let plain = self
            .tools
            .decrypt(&field.key, &field.context, &field.sealed)?;
        Ok(Some(Zeroizing::new(
            String::from_utf8_lossy(&plain).into_owned(),
        )))
    }

    /// Procesa un trabajo `notify.email`.
    pub async fn send(&self, job: &OutboxJob) -> Result<(), JobFailure> {
        let (template, booking) = job_notice(job)?;
        let Some(found) = self.store.booking_notice(job.tenant_id, booking).await? else {
            return Ok(());
        };
        if !found.still_due(template, job) {
            return Ok(());
        }
        let recipients = if template.is_alert() {
            self.store.admin_recipients(job.tenant_id).await?
        } else {
            found.recipient.into_iter().collect()
        };
        let manage_token = match found.manage_token.filter(|_| !template.is_alert()) {
            Some(field) => self.open(&field)?,
            None => None,
        };
        let notice = Notice {
            template,
            booking,
            tenant_name: found.tenant_name,
            tenant_address: found.tenant_address,
            timezone: found.timezone,
            service_name: found.service_name,
            start: found.start,
            end: found.end,
            manage_token,
        };
        for (index, field) in recipients.iter().enumerate() {
            let Some(to) = self.open(field)? else {
                continue;
            };
            self.mailer
                .deliver(&to, &notice, &format!("{}:{index}", job.id))
                .await
                .map_err(|e| JobFailure {
                    code: e.code,
                    permanent: e.permanent,
                })?;
        }
        Ok(())
    }
}
