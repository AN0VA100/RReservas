//! Cola `outbox_jobs` (SPEC §10): tipos, política de reintentos y puerto.
//!
//! La entrega es **al menos una vez**: cada manejador debe poder repetirse.

use std::future::Future;

use domain::TenantId;
use jiff::{SignedDuration, Timestamp};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    booking::{JOB_BOOKING_APPROVED, JOB_BOOKING_CREATED, JOB_BOOKING_REJECTED},
    booking_ports::StoreResult,
    payments::{
        JOB_BOOKING_CANCELLED_BY_CLIENT, JOB_BOOKING_CANCELLED_BY_TENANT, JOB_BOOKING_CONFIRMED,
        JOB_LATE_PAYMENT_ALERT, JOB_PAYMENT_RECONCILE, JOB_PAYMENT_REVIEW_ALERT,
        JOB_REFUND_DUPLICATE, JOB_REFUND_REQUESTED,
    },
    reschedule::{JOB_RESCHEDULE_APPROVED, JOB_RESCHEDULE_REJECTED, JOB_RESCHEDULE_REQUESTED},
};

pub const JOB_EMAIL: &str = "notify.email";
pub const JOB_WHATSAPP: &str = "notify.whatsapp";
pub const JOB_CALENDAR_PUSH: &str = "calendar.push";
pub const JOB_CALENDAR_SYNC: &str = "calendar.sync";
pub const JOB_CALENDAR_WATCH: &str = "calendar.watch";
pub const JOB_CALENDAR_CONFLICT: &str = "calendar.conflict";

/// Lo que toma el despachador. `availability.recompute` y `privacy.*` tienen su propio worker.
pub const DISPATCHED: &[&str] = &[
    JOB_BOOKING_CREATED,
    JOB_BOOKING_APPROVED,
    JOB_BOOKING_REJECTED,
    JOB_BOOKING_CONFIRMED,
    JOB_BOOKING_CANCELLED_BY_CLIENT,
    JOB_BOOKING_CANCELLED_BY_TENANT,
    JOB_RESCHEDULE_REQUESTED,
    JOB_RESCHEDULE_APPROVED,
    JOB_RESCHEDULE_REJECTED,
    JOB_LATE_PAYMENT_ALERT,
    JOB_PAYMENT_REVIEW_ALERT,
    JOB_REFUND_REQUESTED,
    JOB_PAYMENT_RECONCILE,
    JOB_REFUND_DUPLICATE,
    JOB_EMAIL,
    JOB_WHATSAPP,
    JOB_CALENDAR_PUSH,
    JOB_CALENDAR_SYNC,
    JOB_CALENDAR_WATCH,
    JOB_CALENDAR_CONFLICT,
];

const BACKOFF_BASE_SECS: i64 = 30;
const BACKOFF_MAX_SECS: i64 = 3_600;

/// Espera exponencial antes del intento siguiente: 30 s, 1 min, 2 min… hasta 1 h.
#[must_use]
pub fn backoff(attempts: u32) -> SignedDuration {
    let factor = 1_i64 << attempts.saturating_sub(1).min(20);
    SignedDuration::from_secs((BACKOFF_BASE_SECS * factor).min(BACKOFF_MAX_SECS))
}

/// Fallo de un manejador. `code` es técnico: nunca datos de personas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobFailure {
    pub code: String,
    /// Repetirlo daría lo mismo: va directo a `dead_letter`.
    pub permanent: bool,
}

impl From<crate::AppError> for JobFailure {
    fn from(error: crate::AppError) -> Self {
        Self {
            code: error.to_string(),
            permanent: false,
        }
    }
}

impl From<crate::InfraError> for JobFailure {
    fn from(error: crate::InfraError) -> Self {
        crate::AppError::from(error).into()
    }
}

#[derive(Debug, Clone)]
pub struct OutboxJob {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub job_type: String,
    pub payload: Value,
    pub attempts: u32,
    pub max_attempts: u32,
}

impl OutboxJob {
    pub fn entity(&self) -> Result<Uuid, JobFailure> {
        self.payload
            .get("id")
            .and_then(Value::as_str)
            .and_then(|v| Uuid::try_parse(v).ok())
            .ok_or_else(|| JobFailure {
                code: "payload".to_owned(),
                permanent: true,
            })
    }
}

/// Trabajo derivado de otro. El `payload` solo lleva identificadores.
#[derive(Debug, Clone)]
pub struct NewJob {
    pub job_type: &'static str,
    /// Determinista: repetir el trabajo de origen no duplica los derivados.
    pub dedupe_key: String,
    pub payload: Value,
    /// `None` = ya.
    pub run_at: Option<Timestamp>,
}

pub trait OutboxStore: Send + Sync + 'static {
    /// Locales con trabajo vencido de esos tipos.
    fn tenants_with_work(
        &self,
        types: &[&str],
    ) -> impl Future<Output = StoreResult<Vec<TenantId>>> + Send;
    /// Toma hasta `limit` trabajos con `FOR UPDATE SKIP LOCKED`, contando el intento. Los
    /// abandonados que ya agotaron sus intentos pasan a `dead_letter`.
    fn claim(
        &self,
        tenant: TenantId,
        types: &[&str],
        worker: &str,
        limit: u32,
    ) -> impl Future<Output = StoreResult<Vec<OutboxJob>>> + Send;
    /// Sin efecto si el trabajo ya no es de `worker`.
    fn complete(
        &self,
        tenant: TenantId,
        job: Uuid,
        worker: &str,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// `retry_in = None` = `dead_letter`.
    fn fail(
        &self,
        tenant: TenantId,
        job: Uuid,
        worker: &str,
        error: &str,
        retry_in: Option<SignedDuration>,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// `false` si ya existía un trabajo con esa `dedupe_key`.
    fn enqueue_once(
        &self,
        tenant: TenantId,
        job: NewJob,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// Un solo trabajo por clave, que vuelve a quedar pendiente. Con `only_finished`, no toca
    /// uno en curso ni le quita la espera a uno que falló.
    fn enqueue_coalesced(
        &self,
        tenant: TenantId,
        job: NewJob,
        only_finished: bool,
    ) -> impl Future<Output = StoreResult<()>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_exponential_and_bounded() {
        let secs: Vec<i64> = [1, 2, 3, 8, 40]
            .into_iter()
            .map(|n| backoff(n).as_secs())
            .collect();
        assert_eq!(secs, [30, 60, 120, 3_600, 3_600]);
    }
}
