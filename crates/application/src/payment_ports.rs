//! Puertos de pagos, reembolsos y autoservicio. Extienden la transacción de reservas: un pago
//! y la agenda que confirma cambian en la misma unidad.

use std::future::Future;

use domain::{
    BookingId, CustomerId, MemberId, PaymentId, RefundId, TenantId,
    payment::{AttemptStatus, PaymentStatus, RefundStatus},
    types::{PaymentMode, RefundReason},
};
use jiff::Timestamp;
use uuid::Uuid;

use crate::{
    booking_ports::{BookingRecord, BookingStore, BookingTx, RescheduleRecord, StoreResult},
    onboarding::StoredIntegration,
};

#[derive(Debug, Clone)]
pub struct PaymentRecord {
    pub id: PaymentId,
    pub booking_id: BookingId,
    pub provider: String,
    pub payment_type: PaymentMode,
    pub amount_clp: i64,
    pub status: PaymentStatus,
    pub external_payment_id: Option<String>,
    pub paid_at: Option<Timestamp>,
    pub forfeited_at: Option<Timestamp>,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct RefundView {
    pub id: RefundId,
    pub payment_id: PaymentId,
    pub booking_id: BookingId,
    pub amount_clp: i64,
    pub reason: RefundReason,
    pub status: RefundStatus,
    pub provider_refund_id: Option<String>,
    pub notes: String,
    pub created_at: Timestamp,
}

pub struct NewRefund {
    pub id: RefundId,
    pub tenant_id: TenantId,
    pub payment_id: PaymentId,
    pub booking_id: BookingId,
    pub amount_clp: i64,
    pub reason: RefundReason,
    pub status: RefundStatus,
}

/// Una reserva como la ve su titular.
#[derive(Debug, Clone)]
pub struct BookingSummary {
    pub booking: BookingRecord,
    pub tenant_name: String,
    pub tenant_slug: String,
    pub payment_status: Option<PaymentStatus>,
    pub refund_status: Option<RefundStatus>,
}

pub struct WebhookEvent<'a> {
    pub provider: &'static str,
    pub external_event_id: &'a str,
    pub payment_id: PaymentId,
    pub payload_sha256: [u8; 32],
}

/// Intento de cobro tal como lo conoce el proveedor.
#[derive(Debug, Clone)]
pub struct AttemptRecord {
    pub id: Uuid,
    pub payment_id: PaymentId,
    pub booking_id: BookingId,
    pub provider_token: String,
    pub amount_clp: i64,
    pub status: AttemptStatus,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

pub struct NewAttempt<'a> {
    pub id: Uuid,
    pub payment_id: PaymentId,
    pub provider: &'static str,
    pub provider_token: &'a str,
    pub amount_clp: i64,
    pub status: AttemptStatus,
}

pub trait PaymentTx: BookingTx {
    /// Registra el intento; si ya existía uno con ese token, le fija el estado.
    fn save_attempt(
        &mut self,
        attempt: &NewAttempt<'_>,
    ) -> impl Future<Output = StoreResult<Uuid>> + Send;
    fn attempt(
        &mut self,
        id: Uuid,
    ) -> impl Future<Output = StoreResult<Option<AttemptRecord>>> + Send;
    fn attempt_by_token(
        &mut self,
        provider: &'static str,
        token: &str,
    ) -> impl Future<Output = StoreResult<Option<AttemptRecord>>> + Send;
    /// El intento de ese pago cuyo resultado aún no se conoce.
    fn committing_attempt(
        &mut self,
        payment: PaymentId,
    ) -> impl Future<Output = StoreResult<Option<AttemptRecord>>> + Send;
    fn set_attempt_status(
        &mut self,
        id: Uuid,
        status: AttemptStatus,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Programa la consulta número `round` de un intento; repetirlo no la duplica.
    fn schedule_reconcile(
        &mut self,
        attempt: Uuid,
        round: u32,
        at: Timestamp,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Integración de pago del local con ese proveedor y si está verificada.
    fn gateway_integration(
        &mut self,
        provider: &'static str,
    ) -> impl Future<Output = StoreResult<Option<(StoredIntegration, bool)>>> + Send;
    fn payment(
        &mut self,
        id: PaymentId,
        for_update: bool,
    ) -> impl Future<Output = StoreResult<Option<PaymentRecord>>> + Send;
    fn payments_of(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<Vec<PaymentRecord>>> + Send;
    fn payments(
        &mut self,
        after: Option<Uuid>,
    ) -> impl Future<Output = StoreResult<Vec<PaymentRecord>>> + Send;
    /// Pago `initiated` por lo que la reserva exige ahora, con los datos de la propia reserva.
    fn insert_payment(
        &mut self,
        id: PaymentId,
        booking: BookingId,
        provider: &'static str,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Escribe el resultado verificado; `paid_at` y `forfeited_at` siguen al estado.
    fn settle_payment(
        &mut self,
        id: PaymentId,
        status: PaymentStatus,
        external_payment_id: &str,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Todo lo cobrado de la reserva pasa a `forfeited`; devuelve cuántos pagos.
    fn forfeit_payments(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    fn set_payment_status(
        &mut self,
        id: PaymentId,
        status: PaymentStatus,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// `false` si ese evento ya se procesó.
    fn claim_webhook_event(
        &mut self,
        event: &WebhookEvent<'_>,
    ) -> impl Future<Output = StoreResult<bool>> + Send;

    /// `cancelled_by_client`. Sirve también en el contexto de cliente, sin local fijado.
    fn mark_cancelled_by_client(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Libera las asignaciones no liberadas, conservando las filas.
    fn release_allocations(
        &mut self,
        booking: BookingId,
        reason: &'static str,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    fn withdraw_pending_reschedules(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn pending_reschedule_of(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<Option<RescheduleRecord>>> + Send;

    fn refund(
        &mut self,
        id: RefundId,
    ) -> impl Future<Output = StoreResult<Option<RefundView>>> + Send;
    fn refunds(
        &mut self,
        after: Option<Uuid>,
    ) -> impl Future<Output = StoreResult<Vec<RefundView>>> + Send;
    fn insert_refund(&mut self, refund: &NewRefund)
    -> impl Future<Output = StoreResult<()>> + Send;
    fn process_refund(
        &mut self,
        id: RefundId,
        member: MemberId,
        provider_refund_id: Option<&str>,
        notes: &str,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Reservas visibles en el contexto (`customer` o `guest`), la más reciente primero.
    fn booking_summaries(
        &mut self,
        only: Option<BookingId>,
    ) -> impl Future<Output = StoreResult<Vec<BookingSummary>>> + Send;
    fn assign_customer(
        &mut self,
        booking: BookingId,
        customer: CustomerId,
    ) -> impl Future<Output = StoreResult<()>> + Send;
}

pub trait PaymentStore: BookingStore<Tx: PaymentTx> {
    /// Local y reserva del enlace cuyo SHA-256 es `token_hash`.
    fn booking_by_token(
        &self,
        token_hash: [u8; 32],
    ) -> impl Future<Output = StoreResult<Option<(TenantId, BookingId)>>> + Send;
}
