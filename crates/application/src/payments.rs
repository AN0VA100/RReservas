//! `PaymentService` (SPEC §6.4): el dinero confirma la reserva, se retiene ante una falta del
//! cliente y solo se devuelve si el local anuló la hora o el pago llegó cuando ya no existía.

use std::sync::Arc;

use domain::{
    BookingId, Clp, PaymentId, RefundId, ResourceId, TenantId,
    booking::{BookingEvent, BookingStatus},
    payment::{ClientFault, PaymentEvent, PaymentStatus, RefundStatus},
    rbac::{AccessError, Actor, Permission, Target, authorize},
    types::{ActorType, RefundReason},
};
use jiff::Timestamp;
use uuid::Uuid;

use crate::{
    AppError,
    audit::{AuditEntry, AuditMetadata},
    booking::{around, booking_target, check_free, member_entry, member_of},
    booking_ports::*,
    onboarding::open_account,
    payment_ports::*,
    ports::{
        Checkout, CheckoutOrder, GatewayAccount, PaymentProvider, Principal, ProviderOutcome,
        StaffContext, Toolkit, VerifiedPayment, WebhookRequest,
    },
    reschedule::Client,
};

pub const JOB_BOOKING_CONFIRMED: &str = "booking.confirmed";
pub const JOB_BOOKING_CANCELLED_BY_CLIENT: &str = "booking.cancelled_by_client";
pub const JOB_BOOKING_CANCELLED_BY_TENANT: &str = "booking.cancelled_by_tenant";
/// Alerta urgente: se cobró una hora que ya no existe.
pub const JOB_LATE_PAYMENT_ALERT: &str = "payment.late_slot_taken";
/// Alerta: el proveedor informa algo que requiere revisión humana.
pub const JOB_PAYMENT_REVIEW_ALERT: &str = "payment.needs_review";
pub const JOB_REFUND_REQUESTED: &str = "refund.requested";

const MAX_EVENT_ID_CHARS: usize = 128;
const MAX_NOTES_CHARS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookOutcome {
    /// Cambió el pago (y quizá la reserva).
    Applied,
    /// El evento ya se había procesado.
    Duplicate,
    /// El proveedor aún no resuelve: no se registra, un aviso posterior se atiende.
    Pending,
    /// Registrado, sin nada que cambiar o a la espera de revisión.
    Ignored,
}

pub struct StartedCheckout {
    pub payment_id: PaymentId,
    pub amount_clp: i64,
    pub checkout: Checkout,
}

pub struct RefundSettlement {
    pub provider_refund_id: Option<String>,
    pub notes: String,
}

pub struct PaymentService<S, T, P> {
    store: Arc<S>,
    tools: Arc<T>,
    provider: Arc<P>,
}

impl<S, T, P> Clone for PaymentService<S, T, P> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            tools: Arc::clone(&self.tools),
            provider: Arc::clone(&self.provider),
        }
    }
}

fn client_entry(
    client: Client,
    action: &'static str,
    resource_type: &'static str,
    resource: Uuid,
) -> AuditEntry {
    let (actor_type, actor_id) = match client {
        Client::Guest { .. } => (ActorType::Guest, None),
        Client::Customer { account_id, .. } => (ActorType::Account, Some(account_id.as_uuid())),
    };
    AuditEntry {
        tenant_id: Some(client.booking().0),
        actor_type,
        actor_id,
        break_glass_grant_id: None,
        action,
        resource_type,
        resource_id: Some(resource),
        metadata: AuditMetadata::default(),
    }
}

fn webhook_entry(tenant: TenantId, action: &'static str, payment: PaymentId) -> AuditEntry {
    AuditEntry {
        tenant_id: Some(tenant),
        actor_type: ActorType::Webhook,
        actor_id: None,
        break_glass_grant_id: None,
        action,
        resource_type: "payment",
        resource_id: Some(payment.as_uuid()),
        metadata: AuditMetadata::default(),
    }
}

fn update_of(booking: &BookingRecord, status: BookingStatus) -> BookingUpdate {
    BookingUpdate {
        status,
        hold_expires_at: booking.hold_expires_at,
        approved_by: None,
        service: booking.service,
    }
}

/// Reserva propia leída en el contexto del cliente, ya autorizada.
async fn own_booking<X: PaymentTx + Send>(
    tx: &mut X,
    client: Client,
    permission: Permission,
    for_update: bool,
) -> Result<BookingRecord, AppError> {
    let (_, id) = client.booking();
    let booking = tx
        .booking(id, for_update)
        .await?
        .ok_or(AppError::NotFound)?;
    authorize(&client.actor(), permission, &booking_target(&booking, &[]))?;
    Ok(booking)
}

impl<S, T, P> PaymentService<S, T, P>
where
    S: PaymentStore,
    S::Tx: Send,
    T: Toolkit,
    P: PaymentProvider,
{
    pub fn new(store: Arc<S>, tools: Arc<T>, provider: Arc<P>) -> Self {
        Self {
            store,
            tools,
            provider,
        }
    }

    // ── Cobro ───────────────────────────────────────────────────────────────

    /// Cuenta del local en el proveedor activo. `None` si no la configuró (o, con
    /// `verified_only`, si aún no está verificada).
    async fn gateway_account(
        &self,
        tenant: TenantId,
        verified_only: bool,
    ) -> Result<Option<GatewayAccount>, AppError> {
        if !self.provider.requires_account() {
            return Ok(Some(GatewayAccount::default()));
        }
        // La transacción se cierra aquí: nunca se llama al proveedor con ella abierta.
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        tx.gateway_integration(self.provider.name())
            .await?
            .filter(|(_, verified)| *verified || !verified_only)
            .map(|(stored, _)| open_account(self.tools.as_ref(), &stored))
            .transpose()
    }

    /// Abre (o reabre) el cobro de una reserva `pending_payment`. Hay un solo pago por
    /// reserva: reintentar nunca genera un segundo cargo.
    pub async fn checkout(&self, client: Client) -> Result<StartedCheckout, AppError> {
        let (tenant, id) = client.booking();
        let mut tx = self.store.begin(client.context()).await?;
        own_booking(&mut tx, client, Permission::BookingSelfRead, false).await?;
        drop(tx);

        let account = self
            .gateway_account(tenant, true)
            .await?
            .ok_or(AppError::Conflict)?;

        // El cliente nunca escribe pagos: lo hace el sistema, ya comprobada la propiedad.
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        let booking = tx.booking(id, true).await?.ok_or(AppError::NotFound)?;
        let payable = booking.status == BookingStatus::PendingPayment
            && booking
                .hold_expires_at
                .is_some_and(|t| t > Timestamp::now());
        if !payable {
            return Err(AppError::Conflict);
        }
        let payment_id = match tx.payments_of(id).await?.first() {
            // Un pago abierto con otro proveedor no se puede cobrar con este.
            Some(existing) if existing.provider != self.provider.name() => {
                return Err(AppError::Conflict);
            }
            Some(existing) => existing.id,
            None => {
                let fresh = PaymentId::random();
                tx.insert_payment(fresh, id, self.provider.name()).await?;
                fresh
            }
        };
        tx.commit().await?;

        let checkout = self
            .provider
            .create_checkout(
                &account,
                CheckoutOrder {
                    tenant_id: tenant,
                    reference: payment_id,
                    booking_id: id,
                    amount: Clp::new(booking.amount_due_now_clp)?,
                    expires_at: booking.hold_expires_at,
                },
            )
            .await?;
        Ok(StartedCheckout {
            payment_id,
            amount_clp: booking.amount_due_now_clp,
            checkout,
        })
    }

    /// Verifica la firma, vuelve a preguntar al proveedor y aplica el resultado una sola vez.
    /// `provider` es el de la ruta: un aviso de otro proveedor no existe aquí.
    pub async fn webhook(
        &self,
        provider: &str,
        tenant: TenantId,
        request: WebhookRequest<'_>,
    ) -> Result<WebhookOutcome, AppError> {
        if provider != self.provider.name() {
            return Err(AppError::NotFound);
        }
        // Un local sin integración responde igual que una firma mala.
        let account = self
            .gateway_account(tenant, false)
            .await?
            .ok_or(AppError::InvalidSignature)?;
        let note = self
            .provider
            .authenticate_webhook(&account, request)
            .ok_or(AppError::InvalidSignature)?;
        if note.event_id.is_empty() || note.event_id.len() > MAX_EVENT_ID_CHARS {
            return Err(AppError::InvalidInput("event_id"));
        }
        let Some(external_payment_id) = note.external_payment_id else {
            return Ok(WebhookOutcome::Ignored);
        };
        let verified = self
            .provider
            .commit_or_verify(&account, &external_payment_id)
            .await?
            .ok_or(AppError::NotFound)?;
        if verified.outcome == ProviderOutcome::Pending {
            return Ok(WebhookOutcome::Pending);
        }

        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        // Antes de bloquear la reserva propia, para no cruzar bloqueos con otro aviso.
        tx.expire_stale_holds().await?;
        let booking = tx
            .booking(verified.booking_id, true)
            .await?
            .ok_or(AppError::NotFound)?;
        // Leído con la reserva bloqueada.
        let found = tx
            .payments_of(booking.id)
            .await?
            .into_iter()
            .find(|p| p.provider == self.provider.name())
            .ok_or(AppError::NotFound)?;
        let payment = tx
            .payment(found.id, true)
            .await?
            .ok_or(AppError::NotFound)?;
        let first = tx
            .claim_webhook_event(&WebhookEvent {
                provider: self.provider.name(),
                external_event_id: &note.event_id,
                payment_id: payment.id,
                payload_sha256: self.tools.sha256(request.body),
            })
            .await?;
        if !first {
            return Ok(WebhookOutcome::Duplicate);
        }
        let outcome = apply(&mut tx, tenant, booking, payment, &verified).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    // ── Faltas y anulaciones ────────────────────────────────────────────────

    /// El cliente anula: pierde el 100 % de lo pagado, sea abono o total.
    pub async fn cancel_by_client(&self, client: Client) -> Result<BookingRecord, AppError> {
        let (tenant, id) = client.booking();
        let mut tx = self.store.begin(client.context()).await?;
        let mut booking = own_booking(&mut tx, client, Permission::BookingSelfCancel, true).await?;
        let status = booking.status.apply(BookingEvent::ClientCancel)?;
        tx.mark_cancelled_by_client(id).await?;
        tx.release_allocations(id, "cancelled_by_client").await?;
        tx.forfeit_payments(id).await?;
        tx.withdraw_pending_reschedules(id).await?;
        tx.audit(&client_entry(
            client,
            "booking.cancel_by_client",
            "booking",
            id.as_uuid(),
        ))
        .await?;
        tx.enqueue(tenant, JOB_BOOKING_CANCELLED_BY_CLIENT, id.as_uuid())
            .await?;
        tx.commit().await?;
        booking.status = status;
        Ok(booking)
    }

    async fn member_tx(
        &self,
        principal: &Principal,
    ) -> Result<(StaffContext, Actor, S::Tx), AppError> {
        let (staff, actor) = member_of(principal)?;
        let tx = self
            .store
            .begin(TxContext::Member {
                account_id: principal.account_id,
                staff,
            })
            .await?;
        Ok((staff, actor, tx))
    }

    /// Inasistencia: retiene el 100 % de lo pagado. Solo una vez que la hora comenzó.
    pub async fn no_show(
        &self,
        principal: &Principal,
        id: BookingId,
    ) -> Result<BookingRecord, AppError> {
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        let mut booking = tx.booking(id, true).await?.ok_or(AppError::NotFound)?;
        let allocations = tx.allocations(id).await?;
        authorize(
            &actor,
            Permission::BookingAttend,
            &booking_target(&booking, &allocations),
        )?;
        let status = booking.status.apply(BookingEvent::NoShow)?;
        if booking.service.start() > Timestamp::now() {
            return Err(AppError::Conflict);
        }
        tx.update_booking(id, &update_of(&booking, status)).await?;
        tx.release_allocations(id, "no_show").await?;
        // Una cita con recursos de un colega la cierra quien pueda liberarlos todos.
        if tx.live_allocation_count(id).await? != 0 {
            return Err(AccessError::Forbidden.into());
        }
        tx.forfeit_payments(id).await?;
        tx.audit(&member_entry(
            principal,
            staff.tenant_id,
            "booking.no_show",
            "booking",
            id.as_uuid(),
        ))
        .await?;
        tx.commit().await?;
        booking.status = status;
        Ok(booking)
    }

    /// El local anula: lo pagado queda como crédito hasta que el cliente elija.
    pub async fn cancel_by_tenant(
        &self,
        principal: &Principal,
        id: BookingId,
    ) -> Result<BookingRecord, AppError> {
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        let mut booking = tx.booking(id, true).await?.ok_or(AppError::NotFound)?;
        let allocations = tx.allocations(id).await?;
        authorize(
            &actor,
            Permission::BookingManageOverride,
            &booking_target(&booking, &allocations),
        )?;
        let status = booking.status.apply(BookingEvent::TenantCancel)?;
        tx.update_booking(id, &update_of(&booking, status)).await?;
        tx.release_allocations(id, "cancelled_by_tenant").await?;
        // Lo pedido antes de anular ya no aplica: el cliente vuelve a elegir.
        tx.reject_pending_reschedules(id, staff.member_id).await?;
        tx.audit(&member_entry(
            principal,
            staff.tenant_id,
            "booking.cancel_by_tenant",
            "booking",
            id.as_uuid(),
        ))
        .await?;
        tx.enqueue(
            staff.tenant_id,
            JOB_BOOKING_CANCELLED_BY_TENANT,
            id.as_uuid(),
        )
        .await?;
        tx.commit().await?;
        booking.status = status;
        Ok(booking)
    }

    // ── Reembolsos ──────────────────────────────────────────────────────────

    /// Tras anular el local, el cliente elige devolución en vez de reagendar.
    pub async fn request_refund(&self, client: Client) -> Result<RefundId, AppError> {
        let (tenant, id) = client.booking();
        let mut tx = self.store.begin(client.context()).await?;
        own_booking(&mut tx, client, Permission::BookingSelfCancel, false).await?;
        drop(tx);

        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        // El bloqueo compite con la aprobación de un reagendamiento: solo una opción gana.
        let booking = tx.booking(id, true).await?.ok_or(AppError::NotFound)?;
        if booking.status != BookingStatus::CancelledByTenant || tx.has_refund(id).await? {
            return Err(AppError::Conflict);
        }
        let payment = tx
            .payments_of(id)
            .await?
            .into_iter()
            .find(|p| p.status == PaymentStatus::Paid)
            .ok_or(AppError::Conflict)?;
        let refund = RefundId::random();
        tx.insert_refund(&NewRefund {
            id: refund,
            tenant_id: tenant,
            payment_id: payment.id,
            booking_id: id,
            amount_clp: payment.amount_clp,
            reason: RefundReason::TenantCancelled,
            status: RefundStatus::Pending,
        })
        .await?;
        tx.withdraw_pending_reschedules(id).await?;
        tx.audit(&client_entry(
            client,
            "refund.request",
            "refund",
            refund.as_uuid(),
        ))
        .await?;
        tx.enqueue(tenant, JOB_REFUND_REQUESTED, refund.as_uuid())
            .await?;
        tx.commit().await?;
        Ok(refund)
    }

    pub async fn list_payments(
        &self,
        principal: &Principal,
    ) -> Result<Vec<PaymentRecord>, AppError> {
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        authorize(&actor, Permission::PaymentRead, &tenant_target(staff))?;
        tx.payments().await
    }

    pub async fn list_refunds(&self, principal: &Principal) -> Result<Vec<RefundView>, AppError> {
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        authorize(&actor, Permission::PaymentRead, &tenant_target(staff))?;
        tx.refunds().await
    }

    /// El local declara que ya devolvió el dinero.
    pub async fn mark_refund_processed(
        &self,
        principal: &Principal,
        id: RefundId,
        settlement: RefundSettlement,
    ) -> Result<RefundView, AppError> {
        if settlement.notes.chars().count() > MAX_NOTES_CHARS {
            return Err(AppError::InvalidInput("notes"));
        }
        if settlement
            .provider_refund_id
            .as_ref()
            .is_some_and(|r| r.is_empty() || r.len() > MAX_EVENT_ID_CHARS)
        {
            return Err(AppError::InvalidInput("provider_refund_id"));
        }
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        authorize(
            &actor,
            Permission::RefundMarkProcessed,
            &tenant_target(staff),
        )?;
        let found = tx.refund(id).await?.ok_or(AppError::NotFound)?;
        tx.booking(found.booking_id, true).await?;
        // Releído con la reserva bloqueada.
        let refund = tx.refund(id).await?.ok_or(AppError::NotFound)?;
        if !refund.status.is_open() {
            return Err(AppError::Conflict);
        }
        let payment = tx
            .payment(refund.payment_id, true)
            .await?
            .ok_or(AppError::NotFound)?;
        let status = payment.status.apply(PaymentEvent::Refunded {
            reason: refund.reason,
            full: refund.amount_clp == payment.amount_clp,
        })?;
        tx.process_refund(
            id,
            staff.member_id,
            settlement.provider_refund_id.as_deref(),
            &settlement.notes,
        )
        .await?;
        tx.set_payment_status(payment.id, status).await?;
        tx.audit(&member_entry(
            principal,
            staff.tenant_id,
            "refund.mark_processed",
            "refund",
            id.as_uuid(),
        ))
        .await?;
        let done = tx.refund(id).await?.ok_or(AppError::NotFound)?;
        tx.commit().await?;
        Ok(done)
    }
}

fn tenant_target(staff: StaffContext) -> Target {
    Target {
        tenant_id: Some(staff.tenant_id),
        ..Target::default()
    }
}

/// Efecto de un resultado verificado, con reserva y pago bloqueados.
async fn apply<X: PaymentTx + Send>(
    tx: &mut X,
    tenant: TenantId,
    booking: BookingRecord,
    payment: PaymentRecord,
    verified: &VerifiedPayment,
) -> Result<WebhookOutcome, AppError> {
    let external = verified.external_payment_id.as_str();
    match verified.outcome {
        ProviderOutcome::Pending => return Ok(WebhookOutcome::Pending),
        ProviderOutcome::Rejected => {
            if payment.status != PaymentStatus::Initiated {
                return Ok(WebhookOutcome::Ignored);
            }
            let status = payment.status.apply(PaymentEvent::Failed)?;
            tx.settle_payment(payment.id, status, external).await?;
            tx.audit(&webhook_entry(tenant, "payment.failed", payment.id))
                .await?;
            return Ok(WebhookOutcome::Applied);
        }
        ProviderOutcome::Reversed => {
            review(tx, tenant, payment.id, "payment.reversed").await?;
            return Ok(WebhookOutcome::Ignored);
        }
        ProviderOutcome::Approved => {}
    }
    if verified.amount.amount() != payment.amount_clp {
        review(tx, tenant, payment.id, "payment.amount_mismatch").await?;
        return Ok(WebhookOutcome::Ignored);
    }
    match payment.status {
        PaymentStatus::Initiated | PaymentStatus::Failed => {}
        PaymentStatus::Paid
        | PaymentStatus::Forfeited
        | PaymentStatus::PartiallyRefunded
        | PaymentStatus::Refunded => {
            // Otro cargo aprobado sobre un pago ya cobrado.
            if payment.external_payment_id.as_deref() != Some(external) {
                review(tx, tenant, payment.id, "payment.duplicate_charge").await?;
            }
            return Ok(WebhookOutcome::Ignored);
        }
    }
    let paid = payment.status.apply(PaymentEvent::Confirmed)?;

    match booking.status {
        BookingStatus::PendingPayment => {
            let status = booking.status.apply(BookingEvent::PaymentConfirmed)?;
            tx.settle_payment(payment.id, paid, external).await?;
            tx.update_booking(booking.id, &update_of(&booking, status))
                .await?;
            confirmed(tx, tenant, booking.id, payment.id).await?;
        }
        BookingStatus::Expired => {
            tx.settle_payment(payment.id, paid, external).await?;
            late_payment(tx, tenant, &booking, &payment).await?;
        }
        // La falta ya ocurrió: lo que llegue después se retiene igual.
        BookingStatus::CancelledByClient => {
            retain(
                tx,
                tenant,
                &payment,
                paid,
                ClientFault::CancelledByClient,
                external,
            )
            .await?;
        }
        BookingStatus::NoShow => {
            retain(tx, tenant, &payment, paid, ClientFault::NoShow, external).await?;
        }
        BookingStatus::Confirmed
        | BookingStatus::CheckedIn
        | BookingStatus::Completed
        | BookingStatus::CancelledByTenant => {
            tx.settle_payment(payment.id, paid, external).await?;
            tx.audit(&webhook_entry(tenant, "payment.paid", payment.id))
                .await?;
        }
        // Sin cobro abierto posible: queda registrado para que alguien lo mire.
        BookingStatus::PendingApproval
        | BookingStatus::Rejected
        | BookingStatus::ExpiredRefundRequired => {
            tx.settle_payment(payment.id, paid, external).await?;
            review(tx, tenant, payment.id, "payment.unexpected").await?;
        }
    }
    Ok(WebhookOutcome::Applied)
}

async fn review<X: PaymentTx + Send>(
    tx: &mut X,
    tenant: TenantId,
    payment: PaymentId,
    action: &'static str,
) -> Result<(), AppError> {
    tx.audit(&webhook_entry(tenant, action, payment)).await?;
    tx.enqueue(tenant, JOB_PAYMENT_REVIEW_ALERT, payment.as_uuid())
        .await
}

async fn retain<X: PaymentTx + Send>(
    tx: &mut X,
    tenant: TenantId,
    payment: &PaymentRecord,
    paid: PaymentStatus,
    fault: ClientFault,
    external: &str,
) -> Result<(), AppError> {
    let status = paid.apply(PaymentEvent::ClientFault(fault))?;
    tx.settle_payment(payment.id, status, external).await?;
    tx.audit(&webhook_entry(tenant, "payment.forfeited", payment.id))
        .await
}

async fn confirmed<X: PaymentTx + Send>(
    tx: &mut X,
    tenant: TenantId,
    booking: BookingId,
    payment: PaymentId,
) -> Result<(), AppError> {
    tx.audit(&webhook_entry(tenant, "payment.paid", payment))
        .await?;
    tx.enqueue(tenant, JOB_BOOKING_CONFIRMED, booking.as_uuid())
        .await
}

/// El plazo venció antes de acreditarse el pago: se intenta recuperar el mismo horario y los
/// mismos recursos; si ya no se puede, corresponde devolver.
async fn late_payment<X: PaymentTx + Send>(
    tx: &mut X,
    tenant: TenantId,
    booking: &BookingRecord,
    payment: &PaymentRecord,
) -> Result<(), AppError> {
    if reacquire(tx, booking).await? {
        let status = booking.status.apply(BookingEvent::LatePaymentSlotFree)?;
        tx.update_booking(booking.id, &update_of(booking, status))
            .await?;
        return confirmed(tx, tenant, booking.id, payment.id).await;
    }
    let status = booking.status.apply(BookingEvent::LatePaymentSlotTaken)?;
    tx.update_booking(booking.id, &update_of(booking, status))
        .await?;
    let refund = RefundId::random();
    tx.insert_refund(&NewRefund {
        id: refund,
        tenant_id: tenant,
        payment_id: payment.id,
        booking_id: booking.id,
        amount_clp: payment.amount_clp,
        reason: RefundReason::LatePaymentSlotTaken,
        status: RefundStatus::Required,
    })
    .await?;
    tx.audit(&webhook_entry(
        tenant,
        "payment.late_slot_taken",
        payment.id,
    ))
    .await?;
    tx.enqueue(tenant, JOB_LATE_PAYMENT_ALERT, refund.as_uuid())
        .await
}

/// `false` si el horario ya no está disponible; en ese caso no queda nada escrito.
async fn reacquire<X: PaymentTx + Send>(
    tx: &mut X,
    booking: &BookingRecord,
) -> Result<bool, AppError> {
    if booking.service.start() <= Timestamp::now() {
        return Ok(false);
    }
    let lost: Vec<NewAllocation> = tx
        .allocations(booking.id)
        .await?
        .into_iter()
        .filter(|a| a.released_reason.as_deref() == Some("expired"))
        .map(|a| NewAllocation {
            resource_id: a.resource_id,
            mode: a.mode,
            service: a.service,
            blocked: a.blocked,
            seats: a.seats,
            holds_slot: true,
        })
        .collect();
    if lost.is_empty() {
        return Ok(false);
    }
    let ids: Vec<ResourceId> = lost.iter().map(|a| a.resource_id).collect();
    tx.lock_resources(&ids).await?;
    for allocation in &lost {
        let agenda = tx
            .agenda(around(allocation.blocked)?, Some(booking.id))
            .await?;
        match check_free(
            &agenda,
            allocation.resource_id,
            allocation.blocked,
            allocation.seats,
        ) {
            Ok(()) => {}
            Err(AppError::SlotTaken) => return Ok(false),
            Err(other) => return Err(other),
        }
    }
    match tx.insert_allocations(booking.id, &lost).await {
        Ok(()) => Ok(true),
        Err(AppError::SlotTaken) => Ok(false),
        Err(other) => Err(other),
    }
}
