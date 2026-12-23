//! `PaymentService` (SPEC §6.4): el dinero confirma la reserva, se retiene ante una falta del
//! cliente y solo se devuelve si el local anuló la hora o el pago llegó cuando ya no existía.

use std::sync::Arc;

use domain::{
    BookingId, Clp, PaymentId, RefundId, ResourceId, TenantId,
    booking::{BookingEvent, BookingStatus},
    payment::{AttemptStatus, ClientFault, PaymentEvent, PaymentStatus, RefundStatus},
    rbac::{AccessError, Actor, Permission, Target, authorize},
    types::{ActorType, RefundReason},
};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::{
    AppError,
    audit::{AuditEntry, AuditMetadata},
    booking::{around, booking_target, check_free, member_entry, member_of},
    booking_ports::*,
    onboarding::open_account,
    outbox::{JobFailure, OutboxJob},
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

/// Pregunta al proveedor por un intento sin resultado.
pub const JOB_PAYMENT_RECONCILE: &str = "payment.reconcile";
/// Devuelve un cargo duplicado.
pub const JOB_REFUND_DUPLICATE: &str = "payment.refund_duplicate";

/// Cuándo se consulta un intento, contado desde que se abrió. Transbank responde por el estado
/// durante 7 días.
const RECONCILE_AFTER: [SignedDuration; 8] = [
    SignedDuration::from_mins(10),
    SignedDuration::from_mins(60),
    SignedDuration::from_hours(24),
    SignedDuration::from_hours(48),
    SignedDuration::from_hours(72),
    SignedDuration::from_hours(96),
    SignedDuration::from_hours(120),
    SignedDuration::from_hours(144),
];
/// Más de esto sin respuesta y la confirmación se da por no recibida.
const COMMIT_GRACE: SignedDuration = SignedDuration::from_mins(2);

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

    /// Abre (o reabre) el cobro de una reserva `pending_payment`. Hay un solo pago por reserva,
    /// aunque puede tener varios intentos: el segundo no se confirma si el primero ya cobró.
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
        let now = Timestamp::now();
        let payable = booking.status == BookingStatus::PendingPayment
            && booking.service.start() > now
            && booking.hold_expires_at.is_some_and(|t| t > now);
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
        if let Some(token) = &checkout.token_ws {
            // Registrado antes de entregarlo: si el proceso cae tras el cobro, se puede consultar.
            let attempt = Uuid::new_v4();
            let mut tx = self
                .store
                .begin(TxContext::Worker { tenant_id: tenant })
                .await?;
            tx.save_attempt(&NewAttempt {
                id: attempt,
                payment_id,
                provider: self.provider.name(),
                provider_token: token,
                amount_clp: booking.amount_due_now_clp,
                status: AttemptStatus::Open,
            })
            .await?;
            if let Some(wait) = RECONCILE_AFTER.first() {
                let at = Timestamp::now()
                    .checked_add(*wait)
                    .map_err(|_| AppError::InvalidInput("run_at"))?;
                tx.schedule_reconcile(attempt, 0, at).await?;
            }
            tx.commit().await?;
        }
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
        if self.provider.commit_captures()
            && let Some(answer) = self
                .start_commit(tenant, &account, &external_payment_id)
                .await?
        {
            return Ok(answer);
        }
        let verified = self
            .provider
            .commit_or_verify(&account, &external_payment_id)
            .await?
            .ok_or(AppError::NotFound)?;
        self.settle(
            tenant,
            &verified,
            &note.event_id,
            self.tools.sha256(request.body),
        )
        .await
    }

    /// Reserva el derecho a capturar: solo un intento propio, de una reserva impaga y sin otro
    /// intento en curso. `Some` = no hay que confirmar nada, y esa es la respuesta.
    async fn start_commit(
        &self,
        tenant: TenantId,
        account: &GatewayAccount,
        token: &str,
    ) -> Result<Option<WebhookOutcome>, AppError> {
        for retry in [false, true] {
            let mut tx = self
                .store
                .begin(TxContext::Worker { tenant_id: tenant })
                .await?;
            let provider = self.provider.name();
            // Lo que no se abrió aquí nunca se confirma.
            let found = tx
                .attempt_by_token(provider, token)
                .await?
                .ok_or(AppError::NotFound)?;
            tx.booking(found.booking_id, true).await?;
            // Releídos con la reserva bloqueada.
            let attempt = tx
                .attempt_by_token(provider, token)
                .await?
                .ok_or(AppError::NotFound)?;
            match attempt.status {
                AttemptStatus::Open | AttemptStatus::Committing => {}
                AttemptStatus::Settled | AttemptStatus::Closed => {
                    return Ok(Some(WebhookOutcome::Duplicate));
                }
                AttemptStatus::Superseded
                | AttemptStatus::RefundPending
                | AttemptStatus::Refunded => return Ok(Some(WebhookOutcome::Ignored)),
            }
            let payment = tx
                .payment(attempt.payment_id, true)
                .await?
                .ok_or(AppError::NotFound)?;
            if is_collected(payment.status) {
                tx.set_attempt_status(attempt.id, AttemptStatus::Superseded)
                    .await?;
                tx.audit(&webhook_entry(
                    tenant,
                    "payment.attempt_superseded",
                    payment.id,
                ))
                .await?;
                tx.commit().await?;
                return Ok(Some(WebhookOutcome::Ignored));
            }
            let rival = tx
                .committing_attempt(payment.id)
                .await?
                .filter(|other| other.id != attempt.id);
            let Some(rival) = rival else {
                tx.set_attempt_status(attempt.id, AttemptStatus::Committing)
                    .await?;
                tx.commit().await?;
                return Ok(None);
            };
            drop(tx);
            // Otro intento quedó sin resultado: antes de cobrar este hay que saber de aquel.
            if !retry {
                self.reconcile_attempt(tenant, account, &rival).await?;
            }
        }
        Ok(Some(WebhookOutcome::Pending))
    }

    /// Aplica lo que el proveedor afirma, una sola vez por `event_id`.
    async fn settle(
        &self,
        tenant: TenantId,
        verified: &VerifiedPayment,
        event_id: &str,
        payload_sha256: [u8; 32],
    ) -> Result<WebhookOutcome, AppError> {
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
                external_event_id: event_id,
                payment_id: payment.id,
                payload_sha256,
            })
            .await?;
        if !first {
            return Ok(WebhookOutcome::Duplicate);
        }
        let attempt = tx
            .attempt_by_token(self.provider.name(), &verified.external_payment_id)
            .await?;
        let duplicate = is_duplicate(&payment, verified);
        let outcome = apply(&mut tx, tenant, booking, payment.clone(), verified).await?;
        if duplicate {
            // La única devolución que no nace del local ni de un pago tardío: corrige un cobro.
            let id = tx
                .save_attempt(&NewAttempt {
                    id: Uuid::new_v4(),
                    payment_id: payment.id,
                    provider: self.provider.name(),
                    provider_token: &verified.external_payment_id,
                    amount_clp: verified.amount.amount(),
                    status: AttemptStatus::RefundPending,
                })
                .await?;
            tx.enqueue(tenant, JOB_REFUND_DUPLICATE, id).await?;
        } else if let Some(attempt) = attempt {
            let status = match verified.outcome {
                ProviderOutcome::Approved => AttemptStatus::Settled,
                ProviderOutcome::Rejected | ProviderOutcome::Reversed => AttemptStatus::Closed,
                ProviderOutcome::Pending => attempt.status,
            };
            tx.set_attempt_status(attempt.id, status).await?;
        }
        tx.commit().await?;
        Ok(outcome)
    }

    // ── Conciliación ────────────────────────────────────────────────────────

    /// Pregunta por un intento sin resultado. Nunca confirma: lo que el cliente no terminó de
    /// pagar se queda sin cobrar.
    async fn reconcile_attempt(
        &self,
        tenant: TenantId,
        account: &GatewayAccount,
        attempt: &AttemptRecord,
    ) -> Result<(), AppError> {
        let token = attempt.provider_token.as_str();
        let verified = self.provider.status(account, token).await?;
        let resolved = verified.filter(|v| match v.outcome {
            ProviderOutcome::Pending => false,
            // Autorizado sin que se pidiera confirmar: todavía no hay cargo que acreditar.
            ProviderOutcome::Approved => attempt.status == AttemptStatus::Committing,
            ProviderOutcome::Rejected | ProviderOutcome::Reversed => true,
        });
        if let Some(verified) = resolved {
            self.settle(
                tenant,
                &verified,
                token,
                self.tools.sha256(token.as_bytes()),
            )
            .await?;
            return Ok(());
        }
        let stale = attempt
            .updated_at
            .checked_add(COMMIT_GRACE)
            .is_ok_and(|limit| limit <= Timestamp::now());
        if attempt.status == AttemptStatus::Committing && stale {
            // La confirmación no llegó al proveedor: se puede volver a intentar.
            let mut tx = self
                .store
                .begin(TxContext::Worker { tenant_id: tenant })
                .await?;
            tx.booking(attempt.booking_id, true).await?;
            let unchanged = tx.attempt(attempt.id).await?.is_some_and(|now| {
                now.status == AttemptStatus::Committing && now.updated_at == attempt.updated_at
            });
            if unchanged {
                tx.set_attempt_status(attempt.id, AttemptStatus::Open)
                    .await?;
                tx.commit().await?;
            }
        }
        Ok(())
    }

    /// Trabajo `payment.reconcile`: cubre la caída entre la captura y su registro.
    pub async fn reconcile(&self, job: &OutboxJob) -> Result<(), JobFailure> {
        let (tenant, id) = (job.tenant_id, job.entity()?);
        let round = job
            .payload
            .get("round")
            .and_then(serde_json::Value::as_u64)
            .and_then(|r| usize::try_from(r).ok())
            .unwrap_or(0);
        let unresolved =
            |s: AttemptStatus| matches!(s, AttemptStatus::Open | AttemptStatus::Committing);
        let Some(attempt) = self
            .attempt(tenant, id)
            .await?
            .filter(|a| unresolved(a.status))
        else {
            return Ok(());
        };
        let asked = match self.gateway_account(tenant, false).await {
            Ok(Some(account)) => self.reconcile_attempt(tenant, &account, &attempt).await,
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        };
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        tx.booking(attempt.booking_id, true).await?;
        let Some(attempt) = tx.attempt(id).await?.filter(|a| unresolved(a.status)) else {
            return Ok(());
        };
        match RECONCILE_AFTER.get(round + 1) {
            // Un proveedor caído no corta la serie: se vuelve a preguntar en la siguiente.
            Some(wait) => {
                let at = attempt
                    .created_at
                    .checked_add(*wait)
                    .map_err(|_| AppError::InvalidInput("run_at"))?;
                let next = u32::try_from(round + 1).map_err(|_| AppError::InvalidInput("round"))?;
                tx.schedule_reconcile(id, next, at).await?;
            }
            None => {
                // Se cierra dentro del plazo en que el proveedor permite consultar.
                tx.set_attempt_status(id, AttemptStatus::Closed).await?;
                if asked.is_err() || attempt.status == AttemptStatus::Committing {
                    review(&mut tx, tenant, attempt.payment_id, "payment.unreconciled").await?;
                }
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn attempt(&self, tenant: TenantId, id: Uuid) -> Result<Option<AttemptRecord>, AppError> {
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        tx.attempt(id).await
    }

    /// Trabajo `payment.refund_duplicate`: devuelve el cargo sobrante y nada más.
    pub async fn refund_duplicate(&self, job: &OutboxJob) -> Result<(), JobFailure> {
        let (tenant, id) = (job.tenant_id, job.entity()?);
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        let Some(attempt) = tx
            .attempt(id)
            .await?
            .filter(|a| a.status == AttemptStatus::RefundPending)
        else {
            return Ok(());
        };
        let payment = tx.payment(attempt.payment_id, false).await?;
        drop(tx);
        // El cargo que sí pagó la reserva es intocable por esta vía.
        if payment.is_none_or(|p| {
            p.external_payment_id.as_deref() == Some(attempt.provider_token.as_str())
                || p.external_payment_id.is_none()
        }) {
            return Err(JobFailure {
                code: "not_a_duplicate".to_owned(),
                permanent: true,
            });
        }
        let account = self
            .gateway_account(tenant, false)
            .await?
            .ok_or(AppError::Conflict)?;
        self.provider
            .refund(
                &account,
                &attempt.provider_token,
                Clp::new(attempt.amount_clp).map_err(AppError::from)?,
                &format!("duplicate:{id}"),
            )
            .await?;
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        tx.set_attempt_status(id, AttemptStatus::Refunded).await?;
        tx.audit(&webhook_entry(
            tenant,
            "payment.duplicate_refunded",
            attempt.payment_id,
        ))
        .await?;
        tx.commit().await?;
        Ok(())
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
        after: Option<Uuid>,
    ) -> Result<Vec<PaymentRecord>, AppError> {
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        authorize(&actor, Permission::PaymentRead, &tenant_target(staff))?;
        tx.payments(after).await
    }

    pub async fn list_refunds(
        &self,
        principal: &Principal,
        after: Option<Uuid>,
    ) -> Result<Vec<RefundView>, AppError> {
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        authorize(&actor, Permission::PaymentRead, &tenant_target(staff))?;
        tx.refunds(after).await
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

/// Ya se cobró: cualquier otro cargo aprobado sobra.
fn is_collected(status: PaymentStatus) -> bool {
    match status {
        PaymentStatus::Initiated | PaymentStatus::Failed => false,
        PaymentStatus::Paid
        | PaymentStatus::Forfeited
        | PaymentStatus::PartiallyRefunded
        | PaymentStatus::Refunded => true,
    }
}

fn is_duplicate(payment: &PaymentRecord, verified: &VerifiedPayment) -> bool {
    verified.outcome == ProviderOutcome::Approved
        && is_collected(payment.status)
        && payment.external_payment_id.as_deref() != Some(verified.external_payment_id.as_str())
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
    if is_duplicate(&payment, verified) {
        review(tx, tenant, payment.id, "payment.duplicate_charge").await?;
        return Ok(WebhookOutcome::Ignored);
    }
    if is_collected(payment.status) {
        return Ok(WebhookOutcome::Ignored);
    }
    if verified.amount.amount() != payment.amount_clp {
        review(tx, tenant, payment.id, "payment.amount_mismatch").await?;
        return Ok(WebhookOutcome::Ignored);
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
