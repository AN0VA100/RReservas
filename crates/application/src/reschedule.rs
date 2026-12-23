//! `RescheduleService` (SPEC §5.1 y §6.4): el cliente solo pide; el local confirma.

use std::sync::Arc;

use domain::{
    AccountId, BookingId, CustomerId, MemberId, RescheduleRequestId, ResourceId, TenantId,
    booking::{BookingEvent, BookingStatus},
    rbac::{Actor, Permission, Target, authorize},
    reschedule::{RescheduleOrigin, RescheduleRequestStatus, authorize_staff_direct},
    slots::{Buffers, ServiceTiming, TimeRange},
    types::ActorType,
};
use jiff::{Timestamp, civil::Date};

use crate::{
    AppError,
    audit::{AuditEntry, AuditMetadata},
    booking::{
        allocations_for, around, booking_target, check_free, member_entry, member_of, midnight_utc,
        shift, slot_for, timezone,
    },
    booking_ports::*,
    ports::{Principal, StaffContext},
};

pub const JOB_RESCHEDULE_REQUESTED: &str = "reschedule.requested";
pub const JOB_RESCHEDULE_APPROVED: &str = "reschedule.approved";
pub const JOB_RESCHEDULE_REJECTED: &str = "reschedule.rejected";
const MAX_REASON_CHARS: usize = 500;

/// Cliente ya identificado: por su enlace de gestión o por su cuenta.
#[derive(Debug, Clone, Copy)]
pub enum Client {
    Guest {
        tenant_id: TenantId,
        booking_id: BookingId,
    },
    Customer {
        tenant_id: TenantId,
        booking_id: BookingId,
        account_id: AccountId,
        customer_id: CustomerId,
    },
}

impl Client {
    pub(crate) fn context(self) -> TxContext {
        match self {
            Self::Guest {
                tenant_id,
                booking_id,
            } => TxContext::Guest {
                tenant_id,
                booking_id,
            },
            Self::Customer {
                account_id,
                customer_id,
                ..
            } => TxContext::Customer {
                account_id,
                customer_id,
            },
        }
    }

    pub(crate) const fn booking(self) -> (TenantId, BookingId) {
        match self {
            Self::Guest {
                tenant_id,
                booking_id,
            }
            | Self::Customer {
                tenant_id,
                booking_id,
                ..
            } => (tenant_id, booking_id),
        }
    }

    pub(crate) fn actor(self) -> Actor {
        match self {
            Self::Guest {
                tenant_id,
                booking_id,
            } => Actor::Guest {
                tenant_id,
                booking_id,
            },
            Self::Customer { customer_id, .. } => Actor::Customer { customer_id },
        }
    }

    fn audit(self, action: &'static str, request: RescheduleRequestId) -> AuditEntry {
        let (actor_type, actor_id) = match self {
            Self::Guest { .. } => (ActorType::Guest, None),
            Self::Customer { account_id, .. } => (ActorType::Account, Some(account_id.as_uuid())),
        };
        AuditEntry {
            tenant_id: Some(self.booking().0),
            actor_type,
            actor_id,
            break_glass_grant_id: None,
            action,
            resource_type: "reschedule_request",
            resource_id: Some(request.as_uuid()),
            metadata: AuditMetadata::default(),
        }
    }
}

pub struct Proposal {
    pub start_at: Timestamp,
    /// Vacío = los mismos recursos de la cita.
    pub resource_ids: Vec<ResourceId>,
    pub reason: String,
}

pub struct RescheduleService<S> {
    store: Arc<S>,
}

impl<S> Clone for RescheduleService<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
        }
    }
}

fn current_resources(allocations: &[AllocationView]) -> Vec<ResourceId> {
    let live: Vec<ResourceId> = allocations
        .iter()
        .filter(|a| a.is_live())
        .map(|a| a.resource_id)
        .collect();
    if !live.is_empty() {
        return live;
    }
    allocations
        .iter()
        .filter(|a| a.still_relevant())
        .map(|a| a.resource_id)
        .collect()
}

/// Misma duración de atención, en el horario propuesto.
fn proposed_range(booking: &BookingRecord, start: Timestamp) -> Result<TimeRange, AppError> {
    let seconds = booking.service.end().as_second() - booking.service.start().as_second();
    Ok(TimeRange::new(start, shift(start, seconds)?)?)
}

fn validate_proposal(proposal: &Proposal) -> Result<(), AppError> {
    if proposal.reason.chars().count() > MAX_REASON_CHARS {
        return Err(AppError::InvalidInput("reason"));
    }
    if proposal.start_at <= Timestamp::now() {
        return Err(AppError::InvalidInput("start_at"));
    }
    let mut ids = proposal.resource_ids.clone();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != proposal.resource_ids.len() || ids.len() > 10 {
        return Err(AppError::InvalidInput("resource_ids"));
    }
    Ok(())
}

impl<S: BookingStore> RescheduleService<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    /// Horas libres a las que podría moverse la cita, con su misma duración y recursos. Es
    /// orientativo: pedirlas no reserva nada.
    pub async fn options(
        &self,
        client: Client,
        from: Date,
        to: Date,
    ) -> Result<(String, Vec<TimeRange>), AppError> {
        let (tenant, id) = client.booking();
        let mut tx = self.store.begin(client.context()).await?;
        let booking = tx.booking(id, false).await?.ok_or(AppError::NotFound)?;
        let allocations = tx.allocations(id).await?;
        authorize(
            &client.actor(),
            Permission::RescheduleRequest,
            &booking_target(&booking, &allocations),
        )?;
        drop(tx);
        let window = TimeRange::new(
            shift(midnight_utc(from)?, -2 * 86_400)?,
            shift(midnight_utc(to)?, 3 * 86_400)?,
        )?;
        let schedule = self
            .store
            .public_schedule(tenant, booking.service_id, window)
            .await?
            .ok_or(AppError::NotFound)?;
        let tz = timezone(&schedule.timezone)?;
        let seconds = booking.service.end().as_second() - booking.service.start().as_second();
        let timing = ServiceTiming {
            duration_min: u32::try_from(seconds / 60)
                .map_err(|_| AppError::InvalidInput("duración"))?,
            buffers: Buffers::resolve(
                schedule.service.buffer_before_min,
                schedule.service.buffer_after_min,
                schedule.buffers,
            ),
            step_min: schedule.service.step_min,
        };
        let resources = current_resources(&allocations);
        let now = Timestamp::now();
        let mut slots = Vec::new();
        let mut date = from;
        while date <= to {
            slots.extend(
                schedule
                    .agenda
                    .open_slots(&tz, date, timing, &schedule.requirements, &resources)?
                    .into_iter()
                    .map(|s| s.service)
                    .filter(|s| s.start() > now && *s != booking.service),
            );
            date = date
                .tomorrow()
                .map_err(|_| AppError::InvalidInput("rango de fechas"))?;
        }
        Ok((schedule.timezone, slots))
    }

    /// Solo registra la solicitud: no toca asignaciones ni reserva el horario propuesto.
    pub async fn request(
        &self,
        client: Client,
        proposal: Proposal,
    ) -> Result<RescheduleRecord, AppError> {
        validate_proposal(&proposal)?;
        let (tenant, id) = client.booking();
        // La agenda pública usa otra conexión: se lee antes de abrir la transacción.
        if !proposal.resource_ids.is_empty() {
            let mut tx = self.store.begin(client.context()).await?;
            let booking = tx.booking(id, false).await?.ok_or(AppError::NotFound)?;
            drop(tx);
            let schedule = self
                .store
                .public_schedule(
                    tenant,
                    booking.service_id,
                    proposed_range(&booking, proposal.start_at)?,
                )
                .await?
                .ok_or(AppError::NotFound)?;
            schedule
                .agenda
                .fit(&schedule.requirements, &proposal.resource_ids)
                .ok_or(AppError::InvalidInput("resource_ids"))?;
        }
        let mut tx = self.store.begin(client.context()).await?;
        let booking = tx.booking(id, false).await?.ok_or(AppError::NotFound)?;
        let allocations = tx.allocations(id).await?;
        authorize(
            &client.actor(),
            Permission::RescheduleRequest,
            &booking_target(&booking, &allocations),
        )?;
        // Transición válida solo desde una cita confirmada o cancelada por el local.
        booking.status.apply(BookingEvent::RescheduleApproved)?;
        if tx.has_refund(id).await? {
            return Err(AppError::Conflict);
        }
        let current = current_resources(&allocations);
        let resources = if proposal.resource_ids.is_empty() {
            current
        } else {
            proposal.resource_ids
        };
        let origin = match booking.status {
            BookingStatus::CancelledByTenant => RescheduleOrigin::TenantCancelledRecovery,
            BookingStatus::PendingApproval
            | BookingStatus::PendingPayment
            | BookingStatus::Confirmed
            | BookingStatus::CheckedIn
            | BookingStatus::Completed
            | BookingStatus::NoShow
            | BookingStatus::CancelledByClient
            | BookingStatus::Rejected
            | BookingStatus::Expired
            | BookingStatus::ExpiredRefundRequired => RescheduleOrigin::ClientRequest,
        };
        let record = RescheduleRecord {
            id: RescheduleRequestId::random(),
            booking_id: id,
            origin,
            proposed: proposed_range(&booking, proposal.start_at)?,
            proposed_resources: resources,
            status: RescheduleRequestStatus::Pending,
        };
        tx.insert_reschedule(&NewReschedule {
            tenant_id: tenant,
            record: record.clone(),
            reason: proposal.reason,
            requested_by_customer: match client {
                Client::Customer { customer_id, .. } => Some(customer_id),
                Client::Guest { .. } => None,
            },
            member: None,
        })
        .await?;
        tx.audit(&client.audit("reschedule.request", record.id))
            .await?;
        tx.enqueue(tenant, JOB_RESCHEDULE_REQUESTED, record.id.as_uuid())
            .await?;
        tx.commit().await?;
        Ok(record)
    }

    pub async fn withdraw(
        &self,
        client: Client,
        request: RescheduleRequestId,
    ) -> Result<(), AppError> {
        let (_, id) = client.booking();
        let mut tx = self.store.begin(client.context()).await?;
        let booking = tx.booking(id, false).await?.ok_or(AppError::NotFound)?;
        let record = tx
            .reschedule(request)
            .await?
            .filter(|r| r.booking_id == id)
            .ok_or(AppError::NotFound)?;
        let target = booking_target(&booking, &[]);
        let status = record.status.withdraw(&client.actor(), &target)?;
        if !tx.close_reschedule(request, status, None).await? {
            return Err(AppError::Conflict);
        }
        tx.audit(&client.audit("reschedule.withdraw", request))
            .await?;
        tx.commit().await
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

    /// Solicitudes pendientes visibles para el integrante.
    pub async fn pending(
        &self,
        principal: &Principal,
        after: Option<uuid::Uuid>,
    ) -> Result<Vec<RescheduleRecord>, AppError> {
        let (_, _, mut tx) = self.member_tx(principal).await?;
        tx.pending_reschedules(after).await
    }

    /// Carga solicitud y cita (bloqueada) con lo que el ABAC necesita saber de ambas.
    async fn load(
        tx: &mut S::Tx,
        request: RescheduleRequestId,
    ) -> Result<(RescheduleRecord, BookingRecord, Vec<AllocationView>, Target), AppError> {
        let found = tx.reschedule(request).await?.ok_or(AppError::NotFound)?;
        let booking = tx
            .booking(found.booking_id, true)
            .await?
            .ok_or(AppError::NotFound)?;
        // Releída con la cita bloqueada.
        let record = tx.reschedule(request).await?.ok_or(AppError::NotFound)?;
        let allocations = tx.allocations(booking.id).await?;
        let mut target = booking_target(&booking, &allocations);
        let agenda = tx
            .agenda(around(record.proposed)?, Some(booking.id))
            .await?;
        target.proposed_professionals = record
            .proposed_resources
            .iter()
            .filter_map(|id| agenda.resources.iter().find(|r| r.id == *id))
            .filter(|r| r.resource_type == domain::types::ResourceType::Professional)
            .map(|r| r.assigned_member)
            .collect();
        Ok((record, booking, allocations, target))
    }

    pub async fn approve(
        &self,
        principal: &Principal,
        request: RescheduleRequestId,
    ) -> Result<BookingRecord, AppError> {
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        let (record, booking, allocations, target) = Self::load(&mut tx, request).await?;
        let status = record.status.approve(&actor, &target)?;
        let moved = relocate(
            &mut tx,
            booking,
            &allocations,
            record.proposed.start(),
            &record.proposed_resources,
        )
        .await?;
        if !tx
            .close_reschedule(request, status, Some(staff.member_id))
            .await?
        {
            return Err(AppError::Conflict);
        }
        finish(
            &mut tx,
            principal,
            staff.tenant_id,
            "reschedule.approve",
            request,
            &moved,
        )
        .await?;
        tx.commit().await?;
        Ok(moved)
    }

    pub async fn reject(
        &self,
        principal: &Principal,
        request: RescheduleRequestId,
    ) -> Result<(), AppError> {
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        let (record, _, _, mut target) = Self::load(&mut tx, request).await?;
        // Rechazar no mueve la cita: no hay profesional que cambie.
        target.proposed_professionals.clear();
        let status = record.status.reject(&actor, &target)?;
        if !tx
            .close_reschedule(request, status, Some(staff.member_id))
            .await?
        {
            return Err(AppError::Conflict);
        }
        tx.audit(&member_entry(
            principal,
            staff.tenant_id,
            "reschedule.reject",
            "reschedule_request",
            request.as_uuid(),
        ))
        .await?;
        tx.enqueue(staff.tenant_id, JOB_RESCHEDULE_REJECTED, request.as_uuid())
            .await?;
        tx.commit().await
    }

    /// `staff_direct`: misma transacción atómica, exclusiva de `owner` y `admin`.
    pub async fn direct(
        &self,
        principal: &Principal,
        id: BookingId,
        proposal: Proposal,
    ) -> Result<BookingRecord, AppError> {
        validate_proposal(&proposal)?;
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        let booking = tx.booking(id, true).await?.ok_or(AppError::NotFound)?;
        let allocations = tx.allocations(id).await?;
        authorize_staff_direct(&actor, &booking_target(&booking, &allocations))?;
        let resources = if proposal.resource_ids.is_empty() {
            current_resources(&allocations)
        } else {
            proposal.resource_ids
        };
        let moved = relocate(
            &mut tx,
            booking,
            &allocations,
            proposal.start_at,
            &resources,
        )
        .await?;
        let request = RescheduleRequestId::random();
        let member: MemberId = staff.member_id;
        // Lo que el cliente pidió antes ya no aplica: aprobarlo después desharía este cambio.
        tx.reject_pending_reschedules(id, member).await?;
        tx.insert_reschedule(&NewReschedule {
            tenant_id: staff.tenant_id,
            record: RescheduleRecord {
                id: request,
                booking_id: id,
                origin: RescheduleOrigin::StaffDirect,
                proposed: moved.service,
                proposed_resources: resources,
                status: RescheduleRequestStatus::Approved,
            },
            reason: proposal.reason,
            requested_by_customer: None,
            member: Some(member),
        })
        .await?;
        finish(
            &mut tx,
            principal,
            staff.tenant_id,
            "reschedule.direct",
            request,
            &moved,
        )
        .await?;
        tx.commit().await?;
        Ok(moved)
    }
}

/// Intercambia las asignaciones dentro de la transacción en curso. Cualquier error la descarta
/// completa y la cita original queda intacta.
async fn relocate<X: BookingTx + Send>(
    tx: &mut X,
    mut booking: BookingRecord,
    allocations: &[AllocationView],
    start: Timestamp,
    resources: &[ResourceId],
) -> Result<BookingRecord, AppError> {
    let status = booking.status.apply(BookingEvent::RescheduleApproved)?;
    if tx.has_refund(booking.id).await? {
        return Err(AppError::Conflict);
    }
    if start <= Timestamp::now() {
        return Err(AppError::SlotTaken);
    }
    let settings = tx.tenant_settings().await?;
    let service = tx
        .service(booking.service_id)
        .await?
        .ok_or(AppError::Conflict)?;
    let requirements = tx.requirements(service.id).await?;
    tx.expire_stale_holds().await?;

    let range = proposed_range(&booking, start)?;
    let minutes = u32::try_from((range.end().as_second() - range.start().as_second()) / 60)
        .map_err(|_| AppError::InvalidInput("duración"))?;
    let buffers = Buffers::resolve(
        service.buffer_before_min,
        service.buffer_after_min,
        settings.buffers,
    );
    let slot = slot_for(start, minutes, buffers)?;

    let mut ids = resources.to_vec();
    ids.extend(current_resources(allocations));
    ids.sort_unstable();
    ids.dedup();
    tx.lock_resources(&ids).await?;
    let agenda = tx.agenda(around(slot.blocked)?, Some(booking.id)).await?;
    let assignments = agenda
        .fit(&requirements, resources)
        .ok_or(AppError::InvalidInput("resource_ids"))?;
    for assignment in &assignments {
        check_free(
            &agenda,
            assignment.resource_id,
            slot.blocked,
            assignment.seats,
        )?;
    }

    tx.release_for_reschedule(booking.id).await?;
    let new = allocations_for(&assignments, slot, true);
    tx.insert_allocations(booking.id, &new).await?;
    // Si queda alguna asignación que el actor no ve, no puede mover la cita.
    if u64::try_from(new.len()).ok() != Some(tx.live_allocation_count(booking.id).await?) {
        return Err(domain::rbac::AccessError::Forbidden.into());
    }
    booking.status = status;
    booking.service = slot.service;
    tx.update_booking(
        booking.id,
        &BookingUpdate {
            status,
            hold_expires_at: booking.hold_expires_at,
            approved_by: None,
            service: slot.service,
        },
    )
    .await?;
    Ok(booking)
}

async fn finish<X: BookingTx + Send>(
    tx: &mut X,
    principal: &Principal,
    tenant: TenantId,
    action: &'static str,
    request: RescheduleRequestId,
    booking: &BookingRecord,
) -> Result<(), AppError> {
    tx.audit(&member_entry(
        principal,
        tenant,
        action,
        "reschedule_request",
        request.as_uuid(),
    ))
    .await?;
    tx.enqueue(tenant, JOB_RESCHEDULE_APPROVED, booking.id.as_uuid())
        .await
}
