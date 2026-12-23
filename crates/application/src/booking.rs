//! `BookingService` (SPEC §6.3 y §6.4): disponibilidad, creación y operación del local.

use std::sync::Arc;

use domain::{
    AccountId, AddonId, BookingId, Clp, CustomerId, MemberId, ResourceId, ServiceId, TenantId,
    agenda::{Agenda, Assignment, Requirement, service_duration},
    booking::{BookingEvent, BookingStatus},
    contact::{Email, PhoneE164},
    rbac::{AccessError, Actor, AuthStrength, MemberActor, Permission, Target, authorize},
    slots::{Buffers, ServiceTiming, Slot, TimeRange},
    types::{ActorType, Channel, ConsentType, KeyScope, PaymentMode, PrivacyPurpose},
};
use jiff::{
    SignedDuration, Timestamp,
    civil::{Date, Time},
    tz::TimeZone,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AppError, InfraError,
    audit::{AuditEntry, AuditMetadata},
    booking_ports::*,
    ports::{LiveGrant, Principal, StaffContext, Toolkit, WrappedKey},
};

/// Días que abarca como máximo una consulta de disponibilidad.
pub const MAX_AVAILABILITY_DAYS: i32 = 16;
const MAX_NOTES_CHARS: usize = 2_000;
/// Reservas sin pagar o sin aprobar que un número de WhatsApp puede tener en un local.
pub const MAX_UNPAID_WHATSAPP: u32 = 2;

pub const JOB_BOOKING_CREATED: &str = "booking.created";
pub const JOB_BOOKING_APPROVED: &str = "booking.approved";
pub const JOB_BOOKING_REJECTED: &str = "booking.rejected";

/// Versión de los textos provisionales. Cambia cada vez que cambia uno de ellos.
pub const DRAFT_VERSION: &str = "borrador-2";

/// Texto legal vigente; se guarda su versión y SHA-256 con cada aceptación.
#[derive(Debug, Clone)]
pub struct LegalDocument {
    pub version: String,
    pub text: String,
}

impl LegalDocument {
    /// Sin revisión legal: no sirve en producción.
    #[must_use]
    pub fn is_draft(&self) -> bool {
        self.version.to_lowercase().starts_with("borrador")
    }
}

#[derive(Debug, Clone)]
pub struct LegalDocuments {
    pub payment_non_refundable: LegalDocument,
    pub age_18_plus: LegalDocument,
    pub sensitive_data_processing: LegalDocument,
    /// Opcional: sin él no hay recordatorio.
    pub operational_reminders: LegalDocument,
    /// Contrato de encargo de tratamiento que acepta el `owner` del local.
    pub dpa: LegalDocument,
}

impl Default for LegalDocuments {
    /// Borradores: los textos definitivos requieren asesoría legal (SPEC, nota legal).
    fn default() -> Self {
        let draft = |text: &str| LegalDocument {
            version: DRAFT_VERSION.to_owned(),
            text: text.to_owned(),
        };
        Self {
            payment_non_refundable: draft(
                "Entiendo que el pago no se devuelve si cancelo o no asisto a mi hora. Al reservar \
                 para una fecha y hora determinadas, acepto que se excluye el derecho a retracto \
                 del artículo 3 bis de la Ley N° 19.496. Si el local anula la hora, puedo pedir \
                 la devolución o reagendar.",
            ),
            age_18_plus: draft("Declaro que tengo 18 años o más."),
            sensitive_data_processing: draft(
                "Autorizo el tratamiento de los datos sensibles que entrego para esta atención.",
            ),
            operational_reminders: draft("Quiero recibir un recordatorio de mi hora."),
            dpa: draft(
                "El local, como responsable, encarga a la plataforma el tratamiento de los datos de sus clientes.",
            ),
        }
    }
}

/// Versiones que el cliente declara haber aceptado, cada una por separado.
#[derive(Debug, Clone, Default)]
pub struct AcceptedConsents {
    pub payment_non_refundable: Option<String>,
    pub age_18_plus: Option<String>,
    pub sensitive_data_processing: Option<String>,
    pub operational_reminders: Option<String>,
}

pub struct GuestContact {
    pub full_name: String,
    pub email: Option<String>,
    pub phone: Option<String>,
}

/// Datos de la petición; son PII y solo se guardan cifrados.
#[derive(Default)]
pub struct ClientMeta {
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

pub struct BookingRequest {
    /// `Web` o `Whatsapp`; este último exige teléfono.
    pub channel: Channel,
    pub service_id: ServiceId,
    pub addon_ids: Vec<AddonId>,
    /// Solo para servicios de duración variable.
    pub duration_min: Option<u32>,
    pub start_at: Timestamp,
    /// Recursos elegidos; lo no indicado es "cualquiera disponible".
    pub resource_ids: Vec<ResourceId>,
    pub payment_mode: PaymentMode,
    /// Obligatorio sin sesión de cliente.
    pub guest: Option<GuestContact>,
    pub customer_notes: Option<Zeroizing<String>>,
    pub sensitive_notes: Option<Zeroizing<String>>,
    pub consents: AcceptedConsents,
    pub idempotency_key: String,
    pub meta: ClientMeta,
}

#[derive(Debug, Clone, Copy)]
pub struct SignedInCustomer {
    pub account_id: AccountId,
    pub customer_id: CustomerId,
}

pub struct BookingCreated {
    pub id: BookingId,
    pub status: BookingStatus,
    pub service: TimeRange,
    pub total: Clp,
    pub deposit: Clp,
    pub due_now: Clp,
    pub hold_expires_at: Option<Timestamp>,
    /// Secreto del enlace de gestión: se entrega una sola vez.
    pub manage_token: Zeroizing<String>,
}

pub struct AvailabilityQuery {
    pub service_id: ServiceId,
    pub from: Date,
    pub to: Date,
    pub addon_ids: Vec<AddonId>,
    pub duration_min: Option<u32>,
    pub resource_id: Option<ResourceId>,
}

pub struct Availability {
    pub timezone: String,
    pub slots: Vec<TimeRange>,
    /// Documentos que habrá que aceptar para reservar este servicio.
    pub documents: Vec<(ConsentType, LegalDocument)>,
    pub sensitive_document: Option<LegalDocument>,
    /// Aceptarlo es opcional.
    pub reminders_document: LegalDocument,
}

fn corrupt(what: &str) -> AppError {
    InfraError(format!("corrupt_{what}")).into()
}

pub(crate) fn timezone(name: &str) -> Result<TimeZone, AppError> {
    TimeZone::get(name).map_err(|_| corrupt("timezone"))
}

pub(crate) fn shift(t: Timestamp, seconds: i64) -> Result<Timestamp, AppError> {
    t.checked_add(SignedDuration::from_secs(seconds))
        .map_err(|_| AppError::InvalidInput("fecha fuera de rango"))
}

/// Medianoche UTC de una fecha; con margen, sirve para cualquier zona horaria.
pub(crate) fn midnight_utc(date: Date) -> Result<Timestamp, AppError> {
    date.to_datetime(Time::midnight())
        .to_zoned_datetime(TimeZone::UTC)
        .map(|z| z.timestamp())
        .map_err(|_| AppError::InvalidInput("rango de fechas"))
}

/// Ventana a leer para juzgar un bloque: un día de margen a cada lado, así la carga de cada
/// recurso considera la jornada completa.
pub(crate) fn around(range: TimeRange) -> Result<TimeRange, AppError> {
    Ok(TimeRange::new(
        shift(range.start(), -86_400)?,
        shift(range.end(), 86_400)?,
    )?)
}

/// Bloque completo (preparación, atención y limpieza) de una atención.
pub(crate) fn slot_for(
    start: Timestamp,
    duration_min: u32,
    buffers: Buffers,
) -> Result<Slot, AppError> {
    let end = shift(start, i64::from(duration_min) * 60)?;
    Ok(Slot {
        service: TimeRange::new(start, end)?,
        blocked: TimeRange::new(
            shift(start, -i64::from(buffers.before_min) * 60)?,
            shift(end, i64::from(buffers.after_min) * 60)?,
        )?,
    })
}

/// Recursos que podrían participar, para bloquearlos antes de mirar la ocupación.
pub(crate) fn candidates(agenda: &Agenda, requirements: &[Requirement]) -> Vec<ResourceId> {
    agenda
        .resources
        .iter()
        .filter(|r| {
            requirements.iter().any(|q| {
                q.resource_type == r.resource_type && q.resource_id.is_none_or(|id| id == r.id)
            })
        })
        .map(|r| r.id)
        .collect()
}

/// Extras pedidos, sin repetidos y todos vigentes para el servicio.
fn chosen_addons<'a>(
    available: &'a [AddonConfig],
    wanted: &[AddonId],
) -> Result<Vec<&'a AddonConfig>, AppError> {
    let mut chosen: Vec<&AddonConfig> = Vec::new();
    for id in wanted {
        let addon = available
            .iter()
            .find(|a| a.id == *id)
            .filter(|_| !chosen.iter().any(|c| c.id == *id))
            .ok_or(AppError::InvalidInput("addon_ids"))?;
        chosen.push(addon);
    }
    Ok(chosen)
}

fn timing(
    service: &ServiceConfig,
    addons: &[&AddonConfig],
    requested: Option<u32>,
    tenant: Buffers,
) -> Result<ServiceTiming, AppError> {
    let base = service_duration(
        service.duration_mode,
        service.min_duration_min,
        service.max_duration_min,
        service.step_min,
        requested,
    )?;
    let duration_min = addons
        .iter()
        .try_fold(base, |sum, a| sum.checked_add(a.duration_delta_min))
        .ok_or(AppError::InvalidInput("duration_min"))?;
    Ok(ServiceTiming {
        duration_min,
        buffers: Buffers::resolve(service.buffer_before_min, service.buffer_after_min, tenant),
        step_min: service.step_min,
    })
}

/// Actor de dominio a partir de una sesión `staff`.
pub(crate) fn member_of(principal: &Principal) -> Result<(StaffContext, Actor), AppError> {
    let staff = principal.staff.ok_or(AccessError::Forbidden)?;
    let age = Timestamp::now().as_second() - principal.auth_time.as_second();
    let actor = Actor::Member(MemberActor {
        tenant_id: staff.tenant_id,
        member_id: staff.member_id,
        role: staff.role,
        can_approve: staff.can_approve,
        auth: AuthStrength {
            mfa_verified: principal.mfa_verified(),
            auth_age_secs: u64::try_from(age).unwrap_or(0),
        },
    });
    Ok((staff, actor))
}

pub(crate) fn booking_target(booking: &BookingRecord, allocations: &[AllocationView]) -> Target {
    let assigned: Vec<MemberId> = allocations
        .iter()
        .filter(|a| a.still_relevant())
        .filter_map(|a| a.assigned_member)
        .collect();
    Target {
        tenant_id: Some(booking.tenant_id),
        booking_id: Some(booking.id),
        customer_id: booking.customer_id,
        assigned_members: assigned,
        ..Target::default()
    }
}

pub(crate) fn member_entry(
    principal: &Principal,
    tenant: TenantId,
    action: &'static str,
    resource_type: &'static str,
    resource: Uuid,
) -> AuditEntry {
    AuditEntry {
        tenant_id: Some(tenant),
        actor_type: ActorType::Account,
        actor_id: Some(principal.account_id.as_uuid()),
        break_glass_grant_id: None,
        action,
        resource_type,
        resource_id: Some(resource),
        metadata: AuditMetadata::default(),
    }
}

pub struct BookingService<S, T> {
    store: Arc<S>,
    tools: Arc<T>,
    documents: Arc<LegalDocuments>,
}

impl<S, T> Clone for BookingService<S, T> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            tools: Arc::clone(&self.tools),
            documents: Arc::clone(&self.documents),
        }
    }
}

/// Lo ya validado de una petición, antes de tocar la agenda.
struct Quote {
    timing: ServiceTiming,
    total: Clp,
    deposit: Clp,
    due_now: Clp,
    consents: Vec<(ConsentType, LegalDocument)>,
    sensitive: Option<LegalDocument>,
    reminders: Option<LegalDocument>,
}

fn accepted(
    given: Option<&String>,
    document: &LegalDocument,
    name: &'static str,
) -> Result<LegalDocument, AppError> {
    if given == Some(&document.version) {
        Ok(document.clone())
    } else {
        Err(AppError::ConsentRequired(name))
    }
}

impl<S: BookingStore, T: Toolkit> BookingService<S, T> {
    pub fn new(store: Arc<S>, tools: Arc<T>, documents: LegalDocuments) -> Self {
        Self {
            store,
            tools,
            documents: Arc::new(documents),
        }
    }

    /// Nombre y servicios de un local publicado.
    pub async fn menu(&self, slug: &str) -> Result<PublicMenu, AppError> {
        let tenant = self
            .store
            .public_tenant(slug)
            .await?
            .ok_or(AppError::NotFound)?;
        self.store
            .public_menu(tenant)
            .await?
            .ok_or(AppError::NotFound)
    }

    /// Citas futuras hechas por WhatsApp desde ese número.
    pub async fn of_whatsapp_phone(
        &self,
        phone_bidx: [u8; 32],
    ) -> Result<Vec<(TenantId, BookingId)>, AppError> {
        self.store.whatsapp_bookings(phone_bidx).await
    }

    pub async fn availability(
        &self,
        slug: &str,
        query: AvailabilityQuery,
    ) -> Result<Availability, AppError> {
        let days = query
            .from
            .until(query.to)
            .map_err(|_| AppError::InvalidInput("rango de fechas"))?
            .get_days();
        if !(0..MAX_AVAILABILITY_DAYS).contains(&days) {
            return Err(AppError::InvalidInput("rango de fechas: hasta 16 días"));
        }
        let tenant = self
            .store
            .public_tenant(slug)
            .await?
            .ok_or(AppError::NotFound)?;
        // Margen en UTC que cubre cualquier zona horaria del rango local pedido.
        let window = TimeRange::new(
            shift(midnight_utc(query.from)?, -2 * 86_400)?,
            shift(midnight_utc(query.to)?, 3 * 86_400)?,
        )?;
        let schedule = self
            .store
            .public_schedule(tenant, query.service_id, window)
            .await?
            .ok_or(AppError::NotFound)?;
        let tz = timezone(&schedule.timezone)?;
        let addons = chosen_addons(&schedule.addons, &query.addon_ids)?;
        let timing = timing(
            &schedule.service,
            &addons,
            query.duration_min,
            schedule.buffers,
        )?;
        let preferred: Vec<ResourceId> = query.resource_id.into_iter().collect();
        let now = Timestamp::now();
        let mut slots = Vec::new();
        let mut date = query.from;
        while date <= query.to {
            slots.extend(
                schedule
                    .agenda
                    .open_slots(&tz, date, timing, &schedule.requirements, &preferred)?
                    .into_iter()
                    .map(|s| s.service)
                    .filter(|s| s.start() > now),
            );
            date = date
                .tomorrow()
                .map_err(|_| AppError::InvalidInput("rango de fechas"))?;
        }
        let mut documents = Vec::new();
        if schedule.service.price_clp > 0 {
            documents.push((
                ConsentType::PaymentNonRefundable,
                self.documents.payment_non_refundable.clone(),
            ));
        }
        if schedule.service.requires_age_consent {
            documents.push((ConsentType::Age18Plus, self.documents.age_18_plus.clone()));
        }
        Ok(Availability {
            timezone: schedule.timezone,
            slots,
            documents,
            reminders_document: self.documents.operational_reminders.clone(),
            sensitive_document: (schedule.service.may_collect_sensitive_data
                || schedule.service.allows_reference_images)
                .then(|| self.documents.sensitive_data_processing.clone()),
        })
    }

    fn quote(
        &self,
        service: &ServiceConfig,
        addons: &[&AddonConfig],
        request: &BookingRequest,
        tenant: Buffers,
    ) -> Result<Quote, AppError> {
        let timing = timing(service, addons, request.duration_min, tenant)?;
        let mut total = Clp::new(service.price_clp)?;
        for addon in addons {
            total = total.checked_add(Clp::new(addon.price_delta_clp)?)?;
        }
        let deposit = service.deposit.deposit_for(total)?;
        let due_now = match request.payment_mode {
            PaymentMode::Deposit => deposit,
            PaymentMode::Full if service.allow_full_payment => total,
            PaymentMode::Full => return Err(AppError::InvalidInput("payment_mode")),
        };

        let given = &request.consents;
        let mut consents = Vec::new();
        if due_now > Clp::ZERO {
            consents.push((
                ConsentType::PaymentNonRefundable,
                accepted(
                    given.payment_non_refundable.as_ref(),
                    &self.documents.payment_non_refundable,
                    "payment_non_refundable",
                )?,
            ));
        }
        if service.requires_age_consent {
            consents.push((
                ConsentType::Age18Plus,
                accepted(
                    given.age_18_plus.as_ref(),
                    &self.documents.age_18_plus,
                    "age_18_plus",
                )?,
            ));
        }
        let sensitive = match &request.sensitive_notes {
            None => None,
            Some(_) if !service.may_collect_sensitive_data => {
                return Err(AppError::InvalidInput(
                    "sensitive_notes: el servicio no recoge datos sensibles",
                ));
            }
            Some(_) => Some(accepted(
                given.sensitive_data_processing.as_ref(),
                &self.documents.sensitive_data_processing,
                "sensitive_data_processing",
            )?),
        };
        let reminders = given
            .operational_reminders
            .as_ref()
            .map(|_| {
                accepted(
                    given.operational_reminders.as_ref(),
                    &self.documents.operational_reminders,
                    "operational_reminders",
                )
            })
            .transpose()?;
        Ok(Quote {
            timing,
            total,
            deposit,
            due_now,
            consents,
            sensitive,
            reminders,
        })
    }

    fn seal(
        &self,
        key: &WrappedKey,
        column: &str,
        row: Uuid,
        value: Option<&str>,
    ) -> Result<Option<Vec<u8>>, AppError> {
        value
            .map(|v| {
                self.tools
                    .encrypt(key, &format!("{column}:{row}"), v.as_bytes())
                    .map_err(AppError::from)
            })
            .transpose()
    }

    pub async fn create(
        &self,
        slug: &str,
        customer: Option<SignedInCustomer>,
        request: BookingRequest,
    ) -> Result<BookingCreated, AppError> {
        let guest = validate(&request, customer.is_some())?;
        let tenant = self
            .store
            .public_tenant(slug)
            .await?
            .ok_or(AppError::NotFound)?;
        let id = BookingId::random();
        let customer_id = customer.map(|c| c.customer_id);
        let mut tx = self
            .store
            .begin(TxContext::Create {
                tenant_id: tenant,
                booking_id: id,
                customer_id,
            })
            .await?;

        let email_bidx = guest
            .as_ref()
            .and_then(|g| g.email.as_ref())
            .map(|e| self.tools.blind_email(e).0);
        let phone_bidx = guest
            .as_ref()
            .and_then(|g| g.phone.as_ref())
            .map(|p| self.tools.blind_phone(p).0);
        if tx.is_booking_blocked(email_bidx, phone_bidx).await? {
            return Err(AppError::BookingNotAllowed);
        }
        if request.channel == Channel::Whatsapp {
            let phone = phone_bidx.ok_or(AppError::InvalidInput("guest.phone"))?;
            if tx.unpaid_whatsapp_bookings(phone).await? >= MAX_UNPAID_WHATSAPP {
                return Err(AppError::UnpaidLimit);
            }
        }

        let settings = tx.tenant_settings().await?;
        let service = tx
            .service(request.service_id)
            .await?
            .ok_or(AppError::NotFound)?;
        let available = tx.addons(service.id).await?;
        let addons = chosen_addons(&available, &request.addon_ids)?;
        let requirements = tx.requirements(service.id).await?;
        let quote = self.quote(&service, &addons, &request, settings.buffers)?;

        let tz = timezone(&settings.timezone)?;
        let slot = slot_for(
            request.start_at,
            quote.timing.duration_min,
            quote.timing.buffers,
        )?;
        let now = Timestamp::now();
        if slot.service.start() <= now {
            return Err(AppError::SlotTaken);
        }

        let key = match customer {
            Some(c) => {
                let fresh = self
                    .tools
                    .new_data_key(KeyScope::TenantSubject, c.customer_id.as_uuid())?;
                tx.customer_key(c.customer_id, fresh).await?
            }
            None => {
                let fresh = self
                    .tools
                    .new_data_key(KeyScope::GuestBooking, id.as_uuid())?;
                tx.insert_key(&fresh).await?;
                fresh
            }
        };

        let status = BookingStatus::initial(service.requires_approval);
        let hold_expires_at = match status.holds_slot() {
            // Nunca más allá de la propia hora.
            true => {
                Some(shift(now, i64::from(settings.hold_minutes) * 60)?.min(slot.service.start()))
            }
            false => None,
        };
        let secret = self.tools.random_secret()?;
        let manage_token = Zeroizing::new(hex(secret.as_slice()));
        let row = id.as_uuid();
        let guest_ref = guest.as_ref();
        let booking = NewBooking {
            id,
            tenant_id: tenant,
            channel: request.channel,
            customer_id,
            subject_key: key.id.as_uuid(),
            guest_name_enc: self.seal(
                &key,
                "bookings.guest_name_enc",
                row,
                guest_ref.map(|g| g.name.as_str()),
            )?,
            guest_email_enc: self.seal(
                &key,
                "bookings.guest_email_enc",
                row,
                guest_ref.and_then(|g| g.email.as_ref()).map(Email::as_str),
            )?,
            guest_email_bidx: email_bidx,
            guest_phone_enc: self.seal(
                &key,
                "bookings.guest_phone_e164_enc",
                row,
                guest_ref
                    .and_then(|g| g.phone.as_ref())
                    .map(PhoneE164::as_str),
            )?,
            guest_phone_bidx: phone_bidx,
            service_id: service.id,
            service: slot.service,
            total_price_clp: quote.total.amount(),
            deposit_amount_clp: quote.deposit.amount(),
            amount_due_now_clp: quote.due_now.amount(),
            payment_mode: request.payment_mode,
            status,
            hold_expires_at,
            manage_token_hash: self.tools.sha256(manage_token.as_bytes()),
            manage_token_enc: self.seal(
                &key,
                "bookings.manage_token_enc",
                row,
                Some(manage_token.as_str()),
            )?,
            customer_notes_enc: self.seal(
                &key,
                "bookings.customer_notes_enc",
                row,
                request.customer_notes.as_ref().map(|n| n.as_str()),
            )?,
            idempotency_key: request.idempotency_key.clone(),
        };
        // Antes de mirar la agenda: un reintento con la misma clave responde "duplicada", no
        // "hora ocupada" (por la reserva que él mismo creó).
        tx.insert_booking(&booking).await?;

        let mut items = vec![NewItem {
            item_type: "base_service",
            source_id: service.id.as_uuid(),
            name_snapshot: service.name.clone(),
            duration_delta_min: addons.iter().fold(quote.timing.duration_min, |left, a| {
                left.saturating_sub(a.duration_delta_min)
            }),
            price_delta_clp: service.price_clp,
        }];
        items.extend(addons.iter().map(|a| NewItem {
            item_type: "addon",
            source_id: a.id.as_uuid(),
            name_snapshot: a.name.clone(),
            duration_delta_min: a.duration_delta_min,
            price_delta_clp: a.price_delta_clp,
        }));
        tx.insert_items(id, &items).await?;

        tx.expire_stale_holds().await?;
        let window = around(slot.blocked)?;
        let ids = candidates(&tx.agenda(window, Some(id)).await?, &requirements);
        tx.lock_resources(&ids).await?;
        // Releída con los recursos ya bloqueados.
        let agenda = tx.agenda(window, Some(id)).await?;

        let mut excluded = Vec::new();
        loop {
            let assignments = agenda
                .assign_slot(
                    &tz,
                    quote.timing,
                    slot,
                    &requirements,
                    &request.resource_ids,
                    &excluded,
                )?
                .ok_or(AppError::SlotTaken)?;
            let allocations = allocations_for(&assignments, slot, status.holds_slot());
            match tx.insert_allocations(id, &allocations).await {
                Ok(()) => break,
                // Otro ganó ese recurso: probar con el siguiente candidato.
                Err(AppError::SlotTaken) => {
                    let lost = assignments
                        .iter()
                        .find(|a| a.flexible)
                        .ok_or(AppError::SlotTaken)?;
                    excluded.push(lost.resource_id);
                }
                Err(other) => return Err(other),
            }
        }

        self.record_consents(&mut tx, id, &key, customer, &request, &quote)
            .await?;
        tx.enqueue(tenant, JOB_BOOKING_CREATED, row).await?;
        tx.audit(&AuditEntry {
            tenant_id: Some(tenant),
            actor_type: match customer {
                Some(_) => ActorType::Account,
                None => ActorType::Guest,
            },
            actor_id: customer.map(|c| c.account_id.as_uuid()),
            break_glass_grant_id: None,
            action: "booking.create",
            resource_type: "booking",
            resource_id: Some(row),
            metadata: AuditMetadata::default(),
        })
        .await?;
        tx.commit().await?;

        Ok(BookingCreated {
            id,
            status,
            service: slot.service,
            total: quote.total,
            deposit: quote.deposit,
            due_now: quote.due_now,
            hold_expires_at,
            manage_token,
        })
    }

    async fn record_consents(
        &self,
        tx: &mut S::Tx,
        id: BookingId,
        key: &WrappedKey,
        customer: Option<SignedInCustomer>,
        request: &BookingRequest,
        quote: &Quote,
    ) -> Result<(), AppError> {
        let name = request.guest.as_ref().map(|g| g.full_name.trim());
        for (consent_type, document) in &quote.consents {
            let row = Uuid::new_v4();
            let consent = NewBookingConsent {
                consent_type: *consent_type,
                document_version: document.version.clone(),
                statement_sha256: self.tools.sha256(document.text.as_bytes()),
                key_id: key.id.as_uuid(),
                accepted_by_name_enc: self.seal(
                    key,
                    "booking_consents.accepted_by_name_enc",
                    row,
                    name,
                )?,
                client_ip_enc: self.seal(
                    key,
                    "booking_consents.client_ip_enc",
                    row,
                    request.meta.ip.as_deref(),
                )?,
                user_agent_enc: self.seal(
                    key,
                    "booking_consents.user_agent_enc",
                    row,
                    request.meta.user_agent.as_deref(),
                )?,
                id: row,
            };
            tx.insert_booking_consent(id, &consent).await?;
        }
        if let Some(document) = &quote.reminders {
            tx.insert_privacy_consent(
                id,
                &NewPrivacyConsent {
                    account_id: customer.map(|c| c.account_id),
                    channel: request.channel,
                    purpose: PrivacyPurpose::OperationalReminders,
                    policy_version: document.version.clone(),
                    text_sha256: self.tools.sha256(document.text.as_bytes()),
                },
            )
            .await?;
        }
        if let (Some(document), Some(content)) = (&quote.sensitive, &request.sensitive_notes) {
            // El consentimiento queda registrado antes que el dato que ampara.
            tx.insert_privacy_consent(
                id,
                &NewPrivacyConsent {
                    account_id: customer.map(|c| c.account_id),
                    channel: request.channel,
                    purpose: PrivacyPurpose::SensitiveDataProcessing,
                    policy_version: document.version.clone(),
                    text_sha256: self.tools.sha256(document.text.as_bytes()),
                },
            )
            .await?;
            let note_id = Uuid::new_v4();
            let content_enc =
                self.tools
                    .encrypt(key, &note_context(note_id), content.as_bytes())?;
            tx.insert_note(
                id,
                &NewNote {
                    id: note_id,
                    key_id: key.id.as_uuid(),
                    content_enc,
                    created_by: customer.map(|c| c.account_id),
                },
            )
            .await?;
        }
        Ok(())
    }

    // ── Operación del local ─────────────────────────────────────────────────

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

    /// Reservas visibles para el integrante (RLS limita al `staff` a las asignadas).
    pub async fn list(
        &self,
        principal: &Principal,
        window: TimeRange,
        after: Option<BookingId>,
    ) -> Result<Vec<BookingRecord>, AppError> {
        let (_, _, mut tx) = self.member_tx(principal).await?;
        tx.bookings(window, after).await
    }

    pub async fn get(
        &self,
        principal: &Principal,
        id: BookingId,
    ) -> Result<(BookingRecord, Vec<AllocationView>), AppError> {
        let (_, actor, mut tx) = self.member_tx(principal).await?;
        let booking = tx.booking(id, false).await?.ok_or(AppError::NotFound)?;
        let allocations = tx.allocations(id).await?;
        authorize(
            &actor,
            Permission::BookingRead,
            &booking_target(&booking, &allocations),
        )?;
        Ok((booking, allocations))
    }

    /// `pending_approval` → `pending_payment`, tomando la agenda.
    pub async fn approve(
        &self,
        principal: &Principal,
        id: BookingId,
    ) -> Result<BookingRecord, AppError> {
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        let mut booking = tx.booking(id, true).await?.ok_or(AppError::NotFound)?;
        let allocations = tx.allocations(id).await?;
        authorize(
            &actor,
            Permission::BookingApprove,
            &booking_target(&booking, &allocations),
        )?;
        let status = booking.status.apply(BookingEvent::Approve)?;
        let now = Timestamp::now();
        if booking.service.start() <= now {
            return Err(AppError::SlotTaken);
        }
        let settings = tx.tenant_settings().await?;
        tx.expire_stale_holds().await?;
        let tentative: Vec<&AllocationView> = allocations.iter().filter(|a| a.is_live()).collect();
        let ids: Vec<ResourceId> = tentative.iter().map(|a| a.resource_id).collect();
        tx.lock_resources(&ids).await?;
        for allocation in &tentative {
            let agenda = tx.agenda(around(allocation.blocked)?, Some(id)).await?;
            check_free(
                &agenda,
                allocation.resource_id,
                allocation.blocked,
                allocation.seats,
            )?;
        }
        let held = tx.hold_tentative(id).await?;
        if held == 0 || held != tx.live_allocation_count(id).await? {
            return Err(AccessError::Forbidden.into());
        }
        booking.status = status;
        booking.hold_expires_at = Some(
            shift(now, i64::from(settings.approval_ttl_hours) * 3600)?.min(booking.service.start()),
        );
        tx.update_booking(
            id,
            &BookingUpdate {
                status,
                hold_expires_at: booking.hold_expires_at,
                approved_by: Some(staff.member_id),
                service: booking.service,
            },
        )
        .await?;
        tx.audit(&member_entry(
            principal,
            staff.tenant_id,
            "booking.approve",
            "booking",
            id.as_uuid(),
        ))
        .await?;
        tx.enqueue(staff.tenant_id, JOB_BOOKING_APPROVED, id.as_uuid())
            .await?;
        tx.commit().await?;
        Ok(booking)
    }

    async fn transition(
        &self,
        principal: &Principal,
        id: BookingId,
        permission: Permission,
        event: BookingEvent,
        action: &'static str,
        job: Option<&'static str>,
    ) -> Result<BookingRecord, AppError> {
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        let mut booking = tx.booking(id, true).await?.ok_or(AppError::NotFound)?;
        let allocations = tx.allocations(id).await?;
        authorize(&actor, permission, &booking_target(&booking, &allocations))?;
        booking.status = booking.status.apply(event)?;
        tx.update_booking(
            id,
            &BookingUpdate {
                status: booking.status,
                hold_expires_at: booking.hold_expires_at,
                approved_by: None,
                service: booking.service,
            },
        )
        .await?;
        tx.audit(&member_entry(
            principal,
            staff.tenant_id,
            action,
            "booking",
            id.as_uuid(),
        ))
        .await?;
        if let Some(job) = job {
            tx.enqueue(staff.tenant_id, job, id.as_uuid()).await?;
        }
        tx.commit().await?;
        Ok(booking)
    }

    /// La asignación tentativa no ocupa agenda, así que no hay nada que liberar.
    pub async fn reject(
        &self,
        principal: &Principal,
        id: BookingId,
    ) -> Result<BookingRecord, AppError> {
        self.transition(
            principal,
            id,
            Permission::BookingApprove,
            BookingEvent::Reject,
            "booking.reject",
            Some(JOB_BOOKING_REJECTED),
        )
        .await
    }

    pub async fn check_in(
        &self,
        principal: &Principal,
        id: BookingId,
    ) -> Result<BookingRecord, AppError> {
        self.transition(
            principal,
            id,
            Permission::BookingAttend,
            BookingEvent::CheckIn,
            "booking.check_in",
            None,
        )
        .await
    }

    pub async fn complete(
        &self,
        principal: &Principal,
        id: BookingId,
    ) -> Result<BookingRecord, AppError> {
        self.transition(
            principal,
            id,
            Permission::BookingAttend,
            BookingEvent::Complete,
            "booking.complete",
            None,
        )
        .await
    }

    /// Cada lectura queda auditada en la misma transacción, antes de entregar el contenido.
    pub async fn sensitive_notes(
        &self,
        principal: &Principal,
        id: BookingId,
    ) -> Result<Vec<Zeroizing<String>>, AppError> {
        let (staff, actor, mut tx) = self.member_tx(principal).await?;
        let booking = tx.booking(id, false).await?.ok_or(AppError::NotFound)?;
        let allocations = tx.allocations(id).await?;
        authorize(
            &actor,
            Permission::BookingSensitiveRead,
            &booking_target(&booking, &allocations),
        )?;
        let notes = self.open_notes(&mut tx, id).await?;
        tx.audit(&member_entry(
            principal,
            staff.tenant_id,
            "booking.sensitive_read",
            "booking",
            id.as_uuid(),
        ))
        .await?;
        tx.commit().await?;
        Ok(notes)
    }

    /// Revocar el consentimiento corta la lectura de inmediato.
    async fn open_notes(
        &self,
        tx: &mut S::Tx,
        id: BookingId,
    ) -> Result<Vec<Zeroizing<String>>, AppError> {
        let sealed = tx.sensitive_notes(id).await?;
        if !sealed.is_empty()
            && !tx
                .has_booking_consent(id, PrivacyPurpose::SensitiveDataProcessing)
                .await?
        {
            return Err(AppError::ConsentRevoked);
        }
        let mut notes = Vec::with_capacity(sealed.len());
        for note in sealed {
            let plain = self
                .tools
                .decrypt(&note.key, &note_context(note.id), &note.content_enc)?;
            let text = std::str::from_utf8(&plain).map_err(|_| corrupt("note"))?;
            notes.push(Zeroizing::new(text.to_owned()));
        }
        Ok(notes)
    }

    // ── Acceso excepcional de la plataforma ─────────────────────────────────

    /// `grant` viene de `authorize_request`, que ya comprobó el permiso y auditó su uso. RLS
    /// vuelve a exigir la concesión en cada fila.
    async fn grant_tx(&self, admin: AccountId, grant: LiveGrant) -> Result<S::Tx, AppError> {
        self.store
            .begin(TxContext::BreakGlass {
                account_id: admin,
                tenant_id: grant.tenant_id,
                grant_id: grant.id,
            })
            .await
    }

    pub async fn list_with_grant(
        &self,
        admin: AccountId,
        grant: LiveGrant,
        window: TimeRange,
        after: Option<BookingId>,
    ) -> Result<Vec<BookingRecord>, AppError> {
        self.grant_tx(admin, grant)
            .await?
            .bookings(window, after)
            .await
    }

    pub async fn get_with_grant(
        &self,
        admin: AccountId,
        grant: LiveGrant,
        id: BookingId,
    ) -> Result<(BookingRecord, Vec<AllocationView>), AppError> {
        let mut tx = self.grant_tx(admin, grant).await?;
        let booking = tx.booking(id, false).await?.ok_or(AppError::NotFound)?;
        Ok((booking, tx.allocations(id).await?))
    }

    pub async fn sensitive_notes_with_grant(
        &self,
        admin: AccountId,
        grant: LiveGrant,
        id: BookingId,
    ) -> Result<Vec<Zeroizing<String>>, AppError> {
        let mut tx = self.grant_tx(admin, grant).await?;
        let notes = self.open_notes(&mut tx, id).await?;
        tx.audit(&AuditEntry {
            tenant_id: Some(grant.tenant_id),
            actor_type: ActorType::PlatformAdmin,
            actor_id: Some(admin.as_uuid()),
            break_glass_grant_id: Some(grant.id),
            action: "booking.sensitive_read",
            resource_type: "booking",
            resource_id: Some(id.as_uuid()),
            metadata: AuditMetadata::default(),
        })
        .await?;
        tx.commit().await?;
        Ok(notes)
    }
}

fn note_context(note: Uuid) -> String {
    format!("booking_sensitive_notes.content_enc:{note}")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Bloqueos, calendario externo y cupos. En recursos exclusivos el choque entre reservas lo
/// decide la restricción `EXCLUDE` (`23P01`).
pub(crate) fn check_free(
    agenda: &Agenda,
    resource: ResourceId,
    blocked: TimeRange,
    seats: u32,
) -> Result<(), AppError> {
    let resource = agenda
        .resources
        .iter()
        .find(|r| r.id == resource && r.active)
        .ok_or(AppError::SlotTaken)?;
    let full = match resource.mode {
        domain::types::AllocationMode::Exclusive => agenda.is_blocked(resource.id, blocked),
        domain::types::AllocationMode::Pooled => !agenda.is_free(resource, blocked, seats),
    };
    if full {
        Err(AppError::SlotTaken)
    } else {
        Ok(())
    }
}

pub(crate) fn allocations_for(
    assignments: &[Assignment],
    slot: Slot,
    holds_slot: bool,
) -> Vec<NewAllocation> {
    assignments
        .iter()
        .map(|a| NewAllocation {
            resource_id: a.resource_id,
            mode: a.mode,
            service: slot.service,
            blocked: slot.blocked,
            seats: a.seats,
            holds_slot,
        })
        .collect()
}

struct Guest {
    name: String,
    email: Option<Email>,
    phone: Option<PhoneE164>,
}

/// Formato de la petición; las reglas del servicio se evalúan con el local cargado.
fn validate(request: &BookingRequest, signed_in: bool) -> Result<Option<Guest>, AppError> {
    let key = &request.idempotency_key;
    if !(8..=128).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(AppError::InvalidInput("Idempotency-Key"));
    }
    for (notes, field) in [
        (&request.customer_notes, "customer_notes"),
        (&request.sensitive_notes, "sensitive_notes"),
    ] {
        if notes
            .as_ref()
            .is_some_and(|n| n.trim().is_empty() || n.chars().count() > MAX_NOTES_CHARS)
        {
            return Err(AppError::InvalidInput(field));
        }
    }
    let Some(contact) = &request.guest else {
        return if signed_in {
            Ok(None)
        } else {
            Err(AppError::InvalidInput("guest"))
        };
    };
    if signed_in {
        return Err(AppError::InvalidInput("guest: no aplica con sesión"));
    }
    let name = contact.full_name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(AppError::InvalidInput("guest.full_name"));
    }
    let email = contact.email.as_deref().map(Email::parse).transpose()?;
    let phone = contact.phone.as_deref().map(PhoneE164::parse).transpose()?;
    if email.is_none() && phone.is_none() {
        return Err(AppError::InvalidInput("guest: correo o teléfono"));
    }
    // Fuera de WhatsApp el correo es la única confirmación escrita que recibe quien paga.
    if email.is_none() && request.channel != Channel::Whatsapp {
        return Err(AppError::InvalidInput("guest.email"));
    }
    Ok(Some(Guest {
        name: name.to_owned(),
        email,
        phone,
    }))
}
