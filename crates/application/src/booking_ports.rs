//! Puertos del motor de reservas. A diferencia de [`crate::ports::AuthStore`], la transacción
//! es explícita: las reglas se aplican aquí, entre lecturas y escrituras de una misma unidad.

use std::future::Future;

use domain::{
    AccountId, AddonId, BookingId, BreakGlassGrantId, CustomerId, MemberId, RescheduleRequestId,
    ResourceId, ServiceId, TenantId,
    agenda::{Agenda, Requirement},
    booking::BookingStatus,
    money::DepositRule,
    reschedule::{RescheduleOrigin, RescheduleRequestStatus},
    slots::{Buffers, TimeRange},
    types::{AllocationMode, Channel, ConsentType, DurationMode, PaymentMode, PrivacyPurpose},
};
use jiff::{Timestamp, civil::Date};
use uuid::Uuid;

use crate::{
    AppError,
    audit::AuditEntry,
    ports::{StaffContext, WrappedKey},
};

pub type StoreResult<T> = Result<T, AppError>;

/// Contexto RLS de una transacción de reservas.
#[derive(Debug, Clone, Copy)]
pub enum TxContext {
    Create {
        tenant_id: TenantId,
        booking_id: BookingId,
        customer_id: Option<CustomerId>,
    },
    Member {
        account_id: AccountId,
        staff: StaffContext,
    },
    /// `booking_id` debe venir de un `manage_token_hash` ya verificado.
    Guest {
        tenant_id: TenantId,
        booking_id: BookingId,
    },
    Customer {
        account_id: AccountId,
        customer_id: CustomerId,
    },
    Worker {
        tenant_id: TenantId,
    },
    /// Worker sin local: solo lo que pertenece a la cuenta o a la plataforma.
    System,
    Platform {
        account_id: AccountId,
    },
    /// Solo lectura, con una concesión vigente ya auditada.
    BreakGlass {
        account_id: AccountId,
        tenant_id: TenantId,
        grant_id: BreakGlassGrantId,
    },
}

#[derive(Debug, Clone)]
pub struct TenantSettings {
    pub timezone: String,
    pub buffers: Buffers,
    pub hold_minutes: u32,
    pub approval_ttl_hours: u32,
}

#[derive(Debug, Clone)]
pub struct ServiceConfig {
    pub id: ServiceId,
    pub name: String,
    pub duration_mode: DurationMode,
    pub min_duration_min: u32,
    pub max_duration_min: u32,
    pub step_min: u32,
    pub buffer_before_min: Option<u32>,
    pub buffer_after_min: Option<u32>,
    pub price_clp: i64,
    pub deposit: DepositRule,
    pub allow_full_payment: bool,
    pub requires_approval: bool,
    pub requires_age_consent: bool,
    pub allows_reference_images: bool,
    pub may_collect_sensitive_data: bool,
}

#[derive(Debug, Clone)]
pub struct AddonConfig {
    pub id: AddonId,
    pub name: String,
    pub duration_delta_min: u32,
    pub price_delta_clp: i64,
}

/// Lo que el directorio puede ver de un local publicado para calcular horas libres.
pub struct PublicSchedule {
    pub timezone: String,
    pub buffers: Buffers,
    pub service: ServiceConfig,
    pub addons: Vec<AddonConfig>,
    pub requirements: Vec<Requirement>,
    pub agenda: Agenda,
}

/// Lo que el directorio muestra de un local para elegir qué reservar.
pub struct PublicMenu {
    pub tenant_name: String,
    pub services: Vec<MenuService>,
}

pub struct MenuService {
    pub id: ServiceId,
    pub name: String,
    pub price_clp: i64,
    pub duration_mode: DurationMode,
    pub min_duration_min: u32,
    pub max_duration_min: u32,
    pub step_min: u32,
}

pub struct NewBooking {
    pub id: BookingId,
    pub tenant_id: TenantId,
    pub channel: Channel,
    pub customer_id: Option<CustomerId>,
    pub subject_key: Uuid,
    pub guest_name_enc: Option<Vec<u8>>,
    pub guest_email_enc: Option<Vec<u8>>,
    pub guest_email_bidx: Option<[u8; 32]>,
    pub guest_phone_enc: Option<Vec<u8>>,
    pub guest_phone_bidx: Option<[u8; 32]>,
    pub service_id: ServiceId,
    pub service: TimeRange,
    pub total_price_clp: i64,
    pub deposit_amount_clp: i64,
    pub amount_due_now_clp: i64,
    pub payment_mode: PaymentMode,
    pub status: BookingStatus,
    pub hold_expires_at: Option<Timestamp>,
    pub manage_token_hash: [u8; 32],
    /// Copia cifrada del token, solo para escribirlo en los correos.
    pub manage_token_enc: Option<Vec<u8>>,
    pub customer_notes_enc: Option<Vec<u8>>,
    pub idempotency_key: String,
}

pub struct NewItem {
    pub item_type: &'static str,
    pub source_id: Uuid,
    pub name_snapshot: String,
    pub duration_delta_min: u32,
    pub price_delta_clp: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct NewAllocation {
    pub resource_id: ResourceId,
    pub mode: AllocationMode,
    pub service: TimeRange,
    pub blocked: TimeRange,
    pub seats: u32,
    pub holds_slot: bool,
}

pub struct NewBookingConsent {
    /// Fijado antes de cifrar: forma parte del contexto de cada columna.
    pub id: Uuid,
    pub consent_type: ConsentType,
    pub document_version: String,
    pub statement_sha256: [u8; 32],
    pub key_id: Uuid,
    pub accepted_by_name_enc: Option<Vec<u8>>,
    pub client_ip_enc: Option<Vec<u8>>,
    pub user_agent_enc: Option<Vec<u8>>,
}

pub struct NewPrivacyConsent {
    pub channel: Channel,
    pub account_id: Option<AccountId>,
    pub purpose: PrivacyPurpose,
    pub policy_version: String,
    pub text_sha256: [u8; 32],
}

pub struct NewNote {
    pub id: Uuid,
    pub key_id: Uuid,
    pub content_enc: Vec<u8>,
    pub created_by: Option<AccountId>,
}

#[derive(Debug, Clone)]
pub struct AllocationView {
    pub resource_id: ResourceId,
    pub assigned_member: Option<MemberId>,
    pub mode: AllocationMode,
    pub service: TimeRange,
    pub blocked: TimeRange,
    pub seats: u32,
    pub released_reason: Option<String>,
}

impl AllocationView {
    /// Activa o tentativa.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.released_reason.is_none()
    }

    /// Cuenta para el ABAC de `staff` y para saber qué recursos tenía la cita (SPEC §5.1).
    #[must_use]
    pub fn still_relevant(&self) -> bool {
        matches!(
            self.released_reason.as_deref(),
            None | Some("cancelled_by_tenant")
        )
    }
}

#[derive(Debug, Clone)]
pub struct BookingRecord {
    pub id: BookingId,
    pub tenant_id: TenantId,
    pub customer_id: Option<CustomerId>,
    pub service_id: ServiceId,
    pub status: BookingStatus,
    pub service: TimeRange,
    pub hold_expires_at: Option<Timestamp>,
    pub total_price_clp: i64,
    pub amount_due_now_clp: i64,
}

pub struct BookingUpdate {
    pub status: BookingStatus,
    pub hold_expires_at: Option<Timestamp>,
    pub approved_by: Option<MemberId>,
    pub service: TimeRange,
}

#[derive(Debug, Clone)]
pub struct RescheduleRecord {
    pub id: RescheduleRequestId,
    pub booking_id: BookingId,
    pub origin: RescheduleOrigin,
    pub proposed: TimeRange,
    pub proposed_resources: Vec<ResourceId>,
    pub status: RescheduleRequestStatus,
}

pub struct NewReschedule {
    pub tenant_id: TenantId,
    pub record: RescheduleRecord,
    pub reason: String,
    pub requested_by_customer: Option<CustomerId>,
    /// Solo en `staff_direct`, que nace aprobada por quien la pide.
    pub member: Option<MemberId>,
}

pub struct SealedNote {
    pub id: Uuid,
    pub key: WrappedKey,
    pub content_enc: Vec<u8>,
}

pub trait BookingStore: Send + Sync + 'static {
    type Tx: BookingTx + Send;

    fn begin(&self, context: TxContext) -> impl Future<Output = StoreResult<Self::Tx>> + Send;
    /// Solo locales publicados y activos.
    fn public_tenant(
        &self,
        slug: &str,
    ) -> impl Future<Output = StoreResult<Option<TenantId>>> + Send;
    fn public_schedule(
        &self,
        tenant: TenantId,
        service: ServiceId,
        window: TimeRange,
    ) -> impl Future<Output = StoreResult<Option<PublicSchedule>>> + Send;
    fn public_menu(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<Option<PublicMenu>>> + Send;
    /// `(local, cita)` de las citas futuras hechas por WhatsApp desde ese número.
    fn whatsapp_bookings(
        &self,
        phone_bidx: [u8; 32],
    ) -> impl Future<Output = StoreResult<Vec<(TenantId, BookingId)>>> + Send;
    /// Encola los locales publicados cuyo horizonte proyectado quedó corto o desfasado.
    fn schedule_availability(
        &self,
        horizon_days: u8,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Locales con un recálculo de disponibilidad vencido.
    fn tenants_with_due_availability(
        &self,
    ) -> impl Future<Output = StoreResult<Vec<TenantId>>> + Send;
    /// Locales con holds o solicitudes vencidas.
    fn tenants_with_expirable_items(
        &self,
    ) -> impl Future<Output = StoreResult<Vec<TenantId>>> + Send;
}

/// Todo lo escrito se descarta si no se llama a [`BookingTx::commit`].
pub trait BookingTx {
    fn commit(self) -> impl Future<Output = StoreResult<()>> + Send;

    fn tenant_settings(&mut self) -> impl Future<Output = StoreResult<TenantSettings>> + Send;
    /// Solo servicios activos.
    fn service(
        &mut self,
        id: ServiceId,
    ) -> impl Future<Output = StoreResult<Option<ServiceConfig>>> + Send;
    fn addons(
        &mut self,
        service: ServiceId,
    ) -> impl Future<Output = StoreResult<Vec<AddonConfig>>> + Send;
    fn requirements(
        &mut self,
        service: ServiceId,
    ) -> impl Future<Output = StoreResult<Vec<Requirement>>> + Send;

    /// Los de todos los servicios activos, en una sola consulta.
    fn active_requirements(
        &mut self,
    ) -> impl Future<Output = StoreResult<Vec<(ServiceId, Requirement)>>> + Send;

    /// Vence los holds `pending_payment` del local; devuelve cuántos.
    fn expire_stale_holds(&mut self) -> impl Future<Output = StoreResult<u32>> + Send;
    /// `SELECT ... FOR UPDATE` en orden de `resource_id`: serializa a quienes compiten.
    fn lock_resources(
        &mut self,
        ids: &[ResourceId],
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Recursos, reglas, bloqueos y ocupación que tocan `window`, sin contar `ignoring`.
    fn agenda(
        &mut self,
        window: TimeRange,
        ignoring: Option<BookingId>,
    ) -> impl Future<Output = StoreResult<Agenda>> + Send;

    fn insert_key(&mut self, key: &WrappedKey) -> impl Future<Output = StoreResult<()>> + Send;
    /// El local bloqueó a quien reserva: su sesión, o la cuenta dueña de ese contacto.
    fn is_booking_blocked(
        &mut self,
        email_bidx: Option<[u8; 32]>,
        phone_bidx: Option<[u8; 32]>,
    ) -> impl Future<Output = StoreResult<bool>> + Send;

    /// Reservas de ese número sin pagar o sin aprobar en el local. Serializa a quien reserva
    /// dos veces a la vez.
    fn unpaid_whatsapp_bookings(
        &mut self,
        phone_bidx: [u8; 32],
    ) -> impl Future<Output = StoreResult<u32>> + Send;

    /// Cierra la solicitud pendiente de una cita que el local ya movió.
    fn reject_pending_reschedules(
        &mut self,
        booking: BookingId,
        reviewer: MemberId,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// DEK del titular en este local; `fresh` se usa solo si todavía no tiene una.
    fn customer_key(
        &mut self,
        customer: CustomerId,
        fresh: WrappedKey,
    ) -> impl Future<Output = StoreResult<WrappedKey>> + Send;
    fn insert_booking(
        &mut self,
        booking: &NewBooking,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn insert_items(
        &mut self,
        booking: BookingId,
        items: &[NewItem],
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Todo o nada (savepoint): tras `SlotTaken` la transacción sigue utilizable.
    fn insert_allocations(
        &mut self,
        booking: BookingId,
        allocations: &[NewAllocation],
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn insert_booking_consent(
        &mut self,
        booking: BookingId,
        consent: &NewBookingConsent,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn insert_privacy_consent(
        &mut self,
        booking: BookingId,
        consent: &NewPrivacyConsent,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn insert_note(
        &mut self,
        booking: BookingId,
        note: &NewNote,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    fn booking(
        &mut self,
        id: BookingId,
        for_update: bool,
    ) -> impl Future<Output = StoreResult<Option<BookingRecord>>> + Send;
    /// Página de reservas de la ventana, posteriores a `after`.
    fn bookings(
        &mut self,
        window: TimeRange,
        after: Option<BookingId>,
    ) -> impl Future<Output = StoreResult<Vec<BookingRecord>>> + Send;
    fn allocations(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<Vec<AllocationView>>> + Send;
    /// Asignaciones no liberadas, incluidas las que RLS oculte al actor.
    fn live_allocation_count(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    /// Las tentativas pasan a ocupar agenda; devuelve cuántas.
    fn hold_tentative(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    /// Libera con motivo `rescheduled`; devuelve cuántas.
    fn release_for_reschedule(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    fn update_booking(
        &mut self,
        id: BookingId,
        update: &BookingUpdate,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn has_refund(&mut self, booking: BookingId) -> impl Future<Output = StoreResult<bool>> + Send;

    fn reschedule(
        &mut self,
        id: RescheduleRequestId,
    ) -> impl Future<Output = StoreResult<Option<RescheduleRecord>>> + Send;
    fn pending_reschedules(
        &mut self,
        after: Option<Uuid>,
    ) -> impl Future<Output = StoreResult<Vec<RescheduleRecord>>> + Send;
    fn insert_reschedule(
        &mut self,
        request: &NewReschedule,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// `false` si ya no estaba pendiente.
    fn close_reschedule(
        &mut self,
        id: RescheduleRequestId,
        status: RescheduleRequestStatus,
        reviewer: Option<MemberId>,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    fn expire_reschedules(&mut self) -> impl Future<Output = StoreResult<u64>> + Send;

    /// Hay un consentimiento otorgado y no revocado para la reserva.
    fn has_booking_consent(
        &mut self,
        booking: BookingId,
        purpose: PrivacyPurpose,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    fn sensitive_notes(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<Vec<SealedNote>>> + Send;

    /// Toma el job de disponibilidad del local; `false` si no hay uno vencido.
    fn claim_availability(
        &mut self,
        worker: &str,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// Sin efecto si un cambio posterior devolvió el job a `pending`.
    fn finish_availability(&mut self, worker: &str)
    -> impl Future<Output = StoreResult<()>> + Send;
    /// Reintento con espera creciente; `dead_letter` al agotar los intentos.
    fn fail_availability(
        &mut self,
        worker: &str,
        error: &str,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Serializa los proyectores de un mismo local hasta el fin de la transacción.
    fn lock_availability(&mut self) -> impl Future<Output = StoreResult<()>> + Send;
    fn active_services(&mut self) -> impl Future<Output = StoreResult<Vec<ServiceConfig>>> + Send;
    /// Reemplaza la proyección: una fila por fecha, con su primera hora libre si la hay.
    fn replace_next_availability(
        &mut self,
        days: &[(Date, Option<Timestamp>)],
    ) -> impl Future<Output = StoreResult<()>> + Send;

    fn audit(&mut self, entry: &AuditEntry) -> impl Future<Output = StoreResult<()>> + Send;
    /// Encola en `outbox_jobs`; el `payload` solo lleva identificadores.
    fn enqueue(
        &mut self,
        tenant: TenantId,
        job_type: &'static str,
        entity: Uuid,
    ) -> impl Future<Output = StoreResult<()>> + Send;
}
