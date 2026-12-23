//! Puertos de privacidad (SPEC §8): consentimientos, ARSOP, retención, cartera y cumplimiento.

use std::future::Future;

use domain::{
    AccountId, BookingId, CustomerId, TenantId,
    booking::BookingStatus,
    types::{
        ArsopRequestType, ArsopStatus, DataCategory, IncidentSeverity, IncidentStatus,
        PrivacyPurpose,
    },
};
use jiff::{Timestamp, civil::Date};
use uuid::Uuid;

use crate::{
    attachments::AttachmentRecord,
    booking_ports::{BookingStore, BookingTx, SealedNote, StoreResult},
    ports::WrappedKey,
};

/// Titular dentro de un local: un cliente con cuenta, o la reserva de un invitado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subject {
    Customer(CustomerId),
    Booking(BookingId),
}

#[derive(Debug, Clone)]
pub struct ConsentRecord {
    pub id: Uuid,
    pub tenant_id: Option<TenantId>,
    pub booking_id: Option<BookingId>,
    pub purpose: PrivacyPurpose,
    pub granted: bool,
    pub supersedes_id: Option<Uuid>,
    pub policy_version: String,
    pub text_sha256: Vec<u8>,
    pub recorded_at: Timestamp,
    /// Otorgado y sin una fila posterior que lo revoque.
    pub effective: bool,
}

#[derive(Debug, Clone)]
pub struct RequestRecord {
    pub id: Uuid,
    pub tenant_id: Option<TenantId>,
    pub account_id: Option<AccountId>,
    pub booking_id: Option<BookingId>,
    pub request_type: ArsopRequestType,
    pub status: ArsopStatus,
    pub received_at: Timestamp,
    pub legal_due_at: Timestamp,
    pub completed_at: Option<Timestamp>,
    pub resolution_summary: String,
    pub export_key: Option<String>,
}

pub struct NewRequest {
    pub record: RequestRecord,
    pub key_id: Uuid,
    pub requester_email_enc: Option<Vec<u8>>,
}

pub struct RequestUpdate {
    pub status: ArsopStatus,
    /// `None` = no cambia.
    pub summary: Option<String>,
    pub export_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivacyJob {
    pub id: Uuid,
    pub request: Uuid,
}

/// Reserva de un titular, con sus columnas cifradas.
pub struct SubjectBooking {
    pub id: BookingId,
    pub status: BookingStatus,
    pub service_name: String,
    pub start_at: Timestamp,
    pub end_at: Timestamp,
    pub total_price_clp: i64,
    pub key: WrappedKey,
    pub guest_name_enc: Option<Vec<u8>>,
    pub guest_email_enc: Option<Vec<u8>>,
    pub guest_phone_enc: Option<Vec<u8>>,
    pub customer_notes_enc: Option<Vec<u8>>,
}

pub struct SubjectPayment {
    pub booking_id: BookingId,
    pub status: String,
    pub payment_type: String,
    pub amount_clp: i64,
    pub paid_at: Option<Timestamp>,
}

pub struct SubjectConsent {
    pub booking_id: BookingId,
    pub consent_type: String,
    pub document_version: String,
    pub declared_at: Timestamp,
}

/// Datos de la cuenta global y su ficha de cliente.
pub struct SealedAccount {
    pub key: WrappedKey,
    pub email_enc: Option<Vec<u8>>,
    pub phone_enc: Option<Vec<u8>>,
    pub phone_bidx: Option<Vec<u8>>,
    pub full_name_enc: Option<Vec<u8>>,
}

pub struct SealedCustomer {
    pub customer_id: CustomerId,
    pub account_id: AccountId,
    pub account: SealedAccount,
    pub no_show_count: i32,
    pub completed_count: i32,
    pub is_blocked: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct RetentionPolicy {
    /// `false` = valor global.
    pub own: bool,
    pub category: DataCategory,
    pub retention_days: u32,
    pub max_allowed_days: u32,
}

#[derive(Debug, Clone)]
pub struct Incident {
    pub id: Uuid,
    pub severity: IncidentSeverity,
    pub summary: String,
    pub affected_tenant_ids: Vec<Uuid>,
    pub affected_data_categories: Vec<String>,
    pub detected_at: Timestamp,
    pub contained_at: Option<Timestamp>,
    pub authority_notified_at: Option<Timestamp>,
    pub subjects_notified_at: Option<Timestamp>,
    pub status: IncidentStatus,
}

#[derive(Debug, Clone)]
pub struct DataProcessor {
    pub id: Uuid,
    pub name: String,
    pub purpose: String,
    pub data_categories: Vec<String>,
    pub hosting_country: String,
    pub transfer_mechanism: String,
    pub dpa_signed_at: Option<Date>,
    pub is_active: bool,
}

/// Operaciones de privacidad. RLS acota cada una al contexto de la transacción.
#[derive(Debug, Clone, Copy, Default)]
pub struct CustomerPage {
    pub after: Option<Uuid>,
}

pub trait PrivacyTx: BookingTx {
    // ── Consentimientos ─────────────────────────────────────────────────────
    /// Los visibles en el contexto, el más reciente primero.
    fn consents(&mut self) -> impl Future<Output = StoreResult<Vec<ConsentRecord>>> + Send;
    /// Fila `granted = FALSE` que sustituye a `previous`; `false` si otra ya lo hizo.
    fn revoke_consent(
        &mut self,
        previous: &ConsentRecord,
        account: AccountId,
    ) -> impl Future<Output = StoreResult<bool>> + Send;

    // ── Solicitudes y su cola ───────────────────────────────────────────────
    fn insert_request(
        &mut self,
        request: &NewRequest,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Página para el local, posteriores a `after`.
    fn requests_page(
        &mut self,
        after: Option<Uuid>,
    ) -> impl Future<Output = StoreResult<Vec<RequestRecord>>> + Send;
    fn requests(&mut self) -> impl Future<Output = StoreResult<Vec<RequestRecord>>> + Send;
    fn request(
        &mut self,
        id: Uuid,
    ) -> impl Future<Output = StoreResult<Option<RequestRecord>>> + Send;
    fn update_request(
        &mut self,
        id: Uuid,
        update: &RequestUpdate,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn enqueue_privacy(
        &mut self,
        tenant: Option<TenantId>,
        job_type: &'static str,
        request: Uuid,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Toma un trabajo vencido del alcance de la transacción.
    fn claim_job(
        &mut self,
        job_type: &'static str,
        worker: &str,
    ) -> impl Future<Output = StoreResult<Option<PrivacyJob>>> + Send;
    /// Estas tres no tienen efecto si el trabajo ya lo tomó otro `worker`.
    fn finish_job(
        &mut self,
        job: Uuid,
        worker: &str,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Reintento con espera creciente; `dead_letter` al agotar los intentos.
    fn fail_job(
        &mut self,
        job: Uuid,
        worker: &str,
        error: &str,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Vuelve a intentarlo más tarde sin gastar intentos.
    fn postpone_job(
        &mut self,
        job: Uuid,
        worker: &str,
        delay_secs: u32,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Encola el borrado de un archivo: ocurre después de confirmar, con reintentos.
    fn enqueue_deletion(
        &mut self,
        tenant: Option<TenantId>,
        key: &str,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Toma un borrado vencido del alcance de la transacción: trabajo y clave del archivo.
    fn claim_deletion(
        &mut self,
        worker: &str,
    ) -> impl Future<Output = StoreResult<Option<(Uuid, String)>>> + Send;

    // ── Titular en un local ─────────────────────────────────────────────────
    /// Con `for_update` bloquea las filas hasta el fin de la transacción.
    fn subject_bookings(
        &mut self,
        subject: Subject,
        for_update: bool,
    ) -> impl Future<Output = StoreResult<Vec<SubjectBooking>>> + Send;
    fn subject_notes(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<Vec<SealedNote>>> + Send;
    fn subject_attachments(
        &mut self,
        subject: Subject,
    ) -> impl Future<Output = StoreResult<Vec<AttachmentRecord>>> + Send;
    fn subject_payments(
        &mut self,
        subject: Subject,
    ) -> impl Future<Output = StoreResult<Vec<SubjectPayment>>> + Send;
    fn subject_consents(
        &mut self,
        subject: Subject,
    ) -> impl Future<Output = StoreResult<Vec<SubjectConsent>>> + Send;
    /// Clave con que el local identifica a un cliente de su cartera.
    fn subject_identity(
        &mut self,
        customer: CustomerId,
    ) -> impl Future<Output = StoreResult<Option<(AccountId, WrappedKey)>>> + Send;
    /// Citas vivas, créditos sin resolver o reembolsos pendientes.
    fn has_obligations(
        &mut self,
        subject: Subject,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// Pagos o consentimientos que se conservan por obligación legal.
    fn has_legal_records(
        &mut self,
        subject: Subject,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// Paquetes de exportación generados para el titular.
    fn subject_exports(
        &mut self,
        subject: Subject,
    ) -> impl Future<Output = StoreResult<Vec<(Uuid, String)>>> + Send;
    /// Nulifica PII operativa y destruye las DEK del titular en este local. Nunca toca
    /// `payments`, `booking_consents` ni claves `platform_account`. Con `revoke_links` los
    /// enlaces de gestión dejan de servir.
    fn erase_subject(
        &mut self,
        subject: Subject,
        revoke_links: bool,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    // ── Cuenta global ───────────────────────────────────────────────────────
    fn sealed_account(
        &mut self,
        account: AccountId,
    ) -> impl Future<Output = StoreResult<Option<SealedAccount>>> + Send;
    /// Locales donde el cliente del contexto tiene reservas.
    fn customer_tenants(&mut self) -> impl Future<Output = StoreResult<Vec<TenantId>>> + Send;
    /// Es integrante activo de un local o administrador de plataforma.
    fn holds_roles(&mut self, account: AccountId)
    -> impl Future<Output = StoreResult<bool>> + Send;
    /// `deleted`, sin sesiones vivas.
    fn close_account(&mut self, account: AccountId)
    -> impl Future<Output = StoreResult<()>> + Send;
    /// Borra credenciales y PII de la cuenta y su ficha, y destruye su DEK.
    fn erase_account(&mut self, account: AccountId)
    -> impl Future<Output = StoreResult<()>> + Send;
    /// Sesiones de WhatsApp del número central.
    fn erase_central_sessions(
        &mut self,
        phone_bidx: &[u8],
    ) -> impl Future<Output = StoreResult<()>> + Send;

    // ── Retención ───────────────────────────────────────────────────────────
    fn retention_policies(
        &mut self,
    ) -> impl Future<Output = StoreResult<Vec<RetentionPolicy>>> + Send;
    fn set_retention_policy(
        &mut self,
        category: DataCategory,
        days: u32,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Adjuntos de citas terminadas antes de `ended_before`, más los rechazados o sin confirmar.
    fn attachments_due(
        &mut self,
        ended_before: Option<Timestamp>,
    ) -> impl Future<Output = StoreResult<Vec<(Uuid, String)>>> + Send;
    /// Subidas recientes cuyo original temporal puede seguir en el almacenamiento.
    fn recent_uploads(&mut self) -> impl Future<Output = StoreResult<Vec<Uuid>>> + Send;
    fn mark_attachments_deleted(
        &mut self,
        ids: &[Uuid],
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn shred_notes(
        &mut self,
        ended_before: Timestamp,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    /// Reservas vencidas o rechazadas, sin cobro y todavía con datos.
    fn expired_drafts(
        &mut self,
        updated_before: Timestamp,
    ) -> impl Future<Output = StoreResult<Vec<BookingId>>> + Send;
    /// Reservas de invitados terminadas antes de esa fecha, sin nada pendiente y aún con datos
    /// de contacto.
    fn stale_guest_contacts(
        &mut self,
        ended_before: Timestamp,
    ) -> impl Future<Output = StoreResult<Vec<BookingId>>> + Send;
    /// Sesiones, enlaces, trabajos y avisos técnicos vencidos.
    fn purge_technical(&mut self) -> impl Future<Output = StoreResult<u64>> + Send;
    fn delete_whatsapp_sessions(
        &mut self,
        updated_before: Timestamp,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    fn expired_exports(
        &mut self,
        completed_before: Timestamp,
    ) -> impl Future<Output = StoreResult<Vec<(Uuid, String)>>> + Send;
    fn clear_export(&mut self, request: Uuid) -> impl Future<Output = StoreResult<()>> + Send;

    // ── Cartera y cumplimiento ──────────────────────────────────────────────
    /// Clientes del local cuyos datos no se han suprimido.
    /// `page = None`: todos (exportación); si no, la página posterior a ese cliente.
    fn crm_customers(
        &mut self,
        page: Option<CustomerPage>,
    ) -> impl Future<Output = StoreResult<Vec<SealedCustomer>>> + Send;
    fn incidents(&mut self) -> impl Future<Output = StoreResult<Vec<Incident>>> + Send;
    fn insert_incident(
        &mut self,
        incident: &Incident,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn processors(&mut self) -> impl Future<Output = StoreResult<Vec<DataProcessor>>> + Send;
    fn insert_processor(
        &mut self,
        processor: &DataProcessor,
    ) -> impl Future<Output = StoreResult<()>> + Send;
}

pub trait PrivacyStore: BookingStore<Tx: PrivacyTx> {
    /// Ficha de cliente de una cuenta.
    fn customer_of_account(
        &self,
        account: AccountId,
    ) -> impl Future<Output = StoreResult<Option<CustomerId>>> + Send;
    fn tenants_for_retention(&self) -> impl Future<Output = StoreResult<Vec<TenantId>>> + Send;
    fn tenants_with_privacy_work(&self) -> impl Future<Output = StoreResult<Vec<TenantId>>> + Send;
}
