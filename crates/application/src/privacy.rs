//! `PrivacyService` (Ley N° 21.719, SPEC §8): consentimientos, derechos ARSOP,
//! *crypto-shredding* por alcance, retención, cartera y cumplimiento de plataforma.

use std::{collections::BTreeMap, sync::Arc};

use domain::{
    AccountId, BookingId, CustomerId, TenantId,
    rbac::{AccessError, Permission, Target, authorize},
    types::{
        ActorType, ArsopRequestType, ArsopStatus, Audience, DataCategory, IncidentSeverity,
        IncidentStatus, PrivacyPurpose,
    },
};
use jiff::{Timestamp, civil::Date};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    AppError,
    attachments::{Download, filename, upload_key},
    audit::{AuditEntry, AuditMetadata},
    booking::{SignedInCustomer, member_entry, member_of, shift},
    booking_ports::{BookingTx, TxContext},
    ports::{Principal, StaffContext, Toolkit, WrappedKey},
    privacy_ports::*,
    storage::{PRESIGN_TTL_SECS, StorageProvider},
};

/// Nombre, correo y teléfono de una cuenta, ya descifrados.
type AccountIdentity = (Option<String>, Option<String>, Option<String>);

pub const JOB_PRIVACY_EXPORT: &str = "privacy.export";
pub const JOB_PRIVACY_SUPPRESS: &str = "privacy.suppress";
pub const JOB_PRIVACY_DELETE_FILE: &str = "privacy.delete_file";
/// Plazo de respuesta por defecto; configurable, a validar con asesoría legal.
pub const DEFAULT_RESPONSE_DAYS: u32 = 30;
/// Tiempo que se conserva un paquete de exportación.
pub const EXPORT_RETENTION_DAYS: i64 = 2;
/// Espera antes de reintentar una supresión con citas o reembolsos pendientes.
const BLOCKED_RETRY_SECS: u32 = 3_600;
const MAX_SUMMARY_CHARS: usize = 2_000;

pub struct CustomerRequest {
    pub request_type: ArsopRequestType,
    /// `None` = sobre la cuenta global.
    pub tenant_id: Option<TenantId>,
}

/// Titular por el que el local registra una solicitud.
pub enum RequestSubject {
    Booking(BookingId),
    Customer(CustomerId),
}

pub struct ExportLinks {
    pub package: Download,
    pub attachments: Vec<(Uuid, Download)>,
}

pub struct CustomerCard {
    pub customer_id: CustomerId,
    pub full_name: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub no_show_count: i32,
    pub completed_count: i32,
    pub is_blocked: bool,
}

pub struct NewIncident {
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

pub struct NewProcessor {
    pub name: String,
    pub purpose: String,
    pub data_categories: Vec<String>,
    pub hosting_country: String,
    pub transfer_mechanism: String,
    pub dpa_signed_at: Option<Date>,
}

/// Resultado de una pasada de los workers de privacidad.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JobsPass {
    pub done: u64,
    pub blocked: u64,
    pub failed: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionPass {
    pub attachments: u64,
    pub notes: u64,
    pub drafts: u64,
    pub sessions: u64,
    pub exports: u64,
    /// Contactos de invitados con más de 12 meses.
    pub contacts: u64,
    /// Filas técnicas vencidas (sesiones, enlaces, trabajos y avisos).
    pub technical: u64,
    pub failed: u64,
}

impl RetentionPass {
    fn total(&self) -> u64 {
        self.attachments + self.notes + self.drafts + self.sessions + self.exports + self.contacts
    }
}

enum Outcome {
    Done,
    /// Hay citas, reembolsos o cargos que impiden suprimir todavía.
    Blocked,
}

pub struct PrivacyService<S, T, F> {
    store: Arc<S>,
    tools: Arc<T>,
    storage: Arc<F>,
    response_days: u32,
}

impl<S, T, F> Clone for PrivacyService<S, T, F> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            tools: Arc::clone(&self.tools),
            storage: Arc::clone(&self.storage),
            response_days: self.response_days,
        }
    }
}

fn customer_context(c: SignedInCustomer) -> TxContext {
    TxContext::Customer {
        account_id: c.account_id,
        customer_id: c.customer_id,
    }
}

/// Contexto del worker: un local, o la cuenta global.
fn worker_context(tenant: Option<TenantId>) -> TxContext {
    tenant.map_or(TxContext::System, |tenant_id| TxContext::Worker {
        tenant_id,
    })
}

fn system_entry(
    tenant: Option<TenantId>,
    action: &'static str,
    resource_type: &'static str,
    resource: Option<Uuid>,
) -> AuditEntry {
    AuditEntry {
        tenant_id: tenant,
        actor_type: ActorType::System,
        actor_id: None,
        break_glass_grant_id: None,
        action,
        resource_type,
        resource_id: resource,
        metadata: AuditMetadata::default(),
    }
}

fn account_entry(
    account: AccountId,
    tenant: Option<TenantId>,
    action: &'static str,
    resource_type: &'static str,
    resource: Option<Uuid>,
) -> AuditEntry {
    AuditEntry {
        actor_type: ActorType::Account,
        actor_id: Some(account.as_uuid()),
        ..system_entry(tenant, action, resource_type, resource)
    }
}

fn metadata(entry: AuditEntry, key: &str, value: impl Into<Value>) -> Result<AuditEntry, AppError> {
    let metadata = entry
        .metadata
        .clone()
        .with(key, value)
        .map_err(|_| AppError::InvalidInput("auditoría"))?;
    Ok(AuditEntry { metadata, ..entry })
}

fn is_export(kind: ArsopRequestType) -> bool {
    match kind {
        ArsopRequestType::Access | ArsopRequestType::Portability => true,
        ArsopRequestType::Rectification
        | ArsopRequestType::Suppression
        | ArsopRequestType::Opposition
        | ArsopRequestType::Restriction => false,
    }
}

fn days_before(now: Timestamp, days: i64) -> Result<Timestamp, AppError> {
    shift(now, -days * 86_400)
}

fn text_field(value: &str, max: usize, field: &'static str) -> Result<String, AppError> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > max {
        return Err(AppError::InvalidInput(field));
    }
    Ok(value.to_owned())
}

fn platform_only(principal: &Principal) -> Result<(), AppError> {
    if principal.audience != Audience::PlatformAdmin {
        return Err(AccessError::Forbidden.into());
    }
    if !principal.mfa_verified() {
        return Err(AccessError::MfaRequired.into());
    }
    Ok(())
}

impl<S, T, F> PrivacyService<S, T, F>
where
    S: PrivacyStore,
    S::Tx: Send,
    T: Toolkit,
    F: StorageProvider,
{
    pub fn new(store: Arc<S>, tools: Arc<T>, storage: Arc<F>) -> Self {
        Self {
            store,
            tools,
            storage,
            response_days: DEFAULT_RESPONSE_DAYS,
        }
    }

    #[must_use]
    pub fn with_response_days(mut self, days: u32) -> Self {
        self.response_days = days;
        self
    }

    /// `None` si la clave se destruyó o no hay valor.
    fn open(
        &self,
        key: &WrappedKey,
        column: &str,
        row: Uuid,
        sealed: Option<&Vec<u8>>,
    ) -> Result<Option<String>, AppError> {
        let (Some(sealed), Some(_)) = (sealed, &key.wrapped) else {
            return Ok(None);
        };
        let plain = self
            .tools
            .decrypt(key, &format!("{column}:{row}"), sealed)?;
        Ok(Some(String::from_utf8_lossy(&plain).into_owned()))
    }

    fn open_account(
        &self,
        account: AccountId,
        data: &SealedAccount,
    ) -> Result<AccountIdentity, AppError> {
        let id = account.as_uuid();
        Ok((
            self.open(
                &data.key,
                "customers.full_name_enc",
                id,
                data.full_name_enc.as_ref(),
            )?,
            self.open(&data.key, "accounts.email_enc", id, data.email_enc.as_ref())?,
            self.open(
                &data.key,
                "accounts.phone_e164_enc",
                id,
                data.phone_enc.as_ref(),
            )?,
        ))
    }

    // ── Consentimientos ─────────────────────────────────────────────────────

    pub async fn consents(
        &self,
        customer: SignedInCustomer,
    ) -> Result<Vec<ConsentRecord>, AppError> {
        let mut tx = self.store.begin(customer_context(customer)).await?;
        tx.consents().await
    }

    /// Revoca todo lo otorgado para `purpose`; devuelve cuántas filas. Repetirlo no hace nada.
    pub async fn revoke(
        &self,
        customer: SignedInCustomer,
        purpose: PrivacyPurpose,
    ) -> Result<u32, AppError> {
        let mut tx = self.store.begin(customer_context(customer)).await?;
        let mut revoked = 0;
        for consent in tx.consents().await? {
            if consent.purpose == purpose
                && consent.effective
                && tx.revoke_consent(&consent, customer.account_id).await?
            {
                revoked += 1;
            }
        }
        if revoked > 0 {
            let entry = account_entry(
                customer.account_id,
                None,
                "privacy.consent_revoke",
                "privacy_consent",
                None,
            );
            let entry = metadata(entry, "purpose", purpose.as_str())?;
            tx.audit(&metadata(entry, "count", revoked)?).await?;
            tx.commit().await?;
        }
        Ok(revoked)
    }

    // ── Solicitudes del cliente ─────────────────────────────────────────────

    pub async fn my_requests(
        &self,
        customer: SignedInCustomer,
    ) -> Result<Vec<RequestRecord>, AppError> {
        let mut tx = self.store.begin(customer_context(customer)).await?;
        tx.requests().await
    }

    fn new_record(
        &self,
        tenant: Option<TenantId>,
        account: Option<AccountId>,
        booking: Option<BookingId>,
        request_type: ArsopRequestType,
    ) -> Result<RequestRecord, AppError> {
        let now = Timestamp::now();
        Ok(RequestRecord {
            id: Uuid::new_v4(),
            tenant_id: tenant,
            account_id: account,
            booking_id: booking,
            request_type,
            status: ArsopStatus::Received,
            received_at: now,
            legal_due_at: shift(now, i64::from(self.response_days) * 86_400)?,
            completed_at: None,
            resolution_summary: String::new(),
            export_key: None,
        })
    }

    /// Acceso y portabilidad se generan solos. La supresión de la cuenta global también, y
    /// por eso exige segundo factor; la de un local la ejecuta el local.
    pub async fn create_request(
        &self,
        principal: &Principal,
        customer: SignedInCustomer,
        input: CustomerRequest,
    ) -> Result<RequestRecord, AppError> {
        let global_suppression =
            input.tenant_id.is_none() && input.request_type == ArsopRequestType::Suppression;
        if global_suppression && !principal.mfa_verified() {
            return Err(AccessError::MfaRequired.into());
        }
        let mut tx = self.store.begin(customer_context(customer)).await?;
        if let Some(tenant) = input.tenant_id
            && !tx.customer_tenants().await?.contains(&tenant)
        {
            return Err(AppError::NotFound);
        }
        if tx.requests().await?.iter().any(|r| {
            r.tenant_id == input.tenant_id
                && r.request_type == input.request_type
                && !r.status.is_final()
        }) {
            return Err(AppError::Conflict);
        }
        let account = tx
            .sealed_account(customer.account_id)
            .await?
            .ok_or(AppError::NotFound)?;
        let record = self.new_record(
            input.tenant_id,
            Some(customer.account_id),
            None,
            input.request_type,
        )?;
        let (_, email, _) = self.open_account(customer.account_id, &account)?;
        let requester_email_enc = email
            .map(|e| {
                self.tools.encrypt(
                    &account.key,
                    &format!("data_subject_requests.requester_email_enc:{}", record.id),
                    e.as_bytes(),
                )
            })
            .transpose()?;
        tx.insert_request(&NewRequest {
            key_id: account.key.id.as_uuid(),
            requester_email_enc,
            record: record.clone(),
        })
        .await?;
        let job = if is_export(record.request_type) {
            Some(JOB_PRIVACY_EXPORT)
        } else {
            global_suppression.then_some(JOB_PRIVACY_SUPPRESS)
        };
        if let Some(job) = job {
            tx.enqueue_privacy(record.tenant_id, job, record.id).await?;
        }
        let entry = account_entry(
            customer.account_id,
            record.tenant_id,
            "privacy.request_create",
            "data_subject_request",
            Some(record.id),
        );
        tx.audit(&metadata(entry, "kind", record.request_type.as_str())?)
            .await?;
        tx.commit().await?;
        Ok(record)
    }

    pub async fn my_export(
        &self,
        customer: SignedInCustomer,
        request: Uuid,
    ) -> Result<ExportLinks, AppError> {
        let mut tx = self.store.begin(customer_context(customer)).await?;
        let record = tx.request(request).await?.ok_or(AppError::NotFound)?;
        let package = self.package(&record)?;
        let entry = account_entry(
            customer.account_id,
            record.tenant_id,
            "privacy.export_download",
            "data_subject_request",
            Some(request),
        );
        tx.audit(&entry).await?;
        tx.commit().await?;
        let attachments = self
            .export_attachments(&record, Some(customer.customer_id))
            .await?;
        Ok(ExportLinks {
            package,
            attachments,
        })
    }

    fn package(&self, record: &RequestRecord) -> Result<Download, AppError> {
        // La clave se anota antes de subir el archivo: solo sirve una vez terminado.
        if record.status != ArsopStatus::Completed {
            return Err(AppError::NotFound);
        }
        let key = record.export_key.as_ref().ok_or(AppError::NotFound)?;
        Ok(Download {
            url: self
                .storage
                .presign_get(key, &format!("datos-{}.json", record.id))?,
            expires_in_secs: PRESIGN_TTL_SECS,
        })
    }

    /// Enlaces frescos a los adjuntos incluidos en la solicitud; cada uno queda auditado.
    async fn export_attachments(
        &self,
        record: &RequestRecord,
        customer: Option<CustomerId>,
    ) -> Result<Vec<(Uuid, Download)>, AppError> {
        let Some(subject) = customer
            .map(Subject::Customer)
            .or(record.booking_id.map(Subject::Booking))
        else {
            return Ok(Vec::new());
        };
        let tenants = match record.tenant_id {
            Some(tenant) => vec![tenant],
            None => match customer {
                Some(customer) => self.tenants_of(record.account_id, customer).await?,
                None => Vec::new(),
            },
        };
        let mut links = Vec::new();
        for tenant in tenants {
            let mut tx = self
                .store
                .begin(TxContext::Worker { tenant_id: tenant })
                .await?;
            for a in tx.subject_attachments(subject).await? {
                if a.status != domain::types::AttachmentStatus::Ready {
                    continue;
                }
                let url = self
                    .storage
                    .presign_get(&a.storage_key, &filename(a.id, a.kind))?;
                let entry = system_entry(
                    Some(tenant),
                    "attachment.export_link",
                    "booking_attachment",
                    Some(a.id),
                );
                tx.audit(&metadata(entry, "request_id", record.id.to_string())?)
                    .await?;
                links.push((
                    a.id,
                    Download {
                        url,
                        expires_in_secs: PRESIGN_TTL_SECS,
                    },
                ));
            }
            tx.commit().await?;
        }
        Ok(links)
    }

    async fn tenants_of(
        &self,
        account: Option<AccountId>,
        customer: CustomerId,
    ) -> Result<Vec<TenantId>, AppError> {
        let account_id = account.ok_or(AppError::NotFound)?;
        let mut tx = self
            .store
            .begin(TxContext::Customer {
                account_id,
                customer_id: customer,
            })
            .await?;
        tx.customer_tenants().await
    }

    // ── Gestión por el local ────────────────────────────────────────────────

    async fn member_tx(
        &self,
        principal: &Principal,
        permission: Permission,
    ) -> Result<(StaffContext, S::Tx), AppError> {
        let (staff, actor) = member_of(principal)?;
        authorize(
            &actor,
            permission,
            &Target {
                tenant_id: Some(staff.tenant_id),
                ..Target::default()
            },
        )?;
        let tx = self
            .store
            .begin(TxContext::Member {
                account_id: principal.account_id,
                staff,
            })
            .await?;
        Ok((staff, tx))
    }

    pub async fn tenant_requests(
        &self,
        principal: &Principal,
        after: Option<Uuid>,
    ) -> Result<Vec<RequestRecord>, AppError> {
        let (_, mut tx) = self
            .member_tx(principal, Permission::PrivacyArsopManage)
            .await?;
        tx.requests_page(after).await
    }

    pub async fn tenant_create_request(
        &self,
        principal: &Principal,
        request_type: ArsopRequestType,
        subject: RequestSubject,
    ) -> Result<RequestRecord, AppError> {
        let (staff, mut tx) = self
            .member_tx(principal, Permission::PrivacyArsopManage)
            .await?;
        let customer = match subject {
            RequestSubject::Customer(id) => Some(id),
            RequestSubject::Booking(id) => {
                tx.booking(id, false)
                    .await?
                    .ok_or(AppError::NotFound)?
                    .customer_id
            }
        };
        let (account, key, booking) = match (customer, &subject) {
            (Some(customer), _) => {
                let (account, key) = tx
                    .subject_identity(customer)
                    .await?
                    .ok_or(AppError::NotFound)?;
                (Some(account), key, None)
            }
            (None, RequestSubject::Booking(id)) => {
                let found = tx.subject_bookings(Subject::Booking(*id), false).await?;
                let booking = found.into_iter().next().ok_or(AppError::NotFound)?;
                (None, booking.key, Some(*id))
            }
            (None, RequestSubject::Customer(_)) => return Err(AppError::NotFound),
        };
        if key.wrapped.is_none() {
            return Err(AppError::Conflict);
        }
        let record = self.new_record(Some(staff.tenant_id), account, booking, request_type)?;
        tx.insert_request(&NewRequest {
            key_id: key.id.as_uuid(),
            requester_email_enc: None,
            record: record.clone(),
        })
        .await?;
        let entry = member_entry(
            principal,
            staff.tenant_id,
            "privacy.request_create",
            "data_subject_request",
            record.id,
        );
        tx.audit(&metadata(entry, "kind", request_type.as_str())?)
            .await?;
        tx.commit().await?;
        Ok(record)
    }

    /// Cambio de estado manual. Exportaciones y supresiones solo se completan ejecutándolas.
    pub async fn tenant_update_request(
        &self,
        principal: &Principal,
        id: Uuid,
        status: ArsopStatus,
        summary: Option<String>,
    ) -> Result<RequestRecord, AppError> {
        let (staff, mut tx) = self
            .member_tx(principal, Permission::PrivacyArsopManage)
            .await?;
        let record = tx.request(id).await?.ok_or(AppError::NotFound)?;
        if record.status.is_final() {
            return Err(AppError::Conflict);
        }
        let automatic =
            is_export(record.request_type) || record.request_type == ArsopRequestType::Suppression;
        let allowed = match status {
            ArsopStatus::Verifying | ArsopStatus::InProgress | ArsopStatus::Rejected => true,
            ArsopStatus::Completed => !automatic,
            ArsopStatus::Received | ArsopStatus::PartiallyCompletedLegalRetention => false,
        };
        if !allowed {
            return Err(AppError::InvalidInput("status"));
        }
        if summary
            .as_ref()
            .is_some_and(|s| s.chars().count() > MAX_SUMMARY_CHARS)
        {
            return Err(AppError::InvalidInput("resolution_summary"));
        }
        tx.update_request(
            id,
            &RequestUpdate {
                status,
                summary,
                export_key: None,
            },
        )
        .await?;
        let entry = member_entry(
            principal,
            staff.tenant_id,
            "privacy.request_update",
            "data_subject_request",
            id,
        );
        tx.audit(&metadata(entry, "status", status.as_str())?)
            .await?;
        let updated = tx.request(id).await?.ok_or(AppError::NotFound)?;
        tx.commit().await?;
        Ok(updated)
    }

    /// Acceso y portabilidad quedan en cola; la supresión se ejecuta aquí mismo.
    pub async fn tenant_execute(
        &self,
        principal: &Principal,
        id: Uuid,
    ) -> Result<RequestRecord, AppError> {
        let (staff, mut tx) = self
            .member_tx(principal, Permission::PrivacyArsopManage)
            .await?;
        let record = tx.request(id).await?.ok_or(AppError::NotFound)?;
        if record.status.is_final() {
            return Err(AppError::Conflict);
        }
        let executed = member_entry(
            principal,
            staff.tenant_id,
            "privacy.request_execute",
            "data_subject_request",
            id,
        );
        if is_export(record.request_type) {
            tx.update_request(
                id,
                &RequestUpdate {
                    status: ArsopStatus::InProgress,
                    summary: None,
                    export_key: None,
                },
            )
            .await?;
            tx.enqueue_privacy(Some(staff.tenant_id), JOB_PRIVACY_EXPORT, id)
                .await?;
            tx.audit(&executed).await?;
            tx.commit().await?;
        } else if record.request_type == ArsopRequestType::Suppression {
            tx.audit(&executed).await?;
            // Antes de pedir otra conexión.
            tx.commit().await?;
            let subject = match (record.account_id, record.booking_id) {
                (Some(account), _) => Subject::Customer(
                    self.store
                        .customer_of_account(account)
                        .await?
                        .ok_or(AppError::NotFound)?,
                ),
                (None, Some(booking)) => Subject::Booking(booking),
                (None, None) => return Err(AppError::NotFound),
            };
            if let Outcome::Blocked = self
                .suppress_in_tenant(staff.tenant_id, subject, Some(id))
                .await?
            {
                let (_, mut tx) = self
                    .member_tx(principal, Permission::PrivacyArsopManage)
                    .await?;
                tx.update_request(
                    id,
                    &RequestUpdate {
                        status: ArsopStatus::InProgress,
                        summary: None,
                        export_key: None,
                    },
                )
                .await?;
                tx.commit().await?;
                return Err(AppError::SubjectHasObligations);
            }
        } else {
            return Err(AppError::InvalidInput(
                "request_type: se resuelve cambiando su estado",
            ));
        }
        let (_, mut tx) = self
            .member_tx(principal, Permission::PrivacyArsopManage)
            .await?;
        tx.request(id).await?.ok_or(AppError::NotFound)
    }

    pub async fn tenant_export(
        &self,
        principal: &Principal,
        id: Uuid,
    ) -> Result<ExportLinks, AppError> {
        let (staff, mut tx) = self
            .member_tx(principal, Permission::PrivacyArsopManage)
            .await?;
        let record = tx.request(id).await?.ok_or(AppError::NotFound)?;
        let package = self.package(&record)?;
        tx.audit(&member_entry(
            principal,
            staff.tenant_id,
            "privacy.export_download",
            "data_subject_request",
            id,
        ))
        .await?;
        tx.commit().await?;
        let customer = match record.account_id {
            Some(account) => self.store.customer_of_account(account).await?,
            None => None,
        };
        let attachments = self.export_attachments(&record, customer).await?;
        Ok(ExportLinks {
            package,
            attachments,
        })
    }

    // ── Supresión ───────────────────────────────────────────────────────────

    /// Alcance de un local: borra archivos, nulifica PII y destruye las DEK del titular ahí.
    /// El borrado de archivos se encola en la misma transacción y se ejecuta al confirmarla.
    async fn suppress_in_tenant(
        &self,
        tenant: TenantId,
        subject: Subject,
        request: Option<Uuid>,
    ) -> Result<Outcome, AppError> {
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        tx.expire_stale_holds().await?;
        // Bloqueadas: nadie cambia su estado mientras se suprime.
        tx.subject_bookings(subject, true).await?;
        if tx.has_obligations(subject).await? {
            return Ok(Outcome::Blocked);
        }
        for attachment in tx.subject_attachments(subject).await? {
            tx.enqueue_deletion(Some(tenant), &attachment.storage_key)
                .await?;
            tx.enqueue_deletion(Some(tenant), &upload_key(attachment.id))
                .await?;
        }
        for (id, key) in tx.subject_exports(subject).await? {
            tx.enqueue_deletion(Some(tenant), &key).await?;
            tx.clear_export(id).await?;
        }
        let retained = tx.has_legal_records(subject).await?;
        tx.erase_subject(subject, true).await?;
        if let Some(id) = request {
            tx.update_request(id, &closing(retained)).await?;
        }
        tx.audit(&system_entry(
            Some(tenant),
            "privacy.suppress",
            "data_subject_request",
            request,
        ))
        .await?;
        tx.commit().await?;
        self.delete_files(Some(tenant)).await?;
        Ok(Outcome::Done)
    }

    /// Ejecuta los borrados de archivos encolados. Uno que falla se reintenta después.
    async fn delete_files(&self, tenant: Option<TenantId>) -> Result<JobsPass, AppError> {
        let worker = format!("files-{}", Uuid::new_v4());
        let mut pass = JobsPass::default();
        loop {
            let mut tx = self.store.begin(worker_context(tenant)).await?;
            let Some((job, key)) = tx.claim_deletion(&worker).await? else {
                return Ok(pass);
            };
            tx.commit().await?;
            let deleted = self.storage.delete(&key).await;
            let mut tx = self.store.begin(worker_context(tenant)).await?;
            match deleted {
                Ok(()) => {
                    tx.finish_job(job, &worker).await?;
                    pass.done += 1;
                }
                Err(error) => {
                    tx.fail_job(job, &worker, &error.0).await?;
                    pass.failed += 1;
                }
            }
            tx.commit().await?;
        }
    }

    async fn is_blocked_in(&self, tenant: TenantId, subject: Subject) -> Result<bool, AppError> {
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        tx.expire_stale_holds().await?;
        let blocked = tx.has_obligations(subject).await?;
        tx.commit().await?;
        Ok(blocked)
    }

    /// Cuenta global: cascada a todos los locales y destrucción de la cuenta. Primero se
    /// comprueba todo, así nada se borra si algún local tiene algo pendiente.
    async fn suppress_account(&self, record: &RequestRecord) -> Result<Outcome, AppError> {
        let account = record.account_id.ok_or(AppError::NotFound)?;
        let customer = self
            .store
            .customer_of_account(account)
            .await?
            .ok_or(AppError::NotFound)?;
        let own = TxContext::Customer {
            account_id: account,
            customer_id: customer,
        };
        let mut tx = self.store.begin(own).await?;
        let tenants = tx.customer_tenants().await?;
        // Un integrante activo dejaría su local sin acceso: primero debe salir de él.
        if tx.holds_roles(account).await? {
            return Ok(Outcome::Blocked);
        }
        let sealed = tx
            .sealed_account(account)
            .await?
            .ok_or(AppError::NotFound)?;
        drop(tx);
        let subject = Subject::Customer(customer);
        for &tenant in &tenants {
            if self.is_blocked_in(tenant, subject).await? {
                return Ok(Outcome::Blocked);
            }
        }

        // Sin sesiones ni acceso antes de borrar: no entran reservas nuevas.
        let mut tx = self.store.begin(own).await?;
        tx.close_account(account).await?;
        tx.commit().await?;
        let mut retained = false;
        for &tenant in &tenants {
            let mut tx = self
                .store
                .begin(TxContext::Worker { tenant_id: tenant })
                .await?;
            retained |= tx.has_legal_records(subject).await?;
            drop(tx);
            if let Outcome::Blocked = self.suppress_in_tenant(tenant, subject, None).await? {
                return Ok(Outcome::Blocked);
            }
        }

        let mut tx = self.store.begin(TxContext::System).await?;
        if let Some(phone) = &sealed.phone_bidx {
            tx.erase_central_sessions(phone).await?;
        }
        for other in tx.requests().await? {
            if other.account_id == Some(account)
                && let Some(key) = &other.export_key
            {
                tx.enqueue_deletion(None, key).await?;
                tx.clear_export(other.id).await?;
            }
        }
        tx.commit().await?;
        self.delete_files(None).await?;
        let mut tx = self.store.begin(own).await?;
        tx.erase_account(account).await?;
        tx.audit(&system_entry(
            None,
            "privacy.account_erase",
            "account",
            Some(account.as_uuid()),
        ))
        .await?;
        tx.commit().await?;
        let mut tx = self.store.begin(TxContext::System).await?;
        tx.update_request(record.id, &closing(retained)).await?;
        tx.commit().await?;
        Ok(Outcome::Done)
    }

    // ── Exportación ─────────────────────────────────────────────────────────

    async fn tenant_package(&self, tenant: TenantId, subject: Subject) -> Result<Value, AppError> {
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        let payments = tx.subject_payments(subject).await?;
        let consents = tx.subject_consents(subject).await?;
        let attachments = tx.subject_attachments(subject).await?;
        let mut bookings = Vec::new();
        for b in tx.subject_bookings(subject, false).await? {
            let row = b.id.as_uuid();
            let mut notes = Vec::new();
            for note in tx.subject_notes(b.id).await? {
                notes.extend(self.open(
                    &note.key,
                    "booking_sensitive_notes.content_enc",
                    note.id,
                    Some(&note.content_enc),
                )?);
            }
            bookings.push(json!({
                "id": row,
                "status": b.status.as_str(),
                "service": b.service_name,
                "start_at": b.start_at.to_string(),
                "end_at": b.end_at.to_string(),
                "total_price_clp": b.total_price_clp,
                "contact": {
                    "name": self.open(&b.key, "bookings.guest_name_enc", row,
                        b.guest_name_enc.as_ref())?,
                    "email": self.open(&b.key, "bookings.guest_email_enc", row,
                        b.guest_email_enc.as_ref())?,
                    "phone": self.open(&b.key, "bookings.guest_phone_e164_enc", row,
                        b.guest_phone_enc.as_ref())?,
                },
                "notes": self.open(&b.key, "bookings.customer_notes_enc", row,
                    b.customer_notes_enc.as_ref())?,
                "sensitive_notes": notes,
            }));
        }
        // Las notas sensibles se leyeron: queda constancia en el local.
        let entry = system_entry(Some(tenant), "privacy.export_read", "booking", None);
        tx.audit(&metadata(
            entry,
            "count",
            u64::try_from(bookings.len()).unwrap_or(u64::MAX),
        )?)
        .await?;
        tx.commit().await?;
        Ok(json!({
            "tenant_id": tenant.as_uuid(),
            "bookings": bookings,
            "payments": payments.iter().map(|p| json!({
                "booking_id": p.booking_id.as_uuid(), "status": p.status,
                "type": p.payment_type, "amount_clp": p.amount_clp,
                "paid_at": p.paid_at.map(|t| t.to_string()),
            })).collect::<Vec<_>>(),
            "consents": consents.iter().map(|c| json!({
                "booking_id": c.booking_id.as_uuid(), "type": c.consent_type,
                "version": c.document_version, "declared_at": c.declared_at.to_string(),
            })).collect::<Vec<_>>(),
            "attachments": attachments.iter()
                .filter(|a| a.status == domain::types::AttachmentStatus::Ready)
                .map(|a| json!({ "id": a.id, "content_type": a.kind.as_str(),
                    "size_bytes": a.size_bytes }))
                .collect::<Vec<_>>(),
        }))
    }

    async fn export(&self, record: &RequestRecord) -> Result<(), AppError> {
        let mut package = json!({
            "request_id": record.id,
            "generated_at": Timestamp::now().to_string(),
        });
        let (tenants, subject) = match record.account_id {
            Some(account) => {
                let customer = self
                    .store
                    .customer_of_account(account)
                    .await?
                    .ok_or(AppError::NotFound)?;
                let mut tx = self
                    .store
                    .begin(TxContext::Customer {
                        account_id: account,
                        customer_id: customer,
                    })
                    .await?;
                let sealed = tx
                    .sealed_account(account)
                    .await?
                    .ok_or(AppError::NotFound)?;
                let (name, email, phone) = self.open_account(account, &sealed)?;
                package["account"] = json!({ "name": name, "email": email, "phone": phone });
                package["privacy_consents"] = tx
                    .consents()
                    .await?
                    .iter()
                    // Un local no recibe lo que el titular consintió en otro.
                    .filter(|c| record.tenant_id.is_none() || c.tenant_id == record.tenant_id)
                    .map(|c| {
                        json!({
                            "purpose": c.purpose.as_str(), "granted": c.granted,
                            "version": c.policy_version,
                            "recorded_at": c.recorded_at.to_string(),
                        })
                    })
                    .collect();
                let tenants = match record.tenant_id {
                    Some(tenant) => vec![tenant],
                    None => tx.customer_tenants().await?,
                };
                drop(tx);
                (tenants, Subject::Customer(customer))
            }
            None => (
                record.tenant_id.into_iter().collect(),
                Subject::Booking(record.booking_id.ok_or(AppError::NotFound)?),
            ),
        };
        let mut sections = Vec::new();
        for tenant in tenants {
            sections.push(self.tenant_package(tenant, subject).await?);
        }
        package["tenants"] = Value::Array(sections);
        // Determinista y anotada antes de subir: un reintento la sobrescribe y nada queda huérfano.
        let key = format!("exports/{}", record.id);
        let mut tx = self.store.begin(worker_context(record.tenant_id)).await?;
        tx.update_request(
            record.id,
            &RequestUpdate {
                status: ArsopStatus::InProgress,
                summary: None,
                export_key: Some(key.clone()),
            },
        )
        .await?;
        tx.commit().await?;
        self.storage
            .put(&key, "application/json", package.to_string().into_bytes())
            .await?;
        let mut tx = self.store.begin(worker_context(record.tenant_id)).await?;
        tx.update_request(
            record.id,
            &RequestUpdate {
                status: ArsopStatus::Completed,
                summary: None,
                export_key: Some(key),
            },
        )
        .await?;
        tx.audit(&system_entry(
            record.tenant_id,
            "privacy.export_ready",
            "data_subject_request",
            Some(record.id),
        ))
        .await?;
        tx.commit().await
    }

    // ── Cola ────────────────────────────────────────────────────────────────

    async fn run_job(
        &self,
        tenant: Option<TenantId>,
        kind: &'static str,
        job: PrivacyJob,
    ) -> Result<Outcome, AppError> {
        let mut tx = self.store.begin(worker_context(tenant)).await?;
        let Some(record) = tx.request(job.request).await? else {
            return Ok(Outcome::Done);
        };
        if record.status.is_final() {
            return Ok(Outcome::Done);
        }
        tx.update_request(
            record.id,
            &RequestUpdate {
                status: ArsopStatus::InProgress,
                summary: None,
                export_key: None,
            },
        )
        .await?;
        tx.commit().await?;
        if kind == JOB_PRIVACY_EXPORT {
            self.export(&record).await?;
            Ok(Outcome::Done)
        } else {
            self.suppress_account(&record).await
        }
    }

    /// Procesa lo vencido de la cola: un trabajo por transacción de toma.
    pub async fn run_jobs(&self) -> Result<JobsPass, AppError> {
        let worker = format!("privacy-{}", Uuid::new_v4());
        let mut scopes: Vec<Option<TenantId>> = vec![None];
        scopes.extend(
            self.store
                .tenants_with_privacy_work()
                .await?
                .into_iter()
                .map(Some),
        );
        let mut pass = JobsPass::default();
        for tenant in scopes {
            let files = self.delete_files(tenant).await?;
            pass.done += files.done;
            pass.failed += files.failed;
            for kind in [JOB_PRIVACY_EXPORT, JOB_PRIVACY_SUPPRESS] {
                loop {
                    let mut tx = self.store.begin(worker_context(tenant)).await?;
                    let Some(job) = tx.claim_job(kind, &worker).await? else {
                        break;
                    };
                    tx.commit().await?;
                    let outcome = self.run_job(tenant, kind, job).await;
                    let mut tx = self.store.begin(worker_context(tenant)).await?;
                    match outcome {
                        Ok(Outcome::Done) => {
                            tx.finish_job(job.id, &worker).await?;
                            pass.done += 1;
                        }
                        Ok(Outcome::Blocked) => {
                            tx.postpone_job(job.id, &worker, BLOCKED_RETRY_SECS).await?;
                            pass.blocked += 1;
                        }
                        Err(error) => {
                            // Solo códigos técnicos: `InfraError` no lleva datos.
                            let code = match &error {
                                AppError::Infra(infra) => infra.0.clone(),
                                _ => "rejected".to_owned(),
                            };
                            tx.fail_job(job.id, &worker, &code).await?;
                            pass.failed += 1;
                        }
                    }
                    tx.commit().await?;
                }
            }
        }
        Ok(pass)
    }

    // ── Retención ───────────────────────────────────────────────────────────

    pub async fn retention_policies(
        &self,
        principal: &Principal,
    ) -> Result<Vec<RetentionPolicy>, AppError> {
        let (_, mut tx) = self
            .member_tx(principal, Permission::PrivacyArsopManage)
            .await?;
        Ok(effective(tx.retention_policies().await?)
            .into_values()
            .collect())
    }

    pub async fn set_retention_policy(
        &self,
        principal: &Principal,
        category: DataCategory,
        days: u32,
    ) -> Result<(), AppError> {
        let (staff, mut tx) = self
            .member_tx(principal, Permission::PrivacyArsopManage)
            .await?;
        let known = effective(tx.retention_policies().await?);
        let max = known
            .get(category.as_str())
            .ok_or(AppError::InvalidInput("data_category"))?
            .max_allowed_days;
        if !(1..=max).contains(&days) {
            return Err(AppError::InvalidInput("retention_days: fuera del máximo"));
        }
        tx.set_retention_policy(category, days).await?;
        let entry = member_entry(
            principal,
            staff.tenant_id,
            "privacy.retention_update",
            "retention_policy",
            staff.tenant_id.as_uuid(),
        );
        let entry = metadata(entry, "category", category.as_str())?;
        tx.audit(&metadata(entry, "days", days)?).await?;
        tx.commit().await
    }

    async fn retain_tenant(
        &self,
        tenant: TenantId,
        pass: &mut RetentionPass,
    ) -> Result<(), AppError> {
        let now = Timestamp::now();
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        let policies = effective(tx.retention_policies().await?);
        let cutoff = |category: DataCategory| -> Result<Option<Timestamp>, AppError> {
            policies
                .get(category.as_str())
                .map(|p| {
                    let days = p.retention_days.min(p.max_allowed_days);
                    days_before(now, i64::from(days))
                })
                .transpose()
        };
        let mut done = RetentionPass::default();

        for id in tx.recent_uploads().await? {
            tx.enqueue_deletion(Some(tenant), &upload_key(id)).await?;
        }
        let due = tx
            .attachments_due(cutoff(DataCategory::ReferenceAttachments)?)
            .await?;
        for (id, key) in &due {
            tx.enqueue_deletion(Some(tenant), key).await?;
            tx.enqueue_deletion(Some(tenant), &upload_key(*id)).await?;
        }
        let ids: Vec<Uuid> = due.iter().map(|(id, _)| *id).collect();
        tx.mark_attachments_deleted(&ids).await?;
        done.attachments = u64::try_from(ids.len()).unwrap_or(u64::MAX);
        if let Some(before) = cutoff(DataCategory::SensitiveNotes)? {
            done.notes = tx.shred_notes(before).await?;
        }
        if let Some(before) = cutoff(DataCategory::ExpiredDrafts)? {
            for booking in tx.expired_drafts(before).await? {
                let subject = Subject::Booking(booking);
                for attachment in tx.subject_attachments(subject).await? {
                    tx.enqueue_deletion(Some(tenant), &attachment.storage_key)
                        .await?;
                }
                tx.erase_subject(subject, false).await?;
                done.drafts += 1;
            }
        }
        if let Some(before) = cutoff(DataCategory::GuestContacts)? {
            for booking in tx.stale_guest_contacts(before).await? {
                let subject = Subject::Booking(booking);
                // Un reembolso sin resolver necesita a quién devolverle.
                if tx.has_obligations(subject).await? {
                    continue;
                }
                for attachment in tx.subject_attachments(subject).await? {
                    tx.enqueue_deletion(Some(tenant), &attachment.storage_key)
                        .await?;
                }
                tx.erase_subject(subject, true).await?;
                done.contacts += 1;
            }
        }
        if let Some(before) = cutoff(DataCategory::WhatsappSessions)? {
            done.sessions = tx.delete_whatsapp_sessions(before).await?;
        }
        for (request, key) in tx
            .expired_exports(days_before(now, EXPORT_RETENTION_DAYS)?)
            .await?
        {
            tx.enqueue_deletion(Some(tenant), &key).await?;
            tx.clear_export(request).await?;
            done.exports += 1;
        }
        if done.total() > 0 {
            let entry = system_entry(Some(tenant), "privacy.retention", "tenant", None);
            let entry = metadata(entry, "attachments", done.attachments)?;
            let entry = metadata(entry, "notes", done.notes)?;
            let entry = metadata(entry, "drafts", done.drafts)?;
            let entry = metadata(entry, "contacts", done.contacts)?;
            tx.audit(&entry).await?;
        }
        tx.commit().await?;
        self.delete_files(Some(tenant)).await?;
        pass.contacts += done.contacts;
        pass.attachments += done.attachments;
        pass.notes += done.notes;
        pass.drafts += done.drafts;
        pass.sessions += done.sessions;
        pass.exports += done.exports;
        Ok(())
    }

    /// Lo que no pertenece a un local: sesiones del número central y exportaciones globales.
    async fn retain_global(&self, pass: &mut RetentionPass) -> Result<(), AppError> {
        let now = Timestamp::now();
        let mut tx = self.store.begin(TxContext::System).await?;
        let policies = effective(tx.retention_policies().await?);
        if let Some(p) = policies.get(DataCategory::WhatsappSessions.as_str()) {
            pass.sessions += tx
                .delete_whatsapp_sessions(days_before(now, i64::from(p.retention_days))?)
                .await?;
        }
        for (request, key) in tx
            .expired_exports(days_before(now, EXPORT_RETENTION_DAYS)?)
            .await?
        {
            tx.enqueue_deletion(None, &key).await?;
            tx.clear_export(request).await?;
            pass.exports += 1;
        }
        pass.technical += tx.purge_technical().await?;
        tx.commit().await?;
        self.delete_files(None).await?;
        Ok(())
    }

    /// Pasada diaria. Un local con error no frena a los demás.
    pub async fn run_retention(&self) -> Result<RetentionPass, AppError> {
        let mut pass = RetentionPass::default();
        for tenant in self.store.tenants_for_retention().await? {
            if self.retain_tenant(tenant, &mut pass).await.is_err() {
                pass.failed += 1;
            }
        }
        self.retain_global(&mut pass).await?;
        Ok(pass)
    }

    // ── Cartera ─────────────────────────────────────────────────────────────

    fn card(&self, c: SealedCustomer) -> Result<CustomerCard, AppError> {
        let (full_name, email, phone) = self.open_account(c.account_id, &c.account)?;
        Ok(CustomerCard {
            customer_id: c.customer_id,
            full_name,
            email,
            phone,
            no_show_count: c.no_show_count,
            completed_count: c.completed_count,
            is_blocked: c.is_blocked,
        })
    }

    pub async fn customers(
        &self,
        principal: &Principal,
        after: Option<Uuid>,
    ) -> Result<Vec<CustomerCard>, AppError> {
        let (_, mut tx) = self
            .member_tx(principal, Permission::CustomerCrmRead)
            .await?;
        tx.crm_customers(Some(CustomerPage { after }))
            .await?
            .into_iter()
            .map(|c| self.card(c))
            .collect()
    }

    /// Exige Step-Up (lo comprueba `authorize`) y queda auditada antes de entregar.
    pub async fn export_customers(
        &self,
        principal: &Principal,
    ) -> Result<Vec<CustomerCard>, AppError> {
        let (staff, mut tx) = self
            .member_tx(principal, Permission::CustomerCrmExport)
            .await?;
        let cards = tx
            .crm_customers(None)
            .await?
            .into_iter()
            .map(|c| self.card(c))
            .collect::<Result<Vec<_>, _>>()?;
        let entry = member_entry(
            principal,
            staff.tenant_id,
            "customer_crm.export",
            "tenant",
            staff.tenant_id.as_uuid(),
        );
        tx.audit(&metadata(
            entry,
            "count",
            u64::try_from(cards.len()).unwrap_or(u64::MAX),
        )?)
        .await?;
        tx.commit().await?;
        Ok(cards)
    }

    // ── Plataforma ──────────────────────────────────────────────────────────

    async fn platform_tx(&self, principal: &Principal) -> Result<S::Tx, AppError> {
        platform_only(principal)?;
        self.store
            .begin(TxContext::Platform {
                account_id: principal.account_id,
            })
            .await
    }

    pub async fn incidents(&self, principal: &Principal) -> Result<Vec<Incident>, AppError> {
        self.platform_tx(principal).await?.incidents().await
    }

    pub async fn record_incident(
        &self,
        principal: &Principal,
        input: NewIncident,
    ) -> Result<Incident, AppError> {
        let incident = Incident {
            id: Uuid::new_v4(),
            severity: input.severity,
            summary: text_field(&input.summary, MAX_SUMMARY_CHARS, "summary")?,
            affected_tenant_ids: input.affected_tenant_ids,
            affected_data_categories: input.affected_data_categories,
            detected_at: input.detected_at,
            contained_at: input.contained_at,
            authority_notified_at: input.authority_notified_at,
            subjects_notified_at: input.subjects_notified_at,
            status: input.status,
        };
        let mut tx = self.platform_tx(principal).await?;
        tx.insert_incident(&incident).await?;
        tx.audit(&platform_entry(
            principal,
            "incident.create",
            "security_incident",
            incident.id,
        ))
        .await?;
        tx.commit().await?;
        Ok(incident)
    }

    pub async fn processors(&self, principal: &Principal) -> Result<Vec<DataProcessor>, AppError> {
        self.platform_tx(principal).await?.processors().await
    }

    pub async fn record_processor(
        &self,
        principal: &Principal,
        input: NewProcessor,
    ) -> Result<DataProcessor, AppError> {
        if input.data_categories.is_empty() {
            return Err(AppError::InvalidInput("data_categories"));
        }
        let processor = DataProcessor {
            id: Uuid::new_v4(),
            name: text_field(&input.name, 120, "name")?,
            purpose: text_field(&input.purpose, MAX_SUMMARY_CHARS, "purpose")?,
            data_categories: input.data_categories,
            hosting_country: text_field(&input.hosting_country, 80, "hosting_country")?,
            transfer_mechanism: text_field(&input.transfer_mechanism, 200, "transfer_mechanism")?,
            dpa_signed_at: input.dpa_signed_at,
            is_active: true,
        };
        let mut tx = self.platform_tx(principal).await?;
        tx.insert_processor(&processor).await?;
        tx.audit(&platform_entry(
            principal,
            "processor.create",
            "data_processor",
            processor.id,
        ))
        .await?;
        tx.commit().await?;
        Ok(processor)
    }
}

fn platform_entry(
    principal: &Principal,
    action: &'static str,
    resource_type: &'static str,
    resource: Uuid,
) -> AuditEntry {
    AuditEntry {
        actor_type: ActorType::PlatformAdmin,
        actor_id: Some(principal.account_id.as_uuid()),
        ..system_entry(None, action, resource_type, Some(resource))
    }
}

/// Estado final de una supresión: parcial si quedan registros que la ley obliga a guardar.
fn closing(retained: bool) -> RequestUpdate {
    RequestUpdate {
        status: if retained {
            ArsopStatus::PartiallyCompletedLegalRetention
        } else {
            ArsopStatus::Completed
        },
        summary: Some(String::new()),
        export_key: None,
    }
}

/// La política del local manda sobre la global de su categoría.
fn effective(all: Vec<RetentionPolicy>) -> BTreeMap<&'static str, RetentionPolicy> {
    let mut by_category = BTreeMap::new();
    for policy in all {
        let slot = by_category
            .entry(policy.category.as_str())
            .or_insert(policy);
        if policy.own {
            *slot = policy;
        }
    }
    by_category
}
