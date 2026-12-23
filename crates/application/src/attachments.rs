//! Imágenes de referencia de una reserva (SPEC §9 y §11 #10, #15, #18 y #19).
//!
//! Subida en dos pasos: `presign` reserva el cupo y entrega una URL firmada; `confirm` lee lo
//! subido, lo sanea y solo entonces queda disponible. El original nunca se conserva.

use std::{future::Future, sync::Arc};

use domain::{
    BookingId,
    booking::BookingStatus,
    rbac::{Permission, authorize},
    types::{AttachmentStatus, Channel, ImageKind, PrivacyPurpose},
};
use uuid::Uuid;

use crate::{
    AppError,
    booking::{LegalDocument, booking_target, member_entry, member_of},
    booking_ports::*,
    ports::{Principal, Toolkit},
    reschedule::Client,
    storage::*,
};

/// Imágenes vigentes por reserva, aunque el servicio declare más.
pub const MAX_ATTACHMENTS: u32 = 5;
/// Tras este plazo una subida sin confirmar deja de ocupar cupo y ya no se acepta.
pub const UPLOAD_WINDOW_SECS: i64 = 600;

pub struct NewAttachment {
    pub id: Uuid,
    pub storage_key: String,
    pub kind: ImageKind,
    pub size_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct AttachmentRecord {
    pub id: Uuid,
    pub storage_key: String,
    pub kind: ImageKind,
    pub size_bytes: u64,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub status: AttachmentStatus,
    /// Antigüedad de la petición de subida.
    pub age_secs: i64,
}

pub struct ReadyImage {
    pub kind: ImageKind,
    pub size_bytes: usize,
    pub width: u32,
    pub height: u32,
    pub sha256: [u8; 32],
}

pub trait AttachmentTx: BookingTx {
    /// Imágenes que admite el servicio de la reserva (0 si no admite).
    fn attachment_limit(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<u32>> + Send;
    /// Como `insert_privacy_consent`, pero toma el local de la reserva.
    fn record_booking_consent(
        &mut self,
        booking: BookingId,
        consent: &NewPrivacyConsent,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn insert_attachment(
        &mut self,
        booking: BookingId,
        attachment: &NewAttachment,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Los de la reserva que no estén borrados.
    fn attachments(
        &mut self,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<Vec<AttachmentRecord>>> + Send;
    /// Cambia el estado solo si sigue en `from`.
    fn move_attachment(
        &mut self,
        id: Uuid,
        from: AttachmentStatus,
        to: AttachmentStatus,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    fn finish_attachment(
        &mut self,
        id: Uuid,
        image: &ReadyImage,
    ) -> impl Future<Output = StoreResult<()>> + Send;
}

pub trait AttachmentStore: BookingStore<Tx: AttachmentTx> {}
impl<S: BookingStore<Tx: AttachmentTx>> AttachmentStore for S {}

/// Lo subido, antes de sanear.
#[must_use]
pub fn upload_key(attachment: Uuid) -> String {
    format!("uploads/{attachment}")
}

pub struct UploadRequest {
    /// `image/jpeg`, `image/png` o `image/webp`.
    pub content_type: String,
    pub size_bytes: usize,
    /// Versión aceptada de `sensitive_data_processing`, si aún no hay consentimiento.
    pub consent_version: Option<String>,
}

pub struct UploadTicket {
    pub attachment_id: Uuid,
    pub url: String,
    pub content_type: ImageKind,
    pub expires_in_secs: u32,
}

pub struct Download {
    pub url: String,
    pub expires_in_secs: u32,
}

pub struct AttachmentService<S, T, F, I> {
    store: Arc<S>,
    tools: Arc<T>,
    storage: Arc<F>,
    sanitizer: Arc<I>,
    consent: LegalDocument,
}

impl<S, T, F, I> Clone for AttachmentService<S, T, F, I> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            tools: Arc::clone(&self.tools),
            storage: Arc::clone(&self.storage),
            sanitizer: Arc::clone(&self.sanitizer),
            consent: self.consent.clone(),
        }
    }
}

fn accepts_uploads(status: BookingStatus) -> bool {
    match status {
        BookingStatus::PendingApproval
        | BookingStatus::PendingPayment
        | BookingStatus::Confirmed => true,
        BookingStatus::CheckedIn
        | BookingStatus::Completed
        | BookingStatus::NoShow
        | BookingStatus::CancelledByClient
        | BookingStatus::CancelledByTenant
        | BookingStatus::Rejected
        | BookingStatus::Expired
        | BookingStatus::ExpiredRefundRequired => false,
    }
}

fn occupies_slot(a: &AttachmentRecord) -> bool {
    match a.status {
        AttachmentStatus::Ready => true,
        // Un proceso caído deja la imagen en `processing`: no ocupa el cupo para siempre.
        AttachmentStatus::Processing | AttachmentStatus::PendingUpload => {
            a.age_secs <= UPLOAD_WINDOW_SECS
        }
        AttachmentStatus::Rejected | AttachmentStatus::Deleted => false,
    }
}

impl<S, T, F, I> AttachmentService<S, T, F, I>
where
    S: AttachmentStore,
    S::Tx: Send,
    T: Toolkit,
    F: StorageProvider,
    I: ImageSanitizer,
{
    /// `consent` es el documento vigente de `sensitive_data_processing`.
    pub fn new(
        store: Arc<S>,
        tools: Arc<T>,
        storage: Arc<F>,
        sanitizer: Arc<I>,
        consent: LegalDocument,
    ) -> Self {
        Self {
            store,
            tools,
            storage,
            sanitizer,
            consent,
        }
    }

    /// Transacción del titular sobre su propia reserva, dentro del local de la URL.
    async fn owner_tx(
        &self,
        slug: &str,
        client: Client,
        booking: BookingId,
    ) -> Result<S::Tx, AppError> {
        let (tenant, own) = client.booking();
        if own != booking || self.store.public_tenant(slug).await? != Some(tenant) {
            return Err(AppError::NotFound);
        }
        self.store.begin(client.context()).await
    }

    pub async fn presign(
        &self,
        slug: &str,
        client: Client,
        booking: BookingId,
        request: UploadRequest,
    ) -> Result<UploadTicket, AppError> {
        let kind: ImageKind = request
            .content_type
            .parse()
            .map_err(|_| AppError::InvalidInput("content_type: JPEG, PNG o WebP"))?;
        if !(1..=MAX_IMAGE_BYTES).contains(&request.size_bytes) {
            return Err(AppError::InvalidInput("size_bytes: hasta 5 MB"));
        }
        let mut tx = self.owner_tx(slug, client, booking).await?;
        // El candado serializa las subidas de una misma reserva: el cupo no se sobrepasa.
        let record = match tx.booking(booking, true).await? {
            Some(record) => record,
            None => tx
                .booking(booking, false)
                .await?
                .ok_or(AppError::NotFound)?,
        };
        authorize(
            &client.actor(),
            Permission::BookingSelfRead,
            &booking_target(&record, &[]),
        )?;
        if !accepts_uploads(record.status) {
            return Err(AppError::Conflict);
        }
        let limit = tx.attachment_limit(booking).await?.min(MAX_ATTACHMENTS);
        let used = tx
            .attachments(booking)
            .await?
            .iter()
            .filter(|a| occupies_slot(a))
            .count();
        if used >= usize::try_from(limit).unwrap_or(0) {
            return Err(AppError::InvalidInput(
                "attachments: el servicio no admite más imágenes",
            ));
        }
        if !tx
            .has_booking_consent(booking, PrivacyPurpose::SensitiveDataProcessing)
            .await?
        {
            if request.consent_version.as_ref() != Some(&self.consent.version) {
                return Err(AppError::ConsentRequired("sensitive_data_processing"));
            }
            let account_id = match client {
                Client::Customer { account_id, .. } => Some(account_id),
                Client::Guest { .. } => None,
            };
            tx.record_booking_consent(
                booking,
                &NewPrivacyConsent {
                    channel: Channel::Web,
                    account_id,
                    purpose: PrivacyPurpose::SensitiveDataProcessing,
                    policy_version: self.consent.version.clone(),
                    text_sha256: self.tools.sha256(self.consent.text.as_bytes()),
                },
            )
            .await?;
        }
        let id = Uuid::new_v4();
        let (tenant, _) = client.booking();
        tx.insert_attachment(
            booking,
            &NewAttachment {
                id,
                storage_key: format!("attachments/{tenant}/{booking}/{id}"),
                kind,
                size_bytes: request.size_bytes,
            },
        )
        .await?;
        let url = self
            .storage
            .presign_put(&upload_key(id), kind.as_str(), request.size_bytes)?;
        tx.commit().await?;
        Ok(UploadTicket {
            attachment_id: id,
            url,
            content_type: kind,
            expires_in_secs: PRESIGN_TTL_SECS,
        })
    }

    /// Sanea lo subido. Un archivo inadmisible queda `rejected` y se borra.
    pub async fn confirm(
        &self,
        slug: &str,
        client: Client,
        booking: BookingId,
        attachment: Uuid,
    ) -> Result<AttachmentRecord, AppError> {
        let mut tx = self.owner_tx(slug, client, booking).await?;
        let record = tx
            .booking(booking, false)
            .await?
            .ok_or(AppError::NotFound)?;
        authorize(
            &client.actor(),
            Permission::BookingSelfRead,
            &booking_target(&record, &[]),
        )?;
        if !accepts_uploads(record.status) {
            return Err(AppError::Conflict);
        }
        if !tx
            .has_booking_consent(booking, PrivacyPurpose::SensitiveDataProcessing)
            .await?
        {
            return Err(AppError::ConsentRequired("sensitive_data_processing"));
        }
        let found = tx
            .attachments(booking)
            .await?
            .into_iter()
            .find(|a| a.id == attachment)
            .ok_or(AppError::NotFound)?;
        if found.status != AttachmentStatus::PendingUpload || found.age_secs > UPLOAD_WINDOW_SECS {
            return Err(AppError::Conflict);
        }
        let staged = upload_key(attachment);
        // `processing` impide que dos confirmaciones trabajen a la vez.
        if !tx
            .move_attachment(
                attachment,
                AttachmentStatus::PendingUpload,
                AttachmentStatus::Processing,
            )
            .await?
        {
            return Err(AppError::Conflict);
        }
        tx.commit().await?;

        // Fuera de la transacción: la red del almacenamiento no retiene una conexión.
        let outcome = match self.storage.get(&staged, MAX_IMAGE_BYTES).await {
            Ok(Some(bytes)) => self.process(&found, bytes).await,
            Ok(None) => Err(AppError::InvalidInput("archivo no subido o mayor que 5 MB")),
            Err(error) => Err(error.into()),
        };
        let mut tx = self.store.begin(client.context()).await?;
        let result = match outcome {
            Ok(Ok(image)) => {
                tx.finish_attachment(attachment, &image).await?;
                Ok(AttachmentRecord {
                    kind: image.kind,
                    size_bytes: u64::try_from(image.size_bytes).unwrap_or(u64::MAX),
                    width: Some(image.width),
                    height: Some(image.height),
                    status: AttachmentStatus::Ready,
                    ..found
                })
            }
            Ok(Err(reason)) => {
                tx.move_attachment(
                    attachment,
                    AttachmentStatus::Processing,
                    AttachmentStatus::Rejected,
                )
                .await?;
                Err(AppError::InvalidInput(reason))
            }
            // Fallo pasajero: se puede volver a confirmar.
            Err(error) => {
                tx.move_attachment(
                    attachment,
                    AttachmentStatus::Processing,
                    AttachmentStatus::PendingUpload,
                )
                .await?;
                tx.commit().await?;
                return Err(error);
            }
        };
        tx.commit().await?;
        self.storage.delete(&staged).await?;
        result
    }

    async fn process(
        &self,
        found: &AttachmentRecord,
        bytes: Vec<u8>,
    ) -> Result<Result<ReadyImage, &'static str>, AppError> {
        let image = match self.sanitizer.sanitize(bytes, found.kind).await? {
            Ok(image) => image,
            Err(reason) => return Ok(Err(reason)),
        };
        let ready = ReadyImage {
            kind: image.kind,
            size_bytes: image.bytes.len(),
            width: image.width,
            height: image.height,
            sha256: self.tools.sha256(&image.bytes),
        };
        self.storage
            .put(&found.storage_key, image.kind.as_str(), image.bytes)
            .await?;
        Ok(Ok(ready))
    }

    // ── Lectura por el local ────────────────────────────────────────────────

    /// Transacción del integrante con el permiso y el ABAC ya comprobados sobre la reserva.
    async fn member_read(
        &self,
        principal: &Principal,
        booking: BookingId,
    ) -> Result<S::Tx, AppError> {
        let (staff, actor) = member_of(principal)?;
        let mut tx = self
            .store
            .begin(TxContext::Member {
                account_id: principal.account_id,
                staff,
            })
            .await?;
        let record = tx
            .booking(booking, false)
            .await?
            .ok_or(AppError::NotFound)?;
        let allocations = tx.allocations(booking).await?;
        authorize(
            &actor,
            Permission::BookingSensitiveRead,
            &booking_target(&record, &allocations),
        )?;
        // Revocar corta la lectura de inmediato; el archivo se borra con la retención normal.
        if !tx
            .has_booking_consent(booking, PrivacyPurpose::SensitiveDataProcessing)
            .await?
        {
            return Err(AppError::ConsentRevoked);
        }
        Ok(tx)
    }

    pub async fn list(
        &self,
        principal: &Principal,
        booking: BookingId,
    ) -> Result<Vec<AttachmentRecord>, AppError> {
        let mut tx = self.member_read(principal, booking).await?;
        Ok(tx
            .attachments(booking)
            .await?
            .into_iter()
            .filter(|a| a.status == AttachmentStatus::Ready)
            .collect())
    }

    /// Cada URL entregada queda auditada en la misma transacción.
    pub async fn download(
        &self,
        principal: &Principal,
        booking: BookingId,
        attachment: Uuid,
    ) -> Result<Download, AppError> {
        let staff = principal
            .staff
            .ok_or(domain::rbac::AccessError::Forbidden)?;
        let mut tx = self.member_read(principal, booking).await?;
        let found = tx
            .attachments(booking)
            .await?
            .into_iter()
            .find(|a| a.id == attachment && a.status == AttachmentStatus::Ready)
            .ok_or(AppError::NotFound)?;
        let url = self
            .storage
            .presign_get(&found.storage_key, &filename(found.id, found.kind))?;
        tx.audit(&member_entry(
            principal,
            staff.tenant_id,
            "attachment.download",
            "booking_attachment",
            found.id,
        ))
        .await?;
        tx.commit().await?;
        Ok(Download {
            url,
            expires_in_secs: PRESIGN_TTL_SECS,
        })
    }
}

#[must_use]
pub fn filename(id: Uuid, kind: ImageKind) -> String {
    let extension = match kind {
        ImageKind::Jpeg => "jpg",
        ImageKind::Png => "png",
        ImageKind::Webp => "webp",
    };
    format!("{id}.{extension}")
}
