//! [`AttachmentTx`] sobre la transacción de reservas. Sirve en el contexto del titular (que en
//! el de cliente no fija local): el local se toma siempre de la reserva.

use application::{
    AppError,
    attachments::{AttachmentRecord, AttachmentTx, NewAttachment, ReadyImage},
    booking_ports::NewPrivacyConsent,
};
use domain::{
    AccountId, BookingId,
    types::{AttachmentStatus, PrivacyPurpose},
};
use uuid::Uuid;

use crate::{
    app_error,
    booking_store::{PgBookingTx, corrupt, parse, signed, unsigned},
};

pub(crate) struct AttachmentRow {
    pub id: Uuid,
    pub storage_key: String,
    pub mime_type: String,
    pub size_bytes: i32,
    pub width_px: Option<i32>,
    pub height_px: Option<i32>,
    pub status: String,
    pub age_secs: i64,
}

impl AttachmentRow {
    pub(crate) fn record(self) -> Result<AttachmentRecord, AppError> {
        Ok(AttachmentRecord {
            id: self.id,
            storage_key: self.storage_key,
            kind: parse(&self.mime_type)?,
            size_bytes: u64::try_from(self.size_bytes).map_err(|_| corrupt("size"))?,
            width: self.width_px.map(unsigned).transpose()?,
            height: self.height_px.map(unsigned).transpose()?,
            status: parse(&self.status)?,
            age_secs: self.age_secs,
        })
    }
}

fn size(value: usize) -> Result<i32, AppError> {
    i32::try_from(value).map_err(|_| AppError::InvalidInput("size_bytes"))
}

impl AttachmentTx for PgBookingTx {
    async fn attachment_limit(&mut self, booking: BookingId) -> Result<u32, AppError> {
        let limit = sqlx::query_scalar!(
            r#"SELECT CASE WHEN s.allows_reference_images THEN s.max_reference_images ELSE 0 END
                      AS "limit!"
                 FROM bookings b
                 JOIN services s ON s.tenant_id = b.tenant_id AND s.id = b.service_id
                WHERE b.id = $1"#,
            booking.as_uuid(),
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?;
        limit.map_or(Ok(0), unsigned)
    }

    async fn has_booking_consent(
        &mut self,
        booking: BookingId,
        purpose: PrivacyPurpose,
    ) -> Result<bool, AppError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM privacy_consents c
                    WHERE c.booking_id = $1 AND c.purpose = $2 AND c.granted
                      AND NOT EXISTS (SELECT 1 FROM privacy_consents r
                                       WHERE r.supersedes_id = c.id)) AS "granted!""#,
            booking.as_uuid(),
            purpose.as_str(),
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(app_error)
    }

    async fn record_booking_consent(
        &mut self,
        booking: BookingId,
        consent: &NewPrivacyConsent,
    ) -> Result<(), AppError> {
        sqlx::query!(
            "INSERT INTO privacy_consents (id, tenant_id, account_id, booking_id, purpose,
                 granted, policy_version, text_sha256, channel, recorded_at)
             SELECT $1, tenant_id, $3, id, $4, true, $5, $6, 'web', now()
               FROM bookings WHERE id = $2",
            Uuid::new_v4(),
            booking.as_uuid(),
            consent.account_id.map(AccountId::as_uuid),
            consent.purpose.as_str(),
            consent.policy_version,
            &consent.text_sha256[..],
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn insert_attachment(
        &mut self,
        booking: BookingId,
        attachment: &NewAttachment,
    ) -> Result<(), AppError> {
        sqlx::query!(
            "INSERT INTO booking_attachments (id, tenant_id, booking_id, storage_key, mime_type,
                 size_bytes, status)
             SELECT $1, tenant_id, id, $3, $4, $5, 'pending_upload' FROM bookings WHERE id = $2",
            attachment.id,
            booking.as_uuid(),
            attachment.storage_key,
            attachment.kind.as_str(),
            size(attachment.size_bytes)?,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn attachments(&mut self, booking: BookingId) -> Result<Vec<AttachmentRecord>, AppError> {
        sqlx::query_as!(
            AttachmentRow,
            r#"SELECT id, storage_key, mime_type, size_bytes, width_px, height_px, status,
                      floor(extract(epoch FROM now() - created_at))::bigint AS "age_secs!"
                 FROM booking_attachments WHERE booking_id = $1 AND status <> 'deleted'
                ORDER BY created_at, id"#,
            booking.as_uuid(),
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(AttachmentRow::record)
        .collect()
    }

    async fn move_attachment(
        &mut self,
        id: Uuid,
        from: AttachmentStatus,
        to: AttachmentStatus,
    ) -> Result<bool, AppError> {
        let done = sqlx::query!(
            "UPDATE booking_attachments SET status = $3 WHERE id = $1 AND status = $2",
            id,
            from.as_str(),
            to.as_str(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(done.rows_affected() == 1)
    }

    async fn finish_attachment(&mut self, id: Uuid, image: &ReadyImage) -> Result<(), AppError> {
        sqlx::query!(
            "UPDATE booking_attachments
                SET status = 'ready', mime_type = $2, size_bytes = $3, width_px = $4,
                    height_px = $5, sha256 = $6
              WHERE id = $1 AND status = 'processing'",
            id,
            image.kind.as_str(),
            size(image.size_bytes)?,
            signed(image.width)?,
            signed(image.height)?,
            &image.sha256[..],
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }
}
