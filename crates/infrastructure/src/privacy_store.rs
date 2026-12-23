//! [`PrivacyStore`] sobre PostgreSQL. Solo SQL: las decisiones viven en `application`.

use application::{
    AppError, attachments::AttachmentRecord, booking_ports::SealedNote, ports::WrappedKey,
    privacy::JOB_PRIVACY_DELETE_FILE, privacy_ports::*,
};
use domain::{
    AccountId, BookingId, CustomerId, EncryptionKeyId, TenantId,
    types::{DataCategory, KeyScope},
};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use serde_json::json;
use uuid::Uuid;

use crate::{
    app_error,
    attachment_store::AttachmentRow,
    booking_store::{PgBookingStore, PgBookingTx, corrupt, parse, scope_of_key, unsigned},
    db::{Scope, ScopedTx},
};

/// Las dos formas de titular, como parámetros SQL.
fn split(subject: Subject) -> (Option<Uuid>, Option<Uuid>) {
    match subject {
        Subject::Customer(id) => (Some(id.as_uuid()), None),
        Subject::Booking(id) => (None, Some(id.as_uuid())),
    }
}

fn wrapped(
    id: Uuid,
    scope: Option<&str>,
    scope_id: Uuid,
    kek_version: i32,
    algorithm: String,
    wrapped: Option<Vec<u8>>,
) -> Result<WrappedKey, AppError> {
    Ok(WrappedKey {
        id: EncryptionKeyId::from_uuid(id),
        scope: scope_of_key(scope)?,
        scope_id,
        kek_version,
        algorithm,
        wrapped,
    })
}

impl PrivacyStore for PgBookingStore {
    async fn customer_of_account(
        &self,
        account: AccountId,
    ) -> Result<Option<CustomerId>, AppError> {
        let mut tx = ScopedTx::begin(
            &self.pool,
            Scope::Identity {
                account_id: account,
            },
        )
        .await
        .map_err(app_error)?;
        let id = sqlx::query_scalar!(
            "SELECT id FROM customers WHERE account_id = $1",
            account.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?;
        Ok(id.map(CustomerId::from_uuid))
    }

    async fn tenants_for_retention(&self) -> Result<Vec<TenantId>, AppError> {
        let mut tx = ScopedTx::begin(&self.pool, Scope::System)
            .await
            .map_err(app_error)?;
        let ids = sqlx::query_scalar!(r#"SELECT t AS "id!" FROM app.tenants_for_retention() AS t"#)
            .fetch_all(&mut *tx)
            .await
            .map_err(app_error)?;
        Ok(ids.into_iter().map(TenantId::from_uuid).collect())
    }

    async fn tenants_with_privacy_work(&self) -> Result<Vec<TenantId>, AppError> {
        let mut tx = ScopedTx::begin(&self.pool, Scope::System)
            .await
            .map_err(app_error)?;
        let ids =
            sqlx::query_scalar!(r#"SELECT t AS "id!" FROM app.tenants_with_privacy_work() AS t"#)
                .fetch_all(&mut *tx)
                .await
                .map_err(app_error)?;
        Ok(ids.into_iter().map(TenantId::from_uuid).collect())
    }
}

/// Fila de `data_subject_requests`.
struct RequestRow {
    id: Uuid,
    tenant_id: Option<Uuid>,
    account_id: Option<Uuid>,
    subject_booking_id: Option<Uuid>,
    request_type: String,
    status: String,
    received_at: jiff_sqlx::Timestamp,
    legal_due_at: jiff_sqlx::Timestamp,
    completed_at: Option<jiff_sqlx::Timestamp>,
    resolution_summary: String,
    export_storage_key: Option<String>,
}

impl RequestRow {
    fn record(self) -> Result<RequestRecord, AppError> {
        Ok(RequestRecord {
            id: self.id,
            tenant_id: self.tenant_id.map(TenantId::from_uuid),
            account_id: self.account_id.map(AccountId::from_uuid),
            booking_id: self.subject_booking_id.map(BookingId::from_uuid),
            request_type: parse(&self.request_type)?,
            status: parse(&self.status)?,
            received_at: self.received_at.to_jiff(),
            legal_due_at: self.legal_due_at.to_jiff(),
            completed_at: self.completed_at.map(jiff_sqlx::Timestamp::to_jiff),
            resolution_summary: self.resolution_summary,
            export_key: self.export_storage_key,
        })
    }
}

impl PgBookingTx {
    async fn request_rows(
        &mut self,
        only: Option<Uuid>,
        page: Option<Option<Uuid>>,
    ) -> Result<Vec<RequestRecord>, AppError> {
        sqlx::query_as!(
            RequestRow,
            r#"SELECT id, tenant_id, account_id, subject_booking_id, request_type, status,
                      received_at AS "received_at: jiff_sqlx::Timestamp",
                      legal_due_at AS "legal_due_at: jiff_sqlx::Timestamp",
                      completed_at AS "completed_at: jiff_sqlx::Timestamp",
                      resolution_summary, export_storage_key
                 FROM data_subject_requests
                WHERE ($1::uuid IS NULL OR id = $1)
                  AND ($2::uuid IS NULL OR (received_at, id) <
                       (SELECT p.received_at, p.id FROM data_subject_requests p WHERE p.id = $2))
                ORDER BY received_at DESC, id DESC LIMIT $3"#,
            only,
            page.flatten(),
            page.map(|_| 500_i64),
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(RequestRow::record)
        .collect()
    }

    /// Reservas del titular en el local de la transacción.
    async fn subject_ids(&mut self, subject: Subject) -> Result<Vec<Uuid>, AppError> {
        let tenant = self.tenant()?;
        let (customer, booking) = split(subject);
        sqlx::query_scalar!(
            "SELECT id FROM bookings
              WHERE tenant_id = $1 AND (customer_id = $2 OR id = $3) ORDER BY id",
            tenant,
            customer,
            booking,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)
    }
}

impl PrivacyTx for PgBookingTx {
    // ── Consentimientos ─────────────────────────────────────────────────────

    async fn consents(&mut self) -> Result<Vec<ConsentRecord>, AppError> {
        sqlx::query!(
            r#"SELECT c.id, c.tenant_id, c.booking_id, c.purpose, c.granted, c.supersedes_id,
                      c.policy_version, c.text_sha256,
                      c.recorded_at AS "recorded_at: jiff_sqlx::Timestamp",
                      (c.granted AND NOT EXISTS (SELECT 1 FROM privacy_consents r
                                                  WHERE r.supersedes_id = c.id)) AS "effective!"
                 FROM privacy_consents c ORDER BY c.recorded_at DESC, c.id"#,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(ConsentRecord {
                id: r.id,
                tenant_id: r.tenant_id.map(TenantId::from_uuid),
                booking_id: r.booking_id.map(BookingId::from_uuid),
                purpose: parse(&r.purpose)?,
                granted: r.granted,
                supersedes_id: r.supersedes_id,
                policy_version: r.policy_version,
                text_sha256: r.text_sha256,
                recorded_at: r.recorded_at.to_jiff(),
                effective: r.effective,
            })
        })
        .collect()
    }

    async fn revoke_consent(
        &mut self,
        previous: &ConsentRecord,
        account: AccountId,
    ) -> Result<bool, AppError> {
        let done = sqlx::query!(
            "INSERT INTO privacy_consents (id, tenant_id, account_id, booking_id, purpose,
                 granted, supersedes_id, policy_version, text_sha256, channel, recorded_at)
             VALUES ($1, $2, $3, $4, $5, false, $6, $7, $8, 'web', now())
             ON CONFLICT (supersedes_id) WHERE supersedes_id IS NOT NULL DO NOTHING",
            Uuid::new_v4(),
            previous.tenant_id.map(TenantId::as_uuid),
            account.as_uuid(),
            previous.booking_id.map(BookingId::as_uuid),
            previous.purpose.as_str(),
            previous.id,
            previous.policy_version,
            previous.text_sha256,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(done.rows_affected() == 1)
    }

    // ── Solicitudes y su cola ───────────────────────────────────────────────

    async fn insert_request(&mut self, request: &NewRequest) -> Result<(), AppError> {
        let r = &request.record;
        sqlx::query!(
            "INSERT INTO data_subject_requests (id, tenant_id, account_id, subject_booking_id,
                 key_id, requester_email_enc, request_type, status, received_at, legal_due_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            r.id,
            r.tenant_id.map(TenantId::as_uuid),
            r.account_id.map(AccountId::as_uuid),
            r.booking_id.map(BookingId::as_uuid),
            request.key_id,
            request.requester_email_enc,
            r.request_type.as_str(),
            r.status.as_str(),
            r.received_at.to_sqlx() as _,
            r.legal_due_at.to_sqlx() as _,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn requests(&mut self) -> Result<Vec<RequestRecord>, AppError> {
        self.request_rows(None, None).await
    }

    async fn requests_page(&mut self, after: Option<Uuid>) -> Result<Vec<RequestRecord>, AppError> {
        self.request_rows(None, Some(after)).await
    }

    async fn request(&mut self, id: Uuid) -> Result<Option<RequestRecord>, AppError> {
        Ok(self.request_rows(Some(id), None).await?.pop())
    }

    async fn update_request(&mut self, id: Uuid, update: &RequestUpdate) -> Result<(), AppError> {
        sqlx::query!(
            "UPDATE data_subject_requests
                SET status = $2,
                    resolution_summary = COALESCE($3, resolution_summary),
                    export_storage_key = COALESCE($4, export_storage_key),
                    completed_at = CASE WHEN $2 IN ('completed',
                        'partially_completed_legal_retention', 'rejected') THEN now() END
              WHERE id = $1",
            id,
            update.status.as_str(),
            update.summary,
            update.export_key,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn enqueue_privacy(
        &mut self,
        tenant: Option<TenantId>,
        job_type: &'static str,
        request: Uuid,
    ) -> Result<(), AppError> {
        // Sin `RETURNING`: quien encola no puede leer la cola.
        sqlx::query!(
            "INSERT INTO outbox_jobs (id, tenant_id, job_type, dedupe_key, payload, status,
                 run_at) VALUES ($1, $2, $3, $4, $5, 'pending', now())",
            Uuid::new_v4(),
            tenant.map(TenantId::as_uuid),
            job_type,
            format!("{job_type}:{request}:{}", Uuid::new_v4()),
            json!({ "request": request.to_string() }),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn claim_job(
        &mut self,
        job_type: &'static str,
        worker: &str,
    ) -> Result<Option<PrivacyJob>, AppError> {
        // La política del worker ya limita las filas a su local (o a las sin local).
        let row = sqlx::query!(
            r#"UPDATE outbox_jobs
                  SET status = 'processing', locked_at = now(), locked_by = $2,
                      attempts = attempts + 1, updated_at = now()
                WHERE id = (
                      SELECT id FROM outbox_jobs
                       WHERE job_type = $1
                         AND tenant_id IS NOT DISTINCT FROM
                             NULLIF(current_setting('app.tenant_id', true), '')::uuid
                         AND ((status = 'pending' AND run_at <= now())
                              OR (status = 'processing'
                                  AND locked_at < now() - interval '5 minutes'))
                       ORDER BY run_at, id LIMIT 1
                         FOR UPDATE SKIP LOCKED)
            RETURNING id, (payload ->> 'request')::uuid AS "request!""#,
            job_type,
            worker,
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(row.map(|r| PrivacyJob {
            id: r.id,
            request: r.request,
        }))
    }

    async fn finish_job(&mut self, job: Uuid, worker: &str) -> Result<(), AppError> {
        sqlx::query!(
            "UPDATE outbox_jobs SET status = 'done', locked_at = NULL, locked_by = NULL,
                    last_error = NULL, updated_at = now()
              WHERE id = $1 AND locked_by = $2",
            job,
            worker,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn fail_job(&mut self, job: Uuid, worker: &str, error: &str) -> Result<(), AppError> {
        sqlx::query!(
            "UPDATE outbox_jobs
                SET status = CASE WHEN attempts >= max_attempts THEN 'dead_letter'
                                  ELSE 'pending' END,
                    run_at = now() + make_interval(mins => LEAST(attempts * attempts, 360)),
                    locked_at = NULL, locked_by = NULL, last_error = $2, updated_at = now()
              WHERE id = $1 AND locked_by = $3",
            job,
            error,
            worker,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn enqueue_deletion(
        &mut self,
        tenant: Option<TenantId>,
        key: &str,
    ) -> Result<(), AppError> {
        // Más intentos que un trabajo común: un archivo suprimido no puede quedarse.
        sqlx::query!(
            "INSERT INTO outbox_jobs (id, tenant_id, job_type, dedupe_key, payload, status,
                 run_at, max_attempts) VALUES ($1, $2, $3, $4, $5, 'pending', now(), 100)",
            Uuid::new_v4(),
            tenant.map(TenantId::as_uuid),
            JOB_PRIVACY_DELETE_FILE,
            format!("{JOB_PRIVACY_DELETE_FILE}:{}", Uuid::new_v4()),
            json!({ "key": key }),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn claim_deletion(&mut self, worker: &str) -> Result<Option<(Uuid, String)>, AppError> {
        let row = sqlx::query!(
            r#"UPDATE outbox_jobs
                  SET status = 'processing', locked_at = now(), locked_by = $2,
                      attempts = attempts + 1, updated_at = now()
                WHERE id = (
                      SELECT id FROM outbox_jobs
                       WHERE job_type = $1
                         AND tenant_id IS NOT DISTINCT FROM
                             NULLIF(current_setting('app.tenant_id', true), '')::uuid
                         AND ((status = 'pending' AND run_at <= now())
                              OR (status = 'processing'
                                  AND locked_at < now() - interval '5 minutes'))
                       ORDER BY run_at, id LIMIT 1
                         FOR UPDATE SKIP LOCKED)
            RETURNING id, payload ->> 'key' AS "key!""#,
            JOB_PRIVACY_DELETE_FILE,
            worker,
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(row.map(|r| (r.id, r.key)))
    }

    async fn stale_guest_contacts(
        &mut self,
        ended_before: Timestamp,
    ) -> Result<Vec<BookingId>, AppError> {
        let tenant = self.tenant()?;
        let ids = sqlx::query_scalar!(
            "SELECT b.id FROM bookings b
              WHERE b.tenant_id = $1 AND b.customer_id IS NULL AND b.requested_end_at < $2
                AND (b.guest_name_enc IS NOT NULL OR b.guest_email_bidx IS NOT NULL
                     OR b.guest_phone_bidx IS NOT NULL OR b.customer_notes_enc IS NOT NULL)
              ORDER BY b.requested_end_at LIMIT 500",
            tenant,
            ended_before.to_sqlx() as _,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(ids.into_iter().map(BookingId::from_uuid).collect())
    }

    async fn purge_technical(&mut self) -> Result<u64, AppError> {
        let count = sqlx::query_scalar!(r#"SELECT app.purge_technical() AS "count!""#)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(app_error)?;
        u64::try_from(count).map_err(|_| corrupt("integer"))
    }

    async fn postpone_job(
        &mut self,
        job: Uuid,
        worker: &str,
        delay_secs: u32,
    ) -> Result<(), AppError> {
        sqlx::query!(
            "UPDATE outbox_jobs
                SET status = 'pending', attempts = 0, locked_at = NULL, locked_by = NULL,
                    run_at = now() + make_interval(secs => $2), updated_at = now()
              WHERE id = $1 AND locked_by = $3",
            job,
            f64::from(delay_secs),
            worker,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    // ── Titular en un local ─────────────────────────────────────────────────

    async fn subject_bookings(
        &mut self,
        subject: Subject,
        for_update: bool,
    ) -> Result<Vec<SubjectBooking>, AppError> {
        let tenant = self.tenant()?;
        let (customer, booking) = split(subject);
        if for_update {
            sqlx::query_scalar!(
                "SELECT id FROM bookings
                  WHERE tenant_id = $1 AND (customer_id = $2 OR id = $3)
                  ORDER BY id FOR UPDATE",
                tenant,
                customer,
                booking,
            )
            .fetch_all(&mut *self.tx)
            .await
            .map_err(app_error)?;
        }
        sqlx::query!(
            r#"SELECT b.id, b.status, s.name AS service_name,
                      b.requested_start_at AS "starts_at: jiff_sqlx::Timestamp",
                      b.requested_end_at AS "ends_at: jiff_sqlx::Timestamp",
                      b.total_price_clp, b.guest_name_enc, b.guest_email_enc,
                      b.guest_phone_e164_enc, b.customer_notes_enc, k.id AS key_id,
                      k.scope_type, k.scope_id, k.kek_version, k.algorithm, k.wrapped_dek
                 FROM bookings b
                 JOIN services s ON s.tenant_id = b.tenant_id AND s.id = b.service_id
                 JOIN encryption_keys k ON k.id = b.subject_key_id
                WHERE b.tenant_id = $1 AND (b.customer_id = $2 OR b.id = $3)
                ORDER BY b.requested_start_at, b.id"#,
            tenant,
            customer,
            booking,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(SubjectBooking {
                id: BookingId::from_uuid(r.id),
                status: parse(&r.status)?,
                service_name: r.service_name,
                start_at: r.starts_at.to_jiff(),
                end_at: r.ends_at.to_jiff(),
                total_price_clp: r.total_price_clp,
                key: wrapped(
                    r.key_id,
                    Some(r.scope_type.as_str()),
                    r.scope_id,
                    r.kek_version,
                    r.algorithm,
                    r.wrapped_dek,
                )?,
                guest_name_enc: r.guest_name_enc,
                guest_email_enc: r.guest_email_enc,
                guest_phone_enc: r.guest_phone_e164_enc,
                customer_notes_enc: r.customer_notes_enc,
            })
        })
        .collect()
    }

    async fn subject_notes(&mut self, booking: BookingId) -> Result<Vec<SealedNote>, AppError> {
        application::booking_ports::BookingTx::sensitive_notes(self, booking).await
    }

    async fn subject_attachments(
        &mut self,
        subject: Subject,
    ) -> Result<Vec<AttachmentRecord>, AppError> {
        let ids = self.subject_ids(subject).await?;
        sqlx::query_as!(
            AttachmentRow,
            r#"SELECT id, storage_key, mime_type, size_bytes, width_px, height_px, status,
                      floor(extract(epoch FROM now() - created_at))::bigint AS "age_secs!"
                 FROM booking_attachments WHERE booking_id = ANY($1) ORDER BY created_at, id"#,
            &ids,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(AttachmentRow::record)
        .collect()
    }

    async fn subject_payments(
        &mut self,
        subject: Subject,
    ) -> Result<Vec<SubjectPayment>, AppError> {
        let ids = self.subject_ids(subject).await?;
        let rows = sqlx::query!(
            r#"SELECT booking_id, status, payment_type, amount_clp,
                      paid_at AS "paid_at: jiff_sqlx::Timestamp"
                 FROM payments WHERE booking_id = ANY($1) ORDER BY created_at, id"#,
            &ids,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(rows
            .into_iter()
            .map(|r| SubjectPayment {
                booking_id: BookingId::from_uuid(r.booking_id),
                status: r.status,
                payment_type: r.payment_type,
                amount_clp: r.amount_clp,
                paid_at: r.paid_at.map(jiff_sqlx::Timestamp::to_jiff),
            })
            .collect())
    }

    async fn subject_consents(
        &mut self,
        subject: Subject,
    ) -> Result<Vec<SubjectConsent>, AppError> {
        let ids = self.subject_ids(subject).await?;
        let rows = sqlx::query!(
            r#"SELECT booking_id, consent_type, document_version,
                      declared_at AS "declared_at: jiff_sqlx::Timestamp"
                 FROM booking_consents WHERE booking_id = ANY($1) ORDER BY declared_at, id"#,
            &ids,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(rows
            .into_iter()
            .map(|r| SubjectConsent {
                booking_id: BookingId::from_uuid(r.booking_id),
                consent_type: r.consent_type,
                document_version: r.document_version,
                declared_at: r.declared_at.to_jiff(),
            })
            .collect())
    }

    async fn subject_identity(
        &mut self,
        customer: CustomerId,
    ) -> Result<Option<(AccountId, WrappedKey)>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            "SELECT c.account_id, k.id AS key_id, k.scope_type, k.scope_id, k.kek_version,
                    k.algorithm, k.wrapped_dek
               FROM tenant_customers tc
               JOIN customers c ON c.id = tc.customer_id
               JOIN encryption_keys k ON k.id = tc.key_id
              WHERE tc.tenant_id = $1 AND tc.customer_id = $2",
            tenant,
            customer.as_uuid(),
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .map(|r| {
            Ok((
                AccountId::from_uuid(r.account_id),
                wrapped(
                    r.key_id,
                    Some(r.scope_type.as_str()),
                    r.scope_id,
                    r.kek_version,
                    r.algorithm,
                    r.wrapped_dek,
                )?,
            ))
        })
        .transpose()
    }

    async fn has_obligations(&mut self, subject: Subject) -> Result<bool, AppError> {
        let ids = self.subject_ids(subject).await?;
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM bookings b
                    WHERE b.id = ANY($1) AND (
                        b.status IN ('pending_approval','pending_payment','confirmed',
                                     'checked_in')
                        -- Cancelada por el local: el cliente aún elige entre hora o reembolso.
                        OR (b.status = 'cancelled_by_tenant'
                            AND EXISTS (SELECT 1 FROM payments p
                                         WHERE p.booking_id = b.id AND p.status = 'paid')
                            AND NOT EXISTS (SELECT 1 FROM refund_records r
                                             WHERE r.booking_id = b.id))
                        OR EXISTS (SELECT 1 FROM refund_records r
                                    WHERE r.booking_id = b.id AND r.status <> 'processed'))
               ) AS "pending!""#,
            &ids,
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(app_error)
    }

    async fn has_legal_records(&mut self, subject: Subject) -> Result<bool, AppError> {
        let ids = self.subject_ids(subject).await?;
        sqlx::query_scalar!(
            r#"SELECT (EXISTS (SELECT 1 FROM payments WHERE booking_id = ANY($1))
                    OR EXISTS (SELECT 1 FROM booking_consents WHERE booking_id = ANY($1)))
                      AS "retained!""#,
            &ids,
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(app_error)
    }

    async fn subject_exports(&mut self, subject: Subject) -> Result<Vec<(Uuid, String)>, AppError> {
        let ids = self.subject_ids(subject).await?;
        let (customer, _) = split(subject);
        let rows = sqlx::query!(
            r#"SELECT d.id, d.export_storage_key AS "key!"
                 FROM data_subject_requests d
                WHERE d.export_storage_key IS NOT NULL
                  AND (d.subject_booking_id = ANY($1)
                       OR d.account_id = (SELECT account_id FROM bookings b
                                            JOIN customers c ON c.id = b.customer_id
                                           WHERE b.customer_id = $2 LIMIT 1))"#,
            &ids,
            customer,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(rows.into_iter().map(|r| (r.id, r.key)).collect())
    }

    async fn erase_subject(
        &mut self,
        subject: Subject,
        revoke_links: bool,
    ) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        let ids = self.subject_ids(subject).await?;
        let (customer, _) = split(subject);

        // Las claves y los teléfonos se anotan antes de borrar lo que apunta a ellos.
        let keys = sqlx::query_scalar!(
            r#"SELECT subject_key_id AS "id!" FROM bookings WHERE id = ANY($1)
               UNION
               SELECT key_id FROM tenant_customers WHERE tenant_id = $2 AND customer_id = $3"#,
            &ids,
            tenant,
            customer,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?;
        sqlx::query!(
            "DELETE FROM whatsapp_sessions WHERE tenant_id = $1 AND phone_bidx IN (
                 SELECT guest_phone_bidx FROM bookings
                  WHERE id = ANY($2) AND guest_phone_bidx IS NOT NULL
                 UNION
                 SELECT a.phone_bidx FROM customers c JOIN accounts a ON a.id = c.account_id
                  WHERE c.id = $3 AND a.phone_bidx IS NOT NULL)",
            tenant,
            &ids,
            customer,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;

        sqlx::query!(
            "UPDATE bookings
                SET guest_name_enc = NULL, guest_email_enc = NULL, guest_email_bidx = NULL,
                    guest_phone_e164_enc = NULL, guest_phone_bidx = NULL,
                    customer_notes_enc = NULL, manage_token_enc = NULL,
                    manage_token_hash = CASE WHEN $2 THEN digest(gen_random_bytes(32), 'sha256')
                                             ELSE manage_token_hash END,
                    updated_at = CASE WHEN $2 THEN now() ELSE updated_at END
              WHERE id = ANY($1)",
            &ids,
            revoke_links,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        sqlx::query!(
            "UPDATE booking_sensitive_notes
                SET content_enc = NULL, shredded_at = COALESCE(shredded_at, now()),
                    updated_at = now()
              WHERE booking_id = ANY($1)",
            &ids,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        sqlx::query!(
            "UPDATE booking_attachments
                SET status = 'deleted', deleted_at = COALESCE(deleted_at, now())
              WHERE booking_id = ANY($1) AND status <> 'deleted'",
            &ids,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        // Texto libre escrito por o sobre el titular.
        sqlx::query!(
            "UPDATE reschedule_requests SET reason = '', resolution_notes = NULL
              WHERE booking_id = ANY($1) AND (reason <> '' OR resolution_notes IS NOT NULL)",
            &ids,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        sqlx::query!(
            "UPDATE refund_records SET notes = '' WHERE booking_id = ANY($1) AND notes <> ''",
            &ids,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        sqlx::query!(
            "UPDATE data_subject_requests
                SET requester_email_enc = NULL, resolution_summary = ''
              WHERE subject_booking_id = ANY($1)
                 OR account_id = (SELECT account_id FROM customers WHERE id = $2)",
            &ids,
            customer,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        sqlx::query!(
            "UPDATE tenant_customers SET internal_notes_enc = NULL, updated_at = now()
              WHERE tenant_id = $1 AND customer_id = $2",
            tenant,
            customer,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        // Un invitado solo destruye claves de reserva; la de la cuenta global no se toca aquí.
        let scopes: Vec<String> = match subject {
            Subject::Customer(_) => vec![
                KeyScope::TenantSubject.as_str().to_owned(),
                KeyScope::GuestBooking.as_str().to_owned(),
            ],
            Subject::Booking(_) => vec![KeyScope::GuestBooking.as_str().to_owned()],
        };
        sqlx::query!(
            "UPDATE encryption_keys SET wrapped_dek = NULL, shredded_at = now()
              WHERE id = ANY($1) AND scope_type = ANY($2) AND shredded_at IS NULL",
            &keys,
            &scopes,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    // ── Cuenta global ───────────────────────────────────────────────────────

    async fn sealed_account(
        &mut self,
        account: AccountId,
    ) -> Result<Option<SealedAccount>, AppError> {
        sqlx::query!(
            r#"SELECT a.email_enc, a.phone_e164_enc, a.phone_bidx,
                      c.full_name_enc AS "full_name_enc?",
                      k.id AS key_id, k.scope_type, k.scope_id, k.kek_version, k.algorithm,
                      k.wrapped_dek
                 FROM accounts a
                 JOIN encryption_keys k ON k.id = a.key_id
                 LEFT JOIN customers c ON c.account_id = a.id
                WHERE a.id = $1"#,
            account.as_uuid(),
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .map(|r| {
            Ok(SealedAccount {
                key: wrapped(
                    r.key_id,
                    Some(r.scope_type.as_str()),
                    r.scope_id,
                    r.kek_version,
                    r.algorithm,
                    r.wrapped_dek,
                )?,
                email_enc: r.email_enc,
                phone_enc: r.phone_e164_enc,
                phone_bidx: r.phone_bidx,
                full_name_enc: r.full_name_enc,
            })
        })
        .transpose()
    }

    async fn customer_tenants(&mut self) -> Result<Vec<TenantId>, AppError> {
        let ids = sqlx::query_scalar!(
            "SELECT DISTINCT tenant_id FROM bookings
              WHERE customer_id = NULLIF(current_setting('app.customer_id', true), '')::uuid
              ORDER BY tenant_id",
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(ids.into_iter().map(TenantId::from_uuid).collect())
    }

    async fn holds_roles(&mut self, account: AccountId) -> Result<bool, AppError> {
        sqlx::query_scalar!(
            r#"SELECT (EXISTS (SELECT 1 FROM tenant_members
                                WHERE account_id = $1 AND status = 'active')
                    OR EXISTS (SELECT 1 FROM platform_admins
                                WHERE account_id = $1 AND status = 'active')) AS "held!""#,
            account.as_uuid(),
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(app_error)
    }

    async fn close_account(&mut self, account: AccountId) -> Result<(), AppError> {
        sqlx::query!(
            "UPDATE accounts SET status = 'deleted', auth_version = auth_version + 1,
                    updated_at = now() WHERE id = $1 AND status <> 'deleted'",
            account.as_uuid(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        sqlx::query!(
            "UPDATE auth_sessions SET revoked_at = now()
              WHERE account_id = $1 AND revoked_at IS NULL",
            account.as_uuid(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn erase_account(&mut self, account: AccountId) -> Result<(), AppError> {
        let id = account.as_uuid();
        let key = sqlx::query_scalar!("SELECT key_id FROM accounts WHERE id = $1", id)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(app_error)?;
        for statement in [
            "DELETE FROM password_credentials WHERE account_id = $1",
            "DELETE FROM passkey_credentials WHERE account_id = $1",
            "DELETE FROM mfa_factors WHERE account_id = $1",
            "DELETE FROM account_tokens WHERE account_id = $1",
            "UPDATE auth_sessions SET device_label = NULL, ip_prefix = NULL,
                    user_agent_hash = NULL, revoked_at = COALESCE(revoked_at, now())
              WHERE account_id = $1",
            "UPDATE accounts SET status = 'deleted', email_enc = NULL, email_bidx = NULL,
                    phone_e164_enc = NULL, phone_bidx = NULL, email_verified_at = NULL,
                    phone_verified_at = NULL, updated_at = now() WHERE id = $1",
            "UPDATE customers SET full_name_enc = NULL, email_enc = NULL,
                    phone_e164_enc = NULL, updated_at = now() WHERE account_id = $1",
        ] {
            sqlx::query(statement)
                .bind(id)
                .execute(&mut *self.tx)
                .await
                .map_err(app_error)?;
        }
        sqlx::query!(
            "UPDATE encryption_keys SET wrapped_dek = NULL, shredded_at = now()
              WHERE id = $1 AND scope_type = 'platform_account' AND shredded_at IS NULL",
            key,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn erase_central_sessions(&mut self, phone_bidx: &[u8]) -> Result<(), AppError> {
        sqlx::query!(
            "DELETE FROM whatsapp_sessions WHERE tenant_id IS NULL AND phone_bidx = $1",
            phone_bidx,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    // ── Retención ───────────────────────────────────────────────────────────

    async fn retention_policies(&mut self) -> Result<Vec<RetentionPolicy>, AppError> {
        sqlx::query!(
            r#"SELECT (tenant_id IS NOT NULL) AS "own!", data_category, retention_days,
                      max_allowed_days
                 FROM retention_policies
                WHERE tenant_id IS NULL
                   OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid"#,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(RetentionPolicy {
                own: r.own,
                category: parse(&r.data_category)?,
                retention_days: unsigned(r.retention_days)?,
                max_allowed_days: unsigned(r.max_allowed_days)?,
            })
        })
        .collect()
    }

    async fn set_retention_policy(
        &mut self,
        category: DataCategory,
        days: u32,
    ) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        let days = i32::try_from(days).map_err(|_| AppError::InvalidInput("retention_days"))?;
        // El máximo lo fija el disparador a partir de la política global.
        sqlx::query!(
            "INSERT INTO retention_policies (id, tenant_id, data_category, retention_days,
                 max_allowed_days) VALUES ($1, $2, $3, $4, $4)
             ON CONFLICT (tenant_id, data_category)
             DO UPDATE SET retention_days = EXCLUDED.retention_days",
            Uuid::new_v4(),
            tenant,
            category.as_str(),
            days,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn attachments_due(
        &mut self,
        ended_before: Option<Timestamp>,
    ) -> Result<Vec<(Uuid, String)>, AppError> {
        let tenant = self.tenant()?;
        let rows = sqlx::query!(
            "SELECT a.id, a.storage_key
               FROM booking_attachments a
               JOIN bookings b ON b.tenant_id = a.tenant_id AND b.id = a.booking_id
              WHERE a.tenant_id = $1 AND a.status <> 'deleted'
                AND (b.requested_end_at < $2
                     OR a.status = 'rejected'
                     OR (a.status IN ('pending_upload','processing')
                         AND a.created_at < now() - interval '1 hour'))
              FOR UPDATE OF a SKIP LOCKED",
            tenant,
            ended_before.map(ToSqlx::to_sqlx) as _,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(rows.into_iter().map(|r| (r.id, r.storage_key)).collect())
    }

    async fn recent_uploads(&mut self) -> Result<Vec<Uuid>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query_scalar!(
            "SELECT id FROM booking_attachments
              WHERE tenant_id = $1 AND status = 'ready'
                AND created_at BETWEEN now() - interval '3 days' AND now() - interval '1 hour'",
            tenant,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)
    }

    async fn mark_attachments_deleted(&mut self, ids: &[Uuid]) -> Result<(), AppError> {
        sqlx::query!(
            "UPDATE booking_attachments SET status = 'deleted', deleted_at = now()
              WHERE id = ANY($1)",
            ids,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn shred_notes(&mut self, ended_before: Timestamp) -> Result<u64, AppError> {
        let tenant = self.tenant()?;
        let done = sqlx::query!(
            "UPDATE booking_sensitive_notes n
                SET content_enc = NULL, shredded_at = now(), updated_at = now()
               FROM bookings b
              WHERE n.tenant_id = $1 AND b.tenant_id = n.tenant_id AND b.id = n.booking_id
                AND n.shredded_at IS NULL AND b.requested_end_at < $2",
            tenant,
            ended_before.to_sqlx() as _,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(done.rows_affected())
    }

    async fn expired_drafts(
        &mut self,
        updated_before: Timestamp,
    ) -> Result<Vec<BookingId>, AppError> {
        let tenant = self.tenant()?;
        let ids = sqlx::query_scalar!(
            "SELECT b.id FROM bookings b
               JOIN encryption_keys k ON k.id = b.subject_key_id
              WHERE b.tenant_id = $1 AND b.status IN ('expired','rejected')
                AND b.updated_at < $2
                AND NOT EXISTS (SELECT 1 FROM payments p WHERE p.booking_id = b.id
                                   AND p.status NOT IN ('initiated','failed'))
                -- Solo mientras quede algo que borrar.
                AND (b.guest_email_bidx IS NOT NULL OR b.guest_phone_bidx IS NOT NULL
                     OR b.guest_name_enc IS NOT NULL OR b.customer_notes_enc IS NOT NULL
                     OR EXISTS (SELECT 1 FROM booking_attachments a
                                 WHERE a.booking_id = b.id AND a.status <> 'deleted')
                     OR EXISTS (SELECT 1 FROM booking_sensitive_notes n
                                 WHERE n.booking_id = b.id AND n.shredded_at IS NULL))
              ORDER BY b.id LIMIT 500",
            tenant,
            updated_before.to_sqlx() as _,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(ids.into_iter().map(BookingId::from_uuid).collect())
    }

    async fn delete_whatsapp_sessions(
        &mut self,
        updated_before: Timestamp,
    ) -> Result<u64, AppError> {
        // La política del worker limita las filas a su local (o a las del número central).
        let done = sqlx::query!(
            "DELETE FROM whatsapp_sessions WHERE updated_at < $1",
            updated_before.to_sqlx() as _,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(done.rows_affected())
    }

    async fn expired_exports(
        &mut self,
        completed_before: Timestamp,
    ) -> Result<Vec<(Uuid, String)>, AppError> {
        let rows = sqlx::query!(
            r#"SELECT id, export_storage_key AS "key!" FROM data_subject_requests
                WHERE export_storage_key IS NOT NULL
                  -- Una exportación que nunca terminó también deja su archivo.
                  AND COALESCE(completed_at, received_at) < $1
                  AND status <> 'in_progress'
                  AND tenant_id IS NOT DISTINCT FROM
                      NULLIF(current_setting('app.tenant_id', true), '')::uuid"#,
            completed_before.to_sqlx() as _,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(rows.into_iter().map(|r| (r.id, r.key)).collect())
    }

    async fn clear_export(&mut self, request: Uuid) -> Result<(), AppError> {
        sqlx::query!(
            "UPDATE data_subject_requests SET export_storage_key = NULL WHERE id = $1",
            request,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    // ── Cartera y cumplimiento ──────────────────────────────────────────────

    async fn crm_customers(
        &mut self,
        page: Option<CustomerPage>,
    ) -> Result<Vec<SealedCustomer>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            r#"SELECT tc.customer_id, tc.no_show_count, tc.completed_count, tc.is_blocked,
                      c.account_id, c.full_name_enc, a.email_enc, a.phone_e164_enc,
                      k.id AS key_id, k.scope_type, k.scope_id, k.kek_version, k.algorithm,
                      k.wrapped_dek
                 FROM tenant_customers tc
                 JOIN encryption_keys own ON own.id = tc.key_id AND own.shredded_at IS NULL
                 JOIN customers c ON c.id = tc.customer_id
                 JOIN accounts a ON a.id = c.account_id AND a.status <> 'deleted'
                 JOIN encryption_keys k ON k.id = a.key_id
                WHERE tc.tenant_id = $1
                  AND ($2::uuid IS NULL OR (tc.created_at, tc.customer_id) >
                       (SELECT p.created_at, p.customer_id FROM tenant_customers p
                         WHERE p.tenant_id = $1 AND p.customer_id = $2))
                ORDER BY tc.created_at, tc.customer_id LIMIT $3"#,
            tenant,
            page.and_then(|p| p.after),
            page.map(|_| 500_i64),
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(SealedCustomer {
                customer_id: CustomerId::from_uuid(r.customer_id),
                account_id: AccountId::from_uuid(r.account_id),
                account: SealedAccount {
                    key: wrapped(
                        r.key_id,
                        Some(r.scope_type.as_str()),
                        r.scope_id,
                        r.kek_version,
                        r.algorithm,
                        r.wrapped_dek,
                    )?,
                    email_enc: r.email_enc,
                    phone_enc: r.phone_e164_enc,
                    phone_bidx: None,
                    full_name_enc: r.full_name_enc,
                },
                no_show_count: r.no_show_count,
                completed_count: r.completed_count,
                is_blocked: r.is_blocked,
            })
        })
        .collect()
    }

    async fn incidents(&mut self) -> Result<Vec<Incident>, AppError> {
        sqlx::query!(
            r#"SELECT id, severity, summary, affected_tenant_ids, affected_data_categories,
                      detected_at AS "detected_at: jiff_sqlx::Timestamp",
                      contained_at AS "contained_at: jiff_sqlx::Timestamp",
                      authority_notified_at AS "authority_notified_at: jiff_sqlx::Timestamp",
                      subjects_notified_at AS "subjects_notified_at: jiff_sqlx::Timestamp",
                      status
                 FROM security_incidents ORDER BY detected_at DESC, id"#,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(Incident {
                id: r.id,
                severity: parse(&r.severity)?,
                summary: r.summary,
                affected_tenant_ids: r.affected_tenant_ids,
                affected_data_categories: r.affected_data_categories,
                detected_at: r.detected_at.to_jiff(),
                contained_at: r.contained_at.map(jiff_sqlx::Timestamp::to_jiff),
                authority_notified_at: r.authority_notified_at.map(jiff_sqlx::Timestamp::to_jiff),
                subjects_notified_at: r.subjects_notified_at.map(jiff_sqlx::Timestamp::to_jiff),
                status: parse(&r.status)?,
            })
        })
        .collect()
    }

    async fn insert_incident(&mut self, i: &Incident) -> Result<(), AppError> {
        sqlx::query!(
            "INSERT INTO security_incidents (id, severity, summary, affected_tenant_ids,
                 affected_data_categories, detected_at, contained_at, authority_notified_at,
                 subjects_notified_at, status)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            i.id,
            i.severity.as_str(),
            i.summary,
            &i.affected_tenant_ids,
            &i.affected_data_categories,
            i.detected_at.to_sqlx() as _,
            i.contained_at.map(ToSqlx::to_sqlx) as _,
            i.authority_notified_at.map(ToSqlx::to_sqlx) as _,
            i.subjects_notified_at.map(ToSqlx::to_sqlx) as _,
            i.status.as_str(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn processors(&mut self) -> Result<Vec<DataProcessor>, AppError> {
        sqlx::query!(
            r#"SELECT id, name, purpose, data_categories, hosting_country, transfer_mechanism,
                      dpa_signed_at AS "dpa_signed_at: jiff_sqlx::Date", is_active
                 FROM data_processors ORDER BY name"#,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(DataProcessor {
                id: r.id,
                name: r.name,
                purpose: r.purpose,
                data_categories: r.data_categories,
                hosting_country: r.hosting_country,
                transfer_mechanism: r.transfer_mechanism,
                dpa_signed_at: r.dpa_signed_at.map(jiff_sqlx::Date::to_jiff),
                is_active: r.is_active,
            })
        })
        .collect()
    }

    async fn insert_processor(&mut self, p: &DataProcessor) -> Result<(), AppError> {
        sqlx::query!(
            "INSERT INTO data_processors (id, name, purpose, data_categories, hosting_country,
                 transfer_mechanism, dpa_signed_at, is_active)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            p.id,
            p.name,
            p.purpose,
            &p.data_categories,
            p.hosting_country,
            p.transfer_mechanism,
            p.dpa_signed_at.map(ToSqlx::to_sqlx) as _,
            p.is_active,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }
}
