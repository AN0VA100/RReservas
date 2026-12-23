//! [`PaymentTx`] sobre la transacción de reservas.

use application::{
    AppError, booking_ports::*, onboarding::StoredIntegration, outbox::NewJob, payment_ports::*,
    payments::JOB_PAYMENT_RECONCILE, ports::WrappedKey,
};
use domain::{
    BookingId, CustomerId, EncryptionKeyId, MemberId, PaymentId, RefundId, RescheduleRequestId,
    ResourceId, ServiceId, TenantId,
    payment::{AttemptStatus, PaymentStatus, RefundStatus},
};
use jiff::Timestamp;
use serde_json::json;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    app_error,
    booking_store::{
        PgBookingStore, PgBookingTx, booking_record, parse, reschedule_record, scope_of_key,
        time_range,
    },
    outbox_store::insert_once,
};

macro_rules! payment_record {
    ($r:expr) => {
        Ok::<_, AppError>(PaymentRecord {
            id: PaymentId::from_uuid($r.id),
            booking_id: BookingId::from_uuid($r.booking_id),
            provider: $r.provider,
            payment_type: parse(&$r.payment_type)?,
            amount_clp: $r.amount_clp,
            status: parse(&$r.status)?,
            external_payment_id: $r.external_payment_id,
            paid_at: $r.paid_at.map(jiff_sqlx::Timestamp::to_jiff),
            forfeited_at: $r.forfeited_at.map(jiff_sqlx::Timestamp::to_jiff),
            created_at: $r.created_at.to_jiff(),
        })
    };
}

macro_rules! refund_view {
    ($r:expr) => {
        Ok::<_, AppError>(RefundView {
            id: RefundId::from_uuid($r.id),
            payment_id: PaymentId::from_uuid($r.payment_id),
            booking_id: BookingId::from_uuid($r.booking_id),
            amount_clp: $r.amount_clp,
            reason: parse(&$r.reason)?,
            status: parse(&$r.status)?,
            provider_refund_id: $r.provider_refund_id,
            notes: $r.notes,
            created_at: $r.created_at.to_jiff(),
        })
    };
}

macro_rules! attempt_record {
    ($r:expr) => {
        Ok::<_, AppError>(AttemptRecord {
            id: $r.id,
            payment_id: PaymentId::from_uuid($r.payment_id),
            booking_id: BookingId::from_uuid($r.booking_id),
            provider_token: $r.provider_token,
            amount_clp: $r.amount_clp,
            status: parse(&$r.status)?,
            created_at: $r.created_at.to_jiff(),
            updated_at: $r.updated_at.to_jiff(),
        })
    };
}

/// Una escritura que RLS filtra no falla: afecta cero filas. Aquí eso es denegación.
fn exactly_one(rows: u64) -> Result<(), AppError> {
    if rows == 1 {
        Ok(())
    } else {
        Err(domain::rbac::AccessError::Forbidden.into())
    }
}

impl PaymentStore for PgBookingStore {
    async fn booking_by_token(
        &self,
        token_hash: [u8; 32],
    ) -> Result<Option<(TenantId, BookingId)>, AppError> {
        let mut tx = self.pool.begin().await.map_err(app_error)?;
        let hex: String = token_hash.iter().map(|b| format!("{b:02x}")).collect();
        sqlx::query!(
            "SELECT set_config('app.scope', 'guest_lookup', true) AS scope,
                    set_config('app.manage_token_hash', $1, true) AS hash",
            hex,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(app_error)?;
        let row = sqlx::query!(
            r#"SELECT tenant_id AS "tenant_id!", booking_id AS "booking_id!",
                      token_hash AS "token_hash!" FROM app.booking_by_manage_token()"#
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?;
        Ok(row
            .filter(|r| bool::from(r.token_hash.ct_eq(&token_hash)))
            .map(|r| {
                (
                    TenantId::from_uuid(r.tenant_id),
                    BookingId::from_uuid(r.booking_id),
                )
            }))
    }
}

impl PaymentTx for PgBookingTx {
    async fn save_attempt(&mut self, attempt: &NewAttempt<'_>) -> Result<Uuid, AppError> {
        sqlx::query_scalar!(
            "INSERT INTO payment_attempts (id, tenant_id, payment_id, provider, provider_token,
                 amount_clp, status) VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (tenant_id, provider, provider_token)
             DO UPDATE SET status = EXCLUDED.status, updated_at = now()
             RETURNING id",
            attempt.id,
            self.tenant()?,
            attempt.payment_id.as_uuid(),
            attempt.provider,
            attempt.provider_token,
            attempt.amount_clp,
            attempt.status.as_str(),
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(app_error)
    }

    async fn attempt(&mut self, id: Uuid) -> Result<Option<AttemptRecord>, AppError> {
        sqlx::query!(
            r#"SELECT a.id, a.payment_id, p.booking_id, a.provider_token, a.amount_clp, a.status,
                      a.created_at AS "created_at: jiff_sqlx::Timestamp",
                      a.updated_at AS "updated_at: jiff_sqlx::Timestamp"
                 FROM payment_attempts a
                 JOIN payments p ON p.tenant_id = a.tenant_id AND p.id = a.payment_id
                WHERE a.tenant_id = $1 AND a.id = $2"#,
            self.tenant()?,
            id,
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .map(|r| attempt_record!(r))
        .transpose()
    }

    async fn attempt_by_token(
        &mut self,
        provider: &'static str,
        token: &str,
    ) -> Result<Option<AttemptRecord>, AppError> {
        sqlx::query!(
            r#"SELECT a.id, a.payment_id, p.booking_id, a.provider_token, a.amount_clp, a.status,
                      a.created_at AS "created_at: jiff_sqlx::Timestamp",
                      a.updated_at AS "updated_at: jiff_sqlx::Timestamp"
                 FROM payment_attempts a
                 JOIN payments p ON p.tenant_id = a.tenant_id AND p.id = a.payment_id
                WHERE a.tenant_id = $1 AND a.provider = $2 AND a.provider_token = $3"#,
            self.tenant()?,
            provider,
            token,
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .map(|r| attempt_record!(r))
        .transpose()
    }

    async fn committing_attempt(
        &mut self,
        payment: PaymentId,
    ) -> Result<Option<AttemptRecord>, AppError> {
        sqlx::query!(
            r#"SELECT a.id, a.payment_id, p.booking_id, a.provider_token, a.amount_clp, a.status,
                      a.created_at AS "created_at: jiff_sqlx::Timestamp",
                      a.updated_at AS "updated_at: jiff_sqlx::Timestamp"
                 FROM payment_attempts a
                 JOIN payments p ON p.tenant_id = a.tenant_id AND p.id = a.payment_id
                WHERE a.tenant_id = $1 AND a.payment_id = $2 AND a.status = 'committing'"#,
            self.tenant()?,
            payment.as_uuid(),
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .map(|r| attempt_record!(r))
        .transpose()
    }

    async fn set_attempt_status(
        &mut self,
        id: Uuid,
        status: AttemptStatus,
    ) -> Result<(), AppError> {
        let done = sqlx::query!(
            "UPDATE payment_attempts SET status = $3, updated_at = now()
              WHERE tenant_id = $1 AND id = $2",
            self.tenant()?,
            id,
            status.as_str(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        exactly_one(done.rows_affected())
    }

    async fn schedule_reconcile(
        &mut self,
        attempt: Uuid,
        round: u32,
        at: Timestamp,
    ) -> Result<(), AppError> {
        let tenant = TenantId::from_uuid(self.tenant()?);
        let job = NewJob {
            job_type: JOB_PAYMENT_RECONCILE,
            dedupe_key: format!("{JOB_PAYMENT_RECONCILE}:{attempt}:{round}"),
            payload: json!({ "id": attempt, "round": round }),
            run_at: Some(at),
        };
        insert_once(&mut self.tx, tenant, &job).await?;
        Ok(())
    }

    async fn payment(
        &mut self,
        id: PaymentId,
        for_update: bool,
    ) -> Result<Option<PaymentRecord>, AppError> {
        if for_update {
            sqlx::query!(
                "SELECT id FROM payments WHERE id = $1 FOR UPDATE",
                id.as_uuid()
            )
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(app_error)?;
        }
        let tenant = self.tenant()?;
        sqlx::query!(
            r#"SELECT id, booking_id, provider, payment_type, amount_clp, status,
                      external_payment_id, paid_at AS "paid_at: jiff_sqlx::Timestamp",
                      forfeited_at AS "forfeited_at: jiff_sqlx::Timestamp",
                      created_at AS "created_at: jiff_sqlx::Timestamp"
                 FROM payments WHERE tenant_id = $1 AND id = $2"#,
            tenant,
            id.as_uuid(),
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .map(|r| payment_record!(r))
        .transpose()
    }

    async fn payments_of(&mut self, booking: BookingId) -> Result<Vec<PaymentRecord>, AppError> {
        sqlx::query!(
            r#"SELECT id, booking_id, provider, payment_type, amount_clp, status,
                      external_payment_id, paid_at AS "paid_at: jiff_sqlx::Timestamp",
                      forfeited_at AS "forfeited_at: jiff_sqlx::Timestamp",
                      created_at AS "created_at: jiff_sqlx::Timestamp"
                 FROM payments WHERE booking_id = $1 ORDER BY created_at, id"#,
            booking.as_uuid(),
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| payment_record!(r))
        .collect()
    }

    async fn payments(&mut self, after: Option<Uuid>) -> Result<Vec<PaymentRecord>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            r#"SELECT id, booking_id, provider, payment_type, amount_clp, status,
                      external_payment_id, paid_at AS "paid_at: jiff_sqlx::Timestamp",
                      forfeited_at AS "forfeited_at: jiff_sqlx::Timestamp",
                      created_at AS "created_at: jiff_sqlx::Timestamp"
                 FROM payments
                WHERE tenant_id = $1
                  AND ($2::uuid IS NULL OR (created_at, id) <
                       (SELECT p.created_at, p.id FROM payments p WHERE p.id = $2))
                ORDER BY created_at DESC, id DESC LIMIT 500"#,
            tenant,
            after,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| payment_record!(r))
        .collect()
    }

    async fn insert_payment(
        &mut self,
        id: PaymentId,
        booking: BookingId,
        provider: &'static str,
    ) -> Result<(), AppError> {
        let done = sqlx::query!(
            "INSERT INTO payments (id, tenant_id, booking_id, provider, payment_type, amount_clp,
                 status, idempotency_key)
             SELECT $1, b.tenant_id, b.id, $3, b.payment_mode, b.amount_due_now_clp, 'initiated',
                    'booking:' || b.id::text
               FROM bookings b WHERE b.tenant_id = $4 AND b.id = $2",
            id.as_uuid(),
            booking.as_uuid(),
            provider,
            self.tenant()?,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        exactly_one(done.rows_affected())
    }

    async fn settle_payment(
        &mut self,
        id: PaymentId,
        status: PaymentStatus,
        external_payment_id: &str,
    ) -> Result<(), AppError> {
        let done = sqlx::query!(
            "UPDATE payments
                SET status = $3, external_payment_id = $4, updated_at = now(),
                    paid_at = CASE WHEN $3 IN ('paid','forfeited') THEN now() END,
                    forfeited_at = CASE WHEN $3 = 'forfeited' THEN now() END
              WHERE tenant_id = $1 AND id = $2",
            self.tenant()?,
            id.as_uuid(),
            status.as_str(),
            external_payment_id,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        exactly_one(done.rows_affected())
    }

    async fn forfeit_payments(&mut self, booking: BookingId) -> Result<u64, AppError> {
        let done = sqlx::query!(
            "UPDATE payments SET status = 'forfeited', forfeited_at = now(), updated_at = now()
              WHERE booking_id = $1 AND status = 'paid'",
            booking.as_uuid(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        let left = sqlx::query_scalar!(
            r#"SELECT count(*) AS "left!" FROM payments
                WHERE booking_id = $1 AND status = 'paid'"#,
            booking.as_uuid(),
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(app_error)?;
        if left != 0 {
            return Err(domain::rbac::AccessError::Forbidden.into());
        }
        Ok(done.rows_affected())
    }

    async fn set_payment_status(
        &mut self,
        id: PaymentId,
        status: PaymentStatus,
    ) -> Result<(), AppError> {
        let done = sqlx::query!(
            "UPDATE payments SET status = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2",
            self.tenant()?,
            id.as_uuid(),
            status.as_str(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        exactly_one(done.rows_affected())
    }

    async fn gateway_integration(
        &mut self,
        provider: &'static str,
    ) -> Result<Option<(StoredIntegration, bool)>, AppError> {
        sqlx::query!(
            "SELECT i.id, i.status, i.credentials_enc, i.webhook_secret_enc, k.id AS key_id,
                    k.scope_type, k.scope_id, k.kek_version, k.algorithm, k.wrapped_dek
               FROM tenant_integrations i JOIN encryption_keys k ON k.id = i.key_id
              WHERE i.tenant_id = $1 AND i.provider = $2 AND i.status <> 'disabled'",
            self.tenant()?,
            provider,
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .map(|r| {
            let integration = StoredIntegration {
                id: r.id,
                key: WrappedKey {
                    id: EncryptionKeyId::from_uuid(r.key_id),
                    scope: scope_of_key(Some(r.scope_type.as_str()))?,
                    scope_id: r.scope_id,
                    kek_version: r.kek_version,
                    algorithm: r.algorithm,
                    wrapped: r.wrapped_dek,
                },
                credentials_enc: r.credentials_enc,
                webhook_secret_enc: r.webhook_secret_enc,
            };
            Ok((integration, r.status == "verified"))
        })
        .transpose()
    }

    async fn claim_webhook_event(&mut self, event: &WebhookEvent<'_>) -> Result<bool, AppError> {
        let done = sqlx::query!(
            "INSERT INTO payment_webhook_events (provider, external_event_id, tenant_id,
                 payment_id, payload_sha256, processed_at)
             VALUES ($1, $2, $3, $4, $5, now())
             ON CONFLICT (tenant_id, provider, external_event_id) DO NOTHING",
            event.provider,
            event.external_event_id,
            self.tenant()?,
            event.payment_id.as_uuid(),
            &event.payload_sha256[..],
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(done.rows_affected() == 1)
    }

    async fn mark_cancelled_by_client(&mut self, booking: BookingId) -> Result<(), AppError> {
        let done = sqlx::query!(
            "UPDATE bookings SET status = 'cancelled_by_client', updated_at = now()
              WHERE id = $1",
            booking.as_uuid(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        exactly_one(done.rows_affected())
    }

    async fn release_allocations(
        &mut self,
        booking: BookingId,
        reason: &'static str,
    ) -> Result<u64, AppError> {
        let done = sqlx::query!(
            "UPDATE booking_allocations
                SET holds_slot = false, released_at = now(), released_reason = $2
              WHERE booking_id = $1 AND released_at IS NULL",
            booking.as_uuid(),
            reason,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(done.rows_affected())
    }

    async fn withdraw_pending_reschedules(&mut self, booking: BookingId) -> Result<(), AppError> {
        sqlx::query!(
            "UPDATE reschedule_requests SET status = 'withdrawn'
              WHERE booking_id = $1 AND status = 'pending'",
            booking.as_uuid(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn pending_reschedule_of(
        &mut self,
        booking: BookingId,
    ) -> Result<Option<RescheduleRecord>, AppError> {
        sqlx::query!(
            r#"SELECT id, booking_id, origin, proposed_resource_ids, status,
                      proposed_start_at AS "starts_at: jiff_sqlx::Timestamp",
                      proposed_end_at AS "ends_at: jiff_sqlx::Timestamp"
                 FROM reschedule_requests WHERE booking_id = $1 AND status = 'pending'"#,
            booking.as_uuid(),
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .map(|r| reschedule_record!(r))
        .transpose()
    }

    async fn refund(&mut self, id: RefundId) -> Result<Option<RefundView>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            r#"SELECT id, payment_id, booking_id, amount_clp, reason, status, provider_refund_id,
                      notes, created_at AS "created_at: jiff_sqlx::Timestamp"
                 FROM refund_records WHERE tenant_id = $1 AND id = $2"#,
            tenant,
            id.as_uuid(),
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .map(|r| refund_view!(r))
        .transpose()
    }

    async fn refunds(&mut self, after: Option<Uuid>) -> Result<Vec<RefundView>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            r#"SELECT id, payment_id, booking_id, amount_clp, reason, status, provider_refund_id,
                      notes, created_at AS "created_at: jiff_sqlx::Timestamp"
                 FROM refund_records
                WHERE tenant_id = $1
                  AND ($2::uuid IS NULL OR (created_at, id) <
                       (SELECT p.created_at, p.id FROM refund_records p WHERE p.id = $2))
                ORDER BY created_at DESC, id DESC LIMIT 500"#,
            tenant,
            after,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| refund_view!(r))
        .collect()
    }

    async fn insert_refund(&mut self, refund: &NewRefund) -> Result<(), AppError> {
        sqlx::query!(
            "INSERT INTO refund_records (id, tenant_id, payment_id, booking_id, amount_clp,
                 reason, status) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            refund.id.as_uuid(),
            refund.tenant_id.as_uuid(),
            refund.payment_id.as_uuid(),
            refund.booking_id.as_uuid(),
            refund.amount_clp,
            refund.reason.as_str(),
            refund.status.as_str(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn process_refund(
        &mut self,
        id: RefundId,
        member: MemberId,
        provider_refund_id: Option<&str>,
        notes: &str,
    ) -> Result<(), AppError> {
        let done = sqlx::query!(
            "UPDATE refund_records
                SET status = $3, resolved_by_member_id = $4, provider_refund_id = $5,
                    notes = $6, updated_at = now()
              WHERE tenant_id = $1 AND id = $2",
            self.tenant()?,
            id.as_uuid(),
            RefundStatus::Processed.as_str(),
            member.as_uuid(),
            provider_refund_id,
            notes,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        exactly_one(done.rows_affected())
    }

    async fn booking_summaries(
        &mut self,
        only: Option<BookingId>,
    ) -> Result<Vec<BookingSummary>, AppError> {
        sqlx::query!(
            r#"SELECT b.id, b.tenant_id, b.customer_id, b.service_id, b.status,
                      b.requested_start_at AS "starts_at: jiff_sqlx::Timestamp",
                      b.requested_end_at AS "ends_at: jiff_sqlx::Timestamp",
                      b.hold_expires_at AS "hold_expires_at: jiff_sqlx::Timestamp",
                      b.total_price_clp, b.amount_due_now_clp,
                      t.name AS tenant_name, t.slug AS tenant_slug,
                      (SELECT p.status FROM payments p
                        WHERE p.tenant_id = b.tenant_id AND p.booking_id = b.id
                        ORDER BY p.created_at DESC LIMIT 1) AS payment_status,
                      (SELECT r.status FROM refund_records r
                        WHERE r.tenant_id = b.tenant_id AND r.booking_id = b.id
                        ORDER BY r.created_at DESC LIMIT 1) AS refund_status
                 FROM bookings b JOIN tenants t ON t.id = b.tenant_id
                WHERE $1::uuid IS NULL OR b.id = $1
                ORDER BY b.requested_start_at DESC, b.id LIMIT 200"#,
            only.map(BookingId::as_uuid),
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(BookingSummary {
                booking: booking_record!(r)?,
                tenant_name: r.tenant_name,
                tenant_slug: r.tenant_slug,
                payment_status: r.payment_status.as_deref().map(parse).transpose()?,
                refund_status: r.refund_status.as_deref().map(parse).transpose()?,
            })
        })
        .collect()
    }

    async fn assign_customer(
        &mut self,
        booking: BookingId,
        customer: CustomerId,
    ) -> Result<(), AppError> {
        let done = sqlx::query!(
            "UPDATE bookings SET customer_id = $3, updated_at = now()
              WHERE tenant_id = $1 AND id = $2 AND customer_id IS NULL",
            self.tenant()?,
            booking.as_uuid(),
            customer.as_uuid(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        exactly_one(done.rows_affected())
    }
}
