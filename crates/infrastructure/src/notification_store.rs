//! [`NotificationStore`] sobre PostgreSQL, en el contexto del worker del local. Nunca lee
//! `booking_sensitive_notes`, `customer_notes_enc` ni adjuntos.

use application::{
    booking_ports::StoreResult,
    notifications::{BookingNotice, NotificationStore, Related, SealedField, WhatsappContact},
    ports::WrappedKey,
};
use domain::{BookingId, EncryptionKeyId, TenantId};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    app_error,
    booking_store::{corrupt, parse, scope_of_key},
    outbox_store::worker_tx,
};

pub struct PgNotificationStore {
    pool: PgPool,
}

impl PgNotificationStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl NotificationStore for PgNotificationStore {
    async fn booking_notice(
        &self,
        tenant: TenantId,
        booking: BookingId,
    ) -> StoreResult<Option<BookingNotice>> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        let row = sqlx::query!(
            r#"SELECT b.status, b.requested_start_at AS "start: jiff_sqlx::Timestamp",
                      b.requested_end_at AS "end: jiff_sqlx::Timestamp",
                      t.name AS tenant_name, t.address, t.commune, t.timezone,
                      (SELECT i.name_snapshot FROM booking_items i
                        WHERE i.tenant_id = b.tenant_id AND i.booking_id = b.id
                          AND i.item_type = 'base_service' LIMIT 1) AS "service_name?",
                      b.guest_email_enc, b.manage_token_enc,
                      b.channel, b.guest_phone_e164_enc, b.guest_phone_bidx,
                      sk.id AS subject_key_id, sk.scope_type AS subject_scope,
                      sk.scope_id AS subject_scope_id, sk.kek_version AS subject_kek,
                      sk.algorithm AS subject_algorithm, sk.wrapped_dek AS subject_wrapped,
                      a.id AS "account_id?", a.email_enc AS "account_email?",
                      ak.id AS "account_key_id?", ak.scope_type AS "account_scope?",
                      ak.scope_id AS "account_scope_id?", ak.kek_version AS "account_kek?",
                      ak.algorithm AS "account_algorithm?", ak.wrapped_dek AS "account_wrapped?",
                      EXISTS (SELECT 1 FROM privacy_consents p
                               WHERE p.tenant_id = b.tenant_id AND p.booking_id = b.id
                                 AND p.purpose = 'operational_reminders' AND p.granted
                                 AND NOT EXISTS (SELECT 1 FROM privacy_consents r
                                                  WHERE r.supersedes_id = p.id)) AS "reminders!"
                 FROM bookings b
                 JOIN tenants t ON t.id = b.tenant_id
                 JOIN encryption_keys sk ON sk.id = b.subject_key_id
                 LEFT JOIN customers c ON c.id = b.customer_id
                 LEFT JOIN accounts a ON a.id = c.account_id AND a.status = 'active'
                 LEFT JOIN encryption_keys ak ON ak.id = a.key_id
                WHERE b.tenant_id = $1 AND b.id = $2"#,
            tenant.as_uuid(),
            booking.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?;
        let Some(r) = row else {
            return Ok(None);
        };
        let subject = WrappedKey {
            id: EncryptionKeyId::from_uuid(r.subject_key_id),
            scope: scope_of_key(Some(r.subject_scope.as_str()))?,
            scope_id: r.subject_scope_id,
            kek_version: r.subject_kek,
            algorithm: r.subject_algorithm,
            wrapped: r.subject_wrapped,
        };
        let row_id = booking.as_uuid();
        let guest = r.guest_email_enc.map(|sealed| SealedField {
            key: subject.clone(),
            context: format!("bookings.guest_email_enc:{row_id}"),
            sealed,
        });
        let account = match (
            r.account_id,
            r.account_email,
            r.account_key_id,
            r.account_scope_id,
            r.account_kek,
            r.account_algorithm,
        ) {
            (Some(id), Some(sealed), Some(key), Some(scope_id), Some(kek), Some(algorithm)) => {
                Some(SealedField {
                    key: WrappedKey {
                        id: EncryptionKeyId::from_uuid(key),
                        scope: scope_of_key(r.account_scope.as_deref())?,
                        scope_id,
                        kek_version: kek,
                        algorithm,
                        wrapped: r.account_wrapped,
                    },
                    context: format!("accounts.email_enc:{id}"),
                    sealed,
                })
            }
            _ => None,
        };
        let whatsapp = match (r.guest_phone_e164_enc, r.guest_phone_bidx) {
            (Some(sealed), Some(bidx)) if r.channel == "whatsapp" => Some(WhatsappContact {
                phone: SealedField {
                    key: subject.clone(),
                    context: format!("bookings.guest_phone_e164_enc:{row_id}"),
                    sealed,
                },
                phone_bidx: bidx.try_into().map_err(|_| corrupt("bidx"))?,
            }),
            _ => None,
        };
        let address = [r.address, r.commune]
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        Ok(Some(BookingNotice {
            status: parse(&r.status)?,
            start: r.start.to_jiff(),
            end: r.end.to_jiff(),
            service_name: r.service_name.unwrap_or_default(),
            tenant_name: r.tenant_name,
            tenant_address: address,
            timezone: r.timezone,
            recipient: guest.or(account),
            manage_token: r.manage_token_enc.map(|sealed| SealedField {
                key: subject,
                context: format!("bookings.manage_token_enc:{row_id}"),
                sealed,
            }),
            reminder_consent: r.reminders,
            whatsapp,
        }))
    }

    async fn booking_of(
        &self,
        tenant: TenantId,
        related: Related,
    ) -> StoreResult<Option<BookingId>> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        let tenant = tenant.as_uuid();
        let found: Option<Uuid> =
            match related {
                Related::Reschedule(id) => sqlx::query_scalar!(
                    "SELECT booking_id FROM reschedule_requests WHERE tenant_id = $1 AND id = $2",
                    tenant,
                    id,
                )
                .fetch_optional(&mut *tx)
                .await,
                Related::Refund(id) => {
                    sqlx::query_scalar!(
                        "SELECT booking_id FROM refund_records WHERE tenant_id = $1 AND id = $2",
                        tenant,
                        id,
                    )
                    .fetch_optional(&mut *tx)
                    .await
                }
                Related::Payment(id) => {
                    sqlx::query_scalar!(
                        "SELECT booking_id FROM payments WHERE tenant_id = $1 AND id = $2",
                        tenant,
                        id,
                    )
                    .fetch_optional(&mut *tx)
                    .await
                }
            }
            .map_err(app_error)?;
        Ok(found.map(BookingId::from_uuid))
    }

    async fn admin_recipients(&self, tenant: TenantId) -> StoreResult<Vec<SealedField>> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        sqlx::query!(
            r#"SELECT a.id, a.email_enc AS "email_enc!", k.id AS key_id, k.scope_type, k.scope_id,
                      k.kek_version, k.algorithm, k.wrapped_dek
                 FROM tenant_members m
                 JOIN accounts a ON a.id = m.account_id
                 JOIN encryption_keys k ON k.id = a.key_id
                WHERE m.tenant_id = $1 AND m.role IN ('owner', 'admin') AND m.status = 'active'
                  AND a.status = 'active' AND a.email_enc IS NOT NULL
                ORDER BY m.created_at, m.id"#,
            tenant.as_uuid(),
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(SealedField {
                key: WrappedKey {
                    id: EncryptionKeyId::from_uuid(r.key_id),
                    scope: scope_of_key(Some(r.scope_type.as_str()))?,
                    scope_id: r.scope_id,
                    kek_version: r.kek_version,
                    algorithm: r.algorithm,
                    wrapped: r.wrapped_dek,
                },
                context: format!("accounts.email_enc:{}", r.id),
                sealed: r.email_enc,
            })
        })
        .collect()
    }
}
