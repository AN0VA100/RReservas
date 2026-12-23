//! [`WhatsAppStore`] sobre PostgreSQL. Las sesiones del número central no tienen local y solo
//! las ve el worker sin local.

use application::{
    AppError,
    booking_ports::StoreResult,
    whatsapp_bot_service::{NewSession, Session, WhatsAppStore},
};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::PgPool;

use crate::{
    app_error,
    booking_store::corrupt,
    db::{Scope, ScopedTx},
};

pub struct PgWhatsAppStore {
    pool: PgPool,
}

impl PgWhatsAppStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn system(&self) -> Result<ScopedTx, AppError> {
        ScopedTx::begin(&self.pool, Scope::System)
            .await
            .map_err(app_error)
    }
}

impl WhatsAppStore for PgWhatsAppStore {
    async fn claim_event(&self, wamid: &str, expires_at: Timestamp) -> StoreResult<bool> {
        let mut tx = self.system().await?;
        let done = sqlx::query!(
            "INSERT INTO whatsapp_inbound_events (wamid, received_at, expires_at)
             VALUES ($1, now(), $2)
             ON CONFLICT (wamid) DO UPDATE SET received_at = now()
              WHERE whatsapp_inbound_events.processed_at IS NULL
                AND whatsapp_inbound_events.received_at < now() - interval '2 minutes'",
            wamid,
            expires_at.to_sqlx() as _,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)?;
        Ok(done.rows_affected() == 1)
    }

    async fn finish_event(&self, wamid: &str) -> StoreResult<()> {
        let mut tx = self.system().await?;
        sqlx::query!(
            "UPDATE whatsapp_inbound_events SET processed_at = now() WHERE wamid = $1",
            wamid
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)
    }

    async fn release_event(&self, wamid: &str) -> StoreResult<()> {
        let mut tx = self.system().await?;
        sqlx::query!(
            "DELETE FROM whatsapp_inbound_events WHERE wamid = $1",
            wamid
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)
    }

    async fn session(&self, phone_bidx: [u8; 32]) -> StoreResult<Option<Session>> {
        let mut tx = self.system().await?;
        sqlx::query!(
            r#"SELECT id, state, draft_payload,
                      expires_at AS "expires_at: jiff_sqlx::Timestamp"
                 FROM whatsapp_sessions WHERE tenant_id IS NULL AND phone_bidx = $1"#,
            &phone_bidx[..],
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?
        .map(|r| {
            Ok(Session {
                id: r.id,
                phone_bidx,
                state: r.state,
                draft: r.draft_payload,
                expires_at: r.expires_at.to_jiff(),
            })
        })
        .transpose()
    }

    async fn save_session(&self, new: &NewSession) -> StoreResult<()> {
        let session = &new.session;
        let wrapped = new
            .key
            .wrapped
            .as_deref()
            .ok_or_else(|| corrupt("data_key"))?;
        let mut tx = self.system().await?;
        let updated = sqlx::query!(
            "UPDATE whatsapp_sessions
                SET state = $2, draft_payload = $3, expires_at = $4, last_message_id = $5,
                    updated_at = now()
              WHERE tenant_id IS NULL AND phone_bidx = $1",
            &session.phone_bidx[..],
            session.state,
            session.draft,
            session.expires_at.to_sqlx() as _,
            new.last_message_id,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        if updated.rows_affected() == 0 {
            sqlx::query!(
                "INSERT INTO encryption_keys (id, scope_type, scope_id, kek_version, wrapped_dek,
                     algorithm) VALUES ($1, $2, $3, $4, $5, $6)",
                new.key.id.as_uuid(),
                new.key.scope.as_str(),
                new.key.scope_id,
                new.key.kek_version,
                wrapped,
                new.key.algorithm,
            )
            .execute(&mut *tx)
            .await
            .map_err(app_error)?;
            sqlx::query!(
                "INSERT INTO whatsapp_sessions (id, phone_bidx, key_id, state,
                     draft_payload, last_message_id, expires_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, now())
                 ON CONFLICT (phone_bidx) WHERE tenant_id IS NULL DO UPDATE SET
                     state = EXCLUDED.state, draft_payload = EXCLUDED.draft_payload,
                     expires_at = EXCLUDED.expires_at,
                     last_message_id = EXCLUDED.last_message_id, updated_at = now()",
                session.id,
                &session.phone_bidx[..],
                new.key.id.as_uuid(),
                session.state,
                session.draft,
                new.last_message_id,
                session.expires_at.to_sqlx() as _,
            )
            .execute(&mut *tx)
            .await
            .map_err(app_error)?;
        }
        tx.commit().await.map_err(app_error)
    }

    async fn last_inbound(&self, phone_bidx: [u8; 32]) -> StoreResult<Option<Timestamp>> {
        let mut tx = self.system().await?;
        let found = sqlx::query_scalar!(
            r#"SELECT updated_at AS "at: jiff_sqlx::Timestamp" FROM whatsapp_sessions
                WHERE tenant_id IS NULL AND phone_bidx = $1"#,
            &phone_bidx[..],
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?;
        Ok(found.map(jiff_sqlx::Timestamp::to_jiff))
    }
}
