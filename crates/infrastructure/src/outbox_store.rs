//! [`OutboxStore`] sobre PostgreSQL. Cada operación es una transacción corta con el contexto
//! del worker de ese local: nunca se llama a un proveedor con una abierta.

use application::{
    AppError,
    booking_ports::StoreResult,
    outbox::{NewJob, OutboxJob, OutboxStore},
};
use domain::TenantId;
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    app_error,
    booking_store::{corrupt, unsigned},
    db::{Scope, ScopedTx},
};

/// Un trabajo tomado hace más que esto se da por abandonado.
const STALE_SECS: f64 = 300.0;

pub struct PgOutboxStore {
    pool: PgPool,
}

pub(crate) async fn worker_tx(pool: &PgPool, tenant_id: TenantId) -> Result<ScopedTx, AppError> {
    ScopedTx::begin(pool, Scope::Worker { tenant_id })
        .await
        .map_err(app_error)
}

impl PgOutboxStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn types_of(types: &[&str]) -> Vec<String> {
    types.iter().map(|t| (*t).to_owned()).collect()
}

impl OutboxStore for PgOutboxStore {
    async fn tenants_with_work(&self, types: &[&str]) -> StoreResult<Vec<TenantId>> {
        let mut tx = ScopedTx::begin(&self.pool, Scope::System)
            .await
            .map_err(app_error)?;
        let ids = sqlx::query_scalar!(
            r#"SELECT app.tenants_with_outbox_work($1) AS "id!""#,
            &types_of(types),
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?;
        Ok(ids.into_iter().map(TenantId::from_uuid).collect())
    }

    async fn claim(
        &self,
        tenant: TenantId,
        types: &[&str],
        worker: &str,
        limit: u32,
    ) -> StoreResult<Vec<OutboxJob>> {
        let types = types_of(types);
        let mut tx = worker_tx(&self.pool, tenant).await?;
        sqlx::query!(
            "UPDATE outbox_jobs
                SET status = 'dead_letter', locked_at = NULL, locked_by = NULL,
                    last_error = 'abandoned', updated_at = now()
              WHERE tenant_id = $1 AND job_type = ANY($2) AND status = 'processing'
                AND locked_at < now() - make_interval(secs => $3) AND attempts >= max_attempts",
            tenant.as_uuid(),
            &types,
            STALE_SECS,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        let rows = sqlx::query!(
            "UPDATE outbox_jobs
                SET status = 'processing', locked_at = now(), locked_by = $3,
                    attempts = attempts + 1, updated_at = now()
              WHERE id IN (
                    SELECT id FROM outbox_jobs
                     WHERE tenant_id = $1 AND job_type = ANY($2)
                       AND ((status = 'pending' AND run_at <= now())
                            OR (status = 'processing'
                                AND locked_at < now() - make_interval(secs => $4)))
                     ORDER BY run_at, id LIMIT $5
                       FOR UPDATE SKIP LOCKED)
          RETURNING id, job_type, payload, attempts, max_attempts",
            tenant.as_uuid(),
            &types,
            worker,
            STALE_SECS,
            i64::from(limit),
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(OutboxJob {
                    id: r.id,
                    tenant_id: tenant,
                    job_type: r.job_type,
                    payload: r.payload,
                    attempts: unsigned(r.attempts)?,
                    max_attempts: unsigned(r.max_attempts)?,
                })
            })
            .collect()
    }

    async fn complete(&self, tenant: TenantId, job: Uuid, worker: &str) -> StoreResult<()> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        sqlx::query!(
            "UPDATE outbox_jobs
                SET status = 'done', locked_at = NULL, locked_by = NULL, last_error = NULL,
                    updated_at = now()
              WHERE id = $1 AND status = 'processing' AND locked_by = $2",
            job,
            worker,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)
    }

    async fn fail(
        &self,
        tenant: TenantId,
        job: Uuid,
        worker: &str,
        error: &str,
        retry_in: Option<SignedDuration>,
    ) -> StoreResult<()> {
        let run_at = retry_in
            .map(|wait| {
                Timestamp::now()
                    .checked_add(wait)
                    .map_err(|_| corrupt("backoff"))
            })
            .transpose()?;
        let mut tx = worker_tx(&self.pool, tenant).await?;
        sqlx::query!(
            "UPDATE outbox_jobs
                SET status = CASE WHEN $4::timestamptz IS NULL THEN 'dead_letter'
                                  ELSE 'pending' END,
                    run_at = COALESCE($4, run_at), locked_at = NULL, locked_by = NULL,
                    last_error = $3, updated_at = now()
              WHERE id = $1 AND status = 'processing' AND locked_by = $2",
            job,
            worker,
            error,
            run_at.map(ToSqlx::to_sqlx) as _,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)
    }

    async fn enqueue_once(&self, tenant: TenantId, job: NewJob) -> StoreResult<bool> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        let inserted = insert_once(&mut tx, tenant, &job).await?;
        tx.commit().await.map_err(app_error)?;
        Ok(inserted)
    }

    async fn enqueue_coalesced(
        &self,
        tenant: TenantId,
        job: NewJob,
        only_finished: bool,
    ) -> StoreResult<()> {
        let mut tx = worker_tx(&self.pool, tenant).await?;
        sqlx::query!(
            "INSERT INTO outbox_jobs AS j (id, tenant_id, job_type, dedupe_key, payload, status,
                 run_at) VALUES ($1, $2, $3, $4, $5, 'pending', now())
             ON CONFLICT (dedupe_key) DO UPDATE SET
                 status = 'pending', attempts = 0, run_at = now(), locked_at = NULL,
                 locked_by = NULL, last_error = NULL, updated_at = now()
             WHERE NOT $6 OR j.status IN ('done', 'dead_letter')",
            Uuid::new_v4(),
            tenant.as_uuid(),
            job.job_type,
            job.dedupe_key,
            job.payload,
            only_finished,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)
    }
}

/// `INSERT ... ON CONFLICT (dedupe_key) DO NOTHING` dentro de una transacción ajena.
pub(crate) async fn insert_once(
    conn: &mut sqlx::PgConnection,
    tenant: TenantId,
    job: &NewJob,
) -> Result<bool, AppError> {
    let done = sqlx::query!(
        "INSERT INTO outbox_jobs (id, tenant_id, job_type, dedupe_key, payload, status, run_at)
         VALUES ($1, $2, $3, $4, $5, 'pending', COALESCE($6, now()))
         ON CONFLICT (dedupe_key) DO NOTHING",
        Uuid::new_v4(),
        tenant.as_uuid(),
        job.job_type,
        job.dedupe_key,
        job.payload,
        job.run_at.map(ToSqlx::to_sqlx) as _,
    )
    .execute(conn)
    .await
    .map_err(app_error)?;
    Ok(done.rows_affected() == 1)
}
