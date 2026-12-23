//! [`OversightStore`] sobre PostgreSQL. RLS vuelve a exigir el rol o la concesión.

use application::{
    AppError,
    audit::{AuditEntry, AuditMetadata},
    booking_ports::StoreResult,
    oversight::{AuditEvent, AuditReader, OversightStore},
};
use domain::{AccountId, TenantId, types::ActorType};
use sqlx::PgPool;

use crate::{
    app_error, audit,
    db::{Scope, ScopedTx},
};

pub struct PgOversightStore {
    pool: PgPool,
}

impl PgOversightStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn begin(&self, scope: Scope) -> Result<ScopedTx, AppError> {
        ScopedTx::begin(&self.pool, scope).await.map_err(app_error)
    }
}

impl OversightStore for PgOversightStore {
    async fn audit_events(
        &self,
        reader: AuditReader,
        before: Option<i64>,
        limit: u32,
    ) -> StoreResult<Vec<AuditEvent>> {
        let (scope, tenant) = match reader {
            AuditReader::Member { account_id, staff } => (
                Scope::Tenant {
                    tenant_id: staff.tenant_id,
                    account_id,
                    member_id: staff.member_id,
                    role: staff.role,
                    can_approve: staff.can_approve,
                },
                staff.tenant_id,
            ),
            AuditReader::Grant { account_id, grant } => (
                Scope::BreakGlass {
                    account_id,
                    tenant_id: grant.tenant_id,
                    grant_id: grant.id,
                },
                grant.tenant_id,
            ),
        };
        let mut tx = self.begin(scope).await?;
        Ok(sqlx::query!(
            r#"SELECT seq_num, actor_type, actor_id, break_glass_grant_id, action, resource_type,
                      resource_id, metadata, created_at AS "created_at: jiff_sqlx::Timestamp"
                 FROM audit_events
                WHERE tenant_id = $1 AND scope_key = 'tenant:' || $1::text
                  AND ($2::bigint IS NULL OR seq_num < $2)
                ORDER BY seq_num DESC LIMIT $3"#,
            tenant.as_uuid(),
            before,
            i64::from(limit),
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| AuditEvent {
            seq: r.seq_num,
            actor_type: r.actor_type,
            actor_id: r.actor_id,
            break_glass_grant_id: r.break_glass_grant_id,
            action: r.action,
            resource_type: r.resource_type,
            resource_id: r.resource_id,
            metadata: r.metadata,
            created_at: r.created_at.to_jiff(),
        })
        .collect())
    }

    async fn suspend_tenant(&self, admin: AccountId, tenant: TenantId) -> StoreResult<bool> {
        let mut tx = self.begin(Scope::Platform { account_id: admin }).await?;
        let status = sqlx::query_scalar!(
            "SELECT status FROM tenants WHERE id = $1 FOR UPDATE",
            tenant.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?;
        match status.as_deref() {
            Some("active") => {}
            Some("suspended") => return Ok(true),
            _ => return Ok(false),
        }
        sqlx::query!(
            "UPDATE tenants SET status = 'suspended', updated_at = now() WHERE id = $1",
            tenant.as_uuid(),
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        audit::append(
            &mut tx,
            &AuditEntry {
                tenant_id: Some(tenant),
                actor_type: ActorType::PlatformAdmin,
                actor_id: Some(admin.as_uuid()),
                break_glass_grant_id: None,
                action: "tenant.suspend",
                resource_type: "tenant",
                resource_id: Some(tenant.as_uuid()),
                metadata: AuditMetadata::default(),
            },
        )
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)?;
        Ok(true)
    }
}
