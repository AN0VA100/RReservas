//! [`BreakGlassStore`]: cada alta, baja y uso queda en la cadena de auditoría del local.

use application::{
    InfraError,
    audit::{AuditEntry, AuditMetadata},
    ports::{BreakGlassStore, GrantAuthor, LiveGrant, NewGrant},
};
use domain::{AccountId, BreakGlassGrantId, TenantId, rbac::Permission, types::ActorType};
use jiff_sqlx::ToSqlx;
use sqlx::PgPool;

use crate::{
    audit,
    db::{Scope, ScopedTx},
    db_error,
};

pub struct PgBreakGlassStore {
    pool: PgPool,
}

impl PgBreakGlassStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn scope_of(author: GrantAuthor) -> Scope {
    match author {
        GrantAuthor::Platform { account_id } => Scope::Platform { account_id },
        GrantAuthor::Owner { account_id, staff } => Scope::Tenant {
            tenant_id: staff.tenant_id,
            account_id,
            member_id: staff.member_id,
            role: staff.role,
            can_approve: staff.can_approve,
        },
    }
}

fn entry(
    author: Option<GrantAuthor>,
    tenant: TenantId,
    grant: BreakGlassGrantId,
    action: &'static str,
    metadata: AuditMetadata,
) -> AuditEntry {
    let (actor_type, actor) = match author {
        Some(GrantAuthor::Owner { account_id, .. }) => (ActorType::Account, Some(account_id)),
        Some(GrantAuthor::Platform { account_id }) => (ActorType::PlatformAdmin, Some(account_id)),
        None => (ActorType::PlatformAdmin, None),
    };
    AuditEntry {
        tenant_id: Some(tenant),
        actor_type,
        actor_id: actor.map(AccountId::as_uuid),
        break_glass_grant_id: Some(grant),
        action,
        resource_type: "break_glass_grant",
        resource_id: Some(grant.as_uuid()),
        metadata,
    }
}

fn metadata_error() -> InfraError {
    InfraError("audit_metadata".to_owned())
}

impl BreakGlassStore for PgBreakGlassStore {
    async fn create_grant(&self, author: GrantAuthor, grant: NewGrant) -> Result<bool, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = ScopedTx::begin(&self.pool, scope_of(author))
            .await
            .map_err(db)?;
        let owner = match author {
            GrantAuthor::Owner { account_id, .. } => Some(account_id.as_uuid()),
            GrantAuthor::Platform { .. } => None,
        };
        let scopes: Vec<String> = grant.scopes.iter().map(|p| p.as_str().to_owned()).collect();
        // Solo para un platform_admin activo y un local existente y visible.
        let inserted = sqlx::query!(
            "INSERT INTO break_glass_grants (id, platform_admin_account_id, tenant_id,
                 ticket_ref, reason, approved_by_owner_id, legal_order_ref, scopes, starts_at,
                 expires_at)
             SELECT $1, $2, t.id, $4, $5, $6, $7, $8, $9, $10
               FROM tenants t
              WHERE t.id = $3 AND EXISTS (SELECT 1 FROM platform_admins p
                     WHERE p.account_id = $2 AND p.status = 'active')",
            grant.id.as_uuid(),
            grant.platform_admin.as_uuid(),
            grant.tenant_id.as_uuid(),
            grant.ticket_ref,
            grant.reason,
            owner,
            grant.legal_order_ref,
            &scopes,
            grant.starts_at.to_sqlx() as _,
            grant.expires_at.to_sqlx() as _,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        if inserted == 0 {
            return Ok(false);
        }
        let metadata = AuditMetadata::default()
            .with("scopes", scopes)
            .and_then(|m| m.with("legal_order", grant.legal_order_ref.is_some()))
            .map_err(|_| metadata_error())?;
        let event = entry(
            Some(author),
            grant.tenant_id,
            grant.id,
            "break_glass.created",
            metadata,
        );
        audit::append(&mut tx, &event).await.map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(true)
    }

    async fn revoke_grant(
        &self,
        author: GrantAuthor,
        grant: BreakGlassGrantId,
    ) -> Result<bool, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let (admin, tenant) = match author {
            GrantAuthor::Platform { account_id } => (Some(account_id.as_uuid()), None),
            GrantAuthor::Owner { staff, .. } => (None, Some(staff.tenant_id.as_uuid())),
        };
        let mut tx = ScopedTx::begin(&self.pool, scope_of(author))
            .await
            .map_err(db)?;
        let revoked = sqlx::query_scalar!(
            "UPDATE break_glass_grants SET revoked_at = now()
              WHERE id = $1 AND revoked_at IS NULL
                AND ($2::uuid IS NULL OR platform_admin_account_id = $2)
                AND ($3::uuid IS NULL OR tenant_id = $3)
          RETURNING tenant_id",
            grant.as_uuid(),
            admin,
            tenant,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(tenant) = revoked else {
            return Ok(false);
        };
        let event = entry(
            Some(author),
            TenantId::from_uuid(tenant),
            grant,
            "break_glass.revoked",
            AuditMetadata::default(),
        );
        audit::append(&mut tx, &event).await.map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(true)
    }

    async fn use_grant(
        &self,
        platform_admin: AccountId,
        tenant: TenantId,
        permission: Permission,
    ) -> Result<Option<LiveGrant>, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = ScopedTx::begin(
            &self.pool,
            Scope::Platform {
                account_id: platform_admin,
            },
        )
        .await
        .map_err(db)?;
        let found = sqlx::query!(
            r#"SELECT g.id, g.legal_order_ref IS NOT NULL AS "legal!"
                 FROM break_glass_grants g
                 JOIN platform_admins p ON p.account_id = g.platform_admin_account_id
                WHERE g.platform_admin_account_id = $1 AND g.tenant_id = $2
                  AND p.status = 'active' AND g.revoked_at IS NULL
                  AND now() BETWEEN g.starts_at AND g.expires_at
                  AND $3 = ANY (g.scopes)
                  AND ($3 <> 'booking:sensitive_read' OR g.legal_order_ref IS NOT NULL)
                ORDER BY g.expires_at DESC LIMIT 1"#,
            platform_admin.as_uuid(),
            tenant.as_uuid(),
            permission.as_str(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(found) = found else {
            return Ok(None);
        };
        let live = LiveGrant {
            id: BreakGlassGrantId::from_uuid(found.id),
            tenant_id: tenant,
            has_legal_order: found.legal,
        };
        Scope::BreakGlass {
            account_id: platform_admin,
            tenant_id: tenant,
            grant_id: live.id,
        }
        .apply(&mut tx)
        .await
        .map_err(db)?;
        let metadata = AuditMetadata::default()
            .with("permission", permission.as_str())
            .map_err(|_| metadata_error())?;
        let mut event = entry(None, tenant, live.id, "break_glass.used", metadata);
        event.actor_id = Some(platform_admin.as_uuid());
        audit::append(&mut tx, &event).await.map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Some(live))
    }
}
