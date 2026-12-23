//! [`CatalogStore`] sobre PostgreSQL. RLS limita a `staff` a sus propios bloqueos.

use application::{AppError, audit::AuditEntry, catalog::*};
use domain::{MemberId, ResourceId, ServiceId};
use jiff_sqlx::ToSqlx;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
    app_error, audit,
    booking_store::{parse, signed, time_range, unsigned},
    db::{Scope, ScopedTx},
};

pub struct PgCatalogStore {
    pool: PgPool,
}

impl PgCatalogStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn begin(&self, c: CatalogContext) -> Result<ScopedTx, AppError> {
        ScopedTx::begin(
            &self.pool,
            Scope::Tenant {
                tenant_id: c.staff.tenant_id,
                account_id: c.account_id,
                member_id: c.staff.member_id,
                role: c.staff.role,
                can_approve: c.staff.can_approve,
            },
        )
        .await
        .map_err(app_error)
    }
}

/// `only = None` lista todo el local.
async fn read(
    conn: &mut PgConnection,
    tenant: Uuid,
    kind: CatalogKind,
    only: Option<Uuid>,
) -> Result<Vec<(Uuid, CatalogItem)>, AppError> {
    match kind {
        CatalogKind::Resource => sqlx::query!(
            "SELECT id, resource_type, public_name, public_avatar_url, allocation_mode,
                    max_capacity, assigned_member_id, is_active
               FROM resources WHERE tenant_id = $1 AND ($2::uuid IS NULL OR id = $2)
              ORDER BY created_at, id",
            tenant,
            only,
        )
        .fetch_all(conn)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok((
                r.id,
                CatalogItem::Resource(ResourceData {
                    resource_type: parse(&r.resource_type)?,
                    public_name: r.public_name,
                    public_avatar_url: r.public_avatar_url,
                    allocation_mode: parse(&r.allocation_mode)?,
                    max_capacity: unsigned(r.max_capacity)?,
                    assigned_member_id: r.assigned_member_id.map(MemberId::from_uuid),
                    is_active: r.is_active,
                }),
            ))
        })
        .collect(),
        CatalogKind::Service => sqlx::query!(
            "SELECT * FROM services WHERE tenant_id = $1 AND ($2::uuid IS NULL OR id = $2)
              ORDER BY name, id",
            tenant,
            only,
        )
        .fetch_all(conn)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok((
                r.id,
                CatalogItem::Service(ServiceData {
                    name: r.name,
                    description: r.description,
                    duration_mode: parse(&r.duration_mode)?,
                    min_duration_min: unsigned(r.min_duration_min)?,
                    max_duration_min: unsigned(r.max_duration_min)?,
                    step_min: unsigned(r.step_min)?,
                    buffer_before_min: r.buffer_before_min.map(unsigned).transpose()?,
                    buffer_after_min: r.buffer_after_min.map(unsigned).transpose()?,
                    price_clp: r.price_clp,
                    deposit_is_percentage: r.deposit_type == "percentage",
                    deposit_value: r.deposit_value,
                    allow_full_payment: r.allow_full_payment,
                    requires_approval: r.requires_approval,
                    requires_age_consent: r.requires_age_consent,
                    allows_reference_images: r.allows_reference_images,
                    max_reference_images: unsigned(r.max_reference_images)?,
                    may_collect_sensitive_data: r.may_collect_sensitive_data,
                    is_active: r.is_active,
                }),
            ))
        })
        .collect(),
        CatalogKind::Addon => sqlx::query!(
            "SELECT id, service_id, name, duration_delta_min, price_delta_clp, is_active
               FROM service_addons WHERE tenant_id = $1 AND ($2::uuid IS NULL OR id = $2)
              ORDER BY name, id",
            tenant,
            only,
        )
        .fetch_all(conn)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok((
                r.id,
                CatalogItem::Addon(AddonData {
                    service_id: ServiceId::from_uuid(r.service_id),
                    name: r.name,
                    duration_delta_min: unsigned(r.duration_delta_min)?,
                    price_delta_clp: r.price_delta_clp,
                    is_active: r.is_active,
                }),
            ))
        })
        .collect(),
        CatalogKind::Requirement => sqlx::query!(
            "SELECT id, service_id, resource_type, resource_id, quantity
               FROM service_resource_requirements
              WHERE tenant_id = $1 AND ($2::uuid IS NULL OR id = $2) ORDER BY id",
            tenant,
            only,
        )
        .fetch_all(conn)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok((
                r.id,
                CatalogItem::Requirement(RequirementData {
                    service_id: ServiceId::from_uuid(r.service_id),
                    resource_type: parse(&r.resource_type)?,
                    resource_id: r.resource_id.map(ResourceId::from_uuid),
                    quantity: unsigned(r.quantity)?,
                }),
            ))
        })
        .collect(),
        CatalogKind::Rule => sqlx::query!(
            r#"SELECT id, resource_id, rule_type, day_of_week, is_active,
                      local_start AS "local_start: jiff_sqlx::Time",
                      local_end AS "local_end: jiff_sqlx::Time",
                      valid_from AS "valid_from: jiff_sqlx::Date",
                      valid_until AS "valid_until: jiff_sqlx::Date"
                 FROM availability_rules WHERE tenant_id = $1 AND ($2::uuid IS NULL OR id = $2)
                ORDER BY day_of_week, local_start, id"#,
            tenant,
            only,
        )
        .fetch_all(conn)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok((
                r.id,
                CatalogItem::Rule(RuleData {
                    resource_id: r.resource_id.map(ResourceId::from_uuid),
                    rule_type: parse(&r.rule_type)?,
                    day_of_week: u8::try_from(r.day_of_week)
                        .map_err(|_| crate::booking_store::corrupt("day"))?,
                    local_start: r.local_start.to_jiff(),
                    local_end: r.local_end.to_jiff(),
                    valid_from: r.valid_from.map(jiff_sqlx::Date::to_jiff),
                    valid_until: r.valid_until.map(jiff_sqlx::Date::to_jiff),
                    is_active: r.is_active,
                }),
            ))
        })
        .collect(),
        CatalogKind::Blackout => sqlx::query!(
            r#"SELECT id, resource_id, reason,
                      lower(blocked_range) AS "starts_at!: jiff_sqlx::Timestamp",
                      upper(blocked_range) AS "ends_at!: jiff_sqlx::Timestamp"
                 FROM blackouts WHERE tenant_id = $1 AND ($2::uuid IS NULL OR id = $2)
                ORDER BY blocked_range, id"#,
            tenant,
            only,
        )
        .fetch_all(conn)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok((
                r.id,
                CatalogItem::Blackout(BlackoutData {
                    resource_id: r.resource_id.map(ResourceId::from_uuid),
                    range: time_range(r.starts_at.to_jiff(), r.ends_at.to_jiff())?,
                    reason: r.reason,
                }),
            ))
        })
        .collect(),
    }
}

/// Un bloqueo compite con las reservas: toma los mismos candados que ellas.
async fn lock_for_blackout(
    conn: &mut PgConnection,
    tenant: Uuid,
    resource: Option<ResourceId>,
) -> Result<(), AppError> {
    sqlx::query!(
        "SELECT id FROM resources WHERE tenant_id = $1 AND ($2::uuid IS NULL OR id = $2)
          ORDER BY id FOR UPDATE",
        tenant,
        resource.map(ResourceId::as_uuid),
    )
    .fetch_all(conn)
    .await
    .map_err(app_error)?;
    Ok(())
}

/// Un requisito con recurso fijo debe coincidir con el tipo de ese recurso.
async fn check_requirement(
    conn: &mut PgConnection,
    tenant: Uuid,
    r: &RequirementData,
) -> Result<(), AppError> {
    let Some(resource) = r.resource_id else {
        return Ok(());
    };
    let found = sqlx::query_scalar!(
        "SELECT resource_type FROM resources WHERE tenant_id = $1 AND id = $2",
        tenant,
        resource.as_uuid(),
    )
    .fetch_optional(conn)
    .await
    .map_err(app_error)?;
    if found.as_deref() == Some(r.resource_type.as_str()) {
        Ok(())
    } else {
        Err(AppError::InvalidInput("resource_id"))
    }
}

async fn write(
    conn: &mut PgConnection,
    c: CatalogContext,
    id: Uuid,
    item: CatalogItem,
    update: bool,
) -> Result<u64, AppError> {
    let tenant = c.staff.tenant_id.as_uuid();
    let done = match item {
        CatalogItem::Resource(r) if update => {
            sqlx::query!(
                "UPDATE resources SET public_name = $3, public_avatar_url = $4, max_capacity = $5,
                    assigned_member_id = $6, is_active = $7
              WHERE tenant_id = $1 AND id = $2",
                tenant,
                id,
                r.public_name,
                r.public_avatar_url,
                signed(r.max_capacity)?,
                r.assigned_member_id.map(MemberId::as_uuid),
                r.is_active,
            )
            .execute(conn)
            .await
        }
        CatalogItem::Resource(r) => {
            sqlx::query!(
                "INSERT INTO resources (id, tenant_id, resource_type, public_name,
                 public_avatar_url, allocation_mode, max_capacity, assigned_member_id, is_active)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                id,
                tenant,
                r.resource_type.as_str(),
                r.public_name,
                r.public_avatar_url,
                r.allocation_mode.as_str(),
                signed(r.max_capacity)?,
                r.assigned_member_id.map(MemberId::as_uuid),
                r.is_active,
            )
            .execute(conn)
            .await
        }
        CatalogItem::Service(s) => {
            let deposit = if s.deposit_is_percentage {
                "percentage"
            } else {
                "fixed_clp"
            };
            if update {
                sqlx::query!(
                    "UPDATE services SET name = $3, description = $4, duration_mode = $5,
                         min_duration_min = $6, max_duration_min = $7, step_min = $8,
                         buffer_before_min = $9, buffer_after_min = $10, price_clp = $11,
                         deposit_type = $12, deposit_value = $13, allow_full_payment = $14,
                         requires_approval = $15, requires_age_consent = $16,
                         allows_reference_images = $17, max_reference_images = $18,
                         may_collect_sensitive_data = $19, is_active = $20
                      WHERE tenant_id = $1 AND id = $2",
                    tenant,
                    id,
                    s.name,
                    s.description,
                    s.duration_mode.as_str(),
                    signed(s.min_duration_min)?,
                    signed(s.max_duration_min)?,
                    signed(s.step_min)?,
                    s.buffer_before_min.map(signed).transpose()?,
                    s.buffer_after_min.map(signed).transpose()?,
                    s.price_clp,
                    deposit,
                    s.deposit_value,
                    s.allow_full_payment,
                    s.requires_approval,
                    s.requires_age_consent,
                    s.allows_reference_images,
                    signed(s.max_reference_images)?,
                    s.may_collect_sensitive_data,
                    s.is_active,
                )
                .execute(conn)
                .await
            } else {
                sqlx::query!(
                    "INSERT INTO services (id, tenant_id, name, description, duration_mode,
                         min_duration_min, max_duration_min, step_min, buffer_before_min,
                         buffer_after_min, price_clp, deposit_type, deposit_value,
                         allow_full_payment, requires_approval, requires_age_consent,
                         allows_reference_images, max_reference_images,
                         may_collect_sensitive_data, is_active)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                         $16, $17, $18, $19, $20)",
                    id,
                    tenant,
                    s.name,
                    s.description,
                    s.duration_mode.as_str(),
                    signed(s.min_duration_min)?,
                    signed(s.max_duration_min)?,
                    signed(s.step_min)?,
                    s.buffer_before_min.map(signed).transpose()?,
                    s.buffer_after_min.map(signed).transpose()?,
                    s.price_clp,
                    deposit,
                    s.deposit_value,
                    s.allow_full_payment,
                    s.requires_approval,
                    s.requires_age_consent,
                    s.allows_reference_images,
                    signed(s.max_reference_images)?,
                    s.may_collect_sensitive_data,
                    s.is_active,
                )
                .execute(conn)
                .await
            }
        }
        CatalogItem::Addon(a) if update => {
            sqlx::query!(
            "UPDATE service_addons SET name = $4, duration_delta_min = $5, price_delta_clp = $6,
                    is_active = $7 WHERE tenant_id = $1 AND id = $2 AND service_id = $3",
            tenant,
            id,
            a.service_id.as_uuid(),
            a.name,
            signed(a.duration_delta_min)?,
            a.price_delta_clp,
            a.is_active,
        )
            .execute(conn)
            .await
        }
        CatalogItem::Addon(a) => {
            sqlx::query!(
                "INSERT INTO service_addons (id, tenant_id, service_id, name, duration_delta_min,
                 price_delta_clp, is_active) VALUES ($1, $2, $3, $4, $5, $6, $7)",
                id,
                tenant,
                a.service_id.as_uuid(),
                a.name,
                signed(a.duration_delta_min)?,
                a.price_delta_clp,
                a.is_active,
            )
            .execute(conn)
            .await
        }
        CatalogItem::Requirement(r) => {
            check_requirement(conn, tenant, &r).await?;
            if update {
                sqlx::query!(
                    "UPDATE service_resource_requirements SET resource_type = $4,
                            resource_id = $5, quantity = $6
                      WHERE tenant_id = $1 AND id = $2 AND service_id = $3",
                    tenant,
                    id,
                    r.service_id.as_uuid(),
                    r.resource_type.as_str(),
                    r.resource_id.map(ResourceId::as_uuid),
                    signed(r.quantity)?,
                )
                .execute(conn)
                .await
            } else {
                sqlx::query!(
                    "INSERT INTO service_resource_requirements (id, tenant_id, service_id,
                         resource_type, resource_id, quantity) VALUES ($1, $2, $3, $4, $5, $6)",
                    id,
                    tenant,
                    r.service_id.as_uuid(),
                    r.resource_type.as_str(),
                    r.resource_id.map(ResourceId::as_uuid),
                    signed(r.quantity)?,
                )
                .execute(conn)
                .await
            }
        }
        CatalogItem::Rule(r) if update => {
            sqlx::query!(
                "UPDATE availability_rules SET resource_id = $3, rule_type = $4, day_of_week = $5,
                    local_start = $6, local_end = $7, valid_from = $8, valid_until = $9,
                    is_active = $10 WHERE tenant_id = $1 AND id = $2",
                tenant,
                id,
                r.resource_id.map(ResourceId::as_uuid),
                r.rule_type.as_str(),
                i16::from(r.day_of_week),
                r.local_start.to_sqlx() as _,
                r.local_end.to_sqlx() as _,
                r.valid_from.map(ToSqlx::to_sqlx) as _,
                r.valid_until.map(ToSqlx::to_sqlx) as _,
                r.is_active,
            )
            .execute(conn)
            .await
        }
        CatalogItem::Rule(r) => {
            sqlx::query!(
            "INSERT INTO availability_rules (id, tenant_id, resource_id, rule_type, day_of_week,
                 local_start, local_end, valid_from, valid_until, is_active)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            id,
            tenant,
            r.resource_id.map(ResourceId::as_uuid),
            r.rule_type.as_str(),
            i16::from(r.day_of_week),
            r.local_start.to_sqlx() as _,
            r.local_end.to_sqlx() as _,
            r.valid_from.map(ToSqlx::to_sqlx) as _,
            r.valid_until.map(ToSqlx::to_sqlx) as _,
            r.is_active,
        )
            .execute(conn)
            .await
        }
        CatalogItem::Blackout(b) => {
            lock_for_blackout(conn, tenant, b.resource_id).await?;
            if update {
                sqlx::query!(
                    "UPDATE blackouts SET resource_id = $3, blocked_range = tstzrange($4, $5),
                            reason = $6 WHERE tenant_id = $1 AND id = $2",
                    tenant,
                    id,
                    b.resource_id.map(ResourceId::as_uuid),
                    b.range.start().to_sqlx() as _,
                    b.range.end().to_sqlx() as _,
                    b.reason,
                )
                .execute(conn)
                .await
            } else {
                sqlx::query!(
                    "INSERT INTO blackouts (id, tenant_id, resource_id, blocked_range, reason,
                         created_by_member_id) VALUES ($1, $2, $3, tstzrange($4, $5), $6, $7)",
                    id,
                    tenant,
                    b.resource_id.map(ResourceId::as_uuid),
                    b.range.start().to_sqlx() as _,
                    b.range.end().to_sqlx() as _,
                    b.reason,
                    c.staff.member_id.as_uuid(),
                )
                .execute(conn)
                .await
            }
        }
    };
    Ok(done.map_err(app_error)?.rows_affected())
}

/// Encola el recálculo de disponibilidad cuando cambia la agenda o el catálogo.
async fn recompute(conn: &mut PgConnection, tenant: Uuid) -> Result<(), AppError> {
    sqlx::query!(
        "INSERT INTO outbox_jobs (id, tenant_id, job_type, dedupe_key, payload, status, run_at)
         VALUES ($1, $2, 'availability.recompute', $3, jsonb_build_object('tenant_id', $2::uuid),
                 'pending', now())",
        Uuid::new_v4(),
        tenant,
        format!("availability.recompute:{tenant}:{}", Uuid::new_v4()),
    )
    .execute(conn)
    .await
    .map_err(app_error)?;
    Ok(())
}

impl CatalogStore for PgCatalogStore {
    async fn list(
        &self,
        context: CatalogContext,
        kind: CatalogKind,
    ) -> Result<Vec<(Uuid, CatalogItem)>, AppError> {
        let mut tx = self.begin(context).await?;
        read(&mut tx, context.staff.tenant_id.as_uuid(), kind, None).await
    }

    async fn get(
        &self,
        context: CatalogContext,
        kind: CatalogKind,
        id: Uuid,
    ) -> Result<Option<CatalogItem>, AppError> {
        let mut tx = self.begin(context).await?;
        let found = read(&mut tx, context.staff.tenant_id.as_uuid(), kind, Some(id)).await?;
        Ok(found.into_iter().next().map(|(_, item)| item))
    }

    async fn save(
        &self,
        context: CatalogContext,
        id: Uuid,
        item: CatalogItem,
        update: bool,
        entry: AuditEntry,
    ) -> Result<bool, AppError> {
        let mut tx = self.begin(context).await?;
        if write(&mut tx, context, id, item, update).await? == 0 {
            return Ok(false);
        }
        recompute(&mut tx, context.staff.tenant_id.as_uuid()).await?;
        audit::append(&mut tx, &entry).await.map_err(app_error)?;
        tx.commit().await.map_err(app_error)?;
        Ok(true)
    }

    async fn delete(
        &self,
        context: CatalogContext,
        kind: CatalogKind,
        id: Uuid,
        entry: AuditEntry,
    ) -> Result<bool, AppError> {
        let tenant = context.staff.tenant_id.as_uuid();
        let mut tx = self.begin(context).await?;
        let done = match kind {
            CatalogKind::Resource => {
                sqlx::query!(
                    "UPDATE resources SET is_active = false WHERE tenant_id = $1 AND id = $2",
                    tenant,
                    id,
                )
                .execute(&mut *tx)
                .await
            }
            CatalogKind::Service => {
                sqlx::query!(
                    "UPDATE services SET is_active = false WHERE tenant_id = $1 AND id = $2",
                    tenant,
                    id,
                )
                .execute(&mut *tx)
                .await
            }
            CatalogKind::Addon => {
                sqlx::query!(
                    "UPDATE service_addons SET is_active = false WHERE tenant_id = $1 AND id = $2",
                    tenant,
                    id,
                )
                .execute(&mut *tx)
                .await
            }
            CatalogKind::Rule => sqlx::query!(
                "UPDATE availability_rules SET is_active = false WHERE tenant_id = $1 AND id = $2",
                tenant,
                id,
            )
            .execute(&mut *tx)
            .await,
            CatalogKind::Requirement => {
                sqlx::query!(
                    "DELETE FROM service_resource_requirements WHERE tenant_id = $1 AND id = $2",
                    tenant,
                    id,
                )
                .execute(&mut *tx)
                .await
            }
            CatalogKind::Blackout => {
                sqlx::query!(
                    "DELETE FROM blackouts WHERE tenant_id = $1 AND id = $2",
                    tenant,
                    id,
                )
                .execute(&mut *tx)
                .await
            }
        };
        if done.map_err(app_error)?.rows_affected() == 0 {
            return Ok(false);
        }
        recompute(&mut tx, tenant).await?;
        audit::append(&mut tx, &entry).await.map_err(app_error)?;
        tx.commit().await.map_err(app_error)?;
        Ok(true)
    }

    async fn assigned_member(
        &self,
        context: CatalogContext,
        resource: ResourceId,
    ) -> Result<Option<MemberId>, AppError> {
        let mut tx = self.begin(context).await?;
        let member = sqlx::query_scalar!(
            "SELECT assigned_member_id FROM resources WHERE tenant_id = $1 AND id = $2",
            context.staff.tenant_id.as_uuid(),
            resource.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?;
        Ok(member.flatten().map(MemberId::from_uuid))
    }
}
