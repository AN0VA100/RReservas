//! [`OnboardingStore`] sobre PostgreSQL. RLS y `app.guard_columns` respaldan qué rol escribe qué.

use application::{AppError, audit::AuditEntry, onboarding::*, ports::WrappedKey};
use domain::{
    AccountId, EncryptionKeyId, MemberId, ResourceId, TenantId,
    agenda::{Requirement, Resource},
    onboarding::{
        IntegrationProvider, IntegrationStatus, MemberStatus, PublishFacts, PublishRequirement,
        can_be_staffed,
    },
    rbac::Role,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
    app_error, audit,
    booking_store::{corrupt, parse, scope_of_key, signed, unsigned},
    db::{Scope, ScopedTx},
};

pub struct PgOnboardingStore {
    pool: PgPool,
}

impl PgOnboardingStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn begin(&self, c: OnboardingContext) -> Result<ScopedTx, AppError> {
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

async fn finish(mut tx: ScopedTx, entry: &AuditEntry) -> Result<(), AppError> {
    audit::append(&mut tx, entry).await.map_err(app_error)?;
    tx.commit().await.map_err(app_error)
}

fn found(rows: u64) -> Result<(), AppError> {
    if rows == 0 {
        Err(AppError::NotFound)
    } else {
        Ok(())
    }
}

async fn facts(
    conn: &mut PgConnection,
    tenant: Uuid,
    dpa_version: &str,
    gateway: &str,
) -> Result<PublishFacts, AppError> {
    let row = sqlx::query!(
        r#"SELECT
             EXISTS (SELECT 1 FROM tenant_members m JOIN accounts a ON a.id = m.account_id
                      WHERE m.tenant_id = t.id AND m.role = 'owner' AND m.status = 'active'
                        AND a.status = 'active'
                        AND (EXISTS (SELECT 1 FROM passkey_credentials p
                                      WHERE p.account_id = a.id)
                             OR EXISTS (SELECT 1 FROM mfa_factors f
                                         WHERE f.account_id = a.id AND f.factor_type = 'totp'
                                           AND f.verified_at IS NOT NULL))) AS "owner_mfa!",
             COALESCE(t.dpa_version_accepted = $2 AND t.dpa_accepted_at IS NOT NULL, false)
                 AS "dpa!",
             (btrim(t.name) <> '' AND btrim(t.slug) <> '' AND btrim(t.address) <> ''
                AND btrim(t.commune) <> '' AND btrim(t.region) <> '' AND btrim(t.timezone) <> ''
                AND t.location IS NOT NULL) AS "profile!",
             EXISTS (SELECT 1 FROM availability_rules r
                      WHERE r.tenant_id = t.id AND r.is_active) AS "rule!",
             EXISTS (SELECT 1 FROM tenant_integrations i
                      WHERE i.tenant_id = t.id AND i.status = 'verified'
                        AND i.provider = $3) AS "payment!"
           FROM tenants t WHERE t.id = $1"#,
        tenant,
        dpa_version,
        gateway,
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(app_error)?
    .ok_or(AppError::NotFound)?;

    let resources = sqlx::query!(
        "SELECT id, resource_type, allocation_mode, max_capacity FROM resources
          WHERE tenant_id = $1 AND is_active",
        tenant,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(app_error)?
    .into_iter()
    .map(|r| {
        Ok(Resource {
            id: ResourceId::from_uuid(r.id),
            resource_type: parse(&r.resource_type)?,
            mode: parse(&r.allocation_mode)?,
            capacity: unsigned(r.max_capacity)?,
            assigned_member: None,
            active: true,
        })
    })
    .collect::<Result<Vec<_>, AppError>>()?;
    let requirements = sqlx::query!(
        "SELECT q.service_id, q.resource_type, q.resource_id, q.quantity
           FROM service_resource_requirements q
           JOIN services s ON s.tenant_id = q.tenant_id AND s.id = q.service_id
          WHERE q.tenant_id = $1 AND s.is_active
          ORDER BY q.service_id, q.id",
        tenant,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(app_error)?;
    let mut by_service = std::collections::BTreeMap::<Uuid, Vec<Requirement>>::new();
    for r in requirements {
        by_service
            .entry(r.service_id)
            .or_default()
            .push(Requirement {
                resource_type: parse(&r.resource_type)?,
                resource_id: r.resource_id.map(ResourceId::from_uuid),
                quantity: unsigned(r.quantity)?,
            });
    }

    Ok(PublishFacts {
        owner_with_mfa: row.owner_mfa,
        current_dpa_accepted: row.dpa,
        profile_complete: row.profile,
        has_active_resource: !resources.is_empty(),
        has_bookable_service: by_service
            .values()
            .any(|needs| can_be_staffed(&resources, needs)),
        has_availability_rule: row.rule,
        has_verified_payment: row.payment,
    })
}

impl OnboardingStore for PgOnboardingStore {
    async fn create_tenant(
        &self,
        context: OnboardingContext,
        tenant: NewTenant,
        entry: AuditEntry,
    ) -> Result<(), AppError> {
        let id = context.staff.tenant_id.as_uuid();
        let mut tx = self.begin(context).await?;
        sqlx::query!(
            "INSERT INTO tenants (id, slug, name, category) VALUES ($1, $2, $3, $4)",
            id,
            tenant.slug,
            tenant.name,
            tenant.category.as_str(),
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        sqlx::query!(
            "INSERT INTO tenant_members (id, tenant_id, account_id, role, can_approve, status)
             VALUES ($1, $2, $3, 'owner', true, 'active')",
            context.staff.member_id.as_uuid(),
            id,
            context.account_id.as_uuid(),
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        finish(tx, &entry).await
    }

    async fn tenant(&self, context: OnboardingContext) -> Result<TenantRecord, AppError> {
        let mut tx = self.begin(context).await?;
        let r = sqlx::query!(
            r#"SELECT id, slug, name, category, description, address, commune, region, timezone,
                      ST_Y(location::geometry) AS "lat?", ST_X(location::geometry) AS "lng?",
                      default_hold_minutes, default_buffer_before_min, default_buffer_after_min,
                      approval_payment_ttl_hours, onboarding_status, is_published, status,
                      dpa_version_accepted,
                      dpa_accepted_at AS "dpa_accepted_at: jiff_sqlx::Timestamp"
                 FROM tenants WHERE id = $1"#,
            context.staff.tenant_id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?
        .ok_or(AppError::NotFound)?;
        Ok(TenantRecord {
            id: TenantId::from_uuid(r.id),
            profile: TenantProfile {
                name: r.name,
                slug: r.slug,
                category: parse(&r.category)?,
                description: r.description,
                address: r.address,
                commune: r.commune,
                region: r.region,
                location: r.lat.zip(r.lng).map(|(lat, lng)| GeoPoint { lat, lng }),
                timezone: r.timezone,
                default_hold_minutes: unsigned(r.default_hold_minutes)?,
                default_buffer_before_min: unsigned(r.default_buffer_before_min)?,
                default_buffer_after_min: unsigned(r.default_buffer_after_min)?,
                approval_payment_ttl_hours: unsigned(r.approval_payment_ttl_hours)?,
            },
            onboarding_status: r.onboarding_status,
            is_published: r.is_published,
            status: r.status,
            dpa_version_accepted: r.dpa_version_accepted,
            dpa_accepted_at: r.dpa_accepted_at.map(jiff_sqlx::Timestamp::to_jiff),
        })
    }

    async fn update_profile(
        &self,
        context: OnboardingContext,
        profile: TenantProfile,
        entry: AuditEntry,
    ) -> Result<bool, AppError> {
        let mut tx = self.begin(context).await?;
        // El directorio convierte fechas con esta zona: PostgreSQL debe conocerla.
        let known = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1) AS "known!""#,
            profile.timezone,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(app_error)?;
        if !known {
            return Err(AppError::InvalidInput("timezone"));
        }
        let complete = profile.is_complete();
        let done = sqlx::query!(
            "UPDATE tenants SET name = $2, slug = $3, category = $4, description = $5,
                    address = $6, commune = $7, region = $8,
                    location = CASE WHEN $9::float8 IS NULL THEN NULL
                        ELSE ST_SetSRID(ST_MakePoint($10::float8, $9::float8), 4326)::geography END,
                    timezone = $11, default_hold_minutes = $12, default_buffer_before_min = $13,
                    default_buffer_after_min = $14, approval_payment_ttl_hours = $15,
                    updated_at = now()
              WHERE id = $1 AND (NOT is_published OR $16)",
            context.staff.tenant_id.as_uuid(),
            profile.name,
            profile.slug,
            profile.category.as_str(),
            profile.description,
            profile.address,
            profile.commune,
            profile.region,
            profile.location.map(|p| p.lat),
            profile.location.map(|p| p.lng),
            profile.timezone,
            signed(profile.default_hold_minutes)?,
            signed(profile.default_buffer_before_min)?,
            signed(profile.default_buffer_after_min)?,
            signed(profile.approval_payment_ttl_hours)?,
            complete,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        finish(tx, &entry).await?;
        Ok(true)
    }

    async fn accept_dpa(
        &self,
        context: OnboardingContext,
        version: &str,
        entry: AuditEntry,
    ) -> Result<(), AppError> {
        let mut tx = self.begin(context).await?;
        let done = sqlx::query!(
            "UPDATE tenants SET dpa_version_accepted = $2, dpa_accepted_at = now(),
                    dpa_accepted_by_account_id = $3, updated_at = now()
              WHERE id = $1",
            context.staff.tenant_id.as_uuid(),
            version,
            context.account_id.as_uuid(),
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        found(done.rows_affected())?;
        finish(tx, &entry).await
    }

    async fn integration(
        &self,
        context: OnboardingContext,
        provider: IntegrationProvider,
    ) -> Result<Option<StoredIntegration>, AppError> {
        let mut tx = self.begin(context).await?;
        sqlx::query!(
            "SELECT i.id, i.credentials_enc, i.webhook_secret_enc, k.id AS key_id, k.scope_type, k.scope_id,
                    k.kek_version, k.algorithm, k.wrapped_dek
               FROM tenant_integrations i JOIN encryption_keys k ON k.id = i.key_id
              WHERE i.tenant_id = $1 AND i.provider = $2",
            context.staff.tenant_id.as_uuid(),
            provider.as_str(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?
        .map(|r| {
            Ok(StoredIntegration {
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
            })
        })
        .transpose()
    }

    async fn save_integration(
        &self,
        context: OnboardingContext,
        i: IntegrationWrite,
        entry: AuditEntry,
    ) -> Result<(), AppError> {
        let tenant = context.staff.tenant_id.as_uuid();
        let mut tx = self.begin(context).await?;
        if i.new_key {
            sqlx::query!(
                "INSERT INTO encryption_keys (id, scope_type, scope_id, kek_version, wrapped_dek,
                     algorithm) VALUES ($1, $2, $3, $4, $5, $6)",
                i.key.id.as_uuid(),
                i.key.scope.as_str(),
                i.key.scope_id,
                i.key.kek_version,
                i.key.wrapped,
                i.key.algorithm,
            )
            .execute(&mut *tx)
            .await
            .map_err(app_error)?;
            sqlx::query!(
                "INSERT INTO tenant_integrations (id, tenant_id, provider, status, key_id,
                     credentials_enc, webhook_secret_enc, external_account_id)
                 VALUES ($1, $2, $3, 'unconfigured', $4, $5, $6, $7)",
                i.id,
                tenant,
                i.provider.as_str(),
                i.key.id.as_uuid(),
                i.credentials_enc,
                i.webhook_secret_enc,
                i.external_account_id,
            )
            .execute(&mut *tx)
            .await
            .map_err(app_error)?;
        } else {
            let done = sqlx::query!(
                "UPDATE tenant_integrations SET status = 'unconfigured', credentials_enc = $3,
                        webhook_secret_enc = $4, external_account_id = $5,
                        last_verified_at = NULL, updated_at = now()
                  WHERE tenant_id = $1 AND id = $2",
                tenant,
                i.id,
                i.credentials_enc,
                i.webhook_secret_enc,
                i.external_account_id,
            )
            .execute(&mut *tx)
            .await
            .map_err(app_error)?;
            found(done.rows_affected())?;
        }
        finish(tx, &entry).await
    }

    async fn set_integration_status(
        &self,
        context: OnboardingContext,
        provider: IntegrationProvider,
        checked: &[u8],
        status: IntegrationStatus,
        entry: AuditEntry,
    ) -> Result<bool, AppError> {
        let mut tx = self.begin(context).await?;
        let done = sqlx::query!(
            "UPDATE tenant_integrations SET status = $4, updated_at = now(),
                    last_verified_at = CASE WHEN $4 = 'verified' THEN now() END
              WHERE tenant_id = $1 AND provider = $2 AND credentials_enc = $3",
            context.staff.tenant_id.as_uuid(),
            provider.as_str(),
            checked,
            status.as_str(),
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        finish(tx, &entry).await?;
        Ok(true)
    }

    async fn publish_check(
        &self,
        context: OnboardingContext,
        dpa_version: &str,
        gateway: &str,
    ) -> Result<Vec<PublishRequirement>, AppError> {
        let mut tx = self.begin(context).await?;
        let tenant = context.staff.tenant_id.as_uuid();
        Ok(facts(&mut tx, tenant, dpa_version, gateway)
            .await?
            .missing())
    }

    async fn publish(
        &self,
        context: OnboardingContext,
        dpa_version: &str,
        gateway: &str,
        entry: AuditEntry,
    ) -> Result<Vec<PublishRequirement>, AppError> {
        let tenant = context.staff.tenant_id.as_uuid();
        let mut tx = self.begin(context).await?;
        let status = sqlx::query_scalar!(
            "SELECT status FROM tenants WHERE id = $1 FOR UPDATE",
            tenant
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?
        .ok_or(AppError::NotFound)?;
        // Un local suspendido por la plataforma no se vuelve a publicar solo.
        if status != "active" {
            return Err(domain::rbac::AccessError::Forbidden.into());
        }
        let missing = facts(&mut tx, tenant, dpa_version, gateway)
            .await?
            .missing();
        if !missing.is_empty() {
            return Ok(missing);
        }
        sqlx::query!(
            "UPDATE tenants SET onboarding_status = 'published', is_published = true,
                    updated_at = now() WHERE id = $1",
            tenant,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        finish(tx, &entry).await?;
        Ok(Vec::new())
    }

    async fn members(&self, context: OnboardingContext) -> Result<Vec<MemberRecord>, AppError> {
        let mut tx = self.begin(context).await?;
        sqlx::query!(
            "SELECT m.id, m.account_id, m.role, m.can_approve, m.status, a.email_enc,
                    k.id AS key_id, k.scope_type, k.scope_id, k.kek_version, k.algorithm,
                    k.wrapped_dek
               FROM tenant_members m
               JOIN accounts a ON a.id = m.account_id
               JOIN encryption_keys k ON k.id = a.key_id
              WHERE m.tenant_id = $1 ORDER BY m.created_at, m.id",
            context.staff.tenant_id.as_uuid(),
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(MemberRecord {
                id: MemberId::from_uuid(r.id),
                account_id: AccountId::from_uuid(r.account_id),
                role: parse(&r.role)?,
                can_approve: r.can_approve,
                status: parse(&r.status)?,
                key: WrappedKey {
                    id: EncryptionKeyId::from_uuid(r.key_id),
                    scope: scope_of_key(Some(r.scope_type.as_str()))?,
                    scope_id: r.scope_id,
                    kek_version: r.kek_version,
                    algorithm: r.algorithm,
                    wrapped: r.wrapped_dek,
                },
                email_enc: r.email_enc,
            })
        })
        .collect()
    }

    async fn account_by_email(&self, email_bidx: [u8; 32]) -> Result<Option<AccountId>, AppError> {
        let id = sqlx::query_scalar!(
            "SELECT id FROM accounts
              WHERE email_bidx = $1 AND status = 'active' AND email_verified_at IS NOT NULL",
            &email_bidx[..],
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(app_error)?;
        Ok(id.map(AccountId::from_uuid))
    }

    async fn add_member(
        &self,
        context: OnboardingContext,
        id: MemberId,
        account: AccountId,
        role: Role,
        can_approve: bool,
        entry: AuditEntry,
    ) -> Result<(), AppError> {
        let mut tx = self.begin(context).await?;
        sqlx::query!(
            "INSERT INTO tenant_members (id, tenant_id, account_id, role, can_approve, status)
             VALUES ($1, $2, $3, $4, $5, 'active')",
            id.as_uuid(),
            context.staff.tenant_id.as_uuid(),
            account.as_uuid(),
            role.as_str(),
            can_approve,
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        finish(tx, &entry).await
    }

    async fn update_member(
        &self,
        context: OnboardingContext,
        id: MemberId,
        expected: Role,
        change: MemberChange,
        entry: AuditEntry,
    ) -> Result<(), AppError> {
        let tenant = context.staff.tenant_id.as_uuid();
        let mut tx = self.begin(context).await?;
        // Dos propietarios que se degradan a la vez se serializan aquí.
        let owners = if expected == Role::Owner {
            sqlx::query_scalar!(
                "SELECT id FROM tenant_members
                  WHERE tenant_id = $1 AND role = 'owner' AND status = 'active'
                  ORDER BY id FOR UPDATE",
                tenant,
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(app_error)?
        } else {
            Vec::new()
        };
        let current = sqlx::query!(
            "SELECT role, can_approve, status FROM tenant_members
              WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
            tenant,
            id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?
        .ok_or(AppError::NotFound)?;
        let role: Role = parse(&current.role)?;
        if role != expected {
            return Err(AppError::Conflict);
        }
        let status: MemberStatus = current.status.parse().map_err(|_| corrupt("enum"))?;
        let new_role = change.role.unwrap_or(role);
        let new_status = change.status.unwrap_or(status);
        let new_can_approve = change.can_approve.unwrap_or(current.can_approve);
        if owners == [id.as_uuid()]
            && (new_role != Role::Owner || new_status != MemberStatus::Active)
        {
            return Err(AppError::LastOwner);
        }
        if (new_role, new_status, new_can_approve) == (role, status, current.can_approve) {
            return Ok(());
        }
        let done = sqlx::query!(
            "UPDATE tenant_members SET role = $3, can_approve = $4, status = $5,
                    auth_version = auth_version + 1, updated_at = now()
              WHERE tenant_id = $1 AND id = $2",
            tenant,
            id.as_uuid(),
            new_role.as_str(),
            new_can_approve,
            new_status.as_str(),
        )
        .execute(&mut *tx)
        .await
        .map_err(app_error)?;
        found(done.rows_affected())?;
        finish(tx, &entry).await
    }
}
