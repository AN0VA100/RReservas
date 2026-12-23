//! [`BookingStore`] sobre PostgreSQL. Solo SQL: las decisiones viven en `application`.

use application::{
    AppError, InfraError,
    audit::{AuditEntry, AuditMetadata},
    booking_ports::*,
    ports::WrappedKey,
};
use domain::{
    AddonId, BookingId, CustomerId, EncryptionKeyId, MemberId, RescheduleRequestId, ResourceId,
    ServiceId, TenantId,
    agenda::{Agenda, Block, Occupancy, Requirement, Resource, ResourceRule},
    money::{Clp, DepositRule},
    reschedule::RescheduleRequestStatus,
    slots::{AvailabilityRule, Buffers, TimeRange},
    types::{ActorType, KeyScope, PrivacyPurpose},
};
use jiff::{Timestamp, civil::Date};
use jiff_sqlx::ToSqlx;
use serde_json::json;
use sqlx::{Acquire, PgPool};
use uuid::Uuid;

use crate::{
    app_error, audit,
    db::{Scope, ScopedTx},
};

pub struct PgBookingStore {
    pub(crate) pool: PgPool,
}

impl PgBookingStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

pub struct PgBookingTx {
    pub(crate) tx: ScopedTx,
    /// Ausente en el contexto de cliente global, que abarca varios locales.
    tenant: Option<TenantId>,
    /// Vencidas en esta transacción. Se auditan al confirmar: la cadena se bloquea al final,
    /// después de los recursos, para no cruzar bloqueos con otra reserva.
    expired: Vec<Uuid>,
}

pub(crate) fn corrupt(what: &str) -> AppError {
    InfraError(format!("corrupt_{what}")).into()
}

pub(crate) fn unsigned(value: i32) -> Result<u32, AppError> {
    u32::try_from(value).map_err(|_| corrupt("integer"))
}

pub(crate) fn signed(value: u32) -> Result<i32, AppError> {
    i32::try_from(value).map_err(|_| AppError::InvalidInput("número fuera de rango"))
}

pub(crate) fn parse<T: std::str::FromStr>(value: &str) -> Result<T, AppError> {
    value.parse().map_err(|_| corrupt("enum"))
}

pub(crate) fn time_range(from: Timestamp, to: Timestamp) -> Result<TimeRange, AppError> {
    TimeRange::new(from, to).map_err(|_| corrupt("range"))
}

fn deposit_rule(kind: &str, value: i64) -> Result<DepositRule, AppError> {
    match kind {
        "percentage" => u8::try_from(value)
            .map(DepositRule::Percentage)
            .map_err(|_| corrupt("deposit")),
        "fixed_clp" => Clp::new(value)
            .map(DepositRule::Fixed)
            .map_err(|_| corrupt("deposit")),
        _ => Err(corrupt("deposit")),
    }
}

/// Las filas de `services`, `resources`, etc. llegan de una tabla o de una función pública;
/// estas macros evitan repetir la conversión.
macro_rules! service_config {
    ($r:expr) => {{
        let r = $r;
        ServiceConfig {
            id: ServiceId::from_uuid(r.id),
            name: r.name,
            duration_mode: parse(&r.duration_mode)?,
            min_duration_min: unsigned(r.min_duration_min)?,
            max_duration_min: unsigned(r.max_duration_min)?,
            step_min: unsigned(r.step_min)?,
            buffer_before_min: r.buffer_before_min.map(unsigned).transpose()?,
            buffer_after_min: r.buffer_after_min.map(unsigned).transpose()?,
            price_clp: r.price_clp,
            deposit: deposit_rule(&r.deposit_type, r.deposit_value)?,
            allow_full_payment: r.allow_full_payment,
            requires_approval: r.requires_approval,
            requires_age_consent: r.requires_age_consent,
            allows_reference_images: r.allows_reference_images,
            may_collect_sensitive_data: r.may_collect_sensitive_data,
        }
    }};
}

macro_rules! requirement {
    ($r:expr) => {
        Ok::<_, AppError>(Requirement {
            resource_type: parse(&$r.resource_type)?,
            resource_id: $r.resource_id.map(ResourceId::from_uuid),
            quantity: unsigned($r.quantity)?,
        })
    };
}

macro_rules! resource {
    ($r:expr) => {
        Ok::<_, AppError>(Resource {
            id: ResourceId::from_uuid($r.id),
            resource_type: parse(&$r.resource_type)?,
            mode: parse(&$r.allocation_mode)?,
            capacity: unsigned($r.max_capacity)?,
            assigned_member: $r.assigned_member_id.map(MemberId::from_uuid),
            active: $r.is_active,
        })
    };
}

macro_rules! rule {
    ($r:expr) => {
        Ok::<_, AppError>(ResourceRule {
            resource_id: $r.resource_id.map(ResourceId::from_uuid),
            rule: AvailabilityRule {
                rule_type: parse(&$r.rule_type)?,
                day_of_week: u8::try_from($r.day_of_week).map_err(|_| corrupt("day"))?,
                local_start: $r.local_start.to_jiff(),
                local_end: $r.local_end.to_jiff(),
                valid_from: $r.valid_from.map(jiff_sqlx::Date::to_jiff),
                valid_until: $r.valid_until.map(jiff_sqlx::Date::to_jiff),
            },
        })
    };
}

macro_rules! booking_record {
    ($r:expr) => {
        Ok::<_, AppError>(BookingRecord {
            id: BookingId::from_uuid($r.id),
            tenant_id: TenantId::from_uuid($r.tenant_id),
            customer_id: $r.customer_id.map(CustomerId::from_uuid),
            service_id: ServiceId::from_uuid($r.service_id),
            status: parse(&$r.status)?,
            service: time_range($r.starts_at.to_jiff(), $r.ends_at.to_jiff())?,
            hold_expires_at: $r.hold_expires_at.map(jiff_sqlx::Timestamp::to_jiff),
            total_price_clp: $r.total_price_clp,
            amount_due_now_clp: $r.amount_due_now_clp,
        })
    };
}

pub(crate) use booking_record;

macro_rules! reschedule_record {
    ($r:expr) => {
        Ok::<_, AppError>(RescheduleRecord {
            id: RescheduleRequestId::from_uuid($r.id),
            booking_id: BookingId::from_uuid($r.booking_id),
            origin: parse(&$r.origin)?,
            proposed: time_range($r.starts_at.to_jiff(), $r.ends_at.to_jiff())?,
            proposed_resources: $r
                .proposed_resource_ids
                .into_iter()
                .map(ResourceId::from_uuid)
                .collect(),
            status: parse(&$r.status)?,
        })
    };
}

pub(crate) use reschedule_record;

impl PgBookingTx {
    pub(crate) fn tenant(&self) -> Result<Uuid, AppError> {
        self.tenant
            .map(TenantId::as_uuid)
            .ok_or_else(|| corrupt("tenant_context"))
    }
}

impl BookingStore for PgBookingStore {
    type Tx = PgBookingTx;

    async fn begin(&self, context: TxContext) -> Result<PgBookingTx, AppError> {
        let (scope, tenant) = match context {
            TxContext::Create {
                tenant_id,
                booking_id,
                customer_id,
            } => (
                Scope::Create {
                    tenant_id,
                    booking_id,
                    customer_id,
                },
                Some(tenant_id),
            ),
            TxContext::Member { account_id, staff } => (
                Scope::Tenant {
                    tenant_id: staff.tenant_id,
                    account_id,
                    member_id: staff.member_id,
                    role: staff.role,
                    can_approve: staff.can_approve,
                },
                Some(staff.tenant_id),
            ),
            TxContext::Guest {
                tenant_id,
                booking_id,
            } => (
                Scope::Guest {
                    tenant_id,
                    booking_id,
                },
                Some(tenant_id),
            ),
            TxContext::Customer {
                account_id,
                customer_id,
            } => (
                Scope::Customer {
                    account_id,
                    customer_id,
                },
                None,
            ),
            TxContext::Worker { tenant_id } => (Scope::Worker { tenant_id }, Some(tenant_id)),
            TxContext::BreakGlass {
                account_id,
                tenant_id,
                grant_id,
            } => (
                Scope::BreakGlass {
                    account_id,
                    tenant_id,
                    grant_id,
                },
                Some(tenant_id),
            ),
            TxContext::System => (Scope::System, None),
            TxContext::Platform { account_id } => (Scope::Platform { account_id }, None),
        };
        let tx = ScopedTx::begin(&self.pool, scope)
            .await
            .map_err(app_error)?;
        Ok(PgBookingTx {
            tx,
            tenant,
            expired: Vec::new(),
        })
    }

    async fn public_tenant(&self, slug: &str) -> Result<Option<TenantId>, AppError> {
        let id = sqlx::query_scalar!(
            r#"SELECT id AS "id!" FROM get_public_tenant_by_slug($1)"#,
            slug,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(app_error)?;
        Ok(id.map(TenantId::from_uuid))
    }

    async fn public_schedule(
        &self,
        tenant: TenantId,
        service: ServiceId,
        window: TimeRange,
    ) -> Result<Option<PublicSchedule>, AppError> {
        let tenant_id = tenant.as_uuid();
        let mut tx = self.pool.begin().await.map_err(app_error)?;
        // Todas las lecturas ven la misma foto.
        sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(app_error)?;
        let Some(timing) = sqlx::query!(
            r#"SELECT timezone AS "timezone!", buffer_before_min AS "before!",
                      buffer_after_min AS "after!" FROM public_tenant_timing($1)"#,
            tenant_id,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?
        else {
            return Ok(None);
        };
        let Some(row) = sqlx::query!(
            r#"SELECT id AS "id!", name AS "name!", duration_mode AS "duration_mode!",
                      min_duration_min AS "min_duration_min!",
                      max_duration_min AS "max_duration_min!", step_min AS "step_min!",
                      buffer_before_min, buffer_after_min, price_clp AS "price_clp!",
                      deposit_type AS "deposit_type!", deposit_value AS "deposit_value!",
                      allow_full_payment AS "allow_full_payment!",
                      requires_approval AS "requires_approval!",
                      requires_age_consent AS "requires_age_consent!",
                      allows_reference_images AS "allows_reference_images!",
                      may_collect_sensitive_data AS "may_collect_sensitive_data!"
                 FROM public_service_config($1, $2)"#,
            tenant_id,
            service.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?
        else {
            return Ok(None);
        };
        let config = service_config!(row);
        let addons = sqlx::query!(
            r#"SELECT id AS "id!", name AS "name!", duration_delta_min AS "duration!",
                      price_delta_clp AS "price!"
                 FROM public_service_addons WHERE tenant_id = $1 AND service_id = $2"#,
            tenant_id,
            service.as_uuid(),
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(AddonConfig {
                id: AddonId::from_uuid(r.id),
                name: r.name,
                duration_delta_min: unsigned(r.duration)?,
                price_delta_clp: r.price,
            })
        })
        .collect::<Result<_, AppError>>()?;
        let requirements = sqlx::query!(
            r#"SELECT resource_type AS "resource_type!", resource_id, quantity AS "quantity!"
                 FROM public_service_requirements($1, $2)"#,
            tenant_id,
            service.as_uuid(),
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| requirement!(r))
        .collect::<Result<_, _>>()?;
        let resources = sqlx::query!(
            r#"SELECT id AS "id!", resource_type AS "resource_type!",
                      allocation_mode AS "allocation_mode!", max_capacity AS "max_capacity!",
                      NULL::uuid AS assigned_member_id, true AS "is_active!"
                 FROM public_agenda_resources($1)"#,
            tenant_id,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| resource!(r))
        .collect::<Result<_, _>>()?;
        let rules = sqlx::query!(
            r#"SELECT resource_id, rule_type AS "rule_type!", day_of_week AS "day_of_week!",
                      local_start AS "local_start!: jiff_sqlx::Time",
                      local_end AS "local_end!: jiff_sqlx::Time",
                      valid_from AS "valid_from: jiff_sqlx::Date",
                      valid_until AS "valid_until: jiff_sqlx::Date"
                 FROM public_agenda_rules($1)"#,
            tenant_id,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| rule!(r))
        .collect::<Result<_, _>>()?;
        let mut agenda = Agenda {
            resources,
            rules,
            ..Agenda::default()
        };
        let busy = sqlx::query!(
            r#"SELECT resource_id, starts_at AS "starts_at!: jiff_sqlx::Timestamp",
                      ends_at AS "ends_at!: jiff_sqlx::Timestamp", seats
                 FROM public_agenda_busy($1, $2, $3)"#,
            tenant_id,
            window.start().to_sqlx() as _,
            window.end().to_sqlx() as _,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?;
        for r in busy {
            let range = time_range(r.starts_at.to_jiff(), r.ends_at.to_jiff())?;
            let resource_id = r.resource_id.map(ResourceId::from_uuid);
            match (resource_id, r.seats) {
                (Some(resource_id), Some(seats)) => agenda.occupancy.push(Occupancy {
                    resource_id,
                    range,
                    seats: unsigned(seats)?,
                }),
                _ => agenda.blocks.push(Block { resource_id, range }),
            }
        }
        Ok(Some(PublicSchedule {
            timezone: timing.timezone,
            buffers: Buffers {
                before_min: unsigned(timing.before)?,
                after_min: unsigned(timing.after)?,
            },
            service: config,
            addons,
            requirements,
            agenda,
        }))
    }

    async fn public_menu(&self, tenant: TenantId) -> Result<Option<PublicMenu>, AppError> {
        let Some(tenant_name) = sqlx::query_scalar!(
            r#"SELECT name AS "name!" FROM public_tenant_catalog WHERE id = $1"#,
            tenant.as_uuid(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(app_error)?
        else {
            return Ok(None);
        };
        let services = sqlx::query!(
            r#"SELECT id AS "id!", name AS "name!", price_clp AS "price_clp!",
                      duration_mode AS "duration_mode!", min_duration_min AS "min!",
                      max_duration_min AS "max!", step_min AS "step!"
                 FROM public_services WHERE tenant_id = $1 ORDER BY name, id"#,
            tenant.as_uuid(),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(MenuService {
                id: ServiceId::from_uuid(r.id),
                name: r.name,
                price_clp: r.price_clp,
                duration_mode: parse(&r.duration_mode)?,
                min_duration_min: unsigned(r.min)?,
                max_duration_min: unsigned(r.max)?,
                step_min: unsigned(r.step)?,
            })
        })
        .collect::<Result<_, AppError>>()?;
        Ok(Some(PublicMenu {
            tenant_name,
            services,
        }))
    }

    async fn whatsapp_bookings(
        &self,
        phone_bidx: [u8; 32],
    ) -> Result<Vec<(TenantId, BookingId)>, AppError> {
        let mut tx = ScopedTx::begin(&self.pool, Scope::System)
            .await
            .map_err(app_error)?;
        let rows = sqlx::query!(
            r#"SELECT tenant_id AS "tenant_id!", booking_id AS "booking_id!"
                 FROM app.whatsapp_bookings($1)"#,
            &phone_bidx[..],
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                (
                    TenantId::from_uuid(r.tenant_id),
                    BookingId::from_uuid(r.booking_id),
                )
            })
            .collect())
    }

    async fn schedule_availability(&self, horizon_days: u8) -> Result<(), AppError> {
        let mut tx = self.pool.begin().await.map_err(app_error)?;
        sqlx::query!("SELECT set_config('app.scope', 'system_worker', true)")
            .fetch_one(&mut *tx)
            .await
            .map_err(app_error)?;
        sqlx::query!(
            r#"SELECT app.schedule_availability($1) AS "done: String""#,
            i32::from(horizon_days),
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(app_error)?;
        tx.commit().await.map_err(app_error)
    }

    async fn tenants_with_due_availability(&self) -> Result<Vec<TenantId>, AppError> {
        let mut tx = self.pool.begin().await.map_err(app_error)?;
        sqlx::query!("SELECT set_config('app.scope', 'system_worker', true)")
            .fetch_one(&mut *tx)
            .await
            .map_err(app_error)?;
        let ids = sqlx::query_scalar!(
            r#"SELECT t AS "id!" FROM app.tenants_with_due_availability() AS t"#
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?;
        Ok(ids.into_iter().map(TenantId::from_uuid).collect())
    }

    async fn tenants_with_expirable_items(&self) -> Result<Vec<TenantId>, AppError> {
        let mut tx = self.pool.begin().await.map_err(app_error)?;
        sqlx::query!("SELECT set_config('app.scope', 'system_worker', true)")
            .fetch_one(&mut *tx)
            .await
            .map_err(app_error)?;
        let ids = sqlx::query_scalar!(
            r#"SELECT t AS "id!" FROM app.tenants_with_expirable_items() AS t"#
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?;
        Ok(ids.into_iter().map(TenantId::from_uuid).collect())
    }
}

impl BookingTx for PgBookingTx {
    async fn commit(mut self) -> Result<(), AppError> {
        for booking in std::mem::take(&mut self.expired) {
            let entry = AuditEntry {
                tenant_id: self.tenant,
                actor_type: ActorType::System,
                actor_id: None,
                break_glass_grant_id: None,
                action: "booking.expire",
                resource_type: "booking",
                resource_id: Some(booking),
                metadata: AuditMetadata::default(),
            };
            self.audit(&entry).await?;
        }
        self.tx.commit().await.map_err(app_error)
    }

    async fn tenant_settings(&mut self) -> Result<TenantSettings, AppError> {
        let tenant = self.tenant()?;
        let r = sqlx::query!(
            "SELECT timezone, default_buffer_before_min, default_buffer_after_min,
                    default_hold_minutes, approval_payment_ttl_hours
               FROM tenants WHERE id = $1",
            tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .ok_or(AppError::NotFound)?;
        Ok(TenantSettings {
            timezone: r.timezone,
            buffers: Buffers {
                before_min: unsigned(r.default_buffer_before_min)?,
                after_min: unsigned(r.default_buffer_after_min)?,
            },
            hold_minutes: unsigned(r.default_hold_minutes)?,
            approval_ttl_hours: unsigned(r.approval_payment_ttl_hours)?,
        })
    }

    async fn service(&mut self, id: ServiceId) -> Result<Option<ServiceConfig>, AppError> {
        let tenant = self.tenant()?;
        let row = sqlx::query!(
            "SELECT id, name, duration_mode, min_duration_min, max_duration_min, step_min,
                    buffer_before_min, buffer_after_min, price_clp, deposit_type, deposit_value,
                    allow_full_payment, requires_approval, requires_age_consent,
                    allows_reference_images, may_collect_sensitive_data
               FROM services WHERE tenant_id = $1 AND id = $2 AND is_active",
            tenant,
            id.as_uuid(),
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(match row {
            Some(row) => Some(service_config!(row)),
            None => None,
        })
    }

    async fn addons(&mut self, service: ServiceId) -> Result<Vec<AddonConfig>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            "SELECT id, name, duration_delta_min, price_delta_clp FROM service_addons
              WHERE tenant_id = $1 AND service_id = $2 AND is_active",
            tenant,
            service.as_uuid(),
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(AddonConfig {
                id: AddonId::from_uuid(r.id),
                name: r.name,
                duration_delta_min: unsigned(r.duration_delta_min)?,
                price_delta_clp: r.price_delta_clp,
            })
        })
        .collect()
    }

    async fn requirements(&mut self, service: ServiceId) -> Result<Vec<Requirement>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            "SELECT resource_type, resource_id, quantity FROM service_resource_requirements
              WHERE tenant_id = $1 AND service_id = $2",
            tenant,
            service.as_uuid(),
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| requirement!(r))
        .collect()
    }

    async fn active_requirements(&mut self) -> Result<Vec<(ServiceId, Requirement)>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            "SELECT q.service_id, q.resource_type, q.resource_id, q.quantity
               FROM service_resource_requirements q
               JOIN services s ON s.tenant_id = q.tenant_id AND s.id = q.service_id
              WHERE q.tenant_id = $1 AND s.is_active",
            tenant,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| Ok((ServiceId::from_uuid(r.service_id), requirement!(r)?)))
        .collect()
    }

    async fn expire_stale_holds(&mut self) -> Result<u32, AppError> {
        let ids = sqlx::query_scalar!(r#"SELECT app.expire_stale_holds() AS "id!""#)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(app_error)?;
        let count = u32::try_from(ids.len()).map_err(|_| corrupt("integer"))?;
        self.expired.extend(ids);
        Ok(count)
    }

    async fn lock_resources(&mut self, ids: &[ResourceId]) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        let ids: Vec<Uuid> = ids.iter().map(|id| id.as_uuid()).collect();
        sqlx::query!(
            "SELECT id FROM resources WHERE tenant_id = $1 AND id = ANY ($2)
              ORDER BY id FOR UPDATE",
            tenant,
            &ids,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn agenda(
        &mut self,
        window: TimeRange,
        ignoring: Option<BookingId>,
    ) -> Result<Agenda, AppError> {
        let tenant = self.tenant()?;
        let (from, to) = (window.start(), window.end());
        let resources = sqlx::query!(
            "SELECT id, resource_type, allocation_mode, max_capacity, assigned_member_id,
                    is_active FROM resources WHERE tenant_id = $1",
            tenant,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| resource!(r))
        .collect::<Result<_, _>>()?;
        let rules = sqlx::query!(
            r#"SELECT resource_id, rule_type, day_of_week,
                      local_start AS "local_start: jiff_sqlx::Time",
                      local_end AS "local_end: jiff_sqlx::Time",
                      valid_from AS "valid_from: jiff_sqlx::Date",
                      valid_until AS "valid_until: jiff_sqlx::Date"
                 FROM availability_rules WHERE tenant_id = $1 AND is_active"#,
            tenant,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| rule!(r))
        .collect::<Result<_, _>>()?;
        let blocks = sqlx::query!(
            r#"SELECT resource_id, lower(blocked_range) AS "starts_at!: jiff_sqlx::Timestamp",
                      upper(blocked_range) AS "ends_at!: jiff_sqlx::Timestamp"
                 FROM blackouts
                WHERE tenant_id = $1 AND blocked_range && tstzrange($2, $3)
                UNION ALL
               SELECT resource_id, lower(busy_range), upper(busy_range)
                 FROM external_busy_blocks
                WHERE tenant_id = $1 AND busy_range && tstzrange($2, $3)"#,
            tenant,
            from.to_sqlx() as _,
            to.to_sqlx() as _,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(Block {
                resource_id: r.resource_id.map(ResourceId::from_uuid),
                range: time_range(r.starts_at.to_jiff(), r.ends_at.to_jiff())?,
            })
        })
        .collect::<Result<_, AppError>>()?;
        let occupancy = sqlx::query!(
            r#"SELECT resource_id, seats_reserved,
                      lower(blocked_range) AS "starts_at!: jiff_sqlx::Timestamp",
                      upper(blocked_range) AS "ends_at!: jiff_sqlx::Timestamp"
                 FROM booking_allocations
                WHERE tenant_id = $1 AND holds_slot AND blocked_range && tstzrange($2, $3)
                  AND ($4::uuid IS NULL OR booking_id <> $4)"#,
            tenant,
            from.to_sqlx() as _,
            to.to_sqlx() as _,
            ignoring.map(BookingId::as_uuid),
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(Occupancy {
                resource_id: ResourceId::from_uuid(r.resource_id),
                range: time_range(r.starts_at.to_jiff(), r.ends_at.to_jiff())?,
                seats: unsigned(r.seats_reserved)?,
            })
        })
        .collect::<Result<_, AppError>>()?;
        Ok(Agenda {
            resources,
            rules,
            blocks,
            occupancy,
        })
    }

    async fn insert_key(&mut self, key: &WrappedKey) -> Result<(), AppError> {
        sqlx::query!(
            "INSERT INTO encryption_keys (id, scope_type, scope_id, kek_version, wrapped_dek,
                 algorithm) VALUES ($1, $2, $3, $4, $5, $6)",
            key.id.as_uuid(),
            key.scope.as_str(),
            key.scope_id,
            key.kek_version,
            key.wrapped,
            key.algorithm,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn is_booking_blocked(
        &mut self,
        email_bidx: Option<[u8; 32]>,
        phone_bidx: Option<[u8; 32]>,
    ) -> Result<bool, AppError> {
        sqlx::query_scalar!(
            r#"SELECT app.is_booking_blocked($1, $2) AS "blocked!""#,
            email_bidx.map(|h| h.to_vec()),
            phone_bidx.map(|h| h.to_vec()),
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(app_error)
    }

    async fn unpaid_whatsapp_bookings(&mut self, phone_bidx: [u8; 32]) -> Result<u32, AppError> {
        let count = sqlx::query_scalar!(
            r#"SELECT app.unpaid_whatsapp_bookings($1) AS "count!""#,
            &phone_bidx[..],
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(app_error)?;
        unsigned(count)
    }

    async fn reject_pending_reschedules(
        &mut self,
        booking: BookingId,
        reviewer: MemberId,
    ) -> Result<(), AppError> {
        sqlx::query!(
            "UPDATE reschedule_requests
                SET status = 'rejected', reviewed_by_member_id = $3, reviewed_at = now()
              WHERE tenant_id = $1 AND booking_id = $2 AND status = 'pending'",
            self.tenant()?,
            booking.as_uuid(),
            reviewer.as_uuid(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn customer_key(
        &mut self,
        customer: CustomerId,
        fresh: WrappedKey,
    ) -> Result<WrappedKey, AppError> {
        let tenant = self.tenant()?;
        let existing = linked_key(&mut self.tx, tenant, customer).await?;
        let shredded = match existing {
            Some(key) if key.wrapped.is_some() => return Ok(key),
            // Destruida por una supresión en este local: si vuelve a reservar, estrena clave.
            Some(key) => Some(key.id),
            None => None,
        };
        self.insert_key(&fresh).await?;
        if let Some(old) = shredded {
            sqlx::query!(
                "UPDATE tenant_customers SET key_id = $4, updated_at = now()
                  WHERE tenant_id = $1 AND customer_id = $2 AND key_id = $3",
                tenant,
                customer.as_uuid(),
                old.as_uuid(),
                fresh.id.as_uuid(),
            )
            .execute(&mut *self.tx)
            .await
            .map_err(app_error)?;
        } else {
            sqlx::query!(
                "INSERT INTO tenant_customers (tenant_id, customer_id, key_id)
                 VALUES ($1, $2, $3) ON CONFLICT (tenant_id, customer_id) DO NOTHING",
                tenant,
                customer.as_uuid(),
                fresh.id.as_uuid(),
            )
            .execute(&mut *self.tx)
            .await
            .map_err(app_error)?;
        }
        // Si otra petición lo creó antes, vale su clave.
        linked_key(&mut self.tx, tenant, customer)
            .await?
            .ok_or_else(|| corrupt("tenant_customer"))
    }

    async fn insert_booking(&mut self, b: &NewBooking) -> Result<(), AppError> {
        sqlx::query!(
            "INSERT INTO bookings (id, tenant_id, customer_id, subject_key_id, guest_name_enc,
                 guest_email_enc, guest_email_bidx, guest_phone_e164_enc, guest_phone_bidx,
                 channel, service_id, requested_start_at, requested_end_at, total_price_clp,
                 deposit_amount_clp, amount_due_now_clp, payment_mode, status, hold_expires_at,
                 manage_token_hash, customer_notes_enc, idempotency_key, manage_token_enc)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $23, $10, $11, $12, $13, $14, $15,
                 $16, $17, $18, $19, $20, $21, $22)",
            b.id.as_uuid(),
            b.tenant_id.as_uuid(),
            b.customer_id.map(CustomerId::as_uuid),
            b.subject_key,
            b.guest_name_enc,
            b.guest_email_enc,
            b.guest_email_bidx.map(|h| h.to_vec()),
            b.guest_phone_enc,
            b.guest_phone_bidx.map(|h| h.to_vec()),
            b.service_id.as_uuid(),
            b.service.start().to_sqlx() as _,
            b.service.end().to_sqlx() as _,
            b.total_price_clp,
            b.deposit_amount_clp,
            b.amount_due_now_clp,
            b.payment_mode.as_str(),
            b.status.as_str(),
            b.hold_expires_at.map(ToSqlx::to_sqlx) as _,
            &b.manage_token_hash[..],
            b.customer_notes_enc,
            b.idempotency_key,
            b.manage_token_enc,
            b.channel.as_str(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn insert_items(
        &mut self,
        booking: BookingId,
        items: &[NewItem],
    ) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        for item in items {
            sqlx::query!(
                "INSERT INTO booking_items (id, tenant_id, booking_id, item_type, source_id,
                     name_snapshot, duration_delta_min, price_delta_clp)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                Uuid::new_v4(),
                tenant,
                booking.as_uuid(),
                item.item_type,
                item.source_id,
                item.name_snapshot,
                signed(item.duration_delta_min)?,
                item.price_delta_clp,
            )
            .execute(&mut *self.tx)
            .await
            .map_err(app_error)?;
        }
        Ok(())
    }

    async fn insert_allocations(
        &mut self,
        booking: BookingId,
        allocations: &[NewAllocation],
    ) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        let mut savepoint = self.tx.begin().await.map_err(app_error)?;
        for a in allocations {
            let inserted = sqlx::query!(
                "INSERT INTO booking_allocations (id, tenant_id, booking_id, resource_id,
                     allocation_mode, service_range, blocked_range, seats_reserved, holds_slot)
                 VALUES ($1, $2, $3, $4, $5, tstzrange($6, $7), tstzrange($8, $9), $10, $11)",
                Uuid::new_v4(),
                tenant,
                booking.as_uuid(),
                a.resource_id.as_uuid(),
                a.mode.as_str(),
                a.service.start().to_sqlx() as _,
                a.service.end().to_sqlx() as _,
                a.blocked.start().to_sqlx() as _,
                a.blocked.end().to_sqlx() as _,
                signed(a.seats)?,
                a.holds_slot,
            )
            .execute(&mut *savepoint)
            .await;
            if let Err(error) = inserted {
                savepoint.rollback().await.map_err(app_error)?;
                return Err(app_error(error));
            }
        }
        savepoint.commit().await.map_err(app_error)
    }

    async fn insert_booking_consent(
        &mut self,
        booking: BookingId,
        c: &NewBookingConsent,
    ) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            "INSERT INTO booking_consents (id, tenant_id, booking_id, consent_type,
                 document_version, statement_text_sha256, key_id, accepted_by_name_enc,
                 client_ip_enc, user_agent_enc, declared_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())",
            c.id,
            tenant,
            booking.as_uuid(),
            c.consent_type.as_str(),
            c.document_version,
            &c.statement_sha256[..],
            c.key_id,
            c.accepted_by_name_enc,
            c.client_ip_enc,
            c.user_agent_enc,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn insert_privacy_consent(
        &mut self,
        booking: BookingId,
        c: &NewPrivacyConsent,
    ) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            "INSERT INTO privacy_consents (id, tenant_id, account_id, booking_id, purpose,
                 granted, policy_version, text_sha256, channel, recorded_at)
             VALUES ($1, $2, $3, $4, $5, true, $6, $7, $8, now())",
            Uuid::new_v4(),
            tenant,
            c.account_id.map(domain::AccountId::as_uuid),
            booking.as_uuid(),
            c.purpose.as_str(),
            c.policy_version,
            &c.text_sha256[..],
            c.channel.as_str(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn insert_note(&mut self, booking: BookingId, note: &NewNote) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            "INSERT INTO booking_sensitive_notes (id, tenant_id, booking_id, key_id, content_enc,
                 created_by_account_id) VALUES ($1, $2, $3, $4, $5, $6)",
            note.id,
            tenant,
            booking.as_uuid(),
            note.key_id,
            note.content_enc,
            note.created_by.map(domain::AccountId::as_uuid),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn booking(
        &mut self,
        id: BookingId,
        for_update: bool,
    ) -> Result<Option<BookingRecord>, AppError> {
        if for_update {
            sqlx::query!(
                "SELECT id FROM bookings WHERE id = $1 FOR UPDATE",
                id.as_uuid()
            )
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(app_error)?;
        }
        sqlx::query!(
            r#"SELECT id, tenant_id, customer_id, service_id, status,
                      requested_start_at AS "starts_at: jiff_sqlx::Timestamp",
                      requested_end_at AS "ends_at: jiff_sqlx::Timestamp",
                      hold_expires_at AS "hold_expires_at: jiff_sqlx::Timestamp",
                      total_price_clp, amount_due_now_clp
                 FROM bookings WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2)"#,
            id.as_uuid(),
            self.tenant.map(TenantId::as_uuid),
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .map(|r| booking_record!(r))
        .transpose()
    }

    async fn bookings(
        &mut self,
        window: TimeRange,
        after: Option<BookingId>,
    ) -> Result<Vec<BookingRecord>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            r#"SELECT id, tenant_id, customer_id, service_id, status,
                      requested_start_at AS "starts_at: jiff_sqlx::Timestamp",
                      requested_end_at AS "ends_at: jiff_sqlx::Timestamp",
                      hold_expires_at AS "hold_expires_at: jiff_sqlx::Timestamp",
                      total_price_clp, amount_due_now_clp
                 FROM bookings
                WHERE tenant_id = $1 AND requested_end_at > $2 AND requested_start_at < $3
                  AND ($4::uuid IS NULL OR (requested_start_at, id) >
                       (SELECT p.requested_start_at, p.id FROM bookings p WHERE p.id = $4))
                ORDER BY requested_start_at, id LIMIT 500"#,
            tenant,
            window.start().to_sqlx() as _,
            window.end().to_sqlx() as _,
            after.map(BookingId::as_uuid),
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| booking_record!(r))
        .collect()
    }

    async fn allocations(&mut self, booking: BookingId) -> Result<Vec<AllocationView>, AppError> {
        sqlx::query!(
            r#"SELECT a.resource_id, r.assigned_member_id AS "assigned_member_id?",
                      a.allocation_mode, a.seats_reserved, a.released_reason,
                      lower(a.service_range) AS "service_from!: jiff_sqlx::Timestamp",
                      upper(a.service_range) AS "service_to!: jiff_sqlx::Timestamp",
                      lower(a.blocked_range) AS "blocked_from!: jiff_sqlx::Timestamp",
                      upper(a.blocked_range) AS "blocked_to!: jiff_sqlx::Timestamp"
                 FROM booking_allocations a
                 LEFT JOIN resources r ON r.tenant_id = a.tenant_id AND r.id = a.resource_id
                WHERE a.booking_id = $1
                ORDER BY a.resource_id"#,
            booking.as_uuid(),
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(AllocationView {
                resource_id: ResourceId::from_uuid(r.resource_id),
                assigned_member: r.assigned_member_id.map(MemberId::from_uuid),
                mode: parse(&r.allocation_mode)?,
                service: time_range(r.service_from.to_jiff(), r.service_to.to_jiff())?,
                blocked: time_range(r.blocked_from.to_jiff(), r.blocked_to.to_jiff())?,
                seats: unsigned(r.seats_reserved)?,
                released_reason: r.released_reason,
            })
        })
        .collect()
    }

    async fn live_allocation_count(&mut self, booking: BookingId) -> Result<u64, AppError> {
        let count = sqlx::query_scalar!(
            r#"SELECT app.live_allocation_count($1) AS "count!""#,
            booking.as_uuid(),
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(app_error)?;
        u64::try_from(count).map_err(|_| corrupt("count"))
    }

    async fn hold_tentative(&mut self, booking: BookingId) -> Result<u64, AppError> {
        let done = sqlx::query!(
            "UPDATE booking_allocations SET holds_slot = true
              WHERE tenant_id = $1 AND booking_id = $2 AND released_at IS NULL AND NOT holds_slot",
            self.tenant()?,
            booking.as_uuid(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(done.rows_affected())
    }

    async fn release_for_reschedule(&mut self, booking: BookingId) -> Result<u64, AppError> {
        let done = sqlx::query!(
            "UPDATE booking_allocations
                SET holds_slot = false, released_at = now(), released_reason = 'rescheduled'
              WHERE tenant_id = $1 AND booking_id = $2 AND released_at IS NULL",
            self.tenant()?,
            booking.as_uuid(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(done.rows_affected())
    }

    async fn update_booking(
        &mut self,
        id: BookingId,
        update: &BookingUpdate,
    ) -> Result<(), AppError> {
        let done = sqlx::query!(
            "UPDATE bookings
                SET status = $3, hold_expires_at = $4,
                    approved_by_member_id = COALESCE($5, approved_by_member_id),
                    requested_start_at = $6, requested_end_at = $7, updated_at = now()
              WHERE tenant_id = $1 AND id = $2",
            self.tenant()?,
            id.as_uuid(),
            update.status.as_str(),
            update.hold_expires_at.map(ToSqlx::to_sqlx) as _,
            update.approved_by.map(MemberId::as_uuid),
            update.service.start().to_sqlx() as _,
            update.service.end().to_sqlx() as _,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        if done.rows_affected() == 1 {
            Ok(())
        } else {
            Err(domain::rbac::AccessError::Forbidden.into())
        }
    }

    async fn has_refund(&mut self, booking: BookingId) -> Result<bool, AppError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM refund_records WHERE booking_id = $1) AS "found!""#,
            booking.as_uuid(),
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(app_error)
    }

    async fn reschedule(
        &mut self,
        id: RescheduleRequestId,
    ) -> Result<Option<RescheduleRecord>, AppError> {
        sqlx::query!(
            r#"SELECT id, booking_id, origin, proposed_resource_ids, status,
                      proposed_start_at AS "starts_at: jiff_sqlx::Timestamp",
                      proposed_end_at AS "ends_at: jiff_sqlx::Timestamp"
                 FROM reschedule_requests
                WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2)"#,
            id.as_uuid(),
            self.tenant.map(TenantId::as_uuid),
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(app_error)?
        .map(|r| reschedule_record!(r))
        .transpose()
    }

    async fn pending_reschedules(
        &mut self,
        after: Option<Uuid>,
    ) -> Result<Vec<RescheduleRecord>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            r#"SELECT id, booking_id, origin, proposed_resource_ids, status,
                      proposed_start_at AS "starts_at: jiff_sqlx::Timestamp",
                      proposed_end_at AS "ends_at: jiff_sqlx::Timestamp"
                 FROM reschedule_requests
                WHERE tenant_id = $1 AND status = 'pending'
                  AND ($2::uuid IS NULL OR (created_at, id) >
                       (SELECT p.created_at, p.id FROM reschedule_requests p WHERE p.id = $2))
                ORDER BY created_at, id LIMIT 500"#,
            tenant,
            after,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| reschedule_record!(r))
        .collect()
    }

    async fn insert_reschedule(&mut self, request: &NewReschedule) -> Result<(), AppError> {
        let r = &request.record;
        let resources: Vec<Uuid> = r.proposed_resources.iter().map(|id| id.as_uuid()).collect();
        let reviewed = (r.status != RescheduleRequestStatus::Pending)
            .then_some(request.member)
            .flatten();
        sqlx::query!(
            "INSERT INTO reschedule_requests (id, tenant_id, booking_id, origin,
                 proposed_start_at, proposed_end_at, proposed_resource_ids, reason, status,
                 requested_by_customer_id, requested_by_member_id, reviewed_by_member_id,
                 reviewed_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                 CASE WHEN $12::uuid IS NULL THEN NULL ELSE now() END)",
            r.id.as_uuid(),
            request.tenant_id.as_uuid(),
            r.booking_id.as_uuid(),
            r.origin.as_str(),
            r.proposed.start().to_sqlx() as _,
            r.proposed.end().to_sqlx() as _,
            &resources,
            request.reason,
            r.status.as_str(),
            request.requested_by_customer.map(CustomerId::as_uuid),
            request.member.map(MemberId::as_uuid),
            reviewed.map(MemberId::as_uuid),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn close_reschedule(
        &mut self,
        id: RescheduleRequestId,
        status: RescheduleRequestStatus,
        reviewer: Option<MemberId>,
    ) -> Result<bool, AppError> {
        let done = sqlx::query!(
            "UPDATE reschedule_requests
                SET status = $2,
                    reviewed_by_member_id = COALESCE($3, reviewed_by_member_id),
                    reviewed_at = CASE WHEN $3::uuid IS NULL THEN reviewed_at ELSE now() END
              WHERE id = $1 AND status = 'pending'",
            id.as_uuid(),
            status.as_str(),
            reviewer.map(MemberId::as_uuid),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(done.rows_affected() == 1)
    }

    async fn expire_reschedules(&mut self) -> Result<u64, AppError> {
        let done = sqlx::query!(
            "UPDATE reschedule_requests SET status = 'expired'
              WHERE tenant_id = $1 AND status = 'pending' AND proposed_start_at <= now()",
            self.tenant()?,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(done.rows_affected())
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

    async fn sensitive_notes(&mut self, booking: BookingId) -> Result<Vec<SealedNote>, AppError> {
        sqlx::query!(
            r#"SELECT n.id, n.content_enc AS "content_enc!", k.id AS key_id, k.scope_type,
                      k.scope_id, k.kek_version, k.algorithm, k.wrapped_dek
                 FROM booking_sensitive_notes n JOIN encryption_keys k ON k.id = n.key_id
                WHERE n.booking_id = $1 AND n.content_enc IS NOT NULL AND k.wrapped_dek IS NOT NULL
                ORDER BY n.created_at, n.id"#,
            booking.as_uuid(),
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| {
            Ok(SealedNote {
                id: r.id,
                key: WrappedKey {
                    id: EncryptionKeyId::from_uuid(r.key_id),
                    scope: scope_of_key(Some(r.scope_type.as_str()))?,
                    scope_id: r.scope_id,
                    kek_version: r.kek_version,
                    algorithm: r.algorithm,
                    wrapped: r.wrapped_dek,
                },
                content_enc: r.content_enc,
            })
        })
        .collect()
    }

    async fn claim_availability(&mut self, worker: &str) -> Result<bool, AppError> {
        let tenant = self.tenant()?;
        let done = sqlx::query!(
            "UPDATE outbox_jobs
                SET status = 'processing', locked_at = now(), locked_by = $2,
                    attempts = attempts + 1, updated_at = now()
              WHERE id IN (
                    SELECT id FROM outbox_jobs
                     WHERE tenant_id = $1 AND job_type = 'availability.recompute'
                       AND ((status = 'pending' AND run_at <= now())
                            OR (status = 'processing'
                                AND locked_at < now() - interval '5 minutes'))
                       FOR UPDATE SKIP LOCKED)",
            tenant,
            worker,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(done.rows_affected() > 0)
    }

    async fn finish_availability(&mut self, worker: &str) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            "UPDATE outbox_jobs
                SET status = 'done', locked_at = NULL, locked_by = NULL, updated_at = now()
              WHERE tenant_id = $1 AND job_type = 'availability.recompute'
                AND status = 'processing' AND locked_by = $2",
            tenant,
            worker,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn fail_availability(&mut self, worker: &str, error: &str) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            "UPDATE outbox_jobs
                SET status = CASE WHEN attempts >= max_attempts THEN 'dead_letter'
                                  ELSE 'pending' END,
                    run_at = now() + attempts * interval '1 minute', last_error = $3,
                    locked_at = NULL, locked_by = NULL, updated_at = now()
              WHERE tenant_id = $1 AND job_type = 'availability.recompute'
                AND status = 'processing' AND locked_by = $2",
            tenant,
            worker,
            error,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn lock_availability(&mut self) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            r#"SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 0))::text AS "done""#,
            tenant,
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }

    async fn active_services(&mut self) -> Result<Vec<ServiceConfig>, AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            "SELECT * FROM services WHERE tenant_id = $1 AND is_active ORDER BY id",
            tenant,
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|row| Ok(service_config!(row)))
        .collect()
    }

    async fn replace_next_availability(
        &mut self,
        days: &[(Date, Option<Timestamp>)],
    ) -> Result<(), AppError> {
        let tenant = self.tenant()?;
        sqlx::query!(
            "DELETE FROM tenant_next_availability WHERE tenant_id = $1",
            tenant,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        for (date, earliest) in days {
            sqlx::query!(
                "INSERT INTO tenant_next_availability
                     (tenant_id, local_date, has_available_slot, earliest_slot_at, updated_at)
                 VALUES ($1, $2, $3, $4, now())",
                tenant,
                date.to_sqlx() as _,
                earliest.is_some(),
                earliest.map(ToSqlx::to_sqlx) as _,
            )
            .execute(&mut *self.tx)
            .await
            .map_err(app_error)?;
        }
        Ok(())
    }

    async fn audit(&mut self, entry: &AuditEntry) -> Result<(), AppError> {
        audit::append(&mut self.tx, entry)
            .await
            .map_err(app_error)?;
        Ok(())
    }

    async fn enqueue(
        &mut self,
        tenant: TenantId,
        job_type: &'static str,
        entity: Uuid,
    ) -> Result<(), AppError> {
        sqlx::query!(
            "INSERT INTO outbox_jobs (id, tenant_id, job_type, dedupe_key, payload, status,
                 run_at) VALUES ($1, $2, $3, $4, $5, 'pending', now())",
            Uuid::new_v4(),
            tenant.as_uuid(),
            job_type,
            format!("{job_type}:{entity}:{}", Uuid::new_v4()),
            json!({ "tenant_id": tenant.to_string(), "id": entity.to_string() }),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(app_error)?;
        Ok(())
    }
}

pub(crate) fn scope_of_key(value: Option<&str>) -> Result<KeyScope, AppError> {
    value.map_or_else(|| Err(corrupt("scope_type")), parse)
}

async fn linked_key(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    customer: CustomerId,
) -> Result<Option<WrappedKey>, AppError> {
    sqlx::query!(
        "SELECT k.id, k.scope_type, k.scope_id, k.kek_version, k.algorithm, k.wrapped_dek
           FROM tenant_customers c JOIN encryption_keys k ON k.id = c.key_id
          WHERE c.tenant_id = $1 AND c.customer_id = $2",
        tenant,
        customer.as_uuid(),
    )
    .fetch_optional(conn)
    .await
    .map_err(app_error)?
    .map(|r| {
        Ok(WrappedKey {
            id: EncryptionKeyId::from_uuid(r.id),
            scope: scope_of_key(Some(r.scope_type.as_str()))?,
            scope_id: r.scope_id,
            kek_version: r.kek_version,
            algorithm: r.algorithm,
            wrapped: r.wrapped_dek,
        })
    })
    .transpose()
}
