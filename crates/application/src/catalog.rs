//! `CatalogService`: catálogo y agenda del local (`CatalogWrite` / `ScheduleWrite`).

use std::{future::Future, sync::Arc};

use domain::{
    MemberId, ResourceId, ServiceId,
    money::{Clp, DepositRule},
    rbac::{Actor, Permission, Target, authorize},
    slots::{RuleType, TimeRange},
    types::{AllocationMode, DurationMode, ResourceType},
};
use jiff::civil::{Date, Time};
use uuid::Uuid;

use crate::{
    AppError,
    booking::{member_entry, member_of},
    ports::{Principal, StaffContext},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceData {
    pub resource_type: ResourceType,
    pub public_name: String,
    pub public_avatar_url: Option<String>,
    pub allocation_mode: AllocationMode,
    pub max_capacity: u32,
    pub assigned_member_id: Option<MemberId>,
    pub is_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceData {
    pub name: String,
    pub description: String,
    pub duration_mode: DurationMode,
    pub min_duration_min: u32,
    pub max_duration_min: u32,
    pub step_min: u32,
    pub buffer_before_min: Option<u32>,
    pub buffer_after_min: Option<u32>,
    pub price_clp: i64,
    /// `fixed_clp` o `percentage`, según `deposit_is_percentage`.
    pub deposit_is_percentage: bool,
    pub deposit_value: i64,
    pub allow_full_payment: bool,
    pub requires_approval: bool,
    pub requires_age_consent: bool,
    pub allows_reference_images: bool,
    pub max_reference_images: u32,
    pub may_collect_sensitive_data: bool,
    pub is_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddonData {
    pub service_id: ServiceId,
    pub name: String,
    pub duration_delta_min: u32,
    pub price_delta_clp: i64,
    pub is_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequirementData {
    pub service_id: ServiceId,
    pub resource_type: ResourceType,
    pub resource_id: Option<ResourceId>,
    pub quantity: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleData {
    pub resource_id: Option<ResourceId>,
    pub rule_type: RuleType,
    pub day_of_week: u8,
    pub local_start: Time,
    pub local_end: Time,
    pub valid_from: Option<Date>,
    pub valid_until: Option<Date>,
    pub is_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackoutData {
    pub resource_id: Option<ResourceId>,
    pub range: TimeRange,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogKind {
    Resource,
    Service,
    Addon,
    Requirement,
    Rule,
    Blackout,
}

impl CatalogKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resource => "resource",
            Self::Service => "service",
            Self::Addon => "service_addon",
            Self::Requirement => "service_resource_requirement",
            Self::Rule => "availability_rule",
            Self::Blackout => "blackout",
        }
    }

    const fn permission(self) -> Permission {
        match self {
            Self::Resource | Self::Service | Self::Addon | Self::Requirement => {
                Permission::CatalogWrite
            }
            Self::Rule | Self::Blackout => Permission::ScheduleWrite,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogItem {
    Resource(ResourceData),
    Service(ServiceData),
    Addon(AddonData),
    Requirement(RequirementData),
    Rule(RuleData),
    Blackout(BlackoutData),
}

impl CatalogItem {
    #[must_use]
    pub const fn kind(&self) -> CatalogKind {
        match self {
            Self::Resource(_) => CatalogKind::Resource,
            Self::Service(_) => CatalogKind::Service,
            Self::Addon(_) => CatalogKind::Addon,
            Self::Requirement(_) => CatalogKind::Requirement,
            Self::Rule(_) => CatalogKind::Rule,
            Self::Blackout(_) => CatalogKind::Blackout,
        }
    }

    /// Lo que los `CHECK` de la base no cubren o conviene rechazar antes.
    fn validate(&self) -> Result<(), AppError> {
        let text =
            |value: &str, max: usize| !value.trim().is_empty() && value.chars().count() <= max;
        let minutes = |value: u32| value <= 24 * 60;
        let (ok, field) = match self {
            Self::Resource(r) => (
                text(&r.public_name, 120) && (1..=500).contains(&r.max_capacity),
                "resource",
            ),
            Self::Service(s) => (
                text(&s.name, 120)
                    && s.description.chars().count() <= 2_000
                    && (1..=24 * 60).contains(&s.max_duration_min)
                    && minutes(s.step_min)
                    && s.buffer_before_min.is_none_or(minutes)
                    && s.buffer_after_min.is_none_or(minutes)
                    && (0..=1_000_000_000).contains(&s.price_clp),
                "service",
            ),
            Self::Addon(a) => (
                text(&a.name, 120)
                    && minutes(a.duration_delta_min)
                    && (0..=1_000_000_000).contains(&a.price_delta_clp),
                "addon",
            ),
            Self::Requirement(r) => ((1..=20).contains(&r.quantity), "quantity"),
            Self::Rule(r) => (r.day_of_week <= 6 && r.local_end > r.local_start, "rule"),
            Self::Blackout(b) => (b.reason.chars().count() <= 500, "reason"),
        };
        if !ok {
            return Err(AppError::InvalidInput(field));
        }
        if let Self::Service(s) = self {
            let rule = if s.deposit_is_percentage {
                u8::try_from(s.deposit_value)
                    .map(DepositRule::Percentage)
                    .map_err(|_| AppError::InvalidInput("deposit_value"))?
            } else {
                DepositRule::Fixed(Clp::new(s.deposit_value)?)
            };
            rule.check(Clp::new(s.price_clp)?)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CatalogContext {
    pub account_id: domain::AccountId,
    pub staff: StaffContext,
}

/// Cada método es una transacción con el contexto RLS del integrante.
pub trait CatalogStore: Send + Sync + 'static {
    fn list(
        &self,
        context: CatalogContext,
        kind: CatalogKind,
    ) -> impl Future<Output = Result<Vec<(Uuid, CatalogItem)>, AppError>> + Send;
    fn get(
        &self,
        context: CatalogContext,
        kind: CatalogKind,
        id: Uuid,
    ) -> impl Future<Output = Result<Option<CatalogItem>, AppError>> + Send;
    /// Alta (`update = false`) o reemplazo, con su evento de auditoría. `false` = no existe.
    fn save(
        &self,
        context: CatalogContext,
        id: Uuid,
        item: CatalogItem,
        update: bool,
        audit: crate::audit::AuditEntry,
    ) -> impl Future<Output = Result<bool, AppError>> + Send;
    /// Baja lógica donde la tabla lo admite; física en requisitos y bloqueos.
    fn delete(
        &self,
        context: CatalogContext,
        kind: CatalogKind,
        id: Uuid,
        audit: crate::audit::AuditEntry,
    ) -> impl Future<Output = Result<bool, AppError>> + Send;
    fn assigned_member(
        &self,
        context: CatalogContext,
        resource: ResourceId,
    ) -> impl Future<Output = Result<Option<MemberId>, AppError>> + Send;
}

pub struct CatalogService<S> {
    store: Arc<S>,
}

impl<S> Clone for CatalogService<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
        }
    }
}

fn context_of(principal: &Principal) -> Result<(CatalogContext, Actor), AppError> {
    let (staff, actor) = member_of(principal)?;
    Ok((
        CatalogContext {
            account_id: principal.account_id,
            staff,
        },
        actor,
    ))
}

impl<S: CatalogStore> CatalogService<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    /// Un `staff` solo gestiona bloqueos sobre sus propios recursos.
    async fn check(
        &self,
        context: CatalogContext,
        actor: &Actor,
        item: &CatalogItem,
    ) -> Result<(), AppError> {
        let blackout_member = match item {
            CatalogItem::Blackout(BlackoutData {
                resource_id: Some(resource),
                ..
            }) => self.store.assigned_member(context, *resource).await?,
            CatalogItem::Blackout(_)
            | CatalogItem::Resource(_)
            | CatalogItem::Service(_)
            | CatalogItem::Addon(_)
            | CatalogItem::Requirement(_)
            | CatalogItem::Rule(_) => None,
        };
        let target = Target {
            tenant_id: Some(context.staff.tenant_id),
            blackout_member,
            ..Target::default()
        };
        authorize(actor, item.kind().permission(), &target)?;
        Ok(())
    }

    pub async fn list(
        &self,
        principal: &Principal,
        kind: CatalogKind,
    ) -> Result<Vec<(Uuid, CatalogItem)>, AppError> {
        let (context, _) = context_of(principal)?;
        self.store.list(context, kind).await
    }

    pub async fn create(&self, principal: &Principal, item: CatalogItem) -> Result<Uuid, AppError> {
        let (context, actor) = context_of(principal)?;
        item.validate()?;
        self.check(context, &actor, &item).await?;
        let id = Uuid::new_v4();
        let audit = member_entry(
            principal,
            context.staff.tenant_id,
            "catalog.create",
            item.kind().as_str(),
            id,
        );
        self.store.save(context, id, item, false, audit).await?;
        Ok(id)
    }

    pub async fn update(
        &self,
        principal: &Principal,
        id: Uuid,
        item: CatalogItem,
    ) -> Result<(), AppError> {
        let (context, actor) = context_of(principal)?;
        item.validate()?;
        let current = self
            .store
            .get(context, item.kind(), id)
            .await?
            .ok_or(AppError::NotFound)?;
        self.check(context, &actor, &current).await?;
        self.check(context, &actor, &item).await?;
        // Las asignaciones ya hechas copian el modo del recurso: cambiarlo las dejaría
        // fuera de la restricción que las protege.
        if let (CatalogItem::Resource(old), CatalogItem::Resource(new)) = (&current, &item)
            && (old.allocation_mode != new.allocation_mode
                || old.resource_type != new.resource_type)
        {
            return Err(AppError::InvalidInput(
                "resource_type y allocation_mode no se modifican",
            ));
        }
        let audit = member_entry(
            principal,
            context.staff.tenant_id,
            "catalog.update",
            item.kind().as_str(),
            id,
        );
        if self.store.save(context, id, item, true, audit).await? {
            Ok(())
        } else {
            Err(AppError::NotFound)
        }
    }

    pub async fn delete(
        &self,
        principal: &Principal,
        kind: CatalogKind,
        id: Uuid,
    ) -> Result<(), AppError> {
        let (context, actor) = context_of(principal)?;
        let current = self
            .store
            .get(context, kind, id)
            .await?
            .ok_or(AppError::NotFound)?;
        self.check(context, &actor, &current).await?;
        let audit = member_entry(
            principal,
            context.staff.tenant_id,
            "catalog.delete",
            kind.as_str(),
            id,
        );
        if self.store.delete(context, kind, id, audit).await? {
            Ok(())
        } else {
            Err(AppError::NotFound)
        }
    }
}
