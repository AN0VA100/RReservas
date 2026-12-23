//! Catálogo y agenda: `/api/v1/admin/tenants/{tid}/...`.

use application::{AppError, catalog::*};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, put},
};
use domain::{MemberId, ResourceId, ServiceId};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    extract::{
        RequirePermission,
        permission::{CatalogWrite, ScheduleWrite},
    },
    routes::dto::{parse, range},
};

#[derive(Serialize, ToSchema)]
pub struct Created {
    id: Uuid,
}

fn yes() -> bool {
    true
}

fn one() -> u32 {
    1
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceDto {
    /// `space`, `chair`, `box`, `station` o `professional`. No se modifica.
    resource_type: String,
    public_name: String,
    public_avatar_url: Option<String>,
    /// `exclusive` o `pooled`. No se modifica.
    allocation_mode: String,
    #[serde(default = "one")]
    max_capacity: u32,
    assigned_member_id: Option<Uuid>,
    #[serde(default = "yes")]
    is_active: bool,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceDto {
    name: String,
    #[serde(default)]
    description: String,
    /// `fixed` o `range`.
    duration_mode: String,
    min_duration_min: u32,
    max_duration_min: u32,
    step_min: u32,
    buffer_before_min: Option<u32>,
    buffer_after_min: Option<u32>,
    price_clp: i64,
    /// `fixed_clp` o `percentage`.
    deposit_type: String,
    deposit_value: i64,
    #[serde(default = "yes")]
    allow_full_payment: bool,
    #[serde(default)]
    requires_approval: bool,
    #[serde(default)]
    requires_age_consent: bool,
    #[serde(default)]
    allows_reference_images: bool,
    #[serde(default)]
    max_reference_images: u32,
    #[serde(default)]
    may_collect_sensitive_data: bool,
    #[serde(default = "yes")]
    is_active: bool,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddonDto {
    service_id: Uuid,
    name: String,
    #[serde(default)]
    duration_delta_min: u32,
    #[serde(default)]
    price_delta_clp: i64,
    #[serde(default = "yes")]
    is_active: bool,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RequirementDto {
    service_id: Uuid,
    resource_type: String,
    /// Sin valor = cualquiera del tipo.
    resource_id: Option<Uuid>,
    #[serde(default = "one")]
    quantity: u32,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleDto {
    resource_id: Option<Uuid>,
    /// `slot_template` u `open_window`.
    rule_type: String,
    /// 0 = domingo.
    day_of_week: u8,
    local_start: String,
    local_end: String,
    valid_from: Option<String>,
    valid_until: Option<String>,
    #[serde(default = "yes")]
    is_active: bool,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BlackoutDto {
    /// Sin valor = todo el local.
    resource_id: Option<Uuid>,
    start_at: String,
    end_at: String,
    #[serde(default)]
    reason: String,
}

trait Dto: Sized {
    fn into_item(self) -> Result<CatalogItem, ApiError>;
    fn from_item(item: CatalogItem) -> Option<Self>;
}

impl Dto for ResourceDto {
    fn into_item(self) -> Result<CatalogItem, ApiError> {
        Ok(CatalogItem::Resource(ResourceData {
            resource_type: parse(&self.resource_type, "resource_type")?,
            public_name: self.public_name,
            public_avatar_url: self.public_avatar_url,
            allocation_mode: parse(&self.allocation_mode, "allocation_mode")?,
            max_capacity: self.max_capacity,
            assigned_member_id: self.assigned_member_id.map(MemberId::from_uuid),
            is_active: self.is_active,
        }))
    }

    fn from_item(item: CatalogItem) -> Option<Self> {
        let CatalogItem::Resource(r) = item else {
            return None;
        };
        Some(Self {
            resource_type: r.resource_type.as_str().to_owned(),
            public_name: r.public_name,
            public_avatar_url: r.public_avatar_url,
            allocation_mode: r.allocation_mode.as_str().to_owned(),
            max_capacity: r.max_capacity,
            assigned_member_id: r.assigned_member_id.map(MemberId::as_uuid),
            is_active: r.is_active,
        })
    }
}

impl Dto for ServiceDto {
    fn into_item(self) -> Result<CatalogItem, ApiError> {
        let deposit_is_percentage = match self.deposit_type.as_str() {
            "percentage" => true,
            "fixed_clp" => false,
            _ => return Err(AppError::InvalidInput("deposit_type").into()),
        };
        Ok(CatalogItem::Service(ServiceData {
            name: self.name,
            description: self.description,
            duration_mode: parse(&self.duration_mode, "duration_mode")?,
            min_duration_min: self.min_duration_min,
            max_duration_min: self.max_duration_min,
            step_min: self.step_min,
            buffer_before_min: self.buffer_before_min,
            buffer_after_min: self.buffer_after_min,
            price_clp: self.price_clp,
            deposit_is_percentage,
            deposit_value: self.deposit_value,
            allow_full_payment: self.allow_full_payment,
            requires_approval: self.requires_approval,
            requires_age_consent: self.requires_age_consent,
            allows_reference_images: self.allows_reference_images,
            max_reference_images: self.max_reference_images,
            may_collect_sensitive_data: self.may_collect_sensitive_data,
            is_active: self.is_active,
        }))
    }

    fn from_item(item: CatalogItem) -> Option<Self> {
        let CatalogItem::Service(s) = item else {
            return None;
        };
        Some(Self {
            name: s.name,
            description: s.description,
            duration_mode: s.duration_mode.as_str().to_owned(),
            min_duration_min: s.min_duration_min,
            max_duration_min: s.max_duration_min,
            step_min: s.step_min,
            buffer_before_min: s.buffer_before_min,
            buffer_after_min: s.buffer_after_min,
            price_clp: s.price_clp,
            deposit_type: if s.deposit_is_percentage {
                "percentage"
            } else {
                "fixed_clp"
            }
            .to_owned(),
            deposit_value: s.deposit_value,
            allow_full_payment: s.allow_full_payment,
            requires_approval: s.requires_approval,
            requires_age_consent: s.requires_age_consent,
            allows_reference_images: s.allows_reference_images,
            max_reference_images: s.max_reference_images,
            may_collect_sensitive_data: s.may_collect_sensitive_data,
            is_active: s.is_active,
        })
    }
}

impl Dto for AddonDto {
    fn into_item(self) -> Result<CatalogItem, ApiError> {
        Ok(CatalogItem::Addon(AddonData {
            service_id: ServiceId::from_uuid(self.service_id),
            name: self.name,
            duration_delta_min: self.duration_delta_min,
            price_delta_clp: self.price_delta_clp,
            is_active: self.is_active,
        }))
    }

    fn from_item(item: CatalogItem) -> Option<Self> {
        let CatalogItem::Addon(a) = item else {
            return None;
        };
        Some(Self {
            service_id: a.service_id.as_uuid(),
            name: a.name,
            duration_delta_min: a.duration_delta_min,
            price_delta_clp: a.price_delta_clp,
            is_active: a.is_active,
        })
    }
}

impl Dto for RequirementDto {
    fn into_item(self) -> Result<CatalogItem, ApiError> {
        Ok(CatalogItem::Requirement(RequirementData {
            service_id: ServiceId::from_uuid(self.service_id),
            resource_type: parse(&self.resource_type, "resource_type")?,
            resource_id: self.resource_id.map(ResourceId::from_uuid),
            quantity: self.quantity,
        }))
    }

    fn from_item(item: CatalogItem) -> Option<Self> {
        let CatalogItem::Requirement(r) = item else {
            return None;
        };
        Some(Self {
            service_id: r.service_id.as_uuid(),
            resource_type: r.resource_type.as_str().to_owned(),
            resource_id: r.resource_id.map(ResourceId::as_uuid),
            quantity: r.quantity,
        })
    }
}

impl Dto for RuleDto {
    fn into_item(self) -> Result<CatalogItem, ApiError> {
        Ok(CatalogItem::Rule(RuleData {
            resource_id: self.resource_id.map(ResourceId::from_uuid),
            rule_type: parse(&self.rule_type, "rule_type")?,
            day_of_week: self.day_of_week,
            local_start: parse(&self.local_start, "local_start")?,
            local_end: parse(&self.local_end, "local_end")?,
            valid_from: self
                .valid_from
                .map(|d| parse(&d, "valid_from"))
                .transpose()?,
            valid_until: self
                .valid_until
                .map(|d| parse(&d, "valid_until"))
                .transpose()?,
            is_active: self.is_active,
        }))
    }

    fn from_item(item: CatalogItem) -> Option<Self> {
        let CatalogItem::Rule(r) = item else {
            return None;
        };
        Some(Self {
            resource_id: r.resource_id.map(ResourceId::as_uuid),
            rule_type: r.rule_type.as_str().to_owned(),
            day_of_week: r.day_of_week,
            local_start: r.local_start.to_string(),
            local_end: r.local_end.to_string(),
            valid_from: r.valid_from.map(|d| d.to_string()),
            valid_until: r.valid_until.map(|d| d.to_string()),
            is_active: r.is_active,
        })
    }
}

impl Dto for BlackoutDto {
    fn into_item(self) -> Result<CatalogItem, ApiError> {
        Ok(CatalogItem::Blackout(BlackoutData {
            resource_id: self.resource_id.map(ResourceId::from_uuid),
            range: range(&self.start_at, &self.end_at)?,
            reason: self.reason,
        }))
    }

    fn from_item(item: CatalogItem) -> Option<Self> {
        let CatalogItem::Blackout(b) = item else {
            return None;
        };
        Some(Self {
            resource_id: b.resource_id.map(ResourceId::as_uuid),
            start_at: b.range.start().to_string(),
            end_at: b.range.end().to_string(),
            reason: b.reason,
        })
    }
}

macro_rules! catalog {
    ($module:ident, $kind:ident, $dto:ident, $permission:ident, $collection:literal, $item:literal) => {
        pub mod $module {
            use super::*;

            #[derive(Serialize, ToSchema)]
            #[schema(as = $module::Listed)]
            pub struct Listed {
                id: Uuid,
                #[serde(flatten)]
                data: $dto,
            }

            #[utoipa::path(get, path = $collection, operation_id = concat!("list_", stringify!($module)),
                params(("tid" = Uuid, Path)), security(("bearer" = [])),
                responses((status = 200, body = Vec<Listed>), (status = 403, body = ErrorBody)))]
            pub async fn list(
                access: RequirePermission<$permission>,
                State(state): State<SharedState>,
            ) -> Result<Json<Vec<Listed>>, ApiError> {
                let items = state
                    .catalog
                    .list(&access.principal, CatalogKind::$kind)
                    .await?;
                Ok(Json(
                    items
                        .into_iter()
                        .filter_map(|(id, item)| {
                            $dto::from_item(item).map(|data| Listed { id, data })
                        })
                        .collect(),
                ))
            }

            #[utoipa::path(post, path = $collection, operation_id = concat!("create_", stringify!($module)),
                params(("tid" = Uuid, Path)), request_body = $dto, security(("bearer" = [])),
                responses((status = 201, body = Created), (status = 400, body = ErrorBody),
                    (status = 403, body = ErrorBody)))]
            pub async fn create(
                access: RequirePermission<$permission>,
                State(state): State<SharedState>,
                Body(body): Body<$dto>,
            ) -> Result<(StatusCode, Json<Created>), ApiError> {
                let id = state
                    .catalog
                    .create(&access.principal, body.into_item()?)
                    .await?;
                Ok((StatusCode::CREATED, Json(Created { id })))
            }

            #[utoipa::path(put, path = $item, operation_id = concat!("update_", stringify!($module)),
                params(("tid" = Uuid, Path), ("id" = Uuid, Path)), request_body = $dto,
                security(("bearer" = [])),
                responses((status = 204), (status = 403, body = ErrorBody),
                    (status = 404, body = ErrorBody)))]
            pub async fn update(
                access: RequirePermission<$permission>,
                State(state): State<SharedState>,
                Path(path): Path<(Uuid, Uuid)>,
                Body(body): Body<$dto>,
            ) -> Result<StatusCode, ApiError> {
                state
                    .catalog
                    .update(&access.principal, path.1, body.into_item()?)
                    .await?;
                Ok(StatusCode::NO_CONTENT)
            }

            #[utoipa::path(delete, path = $item, operation_id = concat!("delete_", stringify!($module)),
                params(("tid" = Uuid, Path), ("id" = Uuid, Path)), security(("bearer" = [])),
                responses((status = 204), (status = 403, body = ErrorBody),
                    (status = 404, body = ErrorBody)))]
            pub async fn delete(
                access: RequirePermission<$permission>,
                State(state): State<SharedState>,
                Path(path): Path<(Uuid, Uuid)>,
            ) -> Result<StatusCode, ApiError> {
                state
                    .catalog
                    .delete(&access.principal, CatalogKind::$kind, path.1)
                    .await?;
                Ok(StatusCode::NO_CONTENT)
            }
        }
    };
}

catalog!(
    resources,
    Resource,
    ResourceDto,
    CatalogWrite,
    "/api/v1/admin/tenants/{tid}/resources",
    "/api/v1/admin/tenants/{tid}/resources/{id}"
);

catalog!(
    services,
    Service,
    ServiceDto,
    CatalogWrite,
    "/api/v1/admin/tenants/{tid}/services",
    "/api/v1/admin/tenants/{tid}/services/{id}"
);

catalog!(
    addons,
    Addon,
    AddonDto,
    CatalogWrite,
    "/api/v1/admin/tenants/{tid}/addons",
    "/api/v1/admin/tenants/{tid}/addons/{id}"
);

catalog!(
    requirements,
    Requirement,
    RequirementDto,
    CatalogWrite,
    "/api/v1/admin/tenants/{tid}/requirements",
    "/api/v1/admin/tenants/{tid}/requirements/{id}"
);

catalog!(
    rules,
    Rule,
    RuleDto,
    ScheduleWrite,
    "/api/v1/admin/tenants/{tid}/availability-rules",
    "/api/v1/admin/tenants/{tid}/availability-rules/{id}"
);

catalog!(
    blackouts,
    Blackout,
    BlackoutDto,
    ScheduleWrite,
    "/api/v1/admin/tenants/{tid}/blackouts",
    "/api/v1/admin/tenants/{tid}/blackouts/{id}"
);

pub fn router() -> Router<SharedState> {
    Router::new()
        .route(
            "/tenants/{tid}/resources",
            get(resources::list).post(resources::create),
        )
        .route(
            "/tenants/{tid}/resources/{id}",
            put(resources::update).delete(resources::delete),
        )
        .route(
            "/tenants/{tid}/services",
            get(services::list).post(services::create),
        )
        .route(
            "/tenants/{tid}/services/{id}",
            put(services::update).delete(services::delete),
        )
        .route(
            "/tenants/{tid}/addons",
            get(addons::list).post(addons::create),
        )
        .route(
            "/tenants/{tid}/addons/{id}",
            put(addons::update).delete(addons::delete),
        )
        .route(
            "/tenants/{tid}/requirements",
            get(requirements::list).post(requirements::create),
        )
        .route(
            "/tenants/{tid}/requirements/{id}",
            put(requirements::update).delete(requirements::delete),
        )
        .route(
            "/tenants/{tid}/availability-rules",
            get(rules::list).post(rules::create),
        )
        .route(
            "/tenants/{tid}/availability-rules/{id}",
            put(rules::update).delete(rules::delete),
        )
        .route(
            "/tenants/{tid}/blackouts",
            get(blackouts::list).post(blackouts::create),
        )
        .route(
            "/tenants/{tid}/blackouts/{id}",
            put(blackouts::update).delete(blackouts::delete),
        )
}
