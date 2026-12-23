//! Alta y publicación del local: `POST /api/v1/tenants` y `/api/v1/admin/tenants/{tid}/...`.

use std::collections::BTreeMap;

use application::onboarding::*;
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, patch, post, put},
};
use domain::{MemberId, onboarding::IntegrationProvider};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    extract::{
        RequireAudience, RequireMfa, RequirePermission, RequireStepUp, audience,
        permission::{CatalogWrite, DpaAccept, IntegrationsWrite, MembersWrite, TenantPublish},
    },
    routes::dto::parse,
};

pub fn signup() -> Router<SharedState> {
    Router::new().route("/tenants", post(create_tenant))
}

pub fn admin() -> Router<SharedState> {
    Router::new()
        .route("/tenants/{tid}/profile", get(get_profile).put(put_profile))
        .route("/tenants/{tid}/dpa/accept", post(accept_dpa))
        .route(
            "/tenants/{tid}/integrations/{provider}",
            put(put_integration),
        )
        .route(
            "/tenants/{tid}/integrations/{provider}/verify",
            post(verify_integration),
        )
        .route("/tenants/{tid}/publish-checklist", get(publish_checklist))
        .route("/tenants/{tid}/publish", post(publish))
        .route("/tenants/{tid}/members", get(list_members).post(add_member))
        .route("/tenants/{tid}/members/{mid}", patch(update_member))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewTenantBody {
    name: String,
    /// 3 a 60 minúsculas, dígitos o guiones.
    slug: String,
    /// `hair_salon`, `beauty_salon` o `tattoo_studio`.
    category: String,
}

#[derive(Serialize, ToSchema)]
pub struct IdResponse {
    id: Uuid,
}

#[utoipa::path(post, path = "/api/v1/tenants", request_body = NewTenantBody,
    security(("bearer" = [])),
    responses((status = 201, body = IdResponse), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn create_tenant(
    State(state): State<SharedState>,
    auth: RequireAudience<audience::Customer>,
    _mfa: RequireMfa,
    Body(body): Body<NewTenantBody>,
) -> Result<(StatusCode, Json<IdResponse>), ApiError> {
    state.auth.require_verified_email(&auth.0).await?;
    let id = state
        .onboarding
        .create_tenant(
            &auth.0,
            NewTenant {
                name: body.name,
                slug: body.slug,
                category: parse(&body.category, "category")?,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(IdResponse { id: id.as_uuid() })))
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocationDto {
    lat: f64,
    lng: f64,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileBody {
    name: String,
    slug: String,
    category: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    commune: String,
    #[serde(default)]
    region: String,
    location: Option<LocationDto>,
    /// Nombre IANA, p. ej. `America/Santiago`.
    timezone: String,
    default_hold_minutes: Option<u32>,
    default_buffer_before_min: Option<u32>,
    default_buffer_after_min: Option<u32>,
    approval_payment_ttl_hours: Option<u32>,
}

#[derive(Serialize, ToSchema)]
pub struct ProfileView {
    id: Uuid,
    name: String,
    slug: String,
    category: &'static str,
    description: String,
    address: String,
    commune: String,
    region: String,
    location: Option<LocationDto>,
    timezone: String,
    default_hold_minutes: u32,
    default_buffer_before_min: u32,
    default_buffer_after_min: u32,
    approval_payment_ttl_hours: u32,
    onboarding_status: String,
    is_published: bool,
    status: String,
    dpa_version_accepted: Option<String>,
    dpa_accepted_at: Option<String>,
}

impl From<TenantRecord> for ProfileView {
    fn from(t: TenantRecord) -> Self {
        let p = t.profile;
        Self {
            id: t.id.as_uuid(),
            name: p.name,
            slug: p.slug,
            category: p.category.as_str(),
            description: p.description,
            address: p.address,
            commune: p.commune,
            region: p.region,
            location: p.location.map(|l| LocationDto {
                lat: l.lat,
                lng: l.lng,
            }),
            timezone: p.timezone,
            default_hold_minutes: p.default_hold_minutes,
            default_buffer_before_min: p.default_buffer_before_min,
            default_buffer_after_min: p.default_buffer_after_min,
            approval_payment_ttl_hours: p.approval_payment_ttl_hours,
            onboarding_status: t.onboarding_status,
            is_published: t.is_published,
            status: t.status,
            dpa_version_accepted: t.dpa_version_accepted,
            dpa_accepted_at: t.dpa_accepted_at.map(|at| at.to_string()),
        }
    }
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/profile", params(("tid" = Uuid, Path)),
    security(("bearer" = [])), responses((status = 200, body = ProfileView)))]
pub async fn get_profile(
    State(state): State<SharedState>,
    auth: RequirePermission<CatalogWrite>,
) -> Result<Json<ProfileView>, ApiError> {
    Ok(Json(
        state.onboarding.profile(&auth.principal).await?.into(),
    ))
}

#[utoipa::path(put, path = "/api/v1/admin/tenants/{tid}/profile", params(("tid" = Uuid, Path)),
    request_body = ProfileBody, security(("bearer" = [])),
    responses((status = 200, body = ProfileView), (status = 400, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn put_profile(
    State(state): State<SharedState>,
    auth: RequirePermission<CatalogWrite>,
    Body(body): Body<ProfileBody>,
) -> Result<Json<ProfileView>, ApiError> {
    let update = ProfileUpdate {
        name: body.name,
        slug: body.slug,
        category: parse(&body.category, "category")?,
        description: body.description,
        address: body.address,
        commune: body.commune,
        region: body.region,
        location: body.location.map(|l| GeoPoint {
            lat: l.lat,
            lng: l.lng,
        }),
        timezone: body.timezone,
        default_hold_minutes: body.default_hold_minutes,
        default_buffer_before_min: body.default_buffer_before_min,
        default_buffer_after_min: body.default_buffer_after_min,
        approval_payment_ttl_hours: body.approval_payment_ttl_hours,
    };
    let saved = state
        .onboarding
        .update_profile(&auth.principal, update)
        .await?;
    Ok(Json(saved.into()))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DpaBody {
    /// Versión leída; debe ser la vigente (ver `publish-checklist`).
    version: String,
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/dpa/accept",
    params(("tid" = Uuid, Path)), request_body = DpaBody, security(("bearer" = [])),
    responses((status = 204), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody)))]
pub async fn accept_dpa(
    State(state): State<SharedState>,
    auth: RequirePermission<DpaAccept>,
    _step_up: RequireStepUp,
    Body(body): Body<DpaBody>,
) -> Result<StatusCode, ApiError> {
    state
        .onboarding
        .accept_dpa(&auth.principal, &body.version)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IntegrationBody {
    /// Se cifran; nunca se devuelven.
    #[schema(value_type = BTreeMap<String, String>)]
    credentials: BTreeMap<String, Zeroizing<String>>,
    #[schema(value_type = Option<String>)]
    webhook_secret: Option<Zeroizing<String>>,
    external_account_id: Option<String>,
}

fn provider(value: &str) -> Result<IntegrationProvider, ApiError> {
    parse(value, "provider")
}

#[utoipa::path(put, path = "/api/v1/admin/tenants/{tid}/integrations/{provider}",
    params(("tid" = Uuid, Path), ("provider" = String, Path)), request_body = IntegrationBody,
    security(("bearer" = [])),
    responses((status = 204), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody)))]
pub async fn put_integration(
    State(state): State<SharedState>,
    auth: RequirePermission<IntegrationsWrite>,
    _step_up: RequireStepUp,
    Path(path): Path<(Uuid, String)>,
    Body(body): Body<IntegrationBody>,
) -> Result<StatusCode, ApiError> {
    state
        .onboarding
        .put_integration(
            &auth.principal,
            provider(&path.1)?,
            IntegrationInput {
                credentials: body.credentials,
                webhook_secret: body.webhook_secret,
                external_account_id: body.external_account_id,
            },
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
pub struct IntegrationStatusView {
    /// `verified` o `error`.
    status: &'static str,
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/integrations/{provider}/verify",
    params(("tid" = Uuid, Path), ("provider" = String, Path)), security(("bearer" = [])),
    responses((status = 200, body = IntegrationStatusView), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)))]
pub async fn verify_integration(
    State(state): State<SharedState>,
    auth: RequirePermission<IntegrationsWrite>,
    _step_up: RequireStepUp,
    Path(path): Path<(Uuid, String)>,
) -> Result<Json<IntegrationStatusView>, ApiError> {
    let status = match provider(&path.1)? {
        IntegrationProvider::GoogleCalendar => {
            state.sync.verify_integration(&auth.principal).await?
        }
        other => {
            state
                .onboarding
                .verify_integration(&auth.principal, other)
                .await?
        }
    };
    Ok(Json(IntegrationStatusView {
        status: status.as_str(),
    }))
}

#[derive(Serialize, ToSchema)]
pub struct DpaView {
    version: String,
    text: String,
}

#[derive(Serialize, ToSchema)]
pub struct ChecklistView {
    publishable: bool,
    missing: Vec<&'static str>,
    /// El DPA vigente, para leerlo y aceptarlo.
    dpa: DpaView,
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/publish-checklist",
    params(("tid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = ChecklistView)))]
pub async fn publish_checklist(
    State(state): State<SharedState>,
    auth: RequirePermission<CatalogWrite>,
) -> Result<Json<ChecklistView>, ApiError> {
    let missing = state.onboarding.publish_checklist(&auth.principal).await?;
    let dpa = state.onboarding.dpa();
    Ok(Json(ChecklistView {
        publishable: missing.is_empty(),
        missing: missing.iter().map(|r| r.as_str()).collect(),
        dpa: DpaView {
            version: dpa.version.clone(),
            text: dpa.text.clone(),
        },
    }))
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/publish", params(("tid" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn publish(
    State(state): State<SharedState>,
    auth: RequirePermission<TenantPublish>,
    _step_up: RequireStepUp,
) -> Result<StatusCode, ApiError> {
    state.onboarding.publish(&auth.principal).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
pub struct MemberResponse {
    id: Uuid,
    role: &'static str,
    can_approve: bool,
    status: &'static str,
    email: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/members", params(("tid" = Uuid, Path)),
    security(("bearer" = [])), responses((status = 200, body = [MemberResponse])))]
pub async fn list_members(
    State(state): State<SharedState>,
    auth: RequirePermission<MembersWrite>,
    _step_up: RequireStepUp,
) -> Result<Json<Vec<MemberResponse>>, ApiError> {
    let members = state.onboarding.members(&auth.principal).await?;
    Ok(Json(
        members
            .into_iter()
            .map(|m| MemberResponse {
                id: m.id.as_uuid(),
                role: m.role.as_str(),
                can_approve: m.can_approve,
                status: m.status.as_str(),
                email: m.email,
            })
            .collect(),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMemberBody {
    /// Correo de una cuenta ya registrada.
    email: String,
    /// `owner`, `admin` o `staff`.
    role: String,
    #[serde(default)]
    can_approve: bool,
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/members", params(("tid" = Uuid, Path)),
    request_body = NewMemberBody, security(("bearer" = [])),
    responses((status = 201, body = IdResponse), (status = 400, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn add_member(
    State(state): State<SharedState>,
    auth: RequirePermission<MembersWrite>,
    _step_up: RequireStepUp,
    Body(body): Body<NewMemberBody>,
) -> Result<(StatusCode, Json<IdResponse>), ApiError> {
    let id = state
        .onboarding
        .add_member(
            &auth.principal,
            NewMember {
                email: body.email,
                role: parse(&body.role, "role")?,
                can_approve: body.can_approve,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(IdResponse { id: id.as_uuid() })))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MemberPatchBody {
    role: Option<String>,
    can_approve: Option<bool>,
    /// `active` o `disabled`.
    status: Option<String>,
}

#[utoipa::path(patch, path = "/api/v1/admin/tenants/{tid}/members/{mid}",
    params(("tid" = Uuid, Path), ("mid" = Uuid, Path)), request_body = MemberPatchBody,
    security(("bearer" = [])),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn update_member(
    State(state): State<SharedState>,
    auth: RequirePermission<MembersWrite>,
    _step_up: RequireStepUp,
    Path(path): Path<(Uuid, Uuid)>,
    Body(body): Body<MemberPatchBody>,
) -> Result<StatusCode, ApiError> {
    let change = MemberChange {
        role: body.role.map(|v| parse(&v, "role")).transpose()?,
        can_approve: body.can_approve,
        status: body.status.map(|v| parse(&v, "status")).transpose()?,
    };
    state
        .onboarding
        .update_member(&auth.principal, MemberId::from_uuid(path.1), change)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
