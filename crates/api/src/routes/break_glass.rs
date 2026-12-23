//! Concesiones *break-glass*: la plataforma (con orden legal) y el `owner` del local.

use application::{AppError, auth::Authorized, break_glass::GrantRequest, ports::GrantAuthor};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::post,
};
use domain::{AccountId, BreakGlassGrantId, TenantId, rbac::AccessError};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    extract::{RequirePermission, permission::BreakGlassManage},
};

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlatformGrantRequest {
    tenant_id: Uuid,
    ticket_ref: String,
    reason: String,
    /// Obligatoria: sin ella la concesión la aprueba el `owner`.
    legal_order_ref: Option<String>,
    scopes: Vec<String>,
    duration_minutes: i64,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OwnerGrantRequest {
    platform_admin_account_id: Uuid,
    ticket_ref: String,
    reason: String,
    scopes: Vec<String>,
    duration_minutes: i64,
}

#[derive(Serialize, ToSchema)]
pub struct GrantResponse {
    id: Uuid,
}

pub fn platform() -> Router<SharedState> {
    Router::new()
        .route("/break-glass", post(platform_create))
        .route("/break-glass/{grant_id}/revoke", post(platform_revoke))
}

pub fn admin() -> Router<SharedState> {
    Router::new()
        .route("/tenants/{tid}/break-glass", post(owner_create))
        .route(
            "/tenants/{tid}/break-glass/{grant_id}/revoke",
            post(owner_revoke),
        )
}

fn owner_author(access: &RequirePermission<BreakGlassManage>) -> Result<GrantAuthor, ApiError> {
    match access.authorized {
        Authorized::Member(staff) => Ok(GrantAuthor::Owner {
            account_id: access.principal.account_id,
            staff,
        }),
        Authorized::Customer | Authorized::BreakGlass(_) | Authorized::Platform => {
            Err(AppError::from(AccessError::Forbidden).into())
        }
    }
}

#[utoipa::path(post, path = "/api/v1/platform/break-glass", request_body = PlatformGrantRequest,
    security(("bearer" = [])),
    responses((status = 201, body = GrantResponse), (status = 403, body = ErrorBody)))]
pub async fn platform_create(
    access: RequirePermission<BreakGlassManage>,
    State(state): State<SharedState>,
    Body(body): Body<PlatformGrantRequest>,
) -> Result<(StatusCode, Json<GrantResponse>), ApiError> {
    let account_id = access.principal.account_id;
    let id = state
        .break_glass
        .create(
            GrantAuthor::Platform { account_id },
            GrantRequest {
                platform_admin: account_id,
                tenant_id: TenantId::from_uuid(body.tenant_id),
                ticket_ref: body.ticket_ref,
                reason: body.reason,
                legal_order_ref: body.legal_order_ref,
                scopes: body.scopes,
                duration_minutes: body.duration_minutes,
            },
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(GrantResponse { id: id.as_uuid() }),
    ))
}

#[utoipa::path(post, path = "/api/v1/platform/break-glass/{grant_id}/revoke",
    security(("bearer" = [])), params(("grant_id" = Uuid, Path)),
    responses((status = 204), (status = 404, body = ErrorBody)))]
pub async fn platform_revoke(
    access: RequirePermission<BreakGlassManage>,
    State(state): State<SharedState>,
    Path(grant_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let author = GrantAuthor::Platform {
        account_id: access.principal.account_id,
    };
    state
        .break_glass
        .revoke(author, BreakGlassGrantId::from_uuid(grant_id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/break-glass",
    request_body = OwnerGrantRequest, security(("bearer" = [])), params(("tid" = Uuid, Path)),
    responses((status = 201, body = GrantResponse), (status = 403, body = ErrorBody)))]
pub async fn owner_create(
    access: RequirePermission<BreakGlassManage>,
    State(state): State<SharedState>,
    Body(body): Body<OwnerGrantRequest>,
) -> Result<(StatusCode, Json<GrantResponse>), ApiError> {
    let author = owner_author(&access)?;
    let tenant_id = access
        .tenant_id
        .ok_or_else(|| AppError::from(AccessError::Forbidden))?;
    let id = state
        .break_glass
        .create(
            author,
            GrantRequest {
                platform_admin: AccountId::from_uuid(body.platform_admin_account_id),
                tenant_id,
                ticket_ref: body.ticket_ref,
                reason: body.reason,
                legal_order_ref: None,
                scopes: body.scopes,
                duration_minutes: body.duration_minutes,
            },
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(GrantResponse { id: id.as_uuid() }),
    ))
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/break-glass/{grant_id}/revoke",
    security(("bearer" = [])), params(("tid" = Uuid, Path), ("grant_id" = Uuid, Path)),
    responses((status = 204), (status = 404, body = ErrorBody)))]
pub async fn owner_revoke(
    access: RequirePermission<BreakGlassManage>,
    State(state): State<SharedState>,
    Path(path): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let (_, grant_id) = path;
    state
        .break_glass
        .revoke(
            owner_author(&access)?,
            BreakGlassGrantId::from_uuid(grant_id),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
