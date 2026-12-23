//! Auditoría del local y, para la plataforma, suspensión y lectura excepcional (*break-glass*).

use application::{auth::Authorized, oversight::AuditEvent, ports::LiveGrant};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderName, StatusCode, header},
    routing::{get, post},
};
use domain::{BookingId, rbac::AccessError};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, ErrorBody},
    extract::{
        PermissionKind, RequirePermission,
        permission::{AuditRead, BookingRead, BookingSensitiveRead, PlatformCompliance},
    },
    routes::{
        admin_bookings::{BookingDetail, NotesResponse, Window},
        dto::{BookingView, range},
    },
};

pub fn admin() -> Router<SharedState> {
    Router::new().route("/tenants/{tid}/audit-events", get(audit_events))
}

pub fn platform() -> Router<SharedState> {
    let base = "/tenants/{tid}";
    Router::new()
        .route(&format!("{base}/suspend"), post(suspend))
        .route(&format!("{base}/audit-events"), get(platform_audit_events))
        .route(&format!("{base}/bookings"), get(platform_bookings))
        .route(&format!("{base}/bookings/{{bid}}"), get(platform_booking))
        .route(
            &format!("{base}/bookings/{{bid}}/sensitive-notes"),
            get(platform_notes),
        )
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Before {
    /// `seq` del último evento recibido.
    before: Option<i64>,
}

#[derive(Serialize, ToSchema)]
pub struct AuditEventView {
    seq: i64,
    actor_type: String,
    actor_id: Option<Uuid>,
    break_glass_grant_id: Option<Uuid>,
    action: String,
    resource_type: String,
    resource_id: Option<Uuid>,
    #[schema(value_type = Object)]
    metadata: serde_json::Value,
    created_at: String,
}

impl From<AuditEvent> for AuditEventView {
    fn from(e: AuditEvent) -> Self {
        Self {
            seq: e.seq,
            actor_type: e.actor_type,
            actor_id: e.actor_id,
            break_glass_grant_id: e.break_glass_grant_id,
            action: e.action,
            resource_type: e.resource_type,
            resource_id: e.resource_id,
            metadata: e.metadata,
            created_at: e.created_at.to_string(),
        }
    }
}

async fn read_audit(
    access: &RequirePermission<AuditRead>,
    state: &SharedState,
    before: Option<i64>,
) -> Result<Json<Vec<AuditEventView>>, ApiError> {
    let found = state
        .oversight
        .audit_events(&access.principal, access.authorized, before)
        .await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

/// Del más reciente al más antiguo, de a 100.
#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/audit-events",
    params(("tid" = Uuid, Path), Before), security(("bearer" = [])),
    responses((status = 200, body = Vec<AuditEventView>), (status = 403, body = ErrorBody)))]
pub async fn audit_events(
    access: RequirePermission<AuditRead>,
    State(state): State<SharedState>,
    Query(query): Query<Before>,
) -> Result<Json<Vec<AuditEventView>>, ApiError> {
    read_audit(&access, &state, query.before).await
}

/// Exige una concesión vigente con `audit:read`.
#[utoipa::path(get, path = "/api/v1/platform/tenants/{tid}/audit-events",
    params(("tid" = Uuid, Path), Before), security(("bearer" = [])),
    responses((status = 200, body = Vec<AuditEventView>), (status = 403, body = ErrorBody)))]
pub async fn platform_audit_events(
    access: RequirePermission<AuditRead>,
    State(state): State<SharedState>,
    Query(query): Query<Before>,
) -> Result<Json<Vec<AuditEventView>>, ApiError> {
    read_audit(&access, &state, query.before).await
}

/// Exige MFA reciente. El local sale del directorio y deja de recibir reservas.
#[utoipa::path(post, path = "/api/v1/platform/tenants/{tid}/suspend",
    params(("tid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
pub async fn suspend(
    access: RequirePermission<PlatformCompliance>,
    State(state): State<SharedState>,
) -> Result<StatusCode, ApiError> {
    let tenant = access.tenant_id.ok_or(ApiError::BadRequest)?;
    state.oversight.suspend(&access.principal, tenant).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn grant_of<P: PermissionKind>(access: &RequirePermission<P>) -> Result<LiveGrant, ApiError> {
    match access.authorized {
        Authorized::BreakGlass(grant) => Ok(grant),
        Authorized::Member(_) | Authorized::Customer | Authorized::Platform => {
            Err(application::AppError::from(AccessError::Forbidden).into())
        }
    }
}

/// Exige una concesión vigente con `booking:read`.
#[utoipa::path(get, path = "/api/v1/platform/tenants/{tid}/bookings",
    params(("tid" = Uuid, Path), Window), security(("bearer" = [])),
    responses((status = 200, body = Vec<BookingView>), (status = 403, body = ErrorBody)))]
pub async fn platform_bookings(
    access: RequirePermission<BookingRead>,
    State(state): State<SharedState>,
    Query(window): Query<Window>,
) -> Result<Json<Vec<BookingView>>, ApiError> {
    let found = state
        .bookings
        .list_with_grant(
            access.principal.account_id,
            grant_of(&access)?,
            range(&window.from, &window.to)?,
            window.after.map(BookingId::from_uuid),
        )
        .await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[utoipa::path(get, path = "/api/v1/platform/tenants/{tid}/bookings/{bid}",
    params(("tid" = Uuid, Path), ("bid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = BookingDetail), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)))]
pub async fn platform_booking(
    access: RequirePermission<BookingRead>,
    State(state): State<SharedState>,
    Path(path): Path<(Uuid, Uuid)>,
) -> Result<Json<BookingDetail>, ApiError> {
    let found = state
        .bookings
        .get_with_grant(
            access.principal.account_id,
            grant_of(&access)?,
            BookingId::from_uuid(path.1),
        )
        .await?;
    Ok(Json(found.into()))
}

/// Exige una concesión con `booking:sensitive_read` y orden legal. Cada lectura se audita.
#[utoipa::path(get, path = "/api/v1/platform/tenants/{tid}/bookings/{bid}/sensitive-notes",
    params(("tid" = Uuid, Path), ("bid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = NotesResponse), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)))]
pub async fn platform_notes(
    access: RequirePermission<BookingSensitiveRead>,
    State(state): State<SharedState>,
    Path(path): Path<(Uuid, Uuid)>,
) -> Result<([(HeaderName, &'static str); 1], Json<NotesResponse>), ApiError> {
    let notes = state
        .bookings
        .sensitive_notes_with_grant(
            access.principal.account_id,
            grant_of(&access)?,
            BookingId::from_uuid(path.1),
        )
        .await?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(NotesResponse::new(&notes)),
    ))
}
