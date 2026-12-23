//! Calendarios de Google de un local: `owner` con Step-Up, como el resto de las integraciones.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get},
};
use domain::ResourceId;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    extract::{RequirePermission, RequireStepUp, permission::IntegrationsWrite},
};

pub fn admin() -> Router<SharedState> {
    Router::new()
        .route(
            "/tenants/{tid}/integrations/google_calendar/calendars",
            get(list).post(add),
        )
        .route(
            "/tenants/{tid}/integrations/google_calendar/calendars/{cid}",
            delete(remove),
        )
}

#[derive(Serialize, ToSchema)]
pub struct CalendarView {
    id: Uuid,
    calendar_id: String,
    /// `null` = calendario general del local.
    resource_id: Option<Uuid>,
    last_synced_at: Option<String>,
    watch_expires_at: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CalendarBody {
    /// Identificador del calendario en Google (`primary` o una dirección).
    calendar_id: String,
    /// Sin recurso, sus eventos bloquean todo el local.
    resource_id: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
pub struct CalendarCreated {
    id: Uuid,
}

#[utoipa::path(get,
    path = "/api/v1/admin/tenants/{tid}/integrations/google_calendar/calendars",
    params(("tid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = Vec<CalendarView>), (status = 403, body = ErrorBody)))]
pub async fn list(
    State(state): State<SharedState>,
    auth: RequirePermission<IntegrationsWrite>,
    _step_up: RequireStepUp,
) -> Result<Json<Vec<CalendarView>>, ApiError> {
    let found = state.sync.calendars(&auth.principal).await?;
    Ok(Json(
        found
            .into_iter()
            .map(|s| CalendarView {
                id: s.id,
                calendar_id: s.calendar_id,
                resource_id: s.resource_id.map(ResourceId::as_uuid),
                last_synced_at: s.last_synced_at.map(|t| t.to_string()),
                watch_expires_at: s.watch_expires_at.map(|t| t.to_string()),
            })
            .collect(),
    ))
}

#[utoipa::path(post,
    path = "/api/v1/admin/tenants/{tid}/integrations/google_calendar/calendars",
    params(("tid" = Uuid, Path)), request_body = CalendarBody, security(("bearer" = [])),
    responses((status = 201, body = CalendarCreated), (status = 400, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn add(
    State(state): State<SharedState>,
    auth: RequirePermission<IntegrationsWrite>,
    _step_up: RequireStepUp,
    Body(body): Body<CalendarBody>,
) -> Result<(StatusCode, Json<CalendarCreated>), ApiError> {
    let id = state
        .sync
        .add_calendar(
            &auth.principal,
            &body.calendar_id,
            body.resource_id.map(ResourceId::from_uuid),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(CalendarCreated { id })))
}

#[utoipa::path(delete,
    path = "/api/v1/admin/tenants/{tid}/integrations/google_calendar/calendars/{cid}",
    params(("tid" = Uuid, Path), ("cid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
pub async fn remove(
    State(state): State<SharedState>,
    auth: RequirePermission<IntegrationsWrite>,
    _step_up: RequireStepUp,
    Path(path): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    state.sync.remove_calendar(&auth.principal, path.1).await?;
    Ok(StatusCode::NO_CONTENT)
}
