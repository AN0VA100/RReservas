//! `/api/v1/admin/tenants/{tid}/bookings` y `/reschedule-requests`.

use application::{
    booking_ports::{AllocationView, BookingRecord},
    reschedule::Proposal,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use domain::{BookingId, RescheduleRequestId, ResourceId};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    extract::{
        RequirePermission,
        permission::{
            BookingApprove, BookingAttend, BookingManageOverride, BookingRead,
            BookingSensitiveRead, RescheduleApprove,
        },
    },
    routes::dto::{BookingView, Page, RescheduleView, instant, range},
};

pub fn router() -> Router<SharedState> {
    let base = "/tenants/{tid}/bookings";
    Router::new()
        .route(base, get(list))
        .route(&format!("{base}/{{bid}}"), get(detail))
        .route(&format!("{base}/{{bid}}/approve"), post(approve))
        .route(&format!("{base}/{{bid}}/reject"), post(reject))
        .route(&format!("{base}/{{bid}}/check-in"), post(check_in))
        .route(&format!("{base}/{{bid}}/complete"), post(complete))
        .route(&format!("{base}/{{bid}}/reschedule"), post(reschedule))
        .route(&format!("{base}/{{bid}}/no-show"), post(no_show))
        .route(
            &format!("{base}/{{bid}}/cancel-by-tenant"),
            post(cancel_by_tenant),
        )
        .route(
            &format!("{base}/{{bid}}/sensitive-notes"),
            get(sensitive_notes),
        )
}

/// Aparte para llevar su propio límite de peticiones.
pub fn reschedules() -> Router<SharedState> {
    let requests = "/tenants/{tid}/reschedule-requests";
    Router::new()
        .route(requests, get(pending_requests))
        .route(
            &format!("{requests}/{{rid}}/approve"),
            post(approve_request),
        )
        .route(&format!("{requests}/{{rid}}/reject"), post(reject_request))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Window {
    pub(super) from: String,
    pub(super) to: String,
    /// Última reserva recibida: entrega las siguientes, de a 500.
    pub(super) after: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
pub struct AllocationItem {
    resource_id: Uuid,
    holds_start_at: String,
    holds_end_at: String,
    released_reason: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct BookingDetail {
    #[serde(flatten)]
    booking: BookingView,
    allocations: Vec<AllocationItem>,
}

impl From<(BookingRecord, Vec<AllocationView>)> for BookingDetail {
    fn from((booking, allocations): (BookingRecord, Vec<AllocationView>)) -> Self {
        Self {
            booking: booking.into(),
            allocations: allocations
                .into_iter()
                .map(|a| AllocationItem {
                    resource_id: a.resource_id.as_uuid(),
                    holds_start_at: a.blocked.start().to_string(),
                    holds_end_at: a.blocked.end().to_string(),
                    released_reason: a.released_reason,
                })
                .collect(),
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct NotesResponse {
    notes: Vec<String>,
}

impl NotesResponse {
    pub(super) fn new(notes: &[Zeroizing<String>]) -> Self {
        Self {
            notes: notes.iter().map(|n| n.to_string()).collect(),
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RescheduleBody {
    start_at: String,
    /// Vacío = los mismos recursos.
    #[serde(default)]
    resource_ids: Vec<Uuid>,
    #[serde(default)]
    reason: String,
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/bookings",
    params(("tid" = Uuid, Path), Window), security(("bearer" = [])),
    responses((status = 200, body = Vec<BookingView>), (status = 403, body = ErrorBody)))]
pub async fn list(
    access: RequirePermission<BookingRead>,
    State(state): State<SharedState>,
    Query(window): Query<Window>,
) -> Result<Json<Vec<BookingView>>, ApiError> {
    let found = state
        .bookings
        .list(
            &access.principal,
            range(&window.from, &window.to)?,
            window.after.map(BookingId::from_uuid),
        )
        .await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/bookings/{bid}",
    params(("tid" = Uuid, Path), ("bid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = BookingDetail), (status = 404, body = ErrorBody)))]
pub async fn detail(
    access: RequirePermission<BookingRead>,
    State(state): State<SharedState>,
    Path(path): Path<(Uuid, Uuid)>,
) -> Result<Json<BookingDetail>, ApiError> {
    let found = state
        .bookings
        .get(&access.principal, BookingId::from_uuid(path.1))
        .await?;
    Ok(Json(found.into()))
}

macro_rules! booking_action {
    ($name:ident, $permission:ty, $service:ident, $method:ident, $path:literal) => {
        #[utoipa::path(post, path = $path,
                    params(("tid" = Uuid, Path), ("bid" = Uuid, Path)), security(("bearer" = [])),
                    responses((status = 200, body = BookingView), (status = 403, body = ErrorBody),
                        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
        pub async fn $name(
            access: RequirePermission<$permission>,
            State(state): State<SharedState>,
            Path(path): Path<(Uuid, Uuid)>,
        ) -> Result<Json<BookingView>, ApiError> {
            let booking = state
                .$service
                .$method(&access.principal, BookingId::from_uuid(path.1))
                .await?;
            Ok(Json(booking.into()))
        }
    };
}

booking_action!(
    approve,
    BookingApprove,
    bookings,
    approve,
    "/api/v1/admin/tenants/{tid}/bookings/{bid}/approve"
);
booking_action!(
    reject,
    BookingApprove,
    bookings,
    reject,
    "/api/v1/admin/tenants/{tid}/bookings/{bid}/reject"
);
booking_action!(
    check_in,
    BookingAttend,
    bookings,
    check_in,
    "/api/v1/admin/tenants/{tid}/bookings/{bid}/check-in"
);
booking_action!(
    complete,
    BookingAttend,
    bookings,
    complete,
    "/api/v1/admin/tenants/{tid}/bookings/{bid}/complete"
);

booking_action!(
    no_show,
    BookingAttend,
    payments,
    no_show,
    "/api/v1/admin/tenants/{tid}/bookings/{bid}/no-show"
);
booking_action!(
    cancel_by_tenant,
    BookingManageOverride,
    payments,
    cancel_by_tenant,
    "/api/v1/admin/tenants/{tid}/bookings/{bid}/cancel-by-tenant"
);

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/bookings/{bid}/sensitive-notes",
    params(("tid" = Uuid, Path), ("bid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = NotesResponse), (status = 404, body = ErrorBody)))]
pub async fn sensitive_notes(
    access: RequirePermission<BookingSensitiveRead>,
    State(state): State<SharedState>,
    Path(path): Path<(Uuid, Uuid)>,
) -> Result<
    (
        [(axum::http::HeaderName, &'static str); 1],
        Json<NotesResponse>,
    ),
    ApiError,
> {
    let notes = state
        .bookings
        .sensitive_notes(&access.principal, BookingId::from_uuid(path.1))
        .await?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(NotesResponse::new(&notes)),
    ))
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/bookings/{bid}/reschedule",
    params(("tid" = Uuid, Path), ("bid" = Uuid, Path)), request_body = RescheduleBody,
    security(("bearer" = [])),
    responses((status = 200, body = BookingView), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn reschedule(
    access: RequirePermission<BookingManageOverride>,
    State(state): State<SharedState>,
    Path(path): Path<(Uuid, Uuid)>,
    Body(body): Body<RescheduleBody>,
) -> Result<Json<BookingView>, ApiError> {
    let proposal = Proposal {
        start_at: instant(&body.start_at, "start_at")?,
        resource_ids: body
            .resource_ids
            .into_iter()
            .map(ResourceId::from_uuid)
            .collect(),
        reason: body.reason,
    };
    let moved = state
        .reschedules
        .direct(&access.principal, BookingId::from_uuid(path.1), proposal)
        .await?;
    Ok(Json(moved.into()))
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/reschedule-requests",
    params(("tid" = Uuid, Path), Page), security(("bearer" = [])),
    responses((status = 200, body = Vec<RescheduleView>), (status = 403, body = ErrorBody)))]
pub async fn pending_requests(
    access: RequirePermission<RescheduleApprove>,
    State(state): State<SharedState>,
    Query(page): Query<Page>,
) -> Result<Json<Vec<RescheduleView>>, ApiError> {
    let found = state
        .reschedules
        .pending(&access.principal, page.after)
        .await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/reschedule-requests/{rid}/approve",
    params(("tid" = Uuid, Path), ("rid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = BookingView), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn approve_request(
    access: RequirePermission<RescheduleApprove>,
    State(state): State<SharedState>,
    Path(path): Path<(Uuid, Uuid)>,
) -> Result<Json<BookingView>, ApiError> {
    let moved = state
        .reschedules
        .approve(&access.principal, RescheduleRequestId::from_uuid(path.1))
        .await?;
    Ok(Json(moved.into()))
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/reschedule-requests/{rid}/reject",
    params(("tid" = Uuid, Path), ("rid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn reject_request(
    access: RequirePermission<RescheduleApprove>,
    State(state): State<SharedState>,
    Path(path): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    state
        .reschedules
        .reject(&access.principal, RescheduleRequestId::from_uuid(path.1))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
