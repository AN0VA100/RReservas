//! `/api/v1/manage/{token}`: autoservicio del invitado. El token es la credencial: no hay
//! cookies (ni por tanto CSRF) y nada de la respuesta se guarda en caché.

use application::reschedule::Client;
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderName, StatusCode, header},
    routing::{delete, get, post},
};
use domain::RescheduleRequestId;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    routes::dto::{
        BookingSummaryView, BookingView, CheckoutResponse, RefundRequested, RescheduleRequestBody,
        RescheduleView,
    },
};

pub fn router() -> Router<SharedState> {
    let base = "/manage/{token}";
    Router::new()
        .route(base, get(view))
        .route(&format!("{base}/cancel"), post(cancel))
        .route(&format!("{base}/refund"), post(refund))
        .route(&format!("{base}/payment"), post(payment))
        .route(
            &format!("{base}/reschedule-requests"),
            post(request_reschedule),
        )
        .route(
            &format!("{base}/reschedule-requests/{{rid}}"),
            delete(withdraw_reschedule),
        )
}

#[derive(Serialize, ToSchema)]
pub struct ManagedBookingView {
    #[serde(flatten)]
    booking: BookingSummaryView,
    pending_reschedule: Option<RescheduleView>,
}

async fn guest(state: &SharedState, token: &str) -> Result<Client, ApiError> {
    Ok(state.self_service.guest(token).await?)
}

type Private<T> = ([(HeaderName, &'static str); 2], Json<T>);

#[utoipa::path(get, path = "/api/v1/manage/{token}", params(("token" = String, Path)),
    responses((status = 200, body = ManagedBookingView), (status = 404, body = ErrorBody)))]
pub async fn view(
    State(state): State<SharedState>,
    Path(token): Path<String>,
) -> Result<Private<ManagedBookingView>, ApiError> {
    let client = guest(&state, &token).await?;
    let found = state.self_service.view(client).await?;
    Ok((
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Json(ManagedBookingView {
            booking: found.summary.into(),
            pending_reschedule: found.pending_reschedule.map(Into::into),
        }),
    ))
}

#[utoipa::path(post, path = "/api/v1/manage/{token}/cancel", params(("token" = String, Path)),
    responses((status = 200, body = BookingView), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn cancel(
    State(state): State<SharedState>,
    Path(token): Path<String>,
) -> Result<Json<BookingView>, ApiError> {
    let client = guest(&state, &token).await?;
    let booking = state.payments.cancel_by_client(client).await?;
    Ok(Json(booking.into()))
}

#[utoipa::path(post, path = "/api/v1/manage/{token}/refund", params(("token" = String, Path)),
    responses((status = 201, body = RefundRequested), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn refund(
    State(state): State<SharedState>,
    Path(token): Path<String>,
) -> Result<(StatusCode, Json<RefundRequested>), ApiError> {
    let client = guest(&state, &token).await?;
    let id = state.payments.request_refund(client).await?;
    Ok((
        StatusCode::CREATED,
        Json(RefundRequested {
            refund_id: id.as_uuid(),
        }),
    ))
}

#[utoipa::path(post, path = "/api/v1/manage/{token}/payment", params(("token" = String, Path)),
    responses((status = 200, body = CheckoutResponse), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn payment(
    State(state): State<SharedState>,
    Path(token): Path<String>,
) -> Result<Json<CheckoutResponse>, ApiError> {
    let client = guest(&state, &token).await?;
    Ok(Json(state.payments.checkout(client).await?.into()))
}

#[utoipa::path(post, path = "/api/v1/manage/{token}/reschedule-requests",
    params(("token" = String, Path)), request_body = RescheduleRequestBody,
    responses((status = 201, body = RescheduleView), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn request_reschedule(
    State(state): State<SharedState>,
    Path(token): Path<String>,
    Body(body): Body<RescheduleRequestBody>,
) -> Result<(StatusCode, Json<RescheduleView>), ApiError> {
    let client = guest(&state, &token).await?;
    let record = state.reschedules.request(client, body.proposal()?).await?;
    Ok((StatusCode::CREATED, Json(record.into())))
}

#[utoipa::path(delete, path = "/api/v1/manage/{token}/reschedule-requests/{rid}",
    params(("token" = String, Path), ("rid" = Uuid, Path)),
    responses((status = 204), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn withdraw_reschedule(
    State(state): State<SharedState>,
    Path((token, rid)): Path<(String, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let client = guest(&state, &token).await?;
    state
        .reschedules
        .withdraw(client, RescheduleRequestId::from_uuid(rid))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
