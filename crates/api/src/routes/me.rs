//! `/api/v1/me`: cuenta global del cliente. La guardia de zona exige `aud = customer`.

use application::{booking::SignedInCustomer, reschedule::Client};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post},
};
use domain::{BookingId, RescheduleRequestId, types::Audience};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    extract::{RequireAudience, audience},
    routes::dto::{
        BookingSummaryView, BookingView, CheckoutResponse, RefundRequested, RescheduleRequestBody,
        RescheduleView,
    },
};

type Customer = RequireAudience<audience::Customer>;

pub fn router() -> Router<SharedState> {
    let one = "/bookings/{bid}";
    Router::new()
        .route("/bookings", get(bookings))
        .route("/bookings/claim", post(claim))
        .route(&format!("{one}/cancel"), post(cancel))
        .route(&format!("{one}/refund"), post(refund))
        .route(&format!("{one}/payment"), post(payment))
}

/// Aparte para llevar su propio límite de peticiones.
pub fn reschedules() -> Router<SharedState> {
    let one = "/bookings/{bid}";
    Router::new()
        .route(
            &format!("{one}/reschedule-requests"),
            post(request_reschedule),
        )
        .route(
            &format!("{one}/reschedule-requests/{{rid}}"),
            delete(withdraw_reschedule),
        )
}

async fn signed_in(state: &SharedState, access: &Customer) -> Result<SignedInCustomer, ApiError> {
    debug_assert_eq!(access.0.audience, Audience::Customer);
    Ok(SignedInCustomer {
        account_id: access.0.account_id,
        customer_id: state.auth.customer_of(&access.0).await?,
    })
}

async fn client(state: &SharedState, access: &Customer, booking: Uuid) -> Result<Client, ApiError> {
    let customer = signed_in(state, access).await?;
    Ok(state
        .self_service
        .customer(customer, BookingId::from_uuid(booking))
        .await?)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClaimBody {
    /// Token del enlace de gestión de la reserva.
    manage_token: String,
}

#[derive(Serialize, ToSchema)]
pub struct Claimed {
    booking_id: Uuid,
}

#[utoipa::path(get, path = "/api/v1/me/bookings", security(("bearer" = [])),
    responses((status = 200, body = Vec<BookingSummaryView>), (status = 403, body = ErrorBody)))]
pub async fn bookings(
    access: Customer,
    State(state): State<SharedState>,
) -> Result<Json<Vec<BookingSummaryView>>, ApiError> {
    let customer = signed_in(&state, &access).await?;
    let found = state.self_service.bookings(customer).await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[utoipa::path(post, path = "/api/v1/me/bookings/claim", request_body = ClaimBody,
    security(("bearer" = [])),
    responses((status = 200, body = Claimed), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn claim(
    access: Customer,
    State(state): State<SharedState>,
    Body(body): Body<ClaimBody>,
) -> Result<Json<Claimed>, ApiError> {
    let customer = signed_in(&state, &access).await?;
    let id = state
        .self_service
        .claim(customer, &body.manage_token)
        .await?;
    Ok(Json(Claimed {
        booking_id: id.as_uuid(),
    }))
}

#[utoipa::path(post, path = "/api/v1/me/bookings/{bid}/cancel", params(("bid" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 200, body = BookingView), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn cancel(
    access: Customer,
    State(state): State<SharedState>,
    Path(bid): Path<Uuid>,
) -> Result<Json<BookingView>, ApiError> {
    let client = client(&state, &access, bid).await?;
    let booking = state.payments.cancel_by_client(client).await?;
    Ok(Json(booking.into()))
}

#[utoipa::path(post, path = "/api/v1/me/bookings/{bid}/refund", params(("bid" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 201, body = RefundRequested), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn refund(
    access: Customer,
    State(state): State<SharedState>,
    Path(bid): Path<Uuid>,
) -> Result<(StatusCode, Json<RefundRequested>), ApiError> {
    let client = client(&state, &access, bid).await?;
    let id = state.payments.request_refund(client).await?;
    Ok((
        StatusCode::CREATED,
        Json(RefundRequested {
            refund_id: id.as_uuid(),
        }),
    ))
}

#[utoipa::path(post, path = "/api/v1/me/bookings/{bid}/payment", params(("bid" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 200, body = CheckoutResponse), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn payment(
    access: Customer,
    State(state): State<SharedState>,
    Path(bid): Path<Uuid>,
) -> Result<Json<CheckoutResponse>, ApiError> {
    let client = client(&state, &access, bid).await?;
    Ok(Json(state.payments.checkout(client).await?.into()))
}

#[utoipa::path(post, path = "/api/v1/me/bookings/{bid}/reschedule-requests",
    params(("bid" = Uuid, Path)), request_body = RescheduleRequestBody,
    security(("bearer" = [])),
    responses((status = 201, body = RescheduleView), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn request_reschedule(
    access: Customer,
    State(state): State<SharedState>,
    Path(bid): Path<Uuid>,
    Body(body): Body<RescheduleRequestBody>,
) -> Result<(StatusCode, Json<RescheduleView>), ApiError> {
    let client = client(&state, &access, bid).await?;
    let record = state.reschedules.request(client, body.proposal()?).await?;
    Ok((StatusCode::CREATED, Json(record.into())))
}

#[utoipa::path(delete, path = "/api/v1/me/bookings/{bid}/reschedule-requests/{rid}",
    params(("bid" = Uuid, Path), ("rid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 204), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn withdraw_reschedule(
    access: Customer,
    State(state): State<SharedState>,
    Path((bid, rid)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let client = client(&state, &access, bid).await?;
    state
        .reschedules
        .withdraw(client, RescheduleRequestId::from_uuid(rid))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
