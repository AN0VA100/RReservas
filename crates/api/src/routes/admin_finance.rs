//! `/api/v1/admin/tenants/{tid}/payments` y `/refunds`.

use application::{
    payment_ports::{PaymentRecord, RefundView},
    payments::RefundSettlement,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::{get, post},
};
use domain::RefundId;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    extract::{
        RequirePermission,
        permission::{PaymentRead, RefundMarkProcessed},
    },
    routes::dto::Page,
};

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/tenants/{tid}/payments", get(payments))
        .route("/tenants/{tid}/refunds", get(refunds))
        .route(
            "/tenants/{tid}/refunds/{rid}/mark-processed",
            post(mark_processed),
        )
}

#[derive(Serialize, ToSchema)]
pub struct PaymentView {
    id: Uuid,
    booking_id: Uuid,
    provider: String,
    payment_type: &'static str,
    amount_clp: i64,
    status: &'static str,
    external_payment_id: Option<String>,
    paid_at: Option<String>,
    forfeited_at: Option<String>,
    created_at: String,
}

impl From<PaymentRecord> for PaymentView {
    fn from(p: PaymentRecord) -> Self {
        Self {
            id: p.id.as_uuid(),
            booking_id: p.booking_id.as_uuid(),
            provider: p.provider,
            payment_type: p.payment_type.as_str(),
            amount_clp: p.amount_clp,
            status: p.status.as_str(),
            external_payment_id: p.external_payment_id,
            paid_at: p.paid_at.map(|t| t.to_string()),
            forfeited_at: p.forfeited_at.map(|t| t.to_string()),
            created_at: p.created_at.to_string(),
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct RefundItem {
    id: Uuid,
    payment_id: Uuid,
    booking_id: Uuid,
    amount_clp: i64,
    reason: &'static str,
    status: &'static str,
    provider_refund_id: Option<String>,
    notes: String,
    created_at: String,
}

impl From<RefundView> for RefundItem {
    fn from(r: RefundView) -> Self {
        Self {
            id: r.id.as_uuid(),
            payment_id: r.payment_id.as_uuid(),
            booking_id: r.booking_id.as_uuid(),
            amount_clp: r.amount_clp,
            reason: r.reason.as_str(),
            status: r.status.as_str(),
            provider_refund_id: r.provider_refund_id,
            notes: r.notes,
            created_at: r.created_at.to_string(),
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessedBody {
    provider_refund_id: Option<String>,
    #[serde(default)]
    notes: String,
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/payments",
    params(("tid" = Uuid, Path), Page), security(("bearer" = [])),
    responses((status = 200, body = Vec<PaymentView>), (status = 403, body = ErrorBody)))]
pub async fn payments(
    access: RequirePermission<PaymentRead>,
    State(state): State<SharedState>,
    Query(page): Query<Page>,
) -> Result<Json<Vec<PaymentView>>, ApiError> {
    let found = state
        .payments
        .list_payments(&access.principal, page.after)
        .await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/refunds",
    params(("tid" = Uuid, Path), Page), security(("bearer" = [])),
    responses((status = 200, body = Vec<RefundItem>), (status = 403, body = ErrorBody)))]
pub async fn refunds(
    access: RequirePermission<PaymentRead>,
    State(state): State<SharedState>,
    Query(page): Query<Page>,
) -> Result<Json<Vec<RefundItem>>, ApiError> {
    let found = state
        .payments
        .list_refunds(&access.principal, page.after)
        .await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/refunds/{rid}/mark-processed",
    params(("tid" = Uuid, Path), ("rid" = Uuid, Path)), request_body = ProcessedBody,
    security(("bearer" = [])),
    responses((status = 200, body = RefundItem), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn mark_processed(
    access: RequirePermission<RefundMarkProcessed>,
    State(state): State<SharedState>,
    Path(path): Path<(Uuid, Uuid)>,
    Body(body): Body<ProcessedBody>,
) -> Result<Json<RefundItem>, ApiError> {
    let refund = state
        .payments
        .mark_refund_processed(
            &access.principal,
            RefundId::from_uuid(path.1),
            RefundSettlement {
                provider_refund_id: body.provider_refund_id,
                notes: body.notes,
            },
        )
        .await?;
    Ok(Json(refund.into()))
}
