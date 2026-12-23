//! Avisos de proveedores de pago. La autenticación es la firma del cuerpo.

use application::payments::WebhookOutcome;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
    routing::post,
};
use domain::TenantId;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, ErrorBody},
};

pub fn router() -> Router<SharedState> {
    Router::new().route("/webhooks/mock/{tenant_id}", post(mock))
}

#[derive(Serialize, ToSchema)]
pub struct WebhookReceipt {
    /// `applied`, `duplicate`, `pending` o `ignored`.
    result: &'static str,
}

#[utoipa::path(post, path = "/api/v1/webhooks/mock/{tenant_id}",
    params(("tenant_id" = Uuid, Path), ("x-mock-signature" = String, Header)),
    request_body = String,
    responses((status = 200, body = WebhookReceipt), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody)))]
pub async fn mock(
    State(state): State<SharedState>,
    Path(tenant): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<WebhookReceipt>, ApiError> {
    let signature = headers
        .get("x-mock-signature")
        .and_then(|v| v.to_str().ok());
    let outcome = state
        .payments
        .webhook(TenantId::from_uuid(tenant), signature, &body)
        .await?;
    Ok(Json(WebhookReceipt {
        result: match outcome {
            WebhookOutcome::Applied => "applied",
            WebhookOutcome::Duplicate => "duplicate",
            WebhookOutcome::Pending => "pending",
            WebhookOutcome::Ignored => "ignored",
        },
    }))
}
