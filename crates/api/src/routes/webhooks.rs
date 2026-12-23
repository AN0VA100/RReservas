//! Avisos de proveedores de pago. La autenticación es la firma del cuerpo.

use application::{payments::WebhookOutcome, ports::WebhookRequest};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::HeaderMap,
    routing::post,
};
use domain::TenantId;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, ErrorBody},
};

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/webhooks/mock/{tenant_id}", post(mock))
        .route("/webhooks/mercadopago/{tenant_id}", post(mercadopago))
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
}

const BODY_LIMIT_BYTES: usize = 32 * 1024;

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
    let request = WebhookRequest {
        signature,
        body: &body,
        ..WebhookRequest::default()
    };
    let outcome = state
        .payments
        .webhook("mock", TenantId::from_uuid(tenant), request)
        .await?;
    Ok(receipt(outcome))
}

fn receipt(outcome: WebhookOutcome) -> Json<WebhookReceipt> {
    Json(WebhookReceipt {
        result: match outcome {
            WebhookOutcome::Applied => "applied",
            WebhookOutcome::Duplicate => "duplicate",
            WebhookOutcome::Pending => "pending",
            WebhookOutcome::Ignored => "ignored",
        },
    })
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MercadoPagoParams {
    /// Identificador del recurso avisado; es la parte firmada de la URL.
    #[serde(rename = "data.id")]
    #[param(rename = "data.id")]
    data_id: Option<String>,
    /// `payment`; otros temas se aceptan y se ignoran.
    #[serde(rename = "type")]
    #[param(rename = "type")]
    topic: Option<String>,
}

#[utoipa::path(post, path = "/api/v1/webhooks/mercadopago/{tenant_id}",
    params(("tenant_id" = Uuid, Path), MercadoPagoParams,
        ("x-signature" = String, Header), ("x-request-id" = String, Header)),
    request_body = String,
    responses((status = 200, body = WebhookReceipt), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 413, description = "Cuerpo demasiado grande")))]
pub async fn mercadopago(
    State(state): State<SharedState>,
    Path(tenant): Path<Uuid>,
    Query(params): Query<MercadoPagoParams>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<WebhookReceipt>, ApiError> {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let request = WebhookRequest {
        signature: header("x-signature"),
        request_id: header("x-request-id"),
        data_id: params.data_id.as_deref(),
        topic: params.topic.as_deref(),
        body: &body,
    };
    let outcome = state
        .payments
        .webhook("mercadopago", TenantId::from_uuid(tenant), request)
        .await?;
    Ok(receipt(outcome))
}
