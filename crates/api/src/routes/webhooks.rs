//! Avisos de proveedores de pago. La autenticación es la firma del cuerpo.

use application::{payments::WebhookOutcome, ports::WebhookRequest};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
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
        .route(
            "/webhooks/google-calendar/{tenant_id}",
            post(google_calendar),
        )
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
}

/// Aparte para poder limitar su frecuencia: cada llamada puede preguntar a Transbank.
pub fn webpay() -> Router<SharedState> {
    Router::new()
        .route(
            "/webhooks/webpay/{tenant_id}/return",
            get(webpay_return_get).post(webpay_return_post),
        )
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

#[utoipa::path(post, path = "/api/v1/webhooks/google-calendar/{tenant_id}",
    params(("tenant_id" = Uuid, Path), ("x-goog-channel-id" = String, Header),
        ("x-goog-channel-token" = String, Header), ("x-goog-resource-state" = String, Header)),
    responses((status = 200), (status = 401, body = ErrorBody)))]
pub async fn google_calendar(
    State(state): State<SharedState>,
    Path(tenant): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    };
    state
        .sync
        .notification(
            TenantId::from_uuid(tenant),
            header("x-goog-channel-id"),
            header("x-goog-channel-token"),
            header("x-goog-resource-state"),
        )
        .await?;
    Ok(StatusCode::OK)
}

/// El retorno del navegador desde Webpay. Solo `token_ws` lleva a `commit`; cualquier otro
/// parámetro se ignora, y `TBK_TOKEN` significa que el pago se abandonó.
async fn webpay_return(
    state: SharedState,
    tenant: Uuid,
    encoded: &[u8],
) -> Result<Response, ApiError> {
    let (mut token_ws, mut aborted) = (None, false);
    for (name, value) in url::form_urlencoded::parse(encoded) {
        match name.as_ref() {
            "token_ws" => token_ws = Some(value.into_owned()),
            "TBK_TOKEN" | "TBK_ORDEN_COMPRA" => aborted = true,
            _ => {}
        }
    }
    let result = match token_ws.filter(|_| !aborted) {
        Some(token) => {
            let request = WebhookRequest {
                data_id: Some(&token),
                body: encoded,
                ..WebhookRequest::default()
            };
            let outcome = state
                .payments
                .webhook("webpay", TenantId::from_uuid(tenant), request)
                .await?;
            receipt(outcome)
        }
        None => Json(WebhookReceipt { result: "aborted" }),
    };
    Ok(match &state.payment_return_url {
        // Sin resultado en la URL: el frontend consulta el estado de la reserva.
        Some(url) => Redirect::to(url).into_response(),
        None => result.into_response(),
    })
}

#[utoipa::path(get, path = "/api/v1/webhooks/webpay/{tenant_id}/return",
    params(("tenant_id" = Uuid, Path), ("token_ws" = Option<String>, Query),
        ("TBK_TOKEN" = Option<String>, Query)),
    responses((status = 200, body = WebhookReceipt), (status = 303), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody)))]
pub async fn webpay_return_get(
    State(state): State<SharedState>,
    Path(tenant): Path<Uuid>,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    webpay_return(state, tenant, query.unwrap_or_default().as_bytes()).await
}

#[utoipa::path(post, path = "/api/v1/webhooks/webpay/{tenant_id}/return",
    params(("tenant_id" = Uuid, Path)),
    request_body(content = String, content_type = "application/x-www-form-urlencoded"),
    responses((status = 200, body = WebhookReceipt), (status = 303), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody)))]
pub async fn webpay_return_post(
    State(state): State<SharedState>,
    Path(tenant): Path<Uuid>,
    body: Bytes,
) -> Result<Response, ApiError> {
    webpay_return(state, tenant, &body).await
}
