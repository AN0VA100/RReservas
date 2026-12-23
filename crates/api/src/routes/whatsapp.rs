//! Webhook de WhatsApp Cloud API. La autenticación es `X-Hub-Signature-256` sobre el cuerpo
//! crudo; hasta comprobarla no se toca la base.

use application::{AppError, whatsapp_bot_service::Received};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use infrastructure::whatsapp::meta;
use serde::Deserialize;
use utoipa::IntoParams;

use crate::{
    SharedState,
    error::{ApiError, ErrorBody},
};

/// Meta puede agrupar varios mensajes en un aviso.
const BODY_LIMIT_BYTES: usize = 256 * 1024;

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/webhooks/whatsapp", get(challenge).post(receive))
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ChallengeParams {
    #[serde(rename = "hub.mode")]
    #[param(rename = "hub.mode")]
    mode: Option<String>,
    #[serde(rename = "hub.verify_token")]
    #[param(rename = "hub.verify_token")]
    verify_token: Option<String>,
    #[serde(rename = "hub.challenge")]
    #[param(rename = "hub.challenge")]
    challenge: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/webhooks/whatsapp", params(ChallengeParams),
    responses((status = 200, body = String), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)))]
pub async fn challenge(
    State(state): State<SharedState>,
    Query(params): Query<ChallengeParams>,
) -> Result<String, ApiError> {
    let whatsapp = state.whatsapp.as_ref().ok_or(AppError::NotFound)?;
    let valid = params.mode.as_deref() == Some("subscribe")
        && params
            .verify_token
            .is_some_and(|t| whatsapp.webhook.verifies_token(&t));
    if !valid {
        return Err(AppError::Access(domain::rbac::AccessError::Forbidden).into());
    }
    params.challenge.ok_or(ApiError::BadRequest)
}

#[utoipa::path(post, path = "/api/v1/webhooks/whatsapp",
    params(("x-hub-signature-256" = String, Header)), request_body = String,
    responses((status = 200), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 413, description = "Cuerpo demasiado grande")))]
pub async fn receive(
    State(state): State<SharedState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let whatsapp = state.whatsapp.as_ref().ok_or(AppError::NotFound)?;
    let signature = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok());
    if !whatsapp.webhook.verifies(&body, signature) {
        return Err(AppError::InvalidSignature.into());
    }
    let messages = meta::parse(&body).ok_or(ApiError::BadRequest)?;
    let mut failure = None;
    for message in messages {
        // Exceso de mensajes de un número: se confirman a Meta y se descartan.
        if !state.limiters.allows_phone(&message.from) {
            tracing::warn!("mensajes de WhatsApp descartados por exceso");
            continue;
        }
        match whatsapp.bot.receive(message).await {
            Ok(Received::Handled { failed_sends }) if failed_sends > 0 => {
                tracing::warn!(failed_sends, "respuestas de WhatsApp no entregadas");
            }
            Ok(_) => {}
            // Los demás del lote se procesan igual; Meta reintenta y el `wamid` los descarta.
            Err(error) => failure = Some(error),
        }
    }
    match failure {
        Some(error) => Err(error.into()),
        None => Ok(StatusCode::OK),
    }
}
