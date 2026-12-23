//! Salud del proceso y especificación OpenAPI.

use std::time::Duration;

use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use serde::Serialize;
use utoipa::{OpenApi, ToSchema};

use crate::{SharedState, openapi::ApiDoc};

const READY_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Serialize, ToSchema)]
pub struct HealthView {
    /// `ok` o `unavailable`.
    status: &'static str,
    /// Tareas en segundo plano sin una pasada correcta reciente. La API sigue atendiendo.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    stalled_workers: Vec<&'static str>,
}

pub fn health() -> Router<SharedState> {
    Router::new()
        .route("/health/live", get(live))
        .route("/health/ready", get(ready))
}

pub fn openapi() -> Router<SharedState> {
    Router::new().route("/openapi.json", get(document))
}

#[utoipa::path(get, path = "/api/v1/health/live",
    responses((status = 200, body = HealthView)))]
pub async fn live() -> Json<HealthView> {
    Json(HealthView {
        status: "ok",
        stalled_workers: Vec::new(),
    })
}

#[utoipa::path(get, path = "/api/v1/health/ready",
    responses((status = 200, body = HealthView), (status = 503, body = HealthView)))]
pub async fn ready(State(state): State<SharedState>) -> (StatusCode, Json<HealthView>) {
    let ping = sqlx::query("SELECT 1").execute(&state.pool);
    match tokio::time::timeout(READY_TIMEOUT, ping).await {
        Ok(Ok(_)) => (
            StatusCode::OK,
            Json(HealthView {
                status: "ok",
                stalled_workers: state.heartbeats.stalled(),
            }),
        ),
        Ok(Err(_)) | Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthView {
                status: "unavailable",
                stalled_workers: Vec::new(),
            }),
        ),
    }
}

async fn document() -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(ApiDoc::openapi()),
    )
}
