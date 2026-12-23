//! Imágenes de referencia: subida por el titular y lectura auditada por el local.

use application::{
    attachments::{AttachmentRecord, Download, UploadRequest},
    booking::SignedInCustomer,
    reschedule::Client,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    routing::{get, post},
};
use domain::BookingId;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    extract::{RequirePermission, permission::BookingSensitiveRead},
};

pub fn public() -> Router<SharedState> {
    let base = "/tenants/{slug}/bookings/{id}/attachments";
    Router::new()
        .route(&format!("{base}/presign"), post(presign))
        .route(&format!("{base}/confirm"), post(confirm))
}

pub fn admin() -> Router<SharedState> {
    let base = "/tenants/{tid}/bookings/{bid}/attachments";
    Router::new()
        .route(base, get(list))
        .route(&format!("{base}/{{aid}}"), get(download))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PresignBody {
    content_type: String,
    size_bytes: usize,
    /// Versión aceptada de `sensitive_data_processing`, si aún no se ha consentido.
    sensitive_data_processing: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct PresignResponse {
    attachment_id: Uuid,
    /// `PUT` del archivo con este `Content-Type` y exactamente los bytes declarados.
    upload_url: String,
    content_type: &'static str,
    expires_in_secs: u32,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfirmBody {
    attachment_id: Uuid,
}

#[derive(Serialize, ToSchema)]
pub struct AttachmentView {
    id: Uuid,
    content_type: &'static str,
    size_bytes: u64,
    width_px: Option<u32>,
    height_px: Option<u32>,
    status: &'static str,
}

impl From<AttachmentRecord> for AttachmentView {
    fn from(a: AttachmentRecord) -> Self {
        Self {
            id: a.id,
            content_type: a.kind.as_str(),
            size_bytes: a.size_bytes,
            width_px: a.width,
            height_px: a.height,
            status: a.status.as_str(),
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct DownloadView {
    pub(crate) url: String,
    pub(crate) expires_in_secs: u32,
}

impl From<Download> for DownloadView {
    fn from(d: Download) -> Self {
        Self {
            url: d.url,
            expires_in_secs: d.expires_in_secs,
        }
    }
}

/// El titular: sesión de cliente, o el token de gestión en `X-Manage-Token`.
async fn owner(
    state: &SharedState,
    headers: &HeaderMap,
    booking: Uuid,
) -> Result<Client, ApiError> {
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        let token = value
            .to_str()
            .ok()
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(ApiError::Unauthorized)?;
        let principal = state.auth.authenticate(token).await?;
        let customer = SignedInCustomer {
            account_id: principal.account_id,
            customer_id: state.auth.customer_of(&principal).await?,
        };
        return Ok(state
            .self_service
            .customer(customer, BookingId::from_uuid(booking))
            .await?);
    }
    let token = headers
        .get("x-manage-token")
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError::Unauthorized)?;
    Ok(state.self_service.guest(token).await?)
}

#[utoipa::path(post, path = "/api/v1/tenants/{slug}/bookings/{id}/attachments/presign",
    params(("slug" = String, Path), ("id" = Uuid, Path),
        ("X-Manage-Token" = Option<String>, Header)),
    request_body = PresignBody, security((), ("bearer" = [])),
    responses((status = 201, body = PresignResponse), (status = 400, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn presign(
    State(state): State<SharedState>,
    Path((slug, id)): Path<(String, Uuid)>,
    headers: HeaderMap,
    Body(body): Body<PresignBody>,
) -> Result<(StatusCode, Json<PresignResponse>), ApiError> {
    let client = owner(&state, &headers, id).await?;
    let ticket = state
        .attachments
        .presign(
            &slug,
            client,
            BookingId::from_uuid(id),
            UploadRequest {
                content_type: body.content_type,
                size_bytes: body.size_bytes,
                consent_version: body.sensitive_data_processing,
            },
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(PresignResponse {
            attachment_id: ticket.attachment_id,
            upload_url: ticket.url,
            content_type: ticket.content_type.as_str(),
            expires_in_secs: ticket.expires_in_secs,
        }),
    ))
}

#[utoipa::path(post, path = "/api/v1/tenants/{slug}/bookings/{id}/attachments/confirm",
    params(("slug" = String, Path), ("id" = Uuid, Path),
        ("X-Manage-Token" = Option<String>, Header)),
    request_body = ConfirmBody, security((), ("bearer" = [])),
    responses((status = 200, body = AttachmentView), (status = 400, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn confirm(
    State(state): State<SharedState>,
    Path((slug, id)): Path<(String, Uuid)>,
    headers: HeaderMap,
    Body(body): Body<ConfirmBody>,
) -> Result<Json<AttachmentView>, ApiError> {
    let client = owner(&state, &headers, id).await?;
    let record = state
        .attachments
        .confirm(&slug, client, BookingId::from_uuid(id), body.attachment_id)
        .await?;
    Ok(Json(record.into()))
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/bookings/{bid}/attachments",
    params(("tid" = Uuid, Path), ("bid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = Vec<AttachmentView>), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)))]
pub async fn list(
    access: RequirePermission<BookingSensitiveRead>,
    State(state): State<SharedState>,
    Path(ids): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<AttachmentView>>, ApiError> {
    let found = state
        .attachments
        .list(&access.principal, BookingId::from_uuid(ids.1))
        .await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/bookings/{bid}/attachments/{aid}",
    params(("tid" = Uuid, Path), ("bid" = Uuid, Path), ("aid" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 200, body = DownloadView), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)))]
pub async fn download(
    access: RequirePermission<BookingSensitiveRead>,
    State(state): State<SharedState>,
    Path(ids): Path<(Uuid, Uuid, Uuid)>,
) -> Result<Json<DownloadView>, ApiError> {
    let link = state
        .attachments
        .download(&access.principal, BookingId::from_uuid(ids.1), ids.2)
        .await?;
    Ok(Json(link.into()))
}
