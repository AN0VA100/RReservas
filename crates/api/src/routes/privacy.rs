//! Privacidad (Ley N° 21.719): `/me/privacy`, gestión del local, cartera y plataforma.

use application::{
    booking::SignedInCustomer,
    privacy::{
        CustomerCard, CustomerRequest, ExportLinks, NewIncident, NewProcessor, RequestSubject,
    },
    privacy_ports::{ConsentRecord, DataProcessor, Incident, RequestRecord},
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, patch, post},
};
use domain::{BookingId, CustomerId, TenantId};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    extract::{
        RequireAudience, RequirePermission, RequireStepUp, audience,
        permission::{CustomerCrmExport, CustomerCrmRead, PlatformCompliance, PrivacyArsopManage},
    },
    routes::{
        attachments::DownloadView,
        dto::{Page, instant, parse},
    },
};

type Customer = RequireAudience<audience::Customer>;

pub fn me() -> Router<SharedState> {
    Router::new()
        .route("/privacy/consents", get(consents))
        .route("/privacy/consents/{purpose}/revoke", post(revoke))
        .route("/privacy/requests", get(my_requests).post(create_request))
        .route("/privacy/requests/{rid}/export", get(my_export))
}

pub fn admin() -> Router<SharedState> {
    let requests = "/tenants/{tid}/privacy/requests";
    Router::new()
        .route(requests, get(tenant_requests).post(tenant_create_request))
        .route(&format!("{requests}/{{rid}}"), patch(tenant_update_request))
        .route(&format!("{requests}/{{rid}}/execute"), post(tenant_execute))
        .route(&format!("{requests}/{{rid}}/export"), get(tenant_export))
        .route(
            "/tenants/{tid}/privacy/retention",
            get(retention).put(set_retention),
        )
        .route("/tenants/{tid}/customers", get(customers))
        .route("/tenants/{tid}/customers/export", post(export_customers))
}

pub fn platform() -> Router<SharedState> {
    Router::new()
        .route("/incidents", get(incidents).post(create_incident))
        .route("/processors", get(processors).post(create_processor))
}

async fn signed_in(state: &SharedState, access: &Customer) -> Result<SignedInCustomer, ApiError> {
    Ok(SignedInCustomer {
        account_id: access.0.account_id,
        customer_id: state.auth.customer_of(&access.0).await?,
    })
}

#[derive(Serialize, ToSchema)]
pub struct ConsentView {
    id: Uuid,
    tenant_id: Option<Uuid>,
    booking_id: Option<Uuid>,
    purpose: &'static str,
    granted: bool,
    /// Otorgado y no revocado.
    effective: bool,
    supersedes_id: Option<Uuid>,
    policy_version: String,
    recorded_at: String,
}

impl From<ConsentRecord> for ConsentView {
    fn from(c: ConsentRecord) -> Self {
        Self {
            id: c.id,
            tenant_id: c.tenant_id.map(TenantId::as_uuid),
            booking_id: c.booking_id.map(BookingId::as_uuid),
            purpose: c.purpose.as_str(),
            granted: c.granted,
            effective: c.effective,
            supersedes_id: c.supersedes_id,
            policy_version: c.policy_version,
            recorded_at: c.recorded_at.to_string(),
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct Revoked {
    revoked: u32,
}

#[derive(Serialize, ToSchema)]
pub struct RequestView {
    id: Uuid,
    tenant_id: Option<Uuid>,
    booking_id: Option<Uuid>,
    request_type: &'static str,
    status: &'static str,
    received_at: String,
    legal_due_at: String,
    completed_at: Option<String>,
    resolution_summary: String,
    export_ready: bool,
}

impl From<RequestRecord> for RequestView {
    fn from(r: RequestRecord) -> Self {
        Self {
            id: r.id,
            tenant_id: r.tenant_id.map(TenantId::as_uuid),
            booking_id: r.booking_id.map(BookingId::as_uuid),
            request_type: r.request_type.as_str(),
            status: r.status.as_str(),
            received_at: r.received_at.to_string(),
            legal_due_at: r.legal_due_at.to_string(),
            completed_at: r.completed_at.map(|t| t.to_string()),
            resolution_summary: r.resolution_summary,
            export_ready: r.export_key.is_some(),
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct AttachmentLink {
    id: Uuid,
    download: DownloadView,
}

#[derive(Serialize, ToSchema)]
pub struct ExportView {
    package: DownloadView,
    attachments: Vec<AttachmentLink>,
}

impl From<ExportLinks> for ExportView {
    fn from(e: ExportLinks) -> Self {
        Self {
            package: e.package.into(),
            attachments: e
                .attachments
                .into_iter()
                .map(|(id, d)| AttachmentLink {
                    id,
                    download: d.into(),
                })
                .collect(),
        }
    }
}

#[utoipa::path(get, path = "/api/v1/me/privacy/consents", security(("bearer" = [])),
    responses((status = 200, body = Vec<ConsentView>), (status = 403, body = ErrorBody)))]
pub async fn consents(
    access: Customer,
    State(state): State<SharedState>,
) -> Result<Json<Vec<ConsentView>>, ApiError> {
    let customer = signed_in(&state, &access).await?;
    let found = state.privacy.consents(customer).await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[utoipa::path(post, path = "/api/v1/me/privacy/consents/{purpose}/revoke",
    params(("purpose" = String, Path)), security(("bearer" = [])),
    responses((status = 200, body = Revoked), (status = 400, body = ErrorBody)))]
pub async fn revoke(
    access: Customer,
    State(state): State<SharedState>,
    Path(purpose): Path<String>,
) -> Result<Json<Revoked>, ApiError> {
    let customer = signed_in(&state, &access).await?;
    let revoked = state
        .privacy
        .revoke(customer, parse(&purpose, "purpose")?)
        .await?;
    Ok(Json(Revoked { revoked }))
}

#[utoipa::path(get, path = "/api/v1/me/privacy/requests", security(("bearer" = [])),
    responses((status = 200, body = Vec<RequestView>), (status = 403, body = ErrorBody)))]
pub async fn my_requests(
    access: Customer,
    State(state): State<SharedState>,
) -> Result<Json<Vec<RequestView>>, ApiError> {
    let customer = signed_in(&state, &access).await?;
    let found = state.privacy.my_requests(customer).await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CustomerRequestBody {
    /// `access`, `rectification`, `suppression`, `opposition`, `portability` o `restriction`.
    request_type: String,
    /// Sin local: sobre la cuenta global.
    tenant_id: Option<Uuid>,
}

#[utoipa::path(post, path = "/api/v1/me/privacy/requests", request_body = CustomerRequestBody,
    security(("bearer" = [])),
    responses((status = 201, body = RequestView), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn create_request(
    access: Customer,
    State(state): State<SharedState>,
    Body(body): Body<CustomerRequestBody>,
) -> Result<(StatusCode, Json<RequestView>), ApiError> {
    let customer = signed_in(&state, &access).await?;
    let record = state
        .privacy
        .create_request(
            &access.0,
            customer,
            CustomerRequest {
                request_type: parse(&body.request_type, "request_type")?,
                tenant_id: body.tenant_id.map(TenantId::from_uuid),
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(record.into())))
}

#[utoipa::path(get, path = "/api/v1/me/privacy/requests/{rid}/export",
    params(("rid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = ExportView), (status = 404, body = ErrorBody)))]
pub async fn my_export(
    access: Customer,
    State(state): State<SharedState>,
    Path(rid): Path<Uuid>,
) -> Result<Json<ExportView>, ApiError> {
    let customer = signed_in(&state, &access).await?;
    Ok(Json(state.privacy.my_export(customer, rid).await?.into()))
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/privacy/requests",
    params(("tid" = Uuid, Path), Page), security(("bearer" = [])),
    responses((status = 200, body = Vec<RequestView>), (status = 403, body = ErrorBody)))]
pub async fn tenant_requests(
    access: RequirePermission<PrivacyArsopManage>,
    State(state): State<SharedState>,
    Query(page): Query<Page>,
) -> Result<Json<Vec<RequestView>>, ApiError> {
    let found = state
        .privacy
        .tenant_requests(&access.principal, page.after)
        .await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

/// Exactamente uno de `booking_id` o `customer_id`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TenantRequestBody {
    request_type: String,
    booking_id: Option<Uuid>,
    customer_id: Option<Uuid>,
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/privacy/requests",
    params(("tid" = Uuid, Path)), request_body = TenantRequestBody, security(("bearer" = [])),
    responses((status = 201, body = RequestView), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn tenant_create_request(
    access: RequirePermission<PrivacyArsopManage>,
    State(state): State<SharedState>,
    Body(body): Body<TenantRequestBody>,
) -> Result<(StatusCode, Json<RequestView>), ApiError> {
    let subject = match (body.booking_id, body.customer_id) {
        (Some(booking), None) => RequestSubject::Booking(BookingId::from_uuid(booking)),
        (None, Some(customer)) => RequestSubject::Customer(CustomerId::from_uuid(customer)),
        _ => return Err(ApiError::BadRequest),
    };
    let record = state
        .privacy
        .tenant_create_request(
            &access.principal,
            parse(&body.request_type, "request_type")?,
            subject,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(record.into())))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestStatusBody {
    /// `verifying`, `in_progress`, `rejected` o `completed`.
    status: String,
    resolution_summary: Option<String>,
}

#[utoipa::path(patch, path = "/api/v1/admin/tenants/{tid}/privacy/requests/{rid}",
    params(("tid" = Uuid, Path), ("rid" = Uuid, Path)), request_body = RequestStatusBody,
    security(("bearer" = [])),
    responses((status = 200, body = RequestView), (status = 400, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn tenant_update_request(
    access: RequirePermission<PrivacyArsopManage>,
    State(state): State<SharedState>,
    Path(ids): Path<(Uuid, Uuid)>,
    Body(body): Body<RequestStatusBody>,
) -> Result<Json<RequestView>, ApiError> {
    let record = state
        .privacy
        .tenant_update_request(
            &access.principal,
            ids.1,
            parse(&body.status, "status")?,
            body.resolution_summary,
        )
        .await?;
    Ok(Json(record.into()))
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/privacy/requests/{rid}/execute",
    params(("tid" = Uuid, Path), ("rid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = RequestView), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn tenant_execute(
    access: RequirePermission<PrivacyArsopManage>,
    State(state): State<SharedState>,
    Path(ids): Path<(Uuid, Uuid)>,
) -> Result<Json<RequestView>, ApiError> {
    let record = state
        .privacy
        .tenant_execute(&access.principal, ids.1)
        .await?;
    Ok(Json(record.into()))
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/privacy/requests/{rid}/export",
    params(("tid" = Uuid, Path), ("rid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = ExportView), (status = 404, body = ErrorBody)))]
pub async fn tenant_export(
    access: RequirePermission<PrivacyArsopManage>,
    State(state): State<SharedState>,
    Path(ids): Path<(Uuid, Uuid)>,
) -> Result<Json<ExportView>, ApiError> {
    Ok(Json(
        state
            .privacy
            .tenant_export(&access.principal, ids.1)
            .await?
            .into(),
    ))
}

#[derive(Serialize, ToSchema)]
pub struct RetentionView {
    data_category: &'static str,
    retention_days: u32,
    max_allowed_days: u32,
    /// `false` = valor por defecto de la plataforma.
    own: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RetentionBody {
    data_category: String,
    retention_days: u32,
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/privacy/retention",
    params(("tid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = Vec<RetentionView>), (status = 403, body = ErrorBody)))]
pub async fn retention(
    access: RequirePermission<PrivacyArsopManage>,
    State(state): State<SharedState>,
) -> Result<Json<Vec<RetentionView>>, ApiError> {
    let found = state.privacy.retention_policies(&access.principal).await?;
    Ok(Json(
        found
            .into_iter()
            .map(|p| RetentionView {
                data_category: p.category.as_str(),
                retention_days: p.retention_days,
                max_allowed_days: p.max_allowed_days,
                own: p.own,
            })
            .collect(),
    ))
}

#[utoipa::path(put, path = "/api/v1/admin/tenants/{tid}/privacy/retention",
    params(("tid" = Uuid, Path)), request_body = RetentionBody, security(("bearer" = [])),
    responses((status = 204), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody)))]
pub async fn set_retention(
    access: RequirePermission<PrivacyArsopManage>,
    State(state): State<SharedState>,
    Body(body): Body<RetentionBody>,
) -> Result<StatusCode, ApiError> {
    state
        .privacy
        .set_retention_policy(
            &access.principal,
            parse(&body.data_category, "data_category")?,
            body.retention_days,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
pub struct CustomerView {
    customer_id: Uuid,
    full_name: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    no_show_count: i32,
    completed_count: i32,
    is_blocked: bool,
}

impl From<CustomerCard> for CustomerView {
    fn from(c: CustomerCard) -> Self {
        Self {
            customer_id: c.customer_id.as_uuid(),
            full_name: c.full_name,
            email: c.email,
            phone: c.phone,
            no_show_count: c.no_show_count,
            completed_count: c.completed_count,
            is_blocked: c.is_blocked,
        }
    }
}

#[utoipa::path(get, path = "/api/v1/admin/tenants/{tid}/customers",
    params(("tid" = Uuid, Path), Page), security(("bearer" = [])),
    responses((status = 200, body = Vec<CustomerView>), (status = 403, body = ErrorBody)))]
pub async fn customers(
    access: RequirePermission<CustomerCrmRead>,
    State(state): State<SharedState>,
    Query(page): Query<Page>,
) -> Result<Json<Vec<CustomerView>>, ApiError> {
    let found = state
        .privacy
        .customers(&access.principal, page.after)
        .await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[utoipa::path(post, path = "/api/v1/admin/tenants/{tid}/customers/export",
    params(("tid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = Vec<CustomerView>), (status = 403, body = ErrorBody)))]
pub async fn export_customers(
    access: RequirePermission<CustomerCrmExport>,
    _step_up: RequireStepUp,
    State(state): State<SharedState>,
) -> Result<Json<Vec<CustomerView>>, ApiError> {
    let found = state.privacy.export_customers(&access.principal).await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[derive(Serialize, ToSchema)]
pub struct IncidentView {
    id: Uuid,
    severity: &'static str,
    summary: String,
    affected_tenant_ids: Vec<Uuid>,
    affected_data_categories: Vec<String>,
    detected_at: String,
    contained_at: Option<String>,
    authority_notified_at: Option<String>,
    subjects_notified_at: Option<String>,
    status: &'static str,
}

impl From<Incident> for IncidentView {
    fn from(i: Incident) -> Self {
        let time = |t: Option<jiff::Timestamp>| t.map(|t| t.to_string());
        Self {
            id: i.id,
            severity: i.severity.as_str(),
            summary: i.summary,
            affected_tenant_ids: i.affected_tenant_ids,
            affected_data_categories: i.affected_data_categories,
            detected_at: i.detected_at.to_string(),
            contained_at: time(i.contained_at),
            authority_notified_at: time(i.authority_notified_at),
            subjects_notified_at: time(i.subjects_notified_at),
            status: i.status.as_str(),
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IncidentBody {
    severity: String,
    summary: String,
    #[serde(default)]
    affected_tenant_ids: Vec<Uuid>,
    #[serde(default)]
    affected_data_categories: Vec<String>,
    detected_at: String,
    contained_at: Option<String>,
    authority_notified_at: Option<String>,
    subjects_notified_at: Option<String>,
    status: String,
}

#[utoipa::path(get, path = "/api/v1/platform/incidents", security(("bearer" = [])),
    responses((status = 200, body = Vec<IncidentView>), (status = 403, body = ErrorBody)))]
pub async fn incidents(
    access: RequirePermission<PlatformCompliance>,
    State(state): State<SharedState>,
) -> Result<Json<Vec<IncidentView>>, ApiError> {
    let found = state.privacy.incidents(&access.principal).await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[utoipa::path(post, path = "/api/v1/platform/incidents", request_body = IncidentBody,
    security(("bearer" = [])),
    responses((status = 201, body = IncidentView), (status = 400, body = ErrorBody),
        (status = 403, body = ErrorBody)))]
pub async fn create_incident(
    access: RequirePermission<PlatformCompliance>,
    State(state): State<SharedState>,
    Body(body): Body<IncidentBody>,
) -> Result<(StatusCode, Json<IncidentView>), ApiError> {
    let optional =
        |value: Option<String>, field: &'static str| value.map(|v| instant(&v, field)).transpose();
    let incident = state
        .privacy
        .record_incident(
            &access.principal,
            NewIncident {
                severity: parse(&body.severity, "severity")?,
                summary: body.summary,
                affected_tenant_ids: body.affected_tenant_ids,
                affected_data_categories: body.affected_data_categories,
                detected_at: instant(&body.detected_at, "detected_at")?,
                contained_at: optional(body.contained_at, "contained_at")?,
                authority_notified_at: optional(
                    body.authority_notified_at,
                    "authority_notified_at",
                )?,
                subjects_notified_at: optional(body.subjects_notified_at, "subjects_notified_at")?,
                status: parse(&body.status, "status")?,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(incident.into())))
}

#[derive(Serialize, ToSchema)]
pub struct ProcessorView {
    id: Uuid,
    name: String,
    purpose: String,
    data_categories: Vec<String>,
    hosting_country: String,
    transfer_mechanism: String,
    dpa_signed_at: Option<String>,
    is_active: bool,
}

impl From<DataProcessor> for ProcessorView {
    fn from(p: DataProcessor) -> Self {
        Self {
            id: p.id,
            name: p.name,
            purpose: p.purpose,
            data_categories: p.data_categories,
            hosting_country: p.hosting_country,
            transfer_mechanism: p.transfer_mechanism,
            dpa_signed_at: p.dpa_signed_at.map(|d| d.to_string()),
            is_active: p.is_active,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessorBody {
    name: String,
    purpose: String,
    data_categories: Vec<String>,
    hosting_country: String,
    transfer_mechanism: String,
    /// `AAAA-MM-DD`.
    dpa_signed_at: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/platform/processors", security(("bearer" = [])),
    responses((status = 200, body = Vec<ProcessorView>), (status = 403, body = ErrorBody)))]
pub async fn processors(
    access: RequirePermission<PlatformCompliance>,
    State(state): State<SharedState>,
) -> Result<Json<Vec<ProcessorView>>, ApiError> {
    let found = state.privacy.processors(&access.principal).await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

#[utoipa::path(post, path = "/api/v1/platform/processors", request_body = ProcessorBody,
    security(("bearer" = [])),
    responses((status = 201, body = ProcessorView), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
pub async fn create_processor(
    access: RequirePermission<PlatformCompliance>,
    State(state): State<SharedState>,
    Body(body): Body<ProcessorBody>,
) -> Result<(StatusCode, Json<ProcessorView>), ApiError> {
    let processor = state
        .privacy
        .record_processor(
            &access.principal,
            NewProcessor {
                name: body.name,
                purpose: body.purpose,
                data_categories: body.data_categories,
                hosting_country: body.hosting_country,
                transfer_mechanism: body.transfer_mechanism,
                dpa_signed_at: body
                    .dpa_signed_at
                    .map(|d| parse(&d, "dpa_signed_at"))
                    .transpose()?,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(processor.into())))
}
