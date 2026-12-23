//! Disponibilidad del directorio y alta de reservas (invitado o cliente global).

use std::net::{IpAddr, SocketAddr};

use application::{
    AppError,
    booking::{
        AcceptedConsents, AvailabilityQuery, BookingRequest, ClientMeta, GuestContact,
        LegalDocument, SignedInCustomer,
    },
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, Path, Query, State},
    http::{Extensions, HeaderMap, StatusCode, header},
    routing::{get, post},
};
use domain::{AddonId, ResourceId, ServiceId};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    routes::dto::{instant, parse},
};

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/directory/tenants/{slug}/availability", get(availability))
        .route("/tenants/{slug}/bookings", post(create_booking))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AvailabilityParams {
    service_id: Uuid,
    /// Primera fecha local (`AAAA-MM-DD`).
    from: String,
    /// Última fecha local, inclusive (máximo 31 días).
    to: String,
    /// Identificadores separados por coma.
    addon_ids: Option<String>,
    duration_min: Option<u32>,
    resource_id: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
pub struct SlotView {
    start_at: String,
    end_at: String,
}

#[derive(Serialize, ToSchema)]
pub struct DocumentView {
    consent_type: &'static str,
    version: String,
    text: String,
}

fn document(consent_type: &'static str, d: LegalDocument) -> DocumentView {
    DocumentView {
        consent_type,
        version: d.version,
        text: d.text,
    }
}

#[derive(Serialize, ToSchema)]
pub struct AvailabilityResponse {
    timezone: String,
    slots: Vec<SlotView>,
    /// Lo que habrá que aceptar al reservar; el de datos sensibles solo si se envían notas.
    documents: Vec<DocumentView>,
}

#[utoipa::path(get, path = "/api/v1/directory/tenants/{slug}/availability",
    params(("slug" = String, Path), AvailabilityParams),
    responses((status = 200, body = AvailabilityResponse), (status = 404, body = ErrorBody)))]
pub async fn availability(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    Query(params): Query<AvailabilityParams>,
) -> Result<Json<AvailabilityResponse>, ApiError> {
    let addon_ids = params
        .addon_ids
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| parse::<Uuid>(s, "addon_ids").map(AddonId::from_uuid))
        .collect::<Result<_, _>>()?;
    let found = state
        .bookings
        .availability(
            &slug,
            AvailabilityQuery {
                service_id: ServiceId::from_uuid(params.service_id),
                from: parse(&params.from, "from")?,
                to: parse(&params.to, "to")?,
                addon_ids,
                duration_min: params.duration_min,
                resource_id: params.resource_id.map(ResourceId::from_uuid),
            },
        )
        .await?;
    let mut documents: Vec<DocumentView> = found
        .documents
        .into_iter()
        .map(|(kind, d)| document(kind.as_str(), d))
        .collect();
    documents.extend(
        found
            .sensitive_document
            .map(|d| document("sensitive_data_processing", d)),
    );
    Ok(Json(AvailabilityResponse {
        timezone: found.timezone,
        slots: found
            .slots
            .into_iter()
            .map(|s| SlotView {
                start_at: s.start().to_string(),
                end_at: s.end().to_string(),
            })
            .collect(),
        documents,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GuestBody {
    full_name: String,
    email: Option<String>,
    phone: Option<String>,
}

/// Versión aceptada de cada documento; cada uno se marca por separado.
#[derive(Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConsentsBody {
    payment_non_refundable: Option<String>,
    age_18_plus: Option<String>,
    sensitive_data_processing: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BookingBody {
    service_id: Uuid,
    #[serde(default)]
    addon_ids: Vec<Uuid>,
    duration_min: Option<u32>,
    start_at: String,
    #[serde(default)]
    resource_ids: Vec<Uuid>,
    /// `deposit` o `full`.
    payment_mode: String,
    guest: Option<GuestBody>,
    customer_notes: Option<String>,
    sensitive_notes: Option<String>,
    #[serde(default)]
    consents: ConsentsBody,
}

#[derive(Serialize, ToSchema)]
pub struct BookingCreatedResponse {
    id: Uuid,
    status: &'static str,
    start_at: String,
    end_at: String,
    total_price_clp: i64,
    deposit_amount_clp: i64,
    amount_due_now_clp: i64,
    hold_expires_at: Option<String>,
    /// Secreto del enlace de gestión; no se vuelve a entregar.
    manage_token: String,
}

/// La cabecera `X-Forwarded-For` solo se cree si llega del proxy local.
fn client_ip(extensions: &Extensions, headers: &HeaderMap) -> Option<String> {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>()?.0.ip();
    let forwarded = peer
        .is_loopback()
        .then(|| headers.get("x-forwarded-for")?.to_str().ok())
        .flatten()
        .and_then(|v| v.rsplit(',').next()?.trim().parse::<IpAddr>().ok());
    Some(forwarded.unwrap_or(peer).to_string())
}

#[utoipa::path(post, path = "/api/v1/tenants/{slug}/bookings", request_body = BookingBody,
    params(("slug" = String, Path), ("Idempotency-Key" = String, Header)),
    security((), ("bearer" = [])),
    responses((status = 201, body = BookingCreatedResponse), (status = 400, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn create_booking(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    extensions: Extensions,
    headers: HeaderMap,
    Body(body): Body<BookingBody>,
) -> Result<(StatusCode, Json<BookingCreatedResponse>), ApiError> {
    // Con credenciales, deben ser de cliente y vigentes: nunca se degrada a invitado.
    let customer = match headers.get(header::AUTHORIZATION) {
        None => None,
        Some(value) => {
            let token = value
                .to_str()
                .ok()
                .and_then(|v| v.strip_prefix("Bearer "))
                .ok_or(ApiError::Unauthorized)?;
            let principal = state.auth.authenticate(token).await?;
            Some(SignedInCustomer {
                account_id: principal.account_id,
                customer_id: state.auth.customer_of(&principal).await?,
            })
        }
    };
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .ok_or(AppError::InvalidInput("Idempotency-Key"))?
        .to_owned();
    let request = BookingRequest {
        service_id: ServiceId::from_uuid(body.service_id),
        addon_ids: body.addon_ids.into_iter().map(AddonId::from_uuid).collect(),
        duration_min: body.duration_min,
        start_at: instant(&body.start_at, "start_at")?,
        resource_ids: body
            .resource_ids
            .into_iter()
            .map(ResourceId::from_uuid)
            .collect(),
        payment_mode: parse(&body.payment_mode, "payment_mode")?,
        guest: body.guest.map(|g| GuestContact {
            full_name: g.full_name,
            email: g.email,
            phone: g.phone,
        }),
        customer_notes: body.customer_notes.map(Zeroizing::new),
        sensitive_notes: body.sensitive_notes.map(Zeroizing::new),
        consents: AcceptedConsents {
            payment_non_refundable: body.consents.payment_non_refundable,
            age_18_plus: body.consents.age_18_plus,
            sensitive_data_processing: body.consents.sensitive_data_processing,
        },
        idempotency_key,
        meta: ClientMeta {
            ip: client_ip(&extensions, &headers),
            user_agent: headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.chars().take(256).collect()),
        },
    };
    let created = state.bookings.create(&slug, customer, request).await?;
    Ok((
        StatusCode::CREATED,
        Json(BookingCreatedResponse {
            id: created.id.as_uuid(),
            status: created.status.as_str(),
            start_at: created.service.start().to_string(),
            end_at: created.service.end().to_string(),
            total_price_clp: created.total.amount(),
            deposit_amount_clp: created.deposit.amount(),
            amount_due_now_clp: created.due_now.amount(),
            hold_expires_at: created.hold_expires_at.map(|t| t.to_string()),
            manage_token: created.manage_token.to_string(),
        }),
    ))
}
