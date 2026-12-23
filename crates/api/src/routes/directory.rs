//! Directorio público: `/api/v1/directory/tenants`.

use application::directory::{Listing, SearchFilter, TenantDetail};
use axum::{
    Json, Router,
    extract::{Path, Query, State, rejection::QueryRejection},
    routing::get,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::{
    SharedState,
    error::{ApiError, ErrorBody},
    routes::dto::parse,
};

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/directory/tenants", get(search))
        .route("/directory/tenants/{slug}", get(tenant))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SearchParams {
    /// `hair_salon`, `beauty_salon` o `tattoo_studio`.
    category: Option<String>,
    commune: Option<String>,
    region: Option<String>,
    /// Texto aproximado sobre el nombre del local, sus servicios y extras.
    q: Option<String>,
    lat: Option<f64>,
    lng: Option<f64>,
    /// Requiere `lat` y `lng`.
    radius_m: Option<f64>,
    /// `today`, `tomorrow` o `next_7_days`, en la zona de cada local.
    available_window: Option<String>,
    limit: Option<u32>,
    offset: Option<u32>,
}

#[derive(Serialize, ToSchema)]
pub struct ListingView {
    slug: String,
    name: String,
    category: String,
    description: String,
    address: String,
    commune: String,
    region: String,
    timezone: String,
    lat: Option<f64>,
    lng: Option<f64>,
    /// Solo en búsquedas con `lat` y `lng`.
    distance_m: Option<f64>,
    /// Primera hora libre proyectada (solo en la búsqueda).
    next_slot_at: Option<String>,
}

impl From<Listing> for ListingView {
    fn from(l: Listing) -> Self {
        Self {
            slug: l.slug,
            name: l.name,
            category: l.category,
            description: l.description,
            address: l.address,
            commune: l.commune,
            region: l.region,
            timezone: l.timezone,
            lat: l.lat,
            lng: l.lng,
            distance_m: l.distance_m,
            next_slot_at: l.next_slot_at.map(|t| t.to_string()),
        }
    }
}

#[utoipa::path(get, path = "/api/v1/directory/tenants", params(SearchParams),
    responses((status = 200, body = [ListingView]), (status = 400, body = ErrorBody)))]
pub async fn search(
    State(state): State<SharedState>,
    params: Result<Query<SearchParams>, QueryRejection>,
) -> Result<Json<Vec<ListingView>>, ApiError> {
    let Query(p) = params.map_err(|_| ApiError::BadRequest)?;
    let near = match (p.lat, p.lng) {
        (Some(lat), Some(lng)) => Some((lat, lng)),
        (None, None) => None,
        _ => return Err(ApiError::BadRequest),
    };
    let found = state
        .directory
        .search(SearchFilter {
            category: p.category.map(|v| parse(&v, "category")).transpose()?,
            commune: p.commune,
            region: p.region,
            query: p.q,
            near,
            radius_m: p.radius_m,
            window: p
                .available_window
                .map(|v| parse(&v, "available_window"))
                .transpose()?,
            limit: p.limit,
            offset: p.offset.unwrap_or(0).min(10_000),
        })
        .await?;
    Ok(Json(found.into_iter().map(ListingView::from).collect()))
}

#[derive(Serialize, ToSchema)]
pub struct PublicAddonView {
    id: Uuid,
    name: String,
    duration_delta_min: i32,
    price_delta_clp: i64,
}

#[derive(Serialize, ToSchema)]
pub struct PublicServiceView {
    id: Uuid,
    name: String,
    description: String,
    duration_mode: String,
    min_duration_min: i32,
    max_duration_min: i32,
    step_min: i32,
    price_clp: i64,
    deposit_type: String,
    deposit_value: i64,
    allow_full_payment: bool,
    requires_approval: bool,
    requires_age_consent: bool,
    addons: Vec<PublicAddonView>,
}

#[derive(Serialize, ToSchema)]
pub struct PublicResourceView {
    id: Uuid,
    resource_type: String,
    public_name: String,
    public_avatar_url: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct TenantDetailView {
    tenant: ListingView,
    services: Vec<PublicServiceView>,
    resources: Vec<PublicResourceView>,
    /// Abre la conversación de reserva por WhatsApp, si el despliegue la ofrece.
    #[serde(skip_serializing_if = "Option::is_none")]
    whatsapp_url: Option<String>,
}

impl From<TenantDetail> for TenantDetailView {
    fn from(d: TenantDetail) -> Self {
        Self {
            whatsapp_url: None,
            tenant: d.listing.into(),
            services: d
                .services
                .into_iter()
                .map(|s| PublicServiceView {
                    id: s.id,
                    name: s.name,
                    description: s.description,
                    duration_mode: s.duration_mode,
                    min_duration_min: s.min_duration_min,
                    max_duration_min: s.max_duration_min,
                    step_min: s.step_min,
                    price_clp: s.price_clp,
                    deposit_type: s.deposit_type,
                    deposit_value: s.deposit_value,
                    allow_full_payment: s.allow_full_payment,
                    requires_approval: s.requires_approval,
                    requires_age_consent: s.requires_age_consent,
                    addons: s
                        .addons
                        .into_iter()
                        .map(|a| PublicAddonView {
                            id: a.id,
                            name: a.name,
                            duration_delta_min: a.duration_delta_min,
                            price_delta_clp: a.price_delta_clp,
                        })
                        .collect(),
                })
                .collect(),
            resources: d
                .resources
                .into_iter()
                .map(|r| PublicResourceView {
                    id: r.id,
                    resource_type: r.resource_type,
                    public_name: r.public_name,
                    public_avatar_url: r.public_avatar_url,
                })
                .collect(),
        }
    }
}

/// Las horas libres se piden aparte (`/availability`), calculadas en vivo.
#[utoipa::path(get, path = "/api/v1/directory/tenants/{slug}", params(("slug" = String, Path)),
    responses((status = 200, body = TenantDetailView), (status = 404, body = ErrorBody)))]
pub async fn tenant(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Result<Json<TenantDetailView>, ApiError> {
    let detail = state.directory.tenant(&slug).await?;
    let whatsapp_url = state
        .whatsapp
        .as_ref()
        .and_then(|w| w.public_number.as_deref())
        .map(|number| {
            format!(
                "https://wa.me/{number}?text=RESERVAR-{}",
                detail.listing.slug
            )
        });
    Ok(Json(TenantDetailView {
        whatsapp_url,
        ..detail.into()
    }))
}
