//! `DirectoryService` (SPEC §6.3): directorio público. Solo ve lo que exponen las vistas y
//! funciones `SECURITY DEFINER`: locales publicados y activos, sin PII de personas.

use std::{future::Future, sync::Arc};

use domain::{
    onboarding::{AvailableWindow, Slug},
    types::TenantCategory,
};
use jiff::Timestamp;
use uuid::Uuid;

use crate::AppError;

pub const DEFAULT_PAGE: u32 = 20;
pub const MAX_PAGE: u32 = 100;
const MAX_RADIUS_M: f64 = 200_000.0;

#[derive(Default)]
pub struct SearchFilter {
    pub category: Option<TenantCategory>,
    pub commune: Option<String>,
    pub region: Option<String>,
    pub query: Option<String>,
    /// `(lat, lng)`: ordena por distancia.
    pub near: Option<(f64, f64)>,
    pub radius_m: Option<f64>,
    pub window: Option<AvailableWindow>,
    pub limit: Option<u32>,
    pub offset: u32,
}

pub struct Listing {
    pub slug: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub address: String,
    pub commune: String,
    pub region: String,
    pub timezone: String,
    pub lat: Option<f64>,
    pub lng: Option<f64>,
    pub distance_m: Option<f64>,
    pub next_slot_at: Option<Timestamp>,
}

pub struct PublicAddon {
    pub id: Uuid,
    pub name: String,
    pub duration_delta_min: i32,
    pub price_delta_clp: i64,
}

pub struct PublicService {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub duration_mode: String,
    pub min_duration_min: i32,
    pub max_duration_min: i32,
    pub step_min: i32,
    pub price_clp: i64,
    pub deposit_type: String,
    pub deposit_value: i64,
    pub allow_full_payment: bool,
    pub requires_approval: bool,
    pub requires_age_consent: bool,
    pub addons: Vec<PublicAddon>,
}

pub struct PublicResource {
    pub id: Uuid,
    pub resource_type: String,
    pub public_name: String,
    pub public_avatar_url: Option<String>,
}

pub struct TenantDetail {
    pub listing: Listing,
    pub services: Vec<PublicService>,
    pub resources: Vec<PublicResource>,
}

pub trait DirectoryStore: Send + Sync + 'static {
    fn search(
        &self,
        filter: SearchFilter,
    ) -> impl Future<Output = Result<Vec<Listing>, AppError>> + Send;
    fn by_slug(
        &self,
        slug: &str,
    ) -> impl Future<Output = Result<Option<TenantDetail>, AppError>> + Send;
}

pub struct DirectoryService<S> {
    store: Arc<S>,
}

impl<S> Clone for DirectoryService<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
        }
    }
}

/// Texto vacío = sin filtro.
fn term(value: Option<String>, field: &'static str) -> Result<Option<String>, AppError> {
    let value = value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    if value
        .as_ref()
        .is_some_and(|v| v.chars().count() > 80 || v.contains('\0'))
    {
        return Err(AppError::InvalidInput(field));
    }
    Ok(value)
}

impl<S: DirectoryStore> DirectoryService<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    pub async fn search(&self, mut filter: SearchFilter) -> Result<Vec<Listing>, AppError> {
        filter.commune = term(filter.commune, "commune")?;
        filter.region = term(filter.region, "region")?;
        filter.query = term(filter.query, "q")?;
        if filter.near.is_some_and(|(lat, lng)| {
            !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lng)
        }) {
            return Err(AppError::InvalidInput("lat, lng"));
        }
        if let Some(radius) = filter.radius_m
            && (filter.near.is_none() || !(1.0..=MAX_RADIUS_M).contains(&radius))
        {
            return Err(AppError::InvalidInput("radius_m"));
        }
        filter.limit = Some(filter.limit.unwrap_or(DEFAULT_PAGE).min(MAX_PAGE));
        self.store.search(filter).await
    }

    pub async fn tenant(&self, slug: &str) -> Result<TenantDetail, AppError> {
        // Un slug imposible no existe: no llega a la base.
        let slug = Slug::parse(slug).map_err(|_| AppError::NotFound)?;
        self.store
            .by_slug(slug.as_str())
            .await?
            .ok_or(AppError::NotFound)
    }
}
