//! [`DirectoryStore`]: solo vistas y funciones `SECURITY DEFINER` (SPEC §3.3). Nunca tablas.

use application::{AppError, directory::*};
use sqlx::PgPool;

use crate::{app_error, booking_store::signed, db::ScopedTx};

pub struct PgDirectoryStore {
    pool: PgPool,
}

impl PgDirectoryStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl DirectoryStore for PgDirectoryStore {
    async fn search(&self, f: SearchFilter) -> Result<Vec<Listing>, AppError> {
        let mut tx = ScopedTx::begin_public(&self.pool)
            .await
            .map_err(app_error)?;
        let (from_day, to_day) = f.window.map(|w| w.day_offsets()).unzip();
        let rows = sqlx::query!(
            r#"SELECT slug AS "slug!", name AS "name!", category AS "category!",
                      description AS "description!", address AS "address!",
                      commune AS "commune!", region AS "region!", timezone AS "timezone!",
                      lat AS "lat?", lng AS "lng?", distance_m AS "distance_m?",
                      next_slot_at AS "next_slot_at?: jiff_sqlx::Timestamp"
                 FROM search_public_tenants($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"#,
            f.category.map(|c| c.as_str()),
            f.commune,
            f.region,
            f.query,
            f.near.map(|n| n.0),
            f.near.map(|n| n.1),
            f.radius_m,
            from_day,
            to_day,
            signed(f.limit.unwrap_or(DEFAULT_PAGE))?,
            signed(f.offset)?,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?;
        Ok(rows
            .into_iter()
            .map(|r| Listing {
                slug: r.slug,
                name: r.name,
                category: r.category,
                description: r.description,
                address: r.address,
                commune: r.commune,
                region: r.region,
                timezone: r.timezone,
                lat: r.lat,
                lng: r.lng,
                distance_m: r.distance_m,
                next_slot_at: r.next_slot_at.map(jiff_sqlx::Timestamp::to_jiff),
            })
            .collect())
    }

    async fn by_slug(&self, slug: &str) -> Result<Option<TenantDetail>, AppError> {
        let mut tx = ScopedTx::begin_public(&self.pool)
            .await
            .map_err(app_error)?;
        let Some(t) = sqlx::query!(
            r#"SELECT id AS "id!", slug AS "slug!", name AS "name!", category AS "category!",
                      description AS "description!", address AS "address!",
                      commune AS "commune!", region AS "region!", timezone AS "timezone!",
                      lat AS "lat?", lng AS "lng?"
                 FROM get_public_tenant_by_slug($1)"#,
            slug,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(app_error)?
        else {
            return Ok(None);
        };
        let mut addons = sqlx::query!(
            r#"SELECT id AS "id!", service_id AS "service_id!", name AS "name!",
                      duration_delta_min AS "duration!", price_delta_clp AS "price!"
                 FROM public_service_addons WHERE tenant_id = $1 ORDER BY name, id"#,
            t.id,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?;
        let services = sqlx::query!(
            r#"SELECT id AS "id!", name AS "name!", description AS "description!",
                      duration_mode AS "duration_mode!", min_duration_min AS "min!",
                      max_duration_min AS "max!", step_min AS "step!", price_clp AS "price!",
                      deposit_type AS "deposit_type!", deposit_value AS "deposit_value!",
                      allow_full_payment AS "full!", requires_approval AS "approval!",
                      requires_age_consent AS "age!"
                 FROM public_services WHERE tenant_id = $1 ORDER BY name, id"#,
            t.id,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|s| {
            let (own, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut addons)
                .into_iter()
                .partition(|a| a.service_id == s.id);
            addons = rest;
            PublicService {
                id: s.id,
                name: s.name,
                description: s.description,
                duration_mode: s.duration_mode,
                min_duration_min: s.min,
                max_duration_min: s.max,
                step_min: s.step,
                price_clp: s.price,
                deposit_type: s.deposit_type,
                deposit_value: s.deposit_value,
                allow_full_payment: s.full,
                requires_approval: s.approval,
                requires_age_consent: s.age,
                addons: own
                    .into_iter()
                    .map(|a| PublicAddon {
                        id: a.id,
                        name: a.name,
                        duration_delta_min: a.duration,
                        price_delta_clp: a.price,
                    })
                    .collect(),
            }
        })
        .collect();
        let resources = sqlx::query!(
            r#"SELECT id AS "id!", resource_type AS "resource_type!",
                      public_name AS "public_name!", public_avatar_url
                 FROM public_resources WHERE tenant_id = $1 ORDER BY public_name, id"#,
            t.id,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(app_error)?
        .into_iter()
        .map(|r| PublicResource {
            id: r.id,
            resource_type: r.resource_type,
            public_name: r.public_name,
            public_avatar_url: r.public_avatar_url,
        })
        .collect();
        Ok(Some(TenantDetail {
            listing: Listing {
                slug: t.slug,
                name: t.name,
                category: t.category,
                description: t.description,
                address: t.address,
                commune: t.commune,
                region: t.region,
                timezone: t.timezone,
                lat: t.lat,
                lng: t.lng,
                distance_m: None,
                next_slot_at: None,
            },
            services,
            resources,
        }))
    }
}
