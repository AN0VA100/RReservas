//! Adaptador HTTP: traduce peticiones a los servicios de `application`. Sin reglas de negocio.

pub mod config;
pub mod error;
pub mod extract;
pub mod openapi;
mod routes;
pub mod storage_server;
pub mod workers;

use std::{sync::Arc, time::Instant};

use application::{
    attachments::AttachmentService,
    auth::AuthService,
    availability::AvailabilityProjector,
    booking::{BookingService, LegalDocuments},
    break_glass::BreakGlassService,
    catalog::CatalogService,
    directory::DirectoryService,
    expiry::HoldExpiry,
    onboarding::OnboardingService,
    payments::PaymentService,
    privacy::PrivacyService,
    reschedule::RescheduleService,
    self_service::SelfService,
};
use axum::{
    Router,
    extract::{DefaultBodyLimit, MatchedPath, Request},
    middleware::{self, Next},
    response::Response,
};
use domain::types::Audience;
use infrastructure::{
    booking_store::PgBookingStore, break_glass_store::PgBreakGlassStore,
    catalog_store::PgCatalogStore, directory_store::PgDirectoryStore, image::RasterSanitizer,
    onboarding_store::PgOnboardingStore, payments::mock::MockPaymentProvider, storage::Storage,
    store::PgAuthStore, toolkit::CryptoToolkit,
};
use jiff::SignedDuration;
use sqlx::PgPool;

const BODY_LIMIT_BYTES: usize = 64 * 1024;

pub type Auth = AuthService<PgAuthStore, CryptoToolkit>;

pub type Payments = PaymentService<PgBookingStore, CryptoToolkit, MockPaymentProvider>;

pub type Onboarding = OnboardingService<PgOnboardingStore, CryptoToolkit, MockPaymentProvider>;

pub type Attachments = AttachmentService<PgBookingStore, CryptoToolkit, Storage, RasterSanitizer>;

pub type Privacy = PrivacyService<PgBookingStore, CryptoToolkit, Storage>;

pub struct AppState {
    pub attachments: Attachments,
    pub privacy: Privacy,
    pub availability: AvailabilityProjector<PgBookingStore>,
    pub directory: DirectoryService<PgDirectoryStore>,
    pub onboarding: Onboarding,
    pub auth: Auth,
    pub break_glass: BreakGlassService<PgBreakGlassStore>,
    /// Orígenes aceptados en mutaciones con cookie (CSRF).
    pub allowed_origins: Vec<String>,
    pub bookings: BookingService<PgBookingStore, CryptoToolkit>,
    pub reschedules: RescheduleService<PgBookingStore>,
    pub catalog: CatalogService<PgCatalogStore>,
    pub hold_expiry: HoldExpiry<PgBookingStore>,
    /// Solo existe el proveedor simulado; los reales llegan en las fases 7 y 8.
    pub payments: Payments,
    pub self_service: SelfService<PgBookingStore, CryptoToolkit>,
}

impl AppState {
    /// Arma los servicios sobre un mismo *pool* de `app_runtime`.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "raíz de composición: solo cablea"
    )]
    pub fn new(
        pool: PgPool,
        auth_store: PgAuthStore,
        tools: CryptoToolkit,
        refresh_ttl: SignedDuration,
        documents: LegalDocuments,
        allowed_origins: Vec<String>,
        payment_provider: Arc<MockPaymentProvider>,
        storage: Arc<Storage>,
    ) -> Self {
        let tools = Arc::new(tools);
        let bookings = Arc::new(PgBookingStore::new(pool.clone()));
        let dpa = documents.dpa.clone();
        Self {
            attachments: AttachmentService::new(
                Arc::clone(&bookings),
                Arc::clone(&tools),
                Arc::clone(&storage),
                Arc::new(RasterSanitizer::default()),
                documents.sensitive_data_processing.clone(),
            ),
            privacy: PrivacyService::new(Arc::clone(&bookings), Arc::clone(&tools), storage),
            availability: AvailabilityProjector::new(Arc::clone(&bookings)),
            directory: DirectoryService::new(Arc::new(PgDirectoryStore::new(pool.clone()))),
            onboarding: OnboardingService::new(
                Arc::new(PgOnboardingStore::new(pool.clone())),
                Arc::clone(&tools),
                Arc::clone(&payment_provider),
                dpa,
            ),
            auth: AuthService::new(Arc::new(auth_store), Arc::clone(&tools), refresh_ttl),
            break_glass: BreakGlassService::new(Arc::new(PgBreakGlassStore::new(pool.clone()))),
            allowed_origins,
            bookings: BookingService::new(Arc::clone(&bookings), Arc::clone(&tools), documents),
            payments: PaymentService::new(
                Arc::clone(&bookings),
                Arc::clone(&tools),
                payment_provider,
            ),
            self_service: SelfService::new(Arc::clone(&bookings), tools),
            reschedules: RescheduleService::new(Arc::clone(&bookings)),
            catalog: CatalogService::new(Arc::new(PgCatalogStore::new(pool))),
            hold_expiry: HoldExpiry::new(bookings),
        }
    }
}

pub type SharedState = Arc<AppState>;

/// Rutas de cada zona. Toda ruta de una zona queda tras su guardia de audiencia.
pub struct Zones {
    /// Bajo `/api/v1/me`: solo `aud = customer`.
    pub me: Router<SharedState>,
    /// Bajo `/api/v1/admin`: solo `aud = staff`.
    pub admin: Router<SharedState>,
    /// Bajo `/api/v1/platform`: solo `aud = platform_admin`.
    pub platform: Router<SharedState>,
}

impl Default for Zones {
    fn default() -> Self {
        Self {
            me: routes::me::router().merge(routes::privacy::me()),
            admin: routes::break_glass::admin()
                .merge(routes::admin_finance::router())
                .merge(routes::onboarding::admin())
                .merge(routes::admin_catalog::router())
                .merge(routes::admin_bookings::router())
                .merge(routes::attachments::admin())
                .merge(routes::privacy::admin()),
            platform: routes::break_glass::platform().merge(routes::privacy::platform()),
        }
    }
}

fn guard(
    state: &SharedState,
    zone: Router<SharedState>,
    audience: Audience,
) -> Router<SharedState> {
    // Una zona todavía sin rutas no admite `route_layer`.
    if !zone.has_routes() {
        return zone;
    }
    zone.route_layer(middleware::from_fn_with_state(
        (Arc::clone(state), audience),
        extract::audience_guard,
    ))
}

pub fn router(state: SharedState, zones: Zones) -> Router {
    let api = Router::new()
        .nest("/auth", routes::auth::router())
        .merge(routes::public::router())
        .merge(routes::attachments::public())
        .merge(routes::directory::router())
        .merge(routes::onboarding::signup())
        .merge(routes::manage::router())
        .merge(routes::webhooks::router())
        .nest("/me", guard(&state, zones.me, Audience::Customer))
        .nest("/admin", guard(&state, zones.admin, Audience::Staff))
        .nest(
            "/platform",
            guard(&state, zones.platform, Audience::PlatformAdmin),
        );
    Router::new()
        .nest("/api/v1", api)
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .layer(middleware::from_fn(access_log))
        .with_state(state)
}

/// Registra la ruta declarada, nunca la URI: esta puede llevar tokens de gestión.
async fn access_log(request: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = request.method().clone();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let response = next.run(request).await;
    tracing::info!(
        %method,
        route,
        status = response.status().as_u16(),
        latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "request"
    );
    response
}
