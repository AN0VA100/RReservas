//! Adaptador HTTP: traduce peticiones a los servicios de `application`. Sin reglas de negocio.

pub mod config;
pub mod error;
pub mod extract;
pub mod http;
pub mod openapi;
mod routes;
pub mod storage_server;
pub mod workers;

use std::{sync::Arc, time::Instant};

use application::{
    AppError, InfraError,
    attachments::AttachmentService,
    auth::AuthService,
    availability::AvailabilityProjector,
    booking::{BookingService, LegalDocuments},
    break_glass::BreakGlassService,
    catalog::CatalogService,
    directory::DirectoryService,
    expiry::HoldExpiry,
    notifications::NotificationService,
    onboarding::OnboardingService,
    oversight::OversightService,
    payments::PaymentService,
    privacy::PrivacyService,
    reschedule::RescheduleService,
    self_service::SelfService,
    sync::SyncService,
    whatsapp_bot_service::{BotSettings, WhatsAppBotService},
};
use axum::{
    Router,
    extract::{DefaultBodyLimit, MatchedPath, Request},
    middleware::{self, Next},
    response::Response,
};
use domain::types::Audience;
use infrastructure::{
    booking_store::PgBookingStore,
    break_glass_store::PgBreakGlassStore,
    calendar::Calendar,
    catalog_store::PgCatalogStore,
    directory_store::PgDirectoryStore,
    email::{TemplatedMailer, Transport, dev::DevMailbox},
    image::RasterSanitizer,
    notification_store::PgNotificationStore,
    onboarding_store::PgOnboardingStore,
    outbox_store::PgOutboxStore,
    oversight_store::PgOversightStore,
    payments::Gateway,
    storage::Storage,
    store::PgAuthStore,
    sync_store::PgSyncStore,
    toolkit::CryptoToolkit,
    whatsapp::{Messenger, meta::WebhookKeys, store::PgWhatsAppStore},
};
use jiff::SignedDuration;
use sqlx::PgPool;

use crate::{
    http::{HttpSettings, Limiters, limited},
    workers::{Heartbeats, outbox_dispatcher::OutboxDispatcher},
};

const BODY_LIMIT_BYTES: usize = 64 * 1024;
const AUTH_BODY_LIMIT_BYTES: usize = 32 * 1024;
const MANAGE_BODY_LIMIT_BYTES: usize = 16 * 1024;

pub type Auth = AuthService<PgAuthStore, CryptoToolkit>;

pub type Payments = PaymentService<PgBookingStore, CryptoToolkit, Gateway>;

pub type Onboarding = OnboardingService<PgOnboardingStore, CryptoToolkit, Gateway>;

pub type Attachments = AttachmentService<PgBookingStore, CryptoToolkit, Storage, RasterSanitizer>;

pub type Privacy = PrivacyService<PgBookingStore, CryptoToolkit, Storage>;

pub type Notifications = NotificationService<
    PgNotificationStore,
    CryptoToolkit,
    TemplatedMailer<Transport>,
    PgOutboxStore,
>;

pub type Sync = SyncService<PgSyncStore, PgOnboardingStore, CryptoToolkit, Calendar, PgOutboxStore>;

pub type WhatsAppBot = WhatsAppBotService<
    PgBookingStore,
    CryptoToolkit,
    PgWhatsAppStore,
    PgNotificationStore,
    Messenger,
>;

/// Cómo se conecta el número central de este despliegue.
pub struct WhatsAppChannel {
    pub webhook: WebhookKeys,
    pub messenger: Messenger,
    pub settings: BotSettings,
    /// Dígitos del número, para los enlaces `wa.me`.
    pub public_number: Option<String>,
}

pub struct WhatsApp {
    pub bot: WhatsAppBot,
    pub webhook: WebhookKeys,
    pub public_number: Option<String>,
}

/// Lo que sale de este despliegue además de los pagos. Por defecto no sale nada: bandeja de
/// desarrollo y sin calendario externo.
pub struct Integrations {
    pub email: Transport,
    /// Base pública del frontend, para los enlaces de los correos.
    pub app_url: String,
    pub calendar: Calendar,
    /// Página a la que vuelve el cliente tras pagar en Webpay.
    pub payment_return_url: Option<String>,
    pub whatsapp: Option<WhatsAppChannel>,
}

impl Default for Integrations {
    fn default() -> Self {
        Self {
            email: Transport::Dev(Arc::new(DevMailbox::default())),
            app_url: "http://localhost:5173".to_owned(),
            calendar: Calendar::Disabled,
            payment_return_url: None,
            whatsapp: None,
        }
    }
}

fn outbound(
    pool: &PgPool,
    tools: &Arc<CryptoToolkit>,
    email: Transport,
    app_url: String,
    calendar: Calendar,
) -> (Notifications, Sync) {
    let outbox = Arc::new(PgOutboxStore::new(pool.clone()));
    (
        NotificationService::new(
            Arc::new(PgNotificationStore::new(pool.clone())),
            Arc::clone(tools),
            Arc::new(TemplatedMailer::new(email, app_url)),
            Arc::clone(&outbox),
        ),
        SyncService::new(
            Arc::new(PgSyncStore::new(pool.clone())),
            Arc::new(PgOnboardingStore::new(pool.clone())),
            Arc::clone(tools),
            Arc::new(calendar),
            outbox,
        ),
    )
}

pub struct AppState {
    pub notifications: Notifications,
    pub sync: Sync,
    pub payment_return_url: Option<String>,
    /// Ausente si el despliegue no tiene WhatsApp.
    pub whatsapp: Option<WhatsApp>,
    tools: Arc<CryptoToolkit>,
    pub attachments: Attachments,
    pub privacy: Privacy,
    pub availability: AvailabilityProjector<PgBookingStore>,
    pub directory: DirectoryService<PgDirectoryStore>,
    pub onboarding: Onboarding,
    pub auth: Auth,
    pub break_glass: BreakGlassService<PgBreakGlassStore>,
    pub oversight: OversightService<PgOversightStore>,
    /// Orígenes aceptados en mutaciones con cookie (CSRF).
    pub allowed_origins: Vec<String>,
    pub bookings: BookingService<PgBookingStore, CryptoToolkit>,
    pub reschedules: RescheduleService<PgBookingStore>,
    pub catalog: CatalogService<PgCatalogStore>,
    pub hold_expiry: HoldExpiry<PgBookingStore>,
    pub payments: Payments,
    pub self_service: SelfService<PgBookingStore, CryptoToolkit>,
    /// Solo para la comprobación de salud.
    pub pool: PgPool,
    pub http: HttpSettings,
    pub limiters: Limiters,
    pub heartbeats: Heartbeats,
    pub storage: Arc<Storage>,
    account_mailer: TemplatedMailer<Transport>,
    /// Identifica a este proceso en los trabajos que toma.
    worker: Arc<str>,
}

impl AppState {
    /// Vuelve a envolver con la KEK vigente todas las claves que usan una anterior.
    pub async fn rewrap_keys(&self) -> Result<u64, InfraError> {
        infrastructure::key_rotation::rewrap_all(&self.pool, &self.tools.envelope).await
    }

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
        payment_provider: impl Into<Gateway>,
        storage: Arc<Storage>,
    ) -> Self {
        let tools = Arc::new(tools);
        let bookings = Arc::new(PgBookingStore::new(pool.clone()));
        let dpa = documents.dpa.clone();
        let payment_provider = Arc::new(payment_provider.into());
        let http = HttpSettings::default();
        let defaults = Integrations::default();
        let account_mailer = TemplatedMailer::new(defaults.email.clone(), defaults.app_url.clone());
        let (notifications, sync) = outbound(
            &pool,
            &tools,
            defaults.email,
            defaults.app_url,
            defaults.calendar,
        );
        Self {
            notifications,
            sync,
            payment_return_url: defaults.payment_return_url,
            whatsapp: None,
            heartbeats: Heartbeats::default(),
            storage: Arc::clone(&storage),
            account_mailer,
            worker: format!("api-{}", uuid::Uuid::new_v4().simple()).into(),
            tools: Arc::clone(&tools),
            pool: pool.clone(),
            http,
            limiters: Limiters::new(http.rate),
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
            oversight: OversightService::new(Arc::new(PgOversightStore::new(pool.clone()))),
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

    /// Conecta los proveedores de correo, calendario y WhatsApp.
    #[must_use]
    pub fn with_integrations(mut self, integrations: Integrations) -> Self {
        self.account_mailer =
            TemplatedMailer::new(integrations.email.clone(), integrations.app_url.clone());
        (self.notifications, self.sync) = outbound(
            &self.pool,
            &self.tools,
            integrations.email,
            integrations.app_url,
            integrations.calendar,
        );
        self.payment_return_url = integrations.payment_return_url;
        self.whatsapp = integrations.whatsapp.map(|channel| WhatsApp {
            bot: WhatsAppBotService::new(
                self.bookings.clone(),
                self.reschedules.clone(),
                Arc::clone(&self.tools),
                Arc::new(PgWhatsAppStore::new(self.pool.clone())),
                Arc::new(PgNotificationStore::new(self.pool.clone())),
                Arc::new(channel.messenger),
                channel.settings,
            ),
            webhook: channel.webhook,
            public_number: channel.public_number,
        });
        self
    }

    /// El despachador de `outbox_jobs` sobre estos servicios.
    #[must_use]
    pub fn dispatcher(&self) -> OutboxDispatcher {
        OutboxDispatcher::new(
            Arc::new(PgOutboxStore::new(self.pool.clone())),
            self.notifications.clone(),
            self.sync.clone(),
            self.payments.clone(),
            self.whatsapp.as_ref().map(|w| w.bot.clone()),
        )
    }

    /// Envía los correos de cuenta pendientes.
    pub async fn deliver_account_mail(&self) -> Result<usize, AppError> {
        self.auth
            .deliver_mail(&self.account_mailer, &self.worker)
            .await
    }

    /// Sustituye los límites de peticiones y la publicación de OpenAPI.
    #[must_use]
    pub fn with_http(mut self, settings: HttpSettings) -> Self {
        self.http = settings;
        self.limiters = Limiters::new(settings.rate);
        self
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
                .merge(routes::calendars::admin())
                .merge(routes::attachments::admin())
                .merge(routes::privacy::admin())
                .merge(routes::oversight::admin()),
            platform: routes::break_glass::platform()
                .merge(routes::privacy::platform())
                .merge(routes::oversight::platform()),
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
    let limits = &state.limiters;
    let auth = routes::auth::router().layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES));
    let directory = routes::directory::router().merge(routes::public::directory());
    let bookings = routes::public::bookings().merge(routes::attachments::public());
    let manage = routes::manage::router().layer(DefaultBodyLimit::max(MANAGE_BODY_LIMIT_BYTES));
    let me = zones
        .me
        .merge(limited(routes::me::reschedules(), &limits.reschedule));
    let admin = zones.admin.merge(limited(
        routes::admin_bookings::reschedules(),
        &limits.reschedule,
    ));

    let mut api = Router::new()
        .nest("/auth", limited(auth, &limits.auth))
        .merge(limited(directory, &limits.directory))
        .merge(limited(bookings, &limits.bookings))
        .merge(limited(manage, &limits.manage))
        .merge(limited(routes::onboarding::signup(), &limits.signup))
        .merge(routes::webhooks::router())
        .merge(routes::whatsapp::router())
        .merge(limited(routes::webhooks::webpay(), &limits.manage))
        .merge(routes::system::health())
        .nest(
            "/me",
            limited(guard(&state, me, Audience::Customer), &limits.account),
        )
        .nest(
            "/admin",
            limited(guard(&state, admin, Audience::Staff), &limits.account),
        )
        .nest(
            "/platform",
            limited(
                guard(&state, zones.platform, Audience::PlatformAdmin),
                &limits.account,
            ),
        );
    if state.http.openapi_enabled {
        api = api.merge(routes::system::openapi());
    }
    Router::new()
        .nest("/api/v1", api)
        // También sin prefijo, para el proxy y `systemd`.
        .merge(routes::system::health())
        // La última capa es la primera en ejecutarse.
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            http::csrf,
        ))
        .layer(http::cors(&state.allowed_origins))
        .layer(middleware::from_fn(http::deadline))
        .layer(middleware::from_fn(access_log))
        .layer(middleware::from_fn(http::security_headers))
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
