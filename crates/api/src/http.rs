//! Endurecimiento transversal (SPEC §9): cabeceras, CORS, CSRF y límite de peticiones.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    sync::Arc,
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{Extensions, HeaderMap, HeaderName, HeaderValue, Method, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use tower_governor::{
    GovernorError, GovernorLayer,
    governor::{GovernorConfig, GovernorConfigBuilder},
    key_extractor::KeyExtractor,
};
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::{SharedState, error::ApiError, routes::auth::REFRESH_COOKIE};

/// `burst` peticiones seguidas; después, una cada `every`.
#[derive(Debug, Clone, Copy)]
pub struct Limit {
    pub every: Duration,
    pub burst: u32,
}

const fn limit(every_ms: u64, burst: u32) -> Option<Limit> {
    Some(Limit {
        every: Duration::from_millis(every_ms),
        burst,
    })
}

/// Límites por dirección de cliente. `None` desactiva el grupo (pruebas).
#[derive(Debug, Clone, Copy)]
pub struct RateLimits {
    pub auth: Option<Limit>,
    pub directory: Option<Limit>,
    pub bookings: Option<Limit>,
    pub reschedule: Option<Limit>,
    pub manage: Option<Limit>,
    /// Zonas con sesión: `/me`, `/admin` y `/platform`.
    pub account: Option<Limit>,
    /// Alta de locales.
    pub signup: Option<Limit>,
    /// Mensajes entrantes de WhatsApp por teléfono.
    pub whatsapp: Option<Limit>,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            auth: limit(3_000, 20),
            directory: limit(200, 60),
            bookings: limit(3_000, 20),
            reschedule: limit(6_000, 10),
            manage: limit(1_000, 30),
            account: limit(200, 200),
            signup: limit(60_000, 5),
            whatsapp: limit(2_000, 30),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HttpSettings {
    pub rate: RateLimits,
    pub openapi_enabled: bool,
}

impl HttpSettings {
    /// Sin límite de peticiones: para pruebas que hacen muchas desde el mismo origen.
    #[must_use]
    pub fn unlimited() -> Self {
        Self {
            rate: RateLimits {
                auth: None,
                directory: None,
                bookings: None,
                reschedule: None,
                manage: None,
                account: None,
                signup: None,
                whatsapp: None,
            },
            openapi_enabled: false,
        }
    }
}

/// La cabecera `X-Forwarded-For` solo se cree si llega del proxy local.
pub fn client_ip(extensions: &Extensions, headers: &HeaderMap) -> Option<IpAddr> {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>()?.0.ip();
    let forwarded = peer
        .is_loopback()
        .then(|| headers.get("x-forwarded-for")?.to_str().ok())
        .flatten()
        .and_then(|v| v.rsplit(',').next()?.trim().parse::<IpAddr>().ok());
    Some(forwarded.unwrap_or(peer))
}

#[derive(Debug, Clone, Copy)]
pub struct ClientIp;

impl KeyExtractor for ClientIp {
    type Key = IpAddr;

    fn extract<T>(&self, request: &axum::http::Request<T>) -> Result<IpAddr, GovernorError> {
        // Sin dirección conocida, todos comparten un mismo cupo.
        let ip = client_ip(request.extensions(), request.headers())
            .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        Ok(match ip {
            // Un solo abonado dispone de todo un /64.
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
            v4 @ IpAddr::V4(_) => v4,
        })
    }
}

type Config = Arc<
    GovernorConfig<ClientIp, governor::middleware::NoOpMiddleware<governor::clock::QuantaInstant>>,
>;

#[derive(Clone, Default)]
pub struct Limiters {
    pub(crate) auth: Option<Config>,
    pub(crate) directory: Option<Config>,
    pub(crate) bookings: Option<Config>,
    pub(crate) reschedule: Option<Config>,
    pub(crate) manage: Option<Config>,
    pub(crate) account: Option<Config>,
    pub(crate) signup: Option<Config>,
    phones: Option<Arc<DefaultKeyedRateLimiter<String>>>,
}

impl Limiters {
    pub fn new(limits: RateLimits) -> Self {
        let build = |limit: Option<Limit>| {
            let limit = limit?;
            let mut base = GovernorConfigBuilder::default();
            let mut builder = base.key_extractor(ClientIp);
            builder.period(limit.every).burst_size(limit.burst);
            builder.finish().map(Arc::new)
        };
        Self {
            auth: build(limits.auth),
            directory: build(limits.directory),
            bookings: build(limits.bookings),
            reschedule: build(limits.reschedule),
            manage: build(limits.manage),
            account: build(limits.account),
            signup: build(limits.signup),
            phones: limits.whatsapp.and_then(|l| {
                let quota = Quota::with_period(l.every)?.allow_burst(NonZeroU32::new(l.burst)?);
                Some(Arc::new(RateLimiter::keyed(quota)))
            }),
        }
    }

    /// Olvida las direcciones que ya recuperaron todo su cupo.
    pub fn retain_recent(&self) {
        for config in [
            &self.auth,
            &self.directory,
            &self.bookings,
            &self.reschedule,
            &self.manage,
            &self.account,
            &self.signup,
        ]
        .into_iter()
        .flatten()
        {
            config.limiter().retain_recent();
        }
        if let Some(phones) = &self.phones {
            phones.retain_recent();
        }
    }

    /// El webhook llega desde Meta: se limita por remitente, no por dirección.
    pub(crate) fn allows_phone(&self, phone: &str) -> bool {
        self.phones
            .as_ref()
            .is_none_or(|l| l.check_key(&phone.to_owned()).is_ok())
    }
}

fn too_many(error: GovernorError) -> axum::http::Response<Body> {
    let wait = match error {
        GovernorError::TooManyRequests { wait_time, .. } => wait_time.max(1),
        GovernorError::UnableToExtractKey | GovernorError::Other { .. } => 1,
    };
    let mut response = ApiError::from(application::AppError::TooManyAttempts).into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(wait));
    response
}

pub(crate) fn limited(router: Router<SharedState>, config: &Option<Config>) -> Router<SharedState> {
    match config {
        Some(config) => {
            router.route_layer(GovernorLayer::new(Arc::clone(config)).error_handler(too_many))
        }
        None => router,
    }
}

/// Mayor que cualquier espera propia (pasarela, almacenamiento o `statement_timeout`).
const REQUEST_DEADLINE: Duration = Duration::from_secs(60);

/// Corta una petición colgada. Lo no confirmado se revierte al soltar la transacción.
pub(crate) async fn deadline(request: Request, next: Next) -> Response {
    match tokio::time::timeout(REQUEST_DEADLINE, next.run(request)).await {
        Ok(response) => response,
        Err(_) => axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

pub(crate) async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        ),
        (
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=63072000; includeSubDomains",
        ),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

pub(crate) fn cors(allowed_origins: &[String]) -> CorsLayer {
    let origins: Vec<HeaderValue> = allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    CorsLayer::new()
        // Lista explícita: nunca `*` ni el origen reflejado.
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            HeaderName::from_static("idempotency-key"),
            HeaderName::from_static("x-requested-with"),
            HeaderName::from_static("x-manage-token"),
        ])
        .allow_credentials(true)
        .max_age(Duration::from_secs(600))
}

fn carries_refresh_cookie(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .any(|(name, _)| name == REFRESH_COOKIE)
}

/// El `Origin` es uno de los permitidos y la petición lleva `X-Requested-With`, que un
/// formulario ajeno no puede enviar.
pub(crate) fn same_origin(headers: &HeaderMap, allowed: &[String]) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| allowed.iter().any(|a| a == o))
        && headers.contains_key("x-requested-with")
}

/// Toda mutación que llegue con la cookie de sesión, en cualquier ruta.
pub(crate) async fn csrf(
    State(state): State<SharedState>,
    request: Request,
    next: Next,
) -> Response {
    let safe = matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    if !safe
        && carries_refresh_cookie(request.headers())
        && !same_origin(request.headers(), &state.allowed_origins)
    {
        return ApiError::Csrf.into_response();
    }
    next.run(request).await
}
