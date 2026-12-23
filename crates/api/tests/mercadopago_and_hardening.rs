#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Fase 7: MercadoPago contra un servidor simulado, endurecimiento HTTP, anti-SSRF y OpenAPI.
//! Ejecutar con `scripts/with_test_db.sh cargo test --workspace`.

mod common;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use api::{
    AppState, Zones,
    http::{HttpSettings, Limit, RateLimits},
    router,
};
use application::{
    booking::LegalDocuments,
    ports::{GatewayAccount, PaymentProvider},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use common::*;
use domain::{Clp, rbac::Role};
use hmac::{Hmac, KeyInit, Mac};
use infrastructure::{
    http_client::{OutboundClient, OutboundError, is_public},
    payments::{
        Gateway,
        mercadopago::{MercadoPagoCheckoutPro, MercadoPagoUrls},
    },
    store::PgAuthStore,
};
use jiff::{SignedDuration, Timestamp, civil, tz::TimeZone};
use serde_json::{Value, json};
use sha2::Sha256;
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

const TOKEN: &str = "APP_USR-token-de-prueba";
const SECRET: &str = "secreto-de-avisos-de-prueba";

// ── MercadoPago simulado ────────────────────────────────────────────────────

#[derive(Default)]
struct Recorded {
    payments: HashMap<String, Value>,
    /// `(X-Idempotency-Key, cuerpo)` de cada preferencia.
    preferences: Vec<(String, Value)>,
    payment_queries: usize,
    /// Devoluciones efectivas por clave de idempotencia.
    refunds: HashMap<String, (String, Value)>,
}

type Fake = Arc<Mutex<Recorded>>;

fn authorized(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .is_some_and(|v| v == &format!("Bearer {TOKEN}"))
}

fn idempotency_key(headers: &HeaderMap) -> String {
    headers["x-idempotency-key"].to_str().unwrap().to_owned()
}

async fn fake_mercadopago() -> (SocketAddr, Fake) {
    let fake = Fake::default();
    let app = Router::new()
        .route(
            "/users/me",
            get(|headers: HeaderMap| async move {
                if authorized(&headers) {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            }),
        )
        .route(
            "/checkout/preferences",
            post(
                |State(fake): State<Fake>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    assert!(authorized(&headers));
                    fake.lock()
                        .unwrap()
                        .preferences
                        .push((idempotency_key(&headers), body));
                    (
                        StatusCode::CREATED,
                        Json(json!({ "init_point": "https://mp.test/pagar/1" })),
                    )
                },
            ),
        )
        .route(
            "/v1/payments/{id}",
            get(
                |State(fake): State<Fake>, headers: HeaderMap, Path(id): Path<String>| async move {
                    assert!(authorized(&headers));
                    let mut fake = fake.lock().unwrap();
                    fake.payment_queries += 1;
                    match fake.payments.get(&id) {
                        Some(payment) => Json(payment.clone()).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .route(
            "/v1/payments/{id}/refunds",
            post(
                |State(fake): State<Fake>,
                 headers: HeaderMap,
                 Path(id): Path<String>,
                 Json(body): Json<Value>| async move {
                    assert!(authorized(&headers));
                    let mut fake = fake.lock().unwrap();
                    let next = 9_000 + fake.refunds.len();
                    let (refund, _) = fake
                        .refunds
                        .entry(idempotency_key(&headers))
                        .or_insert((next.to_string(), json!({ "payment": id, "body": body })))
                        .clone();
                    (
                        StatusCode::CREATED,
                        Json(json!({ "id": refund.parse::<u64>().unwrap() })),
                    )
                },
            ),
        )
        .route(
            "/redirect",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://169.254.169.254/latest/meta-data")],
                )
            }),
        )
        .with_state(Arc::clone(&fake));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (address, fake)
}

fn urls() -> MercadoPagoUrls {
    MercadoPagoUrls {
        api_base: "https://api.reservas.test".to_owned(),
        return_url: Some("https://reservas.test/pago".to_owned()),
    }
}

// ── Aplicación ──────────────────────────────────────────────────────────────

async fn app_with(gateway: impl Into<Gateway>, settings: HttpSettings) -> App {
    let runtime = pool("DATABASE_URL", 8).await;
    app_on(runtime, gateway, settings).await
}

async fn app_on(runtime: sqlx::PgPool, gateway: impl Into<Gateway>, settings: HttpSettings) -> App {
    let state = Arc::new(
        AppState::new(
            runtime.clone(),
            PgAuthStore::with_version_ttl(runtime.clone(), Duration::from_secs(30)),
            toolkit(),
            SignedDuration::from_hours(24),
            LegalDocuments::default(),
            vec![ORIGIN.to_owned()],
            gateway,
            common::storage(),
        )
        .with_http(settings),
    );
    App {
        router: router(state.clone(), Zones::default()),
        state,
        admin: pool("TEST_ADMIN_DATABASE_URL", 4).await,
        runtime,
    }
}

async fn plain_app() -> App {
    app_with(mock_provider(), HttpSettings::unlimited()).await
}

struct Shop {
    app: App,
    fake: Fake,
    tenant: Uuid,
    slug: String,
    service: Uuid,
    owner: String,
}

/// Local publicado con abono del 30 % sobre $20.000 y MercadoPago como proveedor.
async fn shop() -> Shop {
    let (address, fake) = fake_mercadopago().await;
    let provider = MercadoPagoCheckoutPro::local_mock(address, urls()).unwrap();
    let app = app_with(provider, HttpSettings::unlimited()).await;
    let tenant = app.tenant().await;
    app.execute(
        "UPDATE tenants SET is_published = true, onboarding_status = 'published' WHERE id = $1",
        tenant,
    )
    .await;
    let owner = app.member(tenant, Role::Owner, true).await;
    let (service, resource) = (Uuid::new_v4(), Uuid::new_v4());
    for sql in [
        "INSERT INTO resources (id, tenant_id, resource_type, public_name, allocation_mode)
         VALUES ($2, $1, 'professional', 'Pro', 'exclusive')",
        "INSERT INTO availability_rules (id, tenant_id, rule_type, day_of_week, local_start,
             local_end) SELECT gen_random_uuid(), $1, 'open_window', d, '09:00', '18:00'
           FROM generate_series(0, 6) d WHERE $2::uuid IS NOT NULL",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant)
            .bind(resource)
            .execute(&app.admin)
            .await
            .unwrap();
    }
    for sql in [
        "INSERT INTO services (id, tenant_id, name, duration_mode, min_duration_min,
             max_duration_min, step_min, price_clp, deposit_type, deposit_value)
         VALUES ($2, $1, 'Servicio', 'fixed', 60, 60, 60, 20000, 'percentage', 30)",
        "INSERT INTO service_resource_requirements (id, tenant_id, service_id, resource_type)
         VALUES (gen_random_uuid(), $1, $2, 'professional')",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant)
            .bind(service)
            .execute(&app.admin)
            .await
            .unwrap();
    }
    let owner = app.enroll(&owner.email, "staff", Some(tenant)).await.token;
    Shop {
        app,
        fake,
        tenant,
        slug: format!("t-{}", tenant.simple()),
        service,
        owner,
    }
}

impl Shop {
    /// Guarda las credenciales por la API y devuelve el resultado de verificarlas.
    async fn configure(&self, token: &str, secret: Option<&str>) -> String {
        let base = format!("/admin/tenants/{}/integrations/mercadopago", self.tenant);
        let saved = self
            .app
            .call(
                Method::PUT,
                &base,
                Some(&self.owner),
                None,
                Some(json!({ "credentials": { "access_token": token },
                             "webhook_secret": secret })),
            )
            .await;
        assert_eq!(saved.status, StatusCode::NO_CONTENT, "{}", saved.body);
        let verified = self
            .app
            .post(&format!("{base}/verify"), Some(&self.owner), json!({}))
            .await;
        assert_eq!(verified.status, StatusCode::OK, "{}", verified.body);
        verified.body["status"].as_str().unwrap().to_owned()
    }

    /// Reserva de un invitado: `(id, token de gestión)`.
    async fn book(&self) -> (Uuid, String) {
        let tz = TimeZone::get("America/Santiago").unwrap();
        let start = Timestamp::now()
            .to_zoned_datetime(tz.clone())
            .date()
            .checked_add(jiff::Span::new().days(10))
            .unwrap()
            .to_datetime(civil::time(10, 0, 0, 0))
            .to_zoned_datetime(tz)
            .unwrap()
            .timestamp();
        let body = json!({
            "service_id": self.service,
            "start_at": start.to_string(),
            "payment_mode": "deposit",
            "consents": { "payment_non_refundable": "borrador-2" },
            "guest": { "full_name": "Ana Secreta", "email": "ana@example.cl" },
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/tenants/{}/bookings", self.slug))
            .header(header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", Uuid::new_v4().to_string())
            .body(Body::from(body.to_string()))
            .unwrap();
        let reply = self.app.send(request).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        (
            reply.body["id"].as_str().unwrap().parse().unwrap(),
            reply.body["manage_token"].as_str().unwrap().to_owned(),
        )
    }

    async fn pay(&self, token: &str) -> Reply {
        self.app
            .post(&format!("/manage/{token}/payment"), None, json!({}))
            .await
    }

    /// Lo que MercadoPago responderá al consultar ese pago.
    fn set_payment(&self, id: &str, booking: Uuid, status: &str) {
        self.fake.lock().unwrap().payments.insert(
            id.to_owned(),
            json!({ "id": id.parse::<u64>().unwrap(), "status": status,
                    "transaction_amount": 6000.0, "currency_id": "CLP",
                    "external_reference": booking.to_string() }),
        );
    }

    async fn state(&self, booking: Uuid) -> String {
        sqlx::query_scalar(
            "SELECT b.status || '/' || p.status FROM bookings b JOIN payments p
                 ON p.booking_id = b.id WHERE b.id = $1",
        )
        .bind(booking)
        .fetch_one(&self.app.admin)
        .await
        .unwrap()
    }

    async fn events(&self) -> i64 {
        self.app
            .scalar(
                "SELECT count(*) FROM payment_webhook_events WHERE tenant_id = $1",
                self.tenant,
            )
            .await
    }
}

/// Aviso tal como lo manda MercadoPago; `query` puede añadir parámetros no firmados.
struct Notice<'a> {
    tenant: Uuid,
    payment: &'a str,
    request_id: &'a str,
    secret: &'a str,
    query: &'a str,
    body: String,
}

impl<'a> Notice<'a> {
    fn new(tenant: Uuid, payment: &'a str, request_id: &'a str) -> Self {
        Self {
            tenant,
            payment,
            request_id,
            secret: SECRET,
            query: "type=payment",
            body: json!({ "type": "payment", "data": { "id": payment } }).to_string(),
        }
    }

    fn signature(&self) -> String {
        let manifest = format!(
            "id:{};request-id:{};ts:1700000000;",
            self.payment, self.request_id
        );
        let mut mac = <Hmac<Sha256>>::new_from_slice(self.secret.as_bytes()).unwrap();
        mac.update(manifest.as_bytes());
        let hex: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("ts=1700000000,v1={hex}")
    }

    fn request(&self, signature: Option<&str>) -> Request<Body> {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/api/v1/webhooks/mercadopago/{}?data.id={}&{}",
                self.tenant, self.payment, self.query
            ))
            .header("x-request-id", self.request_id);
        if let Some(signature) = signature {
            request = request.header("x-signature", signature);
        }
        request.body(Body::from(self.body.clone())).unwrap()
    }

    async fn deliver(&self, app: &App) -> Reply {
        app.send(self.request(Some(&self.signature()))).await
    }

    async fn result(&self, app: &App) -> String {
        let reply = self.deliver(app).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["result"].as_str().unwrap().to_owned()
    }
}

// ── MercadoPago ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn credentials_are_verified_against_the_provider() {
    let shop = shop().await;
    assert_eq!(shop.configure("APP_USR-falso", Some(SECRET)).await, "error");
    assert_eq!(shop.configure(TOKEN, None).await, "error");

    // Sin integración verificada no se abre ningún cobro.
    let (_, token) = shop.book().await;
    assert_eq!(shop.pay(&token).await.status, StatusCode::CONFLICT);

    assert_eq!(shop.configure(TOKEN, Some(SECRET)).await, "verified");
    assert_eq!(shop.pay(&token).await.status, StatusCode::OK);
}

#[tokio::test]
async fn checkout_and_signed_webhook_confirm_the_booking_once() {
    let shop = shop().await;
    shop.configure(TOKEN, Some(SECRET)).await;
    let (booking, token) = shop.book().await;

    let started = shop.pay(&token).await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.body);
    assert_eq!(started.body["redirect_url"], "https://mp.test/pagar/1");
    let (key, preference) = shop.fake.lock().unwrap().preferences[0].clone();
    assert_eq!(key, started.body["payment_id"].as_str().unwrap());
    assert_eq!(preference["external_reference"], booking.to_string());
    assert_eq!(preference["items"][0]["unit_price"], 6000);
    assert_eq!(preference["items"][0]["currency_id"], "CLP");
    assert_eq!(
        preference["notification_url"],
        format!(
            "https://api.reservas.test/api/v1/webhooks/mercadopago/{}",
            shop.tenant
        )
    );
    assert!(!preference.to_string().contains("Ana"));

    shop.set_payment("111", booking, "approved");
    let notice = Notice::new(shop.tenant, "111", "req-1");
    let queries = || shop.fake.lock().unwrap().payment_queries;

    // Sin firma, con firma de otro secreto o reutilizada sobre otro pago: nada cambia.
    let mut forged = Notice::new(shop.tenant, "111", "req-1");
    forged.secret = "otro-secreto";
    let other = Notice::new(shop.tenant, "222", "req-1");
    for request in [
        notice.request(None),
        notice.request(Some("ts=1700000000,v1=00")),
        notice.request(Some(&forged.signature())),
        other.request(Some(&notice.signature())),
    ] {
        let reply = shop.app.send(request).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.body);
    }
    let unknown = Notice::new(Uuid::new_v4(), "111", "req-1");
    assert_eq!(
        unknown.deliver(&shop.app).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!((queries(), shop.events().await), (0, 0));
    assert_eq!(shop.state(booking).await, "pending_payment/initiated");

    assert_eq!(notice.result(&shop.app).await, "applied");
    assert_eq!(shop.state(booking).await, "confirmed/paid");
    assert_eq!(notice.result(&shop.app).await, "duplicate");
    assert_eq!(shop.events().await, 1);
    assert_eq!(queries(), 2);
}

#[tokio::test]
async fn the_payment_state_comes_from_the_api_never_from_the_notice() {
    let shop = shop().await;
    shop.configure(TOKEN, Some(SECRET)).await;
    let (booking, token) = shop.book().await;
    shop.pay(&token).await;

    shop.set_payment("333", booking, "in_process");
    let mut lying = Notice::new(shop.tenant, "333", "req-a");
    lying.query = "type=payment&status=approved&collection_status=approved";
    lying.body = json!({ "status": "approved", "transaction_amount": 6000 }).to_string();
    assert_eq!(lying.result(&shop.app).await, "pending");
    assert_eq!(shop.state(booking).await, "pending_payment/initiated");
    assert_eq!(shop.events().await, 0);

    // Un pago que la API no conoce.
    let ghost = Notice::new(shop.tenant, "444", "req-b");
    assert_eq!(ghost.deliver(&shop.app).await.status, StatusCode::NOT_FOUND);

    // Otro tema, auténtico: se acepta sin consultar nada.
    let mut order = Notice::new(shop.tenant, "333", "req-c");
    order.query = "type=merchant_order";
    assert_eq!(order.result(&shop.app).await, "ignored");

    shop.set_payment("333", booking, "rejected");
    assert_eq!(
        Notice::new(shop.tenant, "333", "req-d")
            .result(&shop.app)
            .await,
        "applied"
    );
    assert_eq!(shop.state(booking).await, "pending_payment/failed");

    // El aviso del proveedor simulado no existe en este despliegue.
    let reply = shop
        .app
        .post(&format!("/webhooks/mock/{}", shop.tenant), None, json!({}))
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn refunds_are_idempotent() {
    let (address, fake) = fake_mercadopago().await;
    let provider = MercadoPagoCheckoutPro::local_mock(address, urls()).unwrap();
    let account = GatewayAccount {
        credentials: [("access_token".to_owned(), Zeroizing::new(TOKEN.to_owned()))].into(),
        webhook_secret: None,
    };
    let amount = Clp::new(6000).unwrap();
    let first = provider
        .refund(&account, "555", amount, "reembolso-1")
        .await
        .unwrap();
    let again = provider
        .refund(&account, "555", amount, "reembolso-1")
        .await
        .unwrap();
    assert_eq!(first, again);
    let made = fake.lock().unwrap().refunds.clone();
    assert_eq!(made.len(), 1);
    assert_eq!(made["reembolso-1"].1["body"]["amount"], 6000);

    // Un identificador que no sea numérico nunca llega a formar parte de una ruta.
    assert!(
        provider
            .refund(&account, "../users/me", amount, "x")
            .await
            .is_err()
    );
}

// ── Endurecimiento ──────────────────────────────────────────────────────────

async fn raw(app: &App, request: Request<Body>) -> (StatusCode, HeaderMap) {
    let response = app.router.clone().oneshot(request).await.unwrap();
    (response.status(), response.headers().clone())
}

fn req(method: Method, path: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Request<Body> {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::from(body)).unwrap()
}

#[tokio::test]
async fn mutations_carrying_the_session_cookie_need_an_allowed_origin() {
    let app = plain_app().await;
    let cookie = ("cookie", "__Host-rt=cualquiera");
    let origin = ("origin", ORIGIN);
    let xhr = ("x-requested-with", "XMLHttpRequest");
    let evil = ("origin", "https://evil.example");
    for path in [
        "/api/v1/auth/refresh",
        "/api/v1/auth/logout",
        // También en rutas que no leen la cookie.
        "/api/v1/manage/x/cancel",
    ] {
        for headers in [
            vec![cookie],
            vec![cookie, origin],
            vec![cookie, xhr],
            vec![cookie, evil, xhr],
        ] {
            let reply = app
                .send(req(Method::POST, path, &headers, Vec::new()))
                .await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path} {headers:?}");
            assert_eq!(reply.error(), "csrf");
        }
        let reply = app
            .send(req(Method::POST, path, &[cookie, origin, xhr], Vec::new()))
            .await;
        assert_ne!(reply.error(), "csrf", "{path}");
    }
}

#[tokio::test]
async fn oversized_bodies_are_refused_per_route() {
    let app = plain_app().await;
    let json_type = ("content-type", "application/json");
    let tenant = Uuid::new_v4();
    for (path, size) in [
        ("/api/v1/auth/register".to_owned(), 33 * 1024),
        ("/api/v1/manage/x/reschedule-requests".to_owned(), 17 * 1024),
        ("/api/v1/tenants/x/bookings".to_owned(), 65 * 1024),
        (format!("/api/v1/webhooks/mock/{tenant}"), 33 * 1024),
        (format!("/api/v1/webhooks/mercadopago/{tenant}"), 33 * 1024),
    ] {
        let body = format!("{{\"a\":\"{}\"}}", "x".repeat(size)).into_bytes();
        let headers = [json_type, ("idempotency-key", "k")];
        let (status, _) = raw(&app, req(Method::POST, &path, &headers, body)).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
    }
}

#[tokio::test]
async fn each_sensitive_group_is_rate_limited_per_client() {
    let burst = |burst| {
        Some(Limit {
            every: Duration::from_secs(3_600),
            burst,
        })
    };
    let app = app_with(
        mock_provider(),
        HttpSettings {
            rate: RateLimits {
                // Registro e ingresos gastan tres.
                auth: burst(6),
                directory: burst(3),
                bookings: burst(3),
                reschedule: burst(3),
                manage: burst(3),
                whatsapp: None,
                account: None,
                signup: None,
            },
            openapi_enabled: false,
        },
    )
    .await;
    let (email, _) = app.account().await;
    let customer = app.login(&email, "customer", None).await.token();
    let bearer = format!("Bearer {customer}");
    let id = Uuid::new_v4();
    let headers = [
        ("authorization", bearer.as_str()),
        ("content-type", "application/json"),
    ];
    let cases = [
        (Method::POST, "/api/v1/auth/passkeys/login/start".to_owned()),
        (Method::GET, "/api/v1/directory/tenants".to_owned()),
        (Method::POST, "/api/v1/tenants/x/bookings".to_owned()),
        (
            Method::POST,
            format!("/api/v1/me/bookings/{id}/reschedule-requests"),
        ),
        (Method::GET, "/api/v1/manage/x".to_owned()),
    ];
    // El reloj del limitador puede negar el último cupo de una ráfaga por unos
    // microsegundos: se exige que pasen los anteriores y que nunca pase uno de más.
    for (method, path) in cases {
        let mut statuses = Vec::new();
        let mut last = HeaderMap::new();
        for _ in 0..4 {
            let request = req(method.clone(), &path, &headers, b"{}".to_vec());
            let (status, reply) = raw(&app, request).await;
            statuses.push(status == StatusCode::TOO_MANY_REQUESTS);
            last = reply;
        }
        assert_eq!(
            (statuses[0], statuses[1], statuses[3]),
            (false, false, true),
            "{path}"
        );
        assert!(last.contains_key(header::RETRY_AFTER));
        assert_eq!(last[header::X_FRAME_OPTIONS], "DENY");
    }

    // La salud no tiene límite.
    for _ in 0..10 {
        let (status, _) = raw(&app, req(Method::GET, "/health/live", &[], Vec::new())).await;
        assert_eq!(status, StatusCode::OK);
    }

    // Detrás del proxy local cada cliente tiene su propio cupo; desde fuera, la cabecera
    // no se cree.
    let from = |peer: [u8; 4], forwarded: &str| {
        let mut request = req(
            Method::GET,
            "/api/v1/directory/tenants",
            &[("x-forwarded-for", forwarded)],
            Vec::new(),
        );
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((peer, 1234))));
        request
    };
    let limited = |status| status == StatusCode::TOO_MANY_REQUESTS;
    let proxy = [127, 0, 0, 1];
    for client in ["198.51.100.1", "198.51.100.2"] {
        for _ in 0..2 {
            assert!(!limited(raw(&app, from(proxy, client)).await.0), "{client}");
        }
        raw(&app, from(proxy, client)).await;
        assert!(limited(raw(&app, from(proxy, client)).await.0), "{client}");
    }
    // Desde fuera, cambiar la cabecera no da un cupo nuevo.
    let direct = [203, 0, 113, 9];
    for forwarded in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
        raw(&app, from(direct, forwarded)).await;
    }
    assert!(limited(raw(&app, from(direct, "192.0.2.4")).await.0));
}

#[tokio::test]
async fn every_response_carries_security_headers_and_cors_is_strict() {
    let app = plain_app().await;
    for path in [
        "/api/v1/health/live",
        "/api/v1/directory/tenants",
        "/api/v1/me/bookings",
        "/no-existe",
    ] {
        let (_, headers) = raw(&app, req(Method::GET, path, &[], Vec::new())).await;
        assert!(
            headers[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("default-src 'none'"),
            "{path}"
        );
        assert!(headers.contains_key(header::STRICT_TRANSPORT_SECURITY));
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
    }
    let preflight = |origin| {
        req(
            Method::OPTIONS,
            "/api/v1/auth/login",
            &[
                ("origin", origin),
                ("access-control-request-method", "POST"),
            ],
            Vec::new(),
        )
    };
    let (_, allowed) = raw(&app, preflight(ORIGIN)).await;
    assert_eq!(allowed[header::ACCESS_CONTROL_ALLOW_ORIGIN], ORIGIN);
    assert_eq!(allowed[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
    let (_, refused) = raw(&app, preflight("https://evil.example")).await;
    assert!(!refused.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
}

#[tokio::test]
async fn health_reports_whether_postgres_answers() {
    let app = plain_app().await;
    for path in ["/health/ready", "/api/v1/health/ready"] {
        let reply = app.send(req(Method::GET, path, &[], Vec::new())).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    }
    let dead = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_runtime@127.0.0.1:1/ninguna")
        .unwrap();
    let down = app_on(dead, mock_provider(), HttpSettings::unlimited()).await;
    let ready = down
        .send(req(Method::GET, "/health/ready", &[], Vec::new()))
        .await;
    assert_eq!(ready.status, StatusCode::SERVICE_UNAVAILABLE);
    let live = down
        .send(req(Method::GET, "/health/live", &[], Vec::new()))
        .await;
    assert_eq!(live.status, StatusCode::OK);
}

// ── Anti-SSRF ───────────────────────────────────────────────────────────────

async fn fetch(client: &OutboundClient, url: &str) -> Result<u16, OutboundError> {
    client
        .send(
            reqwest::Method::GET,
            Url::parse(url).unwrap(),
            reqwest::header::HeaderMap::new(),
            None,
        )
        .await
        .map(|r| r.status)
}

#[tokio::test]
async fn outbound_requests_only_reach_allowed_public_destinations() {
    let strict = OutboundClient::new(&["api.mercadopago.com"]).unwrap();
    for url in [
        "https://127.0.0.1/",
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/",
        "https://[::1]/",
        "https://2130706433/",
        "http://api.mercadopago.com/",
        "https://api.mercadopago.com:8443/",
        "https://api.mercadopago.com.evil.example/",
        "https://user@api.mercadopago.com/",
        "ftp://api.mercadopago.com/",
    ] {
        assert_eq!(
            fetch(&strict, url).await,
            Err(OutboundError::Forbidden),
            "{url}"
        );
    }
    assert!(
        strict
            .check(&Url::parse("https://api.mercadopago.com/v1/payments/1").unwrap())
            .is_ok()
    );

    // Un nombre permitido que resuelve a una dirección interna tampoco conecta.
    let rebound = OutboundClient::new(&["localhost"]).unwrap();
    assert_eq!(
        fetch(&rebound, "https://localhost/").await,
        Err(OutboundError::Transport)
    );

    for address in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
    ] {
        assert!(!is_public(address.parse().unwrap()), "{address}");
    }
    assert!(is_public("8.8.8.8".parse().unwrap()));
    assert!(is_public("2606:4700::1111".parse().unwrap()));

    assert!(OutboundClient::local_mock("169.254.169.254:80".parse().unwrap()).is_err());
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let (address, _) = fake_mercadopago().await;
    let client = OutboundClient::local_mock(address).unwrap();
    assert_eq!(
        fetch(&client, &format!("http://{address}/redirect")).await,
        Ok(302)
    );
}

// ── OpenAPI ─────────────────────────────────────────────────────────────────

fn references<'a>(value: &'a Value, found: &mut Vec<&'a str>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                match value.as_str() {
                    Some(target) if key == "$ref" => found.push(target),
                    _ => references(value, found),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|v| references(v, found)),
        _ => {}
    }
}

#[tokio::test]
async fn the_exported_openapi_document_is_complete_and_consistent() {
    let path = std::env::temp_dir().join(format!("openapi-{}.json", Uuid::new_v4().simple()));
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_export_openapi"))
        .arg(&path)
        .status()
        .unwrap();
    assert!(status.success());
    let document: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(document["openapi"].as_str().unwrap().starts_with("3."));

    let mut found = Vec::new();
    references(&document, &mut found);
    assert!(!found.is_empty());
    for reference in found {
        let pointer = reference.strip_prefix('#').unwrap();
        assert!(document.pointer(pointer).is_some(), "{reference}");
    }

    // Ningún esquema expone material que solo vive en el servidor.
    for (name, schema) in document["components"]["schemas"].as_object().unwrap() {
        let text = schema.to_string();
        for secret in [
            "password_hash",
            "token_hash",
            "wrapped_dek",
            "credentials_enc",
            "webhook_secret_enc",
            "_bidx",
            "secret_enc",
        ] {
            assert!(!text.contains(secret), "{name}: {secret}");
        }
    }

    // Cada operación documentada existe en el enrutador.
    let app = plain_app().await;
    let paths = document["paths"].as_object().unwrap();
    assert!(paths.contains_key("/api/v1/webhooks/mercadopago/{tenant_id}"));
    for (template, operations) in paths {
        let concrete: Vec<String> = template
            .split('/')
            .map(|s| {
                if s == "{provider}" {
                    "mock".to_owned()
                } else if s.starts_with('{') {
                    Uuid::nil().to_string()
                } else {
                    s.to_owned()
                }
            })
            .collect();
        for method in operations.as_object().unwrap().keys() {
            let method: Method = method.to_uppercase().parse().unwrap();
            let response = app
                .router
                .clone()
                .oneshot(req(method.clone(), &concrete.join("/"), &[], Vec::new()))
                .await
                .unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            assert!(
                status != StatusCode::METHOD_NOT_ALLOWED
                    && !(status == StatusCode::NOT_FOUND && body.is_empty()),
                "{method} {template}: {status}"
            );
        }
    }
}

#[tokio::test]
async fn openapi_is_only_served_when_enabled() {
    let off = plain_app().await;
    let request = || req(Method::GET, "/api/v1/openapi.json", &[], Vec::new());
    assert_eq!(off.send(request()).await.status, StatusCode::NOT_FOUND);
    let on = app_with(
        mock_provider(),
        HttpSettings {
            openapi_enabled: true,
            ..HttpSettings::unlimited()
        },
    )
    .await;
    let reply = on.send(request()).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body["paths"].is_object());
}
