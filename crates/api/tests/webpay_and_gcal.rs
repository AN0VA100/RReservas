#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Fase 8: despachador del outbox, correo con `.ics`, Webpay Plus y Google Calendar contra
//! servidores simulados. Ejecutar con `scripts/with_test_db.sh cargo test --workspace`.
//!
//! Las pruebas comparten base: cada una despacha solo los trabajos de su local.

mod common;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use api::{
    AppState, Integrations, Zones, http::HttpSettings, router,
    workers::outbox_dispatcher::OutboxDispatcher,
};
use application::{
    booking::LegalDocuments,
    notifications::MailError,
    outbox::{DISPATCHED, OutboxStore},
    ports::{GatewayAccount, PaymentProvider},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::IntoResponse,
    routing::{delete, get, post, put},
};
use common::*;
use domain::{Clp, TenantId, rbac::Role};
use infrastructure::{
    calendar::google::GoogleCalendarProvider,
    email::{Email, Transport, dev::DevMailbox},
    outbox_store::PgOutboxStore,
    payments::webpay::TransbankWebpayPlus,
    store::PgAuthStore,
};
use jiff::{SignedDuration, Timestamp, civil, tz::TimeZone};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

const COMMERCE: &str = "597000000001";
const API_KEY: &str = "llave-de-prueba";
const APP_URL: &str = "https://app.reservas.test";
const API_URL: &str = "https://api.reservas.test";
const SENSITIVE: &str = "alergia-al-latex-secreta";
const NOTE: &str = "nota-privada-del-cliente";

async fn serve(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    address
}

// ── Webpay simulado ─────────────────────────────────────────────────────────

#[derive(Default)]
struct Bank {
    /// Token → (transacción, ya confirmada).
    transactions: HashMap<String, (Value, bool)>,
    /// Con qué estado resolverá el `commit` cada token (por defecto, aprobado).
    outcomes: HashMap<String, (&'static str, i64)>,
    created: Vec<Value>,
    commits: usize,
    refunds: usize,
}

type Webpay = Arc<Mutex<Bank>>;

fn merchant(headers: &HeaderMap) -> bool {
    headers.get("tbk-api-key-id").is_some_and(|v| v == COMMERCE)
        && headers
            .get("tbk-api-key-secret")
            .is_some_and(|v| v == API_KEY)
}

async fn fake_webpay() -> (SocketAddr, Webpay) {
    const BASE: &str = "/rswebpaytransaction/api/webpay/v1.2/transactions";
    let bank = Webpay::default();
    let app = Router::new()
        .route(
            BASE,
            post(
                |State(bank): State<Webpay>, headers: HeaderMap, Json(mut body): Json<Value>| async move {
                    if !merchant(&headers) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
                    let mut bank = bank.lock().unwrap();
                    bank.created.push(body.clone());
                    body["status"] = json!("INITIALIZED");
                    bank.transactions.insert(token.clone(), (body, false));
                    Json(json!({ "token": token, "url": "https://webpay.test/pagar" }))
                        .into_response()
                },
            ),
        )
        .route(
            &format!("{BASE}/{{token}}"),
            put(
                |State(bank): State<Webpay>, headers: HeaderMap, Path(token): Path<String>| async move {
                    assert!(merchant(&headers));
                    let mut bank = bank.lock().unwrap();
                    let (status, code) = *bank.outcomes.get(&token).unwrap_or(&("AUTHORIZED", 0));
                    let Some((found, committed)) = bank.transactions.get_mut(&token) else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    if *committed {
                        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
                    }
                    *committed = true;
                    found["status"] = json!(status);
                    found["response_code"] = json!(code);
                    let reply = Json(found.clone()).into_response();
                    bank.commits += 1;
                    reply
                },
            )
            .get(
                |State(bank): State<Webpay>, Path(token): Path<String>| async move {
                    match bank.lock().unwrap().transactions.get(&token) {
                        Some((found, _)) => Json(found.clone()).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .route(
            &format!("{BASE}/{{token}}/refunds"),
            post(
                |State(bank): State<Webpay>, Path(token): Path<String>| async move {
                    let mut bank = bank.lock().unwrap();
                    bank.refunds += 1;
                    bank.transactions.get_mut(&token).unwrap().0["status"] = json!("REVERSED");
                    Json(json!({ "type": "REVERSED" }))
                },
            ),
        )
        .with_state(bank.clone());
    (serve(app).await, bank)
}

// ── Google Calendar simulado ────────────────────────────────────────────────

#[derive(Default)]
struct Google {
    /// Eventos publicados por la plataforma.
    events: HashMap<String, Value>,
    deleted: Vec<String>,
    /// Lo que devolverá el próximo listado.
    listing: Vec<Value>,
    /// El `sync_token` presentado ya no sirve.
    gone: bool,
    /// Consultas de listado recibidas.
    queries: Vec<HashMap<String, String>>,
    watches: Vec<Value>,
    stopped: Vec<Value>,
    refreshes: usize,
    syncs: usize,
}

type Calendar = Arc<Mutex<Google>>;

async fn fake_google() -> (SocketAddr, Calendar) {
    const EVENTS: &str = "/calendar/v3/calendars/{calendar}/events";
    let google = Calendar::default();
    let app = Router::new()
        .route(
            "/token",
            post(|State(google): State<Calendar>, body: String| async move {
                if !body.contains("refresh_token=refresco-bueno") {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                google.lock().unwrap().refreshes += 1;
                Json(json!({ "access_token": "acceso", "expires_in": 3600 })).into_response()
            }),
        )
        .route(
            EVENTS,
            post(
                |State(google): State<Calendar>, Json(event): Json<Value>| async move {
                    let id = event["id"].as_str().unwrap().to_owned();
                    let mut google = google.lock().unwrap();
                    if google.events.contains_key(&id) {
                        return StatusCode::CONFLICT;
                    }
                    google.events.insert(id, event);
                    StatusCode::OK
                },
            )
            .get(
                |State(google): State<Calendar>,
                 Query(query): Query<HashMap<String, String>>| async move {
                    let mut google = google.lock().unwrap();
                    let incremental = query.contains_key("syncToken");
                    google.queries.push(query);
                    if incremental && google.gone {
                        google.gone = false;
                        return StatusCode::GONE.into_response();
                    }
                    google.syncs += 1;
                    Json(json!({ "items": google.listing,
                                 "nextSyncToken": format!("s{}", google.syncs) }))
                    .into_response()
                },
            ),
        )
        .route(
            &format!("{EVENTS}/watch"),
            post(
                |State(google): State<Calendar>, Json(body): Json<Value>| async move {
                    google.lock().unwrap().watches.push(body);
                    let expires = Timestamp::now().as_millisecond() + 7 * 86_400_000;
                    Json(json!({ "resourceId": "recurso-1", "expiration": expires.to_string() }))
                },
            ),
        )
        .route(
            &format!("{EVENTS}/{{event}}"),
            delete(
                |State(google): State<Calendar>,
                 Path((_, event)): Path<(String, String)>| async move {
                    let mut google = google.lock().unwrap();
                    if google.events.remove(&event).is_none() {
                        return StatusCode::NOT_FOUND;
                    }
                    google.deleted.push(event);
                    StatusCode::NO_CONTENT
                },
            )
            .put(
                |State(google): State<Calendar>,
                 Path((_, event)): Path<(String, String)>,
                 Json(body): Json<Value>| async move {
                    google.lock().unwrap().events.insert(event, body);
                    StatusCode::OK
                },
            ),
        )
        .route(
            "/calendar/v3/channels/stop",
            post(
                |State(google): State<Calendar>, Json(body): Json<Value>| async move {
                    google.lock().unwrap().stopped.push(body);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .route(
            "/calendar/v3/unused",
            get(|| async { StatusCode::NOT_FOUND }),
        )
        .with_state(google.clone());
    (serve(app).await, google)
}

// ── Local de prueba ─────────────────────────────────────────────────────────

struct Shop {
    app: App,
    bank: Webpay,
    google: Calendar,
    mailbox: Arc<DevMailbox>,
    webpay_address: SocketAddr,
    dispatcher: OutboxDispatcher,
    tenant: Uuid,
    slug: String,
    service: Uuid,
    resource: Uuid,
    owner: String,
    owner_email: String,
}

struct Booked {
    id: Uuid,
    token: String,
    start: Timestamp,
}

/// Local publicado, con Webpay verificado y abono del 30 % sobre $20.000.
async fn shop() -> Shop {
    let (webpay_address, bank) = fake_webpay().await;
    let (google_address, google) = fake_google().await;
    let mailbox = Arc::new(DevMailbox::default());
    let runtime = pool("DATABASE_URL", 6).await;
    let state = Arc::new(
        AppState::new(
            runtime.clone(),
            PgAuthStore::with_version_ttl(runtime.clone(), Duration::from_secs(30)),
            toolkit(),
            SignedDuration::from_hours(24),
            LegalDocuments::default(),
            vec![ORIGIN.to_owned()],
            TransbankWebpayPlus::local_mock(webpay_address, API_URL.to_owned()).unwrap(),
            common::storage(),
        )
        .with_http(HttpSettings::unlimited())
        .with_integrations(Integrations {
            email: Transport::Dev(mailbox.clone()),
            app_url: APP_URL.to_owned(),
            calendar: GoogleCalendarProvider::local_mock(google_address, Some(API_URL.to_owned()))
                .unwrap()
                .into(),
            payment_return_url: None,
            whatsapp: None,
        }),
    );
    let dispatcher = state.dispatcher();
    let app = App {
        router: router(state.clone(), Zones::default()),
        state,
        admin: pool("TEST_ADMIN_DATABASE_URL", 4).await,
        runtime,
    };
    let tenant = app.tenant().await;
    app.execute(
        "UPDATE tenants SET is_published = true, onboarding_status = 'published' WHERE id = $1",
        tenant,
    )
    .await;
    let member = app.member(tenant, Role::Owner, true).await;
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
             max_duration_min, step_min, price_clp, deposit_type, deposit_value,
             may_collect_sensitive_data)
         VALUES ($2, $1, 'Tatuaje', 'fixed', 60, 60, 60, 20000, 'percentage', 30, true)",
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
    let owner = app.enroll(&member.email, "staff", Some(tenant)).await.token;
    let shop = Shop {
        app,
        bank,
        google,
        mailbox,
        webpay_address,
        dispatcher,
        tenant,
        slug: format!("t-{}", tenant.simple()),
        service,
        resource,
        owner,
        owner_email: member.email,
    };
    assert_eq!(
        shop.integration(
            "webpay",
            json!({ "commerce_code": COMMERCE, "api_key": API_KEY })
        )
        .await,
        "verified"
    );
    shop
}

impl Shop {
    fn admin_path(&self, rest: &str) -> String {
        format!("/admin/tenants/{}{rest}", self.tenant)
    }

    async fn integration(&self, provider: &str, credentials: Value) -> String {
        let base = self.admin_path(&format!("/integrations/{provider}"));
        let saved = self
            .app
            .call(
                Method::PUT,
                &base,
                Some(&self.owner),
                None,
                Some(json!({ "credentials": credentials })),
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

    /// Conecta Google y devuelve el calendario general ya sincronizado y con canal.
    async fn calendar(&self) -> Uuid {
        let credentials = json!({ "client_id": "cliente", "client_secret": "secreto",
                                  "refresh_token": "refresco-bueno" });
        assert_eq!(
            self.integration("google_calendar", credentials).await,
            "verified"
        );
        let added = self
            .app
            .post(
                &self.admin_path("/integrations/google_calendar/calendars"),
                Some(&self.owner),
                json!({ "calendar_id": "primary" }),
            )
            .await;
        assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
        self.drain().await;
        added.body["id"].as_str().unwrap().parse().unwrap()
    }

    async fn book(&self, days: i32, hour: i8, reminders: bool) -> Booked {
        let tz = TimeZone::get("America/Santiago").unwrap();
        let start = Timestamp::now()
            .to_zoned_datetime(tz.clone())
            .date()
            .checked_add(jiff::Span::new().days(days))
            .unwrap()
            .to_datetime(civil::time(hour, 0, 0, 0))
            .to_zoned_datetime(tz)
            .unwrap()
            .timestamp();
        let mut consents = json!({ "payment_non_refundable": "borrador-2",
                                   "sensitive_data_processing": "borrador-2" });
        if reminders {
            consents["operational_reminders"] = json!("borrador-2");
        }
        let body = json!({
            "service_id": self.service,
            "start_at": start.to_string(),
            "payment_mode": "deposit",
            "consents": consents,
            "customer_notes": NOTE,
            "sensitive_notes": SENSITIVE,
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
        Booked {
            id: reply.body["id"].as_str().unwrap().parse().unwrap(),
            token: reply.body["manage_token"].as_str().unwrap().to_owned(),
            start,
        }
    }

    /// Abre el cobro y devuelve el `token_ws`.
    async fn checkout(&self, booking: &Booked) -> String {
        let reply = self
            .app
            .post(
                &format!("/manage/{}/payment", booking.token),
                None,
                json!({}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        assert_eq!(reply.body["redirect_url"], "https://webpay.test/pagar");
        reply.body["token_ws"].as_str().unwrap().to_owned()
    }

    /// El navegador vuelve de Webpay, sin cookies y desde otro origen.
    async fn returns(&self, tenant: Uuid, method: Method, params: &str) -> Reply {
        let path = format!("/api/v1/webhooks/webpay/{tenant}/return");
        let request = Request::builder().header(header::ORIGIN, "https://webpay.test");
        let request = if method == Method::GET {
            request
                .uri(format!("{path}?{params}"))
                .body(Body::empty())
                .unwrap()
        } else {
            request
                .method(method)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(params.to_owned()))
                .unwrap()
        };
        self.app.send(request).await
    }

    async fn pay(&self, booking: &Booked) -> String {
        let token = self.checkout(booking).await;
        let reply = self
            .returns(self.tenant, Method::POST, &format!("token_ws={token}"))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        assert_eq!(reply.body["result"], "applied");
        token
    }

    /// Despacha hasta que no quede nada vencido del local.
    async fn drain(&self) {
        for _ in 0..20 {
            let pass = self
                .dispatcher
                .run_tenant(TenantId::from_uuid(self.tenant))
                .await
                .unwrap();
            assert_eq!(
                pass.dead,
                0,
                "hay trabajos muertos: {:?}",
                self.errors().await
            );
            if pass.done + pass.retried == 0 {
                assert!(self.errors().await.is_empty(), "{:?}", self.errors().await);
                return;
            }
        }
        panic!("la cola no se vacía");
    }

    async fn errors(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT job_type || ':' || last_error FROM outbox_jobs
              WHERE tenant_id = $1 AND last_error IS NOT NULL AND job_type = ANY($2)",
        )
        .bind(self.tenant)
        .bind(DISPATCHED)
        .fetch_all(&self.app.admin)
        .await
        .unwrap()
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

    fn mails_to(&self, address: &str) -> Vec<Email> {
        self.mailbox
            .sent()
            .into_iter()
            .map(|(_, mail)| mail)
            .filter(|mail| mail.to.as_str() == address)
            .collect()
    }

    fn subjects(&self) -> Vec<String> {
        self.mails_to("ana@example.cl")
            .into_iter()
            .map(|m| m.subject)
            .collect()
    }

    async fn busy_events(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT external_event_id FROM external_busy_blocks WHERE tenant_id = $1
              ORDER BY external_event_id",
        )
        .bind(self.tenant)
        .fetch_all(&self.app.admin)
        .await
        .unwrap()
    }

    /// Aviso de Google sobre el canal abierto.
    async fn notify(&self, token: Option<&str>) -> StatusCode {
        let (channel, secret) = {
            let google = self.google.lock().unwrap();
            let watch = google.watches.last().unwrap();
            (
                watch["id"].as_str().unwrap().to_owned(),
                watch["token"].as_str().unwrap().to_owned(),
            )
        };
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/webhooks/google-calendar/{}", self.tenant))
            .header("x-goog-channel-id", channel)
            .header("x-goog-channel-token", token.unwrap_or(&secret))
            .header("x-goog-resource-state", "exists")
            .body(Body::empty())
            .unwrap();
        self.app.send(request).await.status
    }
}

fn external(id: &str, start: Timestamp, extra: Value) -> Value {
    let end = start + SignedDuration::from_hours(1);
    let mut event = json!({ "id": id, "status": "confirmed",
                            "start": { "dateTime": start.to_string() },
                            "end": { "dateTime": end.to_string() } });
    for (key, value) in extra.as_object().unwrap() {
        event[key] = value.clone();
    }
    event
}

// ── Cola ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn concurrent_dispatchers_take_each_job_once_and_skip_locked_rows() {
    let shop = shop().await;
    let tenant = TenantId::from_uuid(shop.tenant);
    let insert = "INSERT INTO outbox_jobs (id, tenant_id, job_type, dedupe_key, payload, status,
                      run_at)
                  SELECT gen_random_uuid(), $1, 'reschedule.requested',
                         gen_random_uuid()::text, jsonb_build_object('id', gen_random_uuid()),
                         'pending', now() FROM generate_series(1, 40)";
    shop.app.execute(insert, shop.tenant).await;

    // Otro proceso retiene 5 filas: no se esperan, se saltan.
    let mut holder = shop.app.admin.begin().await.unwrap();
    let held: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM outbox_jobs WHERE tenant_id = $1 AND job_type = 'reschedule.requested'
          ORDER BY run_at, id LIMIT 5 FOR UPDATE",
    )
    .bind(shop.tenant)
    .fetch_all(&mut *holder)
    .await
    .unwrap();

    let store = Arc::new(PgOutboxStore::new(shop.app.runtime.clone()));
    let claims = (0..4).map(|n| {
        let store = store.clone();
        tokio::spawn(async move {
            store
                .claim(tenant, &["reschedule.requested"], &format!("w{n}"), 40)
                .await
                .unwrap()
        })
    });
    let mut taken = Vec::new();
    for claim in claims {
        let jobs = tokio::time::timeout(Duration::from_secs(10), claim)
            .await
            .expect("SKIP LOCKED no debe bloquear")
            .unwrap();
        taken.extend(jobs.into_iter().map(|j| j.id));
    }
    holder.rollback().await.unwrap();
    let total = taken.len();
    taken.sort();
    taken.dedup();
    assert_eq!((total, taken.len()), (35, 35));
    assert!(held.iter().all(|id| !taken.contains(id)));

    // Los tomados por un proceso caído se recuperan; sin intentos restantes, mueren.
    shop.app
        .execute(
            "UPDATE outbox_jobs SET locked_at = now() - interval '6 minutes'
              WHERE tenant_id = $1 AND status = 'processing'",
            shop.tenant,
        )
        .await;
    shop.app
        .execute(
            "UPDATE outbox_jobs SET attempts = max_attempts WHERE id = (
                 SELECT id FROM outbox_jobs WHERE tenant_id = $1 AND status = 'processing'
                  LIMIT 1)",
            shop.tenant,
        )
        .await;
    for _ in 0..10 {
        shop.dispatcher.run_tenant(tenant).await.unwrap();
    }
    let count = |status: &'static str| {
        let sql = format!(
            "SELECT count(*) FROM outbox_jobs WHERE tenant_id = $1
                AND job_type = 'reschedule.requested' AND status = '{status}'"
        );
        let shop = &shop;
        async move { shop.app.scalar(&sql, shop.tenant).await }
    };
    assert_eq!((count("done").await, count("dead_letter").await), (39, 1));
}

#[tokio::test]
async fn failures_back_off_and_end_in_dead_letter_without_duplicating_mail() {
    let shop = shop().await;
    let tenant = TenantId::from_uuid(shop.tenant);
    shop.book(10, 10, false).await;
    // Primera pasada: el hecho se reparte; todavía no sale correo.
    shop.dispatcher.run_tenant(tenant).await.unwrap();
    let job = "SELECT count(*) FROM outbox_jobs WHERE tenant_id = $1 AND job_type = 'notify.email'
                 AND payload ->> 'template' = 'magic_link'";
    assert_eq!(shop.app.scalar(job, shop.tenant).await, 1);

    // Repetir el hecho no encola otro correo (`dedupe_key`).
    shop.app
        .execute(
            "UPDATE outbox_jobs SET status = 'pending' WHERE tenant_id = $1
                AND job_type = 'booking.created'",
            shop.tenant,
        )
        .await;
    shop.mailbox.fail_next(MailError {
        code: "resend_status_503".to_owned(),
        permanent: false,
    });
    for _ in 0..3 {
        shop.dispatcher.run_tenant(tenant).await.unwrap();
    }
    assert_eq!(shop.app.scalar(job, shop.tenant).await, 1);
    let waiting = "SELECT count(*) FROM outbox_jobs WHERE tenant_id = $1
                     AND job_type = 'notify.email' AND status = 'pending' AND attempts = 1
                     AND run_at > now() + interval '20 seconds'
                     AND last_error = 'resend_status_503'";
    assert_eq!(shop.app.scalar(waiting, shop.tenant).await, 1);
    assert!(shop.mailbox.sent().is_empty());

    // Último intento: a `dead_letter`.
    shop.app
        .execute(
            "UPDATE outbox_jobs SET run_at = now(), attempts = max_attempts - 1
              WHERE tenant_id = $1 AND job_type = 'notify.email'",
            shop.tenant,
        )
        .await;
    shop.mailbox.fail_next(MailError {
        code: "resend_status_503".to_owned(),
        permanent: false,
    });
    let pass = shop.dispatcher.run_tenant(tenant).await.unwrap();
    assert_eq!((pass.dead, pass.retried), (1, 0));

    // Un rechazo definitivo no se reintenta.
    shop.book(11, 10, false).await;
    shop.dispatcher.run_tenant(tenant).await.unwrap();
    shop.mailbox.fail_next(MailError {
        code: "resend_status_422".to_owned(),
        permanent: true,
    });
    let pass = shop.dispatcher.run_tenant(tenant).await.unwrap();
    assert_eq!((pass.dead, pass.retried), (1, 0));
    let leaked = "SELECT count(*) FROM outbox_jobs WHERE tenant_id = $1
                    AND (payload::text || coalesce(last_error, '') || dedupe_key)
                        ~* '(@|Ana|alergia|nota-privada)'";
    assert_eq!(shop.app.scalar(leaked, shop.tenant).await, 0);
}

// ── Correo ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn emails_carry_the_ics_and_never_the_private_notes() {
    let shop = shop().await;
    let consented = shop.book(10, 10, true).await;
    let silent = shop.book(11, 10, false).await;
    // El enlace mágico sale mientras la reserva espera el pago.
    shop.drain().await;
    assert_eq!(shop.subjects().len(), 2, "{:?}", shop.subjects());
    shop.pay(&consented).await;
    shop.pay(&silent).await;
    shop.drain().await;

    let mails = shop.mails_to("ana@example.cl");
    assert_eq!(mails.len(), 4, "{:?}", shop.subjects());
    let link = format!("{APP_URL}/manage/{}", consented.token);
    let confirmation = mails
        .iter()
        .find(|m| m.subject.starts_with("Hora confirmada") && m.text.contains(&link))
        .unwrap();
    let ics = String::from_utf8(confirmation.attachments[0].content.clone()).unwrap();
    assert_eq!(confirmation.attachments[0].filename, "reserva.ics");
    assert!(ics.starts_with("BEGIN:VCALENDAR\r\n"));
    assert!(ics.contains(&format!("UID:{}@reservas", consented.id)));
    assert!(ics.contains(&format!(
        "DTSTART:{}",
        consented
            .start
            .to_zoned_datetime(TimeZone::UTC)
            .strftime("%Y%m%dT%H%M%SZ")
    )));
    assert!(!ics.contains(&consented.token));
    for mail in &mails {
        let attached: String = mail
            .attachments
            .iter()
            .map(|a| String::from_utf8_lossy(&a.content).into_owned())
            .collect();
        let all = format!("{}{}{attached}", mail.subject, mail.text.as_str());
        for secret in [SENSITIVE, NOTE, "Ana Secreta", "X-Amz", "/storage/"] {
            assert!(!all.contains(secret), "{secret} en {all}");
        }
    }

    // Recordatorio 24 h antes, solo con la casilla marcada.
    let reminders = "SELECT count(*) FROM outbox_jobs WHERE tenant_id = $1
                       AND dedupe_key LIKE 'reminder:%' AND status = 'pending'";
    assert_eq!(shop.app.scalar(reminders, shop.tenant).await, 2);
    let early: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM outbox_jobs WHERE dedupe_key = $1 AND run_at = $2::timestamptz",
    )
    .bind(format!(
        "reminder:{}:{}",
        consented.id,
        consented.start.as_second()
    ))
    .bind((consented.start - SignedDuration::from_hours(24)).to_string())
    .fetch_one(&shop.app.admin)
    .await
    .unwrap();
    assert_eq!(early, 1);
    shop.app
        .execute(
            "UPDATE outbox_jobs SET run_at = now() WHERE tenant_id = $1
                AND dedupe_key LIKE 'reminder:%'",
            shop.tenant,
        )
        .await;
    shop.drain().await;
    let sent = shop.mails_to("ana@example.cl");
    assert_eq!(sent.len(), 5);
    assert!(sent[4].subject.starts_with("Recordatorio") && sent[4].text.contains(&link));

    // El local anula: correo con el enlace para elegir.
    let cancelled = shop
        .app
        .post(
            &shop.admin_path(&format!("/bookings/{}/cancel-by-tenant", consented.id)),
            Some(&shop.owner),
            json!({}),
        )
        .await;
    assert!(cancelled.status.is_success(), "{}", cancelled.body);
    shop.drain().await;
    let last = shop.mails_to("ana@example.cl").pop().unwrap();
    assert!(last.subject.contains("anuló"), "{}", last.subject);
    assert!(last.text.contains(&link) && last.attachments.is_empty());
}

// ── Webpay ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn webpay_only_commit_confirms_and_abort_or_spoofing_do_nothing() {
    let shop = shop().await;
    let booking = shop.book(10, 10, false).await;
    let token = shop.checkout(&booking).await;
    let created = shop.bank.lock().unwrap().created.last().unwrap().clone();
    assert_eq!(created["amount"], 6000);
    assert!(created["buy_order"].as_str().unwrap().len() <= 26);
    assert_eq!(
        created["return_url"],
        format!("{API_URL}/api/v1/webhooks/webpay/{}/return", shop.tenant)
    );
    assert!(!created.to_string().contains("Ana"));

    // Abandono, con o sin `token_ws`: ni se confirma ni se consulta.
    let abort = format!("TBK_TOKEN={token}&TBK_ORDEN_COMPRA=x&TBK_ID_SESION=y");
    for (method, params) in [
        (Method::GET, abort.clone()),
        (Method::POST, abort.clone()),
        (Method::POST, format!("token_ws={token}&{abort}")),
        (Method::GET, "TBK_ORDEN_COMPRA=x&TBK_ID_SESION=y".to_owned()),
        // Parámetros inventados sin token.
        (Method::GET, "status=AUTHORIZED&response_code=0".to_owned()),
    ] {
        let reply = shop.returns(shop.tenant, method, &params).await;
        assert_eq!(reply.body["result"], "aborted", "{params}");
    }
    // Un token que Webpay no conoce, o el propio en otro local.
    let unknown = shop
        .returns(shop.tenant, Method::GET, "token_ws=abcdef123456")
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    let foreign = shop.app.tenant().await;
    let crossed = shop
        .returns(foreign, Method::GET, &format!("token_ws={token}"))
        .await;
    assert_eq!(crossed.status, StatusCode::UNAUTHORIZED);
    assert_eq!(shop.bank.lock().unwrap().commits, 0);
    assert_eq!(shop.state(booking.id).await, "pending_payment/initiated");

    // El banco rechaza aunque la URL diga otra cosa.
    shop.bank
        .lock()
        .unwrap()
        .outcomes
        .insert(token.clone(), ("FAILED", -1));
    let rejected = shop
        .returns(
            shop.tenant,
            Method::GET,
            &format!("token_ws={token}&status=AUTHORIZED&response_code=0"),
        )
        .await;
    assert_eq!(rejected.body["result"], "applied", "{}", rejected.body);
    assert_eq!(shop.state(booking.id).await, "pending_payment/failed");

    // Reintento: transacción nueva sobre el mismo pago.
    let second = shop.pay(&booking).await;
    assert_ne!(second, token);
    assert_eq!(shop.state(booking.id).await, "confirmed/paid");
    // Volver a cargar el retorno no confirma dos veces.
    let again = shop
        .returns(shop.tenant, Method::GET, &format!("token_ws={second}"))
        .await;
    assert_eq!(again.body["result"], "duplicate", "{}", again.body);
    assert_eq!(shop.bank.lock().unwrap().commits, 2);
}

#[tokio::test]
async fn webpay_verifies_credentials_and_refunds_once() {
    let shop = shop().await;
    assert_eq!(
        shop.integration(
            "webpay",
            json!({ "commerce_code": COMMERCE, "api_key": "mala" })
        )
        .await,
        "error"
    );
    assert_eq!(
        shop.integration(
            "webpay",
            json!({ "commerce_code": COMMERCE, "api_key": API_KEY })
        )
        .await,
        "verified"
    );
    let booking = shop.book(10, 10, false).await;
    let token = shop.pay(&booking).await;
    let provider =
        TransbankWebpayPlus::local_mock(shop.webpay_address, API_URL.to_owned()).unwrap();
    let account = GatewayAccount {
        credentials: [("commerce_code", COMMERCE), ("api_key", API_KEY)]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), Zeroizing::new(v.to_owned())))
            .collect(),
        webhook_secret: None,
    };
    for _ in 0..2 {
        provider
            .refund(&account, &token, Clp::new(6000).unwrap(), "k")
            .await
            .unwrap();
    }
    assert_eq!(shop.bank.lock().unwrap().refunds, 1);
}

// ── Google Calendar ─────────────────────────────────────────────────────────

#[tokio::test]
async fn own_events_are_never_imported_back() {
    let shop = shop().await;
    let state = shop.calendar().await;
    let booking = shop.book(10, 10, false).await;
    shop.pay(&booking).await;
    shop.drain().await;

    let event_id = booking.id.simple().to_string();
    let published = shop.google.lock().unwrap().events[&event_id].clone();
    assert_eq!(
        published["extendedProperties"]["private"]["booking_id"],
        booking.id.to_string()
    );
    assert_eq!(published["summary"], "Reserva · Tatuaje");
    assert!(!published.to_string().contains("Ana"));
    let stored: String =
        sqlx::query_scalar("SELECT external_calendar_event_id FROM bookings WHERE id = $1")
            .bind(booking.id)
            .fetch_one(&shop.app.admin)
            .await
            .unwrap();
    assert_eq!(stored, event_id);

    let later = booking.start + SignedDuration::from_hours(3);
    shop.google.lock().unwrap().listing = vec![
        // El nuestro, reconocido por su `booking_id`…
        external(
            "copiado",
            booking.start,
            json!({ "extendedProperties": { "private": { "booking_id": booking.id } } }),
        ),
        // …y por el identificador guardado, aunque venga sin propiedades.
        external(&event_id, booking.start, json!({})),
        external("ajeno", later, json!({})),
        external("libre", later, json!({ "transparency": "transparent" })),
    ];
    assert_eq!(shop.notify(Some("falso")).await, StatusCode::UNAUTHORIZED);
    assert_eq!(shop.notify(None).await, StatusCode::OK);
    shop.drain().await;
    assert_eq!(shop.busy_events().await, ["ajeno"]);
    // Sincronización incremental con el `sync_token` anterior.
    let last = shop.google.lock().unwrap().queries.last().cloned().unwrap();
    assert_eq!(last["syncToken"], "s1");
    assert!(!last.contains_key("timeMin"));
    let conflicts = "SELECT count(*) FROM audit_events WHERE tenant_id = $1
                       AND action = 'calendar.conflict'";
    assert_eq!(shop.app.scalar(conflicts, shop.tenant).await, 0);

    // Borrado en Google: el bloque desaparece.
    shop.google.lock().unwrap().listing = vec![json!({ "id": "ajeno", "status": "cancelled" })];
    shop.notify(None).await;
    shop.drain().await;
    assert!(shop.busy_events().await.is_empty());

    // Anulada por el local: se borra el evento.
    let cancelled = shop
        .app
        .post(
            &shop.admin_path(&format!("/bookings/{}/cancel-by-tenant", booking.id)),
            Some(&shop.owner),
            json!({}),
        )
        .await;
    assert!(cancelled.status.is_success(), "{}", cancelled.body);
    shop.drain().await;
    assert_eq!(shop.google.lock().unwrap().deleted, [event_id]);

    // Un solo `access_token` para todo, y el canal se renueva antes de vencer.
    assert_eq!(shop.google.lock().unwrap().refreshes, 1);
    shop.app
        .execute(
            "UPDATE calendar_sync_states SET watch_expires_at = now() + interval '1 hour'
              WHERE id = $1",
            state,
        )
        .await;
    shop.app.state.sync.schedule().await.unwrap();
    shop.drain().await;
    let google = shop.google.lock().unwrap();
    assert_eq!((google.watches.len(), google.stopped.len()), (2, 1));
    assert_eq!(google.stopped[0]["id"], google.watches[0]["id"]);
}

#[tokio::test]
async fn an_external_clash_alerts_and_keeps_the_appointment() {
    let shop = shop().await;
    shop.calendar().await;
    let booking = shop.book(10, 10, false).await;
    shop.pay(&booking).await;
    shop.drain().await;

    shop.google.lock().unwrap().listing = vec![external("reunion", booking.start, json!({}))];
    for _ in 0..2 {
        shop.notify(None).await;
        shop.drain().await;
    }
    assert_eq!(shop.busy_events().await, ["reunion"]);
    assert_eq!(shop.state(booking.id).await, "confirmed/paid");
    let holding = "SELECT count(*) FROM booking_allocations WHERE booking_id = $1 AND holds_slot";
    assert_eq!(shop.app.scalar(holding, booking.id).await, 1);
    let audited = "SELECT count(*) FROM audit_events WHERE resource_id = $1
                     AND action = 'calendar.conflict'";
    assert_eq!(shop.app.scalar(audited, booking.id).await, 1);
    let alerts: Vec<Email> = shop
        .mails_to(&shop.owner_email)
        .into_iter()
        .filter(|m| m.subject.starts_with("Choque de calendario"))
        .collect();
    assert_eq!(alerts.len(), 1);
    assert!(!alerts[0].text.contains("/manage/"));
}

#[tokio::test]
async fn gone_resets_the_sync_token_and_rebuilds_the_blocks() {
    let shop = shop().await;
    let start = Timestamp::now() + SignedDuration::from_hours(72);
    shop.google.lock().unwrap().listing = vec![external("viejo", start, json!({}))];
    let state = shop.calendar().await;
    assert_eq!(shop.busy_events().await, ["viejo"]);
    let resource_blocks = "SELECT count(*) FROM external_busy_blocks WHERE tenant_id = $1
                             AND resource_id IS NOT NULL";
    assert_eq!(shop.app.scalar(resource_blocks, shop.tenant).await, 0);
    assert_ne!(shop.resource, Uuid::nil());

    {
        let mut google = shop.google.lock().unwrap();
        google.gone = true;
        google.listing = vec![external("nuevo", start, json!({}))];
        google.queries.clear();
    }
    shop.notify(None).await;
    shop.drain().await;
    assert_eq!(shop.busy_events().await, ["nuevo"]);
    let queries = shop.google.lock().unwrap().queries.clone();
    assert!(queries[0].contains_key("syncToken"));
    assert!(queries[1].contains_key("timeMin") && !queries[1].contains_key("syncToken"));
    let token: String =
        sqlx::query_scalar("SELECT sync_token FROM calendar_sync_states WHERE id = $1")
            .bind(state)
            .fetch_one(&shop.app.admin)
            .await
            .unwrap();
    assert_eq!(token, format!("s{}", shop.google.lock().unwrap().syncs));
}

// ── Cobros que no llegan por el camino feliz ────────────────────────────────

impl Shop {
    /// El banco cobró, pero el proceso cayó antes de registrarlo.
    async fn captured_but_lost(&self, token: &str) {
        {
            let mut bank = self.bank.lock().unwrap();
            let (found, committed) = bank.transactions.get_mut(token).unwrap();
            *committed = true;
            found["status"] = json!("AUTHORIZED");
            found["response_code"] = json!(0);
        }
        let done = sqlx::query(
            "UPDATE payment_attempts SET status = 'committing' WHERE provider_token = $1",
        )
        .bind(token)
        .execute(&self.app.admin)
        .await
        .unwrap();
        assert_eq!(done.rows_affected(), 1);
    }

    async fn attempt(&self, token: &str) -> String {
        sqlx::query_scalar("SELECT status FROM payment_attempts WHERE provider_token = $1")
            .bind(token)
            .fetch_one(&self.app.admin)
            .await
            .unwrap()
    }

    async fn reconcile_now(&self) {
        self.app
            .execute(
                "UPDATE outbox_jobs SET run_at = now()
                  WHERE tenant_id = $1 AND job_type = 'payment.reconcile' AND status = 'pending'",
                self.tenant,
            )
            .await;
        self.drain().await;
    }
}

#[tokio::test]
async fn a_second_tab_never_charges_a_paid_booking() {
    let shop = shop().await;
    let booking = shop.book(10, 10, false).await;
    let first = shop.checkout(&booking).await;
    let second = shop.checkout(&booking).await;
    for (token, result) in [(&first, "applied"), (&second, "ignored")] {
        let reply = shop
            .returns(shop.tenant, Method::POST, &format!("token_ws={token}"))
            .await;
        assert_eq!(reply.body["result"], result, "{}", reply.body);
    }
    assert_eq!(shop.bank.lock().unwrap().commits, 1);
    assert_eq!(shop.attempt(&second).await, "superseded");
    assert_eq!(shop.state(booking.id).await, "confirmed/paid");
}

#[tokio::test]
async fn a_charge_lost_by_a_crash_is_recovered_without_asking_the_customer() {
    let shop = shop().await;
    let booking = shop.book(10, 10, false).await;
    let token = shop.checkout(&booking).await;
    // Abierto y sin pagar: conciliar no cobra ni cierra nada.
    shop.reconcile_now().await;
    assert_eq!(shop.state(booking.id).await, "pending_payment/initiated");
    assert_eq!(shop.attempt(&token).await, "open");

    shop.captured_but_lost(&token).await;
    shop.reconcile_now().await;
    assert_eq!(shop.state(booking.id).await, "confirmed/paid");
    assert_eq!(shop.attempt(&token).await, "settled");
    assert_eq!(shop.bank.lock().unwrap().commits, 0);
}

#[tokio::test]
async fn a_duplicate_charge_is_returned_once_and_keeps_the_booking() {
    let shop = shop().await;
    let booking = shop.book(10, 10, false).await;
    let extra = shop.checkout(&booking).await;
    shop.pay(&booking).await;
    shop.captured_but_lost(&extra).await;
    shop.reconcile_now().await;
    shop.reconcile_now().await;
    assert_eq!(shop.attempt(&extra).await, "refunded");
    assert_eq!(shop.bank.lock().unwrap().refunds, 1);
    // El pago bueno no se toca, y no nace un reembolso del local.
    assert_eq!(shop.state(booking.id).await, "confirmed/paid");
    let refunds = "SELECT count(*) FROM refund_records WHERE booking_id = $1";
    assert_eq!(shop.app.scalar(refunds, booking.id).await, 0);
}

#[tokio::test]
async fn a_booking_whose_time_passed_cannot_be_paid_nor_confirmed() {
    let shop = shop().await;
    let booking = shop.book(10, 10, false).await;
    let token = shop.checkout(&booking).await;
    shop.app
        .execute(
            "UPDATE bookings SET requested_start_at = now() - interval '1 hour',
                    requested_end_at = now() WHERE id = $1",
            booking.id,
        )
        .await;
    let reply = shop
        .app
        .post(
            &format!("/manage/{}/payment", booking.token),
            None,
            json!({}),
        )
        .await;
    assert!(reply.status.is_client_error(), "{}", reply.body);
    // El dinero que igual llega no revive una hora pasada: queda por devolver.
    shop.returns(shop.tenant, Method::POST, &format!("token_ws={token}"))
        .await;
    assert_eq!(shop.state(booking.id).await, "expired_refund_required/paid");
    let owed = "SELECT count(*) FROM refund_records WHERE booking_id = $1 AND status = 'required'";
    assert_eq!(shop.app.scalar(owed, booking.id).await, 1);
}

// ── Correos de cuenta ───────────────────────────────────────────────────────

/// La cola de `account.email` es de toda la plataforma: dos pruebas entregando a la vez se
/// quitan los trabajos y el correo termina en el buzón simulado de la otra.
static ACCOUNT_MAIL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl Shop {
    /// El secreto del último enlace enviado a esa dirección.
    async fn link(&self, address: &str, path: &str) -> String {
        for _ in 0..20 {
            self.app.state.deliver_account_mail().await.unwrap();
            let found = self
                .mails_to(address)
                .iter()
                .rev()
                .find_map(|m| Some(m.text.split_once(&format!("{path}#"))?.1.to_owned()));
            if let Some(text) = found {
                return text.split_whitespace().next().unwrap().to_owned();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no llegó {path}");
    }
}

#[tokio::test]
async fn email_links_verify_and_reset_once_and_close_every_session() {
    let _mail = ACCOUNT_MAIL.lock().await;
    let shop = shop().await;
    let app = &shop.app;
    let email = app.register().await;
    let token = shop.link(&email, "/verify-email").await;
    // En la base solo está el hash.
    let plain: i64 =
        sqlx::query_scalar("SELECT count(*) FROM outbox_jobs WHERE payload::text LIKE $1")
            .bind(format!("%{token}%"))
            .fetch_one(&app.admin)
            .await
            .unwrap();
    assert_eq!(plain, 0);
    let verify = json!({ "token": token });
    let done = app.post("/auth/email/verify", None, verify.clone()).await;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
    let again = app.post("/auth/email/verify", None, verify).await;
    assert!(again.status.is_client_error());

    let session = app.login(&email, "customer", None).await;
    let access = app.get("/me/bookings", &session.token()).await;
    assert_eq!(access.status, StatusCode::OK, "{}", access.body);
    // Misma respuesta exista o no la cuenta.
    for address in [email.as_str(), "nadie@example.cl"] {
        let reply = app
            .post("/auth/password/forgot", None, json!({ "email": address }))
            .await;
        assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    }
    let token = shop.link(&email, "/reset-password").await;
    let reset = json!({ "token": token, "password": "otra-frase-bien-larga" });
    let done = app.post("/auth/password/reset", None, reset.clone()).await;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
    assert!(
        app.post("/auth/password/reset", None, reset)
            .await
            .status
            .is_client_error()
    );
    // Sin esperar a que venza la caché de versiones.
    let access = app.get("/me/bookings", &session.token()).await;
    assert_eq!(access.status, StatusCode::UNAUTHORIZED, "{}", access.body);
    let old = app.refresh(session.cookie.as_deref().unwrap()).await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        app.login(&email, "customer", None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let login = json!({ "email": email, "password": "otra-frase-bien-larga",
                        "audience": "customer" });
    let reply = app.post("/auth/login", None, login).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}

#[tokio::test]
async fn registering_a_taken_email_warns_its_owner_only() {
    let _mail = ACCOUNT_MAIL.lock().await;
    let shop = shop().await;
    let email = shop.app.register().await;
    let reply = shop
        .app
        .post(
            "/auth/register",
            None,
            json!({ "email": email, "password": PASSWORD, "full_name": "Otra" }),
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED);
    for _ in 0..20 {
        shop.app.state.deliver_account_mail().await.unwrap();
        if shop
            .mails_to(&email)
            .iter()
            .any(|m| m.subject == "Ya tienes una cuenta")
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no se avisó");
}

#[tokio::test]
async fn repeated_wrong_passwords_must_wait_even_across_restarts() {
    let shop = shop().await;
    let (email, _) = shop.app.account().await;
    let wrong = json!({ "email": email, "password": "equivocada-del-todo",
                        "audience": "customer" });
    let mut last = StatusCode::OK;
    for _ in 0..8 {
        last = shop
            .app
            .post("/auth/login", None, wrong.clone())
            .await
            .status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let blocked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM login_throttles WHERE blocked_until > now()")
            .fetch_one(&shop.app.admin)
            .await
            .unwrap();
    assert!(blocked >= 1);
}
