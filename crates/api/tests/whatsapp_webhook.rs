#![allow(clippy::unwrap_used, clippy::expect_used)]
//! SPEC §10 y §11 #11: webhook de WhatsApp contra PostgreSQL real, con la bandeja de
//! desarrollo en lugar de Meta. Ejecutar con `scripts/with_test_db.sh cargo test --workspace`.

mod common;

use std::{sync::Arc, time::Duration};

use api::{AppState, Integrations, WhatsAppChannel, Zones, router};
use application::{
    booking::LegalDocuments,
    ports::ProviderOutcome,
    whatsapp_bot_service::{BotSettings, Choice, Outbound},
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use common::*;
use domain::{PaymentId, rbac::Role};
use infrastructure::{
    calendar::Calendar,
    email::{Transport, dev::DevMailbox},
    payments::mock::MockPaymentProvider,
    store::PgAuthStore,
    whatsapp::{Messenger, dev::DevWhatsApp, meta::WebhookKeys},
};
use jiff::{SignedDuration, Timestamp, civil, tz::TimeZone};
use serde_json::{Value, json};
use uuid::Uuid;

const APP_URL: &str = "http://localhost:5173";
const NUMBER_ID: &str = "100200300";
const VERIFY_TOKEN: &str = "token-de-alta";

fn keys() -> WebhookKeys {
    WebhookKeys::new(
        zeroize::Zeroizing::new(b"secreto-de-la-app-de-meta".to_vec()),
        zeroize::Zeroizing::new(VERIFY_TOKEN.to_owned()),
    )
}

/// Un móvil chileno distinto en cada uso: las sesiones y los topes son por número.
fn phone() -> String {
    let n = u32::from_le_bytes(Uuid::new_v4().as_bytes()[..4].try_into().unwrap());
    format!("569{:08}", n % 100_000_000)
}

struct Fixture {
    app: App,
    provider: Arc<MockPaymentProvider>,
    wa: Arc<DevWhatsApp>,
    tenant: Uuid,
    slug: String,
    service: Uuid,
    tattoo: Uuid,
    resource: Uuid,
}

/// Local publicado con un profesional, un corte y un tatuaje (+18).
async fn fixture() -> Fixture {
    let runtime = pool("DATABASE_URL", 12).await;
    let provider = mock_provider();
    let wa = Arc::new(DevWhatsApp::default());
    let state = Arc::new(
        AppState::new(
            runtime.clone(),
            PgAuthStore::with_version_ttl(runtime.clone(), Duration::from_secs(30)),
            toolkit(),
            SignedDuration::from_hours(24),
            LegalDocuments::default(),
            vec![ORIGIN.to_owned()],
            Arc::clone(&provider),
            common::storage(),
        )
        .with_integrations(Integrations {
            email: Transport::Dev(Arc::new(DevMailbox::default())),
            app_url: APP_URL.to_owned(),
            calendar: Calendar::Disabled,
            payment_return_url: None,
            whatsapp: Some(WhatsAppChannel {
                webhook: keys(),
                messenger: Messenger::Dev(Arc::clone(&wa)),
                settings: BotSettings {
                    phone_number_id: NUMBER_ID.to_owned(),
                    app_url: APP_URL.to_owned(),
                    template_language: "es".to_owned(),
                },
                public_number: Some("56900000000".to_owned()),
            }),
        })
        .with_http(api::http::HttpSettings::unlimited()),
    );
    let app = App {
        router: router(state.clone(), Zones::default()),
        state,
        admin: pool("TEST_ADMIN_DATABASE_URL", 4).await,
        runtime,
    };
    let tenant = app.tenant().await;
    app.execute(
        "UPDATE tenants SET is_published = true, onboarding_status = 'published',
             name = 'Estudio Sur' WHERE id = $1",
        tenant,
    )
    .await;
    let staff = app.member(tenant, Role::Staff, true).await;
    let resource = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO resources (id, tenant_id, resource_type, public_name, allocation_mode,
             assigned_member_id) VALUES ($1, $2, 'professional', 'Pro', 'exclusive', $3)",
    )
    .bind(resource)
    .bind(tenant)
    .bind(staff.id)
    .execute(&app.admin)
    .await
    .unwrap();
    for day in 0..7_i16 {
        sqlx::query(
            "INSERT INTO availability_rules (id, tenant_id, rule_type, day_of_week, local_start,
                 local_end) VALUES (gen_random_uuid(), $1, 'open_window', $2, '09:00', '18:00')",
        )
        .bind(tenant)
        .bind(day)
        .execute(&app.admin)
        .await
        .unwrap();
    }
    let mut services = Vec::new();
    for (name, age) in [("Corte", false), ("Tatuaje", true)] {
        let service = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO services (id, tenant_id, name, duration_mode, min_duration_min,
                 max_duration_min, step_min, price_clp, deposit_type, deposit_value,
                 requires_age_consent, may_collect_sensitive_data)
             VALUES ($1, $2, $3, 'fixed', 60, 60, 60, 20000, 'percentage', 30, $4, $4)",
        )
        .bind(service)
        .bind(tenant)
        .bind(name)
        .bind(age)
        .execute(&app.admin)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO service_resource_requirements (id, tenant_id, service_id,
                 resource_type) VALUES (gen_random_uuid(), $1, $2, 'professional')",
        )
        .bind(tenant)
        .bind(service)
        .execute(&app.admin)
        .await
        .unwrap();
        services.push(service);
    }
    Fixture {
        provider,
        wa,
        tenant,
        slug: format!("t-{}", tenant.simple()),
        service: services[0],
        tattoo: services[1],
        resource,
        app,
    }
}

// ── Avisos como los manda Meta ──────────────────────────────────────────────

fn notification(from: &str, wamid: &str, message: Value) -> Vec<u8> {
    let mut message = message;
    message["id"] = json!(wamid);
    message["from"] = json!(from);
    json!({ "object": "whatsapp_business_account", "entry": [{ "changes": [{ "value": {
        "metadata": { "phone_number_id": NUMBER_ID },
        "contacts": [{ "wa_id": from, "profile": { "name": "Carla Reservada" } }],
        "messages": [message],
    }}]}]})
    .to_string()
    .into_bytes()
}

fn typed(body: &str) -> Value {
    json!({ "type": "text", "text": { "body": body } })
}

fn tapped(id: &str) -> Value {
    json!({ "type": "interactive",
            "interactive": { "type": "list_reply", "list_reply": { "id": id, "title": "x" } } })
}

fn choices(replies: &[Outbound]) -> Vec<Choice> {
    replies
        .iter()
        .flat_map(|r| match r {
            Outbound::Buttons { buttons, .. } => buttons.clone(),
            Outbound::List { rows, .. } => rows.clone(),
            Outbound::Text(_) | Outbound::Template { .. } => Vec::new(),
        })
        .collect()
}

fn pick(replies: &[Outbound], prefix: &str) -> String {
    choices(replies)
        .into_iter()
        .find(|c| c.id.starts_with(prefix))
        .unwrap_or_else(|| panic!("sin opción {prefix}: {replies:?}"))
        .id
}

fn said(replies: &[Outbound]) -> String {
    replies
        .iter()
        .map(|r| format!("{r:?}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Día local de Santiago dentro de tres días.
fn day() -> civil::Date {
    Timestamp::now()
        .to_zoned_datetime(TimeZone::get("America/Santiago").unwrap())
        .date()
        .checked_add(jiff::Span::new().days(3))
        .unwrap()
}

impl Fixture {
    async fn post(&self, body: Vec<u8>, signature: Option<String>) -> StatusCode {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/webhooks/whatsapp");
        if let Some(signature) = signature {
            request = request.header("x-hub-signature-256", signature);
        }
        self.app
            .send(request.body(Body::from(body)).unwrap())
            .await
            .status
    }

    async fn deliver(&self, from: &str, wamid: &str, message: Value) -> Vec<Outbound> {
        let body = notification(from, wamid, message);
        let signature = keys().sign(&body);
        assert_eq!(self.post(body, signature).await, StatusCode::OK);
        self.wa
            .take()
            .into_iter()
            .map(|(to, message)| {
                assert_eq!(to, from);
                message
            })
            .collect()
    }

    async fn say(&self, from: &str, body: &str) -> Vec<Outbound> {
        self.deliver(from, &wamid(), typed(body)).await
    }

    async fn tap(&self, from: &str, id: &str) -> Vec<Outbound> {
        self.deliver(from, &wamid(), tapped(id)).await
    }

    /// Las horas libres de `day()` para ese servicio.
    async fn times(&self, from: &str, service: Uuid) -> Vec<Outbound> {
        let services = self.say(from, &format!("RESERVAR-{}", self.slug)).await;
        assert!(said(&services).contains("Estudio Sur"), "{services:?}");
        let days = self.tap(from, &format!("svc:{service}")).await;
        let wanted = format!("day:{}:0", day());
        assert!(choices(&days).iter().any(|c| c.id == wanted), "{days:?}");
        self.tap(from, &wanted).await
    }

    /// Hasta el primer consentimiento; devuelve el botón de hora usado y la respuesta.
    async fn to_consent(&self, from: &str, service: Uuid) -> (String, Vec<Outbound>) {
        let times = self.times(from, service).await;
        let slot = pick(&times, "slot:");
        let consent = self.tap(from, &slot).await;
        (slot, consent)
    }

    /// Reserva completa del corte, sin recordatorio salvo que se pida.
    async fn book(&self, from: &str, remind: bool) -> (Uuid, Vec<Outbound>) {
        let (_, consent) = self.to_consent(from, self.service).await;
        let reminder = self.tap(from, &pick(&consent, "ok:")).await;
        let answer = if remind { ":y" } else { ":n" };
        let rem = choices(&reminder)
            .into_iter()
            .find(|c| c.id.starts_with("rem:") && c.id.ends_with(answer))
            .unwrap()
            .id;
        let done = self.tap(from, &rem).await;
        assert!(said(&done).contains("/manage/"), "{done:?}");
        let id: Uuid = sqlx::query_scalar(
            "SELECT id FROM bookings WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(self.tenant)
        .fetch_one(&self.app.admin)
        .await
        .unwrap();
        (id, done)
    }

    async fn bookings(&self) -> i64 {
        self.app
            .scalar(
                "SELECT count(*) FROM bookings WHERE tenant_id = $1",
                self.tenant,
            )
            .await
    }

    async fn dispatch(&self) -> Vec<Outbound> {
        let dispatcher = self.app.state.dispatcher();
        let tenant = domain::TenantId::from_uuid(self.tenant);
        // La primera pasada reparte; la segunda envía lo repartido.
        for _ in 0..2 {
            let pass = dispatcher.run_tenant(tenant).await.unwrap();
            assert_eq!(pass.retried + pass.dead, 0);
        }
        self.wa.take().into_iter().map(|(_, m)| m).collect()
    }
}

fn wamid() -> String {
    format!("wamid.{}", Uuid::new_v4().simple())
}

#[tokio::test]
async fn signature_is_verified_before_anything_changes() {
    let fx = fixture().await;
    let from = phone();
    let id = wamid();
    let body = notification(&from, &id, typed(&format!("RESERVAR-{}", fx.slug)));
    let other = WebhookKeys::new(
        zeroize::Zeroizing::new(b"otro-secreto".to_vec()),
        zeroize::Zeroizing::new(VERIFY_TOKEN.to_owned()),
    );
    let good = keys().sign(&body).unwrap();
    for signature in [
        None,
        other.sign(&body),
        Some("sha256=00".to_owned()),
        Some(good.trim_start_matches("sha256=").to_owned()),
    ] {
        assert_eq!(
            fx.post(body.clone(), signature).await,
            StatusCode::UNAUTHORIZED
        );
    }
    // Un cuerpo alterado con la firma del original.
    let mut altered = body.clone();
    altered.push(b' ');
    assert_eq!(
        fx.post(altered, Some(good.clone())).await,
        StatusCode::UNAUTHORIZED
    );
    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM whatsapp_inbound_events WHERE wamid = $1")
            .bind(&id)
            .fetch_one(&fx.app.admin)
            .await
            .unwrap();
    assert_eq!(events, 0);
    assert!(fx.wa.take().is_empty());
    assert_eq!(fx.post(body, Some(good)).await, StatusCode::OK);
    assert_eq!(fx.wa.take().len(), 1);

    // Alta del webhook.
    let challenge = |token: &str| {
        let path = format!(
            "/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token={token}&hub.challenge=4242"
        );
        async move { fx.app.call(Method::GET, &path, None, None, None).await }
    };
    let reply = challenge("malo").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    let fx = fixture().await;
    let reply = fx
        .app
        .call(
            Method::GET,
            &format!(
                "/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token={VERIFY_TOKEN}\
                 &hub.challenge=4242"
            ),
            None,
            None,
            None,
        )
        .await;
    assert_eq!((reply.status, reply.body), (StatusCode::OK, json!(4242)));
}

#[tokio::test]
async fn a_repeated_wamid_is_a_no_op() {
    let fx = fixture().await;
    let from = phone();
    let (_, consent) = fx.to_consent(&from, fx.service).await;
    let reminder = fx.tap(&from, &pick(&consent, "ok:")).await;
    let id = wamid();
    let confirm = tapped(&pick(&reminder, "rem:"));
    let first = fx.deliver(&from, &id, confirm.clone()).await;
    assert!(said(&first).contains("/manage/"), "{first:?}");
    let again = fx.deliver(&from, &id, confirm).await;
    assert!(again.is_empty(), "{again:?}");
    assert_eq!(fx.bookings().await, 1);
    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM whatsapp_inbound_events WHERE wamid = $1")
            .bind(&id)
            .fetch_one(&fx.app.admin)
            .await
            .unwrap();
    assert_eq!(events, 1);
    // La sesión guarda el teléfono cifrado y su índice ciego, nunca en claro.
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM whatsapp_sessions
          WHERE position(convert_to($1, 'UTF8') IN phone_e164_enc) > 0
             OR draft_payload::text LIKE '%' || $1 || '%'",
    )
    .bind(&from)
    .fetch_one(&fx.app.admin)
    .await
    .unwrap();
    assert_eq!(leaked, 0);
}

#[tokio::test]
async fn a_button_for_a_taken_slot_offers_alternatives() {
    let fx = fixture().await;
    let (first, second, third) = (phone(), phone(), phone());
    // `first` ve las horas; `third` llega hasta el consentimiento con la misma.
    let times = fx.times(&first, fx.service).await;
    let slot = pick(&times, "slot:");
    let (same, consent) = fx.to_consent(&third, fx.service).await;
    assert_eq!(same, slot);
    fx.book(&second, false).await;

    let stale = fx.tap(&first, &slot).await;
    assert!(said(&stale).contains("ya no está disponible"), "{stale:?}");
    let offered = choices(&stale);
    assert!(offered.iter().any(|c| c.id.starts_with("slot:")));
    assert!(offered.iter().all(|c| c.id != slot));

    let late = fx.tap(&third, &pick(&consent, "ok:")).await;
    assert!(said(&late).contains("ya no está disponible"), "{late:?}");
    assert!(!said(&late).contains("/manage/"));
    assert_eq!(fx.bookings().await, 1);
}

#[tokio::test]
async fn no_payment_link_without_each_consent() {
    let fx = fixture().await;
    let from = phone();
    let (_, consent) = fx.to_consent(&from, fx.tattoo).await;
    assert!(said(&consent).contains("no se devuelve"), "{consent:?}");
    assert!(!said(&consent).contains("/manage/"));
    let ok = pick(&consent, "ok:");
    let nonce = ok.trim_start_matches("ok:").to_owned();

    // Saltarse pasos con identificadores fabricados no reserva ni entrega enlace.
    for forged in [format!("rem:{nonce}:n"), format!("age:{nonce}")] {
        let reply = fx.tap(&from, &forged).await;
        assert!(!said(&reply).contains("/manage/"), "{reply:?}");
    }
    assert_eq!(fx.bookings().await, 0);

    let (_, consent) = fx.to_consent(&from, fx.tattoo).await;
    let age = fx.tap(&from, &pick(&consent, "ok:")).await;
    assert!(said(&age).contains("18 años"), "{age:?}");
    assert!(!said(&age).contains("/manage/"));
    let nonce = pick(&age, "age:").trim_start_matches("age:").to_owned();
    let skipped = fx.tap(&from, &format!("rem:{nonce}:y")).await;
    assert!(!said(&skipped).contains("/manage/"), "{skipped:?}");
    assert_eq!(fx.bookings().await, 0);

    // Rechazar cierra sin reservar.
    let (_, consent) = fx.to_consent(&from, fx.tattoo).await;
    let refused = fx.tap(&from, &pick(&consent, "no:")).await;
    assert!(said(&refused).contains("No se hizo ninguna reserva"));
    assert_eq!(fx.bookings().await, 0);

    let (_, consent) = fx.to_consent(&from, fx.tattoo).await;
    let age = fx.tap(&from, &pick(&consent, "ok:")).await;
    let reminder = fx.tap(&from, &pick(&age, "age:")).await;
    assert!(!said(&reminder).contains("/manage/"));
    let done = fx.tap(&from, &pick(&reminder, "rem:")).await;
    assert!(said(&done).contains("/manage/"), "{done:?}");
    assert!(said(&done).contains("$6.000"), "{done:?}");

    let types: Vec<String> = sqlx::query_scalar(
        "SELECT consent_type FROM booking_consents WHERE tenant_id = $1 ORDER BY consent_type",
    )
    .bind(fx.tenant)
    .fetch_all(&fx.app.admin)
    .await
    .unwrap();
    assert_eq!(types, ["age_18_plus", "payment_non_refundable"]);
    let (channel, status): (String, String) =
        sqlx::query_as("SELECT channel, status FROM bookings WHERE tenant_id = $1")
            .bind(fx.tenant)
            .fetch_one(&fx.app.admin)
            .await
            .unwrap();
    assert_eq!(
        (channel.as_str(), status.as_str()),
        ("whatsapp", "pending_payment")
    );
}

#[tokio::test]
async fn one_phone_holds_at_most_two_unpaid_bookings_per_tenant() {
    let fx = fixture().await;
    let from = phone();
    fx.book(&from, false).await;
    fx.book(&from, false).await;
    let (_, consent) = fx.to_consent(&from, fx.service).await;
    let reminder = fx.tap(&from, &pick(&consent, "ok:")).await;
    let third = fx.tap(&from, &pick(&reminder, "rem:")).await;
    assert!(said(&third).contains("sin pagar"), "{third:?}");
    assert!(!said(&third).contains("/manage/"));
    assert_eq!(fx.bookings().await, 2);
}

#[tokio::test]
async fn rescheduling_only_creates_a_pending_request() {
    let fx = fixture().await;
    let (from, stranger) = (phone(), phone());
    let (booking, _) = fx.book(&from, false).await;
    fx.app
        .execute(
            "UPDATE bookings SET status = 'confirmed', hold_expires_at = NULL WHERE id = $1",
            booking,
        )
        .await;
    let agenda = "SELECT string_agg(concat_ws('|', resource_id, blocked_range, holds_slot,
                      released_at), ',' ORDER BY id) FROM booking_allocations
                   WHERE booking_id = $1";
    let before: String = sqlx::query_scalar(agenda)
        .bind(booking)
        .fetch_one(&fx.app.admin)
        .await
        .unwrap();

    let mine = fx.say(&from, "Mis horas").await;
    let detail = fx.tap(&from, &pick(&mine, "bk:")).await;
    let days = fx.tap(&from, &pick(&detail, "rs:")).await;
    let times = fx.tap(&from, &pick(&days, "rsd:")).await;
    let ask = fx.tap(&from, &pick(&times, "rss:")).await;
    let confirm = pick(&ask, "rsok:");

    // Con el identificador en la mano, otro número no ve ni mueve la cita.
    assert!(said(&fx.say(&stranger, "mis horas").await).contains("No tienes horas"));
    for id in [
        format!("bk:{booking}"),
        format!("rs:{booking}"),
        confirm.clone(),
    ] {
        let reply = fx.tap(&stranger, &id).await;
        assert!(said(&reply).contains("ya no está disponible"), "{reply:?}");
        assert!(!said(&reply).contains("/manage/"));
    }
    let requests = "SELECT count(*) FROM reschedule_requests WHERE booking_id = $1";
    assert_eq!(fx.app.scalar(requests, booking).await, 0);

    let sent = fx.tap(&from, &confirm).await;
    assert!(said(&sent).contains("debe confirmarla"), "{sent:?}");
    let again = fx.tap(&from, &confirm).await;
    assert!(
        said(&again).contains("Ya tienes una solicitud"),
        "{again:?}"
    );

    let (status, origin): (String, String) =
        sqlx::query_as("SELECT status, origin FROM reschedule_requests WHERE booking_id = $1")
            .bind(booking)
            .fetch_one(&fx.app.admin)
            .await
            .unwrap();
    assert_eq!(
        (status.as_str(), origin.as_str()),
        ("pending", "client_request")
    );
    let after: String = sqlx::query_scalar(agenda)
        .bind(booking)
        .fetch_one(&fx.app.admin)
        .await
        .unwrap();
    assert_eq!(before, after);
    // El horario propuesto sigue libre para otros.
    let proposed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM booking_allocations a JOIN reschedule_requests r
             ON a.resource_id = $2 AND a.holds_slot
            AND a.service_range && tstzrange(r.proposed_start_at, r.proposed_end_at)
          WHERE r.booking_id = $1",
    )
    .bind(booking)
    .bind(fx.resource)
    .fetch_one(&fx.app.admin)
    .await
    .unwrap();
    assert_eq!(proposed, 0);
}

#[tokio::test]
async fn web_bookings_are_not_reachable_by_phone() {
    let fx = fixture().await;
    let from = phone();
    let start = day()
        .to_datetime(civil::time(11, 0, 0, 0))
        .to_zoned_datetime(TimeZone::get("America/Santiago").unwrap())
        .unwrap()
        .timestamp();
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/tenants/{}/bookings", fx.slug))
        .header("content-type", "application/json")
        .header("idempotency-key", Uuid::new_v4().to_string())
        .body(Body::from(
            json!({ "service_id": fx.service, "start_at": start.to_string(),
                    "payment_mode": "deposit",
                    "consents": { "payment_non_refundable": "borrador-2" },
                    "guest": { "full_name": "Web", "email": "web@example.cl",
                               "phone": format!("+{from}") } })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(fx.app.send(request).await.status, StatusCode::CREATED);
    assert!(said(&fx.say(&from, "mis horas").await).contains("No tienes horas"));

    let listing = fx
        .app
        .call(
            Method::GET,
            &format!("/directory/tenants/{}", fx.slug),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(
        listing.body["whatsapp_url"],
        json!(format!(
            "https://wa.me/56900000000?text=RESERVAR-{}",
            fx.slug
        ))
    );
}

#[tokio::test]
async fn templates_carry_no_sensitive_data() {
    let fx = fixture().await;
    let from = phone();
    let (_, done) = fx.book(&from, true).await;
    let token = said(&done)
        .split("/manage/")
        .nth(1)
        .unwrap()
        .chars()
        .take(64)
        .collect::<String>();
    // Crear la reserva no repite por aviso lo que ya se contestó en la conversación.
    assert!(fx.dispatch().await.is_empty());

    let paid = fx
        .app
        .post(&format!("/manage/{token}/payment"), None, json!({}))
        .await;
    assert_eq!(paid.status, StatusCode::OK, "{}", paid.body);
    let payment = PaymentId::from_uuid(paid.body["payment_id"].as_str().unwrap().parse().unwrap());
    let hook = fx
        .provider
        .settle(payment, ProviderOutcome::Approved)
        .unwrap();
    // Han pasado dos días desde su último mensaje: solo cabe una plantilla.
    sqlx::query(
        "UPDATE whatsapp_sessions SET updated_at = now() - interval '2 days'
          WHERE state IS NOT NULL",
    )
    .execute(&fx.app.admin)
    .await
    .unwrap();
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/webhooks/mock/{}", fx.tenant))
        .header("x-mock-signature", &hook.signature)
        .body(Body::from(hook.body.clone()))
        .unwrap();
    assert_eq!(fx.app.send(request).await.status, StatusCode::OK);

    let sent = fx.dispatch().await;
    let [
        Outbound::Template {
            name,
            language,
            params,
        },
    ] = sent.as_slice()
    else {
        panic!("se esperaba una plantilla: {sent:?}");
    };
    assert_eq!((*name, language.as_str()), ("reserva_confirmada", "es"));
    // Exactamente local, servicio, fecha y enlace: ni nombre, ni teléfono, ni notas.
    let [tenant, service, when, link] = params.as_slice() else {
        panic!("{params:?}");
    };
    assert_eq!(
        (tenant.as_str(), service.as_str()),
        ("Estudio Sur", "Corte")
    );
    assert!(when.contains(" a las 09:00"), "{when}");
    assert_eq!(link, &format!("{APP_URL}/manage/{token}"));

    // Dentro de las 24 h el mismo aviso va como texto.
    fx.say(&from, "gracias").await;
    fx.app
        .execute(
            "UPDATE outbox_jobs SET status = 'pending', attempts = 0, run_at = now()
              WHERE tenant_id = $1 AND job_type = 'notify.whatsapp'
                AND payload->>'template' = 'reminder'",
            fx.tenant,
        )
        .await;
    let reminder = fx.dispatch().await;
    let [Outbound::Text(body)] = reminder.as_slice() else {
        panic!("se esperaba texto: {reminder:?}");
    };
    assert!(body.starts_with("Recordatorio"), "{body}");
    assert!(!body.contains("Carla") && !body.contains(&from), "{body}");
}
