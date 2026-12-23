#![allow(clippy::unwrap_used, clippy::expect_used)]
//! SPEC §11 #1, #2, #5, #6, #8, #10, #15 y #18 (reservas) contra PostgreSQL real.
//! Ejecutar con `scripts/with_test_db.sh cargo test --workspace`.

mod common;

use std::{sync::Arc, time::Duration};

use api::{AppState, Zones, router};
use application::{
    AppError,
    booking::LegalDocuments,
    reschedule::{Client, Proposal},
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use common::*;
use domain::{BookingId, RescheduleRequestId, TenantId, rbac::Role};
use infrastructure::store::PgAuthStore;
use jiff::{SignedDuration, Timestamp, civil, tz::TimeZone};
use serde_json::{Value, json};
use tokio::task::JoinSet;
use uuid::Uuid;

async fn app() -> App {
    let runtime = pool("DATABASE_URL", 12).await;
    let state = Arc::new(
        AppState::new(
            runtime.clone(),
            PgAuthStore::with_version_ttl(runtime.clone(), Duration::from_secs(30)),
            toolkit(),
            SignedDuration::from_hours(24),
            LegalDocuments::default(),
            vec![ORIGIN.to_owned()],
            mock_provider(),
            common::storage(),
        )
        .with_http(api::http::HttpSettings::unlimited()),
    );
    App {
        router: router(state.clone(), Zones::default()),
        state,
        admin: pool("TEST_ADMIN_DATABASE_URL", 4).await,
        runtime,
    }
}

/// Instante local de Santiago dentro de diez días, a la hora indicada.
fn at(hour: i8, minute: i8) -> Timestamp {
    let tz = TimeZone::get("America/Santiago").unwrap();
    let today = Timestamp::now().to_zoned_datetime(tz.clone()).date();
    let day = today
        .checked_add(jiff::Span::new().days(10))
        .unwrap()
        .to_datetime(civil::time(hour, minute, 0, 0));
    day.to_zoned_datetime(tz).unwrap().timestamp()
}

fn local_day() -> String {
    at(12, 0)
        .to_zoned_datetime(TimeZone::get("America/Santiago").unwrap())
        .date()
        .to_string()
}

/// Local publicado con tres profesionales y un box compartido de tres cupos.
struct Shop {
    tenant: Uuid,
    slug: String,
    owner: Member,
    approver: Member,
    plain: Member,
    colleague: Member,
    pro_approver: Uuid,
    pro_plain: Uuid,
    pro_colleague: Uuid,
    pool: Uuid,
}

struct Service {
    requires_approval: bool,
    requires_age: bool,
    sensitive: bool,
    resource_type: &'static str,
    resource: Option<Uuid>,
}

impl Default for Service {
    fn default() -> Self {
        Self {
            requires_approval: false,
            requires_age: false,
            sensitive: false,
            resource_type: "professional",
            resource: None,
        }
    }
}

impl App {
    async fn shop(&self) -> Shop {
        let tenant = self.tenant().await;
        let slug = format!("t-{}", tenant.simple());
        self.execute(
            "UPDATE tenants SET is_published = true, onboarding_status = 'published' WHERE id = $1",
            tenant,
        )
        .await;
        let owner = self.member(tenant, Role::Owner, true).await;
        let approver = self.member(tenant, Role::Staff, true).await;
        let plain = self.member(tenant, Role::Staff, false).await;
        let colleague = self.member(tenant, Role::Staff, true).await;
        let mut shop = Shop {
            tenant,
            slug,
            pro_approver: Uuid::new_v4(),
            pro_plain: Uuid::new_v4(),
            pro_colleague: Uuid::new_v4(),
            pool: Uuid::new_v4(),
            owner,
            approver,
            plain,
            colleague,
        };
        for (id, member) in [
            (shop.pro_approver, shop.approver.id),
            (shop.pro_plain, shop.plain.id),
            (shop.pro_colleague, shop.colleague.id),
        ] {
            sqlx::query(
                "INSERT INTO resources (id, tenant_id, resource_type, public_name,
                     allocation_mode, assigned_member_id)
                 VALUES ($1, $2, 'professional', 'Pro', 'exclusive', $3)",
            )
            .bind(id)
            .bind(tenant)
            .bind(member)
            .execute(&self.admin)
            .await
            .unwrap();
        }
        shop.pool = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO resources (id, tenant_id, resource_type, public_name, allocation_mode,
                 max_capacity) VALUES ($1, $2, 'station', 'Box', 'pooled', 3)",
        )
        .bind(shop.pool)
        .bind(tenant)
        .execute(&self.admin)
        .await
        .unwrap();
        for day in 0..7_i16 {
            sqlx::query(
                "INSERT INTO availability_rules (id, tenant_id, rule_type, day_of_week,
                     local_start, local_end)
                 VALUES (gen_random_uuid(), $1, 'open_window', $2, '09:00', '18:00')",
            )
            .bind(tenant)
            .bind(day)
            .execute(&self.admin)
            .await
            .unwrap();
        }
        shop
    }

    /// Servicio de 60 minutos a $20.000 con abono del 30 %.
    async fn service(&self, shop: &Shop, spec: Service) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO services (id, tenant_id, name, duration_mode, min_duration_min,
                 max_duration_min, step_min, price_clp, deposit_type, deposit_value,
                 requires_approval, requires_age_consent, may_collect_sensitive_data)
             VALUES ($1, $2, 'Servicio', 'fixed', 60, 60, 60, 20000, 'percentage', 30, $3, $4, $5)",
        )
        .bind(id)
        .bind(shop.tenant)
        .bind(spec.requires_approval)
        .bind(spec.requires_age)
        .bind(spec.sensitive)
        .execute(&self.admin)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO service_resource_requirements (id, tenant_id, service_id, resource_type,
                 resource_id) VALUES (gen_random_uuid(), $1, $2, $3, $4)",
        )
        .bind(shop.tenant)
        .bind(id)
        .bind(spec.resource_type)
        .bind(spec.resource)
        .execute(&self.admin)
        .await
        .unwrap();
        id
    }

    async fn book_with(&self, shop: &Shop, key: &str, token: Option<&str>, body: Value) -> Reply {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/tenants/{}/bookings", shop.slug))
            .header(header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", key);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    async fn book(&self, shop: &Shop, service: Uuid, start: Timestamp) -> Reply {
        let key = Uuid::new_v4().to_string();
        self.book_with(shop, &key, None, booking_body(service, start))
            .await
    }

    async fn booked(&self, shop: &Shop, service: Uuid, start: Timestamp) -> Uuid {
        let reply = self.book(shop, service, start).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        reply.body["id"].as_str().unwrap().parse().unwrap()
    }

    /// Lanza las reservas a la vez y devuelve `(creadas, ocupadas)`.
    async fn race(&self, shop: &Shop, service: Uuid, start: Timestamp, n: usize) -> (usize, usize) {
        let mut tasks = JoinSet::new();
        for _ in 0..n {
            let router = self.router.clone();
            let uri = format!("/api/v1/tenants/{}/bookings", shop.slug);
            let body = booking_body(service, start).to_string();
            tasks.spawn(async move {
                let request = Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("idempotency-key", Uuid::new_v4().to_string())
                    .body(Body::from(body))
                    .unwrap();
                let response = tower::ServiceExt::oneshot(router, request).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                (status, serde_json::from_slice::<Value>(&bytes).unwrap())
            });
        }
        let (mut created, mut taken) = (0, 0);
        for (status, body) in tasks.join_all().await {
            if status == StatusCode::CREATED {
                created += 1;
            } else {
                assert_eq!(status, StatusCode::CONFLICT, "{body}");
                assert_eq!(body["error"], "slot_taken", "{body}");
                taken += 1;
            }
        }
        (created, taken)
    }

    async fn count(&self, table_and_filter: &str, id: Uuid) -> i64 {
        self.scalar(&format!("SELECT count(*) FROM {table_and_filter}"), id)
            .await
    }

    async fn status(&self, booking: Uuid) -> String {
        sqlx::query_scalar("SELECT status FROM bookings WHERE id = $1")
            .bind(booking)
            .fetch_one(&self.admin)
            .await
            .unwrap()
    }

    /// Recursos y bloques de las asignaciones, para comprobar que nada se movió.
    async fn allocations(&self, booking: Uuid) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT concat_ws(' ', resource_id, blocked_range, holds_slot, released_reason)
               FROM booking_allocations WHERE booking_id = $1 ORDER BY 1",
        )
        .bind(booking)
        .fetch_all(&self.admin)
        .await
        .unwrap()
    }

    /// El pago llega en la Fase 4: aquí se confirma la reserva directamente.
    async fn confirm(&self, booking: Uuid) {
        self.execute(
            "UPDATE bookings SET status = 'confirmed' WHERE id = $1",
            booking,
        )
        .await;
    }

    async fn staff_token(&self, shop: &Shop, member: &Member) -> String {
        self.login(&member.email, "staff", Some(shop.tenant))
            .await
            .token()
    }

    async fn owner_token(&self, shop: &Shop) -> String {
        self.enroll(&shop.owner.email, "staff", Some(shop.tenant))
            .await
            .token
    }

    async fn act(&self, shop: &Shop, token: &str, path: &str) -> Reply {
        let path = format!("/admin/tenants/{}/{path}", shop.tenant);
        self.post(&path, Some(token), json!({})).await
    }

    async fn request_move(
        &self,
        shop: &Shop,
        booking: Uuid,
        start: Timestamp,
        resources: &[Uuid],
    ) -> Result<Uuid, AppError> {
        self.state
            .reschedules
            .request(guest(shop, booking), proposal(start, resources))
            .await
            .map(|r| r.id.as_uuid())
    }

    async fn request_status(&self, request: Uuid) -> String {
        sqlx::query_scalar("SELECT status FROM reschedule_requests WHERE id = $1")
            .bind(request)
            .fetch_one(&self.admin)
            .await
            .unwrap()
    }
}

fn booking_body(service: Uuid, start: Timestamp) -> Value {
    json!({
        "service_id": service,
        "start_at": start.to_string(),
        "payment_mode": "deposit",
        "guest": { "full_name": "Ana Secreta", "email": "ana@example.cl" },
        "consents": { "payment_non_refundable": "borrador-2" },
    })
}

fn guest(shop: &Shop, booking: Uuid) -> Client {
    Client::Guest {
        tenant_id: TenantId::from_uuid(shop.tenant),
        booking_id: BookingId::from_uuid(booking),
    }
}

fn proposal(start: Timestamp, resources: &[Uuid]) -> Proposal {
    Proposal {
        start_at: start,
        resource_ids: resources
            .iter()
            .map(|id| domain::ResourceId::from_uuid(*id))
            .collect(),
        reason: "cambio de planes".to_owned(),
    }
}

fn expect_error(reply: &Reply, status: StatusCode, error: &str) {
    assert_eq!(
        (reply.status, reply.error()),
        (status, error),
        "{}",
        reply.body
    );
}

const ALLOCATIONS: &str = "booking_allocations WHERE tenant_id = $1 AND holds_slot";

// ── #1 y #2: concurrencia ───────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_concurrent_requests_for_one_block_create_exactly_one() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app
        .service(
            &shop,
            Service {
                resource: Some(shop.pro_approver),
                ..Service::default()
            },
        )
        .await;
    assert_eq!(app.race(&shop, service, at(10, 0), 20).await, (1, 19));
    assert_eq!(app.count(ALLOCATIONS, shop.tenant).await, 1);
    // Las perdedoras no dejan rastro.
    assert_eq!(
        app.count("bookings WHERE tenant_id = $1", shop.tenant)
            .await,
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn any_available_fills_every_professional_and_no_more() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app.service(&shop, Service::default()).await;
    assert_eq!(app.race(&shop, service, at(10, 0), 10).await, (3, 7));
    let distinct = "(SELECT DISTINCT resource_id FROM booking_allocations
                      WHERE tenant_id = $1 AND holds_slot) AS used";
    assert_eq!(app.count(distinct, shop.tenant).await, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_capacity_is_never_exceeded() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app
        .service(
            &shop,
            Service {
                resource_type: "station",
                ..Service::default()
            },
        )
        .await;
    assert_eq!(app.race(&shop, service, at(10, 0), 10).await, (3, 7));
    assert_eq!(app.count(ALLOCATIONS, shop.tenant).await, 3);
    // El bloque siguiente está libre.
    app.booked(&shop, service, at(11, 0)).await;
}

// ── Idempotencia, instantáneas y holds ──────────────────────────────────────

#[tokio::test]
async fn idempotency_key_is_mandatory_and_single_use() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app.service(&shop, Service::default()).await;
    let body = booking_body(service, at(10, 0));
    let first = app.book_with(&shop, "clave-0001", None, body.clone()).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    assert_eq!(first.body["status"], "pending_payment");
    assert_eq!(first.body["total_price_clp"], 20000);
    assert_eq!(first.body["amount_due_now_clp"], 6000);
    assert_eq!(first.body["manage_token"].as_str().unwrap().len(), 64);
    let again = app.book_with(&shop, "clave-0001", None, body.clone()).await;
    expect_error(&again, StatusCode::CONFLICT, "duplicate_idempotency_key");
    let missing = app.book_with(&shop, "", None, body).await;
    expect_error(&missing, StatusCode::BAD_REQUEST, "invalid_input");

    let id: Uuid = first.body["id"].as_str().unwrap().parse().unwrap();
    let items = "booking_items WHERE booking_id = $1 AND name_snapshot = 'Servicio'
                 AND duration_delta_min = 60 AND price_delta_clp = 20000";
    assert_eq!(app.count(items, id).await, 1);
    let jobs = "outbox_jobs WHERE tenant_id = $1 AND job_type = 'booking.created'";
    assert_eq!(app.count(jobs, shop.tenant).await, 1);
    // Ni el nombre ni el correo quedan en claro.
    let leaked = "bookings WHERE id = $1 AND (position('Ana'::bytea in guest_name_enc) > 0
                  OR position('example'::bytea in guest_email_enc) > 0)";
    assert_eq!(app.count(leaked, id).await, 0);
}

#[tokio::test]
async fn expired_holds_free_the_slot_opportunistically_and_by_worker() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app
        .service(
            &shop,
            Service {
                resource: Some(shop.pro_approver),
                ..Service::default()
            },
        )
        .await;
    let expire = "UPDATE bookings SET hold_expires_at = now() - interval '1 minute' WHERE id = $1";
    let stale = app.booked(&shop, service, at(10, 0)).await;
    expect_error(
        &app.book(&shop, service, at(10, 0)).await,
        StatusCode::CONFLICT,
        "slot_taken",
    );
    app.execute(expire, stale).await;
    let next = app.booked(&shop, service, at(10, 0)).await;
    assert_eq!(app.status(stale).await, "expired");
    let released = "booking_allocations WHERE booking_id = $1 AND released_reason = 'expired'
                    AND NOT holds_slot";
    assert_eq!(app.count(released, stale).await, 1);

    // El worker hace lo mismo sin que nadie pida esa hora, y vence solicitudes pasadas.
    app.confirm(next).await;
    // Los horarios de una solicitud son inmutables: se siembra ya vencida.
    let request = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO reschedule_requests (id, tenant_id, booking_id, origin, proposed_start_at,
             proposed_end_at, proposed_resource_ids, status)
         VALUES ($1, $2, $3, 'client_request', now() - interval '2 hours',
             now() - interval '1 hour', ARRAY[$4]::uuid[], 'pending')",
    )
    .bind(request)
    .bind(shop.tenant)
    .bind(next)
    .bind(shop.pro_approver)
    .execute(&app.admin)
    .await
    .unwrap();
    let waiting = app.booked(&shop, service, at(14, 0)).await;
    app.execute(expire, waiting).await;
    app.state.hold_expiry.run_once().await.unwrap();
    assert_eq!(app.status(waiting).await, "expired");
    assert_eq!(app.request_status(request).await, "expired");
}

#[tokio::test]
async fn availability_subtracts_bookings_blackouts_and_external_events() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app
        .service(
            &shop,
            Service {
                resource: Some(shop.pro_approver),
                ..Service::default()
            },
        )
        .await;
    let day = local_day();
    let path = format!(
        "/directory/tenants/{}/availability?service_id={service}&from={day}&to={day}",
        shop.slug
    );
    let starts = |reply: &Reply| -> Vec<String> {
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["slots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["start_at"].as_str().unwrap().to_owned())
            .collect()
    };
    let free = || app.call(Method::GET, &path, None, None, None);
    let all = free().await;
    assert_eq!(starts(&all).len(), 9);
    assert_eq!(all.body["documents"][0]["version"], "borrador-2");

    app.booked(&shop, service, at(10, 0)).await;
    sqlx::query(
        "INSERT INTO blackouts (id, tenant_id, blocked_range)
         VALUES (gen_random_uuid(), $1, tstzrange($2::timestamptz, $3::timestamptz))",
    )
    .bind(shop.tenant)
    .bind(at(12, 0).to_string())
    .bind(at(13, 0).to_string())
    .execute(&app.admin)
    .await
    .unwrap();
    let sync = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO calendar_sync_states (id, tenant_id, resource_id, provider,
             external_calendar_id) VALUES ($1, $2, $3, 'google_calendar', 'cal')",
    )
    .bind(sync)
    .bind(shop.tenant)
    .bind(shop.pro_approver)
    .execute(&app.admin)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO external_busy_blocks (id, tenant_id, sync_state_id, resource_id,
             external_event_id, busy_range)
         VALUES (gen_random_uuid(), $1, $2, $3, 'ev',
             tstzrange($4::timestamptz, $5::timestamptz))",
    )
    .bind(shop.tenant)
    .bind(sync)
    .bind(shop.pro_approver)
    .bind(at(15, 0).to_string())
    .bind(at(15, 30).to_string())
    .execute(&app.admin)
    .await
    .unwrap();

    let left = starts(&free().await);
    assert_eq!(left.len(), 6, "{left:?}");
    for hour in [10, 12, 15] {
        assert!(!left.contains(&at(hour, 0).to_string()));
        expect_error(
            &app.book(&shop, service, at(hour, 0)).await,
            StatusCode::CONFLICT,
            "slot_taken",
        );
    }
    // Fuera del horario tampoco se reserva.
    expect_error(
        &app.book(&shop, service, at(20, 0)).await,
        StatusCode::CONFLICT,
        "slot_taken",
    );
}

#[tokio::test]
async fn composite_services_take_every_resource_or_none() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app.service(&shop, Service::default()).await;
    app.execute(
        "INSERT INTO service_resource_requirements (id, tenant_id, service_id, resource_type,
             quantity) SELECT gen_random_uuid(), tenant_id, id, 'station', 3 FROM services
          WHERE id = $1",
        service,
    )
    .await;
    let first = app.booked(&shop, service, at(10, 0)).await;
    assert_eq!(
        app.count("booking_allocations WHERE booking_id = $1", first)
            .await,
        2
    );
    // Quedan profesionales, pero no cupos en el box.
    expect_error(
        &app.book(&shop, service, at(10, 0)).await,
        StatusCode::CONFLICT,
        "slot_taken",
    );
    assert_eq!(app.count(ALLOCATIONS, shop.tenant).await, 2);
}

// ── #8: aprobación previa ───────────────────────────────────────────────────

#[tokio::test]
async fn pending_approval_does_not_block_the_agenda() {
    let app = app().await;
    let shop = app.shop().await;
    let spec = |requires_approval| Service {
        requires_approval,
        resource: Some(shop.pro_approver),
        ..Service::default()
    };
    let reviewed = app.service(&shop, spec(true)).await;
    let instant = app.service(&shop, spec(false)).await;

    let first = app.booked(&shop, reviewed, at(10, 0)).await;
    let second = app.booked(&shop, reviewed, at(10, 0)).await;
    assert_eq!(app.status(first).await, "pending_approval");
    assert_eq!(app.count(ALLOCATIONS, shop.tenant).await, 0);
    // Una hora con solicitud por aprobar sigue libre para una reserva instantánea.
    app.booked(&shop, reviewed, at(14, 0)).await;
    app.booked(&shop, instant, at(14, 0)).await;
    assert_eq!(app.count(ALLOCATIONS, shop.tenant).await, 1);

    let plain = app.staff_token(&shop, &shop.plain).await;
    let colleague = app.staff_token(&shop, &shop.colleague).await;
    let approver = app.staff_token(&shop, &shop.approver).await;
    let approve = format!("bookings/{first}/approve");
    expect_error(
        &app.act(&shop, &plain, &approve).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    // Aprobador, pero de otro recurso: ni siquiera la ve.
    assert_eq!(
        app.act(&shop, &colleague, &approve).await.status,
        StatusCode::NOT_FOUND
    );
    let approved = app.act(&shop, &approver, &approve).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    assert_eq!(approved.body["status"], "pending_payment");
    assert!(approved.body["hold_expires_at"].is_string());
    assert_eq!(app.count(ALLOCATIONS, shop.tenant).await, 2);

    // La otra solicitud ya no cabe y sigue pendiente; se puede rechazar.
    let late = app
        .act(&shop, &approver, &format!("bookings/{second}/approve"))
        .await;
    expect_error(&late, StatusCode::CONFLICT, "slot_taken");
    assert_eq!(app.status(second).await, "pending_approval");
    let rejected = app
        .act(&shop, &approver, &format!("bookings/{second}/reject"))
        .await;
    assert_eq!(rejected.body["status"], "rejected", "{}", rejected.body);
    let audited = "audit_events WHERE tenant_id = $1 AND action IN
                   ('booking.approve', 'booking.reject')";
    assert_eq!(app.count(audited, shop.tenant).await, 2);

    // check-in y cierre.
    app.confirm(first).await;
    for (path, status) in [("check-in", "checked_in"), ("complete", "completed")] {
        let reply = app
            .act(&shop, &approver, &format!("bookings/{first}/{path}"))
            .await;
        assert_eq!(reply.body["status"], status, "{}", reply.body);
    }
    let twice = app
        .act(&shop, &approver, &format!("bookings/{first}/check-in"))
        .await;
    expect_error(&twice, StatusCode::CONFLICT, "invalid_state");
}

// ── #5: el cliente solo pide ────────────────────────────────────────────────

#[tokio::test]
async fn a_reschedule_request_touches_nothing_and_clients_cannot_approve() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app
        .service(
            &shop,
            Service {
                resource: Some(shop.pro_approver),
                ..Service::default()
            },
        )
        .await;
    let booking = app.booked(&shop, service, at(10, 0)).await;
    app.confirm(booking).await;
    let before = app.allocations(booking).await;

    let request = app
        .request_move(&shop, booking, at(12, 0), &[])
        .await
        .unwrap();
    assert_eq!(app.request_status(request).await, "pending");
    assert_eq!(app.allocations(booking).await, before);
    assert_eq!(app.status(booking).await, "confirmed");
    assert!(matches!(
        app.request_move(&shop, booking, at(13, 0), &[]).await,
        Err(AppError::PendingRescheduleExists)
    ));
    // Otra persona puede tomar el horario propuesto.
    app.booked(&shop, service, at(12, 0)).await;

    // Un enlace de gestión de otra reserva no alcanza esta.
    let other = app.booked(&shop, service, at(14, 0)).await;
    assert!(
        app.state
            .reschedules
            .withdraw(guest(&shop, other), RescheduleRequestId::from_uuid(request))
            .await
            .is_err()
    );
    app.state
        .reschedules
        .withdraw(
            guest(&shop, booking),
            RescheduleRequestId::from_uuid(request),
        )
        .await
        .unwrap();
    assert_eq!(app.request_status(request).await, "withdrawn");

    // Cliente global: reserva con su sesión y pide el cambio, pero no puede aprobarlo.
    let (email, account) = app.account().await;
    let token = app.login(&email, "customer", None).await.token();
    let mut body = booking_body(service, at(16, 0));
    body.as_object_mut().unwrap().remove("guest");
    let reply = app
        .book_with(&shop, "cliente-0001", Some(&token), body)
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let own: Uuid = reply.body["id"].as_str().unwrap().parse().unwrap();
    app.confirm(own).await;
    let customer: Uuid = sqlx::query_scalar("SELECT id FROM customers WHERE account_id = $1")
        .bind(account)
        .fetch_one(&app.admin)
        .await
        .unwrap();
    let client = Client::Customer {
        tenant_id: TenantId::from_uuid(shop.tenant),
        booking_id: BookingId::from_uuid(own),
        account_id: domain::AccountId::from_uuid(account),
        customer_id: domain::CustomerId::from_uuid(customer),
    };
    let asked = app
        .state
        .reschedules
        .request(client, proposal(at(17, 0), &[shop.pro_approver]))
        .await
        .unwrap();
    for action in ["approve", "reject"] {
        let path = format!("reschedule-requests/{}/{action}", asked.id);
        expect_error(
            &app.act(&shop, &token, &path).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
}

// ── #6: aprobación atómica ──────────────────────────────────────────────────

#[tokio::test]
async fn approval_swaps_atomically_and_respects_who_may_do_it() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app.service(&shop, Service::default()).await;
    let mine = |start| {
        let mut body = booking_body(service, start);
        body["resource_ids"] = json!([shop.pro_approver]);
        body
    };
    let reply = app
        .book_with(&shop, "propia-0001", None, mine(at(10, 0)))
        .await;
    let booking: Uuid = reply.body["id"].as_str().unwrap().parse().unwrap();
    app.confirm(booking).await;
    let reply = app
        .book_with(&shop, "propia-0002", None, mine(at(15, 0)))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let before = app.allocations(booking).await;

    let owner = app.owner_token(&shop).await;
    let approver = app.staff_token(&shop, &shop.approver).await;
    let plain = app.staff_token(&shop, &shop.plain).await;
    let approve = |id: Uuid| format!("reschedule-requests/{id}/approve");

    // Traspasar la cita a un colega exige admin u owner.
    let transfer = app
        .request_move(&shop, booking, at(12, 0), &[shop.pro_colleague])
        .await
        .unwrap();
    for staff in [&approver, &plain] {
        expect_error(
            &app.act(&shop, staff, &approve(transfer)).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    assert_eq!(app.allocations(booking).await, before);
    assert_eq!(app.request_status(transfer).await, "pending");
    let rejected = app
        .act(
            &shop,
            &owner,
            &format!("reschedule-requests/{transfer}/reject"),
        )
        .await;
    assert_eq!(rejected.status, StatusCode::NO_CONTENT, "{}", rejected.body);

    // Destino ocupado: `23P01` revierte la liberación y la cita original queda intacta.
    let clash = app
        .request_move(&shop, booking, at(15, 0), &[])
        .await
        .unwrap();
    expect_error(
        &app.act(&shop, &approver, &approve(clash)).await,
        StatusCode::CONFLICT,
        "slot_taken",
    );
    assert_eq!(app.allocations(booking).await, before);
    assert_eq!(app.status(booking).await, "confirmed");
    assert_eq!(app.request_status(clash).await, "pending");
    app.act(
        &shop,
        &owner,
        &format!("reschedule-requests/{clash}/reject"),
    )
    .await;

    // El aprobador asignado mueve su propia cita, incluso a un bloque que se solapa.
    let shift = app
        .request_move(&shop, booking, at(11, 0), &[])
        .await
        .unwrap();
    let moved = app.act(&shop, &approver, &approve(shift)).await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    assert_eq!(moved.body["start_at"], at(11, 0).to_string());
    assert_eq!(app.request_status(shift).await, "approved");
    let live = "booking_allocations WHERE booking_id = $1 AND holds_slot";
    assert_eq!(app.count(live, booking).await, 1);
    let old = "booking_allocations WHERE booking_id = $1 AND released_reason = 'rescheduled'";
    assert_eq!(app.count(old, booking).await, 1);
    expect_error(
        &app.act(&shop, &approver, &approve(shift)).await,
        StatusCode::CONFLICT,
        "invalid_state",
    );

    // `staff_direct` es solo de owner y admin, y cierra lo que el cliente tuviera pendiente.
    let stale = app
        .request_move(&shop, booking, at(16, 0), &[])
        .await
        .unwrap();
    let direct = format!(
        "/admin/tenants/{}/bookings/{booking}/reschedule",
        shop.tenant
    );
    let body = json!({ "start_at": at(13, 0).to_string(),
                       "resource_ids": [shop.pro_colleague] });
    let denied = app.post(&direct, Some(&approver), body.clone()).await;
    expect_error(&denied, StatusCode::FORBIDDEN, "forbidden");
    let done = app.post(&direct, Some(&owner), body).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(app.request_status(stale).await, "rejected");
    expect_error(
        &app.act(&shop, &owner, &approve(stale)).await,
        StatusCode::CONFLICT,
        "invalid_state",
    );
    let recorded = "reschedule_requests WHERE booking_id = $1 AND origin = 'staff_direct'
                    AND status = 'approved'";
    assert_eq!(app.count(recorded, booking).await, 1);
}

#[tokio::test]
async fn a_booking_cancelled_by_the_tenant_can_be_recovered_by_its_approver() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app
        .service(
            &shop,
            Service {
                resource: Some(shop.pro_approver),
                ..Service::default()
            },
        )
        .await;
    let booking = app.booked(&shop, service, at(10, 0)).await;
    app.execute(
        "UPDATE bookings SET status = 'cancelled_by_tenant' WHERE id = $1",
        booking,
    )
    .await;
    app.execute(
        "UPDATE booking_allocations SET holds_slot = false, released_at = now(),
             released_reason = 'cancelled_by_tenant' WHERE booking_id = $1",
        booking,
    )
    .await;
    let request = app
        .request_move(&shop, booking, at(12, 0), &[])
        .await
        .unwrap();
    let origin = "reschedule_requests WHERE id = $1 AND origin = 'tenant_cancelled_recovery'";
    assert_eq!(app.count(origin, request).await, 1);
    let approver = app.staff_token(&shop, &shop.approver).await;
    let moved = app
        .act(
            &shop,
            &approver,
            &format!("reschedule-requests/{request}/approve"),
        )
        .await;
    assert_eq!(moved.body["status"], "confirmed", "{}", moved.body);
}

// ── Clientes bloqueados ─────────────────────────────────────────────────────

#[tokio::test]
async fn blocked_customers_cannot_book_even_as_guests() {
    let app = app().await;
    let shop = app.shop().await;
    let other = app.shop().await;
    let service = app.service(&shop, Service::default()).await;
    let elsewhere = app.service(&other, Service::default()).await;
    let (email, account) = app.account().await;
    let token = app.login(&email, "customer", None).await.token();
    let signed_in = |service, hour| {
        let mut body = booking_body(service, at(hour, 0));
        body.as_object_mut().unwrap().remove("guest");
        body
    };
    let guest = |contact: Value, hour| {
        let mut body = booking_body(service, at(hour, 0));
        body["guest"] = contact;
        body
    };

    let first = app
        .book_with(
            &shop,
            "antes-del-bloqueo",
            Some(&token),
            signed_in(service, 9),
        )
        .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    // El teléfono de la cuenta, con el mismo índice ciego que calcula la API.
    let phone = json!({ "full_name": "X", "email": "otro@example.cl", "phone": "+56912345678" });
    let reply = app
        .book_with(&shop, "solo-telefono", None, guest(phone.clone(), 10))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    sqlx::query(
        "UPDATE accounts SET phone_bidx = (SELECT guest_phone_bidx FROM bookings WHERE id = $1)
          WHERE id = $2",
    )
    .bind(reply.body["id"].as_str().unwrap().parse::<Uuid>().unwrap())
    .bind(account)
    .execute(&app.admin)
    .await
    .unwrap();
    app.execute(
        "UPDATE tenant_customers SET is_blocked = true
          WHERE customer_id = (SELECT id FROM customers WHERE account_id = $1)",
        account,
    )
    .await;

    let attempts = [
        (Some(token.as_str()), signed_in(service, 11)),
        (
            None,
            guest(
                json!({ "full_name": "X", "email": email.to_uppercase() }),
                12,
            ),
        ),
        (None, guest(phone, 13)),
    ];
    for (n, (bearer, body)) in attempts.into_iter().enumerate() {
        let reply = app
            .book_with(&shop, &format!("bloqueado-{n:04}"), bearer, body)
            .await;
        expect_error(&reply, StatusCode::FORBIDDEN, "booking_not_allowed");
    }
    assert_eq!(
        app.count("bookings WHERE tenant_id = $1", shop.tenant)
            .await,
        2
    );
    // El bloqueo es de ese local, no de la plataforma.
    let reply = app
        .book_with(
            &other,
            "en-otro-local",
            Some(&token),
            signed_in(elsewhere, 11),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
}

// ── #10: consentimientos ────────────────────────────────────────────────────

#[tokio::test]
async fn every_required_consent_is_enforced_and_recorded() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app
        .service(
            &shop,
            Service {
                requires_age: true,
                sensitive: true,
                ..Service::default()
            },
        )
        .await;
    let body = |consents: Value| {
        let mut body = booking_body(service, at(10, 0));
        body["sensitive_notes"] = "alergia al látex".into();
        body["consents"] = consents;
        body
    };
    let all = json!({ "payment_non_refundable": "borrador-2", "age_18_plus": "borrador-2",
                      "sensitive_data_processing": "borrador-2" });
    for missing in [
        "payment_non_refundable",
        "age_18_plus",
        "sensitive_data_processing",
    ] {
        let mut consents = all.clone();
        consents.as_object_mut().unwrap().remove(missing);
        let reply = app
            .book_with(&shop, "falta-consentimiento", None, body(consents))
            .await;
        expect_error(&reply, StatusCode::BAD_REQUEST, "consent_required");
        assert!(reply.body["message"].as_str().unwrap().contains(missing));
    }
    // Una versión que no es la vigente tampoco vale.
    let mut outdated = all.clone();
    outdated["age_18_plus"] = "antigua".into();
    let reply = app
        .book_with(&shop, "falta-consentimiento", None, body(outdated))
        .await;
    expect_error(&reply, StatusCode::BAD_REQUEST, "consent_required");
    assert_eq!(
        app.count("bookings WHERE tenant_id = $1", shop.tenant)
            .await,
        0
    );

    let reply = app
        .book_with(&shop, "con-consentimientos", None, body(all))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let id: Uuid = reply.body["id"].as_str().unwrap().parse().unwrap();
    let consents = "booking_consents WHERE booking_id = $1 AND accepted_by_name_enc IS NOT NULL
                    AND position('Ana'::bytea in accepted_by_name_enc) = 0
                    AND consent_type IN ('payment_non_refundable', 'age_18_plus')";
    assert_eq!(app.count(consents, id).await, 2);
    let privacy = "privacy_consents WHERE booking_id = $1 AND granted
                   AND purpose = 'sensitive_data_processing'";
    assert_eq!(app.count(privacy, id).await, 1);
    let sealed = "booking_sensitive_notes WHERE booking_id = $1
                  AND position('alergia'::bytea in content_enc) = 0";
    assert_eq!(app.count(sealed, id).await, 1);

    // Un servicio que no recoge datos sensibles no los admite.
    let plain = app.service(&shop, Service::default()).await;
    let mut body = booking_body(plain, at(11, 0));
    body["sensitive_notes"] = "alergia".into();
    let reply = app.book_with(&shop, "no-recoge-datos", None, body).await;
    expect_error(&reply, StatusCode::BAD_REQUEST, "invalid_input");
}

// ── #15 y #18: aislamiento y lectura auditada ───────────────────────────────

#[tokio::test]
async fn sensitive_reads_are_audited_and_isolated() {
    let app = app().await;
    let shop = app.shop().await;
    let other = app.shop().await;
    let service = app
        .service(
            &shop,
            Service {
                sensitive: true,
                resource: Some(shop.pro_approver),
                ..Service::default()
            },
        )
        .await;
    let mut body = booking_body(service, at(10, 0));
    body["sensitive_notes"] = "alergia al látex".into();
    body["consents"]["sensitive_data_processing"] = "borrador-2".into();
    let reply = app.book_with(&shop, "nota-0001", None, body).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let id: Uuid = reply.body["id"].as_str().unwrap().parse().unwrap();
    let path = |tenant: Uuid| format!("/admin/tenants/{tenant}/bookings/{id}/sensitive-notes");
    let audited = "audit_events WHERE resource_id = $1 AND action = 'booking.sensitive_read'";

    let approver = app.staff_token(&shop, &shop.approver).await;
    let plain = app.staff_token(&shop, &shop.plain).await;
    let outsider = app.owner_token(&other).await;
    assert_eq!(
        app.get(&path(shop.tenant), &plain).await.status,
        StatusCode::NOT_FOUND
    );
    expect_error(
        &app.get(&path(shop.tenant), &outsider).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    // Con su propio local en la ruta, la reserva ajena no existe.
    assert_eq!(
        app.get(&path(other.tenant), &outsider).await.status,
        StatusCode::NOT_FOUND
    );
    let detail = format!("/admin/tenants/{}/bookings/{id}", other.tenant);
    assert_eq!(
        app.get(&detail, &outsider).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(app.count(audited, id).await, 0);

    for reads in 1..=2 {
        let reply = app.get(&path(shop.tenant), &approver).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        assert_eq!(reply.body["notes"][0], "alergia al látex");
        assert_eq!(app.count(audited, id).await, reads);
    }
    let tampered = sqlx::query("UPDATE audit_events SET action = 'x'")
        .execute(&app.runtime)
        .await;
    assert!(tampered.is_err());
}

// ── Catálogo y agenda ───────────────────────────────────────────────────────

#[tokio::test]
async fn catalog_is_managed_by_admins_and_staff_only_block_their_own_time() {
    let app = app().await;
    let shop = app.shop().await;
    let owner = app.owner_token(&shop).await;
    let staff = app.staff_token(&shop, &shop.approver).await;
    let base = format!("/admin/tenants/{}", shop.tenant);
    let create = async |token: &str, kind: &str, body: Value| {
        app.post(&format!("{base}/{kind}"), Some(token), body).await
    };
    let id = |reply: &Reply| -> Uuid {
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        reply.body["id"].as_str().unwrap().parse().unwrap()
    };

    // Alta completa por la API y reserva sobre lo creado.
    let resource = id(&create(
        &owner,
        "resources",
        json!({ "resource_type": "chair", "public_name": "Sillón", "allocation_mode": "exclusive" }),
    )
    .await);
    let service_body = json!({ "name": "Corte", "duration_mode": "range", "min_duration_min": 30,
        "max_duration_min": 90, "step_min": 30, "price_clp": 10000, "deposit_type": "fixed_clp",
        "deposit_value": 4000 });
    // Ni abono cero, ni simbólico, ni servicio gratis.
    for (price, kind, value) in [
        (10000, "fixed_clp", 0),
        (10000, "fixed_clp", 1999),
        (10000, "percentage", 19),
        (0, "percentage", 50),
    ] {
        let mut weak = service_body.clone();
        weak["price_clp"] = price.into();
        weak["deposit_type"] = kind.into();
        weak["deposit_value"] = value.into();
        expect_error(
            &create(&owner, "services", weak).await,
            StatusCode::BAD_REQUEST,
            "invalid_input",
        );
    }
    let service = id(&create(&owner, "services", service_body.clone()).await);
    let addon = id(&create(
        &owner,
        "addons",
        json!({ "service_id": service, "name": "Barba", "duration_delta_min": 30,
                "price_delta_clp": 20000 }),
    )
    .await);
    id(&create(
        &owner,
        "requirements",
        json!({ "service_id": service, "resource_type": "chair", "resource_id": resource }),
    )
    .await);
    id(&create(
        &owner,
        "availability-rules",
        json!({ "resource_id": resource, "rule_type": "slot_template",
                "day_of_week": weekday(), "local_start": "10:00", "local_end": "12:00" }),
    )
    .await);
    let mut body = booking_body(service, at(10, 0));
    body["addon_ids"] = json!([addon]);
    body["duration_min"] = 60.into();
    body["payment_mode"] = "full".into();
    // Con el extra el total es 30.000: el abono fijo de 4.000 sube al 20 %.
    let mut deposit = body.clone();
    deposit["payment_mode"] = "deposit".into();
    deposit["start_at"] = at(10, 0).to_string().into();
    let reply = app.book_with(&shop, "catalogo-abono", None, deposit).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.body["deposit_amount_clp"], 6000);
    assert_eq!(reply.body["amount_due_now_clp"], 6000);
    app.execute(
        "UPDATE bookings SET hold_expires_at = now() - interval '1 minute' WHERE id = $1",
        reply.body["id"].as_str().unwrap().parse().unwrap(),
    )
    .await;
    let reply = app.book_with(&shop, "catalogo-0001", None, body).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.body["total_price_clp"], 30000);
    assert_eq!(reply.body["amount_due_now_clp"], 30000);
    assert_eq!(reply.body["end_at"], at(11, 30).to_string());

    let listed = app.get(&format!("{base}/services"), &owner).await;
    assert_eq!(listed.body[0]["name"], "Corte", "{}", listed.body);
    let update = app
        .call(
            Method::PUT,
            &format!("{base}/resources/{resource}"),
            Some(&owner),
            None,
            Some(json!({ "resource_type": "chair", "public_name": "x",
                         "allocation_mode": "pooled", "max_capacity": 3 })),
        )
        .await;
    expect_error(&update, StatusCode::BAD_REQUEST, "invalid_input");
    let delete = app
        .call(
            Method::DELETE,
            &format!("{base}/services/{service}"),
            Some(&owner),
            None,
            None,
        )
        .await;
    assert_eq!(delete.status, StatusCode::NO_CONTENT, "{}", delete.body);
    assert_eq!(
        app.book(&shop, service, at(10, 0)).await.status,
        StatusCode::NOT_FOUND
    );

    // `staff`: sin catálogo ni reglas; bloqueos solo sobre lo propio.
    expect_error(
        &create(&staff, "services", service_body).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    let rule = json!({ "rule_type": "open_window", "day_of_week": 1,
                       "local_start": "08:00", "local_end": "09:00" });
    expect_error(
        &create(&staff, "availability-rules", rule).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    let block = |resource: Option<Uuid>| {
        json!({ "resource_id": resource, "start_at": at(9, 0).to_string(),
                "end_at": at(10, 0).to_string() })
    };
    let own = id(&create(&staff, "blackouts", block(Some(shop.pro_approver))).await);
    for foreign in [Some(shop.pro_colleague), None] {
        expect_error(
            &create(&staff, "blackouts", block(foreign)).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    let delete = app
        .call(
            Method::DELETE,
            &format!("{base}/blackouts/{own}"),
            Some(&staff),
            None,
            None,
        )
        .await;
    assert_eq!(delete.status, StatusCode::NO_CONTENT, "{}", delete.body);
}

fn weekday() -> i8 {
    at(12, 0)
        .to_zoned_datetime(TimeZone::get("America/Santiago").unwrap())
        .date()
        .weekday()
        .to_sunday_zero_offset()
}

// ── Plazos y agenda ─────────────────────────────────────────────────────────

#[tokio::test]
async fn an_unanswered_request_expires_when_its_time_comes() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app
        .service(
            &shop,
            Service {
                requires_approval: true,
                resource: Some(shop.pro_approver),
                ..Service::default()
            },
        )
        .await;
    let waiting = app.booked(&shop, service, at(10, 0)).await;
    let future = app.booked(&shop, service, at(11, 0)).await;
    app.execute(
        "UPDATE bookings SET requested_start_at = now() - interval '1 minute' WHERE id = $1",
        waiting,
    )
    .await;
    app.state.hold_expiry.run_once().await.unwrap();
    assert_eq!(app.status(waiting).await, "expired");
    assert_eq!(app.status(future).await, "pending_approval");
    let audited = "audit_events WHERE resource_id = $1 AND action = 'booking.expire'";
    assert_eq!(app.count(audited, waiting).await, 1);
    let live = "booking_allocations WHERE booking_id = $1 AND released_at IS NULL";
    assert_eq!(app.count(live, waiting).await, 0);
}

#[tokio::test]
async fn only_a_payment_confirms_even_inside_the_database() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app.service(&shop, Service::default()).await;
    let booking = app.booked(&shop, service, at(10, 0)).await;
    let mut tx = app.runtime.begin().await.unwrap();
    for (name, value) in [
        ("app.scope", "tenant".to_owned()),
        ("app.tenant_id", shop.tenant.to_string()),
        ("app.account_id", shop.owner.account.to_string()),
        ("app.member_id", shop.owner.id.to_string()),
        ("app.member_role", "owner".to_owned()),
    ] {
        sqlx::query("SELECT set_config($1, $2, true)")
            .bind(name)
            .bind(value)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let forced = sqlx::query("UPDATE bookings SET status = 'confirmed' WHERE id = $1")
        .bind(booking)
        .execute(&mut *tx)
        .await;
    assert!(forced.is_err(), "{forced:?}");
}

#[tokio::test]
async fn listings_continue_after_the_last_item() {
    let app = app().await;
    let shop = app.shop().await;
    let service = app.service(&shop, Service::default()).await;
    let first = app.booked(&shop, service, at(10, 0)).await;
    let second = app.booked(&shop, service, at(12, 0)).await;
    let owner = app.owner_token(&shop).await;
    let base = format!(
        "/admin/tenants/{}/bookings?from={}&to={}",
        shop.tenant,
        at(0, 0),
        at(23, 0)
    );
    let ids = |reply: &Reply| -> Vec<Uuid> {
        reply
            .body
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["id"].as_str().unwrap().parse().unwrap())
            .collect()
    };
    assert_eq!(ids(&app.get(&base, &owner).await), [first, second]);
    let rest = app.get(&format!("{base}&after={first}"), &owner).await;
    assert_eq!(ids(&rest), [second]);
}
