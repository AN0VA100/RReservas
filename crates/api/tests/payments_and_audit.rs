#![allow(clippy::unwrap_used, clippy::expect_used)]
//! SPEC §11 #3, #4, #7, #14 y #18 (pagos, reembolsos y auditoría) contra PostgreSQL real.
//! Ejecutar con `scripts/with_test_db.sh cargo test --workspace`.

mod common;

use std::{sync::Arc, time::Duration};

use api::{AppState, Zones, router};
use application::{booking::LegalDocuments, ports::ProviderOutcome};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use common::*;
use domain::{Clp, PaymentId, rbac::Role};
use infrastructure::{
    audit::{ChainBreak, verify_all, verify_audit_chain},
    payments::mock::{MockPaymentProvider, MockWebhook},
    store::PgAuthStore,
};
use jiff::{SignedDuration, Timestamp, civil, tz::TimeZone};
use serde_json::{Value, json};
use tokio::task::JoinSet;
use uuid::Uuid;

struct Fixture {
    app: App,
    provider: Arc<MockPaymentProvider>,
    tenant: Uuid,
    slug: String,
    service: Uuid,
    owner: Member,
    staff: Member,
}

/// Una reserva hecha por un invitado.
struct Booked {
    id: Uuid,
    token: String,
}

/// Instante local de Santiago dentro de diez días.
fn at(hour: i8) -> Timestamp {
    let tz = TimeZone::get("America/Santiago").unwrap();
    let day = Timestamp::now()
        .to_zoned_datetime(tz.clone())
        .date()
        .checked_add(jiff::Span::new().days(10))
        .unwrap();
    day.to_datetime(civil::time(hour, 0, 0, 0))
        .to_zoned_datetime(tz)
        .unwrap()
        .timestamp()
}

/// Local publicado con un profesional y un servicio de $20.000 con abono del 30 %.
async fn fixture() -> Fixture {
    let runtime = pool("DATABASE_URL", 12).await;
    let provider = mock_provider();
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
        "UPDATE tenants SET is_published = true, onboarding_status = 'published' WHERE id = $1",
        tenant,
    )
    .await;
    let owner = app.member(tenant, Role::Owner, true).await;
    let staff = app.member(tenant, Role::Staff, true).await;
    let (service, resource) = (Uuid::new_v4(), Uuid::new_v4());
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
    sqlx::query(
        "INSERT INTO services (id, tenant_id, name, duration_mode, min_duration_min,
             max_duration_min, step_min, price_clp, deposit_type, deposit_value)
         VALUES ($1, $2, 'Servicio', 'fixed', 60, 60, 60, 20000, 'percentage', 30)",
    )
    .bind(service)
    .bind(tenant)
    .execute(&app.admin)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO service_resource_requirements (id, tenant_id, service_id, resource_type)
         VALUES (gen_random_uuid(), $1, $2, 'professional')",
    )
    .bind(tenant)
    .bind(service)
    .execute(&app.admin)
    .await
    .unwrap();
    Fixture {
        provider,
        tenant,
        slug: format!("t-{}", tenant.simple()),
        service,
        owner,
        staff,
        app,
    }
}

impl Fixture {
    async fn book_as(&self, hour: i8, mode: &str, token: Option<&str>) -> Booked {
        let mut body = json!({
            "service_id": self.service,
            "start_at": at(hour).to_string(),
            "payment_mode": mode,
            "consents": { "payment_non_refundable": "borrador-2" },
        });
        if token.is_none() {
            body["guest"] = json!({ "full_name": "Ana Secreta", "email": "ana@example.cl" });
        }
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/tenants/{}/bookings", self.slug))
            .header(header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", Uuid::new_v4().to_string());
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let reply = self
            .app
            .send(request.body(Body::from(body.to_string())).unwrap())
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        Booked {
            id: reply.body["id"].as_str().unwrap().parse().unwrap(),
            token: reply.body["manage_token"].as_str().unwrap().to_owned(),
        }
    }

    async fn book(&self, hour: i8) -> Booked {
        self.book_as(hour, "deposit", None).await
    }

    async fn manage(&self, booked: &Booked, action: &str) -> Reply {
        let path = format!("/manage/{}/{action}", booked.token);
        self.app.post(&path, None, json!({})).await
    }

    async fn checkout(&self, booked: &Booked) -> PaymentId {
        let reply = self.manage(booked, "payment").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        PaymentId::from_uuid(reply.body["payment_id"].as_str().unwrap().parse().unwrap())
    }

    async fn deliver_to(&self, tenant: Uuid, hook: &MockWebhook) -> Reply {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/webhooks/mock/{tenant}"))
            .header("x-mock-signature", &hook.signature)
            .body(Body::from(hook.body.clone()))
            .unwrap();
        self.app.send(request).await
    }

    async fn deliver(&self, hook: &MockWebhook) -> String {
        let reply = self.deliver_to(self.tenant, hook).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["result"].as_str().unwrap().to_owned()
    }

    fn approval(&self, payment: PaymentId) -> MockWebhook {
        self.provider
            .settle(payment, ProviderOutcome::Approved)
            .unwrap()
    }

    /// Reserva con su pago ya acreditado.
    async fn paid(&self, hour: i8, mode: &str) -> Booked {
        let booked = self.book_as(hour, mode, None).await;
        let payment = self.checkout(&booked).await;
        assert_eq!(self.deliver(&self.approval(payment)).await, "applied");
        booked
    }

    async fn lapse(&self, booking: Uuid) {
        self.app
            .execute(
                "UPDATE bookings SET hold_expires_at = now() - interval '1 minute' WHERE id = $1",
                booking,
            )
            .await;
    }

    /// `estado_reserva/estado_pago/reembolsos`.
    async fn state(&self, booking: Uuid) -> String {
        sqlx::query_scalar(
            "SELECT concat_ws('/', b.status,
                 (SELECT string_agg(p.status, ',') FROM payments p WHERE p.booking_id = b.id),
                 coalesce((SELECT string_agg(r.reason || ':' || r.status, ',')
                             FROM refund_records r WHERE r.booking_id = b.id), '-'))
               FROM bookings b WHERE b.id = $1",
        )
        .bind(booking)
        .fetch_one(&self.app.admin)
        .await
        .unwrap()
    }

    async fn count(&self, table_and_filter: &str) -> i64 {
        self.app
            .scalar(
                &format!("SELECT count(*) FROM {table_and_filter}"),
                self.tenant,
            )
            .await
    }

    async fn owner_token(&self) -> String {
        self.app
            .enroll(&self.owner.email, "staff", Some(self.tenant))
            .await
            .token
    }

    async fn staff_token(&self) -> String {
        self.app
            .login(&self.staff.email, "staff", Some(self.tenant))
            .await
            .token()
    }

    async fn admin_post(&self, token: &str, path: &str, body: Value) -> Reply {
        let path = format!("/admin/tenants/{}/{path}", self.tenant);
        self.app.post(&path, Some(token), body).await
    }
}

// ── Webhooks ────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_webhook_is_applied_exactly_once() {
    let f = fixture().await;
    let booked = f.book(10).await;
    let payment = f.checkout(&booked).await;
    // Reabrir el cobro no crea un segundo pago.
    assert_eq!(f.checkout(&booked).await, payment);
    let hook = f.approval(payment);

    let mut tasks = JoinSet::new();
    for _ in 0..8 {
        let router = f.app.router.clone();
        let (tenant, hook) = (f.tenant, hook.clone());
        tasks.spawn(async move {
            let request = Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/webhooks/mock/{tenant}"))
                .header("x-mock-signature", hook.signature)
                .body(Body::from(hook.body))
                .unwrap();
            let response = tower::ServiceExt::oneshot(router, request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
                .await
                .unwrap();
            serde_json::from_slice::<Value>(&bytes).unwrap()["result"]
                .as_str()
                .unwrap()
                .to_owned()
        });
    }
    let mut results = tasks.join_all().await;
    results.sort();
    assert_eq!(results[0], "applied");
    assert!(results[1..].iter().all(|r| r == "duplicate"), "{results:?}");

    assert_eq!(f.state(booked.id).await, "confirmed/paid/-");
    assert_eq!(
        f.count("payment_webhook_events WHERE tenant_id = $1").await,
        1
    );
    assert_eq!(
        f.count("audit_events WHERE tenant_id = $1 AND action = 'payment.paid'")
            .await,
        1
    );
    assert_eq!(
        f.count("outbox_jobs WHERE tenant_id = $1 AND job_type = 'booking.confirmed'")
            .await,
        1
    );
}

#[tokio::test]
async fn webhooks_change_nothing_unless_authentic_and_consistent() {
    let f = fixture().await;
    let booked = f.book(10).await;
    let payment = f.checkout(&booked).await;

    // El proveedor aún no resuelve: no se registra el evento.
    let pending = f
        .provider
        .settle(payment, ProviderOutcome::Pending)
        .unwrap();
    assert_eq!(f.deliver(&pending).await, "pending");

    let good = f.approval(payment);
    let forged = MockWebhook {
        signature: "0".repeat(64),
        ..good.clone()
    };
    let reply = f.deliver_to(f.tenant, &forged).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.body);
    // El aviso de un local no sirve en otro.
    let other = f.app.tenant().await;
    let reply = f.deliver_to(other, &good).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.body);
    assert_eq!(f.state(booked.id).await, "pending_payment/initiated/-");
    assert_eq!(
        f.count("payment_webhook_events WHERE tenant_id = $1").await,
        0
    );

    let short = f
        .provider
        .settle_amount(payment, Clp::new(1).unwrap(), ProviderOutcome::Approved)
        .unwrap();
    assert_eq!(f.deliver(&short).await, "ignored");
    assert_eq!(f.state(booked.id).await, "pending_payment/initiated/-");

    // Rechazo y reintento sobre el mismo pago.
    let rejected = f
        .provider
        .settle(payment, ProviderOutcome::Rejected)
        .unwrap();
    assert_eq!(f.deliver(&rejected).await, "applied");
    assert_eq!(f.state(booked.id).await, "pending_payment/failed/-");
    assert_eq!(f.deliver(&f.approval(payment)).await, "applied");
    assert_eq!(f.state(booked.id).await, "confirmed/paid/-");

    // Un segundo cargo aprobado queda para revisión, sin tocar nada.
    assert_eq!(f.deliver(&f.approval(payment)).await, "ignored");
    assert_eq!(f.state(booked.id).await, "confirmed/paid/-");
    assert_eq!(
        f.count("audit_events WHERE tenant_id = $1 AND action = 'payment.duplicate_charge'")
            .await,
        1
    );
}

// ── #3: pago tardío ─────────────────────────────────────────────────────────

#[tokio::test]
async fn a_late_payment_recovers_a_free_slot_without_charging_twice() {
    let f = fixture().await;
    let booked = f.book(10).await;
    let payment = f.checkout(&booked).await;
    f.lapse(booked.id).await;
    f.app.state.hold_expiry.run_once().await.unwrap();
    assert_eq!(f.state(booked.id).await, "expired/initiated/-");

    assert_eq!(f.deliver(&f.approval(payment)).await, "applied");
    assert_eq!(f.state(booked.id).await, "confirmed/paid/-");
    assert_eq!(f.count("payments WHERE tenant_id = $1").await, 1);
    assert_eq!(
        f.count("booking_allocations WHERE tenant_id = $1 AND holds_slot")
            .await,
        1
    );
}

#[tokio::test]
async fn a_late_payment_for_a_taken_slot_requires_a_refund() {
    let f = fixture().await;
    let late = f.book(10).await;
    let payment = f.checkout(&late).await;
    f.lapse(late.id).await;
    let winner = f.book(10).await;

    assert_eq!(f.deliver(&f.approval(payment)).await, "applied");
    assert_eq!(
        f.state(late.id).await,
        "expired_refund_required/paid/late_payment_slot_taken:required"
    );
    // La nueva cita sigue intacta y es la única que ocupa la hora.
    assert!(f.state(winner.id).await.starts_with("pending_payment"));
    assert_eq!(
        f.app
            .scalar(
                "SELECT count(*) FROM booking_allocations WHERE booking_id = $1 AND holds_slot",
                winner.id,
            )
            .await,
        1
    );
    assert_eq!(
        f.count("booking_allocations WHERE tenant_id = $1 AND holds_slot")
            .await,
        1
    );
    assert_eq!(
        f.count("outbox_jobs WHERE tenant_id = $1 AND job_type = 'payment.late_slot_taken'")
            .await,
        1
    );
    assert_eq!(
        f.count("audit_events WHERE tenant_id = $1 AND action = 'payment.late_slot_taken'")
            .await,
        1
    );
}

#[tokio::test]
async fn a_blackout_placed_after_expiry_also_counts_as_taken() {
    let f = fixture().await;
    let late = f.book(10).await;
    let payment = f.checkout(&late).await;
    f.lapse(late.id).await;
    sqlx::query(
        "INSERT INTO blackouts (id, tenant_id, blocked_range)
         VALUES (gen_random_uuid(), $1, tstzrange($2::timestamptz, $3::timestamptz))",
    )
    .bind(f.tenant)
    .bind(at(10).to_string())
    .bind(at(11).to_string())
    .execute(&f.app.admin)
    .await
    .unwrap();
    assert_eq!(f.deliver(&f.approval(payment)).await, "applied");
    assert_eq!(
        f.state(late.id).await,
        "expired_refund_required/paid/late_payment_slot_taken:required"
    );
}

// ── #4: retención total ─────────────────────────────────────────────────────

#[tokio::test]
async fn a_client_cancellation_forfeits_deposit_and_full_payments() {
    let f = fixture().await;
    for (hour, mode, amount) in [(10, "deposit", 6000_i64), (12, "full", 20000)] {
        let booked = f.paid(hour, mode).await;
        let reply = f.manage(&booked, "cancel").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        assert_eq!(f.state(booked.id).await, "cancelled_by_client/forfeited/-");
        assert_eq!(
            f.app
                .scalar(
                    "SELECT amount_clp FROM payments
                      WHERE booking_id = $1 AND forfeited_at IS NOT NULL",
                    booked.id,
                )
                .await,
            amount
        );
        let reply = f.manage(&booked, "refund").await;
        assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.body);
    }
    assert_eq!(f.count("refund_records WHERE tenant_id = $1").await, 0);
    assert_eq!(
        f.count("booking_allocations WHERE tenant_id = $1 AND holds_slot")
            .await,
        0
    );
}

#[tokio::test]
async fn a_no_show_forfeits_deposit_and_full_payments() {
    let f = fixture().await;
    let staff = f.staff_token().await;
    for (hour, mode) in [(10, "deposit"), (12, "full")] {
        let booked = f.paid(hour, mode).await;
        let path = format!("bookings/{}/no-show", booked.id);
        // Antes de la hora no se puede declarar una inasistencia.
        let early = f.admin_post(&staff, &path, json!({})).await;
        assert_eq!(early.status, StatusCode::CONFLICT, "{}", early.body);
        f.app
            .execute(
                "UPDATE bookings SET requested_start_at = now() - interval '2 hours',
                     requested_end_at = now() - interval '1 hour' WHERE id = $1",
                booked.id,
            )
            .await;
        let reply = f.admin_post(&staff, &path, json!({})).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        assert_eq!(f.state(booked.id).await, "no_show/forfeited/-");
    }
    assert_eq!(f.count("refund_records WHERE tenant_id = $1").await, 0);
}

#[tokio::test]
async fn money_arriving_after_the_client_cancelled_is_forfeited() {
    let f = fixture().await;
    let booked = f.book(10).await;
    let payment = f.checkout(&booked).await;
    let reply = f.manage(&booked, "cancel").await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(f.deliver(&f.approval(payment)).await, "applied");
    assert_eq!(f.state(booked.id).await, "cancelled_by_client/forfeited/-");
}

// ── #7: anulación del local ─────────────────────────────────────────────────

#[tokio::test]
async fn a_tenant_cancellation_keeps_credit_or_refunds_but_never_both() {
    let f = fixture().await;
    let owner = f.owner_token().await;
    let staff = f.staff_token().await;
    let keeps = f.paid(10, "deposit").await;
    let refunds = f.paid(12, "full").await;
    for booked in [&keeps, &refunds] {
        // Con la cita vigente no hay devolución.
        assert_eq!(
            f.manage(booked, "refund").await.status,
            StatusCode::CONFLICT
        );
        let path = format!("bookings/{}/cancel-by-tenant", booked.id);
        let denied = f.admin_post(&staff, &path, json!({})).await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.body);
        let reply = f.admin_post(&owner, &path, json!({})).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        assert_eq!(f.state(booked.id).await, "cancelled_by_tenant/paid/-");
    }
    // Las asignaciones se liberan pero se conservan: el `staff` asignado sigue viéndolas.
    assert_eq!(
        f.count(
            "booking_allocations WHERE tenant_id = $1 AND released_reason = 'cancelled_by_tenant'"
        )
        .await,
        2
    );
    let path = format!("/admin/tenants/{}/bookings/{}", f.tenant, keeps.id);
    assert_eq!(f.app.get(&path, &staff).await.status, StatusCode::OK);

    // Conservar el crédito: el cliente pide y el local confirma.
    let request = f
        .app
        .post(
            &format!("/manage/{}/reschedule-requests", keeps.token),
            None,
            json!({ "start_at": at(15).to_string() }),
        )
        .await;
    assert_eq!(request.status, StatusCode::CREATED, "{}", request.body);
    assert_eq!(request.body["origin"], "tenant_cancelled_recovery");
    let rid = request.body["id"].as_str().unwrap();
    let approved = f
        .admin_post(
            &staff,
            &format!("reschedule-requests/{rid}/approve"),
            json!({}),
        )
        .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    assert_eq!(f.state(keeps.id).await, "confirmed/paid/-");
    assert_eq!(
        f.manage(&keeps, "refund").await.status,
        StatusCode::CONFLICT
    );

    // Pedir el dinero: excluye reagendar.
    let requested = f.manage(&refunds, "refund").await;
    assert_eq!(requested.status, StatusCode::CREATED, "{}", requested.body);
    assert_eq!(
        f.state(refunds.id).await,
        "cancelled_by_tenant/paid/tenant_cancelled:pending"
    );
    assert_eq!(
        f.manage(&refunds, "refund").await.status,
        StatusCode::CONFLICT
    );
    let late = f
        .app
        .post(
            &format!("/manage/{}/reschedule-requests", refunds.token),
            None,
            json!({ "start_at": at(16).to_string() }),
        )
        .await;
    assert_eq!(late.status, StatusCode::CONFLICT, "{}", late.body);

    let refund = requested.body["refund_id"].as_str().unwrap();
    let path = format!("refunds/{refund}/mark-processed");
    let body = json!({ "provider_refund_id": "trx-1", "notes": "transferencia" });
    let denied = f.admin_post(&staff, &path, body.clone()).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.body);
    let done = f.admin_post(&owner, &path, body.clone()).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(done.body["status"], "processed");
    assert_eq!(done.body["amount_clp"], 20000);
    assert_eq!(
        f.state(refunds.id).await,
        "cancelled_by_tenant/refunded/tenant_cancelled:processed"
    );
    let again = f.admin_post(&owner, &path, body).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
}

// ── #14 y RBAC de finanzas ──────────────────────────────────────────────────

#[tokio::test]
async fn finance_routes_require_a_manager_with_mfa_and_have_no_manual_refunds() {
    let f = fixture().await;
    f.paid(10, "deposit").await;
    let staff = f.staff_token().await;
    let weak = f
        .app
        .login(&f.owner.email, "staff", Some(f.tenant))
        .await
        .token();
    for path in ["payments", "refunds"] {
        let path = format!("/admin/tenants/{}/{path}", f.tenant);
        let denied = f.app.get(&path, &staff).await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.body);
        let no_mfa = f.app.get(&path, &weak).await;
        assert_eq!(no_mfa.error(), "mfa_required", "{}", no_mfa.body);
    }
    let owner = f.owner_token().await;
    let listed = f
        .app
        .get(&format!("/admin/tenants/{}/payments", f.tenant), &owner)
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(listed.body.as_array().unwrap().len(), 1);
    let other = f.app.tenant().await;
    let foreign = f
        .app
        .get(&format!("/admin/tenants/{other}/payments"), &owner)
        .await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN, "{}", foreign.body);
    let manual = f
        .admin_post(&owner, "refunds/manual-adjustment", json!({}))
        .await;
    assert_eq!(manual.status, StatusCode::NOT_FOUND, "{}", manual.body);
}

// ── Enlace de gestión y cuenta global ───────────────────────────────────────

#[tokio::test]
async fn the_manage_link_opens_one_booking_only() {
    let f = fixture().await;
    let booked = f.paid(10, "deposit").await;
    let path = format!("/manage/{}", booked.token);
    let view = f.app.call(Method::GET, &path, None, None, None).await;
    assert_eq!(view.status, StatusCode::OK, "{}", view.body);
    assert_eq!(view.body["id"], booked.id.to_string());
    assert_eq!(view.body["payment_status"], "paid");
    for wrong in ["0".repeat(64), "corto".to_owned(), "z".repeat(64)] {
        let reply = f
            .app
            .call(Method::GET, &format!("/manage/{wrong}"), None, None, None)
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.body);
    }
    // En la base solo está el hash.
    assert_eq!(
        f.app
            .scalar(
                "SELECT length(manage_token_hash)::bigint FROM bookings WHERE id = $1",
                booked.id,
            )
            .await,
        32
    );

    let request = f
        .app
        .post(
            &format!("{path}/reschedule-requests"),
            None,
            json!({ "start_at": at(15).to_string() }),
        )
        .await;
    assert_eq!(request.status, StatusCode::CREATED, "{}", request.body);
    let rid = request.body["id"].as_str().unwrap();
    let other = f.book(12).await;
    let stolen = f
        .app
        .call(
            Method::DELETE,
            &format!("/manage/{}/reschedule-requests/{rid}", other.token),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(stolen.status, StatusCode::NOT_FOUND, "{}", stolen.body);
    let withdrawn = f
        .app
        .call(
            Method::DELETE,
            &format!("{path}/reschedule-requests/{rid}"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(
        withdrawn.status,
        StatusCode::NO_CONTENT,
        "{}",
        withdrawn.body
    );
}

#[tokio::test]
async fn customers_claim_and_manage_only_their_own_bookings() {
    let f = fixture().await;
    let mine = f.paid(10, "deposit").await;
    let email = f.app.register().await;
    let customer = f.app.login(&email, "customer", None).await.token();
    let stranger_email = f.app.register().await;
    let stranger = f.app.login(&stranger_email, "customer", None).await.token();

    let claim = json!({ "manage_token": mine.token });
    let claimed = f
        .app
        .post("/me/bookings/claim", Some(&customer), claim.clone())
        .await;
    assert_eq!(claimed.status, StatusCode::OK, "{}", claimed.body);
    // Repetir es inocuo; otra cuenta no se la puede llevar.
    let repeat = f
        .app
        .post("/me/bookings/claim", Some(&customer), claim.clone())
        .await;
    assert_eq!(repeat.status, StatusCode::OK, "{}", repeat.body);
    let theft = f
        .app
        .post("/me/bookings/claim", Some(&stranger), claim)
        .await;
    assert_eq!(theft.status, StatusCode::CONFLICT, "{}", theft.body);

    let list = f.app.get("/me/bookings", &customer).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    assert_eq!(list.body.as_array().unwrap().len(), 1);
    assert_eq!(list.body[0]["id"], mine.id.to_string());
    let empty = f.app.get("/me/bookings", &stranger).await;
    assert_eq!(empty.body, json!([]));

    let base = format!("/me/bookings/{}", mine.id);
    let proposal = json!({ "start_at": at(15).to_string() });
    let foreign = f
        .app
        .post(
            &format!("{base}/reschedule-requests"),
            Some(&stranger),
            proposal.clone(),
        )
        .await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{}", foreign.body);
    let request = f
        .app
        .post(
            &format!("{base}/reschedule-requests"),
            Some(&customer),
            proposal,
        )
        .await;
    assert_eq!(request.status, StatusCode::CREATED, "{}", request.body);
    let rid = request.body["id"].as_str().unwrap();
    let withdrawn = f
        .app
        .call(
            Method::DELETE,
            &format!("{base}/reschedule-requests/{rid}"),
            Some(&customer),
            None,
            None,
        )
        .await;
    assert_eq!(
        withdrawn.status,
        StatusCode::NO_CONTENT,
        "{}",
        withdrawn.body
    );
    let cancelled = f
        .app
        .post(&format!("{base}/cancel"), Some(&customer), json!({}))
        .await;
    assert_eq!(cancelled.status, StatusCode::OK, "{}", cancelled.body);
    assert_eq!(f.state(mine.id).await, "cancelled_by_client/forfeited/-");

    // Reservar con sesión y pagar desde la cuenta.
    let signed = f.book_as(12, "deposit", Some(&customer)).await;
    let checkout = f
        .app
        .post(
            &format!("/me/bookings/{}/payment", signed.id),
            Some(&customer),
            json!({}),
        )
        .await;
    assert_eq!(checkout.status, StatusCode::OK, "{}", checkout.body);
    assert_eq!(checkout.body["amount_clp"], 6000);
}

// ── #18: verificador de la cadena ───────────────────────────────────────────

/// Altera como lo haría quien controla la base: sin disparadores, solo en esta sesión.
async fn tamper(f: &Fixture, sql: &str) {
    let mut tx = f.app.admin.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    let done = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(format!("tenant:{}", f.tenant))
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(done.rows_affected(), 1, "{sql}");
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn the_chain_verifier_detects_every_kind_of_corruption() {
    let f = fixture().await;
    for hour in [9, 11, 13] {
        f.paid(hour, "deposit").await;
    }
    let scope = format!("tenant:{}", f.tenant);
    let verify = || async { verify_audit_chain(&f.app.runtime, &scope).await.unwrap() };
    let events = f.count("audit_events WHERE tenant_id = $1").await;
    assert!(events >= 3);
    assert_eq!(verify().await, Ok(events));
    // La cadena de plataforma también es íntegra.
    assert!(
        verify_audit_chain(&f.app.runtime, "platform")
            .await
            .unwrap()
            .is_ok()
    );

    let at_seq = |set: &str, seq: i64| {
        format!("UPDATE audit_events SET {set} WHERE scope_key = $1 AND seq_num = {seq}")
    };
    tamper(&f, &at_seq("action = 'payment.otra'", 2)).await;
    assert_eq!(verify().await, Err(ChainBreak::EntryHash { seq_num: 2 }));
    tamper(&f, &at_seq("action = 'payment.paid'", 2)).await;
    assert_eq!(verify().await, Ok(events));

    tamper(&f, &at_seq("metadata = '{\"b\": 1, \"aa\": 2}'", 1)).await;
    assert_eq!(verify().await, Err(ChainBreak::EntryHash { seq_num: 1 }));
    tamper(&f, &at_seq("metadata = '{}'", 1)).await;

    tamper(&f, &at_seq("prev_hash = '\\x00'", 2)).await;
    assert_eq!(verify().await, Err(ChainBreak::PrevHash { seq_num: 2 }));

    // Borrar el último eslabón se nota contra la cabeza; uno intermedio, por el salto.
    let delete =
        |seq: i64| format!("DELETE FROM audit_events WHERE scope_key = $1 AND seq_num = {seq}");
    tamper(&f, &delete(2)).await;
    assert_eq!(
        verify().await,
        Err(ChainBreak::Gap {
            expected: 2,
            found: 3
        })
    );
    let other = fixture().await;
    other.paid(10, "deposit").await;
    let other_scope = format!("tenant:{}", other.tenant);
    let length = other.count("audit_events WHERE tenant_id = $1").await;
    tamper(&other, &delete(length)).await;
    assert_eq!(
        verify_audit_chain(&other.app.runtime, &other_scope)
            .await
            .unwrap(),
        Err(ChainBreak::Head {
            expected: length,
            found: length - 1
        })
    );
}

#[tokio::test]
async fn an_external_anchor_reveals_a_chain_rewritten_whole() {
    let f = fixture().await;
    f.paid(9, "deposit").await;
    f.paid(11, "deposit").await;
    let scope = format!("tenant:{}", f.tenant);
    let anchors = common::storage();
    let pass = verify_all(&f.app.runtime, anchors.as_ref()).await.unwrap();
    assert!(pass.broken.iter().all(|(s, _)| *s != scope));

    // Coherente por dentro: sin el último evento y con la cabeza corregida.
    let last = f.count("audit_events WHERE tenant_id = $1").await;
    tamper(
        &f,
        &format!("DELETE FROM audit_events WHERE scope_key = $1 AND seq_num = {last}"),
    )
    .await;
    tamper(
        &f,
        "UPDATE audit_chain_heads h SET last_seq = e.seq_num, last_hash = e.entry_hash
           FROM (SELECT * FROM audit_events WHERE scope_key = $1
                  ORDER BY seq_num DESC LIMIT 1) e
          WHERE h.scope_key = $1",
    )
    .await;
    assert!(
        verify_audit_chain(&f.app.runtime, &scope)
            .await
            .unwrap()
            .is_ok()
    );
    let pass = verify_all(&f.app.runtime, anchors.as_ref()).await.unwrap();
    let found = pass.broken.iter().find(|(s, _)| *s == scope);
    assert!(
        matches!(found, Some((_, ChainBreak::Anchor { .. }))),
        "{found:?}"
    );
}
