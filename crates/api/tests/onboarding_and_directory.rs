#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Fase 5: onboarding, publicación, integrantes, proyector y directorio público.
//! SPEC §11 #9, #14 y #16. Ejecutar con `scripts/with_test_db.sh cargo test --workspace`.

mod common;

use std::{sync::Arc, time::Duration};

use api::{AppState, Zones, router};
use application::booking::LegalDocuments;
use axum::http::{Method, StatusCode};
use common::*;
use domain::rbac::Role;
use infrastructure::store::PgAuthStore;
use jiff::{Span, Timestamp, tz::TimeZone};
use serde_json::{Value, json};
use uuid::Uuid;

const DPA: &str = "borrador-2";

async fn app() -> App {
    let runtime = pool("DATABASE_URL", 8).await;
    let state = Arc::new(
        AppState::new(
            runtime.clone(),
            PgAuthStore::with_version_ttl(runtime.clone(), Duration::from_secs(30)),
            toolkit(),
            jiff::SignedDuration::from_hours(24),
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

/// Una comuna irrepetible aísla las búsquedas de cada prueba.
fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn expect(reply: &Reply, status: StatusCode, error: &str) {
    assert_eq!(
        (reply.status, reply.error()),
        (status, error),
        "{}",
        reply.body
    );
}

/// Día de la semana (0 = domingo) en Santiago dentro de `days` días.
fn weekday(days: i32) -> i16 {
    let tz = TimeZone::get("America/Santiago").unwrap();
    let date = Timestamp::now()
        .to_zoned_datetime(tz)
        .date()
        .checked_add(Span::new().days(days))
        .unwrap();
    i16::from(date.weekday().to_sunday_zero_offset())
}

/// Sesión `staff` de un local con segundo factor.
struct Staff {
    tenant: Uuid,
    account: Uuid,
    email: String,
    token: String,
    cookie: String,
}

impl Staff {
    fn path(&self, rest: &str) -> String {
        format!("/admin/tenants/{}{rest}", self.tenant)
    }
}

impl App {
    async fn put(&self, path: &str, token: &str, body: Value) -> Reply {
        self.call(Method::PUT, path, Some(token), None, Some(body))
            .await
    }

    async fn patch(&self, path: &str, token: &str, body: Value) -> Reply {
        self.call(Method::PATCH, path, Some(token), None, Some(body))
            .await
    }

    async fn public(&self, path: &str) -> Reply {
        self.call(Method::GET, path, None, None, None).await
    }

    /// Alta de una cuenta con TOTP y de su local por la API.
    async fn signup(&self) -> Staff {
        let (email, account) = self.account().await;
        let customer = self.enroll(&email, "customer", None).await;
        let created = self
            .post(
                "/tenants",
                Some(&customer.token),
                json!({ "name": "Estudio Nuevo", "slug": unique("s"), "category": "tattoo_studio" }),
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let tenant: Uuid = created.body["id"].as_str().unwrap().parse().unwrap();

        let login = self.login(&email, "staff", Some(tenant)).await;
        let challenge = login.body["challenge"].as_str().unwrap().to_owned();
        let answered = self
            .post(
                "/auth/mfa/challenge",
                None,
                json!({ "challenge": challenge,
                        "factor": { "method": "recovery", "code": customer.recovery[0] } }),
            )
            .await;
        Staff {
            tenant,
            account,
            email,
            token: answered.token(),
            cookie: answered.cookie.unwrap(),
        }
    }

    async fn enrolled_member(&self, tenant: Uuid, role: Role) -> (Member, Enrolled) {
        let member = self.member(tenant, role, false).await;
        let session = self.enroll(&member.email, "staff", Some(tenant)).await;
        (member, session)
    }

    async fn created(&self, staff: &Staff, path: &str, body: Value) -> Uuid {
        let reply = self.post(&staff.path(path), Some(&staff.token), body).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{path}: {}", reply.body);
        reply.body["id"].as_str().unwrap().parse().unwrap()
    }

    async fn profile(&self, staff: &Staff, slug: &str, commune: &str) -> Reply {
        self.put(
            &staff.path("/profile"),
            &staff.token,
            json!({ "name": "Tinta Austral", "slug": slug, "category": "tattoo_studio",
                    "description": "Tatuajes de línea fina", "address": "Av. Italia 1000",
                    "commune": commune, "region": "Metropolitana",
                    "location": { "lat": -33.45, "lng": -70.62 },
                    "timezone": "America/Santiago" }),
        )
        .await
    }

    /// Todo lo que pide el checklist, por la API.
    async fn complete_onboarding(&self, staff: &Staff, slug: &str, commune: &str) {
        assert_eq!(
            self.profile(staff, slug, commune).await.status,
            StatusCode::OK
        );
        let accepted = self
            .post(
                &staff.path("/dpa/accept"),
                Some(&staff.token),
                json!({ "version": DPA }),
            )
            .await;
        assert_eq!(accepted.status, StatusCode::NO_CONTENT, "{}", accepted.body);
        let saved = self
            .put(
                &staff.path("/integrations/mock"),
                &staff.token,
                json!({ "credentials": { "api_key": "llave-muy-secreta" },
                        "webhook_secret": "secreto-de-avisos" }),
            )
            .await;
        assert_eq!(saved.status, StatusCode::NO_CONTENT, "{}", saved.body);
        let verified = self
            .post(
                &staff.path("/integrations/mock/verify"),
                Some(&staff.token),
                json!({}),
            )
            .await;
        assert_eq!(verified.body["status"], "verified", "{}", verified.body);

        let resource = self
            .created(
                staff,
                "/resources",
                json!({ "resource_type": "station", "public_name": "Camilla",
                        "allocation_mode": "exclusive" }),
            )
            .await;
        let service = self
            .created(
                staff,
                "/services",
                json!({ "name": "Tatuaje pequeño", "duration_mode": "fixed",
                        "min_duration_min": 60, "max_duration_min": 60, "step_min": 60,
                        "price_clp": 40000, "deposit_type": "percentage", "deposit_value": 30 }),
            )
            .await;
        self.created(
            staff,
            "/requirements",
            json!({ "service_id": service, "resource_type": "station", "resource_id": resource }),
        )
        .await;
        for day in 0..7 {
            self.created(
                staff,
                "/availability-rules",
                json!({ "rule_type": "open_window", "day_of_week": day,
                        "local_start": "00:00:00", "local_end": "23:00:00" }),
            )
            .await;
        }
    }

    /// Local publicado sembrado directo, con reglas solo en los días indicados.
    async fn listed_shop(&self, commune: &str, days: &[i16]) -> (Uuid, String) {
        let tenant = self.tenant().await;
        let slug = format!("t-{}", tenant.simple());
        sqlx::query(
            "UPDATE tenants SET is_published = true, onboarding_status = 'published',
                    commune = $2 WHERE id = $1",
        )
        .bind(tenant)
        .bind(commune)
        .execute(&self.admin)
        .await
        .unwrap();
        let resource = Uuid::new_v4();
        let service = Uuid::new_v4();
        for (sql, id) in [
            (
                "INSERT INTO resources (id, tenant_id, resource_type, public_name,
                     allocation_mode) VALUES ($1, $2, 'chair', 'Silla', 'exclusive')",
                resource,
            ),
            (
                "INSERT INTO services (id, tenant_id, name, duration_mode, min_duration_min,
                     max_duration_min, price_clp, deposit_type, deposit_value)
                 VALUES ($1, $2, 'Corte de pelo', 'fixed', 60, 60, 10000, 'percentage', 30)",
                service,
            ),
        ] {
            sqlx::query(sql)
                .bind(id)
                .bind(tenant)
                .execute(&self.admin)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO service_resource_requirements (id, tenant_id, service_id, resource_type)
             VALUES (gen_random_uuid(), $1, $2, 'chair')",
        )
        .bind(tenant)
        .bind(service)
        .execute(&self.admin)
        .await
        .unwrap();
        for day in days {
            sqlx::query(
                "INSERT INTO availability_rules (id, tenant_id, rule_type, day_of_week,
                     local_start, local_end)
                 VALUES (gen_random_uuid(), $1, 'open_window', $2, '00:00', '23:00')",
            )
            .bind(tenant)
            .bind(day)
            .execute(&self.admin)
            .await
            .unwrap();
        }
        (tenant, slug)
    }

    async fn job_status(&self, tenant: Uuid) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT status FROM outbox_jobs
              WHERE tenant_id = $1 AND job_type = 'availability.recompute'",
        )
        .bind(tenant)
        .fetch_all(&self.admin)
        .await
        .unwrap()
    }

    /// Adelanta el *debounce* y proyecta hasta dejar el job del local hecho. Otra prueba en
    /// paralelo puede tomarlo: por eso se espera el estado y no el resultado de la pasada.
    async fn project(&self, tenant: Uuid) {
        for _ in 0..200 {
            self.execute(
                "UPDATE outbox_jobs SET run_at = now() WHERE tenant_id = $1 AND status = 'pending'",
                tenant,
            )
            .await;
            self.state.availability.run_once().await.unwrap();
            if self.job_status(tenant).await == ["done"] {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "el proyector no terminó: {:?}",
            self.job_status(tenant).await
        );
    }

    async fn open_days(&self, tenant: Uuid) -> i64 {
        self.scalar(
            "SELECT count(*) FROM tenant_next_availability
              WHERE tenant_id = $1 AND has_available_slot",
            tenant,
        )
        .await
    }

    async fn slugs(&self, query: &str) -> Vec<String> {
        let reply = self.public(&format!("/directory/tenants?{query}")).await;
        assert_eq!(reply.status, StatusCode::OK, "{query}: {}", reply.body);
        reply
            .body
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["slug"].as_str().unwrap().to_owned())
            .collect()
    }
}

fn keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

// ── Alta, publicación y directorio ──────────────────────────────────────────

#[tokio::test]
async fn signup_needs_mfa_and_a_free_valid_slug() {
    let app = app().await;
    let email = app.register().await;
    let weak = app.login(&email, "customer", None).await.token();
    let body = |slug: &str| json!({ "name": "Local", "slug": slug, "category": "hair_salon" });
    let slug = unique("s");
    expect(
        &app.post("/tenants", Some(&weak), body(&slug)).await,
        StatusCode::FORBIDDEN,
        "mfa_required",
    );
    let strong = app.enroll(&email, "customer", None).await.token;
    expect(
        &app.post("/tenants", Some(&strong), body(&slug)).await,
        StatusCode::FORBIDDEN,
        "email_not_verified",
    );
    app.execute(
        "UPDATE accounts SET email_verified_at = now() WHERE id = $1",
        common::subject(&strong),
    )
    .await;
    for bad in ["ab", "Con-Mayusculas", "-guion", "a b c", "doble--guion"] {
        expect(
            &app.post("/tenants", Some(&strong), body(bad)).await,
            StatusCode::BAD_REQUEST,
            "invalid_input",
        );
    }
    let first = app.post("/tenants", Some(&strong), body(&slug)).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    expect(
        &app.post("/tenants", Some(&strong), body(&slug)).await,
        StatusCode::CONFLICT,
        "conflict",
    );
}

#[tokio::test]
async fn a_draft_is_invisible_until_published_and_nothing_private_leaks() {
    let app = app().await;
    let owner = app.signup().await;
    let (slug, commune) = (unique("s"), unique("Comuna"));
    let by_commune = format!("commune={commune}");

    let checklist = app
        .get(&owner.path("/publish-checklist"), &owner.token)
        .await;
    assert_eq!(checklist.body["publishable"], false, "{}", checklist.body);
    assert_eq!(
        checklist.body["missing"],
        json!([
            "dpa_accepted",
            "profile_complete",
            "active_resource",
            "bookable_service",
            "availability_rule",
            "verified_payment_integration"
        ])
    );
    expect(
        &app.post(&owner.path("/publish"), Some(&owner.token), json!({}))
            .await,
        StatusCode::CONFLICT,
        "not_publishable",
    );

    app.complete_onboarding(&owner, &slug, &commune).await;
    // Completo pero sin publicar: ni en la búsqueda ni por su URL.
    assert!(app.slugs(&by_commune).await.is_empty());
    expect(
        &app.public(&format!("/directory/tenants/{slug}")).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );

    let published = app
        .post(&owner.path("/publish"), Some(&owner.token), json!({}))
        .await;
    assert_eq!(
        published.status,
        StatusCode::NO_CONTENT,
        "{}",
        published.body
    );
    app.project(owner.tenant).await;

    assert_eq!(app.slugs(&by_commune).await, std::slice::from_ref(&slug));
    for query in [
        "category=tattoo_studio",
        "q=tinta",
        "q=tatuaje%20peque%C3%B1o",
        "lat=-33.45&lng=-70.62&radius_m=500",
        "available_window=today",
        "available_window=tomorrow",
        "available_window=next_7_days",
    ] {
        let found = app.slugs(&format!("{by_commune}&{query}")).await;
        assert_eq!(found, std::slice::from_ref(&slug), "{query}");
    }
    for query in [
        "category=hair_salon",
        "q=manicure",
        "lat=-36.82&lng=-73.05&radius_m=5000",
    ] {
        assert!(
            app.slugs(&format!("{by_commune}&{query}")).await.is_empty(),
            "{query}"
        );
    }
    for bad in [
        "lat=1",
        "radius_m=10",
        "available_window=ayer",
        "category=x",
    ] {
        let reply = app.public(&format!("/directory/tenants?{bad}")).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{bad}");
    }

    let listing = app
        .public(&format!("/directory/tenants?{by_commune}"))
        .await;
    assert!(listing.body[0]["next_slot_at"].is_string());
    let detail = app.public(&format!("/directory/tenants/{slug}")).await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.body);

    // Lista cerrada de campos: agregar uno obliga a revisar que no sea privado.
    let public_fields = [
        "address",
        "category",
        "commune",
        "description",
        "distance_m",
        "lat",
        "lng",
        "name",
        "next_slot_at",
        "region",
        "slug",
        "timezone",
    ];
    assert_eq!(keys(&listing.body[0]), public_fields);
    assert_eq!(keys(&detail.body), ["resources", "services", "tenant"]);
    assert_eq!(keys(&detail.body["tenant"]), public_fields);
    assert_eq!(
        keys(&detail.body["resources"][0]),
        ["id", "public_avatar_url", "public_name", "resource_type"]
    );
    let text = format!("{}{}", listing.body, detail.body);
    for private in [
        owner.email.as_str(),
        &owner.account.to_string(),
        "llave-muy-secreta",
        "secreto-de-avisos",
        "api_key",
        "credentials",
        "integration",
        "dpa",
        "member",
        "Persona Prueba",
    ] {
        assert!(!text.contains(private), "se filtró {private}");
    }

    // Cifradas en la base y ausentes de la auditoría.
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT credentials_enc || webhook_secret_enc FROM tenant_integrations
          WHERE tenant_id = $1",
    )
    .bind(owner.tenant)
    .fetch_one(&app.admin)
    .await
    .unwrap();
    assert!(!String::from_utf8_lossy(&stored).contains("secreta"));
    assert_eq!(
        app.scalar(
            "SELECT count(*) FROM encryption_keys
              WHERE scope_type = 'tenant_integration' AND scope_id = $1",
            owner.tenant,
        )
        .await,
        1
    );
    for action in [
        "tenant.create",
        "tenant.profile_update",
        "tenant.dpa_accept",
        "integration.write",
        "integration.verify",
        "tenant.publish",
    ] {
        let found: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2",
        )
        .bind(owner.tenant)
        .bind(action)
        .fetch_one(&app.admin)
        .await
        .unwrap();
        assert!(found > 0, "sin auditoría: {action}");
    }
    assert_eq!(
        app.scalar(
            "SELECT count(*) FROM tenants WHERE id = $1 AND dpa_version_accepted = 'borrador-2'
                AND dpa_accepted_at IS NOT NULL AND dpa_accepted_by_account_id IS NOT NULL",
            owner.tenant,
        )
        .await,
        1
    );

    // Publicado, el perfil no puede quedar incompleto.
    let emptied = app.profile(&owner, &slug, "").await;
    expect(&emptied, StatusCode::BAD_REQUEST, "invalid_input");

    // Suspendido por la plataforma, desaparece.
    app.execute(
        "UPDATE tenants SET status = 'suspended' WHERE id = $1",
        owner.tenant,
    )
    .await;
    assert!(app.slugs(&by_commune).await.is_empty());
}

#[tokio::test]
async fn profile_and_integrations_validate_their_input() {
    let app = app().await;
    let owner = app.signup().await;
    for timezone in ["Marte/Olimpo", "america/santiago", ""] {
        let reply = app
            .put(
                &owner.path("/profile"),
                &owner.token,
                json!({ "name": "L", "slug": unique("s"), "category": "hair_salon",
                        "timezone": timezone }),
            )
            .await;
        expect(&reply, StatusCode::BAD_REQUEST, "invalid_input");
    }
    let other = app.signup().await;
    let slug = unique("s");
    assert_eq!(app.profile(&owner, &slug, "C").await.status, StatusCode::OK);
    expect(
        &app.profile(&other, &slug, "C").await,
        StatusCode::CONFLICT,
        "conflict",
    );

    let put = |provider: &str, key: &str| {
        let path = owner.path(&format!("/integrations/{provider}"));
        let body = json!({ "credentials": { "api_key": key } });
        let (app, token) = (&app, owner.token.clone());
        async move { app.put(&path, &token, body).await }
    };
    let verify = |provider: &str| {
        let path = owner.path(&format!("/integrations/{provider}/verify"));
        let (app, token) = (&app, owner.token.clone());
        async move { app.post(&path, Some(&token), json!({})).await }
    };
    assert_eq!(verify("mock").await.status, StatusCode::NOT_FOUND);
    assert_eq!(put("mock", "buena").await.status, StatusCode::NO_CONTENT);
    assert_eq!(verify("mock").await.body["status"], "verified");
    // Cambiar las credenciales obliga a verificar de nuevo.
    assert_eq!(
        put("mock", "invalid-key").await.status,
        StatusCode::NO_CONTENT
    );
    let unverified =
        "SELECT count(*) FROM tenant_integrations WHERE tenant_id = $1 AND status = 'unconfigured'";
    assert_eq!(app.scalar(unverified, owner.tenant).await, 1);
    assert_eq!(verify("mock").await.body["status"], "error");
    assert_eq!(put("webpay", "x").await.status, StatusCode::NO_CONTENT);
    expect(
        &verify("webpay").await,
        StatusCode::BAD_REQUEST,
        "invalid_input",
    );
    assert_eq!(put("paypal", "x").await.status, StatusCode::BAD_REQUEST);
}

// ── #14: MFA y Step-Up ──────────────────────────────────────────────────────

#[tokio::test]
async fn dpa_publish_and_integrations_need_owner_mfa_and_step_up() {
    let app = app().await;
    let owner = app.signup().await;
    let attempts = [
        (Method::POST, "/dpa/accept", json!({ "version": DPA })),
        (Method::POST, "/publish", json!({})),
        (
            Method::PUT,
            "/integrations/mock",
            json!({ "credentials": { "api_key": "k" } }),
        ),
        (Method::POST, "/integrations/mock/verify", json!({})),
        (Method::GET, "/members", json!({})),
    ];
    let refused = async |token: &str, error: &str| {
        for (method, path, body) in &attempts {
            let reply = app
                .call(
                    method.clone(),
                    &owner.path(path),
                    Some(token),
                    None,
                    Some(body.clone()),
                )
                .await;
            expect(&reply, StatusCode::FORBIDDEN, error);
        }
    };

    // Admin con MFA reciente: no es el propietario (salvo para ver integrantes).
    let (_, admin) = app.enrolled_member(owner.tenant, Role::Admin).await;
    for (method, path, body) in &attempts[..4] {
        let reply = app
            .call(
                method.clone(),
                &owner.path(path),
                Some(&admin.token),
                None,
                Some(body.clone()),
            )
            .await;
        expect(&reply, StatusCode::FORBIDDEN, "forbidden");
    }

    // Otro propietario sin segundo factor.
    let weak = app.member(owner.tenant, Role::Owner, false).await;
    let weak = app
        .login(&weak.email, "staff", Some(owner.tenant))
        .await
        .token();
    refused(&weak, "mfa_required").await;

    app.execute(
        "UPDATE auth_sessions SET auth_time = now() - interval '6 minutes' WHERE account_id = $1",
        owner.account,
    )
    .await;
    let stale = app.refresh(&owner.cookie).await.token();
    refused(&stale, "step_up_required").await;

    let untouched = "SELECT count(*) FROM tenants WHERE id = $1
        AND NOT is_published AND dpa_accepted_at IS NULL";
    assert_eq!(app.scalar(untouched, owner.tenant).await, 1);
    assert_eq!(
        app.scalar(
            "SELECT count(*) FROM tenant_integrations WHERE tenant_id = $1",
            owner.tenant
        )
        .await,
        0
    );
}

// ── #16: requisitos de publicación ──────────────────────────────────────────

#[tokio::test]
async fn publishing_requires_owner_mfa_and_the_current_dpa() {
    let app = app().await;
    let owner = app.signup().await;
    app.complete_onboarding(&owner, &unique("s"), "Ñuñoa").await;
    let ready = app
        .get(&owner.path("/publish-checklist"), &owner.token)
        .await;
    assert_eq!(ready.body["publishable"], true, "{}", ready.body);
    assert_eq!(ready.body["dpa"]["version"], DPA);

    let outdated = app
        .post(
            &owner.path("/dpa/accept"),
            Some(&owner.token),
            json!({ "version": "borrador-0" }),
        )
        .await;
    expect(&outdated, StatusCode::BAD_REQUEST, "consent_required");

    let publish = async || {
        app.post(&owner.path("/publish"), Some(&owner.token), json!({}))
            .await
    };
    let missing = async |requirement: &str| {
        let reply = publish().await;
        expect(&reply, StatusCode::CONFLICT, "not_publishable");
        let message = reply.body["message"].as_str().unwrap();
        assert!(message.ends_with(&format!(": {requirement}")), "{message}");
    };
    app.execute(
        "UPDATE tenants SET dpa_version_accepted = 'anterior' WHERE id = $1",
        owner.tenant,
    )
    .await;
    missing("dpa_accepted").await;
    app.execute(
        "UPDATE tenants SET dpa_version_accepted = 'borrador-2' WHERE id = $1",
        owner.tenant,
    )
    .await;

    // Un requisito de recurso que nada puede cubrir no cuenta como servicio reservable.
    app.execute(
        "UPDATE service_resource_requirements SET quantity = 2 WHERE tenant_id = $1",
        owner.tenant,
    )
    .await;
    missing("bookable_service").await;
    app.execute(
        "UPDATE service_resource_requirements SET quantity = 1 WHERE tenant_id = $1",
        owner.tenant,
    )
    .await;

    app.execute(
        "DELETE FROM mfa_factors WHERE account_id = $1",
        owner.account,
    )
    .await;
    missing("owner_mfa").await;
    assert_eq!(
        app.scalar(
            "SELECT count(*) FROM tenants WHERE id = $1 AND is_published",
            owner.tenant
        )
        .await,
        0
    );
}

// ── Integrantes ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn members_are_added_changed_and_the_last_owner_stays() {
    let app = app().await;
    let owner = app.signup().await;
    let members = owner.path("/members");
    let add = async |token: &str, email: &str, role: &str| {
        app.post(
            &members,
            Some(token),
            json!({ "email": email, "role": role }),
        )
        .await
    };
    expect(
        &add(&owner.token, "nadie@example.cl", "staff").await,
        StatusCode::BAD_REQUEST,
        "invalid_input",
    );
    let (colleague, _) = app.account().await;
    let added = add(&owner.token, &colleague, "staff").await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
    let id: Uuid = added.body["id"].as_str().unwrap().parse().unwrap();
    expect(
        &add(&owner.token, &colleague, "staff").await,
        StatusCode::CONFLICT,
        "conflict",
    );
    let listed = app.get(&members, &owner.token).await;
    assert_eq!(listed.body.as_array().unwrap().len(), 2, "{}", listed.body);
    assert_eq!(listed.body[1]["email"], colleague.as_str());

    // Un admin solo gestiona `staff`.
    let (admin_member, admin) = app.enrolled_member(owner.tenant, Role::Admin).await;
    let (other, _) = app.account().await;
    for role in ["admin", "owner"] {
        expect(
            &add(&admin.token, &other, role).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    assert_eq!(
        add(&admin.token, &other, "staff").await.status,
        StatusCode::CREATED
    );
    let one = |member: Uuid| format!("{members}/{member}");
    for (target, body) in [
        (id, json!({ "role": "admin" })),
        (admin_member.id, json!({ "can_approve": true })),
    ] {
        expect(
            &app.patch(&one(target), &admin.token, body).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }

    let version = "SELECT auth_version::bigint FROM tenant_members WHERE id = $1";
    let staff_token = app
        .login(&colleague, "staff", Some(owner.tenant))
        .await
        .token();
    let mut expected = 1;
    for body in [
        json!({ "can_approve": true }),
        json!({ "role": "admin" }),
        json!({ "status": "disabled" }),
    ] {
        let reply = app.patch(&one(id), &owner.token, body.clone()).await;
        assert_eq!(
            reply.status,
            StatusCode::NO_CONTENT,
            "{body}: {}",
            reply.body
        );
        expected += 1;
        assert_eq!(app.scalar(version, id).await, expected, "{body}");
    }
    // Repetir el mismo estado no revoca sesiones.
    let repeat = app
        .patch(&one(id), &owner.token, json!({ "status": "disabled" }))
        .await;
    assert_eq!(repeat.status, StatusCode::NO_CONTENT);
    assert_eq!(app.scalar(version, id).await, expected);
    // El token anterior a los cambios ya no sirve.
    let stale = app.get(&owner.path("/bookings"), &staff_token).await;
    assert_eq!(stale.status, StatusCode::UNAUTHORIZED, "{}", stale.body);

    let myself: Uuid = sqlx::query_scalar(
        "SELECT id FROM tenant_members WHERE tenant_id = $1 AND account_id = $2",
    )
    .bind(owner.tenant)
    .bind(owner.account)
    .fetch_one(&app.admin)
    .await
    .unwrap();
    for body in [json!({ "role": "admin" }), json!({ "status": "disabled" })] {
        expect(
            &app.patch(&one(myself), &owner.token, body).await,
            StatusCode::CONFLICT,
            "last_owner",
        );
    }
    // Un integrante de otro local no existe para este.
    let stranger = app.signup().await;
    let foreign = app.member(stranger.tenant, Role::Staff, false).await;
    expect(
        &app.patch(
            &one(foreign.id),
            &owner.token,
            json!({ "can_approve": true }),
        )
        .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
}

// ── #9: proyector ───────────────────────────────────────────────────────────

#[tokio::test]
async fn schedule_changes_update_the_projection() {
    let app = app().await;
    let commune = unique("Comuna");
    let (tenant, slug) = app.listed_shop(&commune, &[0, 1, 2, 3, 4, 5, 6]).await;
    // Muchos cambios, un solo job pendiente.
    assert_eq!(app.job_status(tenant).await.len(), 1);
    app.project(tenant).await;
    let days = "SELECT count(*) FROM tenant_next_availability WHERE tenant_id = $1";
    assert!(app.scalar(days, tenant).await >= 14);
    assert!(app.open_days(tenant).await >= 14);

    // Bloqueo de todo el local.
    app.execute(
        "INSERT INTO blackouts (id, tenant_id, blocked_range)
         VALUES (gen_random_uuid(), $1, tstzrange(now() - interval '2 days',
                 now() + interval '40 days'))",
        tenant,
    )
    .await;
    assert_eq!(app.job_status(tenant).await, ["pending"]);
    app.project(tenant).await;
    assert_eq!(app.open_days(tenant).await, 0);
    let filtered = format!("commune={commune}&available_window=next_7_days");
    assert!(app.slugs(&filtered).await.is_empty());
    assert_eq!(
        app.slugs(&format!("commune={commune}")).await,
        std::slice::from_ref(&slug)
    );

    app.execute("DELETE FROM blackouts WHERE tenant_id = $1", tenant)
        .await;
    app.project(tenant).await;
    assert_eq!(app.slugs(&filtered).await, [slug]);

    // Cada tabla de la agenda vuelve a encolar.
    for change in [
        "UPDATE resources SET public_name = 'Otra' WHERE tenant_id = $1",
        "UPDATE services SET step_min = 30 WHERE tenant_id = $1",
        "UPDATE availability_rules SET local_end = '22:00' WHERE tenant_id = $1",
    ] {
        app.execute(change, tenant).await;
        assert_eq!(app.job_status(tenant).await, ["pending"], "{change}");
        app.project(tenant).await;
    }
}

#[tokio::test]
async fn a_booking_and_its_allocation_update_the_projection() {
    let app = app().await;
    let (tenant, slug) = app.listed_shop(&unique("Comuna"), &[weekday(3)]).await;
    // Una sola hora posible ese día: reservarla lo deja sin cupo.
    app.execute(
        "UPDATE availability_rules SET local_start = '10:00', local_end = '11:00'
          WHERE tenant_id = $1",
        tenant,
    )
    .await;
    app.project(tenant).await;
    let before = app.open_days(tenant).await;
    assert!(before >= 2, "{before}");

    let service: Uuid = sqlx::query_scalar("SELECT id FROM services WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_one(&app.admin)
        .await
        .unwrap();
    let tz = TimeZone::get("America/Santiago").unwrap();
    let start = Timestamp::now()
        .to_zoned_datetime(tz.clone())
        .date()
        .checked_add(Span::new().days(3))
        .unwrap()
        .to_datetime(jiff::civil::time(10, 0, 0, 0))
        .to_zoned_datetime(tz)
        .unwrap()
        .timestamp();
    let request = axum::http::Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/tenants/{slug}/bookings"))
        .header("content-type", "application/json")
        .header("idempotency-key", Uuid::new_v4().to_string())
        .body(axum::body::Body::from(
            json!({ "service_id": service, "start_at": start.to_string(),
                    "payment_mode": "deposit",
                    "guest": { "full_name": "Ana", "email": "ana@example.cl" },
                    "consents": { "payment_non_refundable": DPA } })
            .to_string(),
        ))
        .unwrap();
    let booked = app.send(request).await;
    assert_eq!(booked.status, StatusCode::CREATED, "{}", booked.body);
    assert_eq!(app.job_status(tenant).await, ["pending"]);
    app.project(tenant).await;
    assert_eq!(app.open_days(tenant).await, before - 1);

    // Liberar la asignación devuelve el cupo.
    app.execute(
        "UPDATE booking_allocations SET holds_slot = false, released_at = now(),
                released_reason = 'cancelled_by_client' WHERE tenant_id = $1",
        tenant,
    )
    .await;
    app.project(tenant).await;
    assert_eq!(app.open_days(tenant).await, before);
}

#[tokio::test]
async fn the_window_is_evaluated_on_local_days_and_missing_horizons_are_scheduled() {
    let app = app().await;
    let commune = unique("Comuna");
    let (tenant, slug) = app.listed_shop(&commune, &[weekday(1)]).await;
    app.project(tenant).await;
    let window = |w: &str| format!("commune={commune}&available_window={w}");
    assert!(app.slugs(&window("today")).await.is_empty());
    assert_eq!(
        app.slugs(&window("tomorrow")).await,
        std::slice::from_ref(&slug)
    );
    assert_eq!(app.slugs(&window("next_7_days")).await, [slug]);

    // Sin cambios no se reprograma; si el horizonte queda corto (cambió el día), sí.
    app.state.availability.run_once().await.unwrap();
    assert_eq!(app.job_status(tenant).await, ["done"]);
    app.execute(
        "DELETE FROM tenant_next_availability WHERE tenant_id = $1
            AND local_date = (SELECT max(local_date) FROM tenant_next_availability
                               WHERE tenant_id = $1)",
        tenant,
    )
    .await;
    for _ in 0..200 {
        app.state.availability.run_once().await.unwrap();
        let days = "SELECT count(*) FROM tenant_next_availability WHERE tenant_id = $1";
        if app.scalar(days, tenant).await == 15 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no se completó el horizonte");
}
