#![allow(clippy::unwrap_used, clippy::expect_used)]
//! SPEC §11 #13, #14 (base), #15 (base) y #18 (cadena de auditoría) contra PostgreSQL real.
//! Ejecutar con `scripts/with_test_db.sh cargo test --workspace`.
//!
//! Las rutas operativas llegan en fases posteriores: aquí se montan rutas sonda que usan los
//! mismos extractores, guardias de zona y transacciones RLS que usarán aquellas.

mod common;

use common::*;

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use api::{
    AppState, SharedState, Zones,
    extract::{
        RequirePermission,
        permission::{
            BookingRead, BookingSensitiveRead, CustomerCrmExport, IntegrationsWrite, MembersWrite,
            TenantPublish,
        },
    },
    router,
};
use application::{
    audit::{AuditEntry, AuditMetadata},
    auth::Authorized,
    booking::LegalDocuments,
};
use axum::{
    Extension, Router,
    body::Body,
    extract::Path,
    http::{Method, Request, StatusCode, header},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use domain::{AccountId, BreakGlassGrantId, MemberId, TenantId, rbac::Role, types::ActorType};
use infrastructure::{
    audit::{self, HashInput},
    db::{BreakGlassTx, TenantTx},
    store::PgAuthStore,
};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use uuid::Uuid;

async fn app_with_cache_ttl(ttl: Duration) -> App {
    let runtime = pool("DATABASE_URL", 12).await;
    let state: SharedState = Arc::new(
        AppState::new(
            runtime.clone(),
            PgAuthStore::with_version_ttl(runtime.clone(), ttl),
            toolkit(),
            SignedDuration::from_hours(24),
            LegalDocuments::default(),
            vec![ORIGIN.to_owned()],
            mock_provider(),
            common::storage(),
        )
        .with_http(api::http::HttpSettings::unlimited()),
    );
    let mut zones = Zones::default();
    zones.admin = zones
        .admin
        .merge(probes::admin().layer(Extension(runtime.clone())));
    zones.platform = zones
        .platform
        .merge(probes::platform().layer(Extension(runtime.clone())));
    zones.me = probes::me();
    App {
        router: router(state.clone(), zones),
        state,
        admin: pool("TEST_ADMIN_DATABASE_URL", 4).await,
        runtime,
    }
}

async fn app() -> App {
    app_with_cache_ttl(Duration::from_secs(30)).await
}

mod probes {
    use super::*;

    async fn count_bookings(conn: &mut sqlx::PgConnection, id: Option<Uuid>) -> i64 {
        sqlx::query("SELECT count(*) FROM bookings WHERE $1::uuid IS NULL OR id = $1")
            .bind(id)
            .fetch_one(conn)
            .await
            .unwrap()
            .get(0)
    }

    async fn tenant_tx(pool: &PgPool, account: AccountId, authorized: Authorized) -> TenantTx {
        let Authorized::Member(staff) = authorized else {
            panic!("se esperaba un integrante");
        };
        TenantTx::begin(
            pool,
            staff.tenant_id,
            account,
            staff.member_id,
            staff.role,
            staff.can_approve,
        )
        .await
        .unwrap()
    }

    async fn bookings(
        access: RequirePermission<BookingRead>,
        Extension(pool): Extension<PgPool>,
    ) -> String {
        let mut tx = tenant_tx(&pool, access.principal.account_id, access.authorized).await;
        count_bookings(&mut tx, None).await.to_string()
    }

    async fn booking(
        access: RequirePermission<BookingRead>,
        Extension(pool): Extension<PgPool>,
        Path(path): Path<(Uuid, Uuid)>,
    ) -> StatusCode {
        let mut tx = tenant_tx(&pool, access.principal.account_id, access.authorized).await;
        match count_bookings(&mut tx, Some(path.1)).await {
            0 => StatusCode::NOT_FOUND,
            _ => StatusCode::OK,
        }
    }

    pub fn admin() -> Router<SharedState> {
        Router::new()
            .route("/tenants/{tid}/probe/bookings", get(bookings))
            .route("/tenants/{tid}/probe/bookings/{bid}", get(booking))
            .route(
                "/tenants/{tid}/probe/export",
                get(|_: RequirePermission<CustomerCrmExport>| async { "ok" }),
            )
            .route(
                "/tenants/{tid}/probe/integrations",
                get(|_: RequirePermission<IntegrationsWrite>| async { "ok" }),
            )
            .route(
                "/tenants/{tid}/probe/publish",
                get(|_: RequirePermission<TenantPublish>| async { "ok" }),
            )
            .route(
                "/tenants/{tid}/probe/members",
                get(|_: RequirePermission<MembersWrite>| async { "ok" }),
            )
    }

    async fn platform_bookings(
        access: RequirePermission<BookingRead>,
        Extension(pool): Extension<PgPool>,
    ) -> String {
        let Authorized::BreakGlass(grant) = access.authorized else {
            panic!("se esperaba break-glass");
        };
        let mut tx = BreakGlassTx::begin(
            &pool,
            access.principal.account_id,
            grant.tenant_id,
            grant.id,
        )
        .await
        .unwrap();
        count_bookings(&mut tx, None).await.to_string()
    }

    pub fn platform() -> Router<SharedState> {
        Router::new()
            .route("/tenants/{tid}/probe/bookings", get(platform_bookings))
            .route(
                "/tenants/{tid}/probe/notes",
                get(|_: RequirePermission<BookingSensitiveRead>| async { "ok" }),
            )
            .route(
                "/tenants/{tid}/probe/integrations",
                get(|_: RequirePermission<IntegrationsWrite>| async { "ok" }),
            )
    }

    pub fn me() -> Router<SharedState> {
        Router::new().route("/probe", get(|| async { "ok" }))
    }
}

fn assert_status(reply: &Reply, status: StatusCode, error: &str) {
    assert_eq!(
        (reply.status, reply.error()),
        (status, error),
        "{}",
        reply.body
    );
}

// ── #13: JWT, refresh, revocación y audiencias ──────────────────────────────

trait AuthFixtures {
    async fn platform_admin(&self) -> (Uuid, Enrolled);
    async fn booking(&self, tenant: Uuid, member: Uuid) -> Uuid;
}

impl AuthFixtures for App {
    async fn platform_admin(&self) -> (Uuid, Enrolled) {
        let (email, account) = self.account().await;
        sqlx::query("INSERT INTO platform_admins (account_id, status) VALUES ($1, 'active')")
            .bind(account)
            .execute(&self.admin)
            .await
            .unwrap();
        let enrolled = self.enroll(&email, "platform_admin", None).await;
        (account, enrolled)
    }

    /// Una reserva confirmada en un recurso asignado al integrante.
    async fn booking(&self, tenant: Uuid, member: Uuid) -> Uuid {
        let (key, resource, service, booking) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        let sql = format!(
            "INSERT INTO encryption_keys (id, scope_type, scope_id, kek_version, wrapped_dek,
                 algorithm) VALUES ('{key}', 'guest_booking', '{booking}', 1, '\\x01',
                 'aes-256-gcm');
             INSERT INTO resources (id, tenant_id, resource_type, public_name, allocation_mode,
                 assigned_member_id) VALUES ('{resource}', '{tenant}', 'professional', 'R',
                 'exclusive', '{member}');
             INSERT INTO services (id, tenant_id, name, duration_mode, min_duration_min,
                 max_duration_min, price_clp, deposit_type, deposit_value)
                 VALUES ('{service}', '{tenant}', 'S', 'fixed', 30, 30, 10000, 'percentage', 30);
             INSERT INTO bookings (id, tenant_id, subject_key_id, channel, service_id,
                 requested_start_at, requested_end_at, total_price_clp, deposit_amount_clp,
                 amount_due_now_clp, payment_mode, status, manage_token_hash, idempotency_key)
                 VALUES ('{booking}', '{tenant}', '{key}', 'web', '{service}',
                 '2031-01-07 14:00Z', '2031-01-07 14:30Z', 10000, 3000, 3000, 'deposit',
                 'confirmed', decode(replace('{booking}', '-', ''), 'hex'), '{booking}');
             INSERT INTO booking_allocations (id, tenant_id, booking_id, resource_id,
                 allocation_mode, service_range, blocked_range) VALUES (gen_random_uuid(),
                 '{tenant}', '{booking}', '{resource}', 'exclusive',
                 tstzrange('2031-01-07 14:00Z', '2031-01-07 14:30Z'),
                 tstzrange('2031-01-07 14:00Z', '2031-01-07 14:30Z'));"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&self.admin)
            .await
            .unwrap();
        booking
    }
}

#[tokio::test]
async fn only_eddsa_tokens_with_a_known_kid_are_accepted() {
    let app = app().await;
    let email = app.register().await;
    let token = app.login(&email, "customer", None).await.token();
    assert_eq!(app.get("/me/probe", &token).await.status, StatusCode::OK);

    let mut parts = token.split('.');
    let (head, payload, signature) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    );
    let forge = |header: Value, signature: &str| {
        format!(
            "{}.{payload}.{signature}",
            URL_SAFE_NO_PAD.encode(header.to_string())
        )
    };
    let hs256 = {
        let body = forge(json!({ "alg": "HS256", "typ": "JWT", "kid": "test-1" }), "");
        let input = body.trim_end_matches('.');
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"clave-publica");
        let mac = aws_lc_rs::hmac::sign(&key, input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(mac.as_ref()))
    };
    let mut altered = claims(&token);
    altered.insert("aud".into(), "platform_admin".into());
    let altered = format!(
        "{head}.{}.{signature}",
        URL_SAFE_NO_PAD.encode(Value::Object(altered).to_string())
    );
    for bad in [
        forge(json!({ "alg": "none", "typ": "JWT", "kid": "test-1" }), ""),
        hs256,
        forge(
            json!({ "alg": "RS256", "typ": "JWT", "kid": "test-1" }),
            signature,
        ),
        forge(
            json!({ "alg": "EdDSA", "typ": "JWT", "kid": "otro" }),
            signature,
        ),
        forge(json!({ "alg": "EdDSA", "typ": "JWT" }), signature),
        altered,
    ] {
        let reply = app.get("/me/probe", &bad).await;
        assert_status(&reply, StatusCode::UNAUTHORIZED, "invalid_session");
    }
}

#[tokio::test]
async fn tokens_carry_exactly_the_specified_claims_and_no_pii() {
    let app = app().await;
    let tenant = app.tenant().await;
    let owner = app.member(tenant, Role::Owner, true).await;
    let customer = app.login(&owner.email, "customer", None).await.token();
    let staff = app.login(&owner.email, "staff", None).await.token();

    let common = [
        "sub",
        "iss",
        "aud",
        "jti",
        "sid",
        "acct_ver",
        "amr",
        "auth_time",
        "iat",
        "exp",
    ];
    let names = |token: &str| claims(token).keys().cloned().collect::<BTreeSet<_>>();
    let expected = |extra: &[&str]| {
        common
            .iter()
            .chain(extra)
            .map(|s| (*s).to_owned())
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(names(&customer), expected(&[]));
    assert_eq!(
        names(&staff),
        expected(&["tid", "mid", "role", "can_approve", "mbr_ver"])
    );
    for token in [&customer, &staff] {
        let claims = claims(token);
        let text = Value::Object(claims.clone()).to_string();
        assert!(!text.contains('@') && !text.contains("Persona"), "{text}");
        let ttl = claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap();
        assert!((600..=900).contains(&ttl));
    }

    // Y en la base el correo y el nombre no quedan en claro.
    let row = sqlx::query(
        "SELECT a.email_enc, a.email_bidx, c.full_name_enc
           FROM accounts a JOIN customers c ON c.account_id = a.id WHERE a.id = $1",
    )
    .bind(owner.account)
    .fetch_one(&app.admin)
    .await
    .unwrap();
    for (column, plain) in [(0, owner.email.as_str()), (2, "Persona Prueba")] {
        let stored: Vec<u8> = row.get(column);
        assert!(!stored.windows(plain.len()).any(|w| w == plain.as_bytes()));
    }
    assert_eq!(row.get::<Vec<u8>, _>(1).len(), 32);
}

#[tokio::test]
async fn login_and_register_do_not_reveal_which_accounts_exist() {
    let app = app().await;
    let email = app.register().await;
    let again = app
        .post(
            "/auth/register",
            None,
            json!({ "email": email.to_uppercase(), "password": PASSWORD, "full_name": "Otra" }),
        )
        .await;
    assert_eq!(again.status, StatusCode::ACCEPTED);

    let wrong = app
        .post(
            "/auth/login",
            None,
            json!({ "email": email, "password": "no-es-la-clave", "audience": "customer" }),
        )
        .await;
    let unknown = app.login("nadie@example.cl", "customer", None).await;
    assert_status(&wrong, StatusCode::UNAUTHORIZED, "invalid_credentials");
    assert_eq!(wrong.status, unknown.status);
    assert_eq!(wrong.body, unknown.body);

    // Passkeys: una cuenta inexistente recibe un desafío con la misma forma, y estable.
    let start = |email: &str| json!({ "email": email, "audience": "customer" });
    let first = app
        .post(
            "/auth/passkeys/login/start",
            None,
            start("nadie@example.cl"),
        )
        .await;
    let second = app
        .post(
            "/auth/passkeys/login/start",
            None,
            start("nadie@example.cl"),
        )
        .await;
    let allowed = |r: &Reply| r.body["options"]["publicKey"]["allowCredentials"].clone();
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(allowed(&first), allowed(&second));
    assert_ne!(allowed(&first), Value::Null);
}

#[tokio::test]
async fn refresh_rotates_and_reuse_revokes_the_whole_family() {
    let app = app().await;
    let email = app.register().await;
    let login = app.login(&email, "customer", None).await;
    let first = login.cookie.clone().unwrap();
    for attribute in [
        "__Host-rt=",
        "Path=/;",
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
    ] {
        assert!(first.contains(attribute), "{first}");
    }
    assert!(!first.contains("Domain"));

    let rotated = app.refresh(&first).await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    let second = rotated.cookie.clone().unwrap();
    assert_ne!(first, second);
    let token = rotated.token();
    assert_eq!(app.get("/me/probe", &token).await.status, StatusCode::OK);

    let reuse = app.refresh(&first).await;
    assert_status(&reuse, StatusCode::UNAUTHORIZED, "invalid_session");
    assert_status(
        &app.refresh(&second).await,
        StatusCode::UNAUTHORIZED,
        "invalid_session",
    );
    // Los access tokens de la familia mueren con ella.
    assert_eq!(
        app.get("/me/probe", &token).await.status,
        StatusCode::UNAUTHORIZED
    );

    let account = subject(&token);
    let live = "SELECT count(*) FROM auth_sessions
                 WHERE account_id = $1 AND revoked_at IS NULL AND audience = 'customer'
                   AND family_id = (SELECT family_id FROM auth_sessions
                                     WHERE account_id = $1 AND rotated_at IS NOT NULL LIMIT 1)";
    assert_eq!(app.scalar(live, account).await, 0);
    let audited = "SELECT count(*) FROM audit_events WHERE scope_key = 'platform'
                    AND action = 'auth.refresh_reuse' AND resource_id = $1";
    assert!(app.scalar(audited, account).await >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_refreshes_cannot_fork_a_session() {
    let app = Arc::new(app().await);
    let email = app.register().await;
    let cookie = app.login(&email, "customer", None).await.cookie.unwrap();
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let (app, cookie) = (Arc::clone(&app), cookie.clone());
            tokio::spawn(async move { app.refresh(&cookie).await })
        })
        .collect();
    let mut winners = Vec::new();
    for task in tasks {
        let reply = task.await.unwrap();
        if reply.status == StatusCode::OK {
            winners.push(reply.cookie.unwrap());
        } else {
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.body);
        }
    }
    assert_eq!(winners.len(), 1);
    // El resto fue reuso: ni el ganador conserva la sesión.
    assert_eq!(
        app.refresh(&winners[0]).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn logout_and_csrf_protect_the_cookie_routes() {
    let app = app().await;
    let email = app.register().await;
    let login = app.login(&email, "customer", None).await;
    let cookie = login.cookie.clone().unwrap();

    for (origin, requested_with) in [
        (Some("https://evil.example"), true),
        (None, true),
        (Some(ORIGIN), false),
    ] {
        let mut request = Request::post("/api/v1/auth/refresh")
            .header(header::COOKIE, cookie.split(';').next().unwrap());
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        if requested_with {
            request = request.header("x-requested-with", "XMLHttpRequest");
        }
        let reply = app.send(request.body(Body::empty()).unwrap()).await;
        assert_status(&reply, StatusCode::FORBIDDEN, "csrf");
    }

    let logout = app
        .call(Method::POST, "/auth/logout", None, Some(&cookie), None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert!(logout.cookie.unwrap().contains("Max-Age=0"));
    assert_eq!(app.refresh(&cookie).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        app.get("/me/probe", &login.token()).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn bumping_a_version_invalidates_tokens() {
    let app = app_with_cache_ttl(Duration::from_millis(300)).await;
    let tenant = app.tenant().await;
    let staff = app.member(tenant, Role::Staff, false).await;
    let token = app.login(&staff.email, "staff", None).await.token();
    let bookings = format!("/admin/tenants/{tenant}/probe/bookings");
    let expire = || tokio::time::sleep(Duration::from_millis(400));
    assert_eq!(app.get(&bookings, &token).await.status, StatusCode::OK);

    app.execute(
        "UPDATE tenant_members SET can_approve = true, auth_version = auth_version + 1
          WHERE account_id = $1",
        staff.account,
    )
    .await;
    expire().await;
    assert_status(
        &app.get(&bookings, &token).await,
        StatusCode::UNAUTHORIZED,
        "invalid_session",
    );

    let fresh = app.login(&staff.email, "staff", None).await.token();
    assert_eq!(app.get(&bookings, &fresh).await.status, StatusCode::OK);
    app.execute(
        "UPDATE accounts SET auth_version = auth_version + 1 WHERE id = $1",
        staff.account,
    )
    .await;
    expire().await;
    assert_eq!(
        app.get(&bookings, &fresh).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn critical_routes_skip_the_version_cache() {
    let app = app().await;
    let tenant = app.tenant().await;
    let owner = app.member(tenant, Role::Owner, true).await;
    let session = app.enroll(&owner.email, "staff", None).await;
    let publish = format!("/admin/tenants/{tenant}/probe/publish");
    let bookings = format!("/admin/tenants/{tenant}/probe/bookings");
    assert_eq!(
        app.get(&publish, &session.token).await.status,
        StatusCode::OK
    );
    assert_eq!(
        app.get(&bookings, &session.token).await.status,
        StatusCode::OK
    );

    app.execute(
        "UPDATE tenant_members SET status = 'disabled' WHERE account_id = $1",
        owner.account,
    )
    .await;
    // La ruta común aún puede usar el caché (<= 30 s); la crítica consulta la base.
    assert_eq!(
        app.get(&bookings, &session.token).await.status,
        StatusCode::OK
    );
    assert_eq!(
        app.get(&publish, &session.token).await.status,
        StatusCode::UNAUTHORIZED
    );
    // Y el refresh ya no emite nada.
    assert_eq!(
        app.refresh(&session.cookie).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn audiences_are_isolated() {
    let app = app().await;
    let tenant = app.tenant().await;
    let owner = app.member(tenant, Role::Owner, true).await;
    let customer = app.login(&owner.email, "customer", None).await.token();
    let staff = app.login(&owner.email, "staff", None).await.token();
    let admin_path = format!("/admin/tenants/{tenant}/probe/bookings");
    let platform_path = format!("/platform/tenants/{tenant}/probe/bookings");

    for (path, token) in [
        (admin_path.as_str(), &customer),
        (platform_path.as_str(), &customer),
        (platform_path.as_str(), &staff),
        ("/me/probe", &staff),
    ] {
        assert_status(
            &app.get(path, token).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    // Sin pertenencia no hay token de staff ni de plataforma.
    let outsider = app.register().await;
    for (audience, tenant) in [("staff", Some(tenant)), ("platform_admin", None)] {
        assert_status(
            &app.login(&outsider, audience, tenant).await,
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
        );
    }
}

// ── #14: MFA y Step-Up ──────────────────────────────────────────────────────

#[tokio::test]
async fn owner_needs_mfa_and_a_recent_step_up() {
    let app = app().await;
    let tenant = app.tenant().await;
    let owner = app.member(tenant, Role::Owner, true).await;
    let publish = format!("/admin/tenants/{tenant}/probe/publish");
    let integrations = format!("/admin/tenants/{tenant}/probe/integrations");

    let weak = app.login(&owner.email, "staff", None).await.token();
    for path in [&publish, &integrations] {
        assert_status(
            &app.get(path, &weak).await,
            StatusCode::FORBIDDEN,
            "mfa_required",
        );
    }

    let session = app.enroll(&owner.email, "staff", None).await;
    for path in [&publish, &integrations] {
        assert_eq!(app.get(path, &session.token).await.status, StatusCode::OK);
    }
    // La sesión débil previa no puede sumar otro factor ahora que existe uno.
    assert_status(
        &app.post("/auth/mfa/totp/enroll", Some(&weak), json!({}))
            .await,
        StatusCode::FORBIDDEN,
        "mfa_required",
    );

    // Autenticación fuerte de hace 6 minutos: el token refrescado conserva ese `auth_time`.
    app.execute(
        "UPDATE auth_sessions SET auth_time = now() - interval '6 minutes' WHERE account_id = $1",
        owner.account,
    )
    .await;
    let stale = app.refresh(&session.cookie).await.token();
    for path in [&publish, &integrations] {
        assert_status(
            &app.get(path, &stale).await,
            StatusCode::FORBIDDEN,
            "step_up_required",
        );
    }

    let totp = json!({ "factor": { "method": "totp", "code": code(&session.secret, 30) } });
    let stepped = app.post("/auth/step-up", Some(&stale), totp.clone()).await;
    assert_eq!(stepped.status, StatusCode::OK, "{}", stepped.body);
    assert_eq!(
        app.get(&integrations, &stepped.token()).await.status,
        StatusCode::OK
    );
    // El mismo código no sirve dos veces.
    assert_status(
        &app.post("/auth/step-up", Some(&stale), totp).await,
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
    );
}

#[tokio::test]
async fn second_factor_is_required_at_login_and_attempts_are_limited() {
    let app = app().await;
    let email = app.register().await;
    let session = app.enroll(&email, "customer", None).await;
    assert_eq!(session.recovery.len(), 10);

    let login = app.login(&email, "customer", None).await;
    assert_eq!(login.body["mfa_required"], true);
    assert!(login.cookie.is_none() && login.body.get("access_token").is_none());
    let challenge = login.body["challenge"].as_str().unwrap().to_owned();
    let answer = |method: &str, code: &str| json!({ "challenge": challenge, "factor": { "method": method, "code": code } });

    let recovery = answer("recovery", &session.recovery[0]);
    let ok = app
        .post("/auth/mfa/challenge", None, recovery.clone())
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert_eq!(claims(&ok.token())["amr"], json!(["pwd", "recovery"]));
    // El desafío y el código de respaldo son de un solo uso.
    assert_eq!(
        app.post("/auth/mfa/challenge", None, recovery).await.status,
        StatusCode::UNAUTHORIZED
    );
    let login = app.login(&email, "customer", None).await;
    let challenge = login.body["challenge"].as_str().unwrap().to_owned();
    let answer = |method: &str, code: &str| json!({ "challenge": challenge, "factor": { "method": method, "code": code } });
    let reused = app
        .post(
            "/auth/mfa/challenge",
            None,
            answer("recovery", &session.recovery[0]),
        )
        .await;
    assert_eq!(reused.status, StatusCode::UNAUTHORIZED);

    let mut statuses = Vec::new();
    for _ in 0..10 {
        let reply = app
            .post(
                "/auth/mfa/challenge",
                None,
                answer("recovery", "0000000000000000"),
            )
            .await;
        statuses.push(reply.status);
    }
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
    // Bloqueada la cuenta, ni un código válido entra.
    let valid = answer("recovery", &session.recovery[1]);
    assert_eq!(
        app.post("/auth/mfa/challenge", None, valid).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Los códigos de respaldo se guardan solo como hash.
    let account = subject(&session.token);
    let hashed = "SELECT count(*) FROM mfa_factors, unnest(recovery_hashes) h
                   WHERE account_id = $1 AND octet_length(h) = 32";
    assert_eq!(app.scalar(hashed, account).await, 9);
}

#[tokio::test]
async fn passkeys_register_and_sign_in_as_a_strong_factor() {
    use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};

    let app = app().await;
    let tenant = app.tenant().await;
    let owner = app.member(tenant, Role::Owner, true).await;
    let origin = url::Url::parse(ORIGIN).unwrap();
    let mut device = SoftPasskey::new(true);
    let weak = app.login(&owner.email, "staff", None).await.token();

    let start = app
        .post("/auth/passkeys/register/start", Some(&weak), json!({}))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    let options = serde_json::from_value(start.body["options"].clone()).unwrap();
    let credential = device.do_registration(origin.clone(), options).unwrap();
    let finish = app
        .post(
            "/auth/passkeys/register/finish",
            Some(&weak),
            json!({ "ceremony_id": start.body["ceremony_id"], "credential": credential,
                    "device_label": "equipo" }),
        )
        .await;
    assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
    let publish = format!("/admin/tenants/{tenant}/probe/publish");
    assert_eq!(
        app.get(&publish, &finish.token()).await.status,
        StatusCode::OK
    );

    let start = app
        .post(
            "/auth/passkeys/login/start",
            None,
            json!({ "email": owner.email, "audience": "staff" }),
        )
        .await;
    let options = serde_json::from_value(start.body["options"].clone()).unwrap();
    let assertion = device.do_authentication(origin, options).unwrap();
    let request = json!({ "ceremony_id": start.body["ceremony_id"], "credential": assertion });
    let login = app
        .post("/auth/passkeys/login/finish", None, request.clone())
        .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.body);
    assert_eq!(claims(&login.token())["amr"], json!(["passkey"]));
    assert_eq!(
        app.get(&publish, &login.token()).await.status,
        StatusCode::OK
    );
    // La ceremonia se consume: repetir la aserción no abre otra sesión.
    assert_eq!(
        app.post("/auth/passkeys/login/finish", None, request)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

// ── #15: IDOR, ABAC y Zero Standing Access ──────────────────────────────────

#[tokio::test]
async fn tenants_and_staff_cannot_reach_each_others_bookings() {
    let app = app().await;
    let (a, b) = (app.tenant().await, app.tenant().await);
    let owner_a = app.member(a, Role::Owner, true).await;
    let staff_1 = app.member(a, Role::Staff, false).await;
    let staff_2 = app.member(a, Role::Staff, true).await;
    let owner_b = app.member(b, Role::Owner, true).await;
    let booking_1 = app.booking(a, staff_1.id).await;
    let booking_2 = app.booking(a, staff_2.id).await;
    let booking_b = app.booking(b, owner_b.id).await;

    let owner = app.enroll(&owner_a.email, "staff", Some(a)).await.token;
    let of =
        |tenant: Uuid, booking: Uuid| format!("/admin/tenants/{tenant}/probe/bookings/{booking}");
    assert_eq!(
        app.get(&of(a, booking_1), &owner).await.status,
        StatusCode::OK
    );
    // El `tid` de la ruta debe ser el del token.
    assert_status(
        &app.get(&of(b, booking_b), &owner).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    // Y con la ruta propia, la fila ajena no existe para RLS.
    assert_eq!(
        app.get(&of(a, booking_b), &owner).await.status,
        StatusCode::NOT_FOUND
    );

    for (staff, own, other) in [
        (&staff_1, booking_1, booking_2),
        (&staff_2, booking_2, booking_1),
    ] {
        let token = app.login(&staff.email, "staff", None).await.token();
        assert_eq!(app.get(&of(a, own), &token).await.status, StatusCode::OK);
        assert_eq!(
            app.get(&of(a, other), &token).await.status,
            StatusCode::NOT_FOUND
        );
        let list = app
            .get(&format!("/admin/tenants/{a}/probe/bookings"), &token)
            .await;
        assert_eq!(list.body, json!(1));
        for probe in ["export", "integrations", "publish", "members"] {
            assert_status(
                &app.get(&format!("/admin/tenants/{a}/probe/{probe}"), &token)
                    .await,
                StatusCode::FORBIDDEN,
                "forbidden",
            );
        }
    }
}

#[tokio::test]
async fn admin_is_limited_and_export_needs_step_up() {
    let app = app().await;
    let tenant = app.tenant().await;
    let admin = app.member(tenant, Role::Admin, false).await;
    let session = app.enroll(&admin.email, "staff", None).await;
    let export = format!("/admin/tenants/{tenant}/probe/export");
    assert_eq!(
        app.get(&export, &session.token).await.status,
        StatusCode::OK
    );
    for probe in ["integrations", "publish"] {
        assert_status(
            &app.get(
                &format!("/admin/tenants/{tenant}/probe/{probe}"),
                &session.token,
            )
            .await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    let grant = app
        .post(
            &format!("/admin/tenants/{tenant}/break-glass"),
            Some(&session.token),
            json!({ "platform_admin_account_id": Uuid::new_v4(), "ticket_ref": "T-1",
                    "reason": "soporte", "scopes": ["booking:read"], "duration_minutes": 30 }),
        )
        .await;
    assert_status(&grant, StatusCode::FORBIDDEN, "forbidden");

    app.execute(
        "UPDATE auth_sessions SET auth_time = now() - interval '6 minutes' WHERE account_id = $1",
        admin.account,
    )
    .await;
    let stale = app.refresh(&session.cookie).await.token();
    assert_status(
        &app.get(&export, &stale).await,
        StatusCode::FORBIDDEN,
        "step_up_required",
    );
}

#[tokio::test]
async fn platform_admin_needs_a_break_glass_grant() {
    let app = app().await;
    let tenant = app.tenant().await;
    let owner = app.member(tenant, Role::Owner, true).await;
    app.booking(tenant, owner.id).await;
    let (platform_id, platform) = app.platform_admin().await;
    let owner = app.enroll(&owner.email, "staff", None).await.token;

    let bookings = format!("/platform/tenants/{tenant}/probe/bookings");
    let notes = format!("/platform/tenants/{tenant}/probe/notes");
    let integrations = format!("/platform/tenants/{tenant}/probe/integrations");
    for path in [&bookings, &notes, &integrations] {
        assert_status(
            &app.get(path, &platform.token).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }

    let request = |scopes: Value| {
        json!({ "platform_admin_account_id": platform_id, "ticket_ref": "T-1",
                "reason": "soporte", "scopes": scopes, "duration_minutes": 30 })
    };
    let owner_route = format!("/admin/tenants/{tenant}/break-glass");
    // Sin orden legal no hay notas sensibles; integraciones nunca.
    for scopes in [
        json!(["booking:sensitive_read"]),
        json!(["integrations:write"]),
        json!([]),
    ] {
        let reply = app.post(&owner_route, Some(&owner), request(scopes)).await;
        assert_status(&reply, StatusCode::FORBIDDEN, "forbidden");
    }
    let platform_request = |legal: Option<&str>, scopes: Value| {
        json!({ "tenant_id": tenant, "ticket_ref": "T-2", "reason": "requerimiento",
                "legal_order_ref": legal, "scopes": scopes, "duration_minutes": 30 })
    };
    // La plataforma sola no puede abrirse acceso sin orden legal.
    let alone = app
        .post(
            "/platform/break-glass",
            Some(&platform.token),
            platform_request(None, json!(["booking:read"])),
        )
        .await;
    assert_status(&alone, StatusCode::FORBIDDEN, "forbidden");

    let granted = app
        .post(&owner_route, Some(&owner), request(json!(["booking:read"])))
        .await;
    assert_eq!(granted.status, StatusCode::CREATED, "{}", granted.body);
    let grant: Uuid = granted.body["id"].as_str().unwrap().parse().unwrap();
    let read = app.get(&bookings, &platform.token).await;
    assert_eq!((read.status, read.body), (StatusCode::OK, json!(1)));
    for path in [&notes, &integrations] {
        assert_eq!(
            app.get(path, &platform.token).await.status,
            StatusCode::FORBIDDEN
        );
    }
    let used = "SELECT count(*) FROM audit_events
                 WHERE break_glass_grant_id = $1 AND action = 'break_glass.used'";
    assert_eq!(app.scalar(used, grant).await, 1);

    let revoke = app
        .post(
            &format!("{owner_route}/{grant}/revoke"),
            Some(&owner),
            json!({}),
        )
        .await;
    assert_eq!(revoke.status, StatusCode::NO_CONTENT, "{}", revoke.body);
    assert_eq!(
        app.get(&bookings, &platform.token).await.status,
        StatusCode::FORBIDDEN
    );

    let legal = app
        .post(
            "/platform/break-glass",
            Some(&platform.token),
            platform_request(Some("ROL-123"), json!(["booking:sensitive_read"])),
        )
        .await;
    assert_eq!(legal.status, StatusCode::CREATED, "{}", legal.body);
    assert_eq!(
        app.get(&notes, &platform.token).await.status,
        StatusCode::OK
    );
    let legal_id = legal.body["id"].as_str().unwrap();
    let revoke = app
        .post(
            &format!("/platform/break-glass/{legal_id}/revoke"),
            Some(&platform.token),
            json!({}),
        )
        .await;
    assert_eq!(revoke.status, StatusCode::NO_CONTENT, "{}", revoke.body);
    assert_eq!(
        app.get(&notes, &platform.token).await.status,
        StatusCode::FORBIDDEN
    );
    verify_chain(&app, Some(tenant)).await;
}

// ── #18: cadena de auditoría ────────────────────────────────────────────────

/// Recalcula la cadena completa y devuelve cuántos eventos tiene.
async fn verify_chain(app: &App, tenant: Option<Uuid>) -> i64 {
    let scope = audit::scope_key(tenant.map(TenantId::from_uuid));
    let rows = sqlx::query(
        "SELECT seq_num, actor_type, actor_id, action, resource_type, resource_id, metadata,
                (extract(epoch FROM created_at) * 1000000)::bigint, prev_hash, entry_hash,
                break_glass_grant_id
           FROM audit_events WHERE scope_key = $1 ORDER BY seq_num",
    )
    .bind(&scope)
    .fetch_all(&app.admin)
    .await
    .unwrap();
    let mut previous = audit::GENESIS_HASH.to_vec();
    for (index, row) in rows.iter().enumerate() {
        let seq_num: i64 = row.get(0);
        assert_eq!(
            seq_num,
            i64::try_from(index).unwrap() + 1,
            "hueco en la cadena"
        );
        let prev_hash: Vec<u8> = row.get(8);
        assert_eq!(prev_hash, previous, "bifurcación en {seq_num}");
        let actor_type: String = row.get(1);
        let action: String = row.get(3);
        let resource_type: String = row.get(4);
        let metadata: Value = row.get::<sqlx::types::Json<Value>, _>(6).0;
        let expected = audit::entry_hash(&HashInput {
            prev_hash: &prev_hash,
            seq_num,
            actor_type: &actor_type,
            actor_id: row.get(2),
            action: &action,
            resource_type: &resource_type,
            resource_id: row.get(5),
            metadata: &metadata,
            created_at: Timestamp::from_microsecond(row.get(7)).unwrap(),
            scope_key: &scope,
            break_glass_grant_id: row.get(10),
        });
        previous = row.get(9);
        assert_eq!(previous, expected, "hash alterado en {seq_num}");
    }
    let head =
        sqlx::query("SELECT last_seq, last_hash FROM audit_chain_heads WHERE scope_key = $1")
            .bind(&scope)
            .fetch_one(&app.admin)
            .await
            .unwrap();
    let total = i64::try_from(rows.len()).unwrap();
    assert_eq!(head.get::<i64, _>(0), total);
    assert_eq!(head.get::<Vec<u8>, _>(1), previous);
    total
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writers_do_not_fork_the_audit_chain() {
    const WRITERS: i64 = 40;
    let app = app().await;
    let tenant = app.tenant().await;
    let owner = app.member(tenant, Role::Owner, true).await;
    let (tenant_id, account, member) = (
        TenantId::from_uuid(tenant),
        AccountId::from_uuid(owner.account),
        MemberId::from_uuid(owner.id),
    );
    // La cabecera aún no existe: también compite la creación de la cadena.
    let tasks: Vec<_> = (0..WRITERS)
        .map(|n| {
            let pool = app.runtime.clone();
            tokio::spawn(async move {
                let mut tx = TenantTx::begin(&pool, tenant_id, account, member, Role::Owner, true)
                    .await
                    .unwrap();
                let entry = AuditEntry {
                    tenant_id: Some(tenant_id),
                    actor_type: ActorType::Account,
                    actor_id: Some(account.as_uuid()),
                    break_glass_grant_id: None::<BreakGlassGrantId>,
                    action: "test.write",
                    resource_type: "test",
                    resource_id: None,
                    metadata: AuditMetadata::default().with("n", n).unwrap(),
                };
                let seq = audit::append(&mut tx, &entry).await.unwrap();
                tx.commit().await.unwrap();
                seq
            })
        })
        .collect();
    let mut sequences = BTreeSet::new();
    for task in tasks {
        sequences.insert(task.await.unwrap());
    }
    assert_eq!(sequences, (1..=WRITERS).collect());
    assert_eq!(verify_chain(&app, Some(tenant)).await, WRITERS);

    // Alterar un evento (solo posible saltando el trigger) rompe su hash.
    let mut tx = app.admin.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    let row = sqlx::query(
        "UPDATE audit_events SET action = 'test.forged' WHERE tenant_id = $1 AND seq_num = 7
         RETURNING prev_hash, actor_id, metadata, entry_hash,
                   (extract(epoch FROM created_at) * 1000000)::bigint",
    )
    .bind(tenant)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let prev_hash: Vec<u8> = row.get(0);
    let metadata: Value = row.get::<sqlx::types::Json<Value>, _>(2).0;
    let recomputed = audit::entry_hash(&HashInput {
        prev_hash: &prev_hash,
        seq_num: 7,
        actor_type: "account",
        actor_id: row.get(1),
        action: "test.forged",
        resource_type: "test",
        resource_id: None,
        metadata: &metadata,
        created_at: Timestamp::from_microsecond(row.get(4)).unwrap(),
        scope_key: &audit::scope_key(Some(tenant_id)),
        break_glass_grant_id: None,
    });
    assert_ne!(row.get::<Vec<u8>, _>(3), recomputed.to_vec());
    tx.rollback().await.unwrap();
}
