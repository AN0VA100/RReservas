#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Invariantes de base de datos contra PostgreSQL real.
//! Ejecutar con `scripts/with_test_db.sh cargo test --workspace`.
//! Cada prueba trabaja en una transacción que se revierte.

use sqlx::{AssertSqlSafe, Connection, Executor, PgConnection, Row};

const TENANT_A: &str = "00000000-0000-0000-0000-0000000000aa";
const TENANT_B: &str = "00000000-0000-0000-0000-0000000000bb";
const OWNER: &str = "00000000-0000-0000-0000-0000000000b1";
const APPROVER: &str = "00000000-0000-0000-0000-0000000000b2";
const PLAIN: &str = "00000000-0000-0000-0000-0000000000b3";
const CUSTOMER: &str = "00000000-0000-0000-0000-0000000000c1";
const RES_1: &str = "00000000-0000-0000-0000-0000000000d1";
const BOOKING_1: &str = "00000000-0000-0000-0000-0000000000f1";
const BOOKING_2: &str = "00000000-0000-0000-0000-0000000000f2";
const NEW_BOOKING: &str = "00000000-0000-0000-0000-0000000000f7";

async fn connect(var: &str) -> PgConnection {
    let url =
        std::env::var(var).unwrap_or_else(|_| panic!("falta {var}: usar scripts/with_test_db.sh"));
    PgConnection::connect(&url).await.unwrap()
}

async fn run(db: &mut PgConnection, sql: impl Into<String>) -> Result<u64, sqlx::Error> {
    let done = db.execute(sqlx::raw_sql(AssertSqlSafe(sql.into()))).await?;
    Ok(done.rows_affected())
}

/// Ejecuta en un SAVEPOINT y devuelve las filas afectadas o el SQLSTATE.
async fn attempt(db: &mut PgConnection, sql: impl Into<String>) -> Result<u64, String> {
    run(db, "SAVEPOINT attempt").await.unwrap();
    let result = run(db, sql).await;
    let outcome = match result {
        Ok(rows) => Ok(rows),
        Err(e) => Err(e
            .as_database_error()
            .and_then(|d| d.code())
            .map_or_else(|| e.to_string(), |c| c.into_owned())),
    };
    let end = if outcome.is_ok() {
        "RELEASE SAVEPOINT attempt"
    } else {
        "ROLLBACK TO SAVEPOINT attempt"
    };
    run(db, end).await.unwrap();
    outcome
}

async fn count(db: &mut PgConnection, from: &str) -> i64 {
    let sql = format!("SELECT count(*) FROM {from}");
    sqlx::query(AssertSqlSafe(sql))
        .fetch_one(db)
        .await
        .unwrap()
        .get(0)
}

/// Transacción con datos sembrados y ya degradada a `app_runtime`.
async fn seeded() -> PgConnection {
    let mut db = connect("TEST_ADMIN_DATABASE_URL").await;
    run(&mut db, "BEGIN").await.unwrap();
    run(&mut db, include_str!("seed.sql")).await.unwrap();
    run(&mut db, "SET LOCAL ROLE app_runtime").await.unwrap();
    db
}

/// Reemplaza todo el contexto de sesión (`is_local = true`).
async fn context(db: &mut PgConnection, vars: &[(&str, &str)]) {
    const KEYS: [&str; 9] = [
        "scope",
        "tenant_id",
        "account_id",
        "member_id",
        "member_role",
        "member_can_approve",
        "customer_id",
        "booking_id",
        "break_glass_grant_id",
    ];
    for key in KEYS {
        let value = vars.iter().find(|v| v.0 == key).map_or("", |v| v.1);
        run(
            db,
            format!("SELECT set_config('app.{key}', '{value}', true)"),
        )
        .await
        .unwrap();
    }
}

async fn as_member(db: &mut PgConnection, tenant: &str, member: &str, role: &str, approve: bool) {
    let approve = if approve { "true" } else { "false" };
    context(
        db,
        &[
            ("scope", "tenant"),
            ("tenant_id", tenant),
            ("member_id", member),
            ("member_role", role),
            ("member_can_approve", approve),
        ],
    )
    .await;
}

async fn as_customer(db: &mut PgConnection) {
    context(db, &[("scope", "customer"), ("customer_id", CUSTOMER)]).await;
}

#[tokio::test]
async fn runtime_role_is_unprivileged() {
    let mut db = connect("DATABASE_URL").await;
    let row = sqlx::query(
        "SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole,
                pg_has_role(current_user, 'app_migrator', 'member')
           FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&mut db)
    .await
    .unwrap();
    for column in 0..5 {
        assert!(!row.get::<bool, _>(column), "columna {column}");
    }
}

#[tokio::test]
async fn app_runtime_cannot_mutate_append_only_tables() {
    let mut db = connect("DATABASE_URL").await;
    for (table, column) in [
        ("audit_events", "action"),
        ("booking_consents", "document_version"),
        ("privacy_consents", "policy_version"),
    ] {
        for sql in [
            format!("UPDATE {table} SET {column} = 'x'"),
            format!("DELETE FROM {table}"),
            format!("TRUNCATE {table}"),
        ] {
            let error = run(&mut db, sql.clone()).await.unwrap_err();
            let code = error.as_database_error().and_then(|d| d.code());
            assert_eq!(code.as_deref(), Some("42501"), "{sql}");
        }
    }
}

#[tokio::test]
async fn trigger_protects_append_only_rows_even_from_superuser() {
    let mut db = seeded().await;
    run(&mut db, "RESET ROLE").await.unwrap();
    for table in ["audit_events", "booking_consents", "privacy_consents"] {
        let delete = attempt(&mut db, format!("DELETE FROM {table}")).await;
        assert_eq!(delete, Err("42501".into()), "{table}");
        let truncate = attempt(&mut db, format!("TRUNCATE {table} CASCADE")).await;
        assert_eq!(truncate, Err("42501".into()), "{table}");
    }
}

#[tokio::test]
async fn every_scoped_table_forces_rls() {
    let mut db = connect("DATABASE_URL").await;
    let unprotected = "pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind = 'r'
          AND NOT (c.relrowsecurity AND c.relforcerowsecurity)
          AND c.relname NOT IN ('_sqlx_migrations', 'spatial_ref_sys', 'encryption_keys',
            'accounts', 'password_credentials', 'passkey_credentials', 'mfa_factors',
            'auth_sessions', 'platform_admins', 'data_processors', 'security_incidents',
            'whatsapp_inbound_events', 'account_tokens', 'login_throttles')";
    assert_eq!(count(&mut db, unprotected).await, 0);
    let protected = "pg_class WHERE relrowsecurity AND relforcerowsecurity";
    assert_eq!(count(&mut db, protected).await, 33);
}

#[tokio::test]
async fn no_context_means_no_rows() {
    let mut db = seeded().await;
    for table in [
        "tenants",
        "bookings",
        "booking_allocations",
        "payments",
        "audit_events",
    ] {
        assert_eq!(count(&mut db, table).await, 0, "{table}");
    }
}

#[tokio::test]
async fn tenants_are_isolated() {
    let mut db = seeded().await;
    as_member(&mut db, TENANT_A, OWNER, "owner", true).await;
    assert_eq!(count(&mut db, "bookings").await, 3);
    assert_eq!(
        count(&mut db, &format!("bookings WHERE tenant_id = '{TENANT_B}'")).await,
        0
    );
    let update = format!("UPDATE bookings SET channel = 'admin' WHERE tenant_id = '{TENANT_B}'");
    assert_eq!(attempt(&mut db, update).await, Ok(0));
    let insert = format!(
        "INSERT INTO blackouts (id, tenant_id, blocked_range)
         VALUES (gen_random_uuid(), '{TENANT_B}', tstzrange(now(), now() + interval '1 hour'))"
    );
    assert_eq!(attempt(&mut db, insert).await, Err("42501".into()));
}

#[tokio::test]
async fn composite_keys_forbid_cross_tenant_links() {
    let mut db = seeded().await;
    as_member(&mut db, TENANT_A, OWNER, "owner", true).await;
    let cross = format!(
        "INSERT INTO blackouts (id, tenant_id, resource_id, blocked_range)
         VALUES (gen_random_uuid(), '{TENANT_A}', '00000000-0000-0000-0000-0000000000d9',
                 tstzrange(now(), now() + interval '1 hour'))"
    );
    assert_eq!(attempt(&mut db, cross).await, Err("23503".into()));
}

#[tokio::test]
async fn staff_only_reach_assigned_bookings() {
    let mut db = seeded().await;
    // El aprobador ve la confirmada y la tentativa de su recurso, no la del colega.
    as_member(&mut db, TENANT_A, APPROVER, "staff", true).await;
    assert_eq!(count(&mut db, "bookings").await, 2);
    assert_eq!(count(&mut db, "payments").await, 1);
    assert_eq!(count(&mut db, "tenant_customers").await, 0);
    assert_eq!(count(&mut db, "audit_events").await, 0);

    as_member(&mut db, TENANT_A, PLAIN, "staff", false).await;
    assert_eq!(count(&mut db, "bookings").await, 1);
    assert_eq!(count(&mut db, "payments").await, 0);
    let steal = format!("UPDATE bookings SET channel = 'admin' WHERE id = '{BOOKING_1}'");
    assert_eq!(attempt(&mut db, steal).await, Ok(0));
}

#[tokio::test]
async fn only_approver_staff_approves_a_pending_booking() {
    let mut db = seeded().await;
    let approve = format!(
        "UPDATE bookings SET status = 'pending_payment', hold_expires_at = now() + interval '1 day'
          WHERE id = '{BOOKING_2}'"
    );
    as_member(&mut db, TENANT_A, APPROVER, "staff", false).await;
    assert_eq!(attempt(&mut db, approve.clone()).await, Err("42501".into()));

    as_member(&mut db, TENANT_A, APPROVER, "staff", true).await;
    assert_eq!(attempt(&mut db, approve).await, Ok(1));
    let take_slot = format!(
        "UPDATE booking_allocations SET holds_slot = true WHERE booking_id = '{BOOKING_2}'"
    );
    assert_eq!(attempt(&mut db, take_slot).await, Ok(1));
}

#[tokio::test]
async fn exclusive_resources_cannot_overlap() {
    let mut db = seeded().await;
    as_member(&mut db, TENANT_A, OWNER, "owner", true).await;
    let insert = |range: &str, holds: &str| {
        format!(
            "INSERT INTO booking_allocations (id, tenant_id, booking_id, resource_id,
                 allocation_mode, service_range, blocked_range, holds_slot)
             VALUES (gen_random_uuid(), '{TENANT_A}', '{BOOKING_2}', '{RES_1}', 'exclusive',
                 {range}, {range}, {holds})"
        )
    };
    // BOOKING_1 ocupa 2030-01-08 14:00–15:00.
    let overlapping = "tstzrange('2030-01-08 14:30Z', '2030-01-08 15:30Z')";
    let adjacent = "tstzrange('2030-01-08 15:00Z', '2030-01-08 16:00Z')";
    assert_eq!(
        attempt(&mut db, insert(overlapping, "true")).await,
        Err("23P01".into())
    );
    assert_eq!(attempt(&mut db, insert(overlapping, "false")).await, Ok(1));
    assert_eq!(attempt(&mut db, insert(adjacent, "true")).await, Ok(1));
}

#[tokio::test]
async fn booking_creation_scope_is_narrow() {
    let mut db = seeded().await;
    context(
        &mut db,
        &[
            ("scope", "booking_create"),
            ("tenant_id", TENANT_A),
            ("booking_id", NEW_BOOKING),
        ],
    )
    .await;
    // Ve la ocupación, pero ninguna reserva ajena, y puede bloquear sin modificar recursos.
    assert_eq!(count(&mut db, "booking_allocations").await, 3);
    assert_eq!(count(&mut db, "bookings").await, 0);
    let lock = format!("SELECT 1 FROM resources WHERE id = '{RES_1}' FOR UPDATE");
    assert_eq!(attempt(&mut db, lock).await, Ok(1));
    let rename = "UPDATE resources SET public_name = 'x'";
    assert_eq!(attempt(&mut db, rename).await, Err("42501".into()));

    let booking = |id: &str, status: &str| {
        format!(
            "INSERT INTO bookings (id, tenant_id, subject_key_id, channel, service_id,
                 requested_start_at, requested_end_at, total_price_clp, deposit_amount_clp,
                 amount_due_now_clp, payment_mode, status, hold_expires_at, manage_token_hash,
                 idempotency_key)
             VALUES ('{id}', '{TENANT_A}', '00000000-0000-0000-0000-00000000000f', 'web',
                 '00000000-0000-0000-0000-0000000000e1', now(), now() + interval '1 hour',
                 1, 1, 1, 'deposit', '{status}', now() + interval '15 minutes',
                 '\\xabcd', 'new-1')"
        )
    };
    let confirmed = booking(NEW_BOOKING, "confirmed");
    assert_eq!(attempt(&mut db, confirmed).await, Err("42501".into()));
    let foreign_id = booking("00000000-0000-0000-0000-0000000000f8", "pending_payment");
    assert_eq!(attempt(&mut db, foreign_id).await, Err("42501".into()));
    assert_eq!(
        attempt(&mut db, booking(NEW_BOOKING, "pending_payment")).await,
        Ok(1)
    );
}

#[tokio::test]
async fn expiring_holds_touches_only_expired_ones() {
    let mut db = seeded().await;
    let call = "SELECT app.expire_stale_holds()";
    assert_eq!(attempt(&mut db, call).await, Err("42501".into()));
    context(
        &mut db,
        &[
            ("scope", "booking_create"),
            ("tenant_id", TENANT_A),
            ("booking_id", NEW_BOOKING),
        ],
    )
    .await;
    let row = sqlx::query(call).fetch_one(&mut db).await.unwrap();
    let expired: Option<sqlx::types::Uuid> = row.get(0);
    assert!(expired.is_some());
    run(&mut db, "RESET ROLE").await.unwrap();
    // Acotado al local sembrado: otras pruebas comparten la base.
    let expired = format!("bookings WHERE status = 'expired' AND tenant_id = '{TENANT_A}'");
    assert_eq!(count(&mut db, &expired).await, 1);
    let released = format!(
        "booking_allocations WHERE released_reason = 'expired' AND NOT holds_slot
         AND tenant_id = '{TENANT_A}'"
    );
    assert_eq!(count(&mut db, &released).await, 1);
}

#[tokio::test]
async fn client_cancel_forfeits_and_forfeited_is_final() {
    let mut db = seeded().await;
    as_customer(&mut db).await;
    assert_eq!(count(&mut db, "bookings").await, 1);
    assert_eq!(count(&mut db, "tenants").await, 1);
    let tamper = format!("UPDATE bookings SET status = 'completed' WHERE id = '{BOOKING_1}'");
    assert_eq!(attempt(&mut db, tamper).await, Err("42501".into()));

    let cancel =
        format!("UPDATE bookings SET status = 'cancelled_by_client' WHERE id = '{BOOKING_1}'");
    assert_eq!(attempt(&mut db, cancel).await, Ok(1));
    let release = "UPDATE booking_allocations SET holds_slot = false, released_at = now(),
                   released_reason = 'cancelled_by_client'";
    assert_eq!(attempt(&mut db, release).await, Ok(1));
    let forfeit = "UPDATE payments SET status = 'forfeited', forfeited_at = now()";
    assert_eq!(attempt(&mut db, forfeit).await, Ok(1));

    as_member(&mut db, TENANT_A, OWNER, "owner", true).await;
    for sql in [
        "UPDATE payments SET status = 'refunded'".to_owned(),
        "UPDATE payments SET amount_clp = 1".to_owned(),
        refund("tenant_cancelled"),
    ] {
        assert_eq!(
            attempt(&mut db, sql.clone()).await,
            Err("23514".into()),
            "{sql}"
        );
    }
}

fn refund(reason: &str) -> String {
    format!(
        "INSERT INTO refund_records (id, tenant_id, payment_id, booking_id, amount_clp, reason,
             status)
         VALUES (gen_random_uuid(), '{TENANT_A}', '00000000-0000-0000-0000-000000000091',
             '{BOOKING_1}', 15000, '{reason}', 'pending')"
    )
}

#[tokio::test]
async fn only_two_refund_reasons_exist() {
    let mut db = seeded().await;
    as_member(&mut db, TENANT_A, OWNER, "owner", true).await;
    let manual = refund("manual_adjustment");
    assert_eq!(attempt(&mut db, manual).await, Err("23514".into()));
    // Con la cita vigente no hay reembolso posible.
    for reason in ["tenant_cancelled", "late_payment_slot_taken"] {
        assert_eq!(attempt(&mut db, refund(reason)).await, Err("23514".into()));
    }
    assert_eq!(attempt(&mut db, cancel_by_tenant()).await, Ok(1));
    assert_eq!(attempt(&mut db, refund("tenant_cancelled")).await, Ok(1));
}

fn cancel_by_tenant() -> String {
    format!("UPDATE bookings SET status = 'cancelled_by_tenant' WHERE id = '{BOOKING_1}'")
}

#[tokio::test]
async fn refund_and_reschedule_exclude_each_other() {
    let reschedule = format!("UPDATE bookings SET status = 'confirmed' WHERE id = '{BOOKING_1}'");

    // Reagendar primero: ya no hay reembolso.
    let mut db = seeded().await;
    as_member(&mut db, TENANT_A, OWNER, "owner", true).await;
    assert_eq!(attempt(&mut db, cancel_by_tenant()).await, Ok(1));
    assert_eq!(attempt(&mut db, reschedule.clone()).await, Ok(1));
    let late = refund("tenant_cancelled");
    assert_eq!(attempt(&mut db, late).await, Err("23514".into()));

    // Reembolsar primero: ya no se reagenda, ni siquiera por el staff asignado.
    assert_eq!(attempt(&mut db, cancel_by_tenant()).await, Ok(1));
    assert_eq!(attempt(&mut db, refund("tenant_cancelled")).await, Ok(1));
    let again = attempt(&mut db, reschedule.clone()).await;
    assert_eq!(again, Err("23514".into()));
    as_member(&mut db, TENANT_A, APPROVER, "staff", true).await;
    assert_eq!(attempt(&mut db, reschedule).await, Err("23514".into()));
}

#[tokio::test]
async fn clients_request_reschedules_but_cannot_approve_them() {
    let mut db = seeded().await;
    as_customer(&mut db).await;
    let request = |status: &str, resource: &str| {
        format!(
            "INSERT INTO reschedule_requests (id, tenant_id, booking_id, origin,
                 proposed_start_at, proposed_end_at, proposed_resource_ids, status)
             VALUES (gen_random_uuid(), '{TENANT_A}', '{BOOKING_1}', 'client_request', now(),
                 now() + interval '1 hour', ARRAY['{resource}']::uuid[], '{status}')"
        )
    };
    let approved = request("approved", RES_1);
    assert_eq!(attempt(&mut db, approved).await, Err("42501".into()));
    // Propone pasar la cita al recurso del colega.
    let colleague = request("pending", "00000000-0000-0000-0000-0000000000d2");
    assert_eq!(attempt(&mut db, colleague).await, Ok(1));
    let second = request("pending", RES_1);
    assert_eq!(attempt(&mut db, second).await, Err("23505".into()));
    let approve = "UPDATE reschedule_requests SET status = 'approved'";
    assert_eq!(attempt(&mut db, approve).await, Err("42501".into()));

    let resolve = format!(
        "UPDATE reschedule_requests SET status = 'approved', reviewed_by_member_id = '{APPROVER}'"
    );
    as_member(&mut db, TENANT_A, APPROVER, "staff", false).await;
    assert_eq!(attempt(&mut db, resolve.clone()).await, Ok(0));
    as_member(&mut db, TENANT_A, APPROVER, "staff", true).await;
    let to_colleague = resolve.clone();
    assert_eq!(attempt(&mut db, to_colleague).await, Err("42501".into()));
    // Con una propuesta sobre su propio recurso sí puede.
    as_customer(&mut db).await;
    let withdraw = "UPDATE reschedule_requests SET status = 'withdrawn'";
    assert_eq!(attempt(&mut db, withdraw).await, Ok(1));
    let own = request("pending", RES_1);
    assert_eq!(attempt(&mut db, own).await, Ok(1));
    as_member(&mut db, TENANT_A, APPROVER, "staff", true).await;

    // Mover la propia cita: liberar y volver a asignar en la misma transacción.
    let release = format!(
        "UPDATE booking_allocations SET holds_slot = false, released_at = now(),
             released_reason = 'rescheduled' WHERE booking_id = '{BOOKING_1}'"
    );
    assert_eq!(attempt(&mut db, release).await, Ok(1));
    let insert = format!(
        "INSERT INTO booking_allocations (id, tenant_id, booking_id, resource_id,
             allocation_mode, service_range, blocked_range)
         VALUES (gen_random_uuid(), '{TENANT_A}', '{BOOKING_1}', '{RES_1}', 'exclusive',
             tstzrange('2030-02-01 14:00Z', '2030-02-01 15:00Z'),
             tstzrange('2030-02-01 14:00Z', '2030-02-01 15:00Z'))"
    );
    assert_eq!(attempt(&mut db, insert).await, Ok(1));
    assert_eq!(attempt(&mut db, resolve).await, Ok(1));
}

#[tokio::test]
async fn public_directory_shows_only_published_tenants() {
    let mut db = seeded().await;
    context(&mut db, &[("scope", "public")]).await;
    assert_eq!(count(&mut db, "tenants").await, 0);
    for view in [
        "public_tenant_catalog",
        "public_services",
        "public_resources",
    ] {
        let other = if view == "public_tenant_catalog" {
            "id"
        } else {
            "tenant_id"
        };
        assert!(count(&mut db, view).await >= 1, "{view}");
        assert_eq!(
            count(&mut db, &format!("{view} WHERE {other} = '{TENANT_B}'")).await,
            0
        );
    }
    let near = "search_public_tenants(p_lat => -33.45, p_lng => -70.65, p_radius_m => 1000,
                p_query => 'Tatuaje')";
    assert_eq!(count(&mut db, near).await, 1);
    assert_eq!(
        count(&mut db, "get_public_tenant_by_slug('test-b')").await,
        0
    );

    // El dueño del local sin publicar tampoco lo ve en el directorio.
    as_member(&mut db, TENANT_B, OWNER, "owner", true).await;
    let own = format!("public_tenant_catalog WHERE id = '{TENANT_B}'");
    assert_eq!(count(&mut db, &own).await, 0);
}

#[tokio::test]
async fn platform_needs_a_live_break_glass_grant() {
    let mut db = seeded().await;
    let admin = "00000000-0000-0000-0000-0000000000a5";
    let grant = "00000000-0000-0000-0000-000000000077";
    run(&mut db, "RESET ROLE").await.unwrap();
    run(
        &mut db,
        format!(
            "INSERT INTO platform_admins (account_id, status) VALUES ('{admin}', 'active');
             INSERT INTO break_glass_grants (id, platform_admin_account_id, tenant_id, ticket_ref,
                 reason, approved_by_owner_id, scopes, starts_at, expires_at)
             VALUES ('{grant}', '{admin}', '{TENANT_A}', 'T-1', 'soporte',
                 '00000000-0000-0000-0000-0000000000a1', ARRAY['booking:read'],
                 now() - interval '1 minute', now() + interval '1 hour');
             SET LOCAL ROLE app_runtime"
        ),
    )
    .await
    .unwrap();

    context(&mut db, &[("scope", "platform"), ("account_id", admin)]).await;
    assert_eq!(count(&mut db, "bookings").await, 0);

    let glass = [
        ("scope", "break_glass"),
        ("account_id", admin),
        ("tenant_id", TENANT_A),
        ("break_glass_grant_id", grant),
    ];
    context(&mut db, &glass).await;
    assert_eq!(count(&mut db, "bookings").await, 3);
    assert_eq!(count(&mut db, "payments").await, 0);
    assert_eq!(count(&mut db, "booking_sensitive_notes").await, 0);
    assert_eq!(
        attempt(&mut db, "UPDATE bookings SET channel = 'admin'").await,
        Ok(0)
    );

    run(&mut db, "RESET ROLE").await.unwrap();
    run(
        &mut db,
        "UPDATE break_glass_grants SET revoked_at = now(); SET LOCAL ROLE app_runtime",
    )
    .await
    .unwrap();
    assert_eq!(count(&mut db, "bookings").await, 0);
}

/// Cada intento cambia una columna que ese actor no debe poder tocar.
async fn all_rejected(db: &mut PgConnection, statements: &[&str]) {
    for sql in statements {
        assert_eq!(attempt(db, *sql).await, Err("42501".into()), "{sql}");
    }
}

#[tokio::test]
async fn cancelling_cannot_change_anything_else() {
    let mut db = seeded().await;
    as_customer(&mut db).await;
    all_rejected(
        &mut db,
        &[
            "UPDATE bookings SET status = 'cancelled_by_client', total_price_clp = 90000",
            "UPDATE bookings SET status = 'cancelled_by_client',
                 requested_end_at = now() + interval '9 years'",
            "UPDATE booking_allocations SET holds_slot = false, released_at = now(),
                 released_reason = 'cancelled_by_client',
                 resource_id = '00000000-0000-0000-0000-0000000000d2'",
            "UPDATE payments SET status = 'forfeited', forfeited_at = now(), amount_clp = 1",
        ],
    )
    .await;
}

#[tokio::test]
async fn completed_bookings_cannot_be_cancelled_by_the_client() {
    let mut db = seeded().await;
    run(&mut db, "RESET ROLE").await.unwrap();
    // Acotado a la reserva sembrada: la base puede tener datos de otras pruebas.
    let complete = format!(
        "UPDATE bookings SET status = 'completed' WHERE id = '{BOOKING_1}';
         SET LOCAL ROLE app_runtime"
    );
    run(&mut db, &complete).await.unwrap();
    as_customer(&mut db).await;
    let cancel = "UPDATE bookings SET status = 'cancelled_by_client'";
    assert_eq!(attempt(&mut db, cancel).await, Ok(0));
}

#[tokio::test]
async fn staff_and_managers_cannot_rewrite_snapshots() {
    let mut db = seeded().await;
    as_member(&mut db, TENANT_A, APPROVER, "staff", true).await;
    all_rejected(
        &mut db,
        &[
            "UPDATE bookings SET total_price_clp = 1, deposit_amount_clp = 0",
            "UPDATE bookings SET customer_id = NULL",
            "UPDATE booking_allocations SET blocked_range = service_range, seats_reserved = 2",
            "UPDATE payments SET status = 'forfeited', forfeited_at = now(),
                 external_payment_id = 'x'",
        ],
    )
    .await;
    as_member(&mut db, TENANT_A, OWNER, "owner", true).await;
    all_rejected(
        &mut db,
        &[
            "UPDATE bookings SET total_price_clp = 90000",
            "UPDATE payments SET amount_clp = 1",
            "UPDATE booking_items SET price_delta_clp = 1",
        ],
    )
    .await;
}

#[tokio::test]
async fn publishing_and_suspension_are_reserved() {
    let mut db = seeded().await;
    as_member(&mut db, TENANT_A, OWNER, "admin", true).await;
    let rename = "UPDATE tenants SET name = 'Nuevo', default_buffer_after_min = 10";
    assert_eq!(attempt(&mut db, rename).await, Ok(1));
    all_rejected(
        &mut db,
        &[
            "UPDATE tenants SET is_published = false",
            "UPDATE tenants SET dpa_version_accepted = 'v9'",
        ],
    )
    .await;
    as_member(&mut db, TENANT_A, OWNER, "owner", true).await;
    all_rejected(
        &mut db,
        &["UPDATE tenants SET subscription_status = 'active'"],
    )
    .await;
    let unpublish = "UPDATE tenants SET is_published = false";
    assert_eq!(attempt(&mut db, unpublish).await, Ok(1));
    context(&mut db, &[("scope", "platform")]).await;
    all_rejected(
        &mut db,
        &["UPDATE tenants SET name = 'x' WHERE slug = 'test-a'"],
    )
    .await;
    let suspend = "UPDATE tenants SET status = 'suspended' WHERE slug = 'test-a'";
    assert_eq!(attempt(&mut db, suspend).await, Ok(1));
}

#[tokio::test]
async fn break_glass_grants_cannot_be_widened() {
    let mut db = seeded().await;
    as_member(&mut db, TENANT_A, OWNER, "owner", true).await;
    let account = "00000000-0000-0000-0000-0000000000a1";
    run(&mut db, "RESET ROLE").await.unwrap();
    run(
        &mut db,
        format!(
            "INSERT INTO platform_admins (account_id, status) VALUES ('{account}', 'active');
             INSERT INTO break_glass_grants (id, platform_admin_account_id, tenant_id, ticket_ref,
                 reason, approved_by_owner_id, scopes, starts_at, expires_at)
             VALUES (gen_random_uuid(), '{account}', '{TENANT_A}', 'T-2', 'soporte', '{account}',
                 ARRAY['booking:read'], now(), now() + interval '1 hour');
             SET LOCAL ROLE app_runtime"
        ),
    )
    .await
    .unwrap();
    context(
        &mut db,
        &[
            ("scope", "tenant"),
            ("tenant_id", TENANT_A),
            ("account_id", account),
            ("member_id", OWNER),
            ("member_role", "owner"),
        ],
    )
    .await;
    all_rejected(
        &mut db,
        &[
            "UPDATE break_glass_grants SET scopes = ARRAY['booking:sensitive_read']",
            "UPDATE break_glass_grants SET expires_at = now() + interval '1 year'",
        ],
    )
    .await;
    let revoke = "UPDATE break_glass_grants SET revoked_at = now()";
    assert_eq!(attempt(&mut db, revoke).await, Ok(1));
}

#[tokio::test]
async fn blocked_range_always_covers_the_service() {
    let mut db = seeded().await;
    as_member(&mut db, TENANT_A, OWNER, "owner", true).await;
    let insert = format!(
        "INSERT INTO booking_allocations (id, tenant_id, booking_id, resource_id,
             allocation_mode, service_range, blocked_range)
         VALUES (gen_random_uuid(), '{TENANT_A}', '{BOOKING_2}', '{RES_1}', 'exclusive',
             tstzrange('2031-01-01 14:00Z', '2031-01-01 15:00Z'),
             tstzrange('2031-01-01 14:00Z', '2031-01-01 14:45Z'))"
    );
    assert_eq!(attempt(&mut db, insert).await, Err("23514".into()));
}

#[tokio::test]
async fn the_service_refuses_a_role_that_could_bypass_rls() {
    for (var, safe) in [
        ("DATABASE_URL", true),
        ("MIGRATOR_DATABASE_URL", false),
        ("TEST_ADMIN_DATABASE_URL", false),
    ] {
        let pool = sqlx::PgPool::connect(&std::env::var(var).unwrap())
            .await
            .unwrap();
        assert_eq!(
            infrastructure::db::check_runtime_role(&pool).await.unwrap(),
            safe,
            "{var}"
        );
    }
}
