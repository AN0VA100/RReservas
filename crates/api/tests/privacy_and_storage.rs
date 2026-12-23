#![allow(clippy::unwrap_used, clippy::expect_used)]
//! SPEC §11 #10, #14, #15, #17, #18 y #19 (adjuntos y privacidad) contra PostgreSQL real.
//! Ejecutar con `scripts/with_test_db.sh cargo test --workspace`.

mod common;

use std::{io::Cursor, sync::Arc, time::Duration};

use api::{AppState, Zones, router, storage_server};
use application::{booking::LegalDocuments, ports::ProviderOutcome, storage::StorageProvider};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use common::*;
use domain::{PaymentId, TenantId, rbac::Role};
use image::{DynamicImage, ImageFormat, Rgb, RgbImage};
use infrastructure::{
    audit::{scope_key, verify_audit_chain},
    payments::mock::MockPaymentProvider,
    storage::Storage,
    store::PgAuthStore,
};
use jiff::{SignedDuration, Timestamp, civil, tz::TimeZone};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

// ── Escenario ───────────────────────────────────────────────────────────────

struct World {
    app: App,
    provider: Arc<MockPaymentProvider>,
    storage: Arc<Storage>,
    files: Router,
}

/// Local publicado con un profesional y un servicio que admite imágenes y datos sensibles.
struct Shop {
    tenant: Uuid,
    slug: String,
    service: Uuid,
    owner: Member,
    staff: Member,
}

struct Booked {
    id: Uuid,
    token: String,
}

#[derive(Clone, Copy)]
enum Who<'a> {
    Guest(&'a str),
    Customer(&'a str),
}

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

async fn world() -> World {
    let runtime = pool("DATABASE_URL", 12).await;
    let provider = mock_provider();
    let storage = storage();
    let state = Arc::new(
        AppState::new(
            runtime.clone(),
            PgAuthStore::with_version_ttl(runtime.clone(), Duration::from_secs(30)),
            toolkit(),
            SignedDuration::from_hours(24),
            LegalDocuments::default(),
            vec![ORIGIN.to_owned()],
            Arc::clone(&provider),
            Arc::clone(&storage),
        )
        .with_http(api::http::HttpSettings::unlimited()),
    );
    World {
        app: App {
            router: router(state.clone(), Zones::default()),
            state,
            admin: pool("TEST_ADMIN_DATABASE_URL", 4).await,
            runtime,
        },
        files: storage_server::router(Arc::clone(&storage), vec![ORIGIN.to_owned()]),
        provider,
        storage,
    }
}

impl World {
    async fn shop(&self) -> Shop {
        let app = &self.app;
        let tenant = app.tenant().await;
        app.execute(
            "UPDATE tenants SET is_published = true, onboarding_status = 'published'
              WHERE id = $1",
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
                "INSERT INTO availability_rules (id, tenant_id, rule_type, day_of_week,
                     local_start, local_end)
                 VALUES (gen_random_uuid(), $1, 'open_window', $2, '09:00', '18:00')",
            )
            .bind(tenant)
            .bind(day)
            .execute(&app.admin)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO services (id, tenant_id, name, duration_mode, min_duration_min,
                 max_duration_min, step_min, price_clp, deposit_type, deposit_value,
                 allows_reference_images, max_reference_images, may_collect_sensitive_data)
             VALUES ($1, $2, 'Tatuaje', 'fixed', 60, 60, 60, 20000, 'percentage', 30,
                 true, 5, true)",
        )
        .bind(service)
        .bind(tenant)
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
        Shop {
            slug: format!("t-{}", tenant.simple()),
            tenant,
            service,
            owner,
            staff,
        }
    }

    async fn book(&self, shop: &Shop, hour: i8, customer: Option<&str>, notes: bool) -> Booked {
        let mut body = json!({
            "service_id": shop.service,
            "start_at": at(hour).to_string(),
            "payment_mode": "deposit",
            "consents": { "payment_non_refundable": "borrador-2" },
        });
        if notes {
            body["sensitive_notes"] = json!("alergia al látex");
            body["consents"]["sensitive_data_processing"] = json!("borrador-2");
        }
        if customer.is_none() {
            body["guest"] = json!({ "full_name": "Ana Invitada",
                "email": format!("g{}@example.cl", Uuid::new_v4().simple()) });
        } else {
            body["customer_notes"] = json!("prefiero música baja");
        }
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/tenants/{}/bookings", shop.slug))
            .header(header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", Uuid::new_v4().to_string());
        if let Some(token) = customer {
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

    async fn pay(&self, shop: &Shop, booked: &Booked) {
        let reply = self
            .app
            .post(
                &format!("/manage/{}/payment", booked.token),
                None,
                json!({}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        let payment =
            PaymentId::from_uuid(reply.body["payment_id"].as_str().unwrap().parse().unwrap());
        let hook = self
            .provider
            .settle(payment, ProviderOutcome::Approved)
            .unwrap();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/webhooks/mock/{}", shop.tenant))
            .header("x-mock-signature", &hook.signature)
            .body(Body::from(hook.body.clone()))
            .unwrap();
        let reply = self.app.send(request).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    }

    async fn attachment_call(
        &self,
        shop: &Shop,
        booking: Uuid,
        action: &str,
        who: Who<'_>,
        body: Value,
    ) -> Reply {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/api/v1/tenants/{}/bookings/{booking}/attachments/{action}",
                shop.slug
            ))
            .header(header::CONTENT_TYPE, "application/json");
        let request = match who {
            Who::Guest(token) => request.header("x-manage-token", token),
            Who::Customer(token) => {
                request.header(header::AUTHORIZATION, format!("Bearer {token}"))
            }
        };
        self.app
            .send(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    /// Petición directa al servidor de archivos, con una URL firmada.
    async fn file(
        &self,
        method: Method,
        url: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> (StatusCode, Vec<u8>, Option<String>) {
        let url = url::Url::parse(url).unwrap();
        assert_eq!(url.host_str(), Some("127.0.0.1"), "dominio de archivos");
        let mut request = Request::builder().method(method).uri(format!(
            "{}?{}",
            url.path(),
            url.query().unwrap_or_default()
        ));
        if let Some(content_type) = content_type {
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        let response = self
            .files
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        let disposition = response
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = axum::body::to_bytes(response.into_body(), 8 << 20)
            .await
            .unwrap();
        (status, bytes.to_vec(), disposition)
    }

    /// presign → PUT → confirm. Devuelve el identificador y la respuesta de `confirm`.
    async fn upload(
        &self,
        shop: &Shop,
        booking: Uuid,
        who: Who<'_>,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> (Uuid, Reply) {
        let ticket = self
            .attachment_call(
                shop,
                booking,
                "presign",
                who,
                json!({ "content_type": content_type, "size_bytes": bytes.len(),
                        "sensitive_data_processing": "borrador-2" }),
            )
            .await;
        assert_eq!(ticket.status, StatusCode::CREATED, "{}", ticket.body);
        let id: Uuid = ticket.body["attachment_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let url = ticket.body["upload_url"].as_str().unwrap();
        let (status, ..) = self.file(Method::PUT, url, Some(content_type), bytes).await;
        assert_eq!(status, StatusCode::OK);
        let confirmed = self
            .attachment_call(
                shop,
                booking,
                "confirm",
                who,
                json!({ "attachment_id": id }),
            )
            .await;
        (id, confirmed)
    }

    async fn stored(&self, attachment: Uuid) -> Option<Vec<u8>> {
        let key: String =
            sqlx::query_scalar("SELECT storage_key FROM booking_attachments WHERE id = $1")
                .bind(attachment)
                .fetch_one(&self.app.admin)
                .await
                .unwrap();
        self.storage.get(&key, 8 << 20).await.unwrap()
    }

    async fn text(&self, sql: &str, id: Uuid) -> String {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .bind(id)
            .fetch_one(&self.app.admin)
            .await
            .unwrap()
    }

    async fn assert_chain(&self, tenant: Option<Uuid>) {
        let key = scope_key(tenant.map(TenantId::from_uuid));
        let result = verify_audit_chain(&self.app.runtime, &key).await.unwrap();
        assert!(result.is_ok(), "{key}: {result:?}");
    }

    async fn audits(&self, tenant: Uuid, action: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2")
            .bind(tenant)
            .bind(action)
            .fetch_one(&self.app.admin)
            .await
            .unwrap()
    }

    /// Las citas terminan: deja de haber nada vivo.
    async fn close_bookings(&self, tenant: Uuid) {
        self.app
            .execute(
                "UPDATE bookings SET status = 'completed' WHERE tenant_id = $1
                    AND status IN ('confirmed','pending_payment')",
                tenant,
            )
            .await;
    }

    async fn customer(&self) -> (String, Uuid, String) {
        let (email, account) = self.app.account().await;
        let token = self.app.login(&email, "customer", None).await.token();
        (email, account, token)
    }
}

// ── Imágenes de prueba ──────────────────────────────────────────────────────

fn encoded(format: ImageFormat, width: u32, height: u32) -> Vec<u8> {
    let image = DynamicImage::ImageRgb8(RgbImage::from_fn(width, height, |x, y| {
        Rgb([(x % 256) as u8, (y % 256) as u8, 120])
    }));
    let mut out = Vec::new();
    image.write_to(&mut Cursor::new(&mut out), format).unwrap();
    out
}

/// JPEG con un bloque EXIF que incluye una marca de GPS.
fn jpeg_with_exif() -> Vec<u8> {
    let jpeg = encoded(ImageFormat::Jpeg, 32, 16);
    let mut exif = b"Exif\0\0".to_vec();
    // TIFF little-endian con una sola entrada: orientación 6 (girar 90°).
    exif.extend_from_slice(b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0\0\0\0\0");
    exif.extend_from_slice(b"GPSLatitude=-33.4489;GPSLongitude=-70.6693");
    let mut out = jpeg[..2].to_vec();
    out.extend_from_slice(&[0xFF, 0xE1]);
    out.extend_from_slice(&u16::try_from(exif.len() + 2).unwrap().to_be_bytes());
    out.extend_from_slice(&exif);
    out.extend_from_slice(&jpeg[2..]);
    out
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0_u32, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte), |c, _| {
            (c >> 1) ^ (0xEDB8_8320 & 0_u32.wrapping_sub(c & 1))
        })
    })
}

/// PNG diminuto cuya cabecera declara `width` x `height`.
fn png_bomb(width: u32, height: u32) -> Vec<u8> {
    let mut png = encoded(ImageFormat::Png, 4, 4);
    png[16..20].copy_from_slice(&width.to_be_bytes());
    png[20..24].copy_from_slice(&height.to_be_bytes());
    let crc = crc32(&png[12..29]);
    png[29..33].copy_from_slice(&crc.to_be_bytes());
    png
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

// ── Pruebas ─────────────────────────────────────────────────────────────────

/// #10 y #19.
#[tokio::test]
async fn attachments_need_consent_and_are_sanitized() {
    let w = world().await;
    let shop = w.shop().await;
    let booked = w.book(&shop, 10, None, false).await;
    let guest = Who::Guest(&booked.token);

    // Sin consentimiento no hay URL de subida, ni queda nada escrito.
    let denied = w
        .attachment_call(
            &shop,
            booked.id,
            "presign",
            guest,
            json!({ "content_type": "image/jpeg", "size_bytes": 100 }),
        )
        .await;
    assert_eq!(denied.status, StatusCode::BAD_REQUEST);
    assert_eq!(denied.error(), "consent_required");
    let count = "SELECT count(*) FROM booking_attachments WHERE booking_id = $1";
    assert_eq!(w.app.scalar(count, booked.id).await, 0);
    let too_big = w
        .attachment_call(
            &shop,
            booked.id,
            "presign",
            guest,
            json!({ "content_type": "image/jpeg", "size_bytes": 5 * 1024 * 1024 + 1,
                    "sensitive_data_processing": "borrador-2" }),
        )
        .await;
    assert_eq!(too_big.status, StatusCode::BAD_REQUEST);

    // EXIF/GPS desaparece y la orientación que llevaba se aplica a los píxeles.
    let original = jpeg_with_exif();
    assert!(contains(&original, b"GPSLatitude"));
    let (id, reply) = w
        .upload(&shop, booked.id, guest, "image/jpeg", original)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["status"], "ready");
    assert_eq!(
        (
            reply.body["width_px"].as_u64(),
            reply.body["height_px"].as_u64()
        ),
        (Some(16), Some(32))
    );
    let clean = w.stored(id).await.unwrap();
    assert!(!contains(&clean, b"GPSLatitude") && !contains(&clean, b"Exif"));
    assert!(clean.starts_with(&[0xFF, 0xD8, 0xFF]));
    assert!(
        w.storage
            .get(&format!("uploads/{id}"), 8 << 20)
            .await
            .unwrap()
            .is_none(),
        "el original no se conserva"
    );
    let consents = "SELECT count(*) FROM privacy_consents
                     WHERE booking_id = $1 AND purpose = 'sensitive_data_processing' AND granted";
    assert_eq!(w.app.scalar(consents, booked.id).await, 1);

    // Falso .jpg, tipo cambiado y bombas de descompresión.
    for (content_type, bytes) in [
        (
            "image/jpeg",
            b"<html><script>alert(1)</script></html>".to_vec(),
        ),
        ("image/jpeg", encoded(ImageFormat::Png, 8, 8)),
        ("image/png", png_bomb(60_000, 60_000)),
        ("image/png", png_bomb(9_000, 9_000)),
    ] {
        let (id, reply) = w.upload(&shop, booked.id, guest, content_type, bytes).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
        assert!(w.stored(id).await.is_none());
        let status = "SELECT status FROM booking_attachments WHERE id = $1";
        assert_eq!(w.text(status, id).await, "rejected");
    }

    // Máximo cinco imágenes (hay una); las rechazadas no ocupan cupo.
    for format in [
        ImageFormat::Png,
        ImageFormat::WebP,
        ImageFormat::Png,
        ImageFormat::Jpeg,
    ] {
        let mime = format.to_mime_type();
        let (_, reply) = w
            .upload(&shop, booked.id, guest, mime, encoded(format, 8, 8))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{mime} {}", reply.body);
    }
    let sixth = w
        .attachment_call(
            &shop,
            booked.id,
            "presign",
            guest,
            json!({ "content_type": "image/png", "size_bytes": 10 }),
        )
        .await;
    assert_eq!(sixth.status, StatusCode::BAD_REQUEST, "{}", sixth.body);
}

/// #15 y #18.
#[tokio::test]
async fn downloads_follow_abac_and_are_audited() {
    let w = world().await;
    let (shop, other) = (w.shop().await, w.shop().await);
    let booked = w.book(&shop, 10, None, true).await;
    let neighbour = w.book(&shop, 12, None, false).await;
    let (id, reply) = w
        .upload(
            &shop,
            booked.id,
            Who::Guest(&booked.token),
            "image/png",
            encoded(ImageFormat::Png, 8, 8),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);

    // Token de otra reserva, o por la URL de otro local: nada.
    for (target, booking, token) in [
        (&shop, booked.id, &neighbour.token),
        (&other, booked.id, &booked.token),
    ] {
        let reply = w
            .attachment_call(
                target,
                booking,
                "presign",
                Who::Guest(token),
                json!({ "content_type": "image/png", "size_bytes": 10,
                        "sensitive_data_processing": "borrador-2" }),
            )
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.body);
    }

    let path = format!(
        "/admin/tenants/{}/bookings/{}/attachments",
        shop.tenant, booked.id
    );
    let one = format!("{path}/{id}");
    let assigned = w
        .app
        .login(&shop.staff.email, "staff", Some(shop.tenant))
        .await
        .token();
    let listed = w.app.get(&path, &assigned).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(listed.body.as_array().unwrap().len(), 1);
    let link = w.app.get(&one, &assigned).await;
    assert_eq!(link.status, StatusCode::OK, "{}", link.body);
    assert_eq!(link.body["expires_in_secs"], 300);
    let url = link.body["url"].as_str().unwrap();
    let (status, bytes, disposition) = w.file(Method::GET, url, None, Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(bytes.starts_with(b"\x89PNG"));
    assert!(disposition.unwrap().starts_with("attachment;"));
    // La firma cubre el método, la clave y el vencimiento.
    let (status, ..) = w.file(Method::PUT, url, Some("image/png"), vec![1]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, ..) = w
        .file(
            Method::GET,
            &url.replace("expires=", "expires=9"),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Cada URL entregada queda auditada.
    w.app.get(&one, &assigned).await;
    assert_eq!(w.audits(shop.tenant, "attachment.download").await, 2);

    // `staff` sin la cita asignada y propietario de otro local.
    let colleague = w.app.member(shop.tenant, Role::Staff, true).await;
    let colleague = w
        .app
        .login(&colleague.email, "staff", Some(shop.tenant))
        .await
        .token();
    let reply = w.app.get(&one, &colleague).await;
    assert!(
        matches!(reply.status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "{}",
        reply.status
    );
    let outsider = w
        .app
        .enroll(&other.owner.email, "staff", Some(other.tenant))
        .await;
    assert_eq!(
        w.app.get(&one, &outsider.token).await.status,
        StatusCode::FORBIDDEN
    );
    let crossed = format!(
        "/admin/tenants/{}/bookings/{}/attachments/{id}",
        other.tenant, booked.id
    );
    assert_eq!(
        w.app.get(&crossed, &outsider.token).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(w.audits(shop.tenant, "attachment.download").await, 2);

    // La auditoría es inmutable para la aplicación y también para el dueño de las tablas.
    for pool in [&w.app.runtime, &w.app.admin] {
        for sql in [
            "UPDATE audit_events SET action = 'x' WHERE tenant_id = $1",
            "DELETE FROM audit_events WHERE tenant_id = $1",
        ] {
            let result = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
                .bind(shop.tenant)
                .execute(pool)
                .await;
            // El dueño siempre choca con el disparador; la aplicación, con el privilegio.
            assert!(result.is_err(), "{sql}");
        }
    }
    w.assert_chain(Some(shop.tenant)).await;
}

/// #14: cartera y su exportación con Step-Up.
#[tokio::test]
async fn crm_export_needs_recent_mfa() {
    let w = world().await;
    let shop = w.shop().await;
    let (email, _, customer) = w.customer().await;
    w.book(&shop, 10, Some(&customer), false).await;
    let list = format!("/admin/tenants/{}/customers", shop.tenant);
    let export = format!("{list}/export");

    let owner = w
        .app
        .enroll(&shop.owner.email, "staff", Some(shop.tenant))
        .await;
    let cards = w.app.post(&export, Some(&owner.token), json!({})).await;
    assert_eq!(cards.status, StatusCode::OK, "{}", cards.body);
    assert_eq!(cards.body[0]["email"], email.as_str());
    assert_eq!(cards.body[0]["full_name"], "Persona Prueba");
    assert_eq!(w.audits(shop.tenant, "customer_crm.export").await, 1);

    let staff = w
        .app
        .login(&shop.staff.email, "staff", Some(shop.tenant))
        .await
        .token();
    assert_eq!(w.app.get(&list, &staff).await.status, StatusCode::FORBIDDEN);
    let reply = w.app.post(&export, Some(&staff), json!({})).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);

    w.app
        .execute(
            "UPDATE auth_sessions SET auth_time = now() - interval '6 minutes'
              WHERE account_id = $1",
            shop.owner.account,
        )
        .await;
    let stale = w.app.refresh(&owner.cookie).await.token();
    assert_eq!(w.app.get(&list, &stale).await.status, StatusCode::OK);
    let reply = w.app.post(&export, Some(&stale), json!({})).await;
    assert_eq!(reply.error(), "step_up_required", "{}", reply.body);
    assert_eq!(w.audits(shop.tenant, "customer_crm.export").await, 1);
    w.assert_chain(Some(shop.tenant)).await;
}

/// #17: supresión en un local (`tenant_subject`) frente a la de la cuenta (`platform_account`).
#[tokio::test]
async fn suppression_shreds_only_its_scope() {
    let w = world().await;
    let (a, b) = (w.shop().await, w.shop().await);
    let (email, account, _) = w.customer().await;
    let session = w.app.enroll(&email, "customer", None).await;
    let token = session.token.clone();

    let in_a = w.book(&a, 10, Some(&token), true).await;
    let in_b = w.book(&b, 10, Some(&token), true).await;
    w.pay(&a, &in_a).await;
    w.pay(&b, &in_b).await;
    let image = || encoded(ImageFormat::Png, 8, 8);
    let (file_a, reply) = w
        .upload(&a, in_a.id, Who::Customer(&token), "image/png", image())
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let (file_b, _) = w
        .upload(&b, in_b.id, Who::Customer(&token), "image/png", image())
        .await;

    let evidence = "SELECT concat_ws('|',
          (SELECT string_agg(concat_ws(':', p.id, p.status, p.amount_clp), ',' ORDER BY p.id)
             FROM payments p WHERE p.booking_id = $1),
          (SELECT string_agg(concat_ws(':', c.consent_type, encode(c.statement_text_sha256,
             'hex')), ',' ORDER BY c.id) FROM booking_consents c WHERE c.booking_id = $1))";
    let before = w.text(evidence, in_a.id).await;
    let tenant_key = "SELECT count(*) FROM encryption_keys k JOIN bookings b
          ON b.subject_key_id = k.id WHERE b.id = $1 AND k.scope_type = 'tenant_subject'
          AND k.wrapped_dek IS NULL AND k.shredded_at IS NOT NULL";
    let account_key = "SELECT count(*) FROM encryption_keys k JOIN accounts a ON a.key_id = k.id
          WHERE a.id = $1 AND k.scope_type = 'platform_account' AND k.wrapped_dek IS NOT NULL";

    // Con la cita confirmada no se suprime nada.
    let asked = w
        .app
        .post(
            "/me/privacy/requests",
            Some(&token),
            json!({ "request_type": "suppression", "tenant_id": a.tenant }),
        )
        .await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let request = asked.body["id"].as_str().unwrap().to_owned();
    let due = |r: &Value, field: &str| r[field].as_str().unwrap().parse::<Timestamp>().unwrap();
    assert_eq!(
        due(&asked.body, "legal_due_at").as_second() - due(&asked.body, "received_at").as_second(),
        30 * 86_400
    );
    let owner = w.app.enroll(&a.owner.email, "staff", Some(a.tenant)).await;
    let execute = format!(
        "/admin/tenants/{}/privacy/requests/{request}/execute",
        a.tenant
    );
    let blocked = w.app.post(&execute, Some(&owner.token), json!({})).await;
    assert_eq!(blocked.status, StatusCode::CONFLICT, "{}", blocked.body);
    assert_eq!(blocked.error(), "subject_has_obligations");
    assert!(w.stored(file_a).await.is_some());
    assert_eq!(w.app.scalar(tenant_key, in_a.id).await, 0);

    w.close_bookings(a.tenant).await;
    let done = w.app.post(&execute, Some(&owner.token), json!({})).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(done.body["status"], "partially_completed_legal_retention");

    assert_eq!(w.app.scalar(tenant_key, in_a.id).await, 1);
    assert!(w.stored(file_a).await.is_none());
    assert_eq!(w.text(evidence, in_a.id).await, before);
    let erased = "SELECT count(*) FROM bookings b
          JOIN booking_sensitive_notes n ON n.booking_id = b.id
          JOIN booking_attachments f ON f.booking_id = b.id
         WHERE b.id = $1 AND b.customer_notes_enc IS NULL AND n.content_enc IS NULL
           AND n.shredded_at IS NOT NULL AND f.status = 'deleted'";
    assert_eq!(w.app.scalar(erased, in_a.id).await, 1);
    // La cuenta global y el otro local siguen intactos.
    assert_eq!(w.app.scalar(account_key, account).await, 1);
    assert_eq!(w.app.scalar(tenant_key, in_b.id).await, 0);
    assert!(w.stored(file_b).await.is_some());
    assert_eq!(
        w.app.login(&email, "customer", None).await.status,
        StatusCode::OK
    );
    // El local deja de ver al titular en su cartera.
    let list = format!("/admin/tenants/{}/customers", a.tenant);
    assert_eq!(w.app.get(&list, &owner.token).await.body, json!([]));
    w.assert_chain(Some(a.tenant)).await;

    // Puede volver a reservar ahí: estrena clave.
    let again = w.book(&a, 14, Some(&token), false).await;
    assert_eq!(w.app.scalar(tenant_key, again.id).await, 0);
    w.close_bookings(a.tenant).await;

    // ── Cuenta global: automática, pero espera mientras B tenga una cita viva ──
    let asked = w
        .app
        .post(
            "/me/privacy/requests",
            Some(&token),
            json!({ "request_type": "suppression" }),
        )
        .await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let request: Uuid = asked.body["id"].as_str().unwrap().parse().unwrap();
    let status = "SELECT status FROM data_subject_requests WHERE id = $1";
    w.app.state.privacy.run_jobs().await.unwrap();
    assert_eq!(w.text(status, request).await, "in_progress");
    assert_eq!(w.app.scalar(account_key, account).await, 1);
    assert!(w.stored(file_b).await.is_some());

    w.close_bookings(b.tenant).await;
    w.app
        .execute(
            "UPDATE outbox_jobs SET run_at = now() WHERE job_type = 'privacy.suppress'
                AND payload ->> 'request' = $1::text",
            request,
        )
        .await;
    w.app.state.privacy.run_jobs().await.unwrap();
    assert_eq!(
        w.text(status, request).await,
        "partially_completed_legal_retention"
    );

    assert_eq!(w.app.scalar(account_key, account).await, 0);
    let account_gone = "SELECT count(*) FROM accounts a
          JOIN encryption_keys k ON k.id = a.key_id
          JOIN customers c ON c.account_id = a.id
         WHERE a.id = $1 AND a.status = 'deleted' AND a.email_enc IS NULL
           AND a.email_bidx IS NULL AND c.full_name_enc IS NULL AND k.wrapped_dek IS NULL
           AND k.shredded_at IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM password_credentials p WHERE p.account_id = a.id)
           AND NOT EXISTS (SELECT 1 FROM mfa_factors f WHERE f.account_id = a.id)";
    assert_eq!(w.app.scalar(account_gone, account).await, 1);
    assert_eq!(w.app.scalar(tenant_key, in_b.id).await, 1);
    assert!(w.stored(file_b).await.is_none());
    assert_eq!(w.text(evidence, in_a.id).await, before);
    let payments = "SELECT count(*) FROM payments WHERE booking_id = $1 AND status = 'paid'";
    assert_eq!(w.app.scalar(payments, in_b.id).await, 1);
    assert_ne!(
        w.app.login(&email, "customer", None).await.status,
        StatusCode::OK
    );
    assert_ne!(w.app.refresh(&session.cookie).await.status, StatusCode::OK);
    w.assert_chain(Some(b.tenant)).await;
    w.assert_chain(None).await;
}

/// #17 para invitados: la supresión de una reserva no alcanza a las demás.
#[tokio::test]
async fn guest_suppression_is_isolated_per_booking() {
    let w = world().await;
    let shop = w.shop().await;
    let first = w.book(&shop, 10, None, true).await;
    let second = w.book(&shop, 12, None, true).await;
    w.close_bookings(shop.tenant).await;
    let owner = w
        .app
        .enroll(&shop.owner.email, "staff", Some(shop.tenant))
        .await;
    let base = format!("/admin/tenants/{}/privacy/requests", shop.tenant);
    let new = |kind: &str| json!({ "request_type": kind, "booking_id": first.id });

    // Acceso: paquete generado por la cola, con lo que el titular entregó.
    let access = w.app.post(&base, Some(&owner.token), new("access")).await;
    assert_eq!(access.status, StatusCode::CREATED, "{}", access.body);
    let access = access.body["id"].as_str().unwrap().to_owned();
    let queued = w
        .app
        .post(
            &format!("{base}/{access}/execute"),
            Some(&owner.token),
            json!({}),
        )
        .await;
    assert_eq!(queued.status, StatusCode::OK, "{}", queued.body);
    w.app.state.privacy.run_jobs().await.unwrap();
    let export = w
        .app
        .get(&format!("{base}/{access}/export"), &owner.token)
        .await;
    assert_eq!(export.status, StatusCode::OK, "{}", export.body);
    let url = export.body["package"]["url"].as_str().unwrap().to_owned();
    let (status, bytes, _) = w.file(Method::GET, &url, None, Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    let package: Value = serde_json::from_slice(&bytes).unwrap();
    let booking = &package["tenants"][0]["bookings"][0];
    assert_eq!(booking["contact"]["name"], "Ana Invitada");
    assert_eq!(booking["sensitive_notes"][0], "alergia al látex");
    assert_eq!(
        package["tenants"][0]["bookings"].as_array().unwrap().len(),
        1
    );

    let suppression = w
        .app
        .post(&base, Some(&owner.token), new("suppression"))
        .await;
    let suppression = suppression.body["id"].as_str().unwrap().to_owned();
    let done = w
        .app
        .post(
            &format!("{base}/{suppression}/execute"),
            Some(&owner.token),
            json!({}),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    let shredded = "SELECT count(*) FROM bookings b JOIN encryption_keys k
          ON k.id = b.subject_key_id WHERE b.id = $1 AND k.scope_type = 'guest_booking'
          AND k.wrapped_dek IS NULL AND b.guest_name_enc IS NULL AND b.guest_email_bidx IS NULL";
    assert_eq!(w.app.scalar(shredded, first.id).await, 1);
    assert_eq!(w.app.scalar(shredded, second.id).await, 0);
    // El paquete exportado se borra con el resto y el enlace de gestión deja de servir.
    let (status, ..) = w.file(Method::GET, &url, None, Vec::new()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let manage = w
        .app
        .call(
            Method::GET,
            &format!("/manage/{}", first.token),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(manage.status, StatusCode::NOT_FOUND);
    w.assert_chain(Some(shop.tenant)).await;
}

/// Consentimientos *append-only* (#10) y retención.
#[tokio::test]
async fn consents_are_revocable_and_retention_applies() {
    let w = world().await;
    let shop = w.shop().await;
    let (_, _, token) = w.customer().await;
    let booked = w.book(&shop, 10, Some(&token), true).await;
    let (file, _) = w
        .upload(
            &shop,
            booked.id,
            Who::Customer(&token),
            "image/png",
            encoded(ImageFormat::Png, 8, 8),
        )
        .await;

    let revoke = "/me/privacy/consents/sensitive_data_processing/revoke";
    let reply = w.app.post(revoke, Some(&token), json!({})).await;
    assert_eq!(reply.body["revoked"], 1, "{}", reply.body);
    let again = w.app.post(revoke, Some(&token), json!({})).await;
    assert_eq!(again.body["revoked"], 0);
    let listed = w.app.get("/me/privacy/consents", &token).await;
    let rows = listed.body.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r["effective"] == false));
    let update = sqlx::query("UPDATE privacy_consents SET granted = true")
        .execute(&w.app.runtime)
        .await;
    assert!(update.is_err());
    // Revocado: una subida nueva vuelve a pedirlo.
    let reply = w
        .attachment_call(
            &shop,
            booked.id,
            "presign",
            Who::Customer(&token),
            json!({ "content_type": "image/png", "size_bytes": 10 }),
        )
        .await;
    assert_eq!(reply.error(), "consent_required", "{}", reply.body);

    // El local ajusta sus plazos sin pasar del máximo.
    let owner = w
        .app
        .enroll(&shop.owner.email, "staff", Some(shop.tenant))
        .await;
    let retention = format!("/admin/tenants/{}/privacy/retention", shop.tenant);
    let put =
        |days: u32| json!({ "data_category": "reference_attachments", "retention_days": days });
    let over = w
        .app
        .call(
            Method::PUT,
            &retention,
            Some(&owner.token),
            None,
            Some(put(181)),
        )
        .await;
    assert_eq!(over.status, StatusCode::BAD_REQUEST, "{}", over.body);
    let ok = w
        .app
        .call(
            Method::PUT,
            &retention,
            Some(&owner.token),
            None,
            Some(put(60)),
        )
        .await;
    assert_eq!(ok.status, StatusCode::NO_CONTENT, "{}", ok.body);
    let widen = sqlx::query(
        "UPDATE retention_policies SET max_allowed_days = 999, retention_days = 999
          WHERE tenant_id = $1",
    )
    .bind(shop.tenant)
    .execute(&w.app.admin)
    .await;
    assert!(widen.is_err(), "el máximo global no se amplía");

    // 61 días después de la cita caen las fotos; las notas (180 días) todavía no.
    let age = |days: i32| {
        format!(
            "UPDATE bookings SET status = 'completed',
                    requested_start_at = now() - interval '{days} days 1 hour',
                    requested_end_at = now() - interval '{days} days' WHERE id = $1"
        )
    };
    w.app.execute(&age(59), booked.id).await;
    w.app.state.privacy.run_retention().await.unwrap();
    assert!(w.stored(file).await.is_some());
    w.app.execute(&age(61), booked.id).await;
    let pass = w.app.state.privacy.run_retention().await.unwrap();
    assert_eq!(pass.failed, 0);
    assert!(w.stored(file).await.is_none());
    let notes = "SELECT count(*) FROM booking_sensitive_notes
                  WHERE booking_id = $1 AND content_enc IS NOT NULL";
    assert_eq!(w.app.scalar(notes, booked.id).await, 1);
    w.app.execute(&age(181), booked.id).await;
    w.app.state.privacy.run_retention().await.unwrap();
    assert_eq!(w.app.scalar(notes, booked.id).await, 0);
    w.assert_chain(Some(shop.tenant)).await;
}

/// Rutas de plataforma: incidentes y RAT.
#[tokio::test]
async fn platform_records_incidents_and_processors() {
    let w = world().await;
    let (email, account) = w.app.account().await;
    sqlx::query("INSERT INTO platform_admins (account_id, status) VALUES ($1, 'active')")
        .bind(account)
        .execute(&w.app.admin)
        .await
        .unwrap();
    let admin = w.app.enroll(&email, "platform_admin", None).await;
    let processor = json!({
        "name": format!("Almacenamiento {}", Uuid::new_v4()),
        "purpose": "archivos privados",
        "data_categories": ["reference_attachments"],
        "hosting_country": "US",
        "transfer_mechanism": "cláusulas contractuales",
    });
    let created = w
        .app
        .post(
            "/platform/processors",
            Some(&admin.token),
            processor.clone(),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let repeated = w
        .app
        .post("/platform/processors", Some(&admin.token), processor)
        .await;
    assert_eq!(repeated.status, StatusCode::CONFLICT);
    let incident = json!({
        "severity": "high", "summary": "acceso indebido", "status": "open",
        "detected_at": Timestamp::now().to_string(),
    });
    let created = w
        .app
        .post("/platform/incidents", Some(&admin.token), incident)
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let listed = w.app.get("/platform/incidents", &admin.token).await;
    assert!(!listed.body.as_array().unwrap().is_empty());
    let (_, _, customer) = w.customer().await;
    assert_eq!(
        w.app.get("/platform/processors", &customer).await.status,
        StatusCode::FORBIDDEN
    );
    w.assert_chain(None).await;
}

// ── Revocación, retención del contacto y archivos ───────────────────────────

#[tokio::test]
async fn revoking_consent_stops_reading_at_once() {
    let w = world().await;
    let shop = w.shop().await;
    let (_, _, token) = w.customer().await;
    let booked = w.book(&shop, 10, Some(&token), true).await;
    let (file, _) = w
        .upload(
            &shop,
            booked.id,
            Who::Customer(&token),
            "image/png",
            encoded(ImageFormat::Png, 8, 8),
        )
        .await;
    let owner = w
        .app
        .enroll(&shop.owner.email, "staff", Some(shop.tenant))
        .await
        .token;
    let staff = w
        .app
        .enroll(&shop.staff.email, "staff", Some(shop.tenant))
        .await
        .token;
    let base = format!("/admin/tenants/{}/bookings/{}", shop.tenant, booked.id);
    let paths = [
        format!("{base}/sensitive-notes"),
        format!("{base}/attachments"),
        format!("{base}/attachments/{file}"),
    ];
    // El profesional asignado también puede comprobar el consentimiento bajo RLS.
    for reader in [&owner, &staff] {
        for path in &paths {
            let reply = w.app.get(path, reader).await;
            assert_eq!(reply.status, StatusCode::OK, "{path}: {}", reply.body);
        }
    }
    let revoke = "/me/privacy/consents/sensitive_data_processing/revoke";
    w.app.post(revoke, Some(&token), json!({})).await;
    for reader in [&owner, &staff] {
        for path in &paths {
            let reply = w.app.get(path, reader).await;
            assert_eq!(
                (reply.status, reply.error()),
                (StatusCode::FORBIDDEN, "consent_revoked"),
                "{path}"
            );
        }
    }
    // Se borra con la retención normal, no al revocar.
    assert!(w.stored(file).await.is_some());
}

#[tokio::test]
async fn guest_contacts_last_twelve_months_and_money_stays() {
    let w = world().await;
    let shop = w.shop().await;
    let old = w.book(&shop, 10, None, false).await;
    let recent = w.book(&shop, 11, None, false).await;
    let owed = w.book(&shop, 12, None, false).await;
    w.pay(&shop, &old).await;
    let age = |status: &str, days: i32| {
        format!(
            "UPDATE bookings SET status = '{status}',
                    requested_start_at = now() - interval '{days} days 1 hour',
                    requested_end_at = now() - interval '{days} days' WHERE id = $1"
        )
    };
    w.app.execute(&age("completed", 366), old.id).await;
    w.app.execute(&age("completed", 364), recent.id).await;
    // Cancelada por el local y sin resolver: todavía hay a quién responderle.
    w.app.execute(&age("confirmed", 400), owed.id).await;
    let pass = w.app.state.privacy.run_retention().await.unwrap();
    assert_eq!(pass.failed, 0);
    let contact = "SELECT count(*) FROM bookings WHERE id = $1
                     AND (guest_email_enc IS NOT NULL OR guest_email_bidx IS NOT NULL)";
    assert_eq!(w.app.scalar(contact, old.id).await, 0);
    assert_eq!(w.app.scalar(contact, recent.id).await, 1);
    assert_eq!(w.app.scalar(contact, owed.id).await, 1);
    let shredded = "SELECT count(*) FROM bookings b JOIN encryption_keys k
                        ON k.id = b.subject_key_id
                     WHERE b.id = $1 AND k.wrapped_dek IS NULL";
    assert_eq!(w.app.scalar(shredded, old.id).await, 1);
    let paid = "SELECT count(*) FROM payments WHERE booking_id = $1 AND amount_clp = 6000";
    assert_eq!(w.app.scalar(paid, old.id).await, 1);
    let evidence = "SELECT count(*) FROM booking_consents WHERE booking_id = $1";
    assert!(w.app.scalar(evidence, old.id).await >= 1);
    w.assert_chain(Some(shop.tenant)).await;
}

#[tokio::test]
async fn file_deletions_survive_a_storage_failure_and_a_crash() {
    let w = world().await;
    let shop = w.shop().await;
    let booked = w.book(&shop, 10, None, true).await;
    let (file, _) = w
        .upload(
            &shop,
            booked.id,
            Who::Guest(&booked.token),
            "image/png",
            encoded(ImageFormat::Png, 8, 8),
        )
        .await;
    let key = w
        .text(
            "SELECT storage_key FROM booking_attachments WHERE id = $1",
            file,
        )
        .await;
    // Quedó encolado por un proceso que cayó justo después de confirmar.
    sqlx::query(
        "INSERT INTO outbox_jobs (id, tenant_id, job_type, dedupe_key, payload, status, run_at,
             locked_at, locked_by, attempts)
         VALUES (gen_random_uuid(), $1, 'privacy.delete_file', gen_random_uuid()::text,
             jsonb_build_object('key', $2::text), 'processing', now(),
             now() - interval '6 minutes', 'caido', 1)",
    )
    .bind(shop.tenant)
    .bind(&key)
    .execute(&w.app.admin)
    .await
    .unwrap();
    w.app.state.privacy.run_jobs().await.unwrap();
    assert!(w.stored(file).await.is_none());
    let pending = "SELECT count(*) FROM outbox_jobs WHERE tenant_id = $1
                     AND job_type = 'privacy.delete_file' AND status <> 'done'";
    assert_eq!(w.app.scalar(pending, shop.tenant).await, 0);
}

// ── Plataforma ──────────────────────────────────────────────────────────────

impl World {
    async fn platform_admin(&self) -> (Uuid, String) {
        let (email, account) = self.app.account().await;
        self.app
            .execute(
                "INSERT INTO platform_admins (account_id, status) VALUES ($1, 'active')",
                account,
            )
            .await;
        let token = self.app.enroll(&email, "platform_admin", None).await.token;
        (account, token)
    }
}

#[tokio::test]
async fn break_glass_opens_only_what_it_names_and_everything_is_audited() {
    let w = world().await;
    let (shop, other) = (w.shop().await, w.shop().await);
    let booked = w.book(&shop, 10, None, true).await;
    let (admin, token) = w.platform_admin().await;
    let base = format!("/platform/tenants/{}", shop.tenant);
    let (from, to) = (at(0), at(23));
    let list = format!("{base}/bookings?from={from}&to={to}");
    let detail = format!("{base}/bookings/{}", booked.id);
    let notes = format!("{detail}/sensitive-notes");
    let trail = format!("{base}/audit-events");
    for path in [&list, &detail, &notes, &trail] {
        assert_eq!(
            w.app.get(path, &token).await.status,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    let owner = w
        .app
        .enroll(&shop.owner.email, "staff", Some(shop.tenant))
        .await
        .token;
    let granted = w
        .app
        .post(
            &format!("/admin/tenants/{}/break-glass", shop.tenant),
            Some(&owner),
            json!({ "platform_admin_account_id": admin, "ticket_ref": "T-1",
                    "reason": "soporte", "duration_minutes": 30,
                    "scopes": ["booking:read", "audit:read"] }),
        )
        .await;
    assert_eq!(granted.status, StatusCode::CREATED, "{}", granted.body);
    let listed = w.app.get(&list, &token).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(listed.body.as_array().unwrap().len(), 1);
    assert_eq!(w.app.get(&detail, &token).await.status, StatusCode::OK);
    // Sin orden legal no hay notas, y otro local sigue cerrado.
    assert_eq!(
        w.app.get(&notes, &token).await.status,
        StatusCode::FORBIDDEN
    );
    let foreign = format!(
        "/platform/tenants/{}/bookings?from={from}&to={to}",
        other.tenant
    );
    assert_eq!(
        w.app.get(&foreign, &token).await.status,
        StatusCode::FORBIDDEN
    );
    let crossed = format!("/platform/tenants/{}/bookings/{}", other.tenant, booked.id);
    assert_eq!(
        w.app.get(&crossed, &token).await.status,
        StatusCode::FORBIDDEN
    );

    // Con orden legal sí, y queda registrado con la concesión.
    let legal = w
        .app
        .post(
            "/platform/break-glass",
            Some(&token),
            json!({ "tenant_id": shop.tenant, "ticket_ref": "T-2", "reason": "orden",
                    "legal_order_ref": "ROL-1", "duration_minutes": 30,
                    "scopes": ["booking:sensitive_read"] }),
        )
        .await;
    assert_eq!(legal.status, StatusCode::CREATED, "{}", legal.body);
    let read = w.app.get(&notes, &token).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let audited = "SELECT count(*) FROM audit_events WHERE tenant_id = $1
                     AND action = 'booking.sensitive_read' AND actor_type = 'platform_admin'
                     AND break_glass_grant_id IS NOT NULL";
    assert_eq!(w.app.scalar(audited, shop.tenant).await, 1);

    // El dueño ve en su propia auditoría lo que hizo la plataforma; el profesional no.
    let own = format!("/admin/tenants/{}/audit-events", shop.tenant);
    let events = w.app.get(&own, &owner).await;
    assert_eq!(events.status, StatusCode::OK, "{}", events.body);
    let events = events.body.as_array().unwrap().clone();
    assert!(events.iter().any(|e| e["action"] == "break_glass.used"));
    let last = events.last().unwrap()["seq"].as_i64().unwrap();
    let page = w.app.get(&format!("{own}?before={last}"), &owner).await;
    assert!(
        page.body
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["seq"].as_i64().unwrap() < last)
    );
    let staff = w
        .app
        .enroll(&shop.staff.email, "staff", Some(shop.tenant))
        .await
        .token;
    assert_eq!(w.app.get(&own, &staff).await.status, StatusCode::FORBIDDEN);
    w.assert_chain(Some(shop.tenant)).await;
}

#[tokio::test]
async fn a_suspended_tenant_disappears_and_takes_no_bookings() {
    let w = world().await;
    let shop = w.shop().await;
    let kept = w.book(&shop, 10, None, false).await;
    let (_, token) = w.platform_admin().await;
    let path = format!("/platform/tenants/{}/suspend", shop.tenant);
    let owner = w
        .app
        .enroll(&shop.owner.email, "staff", Some(shop.tenant))
        .await
        .token;
    assert_eq!(
        w.app.post(&path, Some(&owner), json!({})).await.status,
        StatusCode::FORBIDDEN
    );
    for _ in 0..2 {
        let done = w.app.post(&path, Some(&token), json!({})).await;
        assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
    }
    assert_eq!(w.audits(shop.tenant, "tenant.suspend").await, 1);
    let missing = format!("/platform/tenants/{}/suspend", Uuid::new_v4());
    assert_eq!(
        w.app.post(&missing, Some(&token), json!({})).await.status,
        StatusCode::NOT_FOUND
    );
    let request = Request::builder()
        .uri(format!("/api/v1/directory/tenants/{}", shop.slug))
        .body(Body::empty())
        .unwrap();
    assert_eq!(w.app.send(request).await.status, StatusCode::NOT_FOUND);
    // La cita que ya existía sigue accesible para su cliente.
    let request = Request::builder()
        .uri(format!("/api/v1/manage/{}", kept.token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(w.app.send(request).await.status, StatusCode::OK);
}
