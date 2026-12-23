//! Cliente HTTP y siembra compartidos por las pruebas de integración.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use api::SharedState;
use aws_lc_rs::signature::Ed25519KeyPair;
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use domain::rbac::Role;
use infrastructure::{
    crypto::{BlindIndex, EnvelopeCrypto, random_bytes},
    jwt::JwtKeys,
    passkey::PasskeyEngine,
    password::{Argon2Hasher, Argon2Settings},
    payments::mock::MockPaymentProvider,
    toolkit::CryptoToolkit,
    totp,
};
use jiff::Timestamp;
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use uuid::Uuid;

pub const ORIGIN: &str = "http://localhost:5173";
pub const PASSWORD: &str = "correcto-caballo-bateria";
pub const ISSUER: &str = "https://reservas.test";

pub struct App {
    pub router: Router,
    pub state: SharedState,
    /// Superusuario: siembra datos y verifica, sin RLS.
    pub admin: PgPool,
    /// `app_runtime`, igual que la aplicación.
    pub runtime: PgPool,
}

pub async fn pool(var: &str, max: u32) -> PgPool {
    let url =
        std::env::var(var).unwrap_or_else(|_| panic!("falta {var}: usar scripts/with_test_db.sh"));
    PgPoolOptions::new()
        .max_connections(max)
        .connect(&url)
        .await
        .unwrap()
}

pub fn signing_pem() -> String {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(pkcs8.as_ref())
    )
}

pub fn mock_provider() -> std::sync::Arc<MockPaymentProvider> {
    std::sync::Arc::new(MockPaymentProvider::new(zeroize::Zeroizing::new(
        random_bytes::<32>().unwrap().to_vec(),
    )))
}

/// Almacenamiento local en un directorio temporal propio.
pub fn storage() -> std::sync::Arc<infrastructure::storage::Storage> {
    let root = std::env::temp_dir().join(format!("reservas-test-{}", Uuid::new_v4().simple()));
    let secret = zeroize::Zeroizing::new(random_bytes::<32>().unwrap().to_vec());
    std::sync::Arc::new(infrastructure::storage::Storage::Local(
        infrastructure::storage::LocalStorageProvider::new(root, "http://127.0.0.1:8081", secret)
            .unwrap(),
    ))
}

pub fn toolkit() -> CryptoToolkit {
    CryptoToolkit {
        // Costo mínimo solo para pruebas.
        passwords: Argon2Hasher::new(Argon2Settings {
            memory_kib: 8192,
            iterations: 1,
            parallelism: 1,
        })
        .unwrap(),
        envelope: EnvelopeCrypto::new(1, random_bytes::<32>().unwrap()),
        blind: BlindIndex::new(random_bytes::<32>().unwrap()),
        jwt: JwtKeys::new(
            signing_pem().as_bytes(),
            "test-1".to_owned(),
            ISSUER.to_owned(),
            900,
        )
        .unwrap(),
        passkeys: PasskeyEngine::new("localhost", ORIGIN).unwrap(),
    }
}

// ── Cliente HTTP mínimo ─────────────────────────────────────────────────────

pub struct Reply {
    pub status: StatusCode,
    pub cookie: Option<String>,
    pub body: Value,
}

impl Reply {
    pub fn token(&self) -> String {
        self.body["access_token"]
            .as_str()
            .unwrap_or_else(|| panic!("sin token: {} {}", self.status, self.body))
            .to_owned()
    }

    pub fn error(&self) -> &str {
        self.body["error"].as_str().unwrap_or_default()
    }
}

impl App {
    pub async fn send(&self, request: Request<Body>) -> Reply {
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        Reply {
            status,
            cookie,
            body,
        }
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header(header::ORIGIN, ORIGIN)
            .header("x-requested-with", "XMLHttpRequest");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie.split(';').next().unwrap());
        }
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        };
        self.send(request.unwrap()).await
    }

    pub async fn get(&self, path: &str, token: &str) -> Reply {
        self.call(Method::GET, path, Some(token), None, None).await
    }

    pub async fn post(&self, path: &str, token: Option<&str>, body: Value) -> Reply {
        self.call(Method::POST, path, token, None, Some(body)).await
    }

    pub async fn refresh(&self, cookie: &str) -> Reply {
        self.call(Method::POST, "/auth/refresh", None, Some(cookie), None)
            .await
    }

    pub async fn register(&self) -> String {
        let email = format!("u{}@example.cl", Uuid::new_v4().simple());
        let reply = self
            .post(
                "/auth/register",
                None,
                json!({ "email": email, "password": PASSWORD, "full_name": "Persona Prueba" }),
            )
            .await;
        assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
        email
    }

    pub async fn login(&self, email: &str, audience: &str, tenant: Option<Uuid>) -> Reply {
        self.post(
            "/auth/login",
            None,
            json!({ "email": email, "password": PASSWORD, "audience": audience,
                    "tenant_id": tenant }),
        )
        .await
    }

    /// Cuenta registrada, con el correo ya confirmado, y su identificador.
    pub async fn account(&self) -> (String, Uuid) {
        let email = self.register().await;
        let token = self.login(&email, "customer", None).await.token();
        let id = subject(&token);
        self.execute(
            "UPDATE accounts SET email_verified_at = now() WHERE id = $1",
            id,
        )
        .await;
        (email, id)
    }

    pub async fn tenant(&self) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO tenants (id, slug, name, category) VALUES ($1, $2, 'T', 'hair_salon')",
        )
        .bind(id)
        .bind(format!("t-{}", id.simple()))
        .execute(&self.admin)
        .await
        .unwrap();
        id
    }

    pub async fn member(&self, tenant: Uuid, role: Role, can_approve: bool) -> Member {
        let (email, account) = self.account().await;
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO tenant_members (id, tenant_id, account_id, role, can_approve, status)
             VALUES ($1, $2, $3, $4, $5, 'active')",
        )
        .bind(id)
        .bind(tenant)
        .bind(account)
        .bind(role.as_str())
        .bind(can_approve)
        .execute(&self.admin)
        .await
        .unwrap();
        Member { id, email, account }
    }

    /// Login por contraseña y enrolamiento TOTP sobre esa sesión.
    pub async fn enroll(&self, email: &str, audience: &str, tenant: Option<Uuid>) -> Enrolled {
        let login = self.login(email, audience, tenant).await;
        let cookie = login.cookie.clone().unwrap();
        let weak = login.token();
        let enroll = self
            .post("/auth/mfa/totp/enroll", Some(&weak), json!({}))
            .await;
        assert_eq!(enroll.status, StatusCode::OK, "{}", enroll.body);
        let secret = totp_secret(enroll.body["otpauth_uri"].as_str().unwrap());
        let verify = self
            .post(
                "/auth/mfa/totp/verify",
                Some(&weak),
                json!({ "code": code(&secret, 0) }),
            )
            .await;
        assert_eq!(verify.status, StatusCode::OK, "{}", verify.body);
        Enrolled {
            token: verify.token(),
            cookie,
            secret,
            recovery: verify.body["recovery_codes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap().to_owned())
                .collect(),
        }
    }

    pub async fn scalar(&self, sql: &str, id: Uuid) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .bind(id)
            .fetch_one(&self.admin)
            .await
            .unwrap()
    }

    pub async fn execute(&self, sql: &str, id: Uuid) {
        sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .bind(id)
            .execute(&self.admin)
            .await
            .unwrap();
    }
}

pub struct Member {
    pub id: Uuid,
    pub email: String,
    pub account: Uuid,
}

pub struct Enrolled {
    pub token: String,
    pub cookie: String,
    pub secret: Vec<u8>,
    pub recovery: Vec<String>,
}

pub fn totp_secret(uri: &str) -> Vec<u8> {
    let base32 = uri
        .split_once("secret=")
        .unwrap()
        .1
        .split('&')
        .next()
        .unwrap();
    totp_rs::Secret::try_from_base32(base32).unwrap().to_vec()
}

/// Código desplazado `offset` segundos: cada paso solo se acepta una vez.
pub fn code(secret: &[u8], offset: i64) -> String {
    let at = Timestamp::from_second(Timestamp::now().as_second() + offset).unwrap();
    totp::code_at(secret, at).unwrap()
}

pub fn claims(token: &str) -> serde_json::Map<String, Value> {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

pub fn subject(token: &str) -> Uuid {
    claims(token)["sub"].as_str().unwrap().parse().unwrap()
}
