//! Configuración por variables de entorno. Cualquier valor ausente o inválido impide arrancar.

use std::{env, fs, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use application::{
    audit::AuditMetadata,
    booking::{LegalDocument, LegalDocuments},
    whatsapp_bot_service::BotSettings,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use infrastructure::{
    calendar::google::GoogleCalendarProvider,
    crypto::{BlindIndex, EnvelopeCrypto, parse_key, random_bytes},
    email::{Transport, dev::DevMailbox, resend::ResendEmail},
    jwt::JwtKeys,
    passkey::PasskeyEngine,
    password::{Argon2Hasher, Argon2Settings},
    payments::{
        Gateway,
        mercadopago::{MercadoPagoCheckoutPro, MercadoPagoUrls},
        mock::MockPaymentProvider,
        webpay::{TransbankWebpayPlus, WebpayEnvironment},
    },
    storage::{LocalStorageProvider, S3Settings, S3StorageProvider, Storage},
    store::PgAuthStore,
    toolkit::CryptoToolkit,
    whatsapp::{
        Messenger,
        dev::DevWhatsApp,
        meta::{MetaWhatsApp, WebhookKeys},
    },
};
use jiff::SignedDuration;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{AppState, Integrations, SharedState, WhatsAppChannel, http::HttpSettings};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("falta la variable {0}")]
    Missing(&'static str),
    #[error("valor inválido en {0}")]
    Invalid(&'static str),
}

pub struct Config {
    pub bind: SocketAddr,
    pub state: SharedState,
    pub hold_expiry_interval: Duration,
    pub availability_interval: Duration,
    pub privacy_interval: Duration,
    pub retention_interval: Duration,
    pub outbox_interval: Duration,
    pub storage: Arc<Storage>,
    /// Solo con almacenamiento local: dónde escucha su servidor de archivos.
    pub storage_bind: Option<SocketAddr>,
    pub allowed_origins: Vec<String>,
    pub audit_interval: Duration,
}

/// `APP_ENV`: en producción nada se simula ni se deja por defecto en silencio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Environment {
    Development,
    Production,
}

impl Environment {
    fn from_env() -> Result<Self, ConfigError> {
        match optional("APP_ENV", "development".to_owned())?.as_str() {
            "development" => Ok(Self::Development),
            "production" => Ok(Self::Production),
            _ => Err(ConfigError::Invalid("APP_ENV")),
        }
    }

    /// Proveedor elegido. En producción debe ser explícito y no uno de desarrollo.
    fn provider(
        self,
        name: &'static str,
        default: &str,
        simulated: &[&str],
    ) -> Result<String, ConfigError> {
        match self {
            Self::Development => optional(name, default.to_owned()),
            Self::Production => {
                let value = required(name)?;
                if simulated.contains(&value.as_str()) {
                    return Err(ConfigError::Invalid(name));
                }
                Ok(value)
            }
        }
    }

    /// Un texto en borrador no respalda una retención ni un consentimiento.
    fn check_documents(self, documents: &LegalDocuments) -> Result<(), ConfigError> {
        if self == Self::Development {
            return Ok(());
        }
        for (document, name) in [
            (
                &documents.payment_non_refundable,
                "LEGAL_NON_REFUNDABLE_VERSION",
            ),
            (&documents.age_18_plus, "LEGAL_AGE_VERSION"),
            (
                &documents.sensitive_data_processing,
                "LEGAL_SENSITIVE_VERSION",
            ),
            (&documents.operational_reminders, "LEGAL_REMINDERS_VERSION"),
            (&documents.dpa, "LEGAL_DPA_VERSION"),
        ] {
            if document.is_draft() {
                return Err(ConfigError::Invalid(name));
            }
        }
        // La exclusión del retracto debe informarse de forma expresa (Ley 19.496, art. 3 bis).
        if !documents
            .payment_non_refundable
            .text
            .to_lowercase()
            .contains("retracto")
        {
            return Err(ConfigError::Invalid("LEGAL_NON_REFUNDABLE_TEXT"));
        }
        Ok(())
    }
}

/// Textos legales definitivos por entorno; lo no definido usa el borrador.
fn documents() -> Result<LegalDocuments, ConfigError> {
    let load = |document: &mut LegalDocument, version: &'static str, text: &'static str| {
        match (env::var(version).ok(), env::var(text).ok()) {
            (None, None) => Ok(()),
            (Some(v), Some(t)) if !v.is_empty() && !t.is_empty() => {
                *document = LegalDocument {
                    version: v,
                    text: t,
                };
                Ok(())
            }
            // Un texto nuevo sin versión nueva (o al revés) falsearía la evidencia.
            _ => Err(ConfigError::Invalid(version)),
        }
    };
    let mut documents = LegalDocuments::default();
    load(
        &mut documents.payment_non_refundable,
        "LEGAL_NON_REFUNDABLE_VERSION",
        "LEGAL_NON_REFUNDABLE_TEXT",
    )?;
    load(
        &mut documents.age_18_plus,
        "LEGAL_AGE_VERSION",
        "LEGAL_AGE_TEXT",
    )?;
    load(
        &mut documents.sensitive_data_processing,
        "LEGAL_SENSITIVE_VERSION",
        "LEGAL_SENSITIVE_TEXT",
    )?;
    load(
        &mut documents.operational_reminders,
        "LEGAL_REMINDERS_VERSION",
        "LEGAL_REMINDERS_TEXT",
    )?;
    load(&mut documents.dpa, "LEGAL_DPA_VERSION", "LEGAL_DPA_TEXT")?;
    // La versión queda en la auditoría: debe pasar su filtro de datos personales.
    if AuditMetadata::default()
        .with("dpa_version", documents.dpa.version.clone())
        .is_err()
    {
        return Err(ConfigError::Invalid("LEGAL_DPA_VERSION"));
    }
    Ok(documents)
}

fn required(name: &'static str) -> Result<String, ConfigError> {
    env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or(ConfigError::Missing(name))
}

fn optional<T: std::str::FromStr>(name: &'static str, default: T) -> Result<T, ConfigError> {
    match env::var(name) {
        Ok(v) if !v.is_empty() => v.parse().map_err(|_| ConfigError::Invalid(name)),
        _ => Ok(default),
    }
}

/// Lista `clave:valor,clave:valor` de material de rotación.
fn pairs(name: &'static str) -> Result<Vec<(String, String)>, ConfigError> {
    env::var(name)
        .unwrap_or_default()
        .split(',')
        .filter(|p| !p.trim().is_empty())
        .map(|p| {
            p.trim()
                .split_once(':')
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .ok_or(ConfigError::Invalid(name))
        })
        .collect()
}

fn envelope() -> Result<EnvelopeCrypto, ConfigError> {
    let kek = parse_key(&Zeroizing::new(required("KEK_BASE64")?))
        .map_err(|_| ConfigError::Invalid("KEK_BASE64"))?;
    let mut crypto = EnvelopeCrypto::new(optional("KEK_VERSION", 1)?, kek);
    for (version, key) in pairs("KEK_PREVIOUS")? {
        let invalid = ConfigError::Invalid("KEK_PREVIOUS");
        let version = version.parse().map_err(|_| invalid)?;
        let key = parse_key(&key).map_err(|_| ConfigError::Invalid("KEK_PREVIOUS"))?;
        crypto = crypto.with_previous_kek(version, key);
    }
    Ok(crypto)
}

fn payment_provider(environment: Environment) -> Result<Gateway, ConfigError> {
    match environment
        .provider("PAYMENT_PROVIDER", "mock", &["mock"])?
        .as_str()
    {
        "mock" => mock_provider(),
        "mercadopago" => MercadoPagoCheckoutPro::new(MercadoPagoUrls {
            api_base: public_api_url()?.ok_or(ConfigError::Missing("PUBLIC_API_URL"))?,
            return_url: https_optional("PAYMENT_RETURN_URL")?,
        })
        .map(Gateway::from)
        .map_err(|_| ConfigError::Invalid("PAYMENT_PROVIDER")),
        "webpay" => {
            // Sin valor por defecto: cobrar de verdad o de prueba se elige a propósito.
            let webpay = match required("WEBPAY_ENVIRONMENT")?.as_str() {
                "integration" if environment == Environment::Development => {
                    WebpayEnvironment::Integration
                }
                "production" => WebpayEnvironment::Production,
                _ => return Err(ConfigError::Invalid("WEBPAY_ENVIRONMENT")),
            };
            let api_base = public_api_url()?.ok_or(ConfigError::Missing("PUBLIC_API_URL"))?;
            TransbankWebpayPlus::new(webpay, api_base)
                .map(Gateway::from)
                .map_err(|_| ConfigError::Invalid("PAYMENT_PROVIDER"))
        }
        _ => Err(ConfigError::Invalid("PAYMENT_PROVIDER")),
    }
}

fn https_url(value: &str, name: &'static str) -> Result<(), ConfigError> {
    url::Url::parse(value)
        .ok()
        .filter(|u| u.scheme() == "https" && u.host_str().is_some())
        .map(|_| ())
        .ok_or(ConfigError::Invalid(name))
}

fn https_optional(name: &'static str) -> Result<Option<String>, ConfigError> {
    let value = optional(name, String::new())?;
    if value.is_empty() {
        return Ok(None);
    }
    https_url(&value, name)?;
    Ok(Some(value))
}

fn public_api_url() -> Result<Option<String>, ConfigError> {
    https_optional("PUBLIC_API_URL")
}

fn integrations(environment: Environment) -> Result<Integrations, ConfigError> {
    let (email, app_url) = match environment
        .provider("EMAIL_PROVIDER", "dev", &["dev"])?
        .as_str()
    {
        "dev" => (
            Transport::Dev(Arc::new(DevMailbox::default())),
            optional("PUBLIC_APP_URL", "http://localhost:5173".to_owned())?,
        ),
        "resend" => {
            let app_url =
                https_optional("PUBLIC_APP_URL")?.ok_or(ConfigError::Missing("PUBLIC_APP_URL"))?;
            let key = Zeroizing::new(required("RESEND_API_KEY")?);
            let provider = ResendEmail::new(&key, required("EMAIL_FROM")?)
                .map_err(|_| ConfigError::Invalid("EMAIL_PROVIDER"))?;
            (Transport::Resend(Arc::new(provider)), app_url)
        }
        _ => return Err(ConfigError::Invalid("EMAIL_PROVIDER")),
    };
    // Sin URL pública no hay avisos de Google: se sincroniza solo periódicamente.
    let calendar = GoogleCalendarProvider::new(public_api_url()?)
        .map_err(|_| ConfigError::Invalid("PUBLIC_API_URL"))?;
    let whatsapp = whatsapp(environment, &app_url)?;
    Ok(Integrations {
        whatsapp,
        email,
        app_url,
        calendar: calendar.into(),
        payment_return_url: https_optional("PAYMENT_RETURN_URL")?,
    })
}

/// `WHATSAPP_PROVIDER`: `disabled` (por defecto), `dev` (no envía nada fuera) o `meta`.
fn whatsapp(
    environment: Environment,
    app_url: &str,
) -> Result<Option<WhatsAppChannel>, ConfigError> {
    let provider = optional("WHATSAPP_PROVIDER", "disabled".to_owned())?;
    let messenger = match provider.as_str() {
        "disabled" => return Ok(None),
        "dev" if environment == Environment::Development => {
            Messenger::Dev(Arc::new(DevWhatsApp::default()))
        }
        "meta" => {
            https_url(app_url, "PUBLIC_APP_URL")?;
            let token = Zeroizing::new(required("WHATSAPP_ACCESS_TOKEN")?);
            let version = optional("WHATSAPP_API_VERSION", "v23.0".to_owned())?;
            let client = MetaWhatsApp::new(&token, &version)
                .map_err(|_| ConfigError::Invalid("WHATSAPP_API_VERSION"))?;
            Messenger::Meta(Arc::new(client))
        }
        _ => return Err(ConfigError::Invalid("WHATSAPP_PROVIDER")),
    };
    let digits = |name: &'static str, value: String| {
        value
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then_some(value)
            .ok_or(ConfigError::Invalid(name))
    };
    let secret = Zeroizing::new(required("WHATSAPP_APP_SECRET")?);
    let public_number = digits(
        "WHATSAPP_NUMBER",
        optional("WHATSAPP_NUMBER", String::new())?,
    )?;
    Ok(Some(WhatsAppChannel {
        webhook: WebhookKeys::new(
            Zeroizing::new(secret.as_bytes().to_vec()),
            Zeroizing::new(required("WHATSAPP_VERIFY_TOKEN")?),
        ),
        messenger,
        settings: BotSettings {
            phone_number_id: digits(
                "WHATSAPP_PHONE_NUMBER_ID",
                required("WHATSAPP_PHONE_NUMBER_ID")?,
            )?,
            app_url: app_url.to_owned(),
            template_language: optional("WHATSAPP_TEMPLATE_LANG", "es".to_owned())?,
        },
        public_number: (!public_number.is_empty()).then_some(public_number),
    }))
}

/// Sin secreto configurado se usa uno aleatorio: nadie puede firmar avisos desde fuera.
fn mock_provider() -> Result<Gateway, ConfigError> {
    let secret = match env::var("MOCK_WEBHOOK_SECRET") {
        Ok(v) if v.len() >= 32 => Zeroizing::new(v.into_bytes()),
        Ok(v) if !v.is_empty() => return Err(ConfigError::Invalid("MOCK_WEBHOOK_SECRET")),
        _ => Zeroizing::new(
            random_bytes::<32>()
                .map_err(|_| ConfigError::Invalid("MOCK_WEBHOOK_SECRET"))?
                .to_vec(),
        ),
    };
    Ok(Arc::new(MockPaymentProvider::new(secret)).into())
}

fn host_of(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()?
        .host_str()
        .map(str::to_ascii_lowercase)
}

/// Proveedor de archivos y, si es local, la dirección de su servidor.
fn storage(
    environment: Environment,
    allowed_origins: &[String],
) -> Result<(Storage, Option<SocketAddr>), ConfigError> {
    // Las descargas salen de un dominio donde el navegador no envía cookies de la aplicación.
    let separate = |url: &str, name: &'static str| {
        let host = host_of(url).ok_or(ConfigError::Invalid(name))?;
        if allowed_origins
            .iter()
            .any(|o| host_of(o).as_ref() == Some(&host))
        {
            return Err(ConfigError::Invalid(name));
        }
        Ok(())
    };
    match environment
        .provider("STORAGE_PROVIDER", "local", &["local"])?
        .as_str()
    {
        "local" => {
            let public = optional(
                "LOCAL_STORAGE_PUBLIC_URL",
                "http://127.0.0.1:8081".to_owned(),
            )?;
            separate(&public, "LOCAL_STORAGE_PUBLIC_URL")?;
            let secret = match env::var("LOCAL_STORAGE_SECRET") {
                Ok(v) if v.len() >= 32 => Zeroizing::new(v.into_bytes()),
                Ok(v) if !v.is_empty() => {
                    return Err(ConfigError::Invalid("LOCAL_STORAGE_SECRET"));
                }
                _ => Zeroizing::new(
                    random_bytes::<32>()
                        .map_err(|_| ConfigError::Invalid("LOCAL_STORAGE_SECRET"))?
                        .to_vec(),
                ),
            };
            let root: PathBuf = optional("LOCAL_STORAGE_PATH", PathBuf::from("./var/storage"))?;
            let provider = LocalStorageProvider::new(root, &public, secret)
                .map_err(|_| ConfigError::Invalid("LOCAL_STORAGE_PUBLIC_URL"))?;
            let bind = optional(
                "LOCAL_STORAGE_BIND",
                SocketAddr::from(([127, 0, 0, 1], 8081)),
            )?;
            Ok((Storage::Local(provider), Some(bind)))
        }
        "s3" => {
            let endpoint = required("S3_ENDPOINT")?;
            separate(&endpoint, "S3_ENDPOINT")?;
            let provider = S3StorageProvider::new(S3Settings {
                endpoint,
                region: optional("S3_REGION", "auto".to_owned())?,
                bucket: required("S3_BUCKET")?,
                access_key_id: required("S3_ACCESS_KEY_ID")?,
                secret_access_key: Zeroizing::new(required("S3_SECRET_ACCESS_KEY")?),
            })
            .map_err(|_| ConfigError::Invalid("S3_ENDPOINT"))?;
            Ok((Storage::S3(provider), None))
        }
        _ => Err(ConfigError::Invalid("STORAGE_PROVIDER")),
    }
}

fn seconds(name: &'static str, default: u64, max: u64) -> Result<Duration, ConfigError> {
    let value = optional(name, default)?;
    if !(1..=max).contains(&value) {
        return Err(ConfigError::Invalid(name));
    }
    Ok(Duration::from_secs(value))
}

fn jwt() -> Result<JwtKeys, ConfigError> {
    let path = required("JWT_ED25519_PRIVATE_KEY_PATH")?;
    let pem = Zeroizing::new(
        fs::read(path).map_err(|_| ConfigError::Invalid("JWT_ED25519_PRIVATE_KEY_PATH"))?,
    );
    let mut keys = JwtKeys::new(
        &pem,
        required("JWT_KID")?,
        required("JWT_ISSUER")?,
        optional("ACCESS_TTL_SECS", 900)?,
    )
    .map_err(|_| ConfigError::Invalid("JWT_ED25519_PRIVATE_KEY_PATH"))?;
    for (kid, public) in pairs("JWT_PREVIOUS_PUBLIC_KEYS")? {
        let invalid = || ConfigError::Invalid("JWT_PREVIOUS_PUBLIC_KEYS");
        let public: [u8; 32] = STANDARD
            .decode(public)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(invalid)?;
        keys = keys.with_previous_key(kid, &public);
    }
    Ok(keys)
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let environment = Environment::from_env()?;
        let documents = documents()?;
        environment.check_documents(&documents)?;
        let pool = PgPoolOptions::new()
            .max_connections(optional("DATABASE_MAX_CONNECTIONS", 10)?)
            .connect_lazy_with(
                required("DATABASE_URL")?
                    .parse::<PgConnectOptions>()
                    .map_err(|_| ConfigError::Invalid("DATABASE_URL"))?
                    .options([
                        ("statement_timeout", "30s"),
                        ("idle_in_transaction_session_timeout", "60s"),
                    ]),
            );
        let passwords = Argon2Hasher::new(Argon2Settings {
            memory_kib: optional("ARGON2_MEMORY_KIB", 65_536)?,
            iterations: optional("ARGON2_ITERATIONS", 3)?,
            parallelism: optional("ARGON2_PARALLELISM", 1)?,
        })
        .map_err(|_| ConfigError::Invalid("ARGON2_*"))?;
        let blind = parse_key(&Zeroizing::new(required("BLIND_INDEX_KEY")?))
            .map_err(|_| ConfigError::Invalid("BLIND_INDEX_KEY"))?;
        let passkeys =
            PasskeyEngine::new(&required("WEBAUTHN_RP_ID")?, &required("WEBAUTHN_ORIGIN")?)
                .map_err(|_| ConfigError::Invalid("WEBAUTHN_ORIGIN"))?;
        let tools = CryptoToolkit {
            passwords,
            envelope: envelope()?,
            blind: BlindIndex::new(blind),
            jwt: jwt()?,
            passkeys,
        };
        let refresh_days: i64 = optional("REFRESH_TTL_DAYS", 30)?;
        if !(1..=90).contains(&refresh_days) {
            return Err(ConfigError::Invalid("REFRESH_TTL_DAYS"));
        }
        let allowed_origins: Vec<String> = required("ALLOWED_ORIGINS")?
            .split(',')
            .map(|o| o.trim().to_owned())
            .filter(|o| !o.is_empty())
            .collect();
        let (files, storage_bind) = storage(environment, &allowed_origins)?;
        let files = Arc::new(files);
        let response_days: u32 = optional("ARSOP_RESPONSE_DAYS", 30)?;
        if !(1..=90).contains(&response_days) {
            return Err(ConfigError::Invalid("ARSOP_RESPONSE_DAYS"));
        }
        let mut state = AppState::new(
            pool.clone(),
            PgAuthStore::new(pool),
            tools,
            SignedDuration::from_hours(refresh_days * 24),
            documents,
            allowed_origins.clone(),
            payment_provider(environment)?,
            Arc::clone(&files),
        );
        state.privacy = state.privacy.with_response_days(response_days);
        state = state.with_integrations(integrations(environment)?);
        state = state.with_http(HttpSettings {
            openapi_enabled: optional("OPENAPI_ENABLED", false)?,
            ..HttpSettings::default()
        });
        let interval: u64 = optional("HOLD_EXPIRY_INTERVAL_SECS", 30)?;
        if !(1..=3600).contains(&interval) {
            return Err(ConfigError::Invalid("HOLD_EXPIRY_INTERVAL_SECS"));
        }
        let projection: u64 = optional("AVAILABILITY_INTERVAL_SECS", 10)?;
        if !(1..=3600).contains(&projection) {
            return Err(ConfigError::Invalid("AVAILABILITY_INTERVAL_SECS"));
        }
        Ok(Self {
            privacy_interval: seconds("PRIVACY_JOBS_INTERVAL_SECS", 15, 3_600)?,
            retention_interval: seconds("RETENTION_INTERVAL_SECS", 86_400, 86_400)?,
            outbox_interval: seconds("OUTBOX_INTERVAL_SECS", 5, 3_600)?,
            audit_interval: seconds("AUDIT_VERIFY_INTERVAL_SECS", 86_400, 86_400)?,
            storage: files,
            storage_bind,
            allowed_origins,
            availability_interval: Duration::from_secs(projection),
            bind: optional("BIND_ADDR", SocketAddr::from(([127, 0, 0, 1], 8080)))?,
            state: Arc::new(state),
            hold_expiry_interval: Duration::from_secs(interval),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn legal(version: &str, text: &str) -> LegalDocument {
        LegalDocument {
            version: version.to_owned(),
            text: text.to_owned(),
        }
    }

    #[test]
    fn production_rejects_drafts_and_a_text_without_the_withdrawal_exclusion() {
        let production = Environment::Production;
        let drafts = LegalDocuments::default();
        assert!(production.check_documents(&drafts).is_err());
        assert!(Environment::Development.check_documents(&drafts).is_ok());

        let mut signed = LegalDocuments {
            payment_non_refundable: legal("v1", "No hay devolución."),
            age_18_plus: legal("v1", "t"),
            sensitive_data_processing: legal("v1", "t"),
            operational_reminders: legal("v1", "t"),
            dpa: legal("v1", "t"),
        };
        assert!(production.check_documents(&signed).is_err());
        signed.payment_non_refundable = legal("v1", "Se excluye el derecho a Retracto.");
        assert!(production.check_documents(&signed).is_ok());
    }

    #[test]
    fn production_needs_an_explicit_real_provider() {
        // Una variable que nadie define: en producción falta, en desarrollo vale el defecto.
        const NAME: &str = "RESERVAS_TEST_UNSET_PROVIDER";
        assert!(matches!(
            Environment::Production.provider(NAME, "mock", &["mock"]),
            Err(ConfigError::Missing(NAME))
        ));
        assert_eq!(
            Environment::Development
                .provider(NAME, "mock", &["mock"])
                .unwrap(),
            "mock"
        );
        // `PATH` siempre existe: sirve de valor simulado sin tocar el entorno del proceso.
        let path = env::var("PATH").unwrap();
        assert!(matches!(
            Environment::Production.provider("PATH", "x", &[path.as_str()]),
            Err(ConfigError::Invalid("PATH"))
        ));
    }
}
