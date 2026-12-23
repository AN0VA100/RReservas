//! Configuración por variables de entorno. Cualquier valor ausente o inválido impide arrancar.

use std::{env, fs, net::SocketAddr, sync::Arc, time::Duration};

use application::{
    audit::AuditMetadata,
    booking::{LegalDocument, LegalDocuments},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use infrastructure::{
    crypto::{BlindIndex, EnvelopeCrypto, parse_key, random_bytes},
    jwt::JwtKeys,
    passkey::PasskeyEngine,
    password::{Argon2Hasher, Argon2Settings},
    payments::mock::MockPaymentProvider,
    store::PgAuthStore,
    toolkit::CryptoToolkit,
};
use jiff::SignedDuration;
use sqlx::postgres::PgPoolOptions;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{AppState, SharedState};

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

/// Sin secreto configurado se usa uno aleatorio: nadie puede firmar avisos desde fuera.
fn payment_provider() -> Result<MockPaymentProvider, ConfigError> {
    if optional("PAYMENT_PROVIDER", "mock".to_owned())? != "mock" {
        return Err(ConfigError::Invalid("PAYMENT_PROVIDER"));
    }
    let secret = match env::var("MOCK_WEBHOOK_SECRET") {
        Ok(v) if v.len() >= 32 => Zeroizing::new(v.into_bytes()),
        Ok(v) if !v.is_empty() => return Err(ConfigError::Invalid("MOCK_WEBHOOK_SECRET")),
        _ => Zeroizing::new(
            random_bytes::<32>()
                .map_err(|_| ConfigError::Invalid("MOCK_WEBHOOK_SECRET"))?
                .to_vec(),
        ),
    };
    Ok(MockPaymentProvider::new(secret))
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
        let pool = PgPoolOptions::new()
            .max_connections(optional("DATABASE_MAX_CONNECTIONS", 10)?)
            .connect_lazy(&required("DATABASE_URL")?)
            .map_err(|_| ConfigError::Invalid("DATABASE_URL"))?;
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
        let state = AppState::new(
            pool.clone(),
            PgAuthStore::new(pool),
            tools,
            SignedDuration::from_hours(refresh_days * 24),
            documents()?,
            allowed_origins,
            Arc::new(payment_provider()?),
        );
        let interval: u64 = optional("HOLD_EXPIRY_INTERVAL_SECS", 30)?;
        if !(1..=3600).contains(&interval) {
            return Err(ConfigError::Invalid("HOLD_EXPIRY_INTERVAL_SECS"));
        }
        let projection: u64 = optional("AVAILABILITY_INTERVAL_SECS", 10)?;
        if !(1..=3600).contains(&projection) {
            return Err(ConfigError::Invalid("AVAILABILITY_INTERVAL_SECS"));
        }
        Ok(Self {
            availability_interval: Duration::from_secs(projection),
            bind: optional("BIND_ADDR", SocketAddr::from(([127, 0, 0, 1], 8080)))?,
            state: Arc::new(state),
            hold_expiry_interval: Duration::from_secs(interval),
        })
    }
}
