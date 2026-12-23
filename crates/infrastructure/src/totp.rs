//! TOTP RFC 6238 (SHA-1, 6 dígitos, 30 s, ±1 paso).

use application::InfraError;
use jiff::Timestamp;
use totp_rs::{Builder, Secret, Totp};
use zeroize::Zeroizing;

use crate::crypto::random_bytes;

const ISSUER: &str = "Reservas";

fn fail() -> InfraError {
    InfraError("totp".to_owned())
}

fn build(secret: &[u8], account_name: &str) -> Result<Totp, InfraError> {
    Builder::new()
        .with_secret(Secret::from(secret.to_vec()))
        .with_account_name(account_name.replace(':', "_"))
        .with_issuer(Some(ISSUER))
        .build()
        .map_err(|_| fail())
}

pub fn new_secret() -> Result<Zeroizing<Vec<u8>>, InfraError> {
    Ok(Zeroizing::new(random_bytes::<20>()?.to_vec()))
}

pub fn uri(secret: &[u8], account_name: &str) -> Result<Zeroizing<String>, InfraError> {
    build(secret, account_name)?
        .to_url()
        .map(Zeroizing::new)
        .map_err(|_| fail())
}

/// Código de 6 dígitos vigente en `at` (para clientes de prueba).
pub fn code_at(secret: &[u8], at: Timestamp) -> Result<String, InfraError> {
    let seconds = u64::try_from(at.as_second()).map_err(|_| fail())?;
    Ok(build(secret, "cuenta")?.generate(seconds).to_string())
}

/// Paso de tiempo que coincide con el código, comparando en tiempo constante.
#[must_use]
pub fn check(secret: &[u8], code: &str, at: Timestamp) -> Option<u64> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let totp = build(secret, "cuenta").ok()?;
    let seconds = u64::try_from(at.as_second()).ok()?;
    totp.check(code, seconds)
}
