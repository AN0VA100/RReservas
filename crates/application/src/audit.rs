//! Eventos de auditoría y filtro de PII (SPEC §9): `metadata` nunca lleva PII ni tokens.

use std::collections::BTreeMap;

use domain::{BreakGlassGrantId, TenantId, types::ActorType};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("metadata de auditoría rechazada en la clave `{0}`")]
pub struct RejectedMetadata(pub String);

const FORBIDDEN_KEYS: [&str; 14] = [
    "email",
    "phone",
    "name",
    "password",
    "passwd",
    "token",
    "secret",
    "code",
    "cookie",
    "address",
    "ip",
    "user_agent",
    "otp",
    "authorization",
];

/// Pares clave-valor planos. Solo enteros, booleanos y textos cortos sin apariencia de PII.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditMetadata(BTreeMap<String, Value>);

impl AuditMetadata {
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Result<Self, RejectedMetadata> {
        let value = value.into();
        let reject = || RejectedMetadata(key.to_owned());
        let key_ok = !key.is_empty()
            && key.len() <= 40
            && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            && !key.split('_').any(|part| FORBIDDEN_KEYS.contains(&part))
            && !FORBIDDEN_KEYS.contains(&key);
        let value_ok = match &value {
            Value::Null | Value::Bool(_) => true,
            Value::Number(n) => n.is_i64(),
            Value::String(text) => is_safe_text(text),
            Value::Array(items) => items
                .iter()
                .all(|item| item.as_str().is_some_and(is_safe_text)),
            Value::Object(_) => false,
        };
        if !key_ok || !value_ok {
            return Err(reject());
        }
        self.0.insert(key.to_owned(), value);
        Ok(self)
    }

    /// JSON con claves ordenadas: la forma canónica que entra en el hash.
    #[must_use]
    pub fn to_value(&self) -> Value {
        Value::Object(self.0.clone().into_iter().collect())
    }
}

/// Identificadores y etiquetas técnicas (`booking:read`, un UUID). Rechaza correos, teléfonos,
/// texto libre, JWT y cadenas largas con aspecto de secreto.
fn is_safe_text(text: &str) -> bool {
    if Uuid::try_parse(text).is_ok() {
        return true;
    }
    let charset = text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'-'));
    let digits = text.bytes().filter(u8::is_ascii_digit).count();
    let longest_run = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .map(str::len)
        .max()
        .unwrap_or(0);
    text.len() <= 64 && charset && digits < 8 && longest_run < 24 && !text.starts_with("eyJ")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// `None` = cadena `platform`.
    pub tenant_id: Option<TenantId>,
    pub actor_type: ActorType,
    pub actor_id: Option<Uuid>,
    pub break_glass_grant_id: Option<BreakGlassGrantId>,
    pub action: &'static str,
    pub resource_type: &'static str,
    pub resource_id: Option<Uuid>,
    pub metadata: AuditMetadata,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_pii_and_tokens() {
        for (key, value) in [
            ("email", "x"),
            ("customer_name", "x"),
            ("refresh_token", "x"),
            ("detail", "ana@example.cl"),
            ("detail", "+56912345678"),
            ("detail", "912345678"),
            ("detail", "Ana Perez"),
            ("detail", "eyJhbGciOiJFZERTQSJ9"),
            ("detail", "dGhpcyBpcyBhIHZlcnkgbG9uZyBzZWNyZXQx"),
        ] {
            assert!(
                AuditMetadata::default().with(key, value).is_err(),
                "{key}={value}"
            );
        }
        assert!(AuditMetadata::default().with("amount", 1.5).is_err());
        let ok = AuditMetadata::default()
            .with("scopes", vec!["booking:read"])
            .and_then(|m| m.with("family_id", Uuid::new_v4().to_string()))
            .and_then(|m| m.with("count", 3));
        assert!(ok.is_ok());
    }
}
