//! Datos de contacto normalizados. Son PII: `Debug` no los muestra.

use crate::DomainError;

/// Correo en minúsculas y sin espacios alrededor.
#[derive(Clone, PartialEq, Eq)]
pub struct Email(String);

impl Email {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let value = raw.trim().to_lowercase();
        let valid = value.len() <= 254
            && !value.chars().any(|c| c.is_whitespace() || c.is_control())
            && value.split_once('@').is_some_and(|(local, domain)| {
                !local.is_empty() && !domain.is_empty() && !domain.contains('@')
            });
        valid
            .then_some(Self(value))
            .ok_or(DomainError::InvalidEmail)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Teléfono en formato E.164. Acepta móviles y fijos chilenos sin prefijo.
#[derive(Clone, PartialEq, Eq)]
pub struct PhoneE164(String);

impl PhoneE164 {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let compact: String = raw
            .chars()
            .filter(|c| !matches!(c, ' ' | '-' | '(' | ')' | '.'))
            .collect();
        let (international, digits) = match compact.strip_prefix('+') {
            Some(rest) => (true, rest),
            None => match compact.strip_prefix("00") {
                Some(rest) => (true, rest),
                None => (false, compact.as_str()),
            },
        };
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DomainError::InvalidPhone);
        }
        let number = if international {
            digits.to_owned()
        } else if digits.len() == 9 && digits.starts_with(['2', '9']) {
            format!("56{digits}")
        } else if digits.len() == 11 && digits.starts_with("56") {
            digits.to_owned()
        } else {
            return Err(DomainError::InvalidPhone);
        };
        if !(8..=15).contains(&number.len()) || number.starts_with('0') {
            return Err(DomainError::InvalidPhone);
        }
        Ok(Self(format!("+{number}")))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Email {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Email(***)")
    }
}

impl std::fmt::Debug for PhoneE164 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PhoneE164(***)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_rejects() {
        assert!(Email::parse("  Ana@Example.CL ").is_ok_and(|e| e.as_str() == "ana@example.cl"));
        for bad in ["", "a", "a@", "@b", "a@b@c", "a b@c.cl"] {
            assert!(Email::parse(bad).is_err(), "{bad}");
        }
        for ok in [
            "+56 9 1234 5678",
            "912345678",
            "56912345678",
            "0056 912345678",
        ] {
            assert!(
                PhoneE164::parse(ok).is_ok_and(|p| p.as_str() == "+56912345678"),
                "{ok}"
            );
        }
        for bad in ["", "1234", "+56abc", "112345678", "+012345678"] {
            assert!(PhoneE164::parse(bad).is_err(), "{bad}");
        }
    }
}
