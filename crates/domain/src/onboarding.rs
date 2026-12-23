//! Publicación de un local (SPEC §6.2) y filtros del directorio (§6.3). Puro.

use jiff::{ToSpan, civil::Date};

use crate::{
    DomainError,
    agenda::{Agenda, Requirement, Resource},
};

pub const SLUG_MIN_CHARS: usize = 3;
pub const SLUG_MAX_CHARS: usize = 60;

/// Parte de la URL directa `/{slug}`: minúsculas, dígitos y guiones interiores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slug(String);

impl Slug {
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        let ok = (SLUG_MIN_CHARS..=SLUG_MAX_CHARS).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !value.starts_with('-')
            && !value.ends_with('-')
            && !value.contains("--");
        ok.then(|| Self(value.to_owned()))
            .ok_or(DomainError::InvalidSlug)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

db_enum!(
    /// Los siete requisitos para publicar.
    PublishRequirement {
        OwnerMfa => "owner_mfa",
        Dpa => "dpa_accepted",
        Profile => "profile_complete",
        Resource => "active_resource",
        Service => "bookable_service",
        AvailabilityRule => "availability_rule",
        PaymentIntegration => "verified_payment_integration",
    }
);

/// Lo que hay que saber del local para decidir si se publica.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PublishFacts {
    pub owner_with_mfa: bool,
    pub current_dpa_accepted: bool,
    pub profile_complete: bool,
    pub has_active_resource: bool,
    /// Algún servicio activo cuyos requisitos se pueden cubrir con los recursos activos.
    pub has_bookable_service: bool,
    pub has_availability_rule: bool,
    pub has_verified_payment: bool,
}

impl PublishFacts {
    #[must_use]
    pub const fn meets(self, requirement: PublishRequirement) -> bool {
        use PublishRequirement as R;
        match requirement {
            R::OwnerMfa => self.owner_with_mfa,
            R::Dpa => self.current_dpa_accepted,
            R::Profile => self.profile_complete,
            R::Resource => self.has_active_resource,
            R::Service => self.has_bookable_service,
            R::AvailabilityRule => self.has_availability_rule,
            R::PaymentIntegration => self.has_verified_payment,
        }
    }

    /// `check_tenant_publishable`: vacío = se puede publicar.
    #[must_use]
    pub fn missing(self) -> Vec<PublishRequirement> {
        PublishRequirement::ALL
            .iter()
            .copied()
            .filter(|&r| !self.meets(r))
            .collect()
    }
}

db_enum!(AvailableWindow {
    Today => "today",
    Tomorrow => "tomorrow",
    Next7Days => "next_7_days",
});

impl AvailableWindow {
    /// Días a sumar al "hoy" local: primero y último, inclusive.
    #[must_use]
    pub const fn day_offsets(self) -> (i32, i32) {
        match self {
            Self::Today => (0, 0),
            Self::Tomorrow => (1, 1),
            Self::Next7Days => (0, 6),
        }
    }
}

/// Fechas que proyecta `tenant_next_availability`: 14 días completos aunque el proyector
/// todavía no haya pasado por el cambio de día.
pub const HORIZON_DAYS: u8 = 15;

pub fn horizon(today: Date) -> Result<Vec<Date>, DomainError> {
    (0..i32::from(HORIZON_DAYS))
        .map(|n| {
            today
                .checked_add(n.days())
                .map_err(|_| DomainError::TimeOutOfRange)
        })
        .collect()
}

db_enum!(MemberStatus {
    Active => "active",
    Invited => "invited",
    Disabled => "disabled",
});

db_enum!(IntegrationProvider {
    Mock => "mock",
    MercadoPago => "mercadopago",
    Webpay => "webpay",
    GoogleCalendar => "google_calendar",
    WhatsApp => "whatsapp",
    Email => "email",
});

db_enum!(IntegrationStatus {
    Unconfigured => "unconfigured",
    Verified => "verified",
    Error => "error",
    Disabled => "disabled",
});

/// Los recursos activos alcanzan para cubrir los requisitos de un servicio (sin mirar agenda).
#[must_use]
pub fn can_be_staffed(resources: &[Resource], requirements: &[Requirement]) -> bool {
    let agenda = Agenda {
        resources: resources.to_vec(),
        ..Agenda::default()
    };
    agenda
        .assign(requirements, &[], &[], |resource, seats| {
            seats <= resource.capacity
        })
        .is_some()
}
