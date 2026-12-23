//! Cálculo puro de bloques. Todos los rangos son semiabiertos `[inicio, fin)`.

use jiff::{
    SignedDuration, Timestamp,
    civil::{Date, DateTime, Time},
    tz::{AmbiguousOffset, TimeZone},
};

use crate::DomainError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeRange {
    start: Timestamp,
    end: Timestamp,
}

impl TimeRange {
    pub fn new(start: Timestamp, end: Timestamp) -> Result<Self, DomainError> {
        if end <= start {
            return Err(DomainError::InvalidTimeRange);
        }
        Ok(Self { start, end })
    }

    #[must_use]
    pub const fn start(self) -> Timestamp {
        self.start
    }

    #[must_use]
    pub const fn end(self) -> Timestamp {
        self.end
    }

    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

db_enum!(RuleType { SlotTemplate => "slot_template", OpenWindow => "open_window" });

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvailabilityRule {
    pub rule_type: RuleType,
    /// 0 = domingo … 6 = sábado (igual que `EXTRACT(DOW ...)` de PostgreSQL).
    pub day_of_week: u8,
    pub local_start: Time,
    pub local_end: Time,
    pub valid_from: Option<Date>,
    pub valid_until: Option<Date>,
}

impl AvailabilityRule {
    /// `valid_from` y `valid_until` son fechas inclusivas.
    fn applies_on(&self, date: Date) -> bool {
        i16::from(self.day_of_week) == i16::from(date.weekday().to_sunday_zero_offset())
            && self.valid_from.is_none_or(|from| date >= from)
            && self.valid_until.is_none_or(|until| date <= until)
    }
}

/// Tiempos de preparación (antes) y limpieza (después). Siempre forman parte de la reserva.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Buffers {
    pub before_min: u32,
    pub after_min: u32,
}

impl Buffers {
    /// Lo que defina el servicio; en lo que no defina, el valor por defecto del local.
    #[must_use]
    pub fn resolve(
        service_before_min: Option<u32>,
        service_after_min: Option<u32>,
        tenant_default: Self,
    ) -> Self {
        Self {
            before_min: service_before_min.unwrap_or(tenant_default.before_min),
            after_min: service_after_min.unwrap_or(tenant_default.after_min),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceTiming {
    pub duration_min: u32,
    pub buffers: Buffers,
    /// Separación entre comienzos de bloque en una `open_window`.
    pub step_min: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    /// Lo que ve el cliente.
    pub service: TimeRange,
    /// Lo que ocupa agenda, incluidos los tiempos de preparación y limpieza.
    pub blocked: TimeRange,
}

#[derive(Debug, Clone, Copy)]
enum Edge {
    Start,
    End,
}

/// Convierte una hora local en instante. Una hora inexistente (adelanto de reloj) avanza al
/// primer instante válido; una repetida (atraso) toma la primera al abrir y la última al cerrar.
fn to_instant(tz: &TimeZone, local: DateTime, edge: Edge) -> Result<Timestamp, DomainError> {
    let ambiguous = tz.to_ambiguous_timestamp(local);
    let instant = match ambiguous.offset() {
        AmbiguousOffset::Unambiguous { .. } => ambiguous.compatible(),
        AmbiguousOffset::Fold { .. } => match edge {
            Edge::Start => ambiguous.earlier(),
            Edge::End => ambiguous.later(),
        },
        AmbiguousOffset::Gap { .. } => {
            // El instante del salto es el primero válido después de la hora inexistente.
            let before = ambiguous
                .earlier()
                .map_err(|_| DomainError::TimeOutOfRange)?;
            return tz
                .following(before)
                .next()
                .map(|transition| transition.timestamp())
                .ok_or(DomainError::TimeOutOfRange);
        }
    };
    instant.map_err(|_| DomainError::TimeOutOfRange)
}

fn shift(t: Timestamp, minutes: i64) -> Result<Timestamp, DomainError> {
    minutes
        .checked_mul(60)
        .and_then(|secs| t.checked_add(SignedDuration::from_secs(secs)).ok())
        .ok_or(DomainError::TimeOutOfRange)
}

/// Bloque que comienza a ocupar agenda en `blocked_start`.
fn slot_at(blocked_start: Timestamp, timing: ServiceTiming) -> Result<Slot, DomainError> {
    let start = shift(blocked_start, i64::from(timing.buffers.before_min))?;
    let end = shift(start, i64::from(timing.duration_min))?;
    Ok(Slot {
        service: TimeRange::new(start, end)?,
        blocked: TimeRange::new(
            blocked_start,
            shift(end, i64::from(timing.buffers.after_min))?,
        )?,
    })
}

/// Bloques libres de una fecha local, ordenados y sin duplicados.
///
/// El bloque completo (preparación, atención y limpieza) debe caber dentro de la regla y no
/// chocar con `busy` (reservas, bloqueos y calendario externo).
pub fn available_slots(
    tz: &TimeZone,
    date: Date,
    rules: &[AvailabilityRule],
    timing: ServiceTiming,
    busy: &[TimeRange],
) -> Result<Vec<Slot>, DomainError> {
    if timing.duration_min == 0 || timing.step_min == 0 {
        return Err(DomainError::InvalidDuration);
    }
    let mut slots = Vec::new();
    for rule in rules.iter().filter(|r| r.applies_on(date)) {
        let open = to_instant(tz, date.to_datetime(rule.local_start), Edge::Start)?;
        let close = to_instant(tz, date.to_datetime(rule.local_end), Edge::End)?;
        let mut blocked_start = open;
        loop {
            let slot = slot_at(blocked_start, timing)?;
            if slot.blocked.end() > close {
                break;
            }
            if !busy.iter().any(|b| b.overlaps(slot.blocked)) {
                slots.push(slot);
            }
            match rule.rule_type {
                RuleType::SlotTemplate => break,
                RuleType::OpenWindow => {
                    blocked_start = shift(blocked_start, i64::from(timing.step_min))?;
                }
            }
        }
    }
    slots.sort_by_key(|s| s.service.start());
    slots.dedup();
    Ok(slots)
}
