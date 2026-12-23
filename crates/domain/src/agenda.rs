//! Planificación pura de recursos (SPEC §6.3): qué está libre y qué recursos toma una cita.

use std::collections::BTreeMap;

use jiff::{civil::Date, tz::TimeZone};

use crate::{
    DomainError, MemberId, ResourceId,
    slots::{AvailabilityRule, ServiceTiming, Slot, TimeRange, available_slots},
    types::{AllocationMode, DurationMode, ResourceType},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resource {
    pub id: ResourceId,
    pub resource_type: ResourceType,
    pub mode: AllocationMode,
    pub capacity: u32,
    pub assigned_member: Option<MemberId>,
    pub active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requirement {
    pub resource_type: ResourceType,
    /// `None` = cualquiera del tipo.
    pub resource_id: Option<ResourceId>,
    pub quantity: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceRule {
    /// `None` = regla general del local.
    pub resource_id: Option<ResourceId>,
    pub rule: AvailabilityRule,
}

/// Bloqueo o evento externo. Sin recurso afecta a todo el local.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    pub resource_id: Option<ResourceId>,
    pub range: TimeRange,
}

/// Asignación que ocupa agenda (`holds_slot`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Occupancy {
    pub resource_id: ResourceId,
    pub range: TimeRange,
    pub seats: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Agenda {
    pub resources: Vec<Resource>,
    pub rules: Vec<ResourceRule>,
    pub blocks: Vec<Block>,
    pub occupancy: Vec<Occupancy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assignment {
    pub resource_id: ResourceId,
    pub mode: AllocationMode,
    pub seats: u32,
    /// Elegido entre varios candidatos: admite reintentar con otro.
    pub flexible: bool,
}

impl Agenda {
    /// Máximo de cupos ocupados simultáneamente dentro de `range`.
    #[must_use]
    pub fn peak(&self, resource: ResourceId, range: TimeRange) -> u32 {
        let overlapping: Vec<&Occupancy> = self
            .occupancy
            .iter()
            .filter(|o| o.resource_id == resource && o.range.overlaps(range))
            .collect();
        // La ocupación solo sube en el comienzo de una asignación: basta medir en esos puntos.
        overlapping
            .iter()
            .map(|o| o.range.start().max(range.start()))
            .map(|at| {
                overlapping
                    .iter()
                    .filter(|o| o.range.start() <= at && at < o.range.end())
                    .fold(0u32, |sum, o| sum.saturating_add(o.seats))
            })
            .max()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn is_blocked(&self, resource: ResourceId, range: TimeRange) -> bool {
        self.blocks
            .iter()
            .any(|b| b.resource_id.is_none_or(|r| r == resource) && b.range.overlaps(range))
    }

    #[must_use]
    pub fn is_free(&self, resource: &Resource, range: TimeRange, seats: u32) -> bool {
        !self.is_blocked(resource.id, range)
            && self
                .peak(resource.id, range)
                .checked_add(seats)
                .is_some_and(|total| total <= resource.capacity)
    }

    /// Las reglas propias de un recurso reemplazan a las generales del local.
    fn rules_of(&self, resource: ResourceId) -> Vec<AvailabilityRule> {
        let own = self.rules.iter().any(|r| r.resource_id == Some(resource));
        let wanted = own.then_some(resource);
        self.rules
            .iter()
            .filter(|r| r.resource_id == wanted)
            .map(|r| r.rule)
            .collect()
    }

    /// Bloques que el horario del recurso ofrece ese día, sin mirar ocupación.
    pub fn offered(
        &self,
        tz: &TimeZone,
        date: Date,
        resource: ResourceId,
        timing: ServiceTiming,
    ) -> Result<Vec<Slot>, DomainError> {
        available_slots(tz, date, &self.rules_of(resource), timing, &[])
    }

    fn load(&self, resource: ResourceId) -> usize {
        self.occupancy
            .iter()
            .filter(|o| o.resource_id == resource)
            .count()
    }

    /// Recursos que satisfacen todos los requisitos. `preferred` debe quedar incluido completo;
    /// entre los demás se prefiere el de menor carga. `usable` decide horario y disponibilidad.
    #[must_use]
    pub fn assign(
        &self,
        requirements: &[Requirement],
        preferred: &[ResourceId],
        excluded: &[ResourceId],
        usable: impl Fn(&Resource, u32) -> bool,
    ) -> Option<Vec<Assignment>> {
        if requirements.is_empty() {
            return None;
        }
        // Primero los recursos fijos, para que un requisito genérico no se los quede.
        let mut ordered: Vec<&Requirement> = requirements.iter().collect();
        ordered.sort_by_key(|r| r.resource_id.is_none());

        let mut chosen: Vec<Assignment> = Vec::new();
        for requirement in ordered {
            let mut candidates: Vec<&Resource> = self
                .resources
                .iter()
                .filter(|r| {
                    r.active
                        && r.resource_type == requirement.resource_type
                        && requirement.resource_id.is_none_or(|id| id == r.id)
                        && !excluded.contains(&r.id)
                        && !chosen.iter().any(|c| c.resource_id == r.id)
                })
                .collect();
            candidates.sort_by_key(|r| (!preferred.contains(&r.id), self.load(r.id), r.id));

            let mut pending = requirement.quantity;
            for resource in candidates {
                if pending == 0 {
                    break;
                }
                // En un recurso compartido la cantidad son cupos; en uno exclusivo, recursos.
                let seats = match resource.mode {
                    AllocationMode::Exclusive => 1,
                    AllocationMode::Pooled => pending,
                };
                if usable(resource, seats) {
                    chosen.push(Assignment {
                        resource_id: resource.id,
                        mode: resource.mode,
                        seats,
                        flexible: requirement.resource_id.is_none()
                            && !preferred.contains(&resource.id),
                    });
                    pending -= seats;
                }
            }
            if pending > 0 {
                return None;
            }
        }
        preferred
            .iter()
            .all(|id| chosen.iter().any(|c| c.resource_id == *id))
            .then_some(chosen)
    }

    /// Asignación para un bloque concreto: horario, bloqueos y cupos.
    pub fn assign_slot(
        &self,
        tz: &TimeZone,
        timing: ServiceTiming,
        slot: Slot,
        requirements: &[Requirement],
        preferred: &[ResourceId],
        excluded: &[ResourceId],
    ) -> Result<Option<Vec<Assignment>>, DomainError> {
        // El bloque completo cabe en la regla de un día: el de su comienzo.
        let date = slot.blocked.start().to_zoned_datetime(tz.clone()).date();
        let mut offering = Vec::new();
        for resource in &self.resources {
            if self.offered(tz, date, resource.id, timing)?.contains(&slot) {
                offering.push(resource.id);
            }
        }
        Ok(
            self.assign(requirements, preferred, excluded, |resource, seats| {
                offering.contains(&resource.id) && self.is_free(resource, slot.blocked, seats)
            }),
        )
    }

    /// Bloques de una fecha en los que se pueden reunir todos los recursos.
    pub fn open_slots(
        &self,
        tz: &TimeZone,
        date: Date,
        timing: ServiceTiming,
        requirements: &[Requirement],
        preferred: &[ResourceId],
    ) -> Result<Vec<Slot>, DomainError> {
        // La oferta de cada recurso se calcula una vez, no una por cada bloque candidato.
        let mut offers: BTreeMap<_, (Slot, Vec<ResourceId>)> = BTreeMap::new();
        for resource in self.resources.iter().filter(|r| r.active) {
            for slot in self.offered(tz, date, resource.id, timing)? {
                offers
                    .entry((slot.service.start(), slot.service.end()))
                    .or_insert_with(|| (slot, Vec::new()))
                    .1
                    .push(resource.id);
            }
        }
        Ok(offers
            .into_values()
            .filter(|(slot, offering)| {
                self.assign(requirements, preferred, &[], |resource, seats| {
                    offering.contains(&resource.id) && self.is_free(resource, slot.blocked, seats)
                })
                .is_some()
            })
            .map(|(slot, _)| slot)
            .collect())
    }

    /// Los recursos indicados cubren exactamente los requisitos (sin mirar disponibilidad).
    #[must_use]
    pub fn fit(&self, requirements: &[Requirement], ids: &[ResourceId]) -> Option<Vec<Assignment>> {
        let chosen = self.assign(requirements, ids, &[], |r, _| ids.contains(&r.id))?;
        (chosen.len() == ids.len()).then_some(chosen)
    }
}

/// Duración de la atención antes de sumar extras.
pub fn service_duration(
    mode: DurationMode,
    min: u32,
    max: u32,
    step: u32,
    requested: Option<u32>,
) -> Result<u32, DomainError> {
    let duration = match mode {
        DurationMode::Fixed => requested.unwrap_or(min),
        DurationMode::Range => requested.ok_or(DomainError::InvalidDuration)?,
    };
    let aligned = duration
        .checked_sub(min)
        .is_some_and(|extra| step > 0 && extra % step == 0);
    let within = match mode {
        DurationMode::Fixed => duration == min,
        DurationMode::Range => duration <= max && aligned,
    };
    within
        .then_some(duration)
        .ok_or(DomainError::InvalidDuration)
}
