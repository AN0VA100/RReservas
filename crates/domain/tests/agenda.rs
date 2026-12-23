#![allow(clippy::unwrap_used, clippy::expect_used)]

use domain::{
    ResourceId,
    agenda::{Agenda, Occupancy, Requirement, Resource, service_duration},
    slots::TimeRange,
    types::{AllocationMode, DurationMode, ResourceType},
};

fn range(from: &str, to: &str) -> TimeRange {
    let at = |t: &str| format!("2030-01-07T{t}:00Z").parse().unwrap();
    TimeRange::new(at(from), at(to)).unwrap()
}

fn resource(mode: AllocationMode, capacity: u32) -> Resource {
    Resource {
        id: ResourceId::random(),
        resource_type: ResourceType::Chair,
        mode,
        capacity,
        assigned_member: None,
        active: true,
    }
}

fn taken(resource: &Resource, from: &str, to: &str) -> Occupancy {
    Occupancy {
        resource_id: resource.id,
        range: range(from, to),
        seats: 1,
    }
}

#[test]
fn pooled_capacity_counts_simultaneous_use_only() {
    let pool = resource(AllocationMode::Pooled, 2);
    let agenda = Agenda {
        resources: vec![pool],
        // Dos usos consecutivos: nunca hay más de uno a la vez.
        occupancy: vec![
            taken(&pool, "10:00", "11:00"),
            taken(&pool, "11:00", "12:00"),
        ],
        ..Agenda::default()
    };
    assert_eq!(agenda.peak(pool.id, range("10:00", "12:00")), 1);
    assert!(agenda.is_free(&pool, range("10:00", "12:00"), 1));
    assert!(!agenda.is_free(&pool, range("10:00", "12:00"), 2));
}

#[test]
fn any_available_prefers_the_least_loaded_and_keeps_the_choice() {
    let busy = resource(AllocationMode::Exclusive, 1);
    let idle = resource(AllocationMode::Exclusive, 1);
    let agenda = Agenda {
        resources: vec![busy, idle],
        occupancy: vec![taken(&busy, "08:00", "09:00")],
        ..Agenda::default()
    };
    let one = [Requirement {
        resource_type: ResourceType::Chair,
        resource_id: None,
        quantity: 1,
    }];
    let pick = agenda.assign(&one, &[], &[], |_, _| true).unwrap();
    assert_eq!(pick[0].resource_id, idle.id);
    let chosen = agenda.assign(&one, &[busy.id], &[], |_, _| true).unwrap();
    assert_eq!(chosen[0].resource_id, busy.id);
    // Si el elegido no sirve no se cambia por otro.
    assert!(
        agenda
            .assign(&one, &[busy.id], &[], |r, _| r.id != busy.id)
            .is_none()
    );
    // Sin requisitos no hay nada que reservar.
    assert!(agenda.assign(&[], &[], &[], |_, _| true).is_none());
}

#[test]
fn duration_must_respect_mode_and_step() {
    let d = |mode, requested| service_duration(mode, 60, 120, 30, requested);
    assert_eq!(d(DurationMode::Fixed, None), Ok(60));
    assert!(d(DurationMode::Fixed, Some(90)).is_err());
    assert_eq!(d(DurationMode::Range, Some(90)), Ok(90));
    for bad in [None, Some(45), Some(75), Some(150)] {
        assert!(d(DurationMode::Range, bad).is_err(), "{bad:?}");
    }
}
