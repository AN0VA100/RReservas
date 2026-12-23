#![allow(clippy::unwrap_used, clippy::expect_used)]

use domain::slots::{
    AvailabilityRule, Buffers, RuleType, ServiceTiming, Slot, TimeRange, available_slots,
};
use jiff::{
    Timestamp,
    civil::{Date, date, time},
    tz::TimeZone,
};

fn santiago() -> TimeZone {
    TimeZone::get("America/Santiago").unwrap()
}

fn rule(rule_type: RuleType, day: u8, from: (i8, i8), to: (i8, i8)) -> AvailabilityRule {
    AvailabilityRule {
        rule_type,
        day_of_week: day,
        local_start: time(from.0, from.1, 0, 0),
        local_end: time(to.0, to.1, 0, 0),
        valid_from: None,
        valid_until: None,
    }
}

fn timing(duration_min: u32, step_min: u32) -> ServiceTiming {
    ServiceTiming {
        duration_min,
        step_min,
        buffers: Buffers::default(),
    }
}

fn buffered(duration_min: u32, step_min: u32, before_min: u32, after_min: u32) -> ServiceTiming {
    ServiceTiming {
        buffers: Buffers {
            before_min,
            after_min,
        },
        ..timing(duration_min, step_min)
    }
}

fn utc(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn slots(day: Date, rules: &[AvailabilityRule], t: ServiceTiming, busy: &[TimeRange]) -> Vec<Slot> {
    available_slots(&santiago(), day, rules, t, busy).unwrap()
}

fn local_starts(slots: &[Slot]) -> Vec<String> {
    slots
        .iter()
        .map(|s| {
            s.service
                .start()
                .to_zoned_datetime(santiago())
                .strftime("%H:%M %z")
                .to_string()
        })
        .collect()
}

#[test]
fn offset_follows_santiago_daylight_saving() {
    // Domingos antes y después del adelanto de septiembre de 2026.
    let r = [rule(RuleType::SlotTemplate, 0, (10, 0), (11, 0))];
    let winter = slots(date(2026, 8, 30), &r, timing(60, 60), &[]);
    let summer = slots(date(2026, 9, 13), &r, timing(60, 60), &[]);
    assert_eq!(local_starts(&winter), ["10:00 -0400"]);
    assert_eq!(local_starts(&summer), ["10:00 -0300"]);
}

#[test]
fn skipped_hour_produces_no_slots() {
    // 2026-09-06: de 00:00 se salta a 01:00.
    let r = [rule(RuleType::OpenWindow, 0, (0, 0), (3, 0))];
    let found = slots(date(2026, 9, 6), &r, timing(60, 60), &[]);
    assert_eq!(local_starts(&found), ["01:00 -0300", "02:00 -0300"]);
    // Abrir a una hora inexistente comienza en el instante del salto, no media hora después.
    let r = [rule(RuleType::OpenWindow, 0, (0, 30), (2, 0))];
    let found = slots(date(2026, 9, 6), &r, timing(60, 60), &[]);
    assert_eq!(local_starts(&found), ["01:00 -0300"]);
}

#[test]
fn repeated_hour_is_offered_twice_without_overlap() {
    // 2026-04-04: a las 24:00 el reloj vuelve a las 23:00.
    let r = [rule(RuleType::OpenWindow, 6, (22, 0), (23, 59))];
    let found = slots(date(2026, 4, 4), &r, timing(59, 60), &[]);
    assert_eq!(
        local_starts(&found),
        ["22:00 -0300", "23:00 -0300", "23:00 -0400"]
    );
    assert!(
        found
            .windows(2)
            .all(|w| !w[0].service.overlaps(w[1].service))
    );
}

#[test]
fn half_open_ranges() {
    // 2026-06-15 es lunes; Santiago está en -04:00.
    let r = [rule(RuleType::OpenWindow, 1, (10, 0), (13, 0))];
    let busy = [TimeRange::new(utc("2026-06-15T15:00Z"), utc("2026-06-15T16:00Z")).unwrap()];
    let free = slots(date(2026, 6, 15), &r, timing(60, 60), &busy);
    assert_eq!(local_starts(&free), ["10:00 -0400", "12:00 -0400"]);
}

#[test]
fn buffers_are_always_inside_the_window_and_count_against_busy_time() {
    let r = [rule(RuleType::OpenWindow, 1, (10, 0), (13, 0))];
    let day = date(2026, 6, 15);
    let all = slots(day, &r, buffered(30, 60, 15, 15), &[]);
    // La atención parte después de la preparación; la limpieza termina antes del cierre.
    assert_eq!(
        local_starts(&all),
        ["10:15 -0400", "11:15 -0400", "12:15 -0400"]
    );
    assert_eq!(all[0].blocked.start(), utc("2026-06-15T14:00Z"));
    assert_eq!(all[2].blocked.end(), utc("2026-06-15T17:00Z"));
    // Con 1 minuto más de limpieza el último bloque ya no cabe.
    assert_eq!(slots(day, &r, buffered(30, 60, 15, 16), &[]).len(), 2);
    // Una ocupación que solo toca la preparación también descarta el bloque.
    let busy = [TimeRange::new(utc("2026-06-15T15:00Z"), utc("2026-06-15T15:10Z")).unwrap()];
    let free = slots(day, &r, buffered(30, 60, 15, 15), &busy);
    assert_eq!(local_starts(&free), ["10:15 -0400", "12:15 -0400"]);
}

#[test]
fn service_buffers_override_tenant_defaults_field_by_field() {
    let tenant = Buffers {
        before_min: 5,
        after_min: 10,
    };
    assert_eq!(Buffers::resolve(None, None, tenant), tenant);
    assert_eq!(
        Buffers::resolve(Some(0), None, tenant),
        Buffers {
            before_min: 0,
            after_min: 10
        }
    );
    assert_eq!(
        Buffers::resolve(None, Some(30), tenant),
        Buffers {
            before_min: 5,
            after_min: 30
        }
    );
}

#[test]
fn rules_respect_weekday_validity_and_duration() {
    let mut r = rule(RuleType::SlotTemplate, 1, (9, 0), (10, 30));
    let day = date(2026, 6, 15);
    assert!(slots(day, &[r], timing(120, 15), &[]).is_empty());
    assert!(slots(day, &[r], buffered(90, 15, 0, 5), &[]).is_empty());
    assert_eq!(slots(day, &[r, r], timing(90, 15), &[]).len(), 1);
    r.valid_until = Some(date(2026, 6, 14));
    assert!(slots(day, &[r], timing(90, 15), &[]).is_empty());
    assert!(available_slots(&santiago(), day, &[r], timing(90, 0), &[]).is_err());
    let instant = utc("2026-06-15T01:00Z");
    assert!(TimeRange::new(instant, instant).is_err());
}
