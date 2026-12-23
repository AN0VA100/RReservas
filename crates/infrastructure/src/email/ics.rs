//! Adjunto `.ics` (RFC 5545). Sin enlace de gestión ni datos del cliente: el archivo se
//! reenvía y se importa en calendarios compartidos.

use application::notifications::Notice;
use jiff::{Timestamp, tz::TimeZone};

fn stamp(at: Timestamp) -> String {
    at.to_zoned_datetime(TimeZone::UTC)
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string()
}

fn text(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .flat_map(|c| match c {
            '\\' | ';' | ',' => vec!['\\', c],
            other => vec![other],
        })
        .collect()
}

/// Líneas de a lo más 75 octetos; la continuación empieza con un espacio.
fn fold(line: &str, out: &mut String) {
    let mut used = 0;
    for c in line.chars() {
        if used + c.len_utf8() > 75 {
            out.push_str("\r\n ");
            used = 1;
        }
        out.push(c);
        used += c.len_utf8();
    }
    out.push_str("\r\n");
}

pub fn event(notice: &Notice) -> String {
    let mut lines = vec![
        "BEGIN:VCALENDAR".to_owned(),
        "VERSION:2.0".to_owned(),
        "PRODID:-//Reservas//ES".to_owned(),
        "METHOD:PUBLISH".to_owned(),
        "BEGIN:VEVENT".to_owned(),
        format!("UID:{}@reservas", notice.booking.as_uuid()),
        format!("DTSTAMP:{}", stamp(Timestamp::now())),
        format!("DTSTART:{}", stamp(notice.start)),
        format!("DTEND:{}", stamp(notice.end)),
        format!(
            "SUMMARY:{}",
            text(&format!(
                "{} en {}",
                notice.service_name, notice.tenant_name
            ))
        ),
    ];
    if !notice.tenant_address.is_empty() {
        lines.push(format!("LOCATION:{}", text(&notice.tenant_address)));
    }
    lines.extend(["END:VEVENT".to_owned(), "END:VCALENDAR".to_owned()]);
    let mut out = String::new();
    for line in &lines {
        fold(line, &mut out);
    }
    out
}
