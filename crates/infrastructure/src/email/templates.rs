//! Textos de los correos.

use application::notifications::{Notice, Template};
use jiff::tz::TimeZone;
use zeroize::Zeroizing;

use super::{Attachment, Email, ics};

/// Sin saltos de línea: un nombre del local no puede fabricar cabeceras ni párrafos.
fn line(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// `None` si la zona horaria del local no existe.
pub fn render(to: &str, notice: &Notice, app_url: &str) -> Option<Email> {
    let tz = TimeZone::get(&notice.timezone).ok()?;
    let when = notice
        .start
        .to_zoned_datetime(tz)
        .strftime("%d/%m/%Y a las %H:%M")
        .to_string();
    let tenant = line(&notice.tenant_name);
    let service = line(&notice.service_name);
    let (subject, body) = match notice.template {
        Template::MagicLink => (
            format!("Tu reserva en {tenant}"),
            "Recibimos tu reserva. Desde tu enlace puedes ver su estado, pagarla o anularla."
                .to_owned(),
        ),
        Template::Confirmation => (
            format!("Hora confirmada en {tenant}"),
            "Tu hora quedó confirmada. Si cancelas o no asistes, el pago no se devuelve."
                .to_owned(),
        ),
        Template::Reminder => (
            format!("Recordatorio: tu hora en {tenant}"),
            "Te esperamos.".to_owned(),
        ),
        Template::LatePayment => (
            format!("Tu pago llegó tarde ({tenant})"),
            "El pago se acreditó cuando la hora ya estaba tomada. Corresponde devolverlo: el \
             local lo gestionará."
                .to_owned(),
        ),
        Template::CancelledByTenant => (
            format!("{tenant} anuló tu hora"),
            "El local anuló tu hora. Desde tu enlace elige entre pedir un reagendamiento con lo \
             ya pagado o solicitar la devolución."
                .to_owned(),
        ),
        Template::RescheduleApproved => (
            format!("Reagendamiento aprobado en {tenant}"),
            "Tu hora cambió. Esta es la nueva fecha.".to_owned(),
        ),
        Template::RescheduleRejected => (
            format!("Reagendamiento no aprobado en {tenant}"),
            "El local no aprobó el cambio. Revisa el estado de tu reserva en tu enlace.".to_owned(),
        ),
        Template::AlertLatePayment => (
            format!("Urgente: pago sin hora disponible ({tenant})"),
            "Se cobró una hora que ya no existe. Revisa los reembolsos pendientes.".to_owned(),
        ),
        Template::AlertPaymentReview => (
            format!("Revisa un pago ({tenant})"),
            "El proveedor informó un pago que requiere revisión manual.".to_owned(),
        ),
        Template::AlertCalendarConflict => (
            format!("Choque de calendario ({tenant})"),
            "Un evento de Google Calendar se superpone con una cita confirmada. La cita se \
             mantiene; revisa el calendario."
                .to_owned(),
        ),
    };
    let mut text =
        format!("{body}\n\nLocal: {tenant}\nServicio: {service}\nFecha: {when} (hora local)\n");
    if !notice.tenant_address.is_empty() {
        text.push_str(&format!("Dirección: {}\n", line(&notice.tenant_address)));
    }
    text.push_str(&format!("Reserva: {}\n", notice.booking.as_uuid()));
    if let Some(token) = &notice.manage_token {
        text.push_str(&format!(
            "\nGestiona tu reserva: {}/manage/{}\n",
            app_url.trim_end_matches('/'),
            token.as_str()
        ));
    }
    let calendar = matches!(
        notice.template,
        Template::Confirmation | Template::Reminder | Template::RescheduleApproved
    );
    let attachments = calendar
        .then(|| Attachment {
            filename: "reserva.ics",
            content_type: "text/calendar; charset=utf-8; method=PUBLISH",
            content: ics::event(notice).into_bytes(),
        })
        .into_iter()
        .collect();
    Some(Email {
        to: Zeroizing::new(to.to_owned()),
        subject,
        text: Zeroizing::new(text),
        attachments,
    })
}
