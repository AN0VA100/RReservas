//! Conversión de texto y vistas compartidas entre rutas.

use application::{
    AppError,
    booking_ports::{BookingRecord, RescheduleRecord},
    payment_ports::BookingSummary,
    payments::StartedCheckout,
    reschedule::Proposal,
};
use domain::{ResourceId, slots::TimeRange};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::error::ApiError;

pub fn parse<T: std::str::FromStr>(value: &str, field: &'static str) -> Result<T, ApiError> {
    value
        .parse()
        .map_err(|_| AppError::InvalidInput(field).into())
}

/// Instante RFC 3339 (`2030-01-07T14:00:00Z`).
pub fn instant(value: &str, field: &'static str) -> Result<Timestamp, ApiError> {
    parse(value, field)
}

pub fn range(from: &str, to: &str) -> Result<TimeRange, ApiError> {
    TimeRange::new(instant(from, "start_at")?, instant(to, "end_at")?)
        .map_err(|_| AppError::InvalidInput("rango").into())
}

#[derive(Serialize, ToSchema)]
pub struct BookingView {
    pub id: Uuid,
    pub service_id: Uuid,
    pub status: &'static str,
    pub start_at: String,
    pub end_at: String,
    pub hold_expires_at: Option<String>,
    pub total_price_clp: i64,
    pub amount_due_now_clp: i64,
}

impl From<BookingRecord> for BookingView {
    fn from(b: BookingRecord) -> Self {
        Self {
            id: b.id.as_uuid(),
            service_id: b.service_id.as_uuid(),
            status: b.status.as_str(),
            start_at: b.service.start().to_string(),
            end_at: b.service.end().to_string(),
            hold_expires_at: b.hold_expires_at.map(|t| t.to_string()),
            total_price_clp: b.total_price_clp,
            amount_due_now_clp: b.amount_due_now_clp,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct RescheduleView {
    pub id: Uuid,
    pub booking_id: Uuid,
    pub origin: &'static str,
    pub status: &'static str,
    pub proposed_start_at: String,
    pub proposed_end_at: String,
    pub proposed_resource_ids: Vec<Uuid>,
}

impl From<RescheduleRecord> for RescheduleView {
    fn from(r: RescheduleRecord) -> Self {
        Self {
            id: r.id.as_uuid(),
            booking_id: r.booking_id.as_uuid(),
            origin: r.origin.as_str(),
            status: r.status.as_str(),
            proposed_start_at: r.proposed.start().to_string(),
            proposed_end_at: r.proposed.end().to_string(),
            proposed_resource_ids: r.proposed_resources.iter().map(|id| id.as_uuid()).collect(),
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct BookingSummaryView {
    #[serde(flatten)]
    pub booking: BookingView,
    pub tenant_name: String,
    pub tenant_slug: String,
    pub payment_status: Option<&'static str>,
    pub refund_status: Option<&'static str>,
}

impl From<BookingSummary> for BookingSummaryView {
    fn from(s: BookingSummary) -> Self {
        Self {
            booking: s.booking.into(),
            tenant_name: s.tenant_name,
            tenant_slug: s.tenant_slug,
            payment_status: s.payment_status.map(|p| p.as_str()),
            refund_status: s.refund_status.map(|r| r.as_str()),
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RescheduleRequestBody {
    start_at: String,
    /// Vacío = los mismos recursos.
    #[serde(default)]
    resource_ids: Vec<Uuid>,
    #[serde(default)]
    reason: String,
}

impl RescheduleRequestBody {
    pub fn proposal(self) -> Result<Proposal, ApiError> {
        Ok(Proposal {
            start_at: instant(&self.start_at, "start_at")?,
            resource_ids: self
                .resource_ids
                .into_iter()
                .map(ResourceId::from_uuid)
                .collect(),
            reason: self.reason,
        })
    }
}

#[derive(Serialize, ToSchema)]
pub struct CheckoutResponse {
    payment_id: Uuid,
    amount_clp: i64,
    redirect_url: String,
    /// Webpay: enviar el navegador a `redirect_url` con un formulario `POST` que lleve este
    /// valor en el campo `token_ws`.
    token_ws: Option<String>,
}

impl From<StartedCheckout> for CheckoutResponse {
    fn from(c: StartedCheckout) -> Self {
        Self {
            payment_id: c.payment_id.as_uuid(),
            amount_clp: c.amount_clp,
            redirect_url: c.checkout.redirect_url,
            token_ws: c.checkout.token_ws,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct RefundRequested {
    pub refund_id: Uuid,
}

/// Listados que entregan de a 500, del más nuevo al más antiguo salvo que se indique.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Page {
    /// `id` del último elemento recibido: entrega los siguientes.
    pub after: Option<Uuid>,
}
