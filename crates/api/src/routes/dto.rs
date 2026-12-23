//! Conversión de texto y vistas compartidas entre rutas.

use application::{AppError, booking_ports::BookingRecord, booking_ports::RescheduleRecord};
use domain::slots::TimeRange;
use jiff::Timestamp;
use serde::Serialize;
use utoipa::ToSchema;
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
