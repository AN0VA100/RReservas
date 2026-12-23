//! Casos de uso y puertos. Sin HTTP ni SQL: los adaptadores viven en `infrastructure`.

pub mod audit;
pub mod auth;
pub mod booking;
pub mod booking_ports;
pub mod break_glass;
pub mod catalog;
pub mod error;
pub mod expiry;
pub mod ports;
pub mod reschedule;

pub use error::{AppError, InfraError};
