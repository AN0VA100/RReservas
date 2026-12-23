//! Casos de uso y puertos. Sin HTTP ni SQL: los adaptadores viven en `infrastructure`.

pub mod audit;
pub mod auth;
pub mod availability;
pub mod booking;
pub mod booking_ports;
pub mod break_glass;
pub mod catalog;
pub mod directory;
pub mod error;
pub mod expiry;
pub mod onboarding;
pub mod payment_ports;
pub mod payments;
pub mod ports;
pub mod reschedule;
pub mod self_service;

pub use error::{AppError, InfraError};
