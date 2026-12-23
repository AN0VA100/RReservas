//! Casos de uso y puertos. Sin HTTP ni SQL: los adaptadores viven en `infrastructure`.

pub mod attachments;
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
pub mod notifications;
pub mod onboarding;
pub mod outbox;
pub mod oversight;
pub mod payment_ports;
pub mod payments;
pub mod ports;
pub mod privacy;
pub mod privacy_ports;
pub mod reschedule;
pub mod self_service;
pub mod storage;
pub mod sync;
pub mod whatsapp_bot_service;

pub use error::{AppError, InfraError};
