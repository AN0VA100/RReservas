//! Dominio puro: sin dependencias de HTTP, base de datos ni red.

#[macro_use]
mod macros;

pub mod agenda;
pub mod booking;
pub mod contact;
pub mod error;
pub mod ids;
pub mod money;
pub mod onboarding;
pub mod payment;
pub mod rbac;
pub mod reschedule;
pub mod slots;
pub mod types;

pub use error::DomainError;
pub use ids::*;
pub use money::Clp;
