//! Adaptadores: PostgreSQL con RLS, criptografía, auditoría y protocolos de autenticación.

pub mod attachment_store;
pub mod audit;
pub mod booking_store;
pub mod break_glass_store;
pub mod calendar;
pub mod catalog_store;
pub mod crypto;
pub mod db;
pub mod directory_store;
pub mod email;
pub mod http_client;
pub mod image;
pub mod jwt;
pub mod key_rotation;
pub mod notification_store;
pub mod onboarding_store;
pub mod outbox_store;
pub mod oversight_store;
pub mod passkey;
pub mod password;
pub mod payment_store;
pub mod payments;
pub mod privacy_store;
pub mod storage;
pub mod store;
pub mod sync_store;
pub mod toolkit;
pub mod totp;
pub mod whatsapp;

use application::{AppError, InfraError};

/// Solo el SQLSTATE o la clase de error: el mensaje de PostgreSQL puede contener valores.
pub(crate) fn db_error(error: &sqlx::Error) -> InfraError {
    let code = match error {
        sqlx::Error::Database(db) => db
            .code()
            .map_or_else(|| "db".to_owned(), std::borrow::Cow::into_owned),
        sqlx::Error::PoolTimedOut => "pool_timeout".to_owned(),
        sqlx::Error::Io(_) => "db_io".to_owned(),
        sqlx::Error::RowNotFound => "row_not_found".to_owned(),
        _ => "db".to_owned(),
    };
    InfraError(code)
}

/// Traduce las violaciones que son parte del negocio; el resto es fallo de infraestructura.
pub(crate) fn app_error(error: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(db) = &error {
        match db.code().as_deref() {
            Some("23P01") => return AppError::SlotTaken,
            Some("23505") => {
                return match db.constraint() {
                    Some("bookings_tenant_id_idempotency_key_key") => {
                        AppError::DuplicateIdempotencyKey
                    }
                    Some("uq_one_pending_reschedule") => AppError::PendingRescheduleExists,
                    _ => AppError::Conflict,
                };
            }
            Some("23503") => return AppError::InvalidInput("referencia inexistente"),
            Some("23514") => return AppError::InvalidInput("valor no permitido"),
            Some("42501") => return domain::rbac::AccessError::Forbidden.into(),
            _ => {}
        }
    }
    db_error(&error).into()
}
