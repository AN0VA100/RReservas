use domain::{DomainError, rbac::AccessError};
use thiserror::Error;

/// Fallo de un adaptador. El texto es un código técnico: nunca datos del usuario.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("fallo de infraestructura: {0}")]
pub struct InfraError(pub String);

#[derive(Debug, Error)]
pub enum AppError {
    /// Mensaje genérico a propósito: no revela si la cuenta existe.
    #[error("credenciales inválidas")]
    InvalidCredentials,
    #[error("el titular revocó su consentimiento")]
    ConsentRevoked,
    #[error("confirma tu correo antes de continuar")]
    EmailNotVerified,
    #[error("sesión inválida o expirada")]
    InvalidSession,
    #[error("demasiados intentos; espera unos minutos")]
    TooManyAttempts,
    #[error("firma inválida")]
    InvalidSignature,
    #[error("ya existe")]
    Conflict,
    #[error("ya tienes reservas sin pagar; paga o espera a que venzan")]
    UnpaidLimit,
    #[error("no es posible reservar en este local")]
    BookingNotAllowed,
    #[error("la hora ya no está disponible")]
    SlotTaken,
    #[error("la clave de idempotencia ya fue usada")]
    DuplicateIdempotencyKey,
    #[error("ya hay una solicitud de reagendamiento pendiente")]
    PendingRescheduleExists,
    #[error("falta aceptar el consentimiento {0}")]
    ConsentRequired(&'static str),
    #[error("faltan requisitos para publicar: {0}")]
    NotPublishable(String),
    #[error("el local necesita al menos un propietario activo")]
    LastOwner,
    #[error("hay citas, créditos o reembolsos pendientes; se podrá suprimir al cerrarlos")]
    SubjectHasObligations,
    #[error("no encontrado")]
    NotFound,
    #[error("entrada inválida: {0}")]
    InvalidInput(&'static str),
    #[error(transparent)]
    Access(#[from] AccessError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    Infra(#[from] InfraError),
}
