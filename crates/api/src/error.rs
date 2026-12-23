//! Traducción de errores a HTTP. Los fallos internos no exponen detalle.

use application::AppError;
use axum::{
    Json,
    extract::{FromRequest, Request},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use domain::{DomainError, rbac::AccessError};
use serde::{Serialize, de::DeserializeOwned};
use utoipa::ToSchema;

#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    /// Código estable para el cliente.
    pub error: &'static str,
    pub message: String,
}

#[derive(Debug)]
pub enum ApiError {
    App(AppError),
    Unauthorized,
    Csrf,
    BadRequest,
    PayloadTooLarge,
}

impl<E: Into<AppError>> From<E> for ApiError {
    fn from(error: E) -> Self {
        Self::App(error.into())
    }
}

fn parts(error: &AppError) -> (StatusCode, &'static str) {
    use StatusCode as S;
    match error {
        AppError::InvalidCredentials => (S::UNAUTHORIZED, "invalid_credentials"),
        AppError::ConsentRevoked => (S::FORBIDDEN, "consent_revoked"),
        AppError::EmailNotVerified => (S::FORBIDDEN, "email_not_verified"),
        AppError::InvalidSession => (S::UNAUTHORIZED, "invalid_session"),
        AppError::TooManyAttempts => (S::TOO_MANY_REQUESTS, "too_many_attempts"),
        AppError::InvalidSignature => (S::UNAUTHORIZED, "invalid_signature"),
        AppError::Conflict => (S::CONFLICT, "conflict"),
        AppError::BookingNotAllowed => (S::FORBIDDEN, "booking_not_allowed"),
        AppError::UnpaidLimit => (S::CONFLICT, "unpaid_limit"),
        AppError::SlotTaken => (S::CONFLICT, "slot_taken"),
        AppError::DuplicateIdempotencyKey => (S::CONFLICT, "duplicate_idempotency_key"),
        AppError::PendingRescheduleExists => (S::CONFLICT, "pending_reschedule_exists"),
        AppError::ConsentRequired(_) => (S::BAD_REQUEST, "consent_required"),
        AppError::Domain(DomainError::InvalidTransition { .. }) => (S::CONFLICT, "invalid_state"),
        AppError::NotFound => (S::NOT_FOUND, "not_found"),
        AppError::SubjectHasObligations => (S::CONFLICT, "subject_has_obligations"),
        AppError::NotPublishable(_) => (S::CONFLICT, "not_publishable"),
        AppError::LastOwner => (S::CONFLICT, "last_owner"),
        AppError::Access(AccessError::Forbidden)
        | AppError::Domain(DomainError::Access(AccessError::Forbidden)) => {
            (S::FORBIDDEN, "forbidden")
        }
        AppError::Access(AccessError::MfaRequired)
        | AppError::Domain(DomainError::Access(AccessError::MfaRequired)) => {
            (S::FORBIDDEN, "mfa_required")
        }
        AppError::Access(AccessError::StepUpRequired)
        | AppError::Domain(DomainError::Access(AccessError::StepUpRequired)) => {
            (S::FORBIDDEN, "step_up_required")
        }
        AppError::InvalidInput(_) | AppError::Domain(_) => (S::BAD_REQUEST, "invalid_input"),
        AppError::Infra(_) => (S::INTERNAL_SERVER_ERROR, "internal"),
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, error, message) = match self {
            Self::App(app) => {
                let (status, code) = parts(&app);
                if let AppError::Infra(infra) = &app {
                    tracing::error!(code = %infra.0, "fallo de infraestructura");
                    (status, code, "error interno".to_owned())
                } else {
                    (status, code, app.to_string())
                }
            }
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "invalid_session",
                "sesión inválida o expirada".to_owned(),
            ),
            Self::Csrf => (
                StatusCode::FORBIDDEN,
                "csrf",
                "origen no permitido".to_owned(),
            ),
            Self::BadRequest => (
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "petición mal formada".to_owned(),
            ),
            Self::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "cuerpo demasiado grande".to_owned(),
            ),
        };
        (status, Json(ErrorBody { error, message })).into_response()
    }
}

/// `Json` cuyo rechazo no repite el contenido recibido.
pub struct Body<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(request, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                Err(ApiError::PayloadTooLarge)
            }
            Err(_) => Err(ApiError::BadRequest),
        }
    }
}
