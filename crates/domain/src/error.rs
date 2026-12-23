use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    #[error("correo electrónico inválido")]
    InvalidEmail,
    #[error("teléfono inválido; usar formato internacional")]
    InvalidPhone,
    #[error("valor desconocido para {0}")]
    UnknownValue(&'static str),
    #[error("desbordamiento aritmético en un monto")]
    MoneyOverflow,
    #[error("un monto en CLP no puede ser negativo")]
    NegativeAmount,
    #[error("porcentaje de abono fuera de 1..=100")]
    InvalidPercentage,
    #[error("el abono supera el total")]
    DepositExceedsTotal,
    #[error("el abono debe ser al menos el 20% del precio, y el precio mayor que cero")]
    DepositTooLow,
    #[error("transición no permitida: {entity} desde {from} con {event}")]
    InvalidTransition {
        entity: &'static str,
        from: &'static str,
        event: &'static str,
    },
    #[error("un pago retenido no se devuelve")]
    ForfeitedPaymentIsFinal,
    #[error("rango de tiempo vacío o invertido")]
    InvalidTimeRange,
    #[error("duración o paso de agenda inválido")]
    InvalidDuration,
    #[error("slug inválido: 3 a 60 minúsculas, dígitos o guiones")]
    InvalidSlug,
    #[error("fecha u hora fuera de rango")]
    TimeOutOfRange,
    #[error(transparent)]
    Access(#[from] crate::rbac::AccessError),
}
