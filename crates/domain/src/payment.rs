//! Estado del pago, desacoplado del estado de la reserva.
//!
//! Regla de negocio: el dinero solo se devuelve cuando el local cancela la hora, o cuando un
//! pago llega tarde y la hora ya fue tomada. Lo retenido (`forfeited`) es definitivo.

use crate::{DomainError, types::RefundReason};

db_enum!(PaymentStatus {
    Initiated => "initiated",
    Paid => "paid",
    Failed => "failed",
    Forfeited => "forfeited",
    PartiallyRefunded => "partially_refunded",
    Refunded => "refunded",
});

db_enum!(RefundStatus {
    Required => "required",
    Pending => "pending",
    Processed => "processed",
    Failed => "failed",
});

impl RefundStatus {
    /// Si el local todavía puede registrar la devolución como hecha.
    #[must_use]
    pub const fn is_open(self) -> bool {
        match self {
            Self::Required | Self::Pending | Self::Failed => true,
            Self::Processed => false,
        }
    }
}

// Intento de cobro ante el proveedor. Solo uno por pago puede estar `committing`.
db_enum!(AttemptStatus {
    // Entregado al navegador; aún no se confirmó.
    Open => "open",
    // Se pidió la confirmación y no se conoce el resultado.
    Committing => "committing",
    Settled => "settled",
    // La reserva se pagó con otro intento: este nunca se confirma.
    Superseded => "superseded",
    // Rechazado o vencido, sin cargo.
    Closed => "closed",
    // Cargo duplicado por devolver.
    RefundPending => "refund_pending",
    Refunded => "refunded",
});

/// Faltas imputables al cliente: retienen el 100% del pago, sea abono o total.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientFault {
    CancelledByClient,
    NoShow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentEvent {
    Confirmed,
    Failed,
    ClientFault(ClientFault),
    Refunded { reason: RefundReason, full: bool },
}

impl PaymentEvent {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Failed => "failed",
            Self::ClientFault(ClientFault::CancelledByClient) => "cancelled_by_client",
            Self::ClientFault(ClientFault::NoShow) => "no_show",
            Self::Refunded { .. } => "refunded",
        }
    }
}

impl PaymentStatus {
    pub fn apply(self, event: PaymentEvent) -> Result<Self, DomainError> {
        use PaymentEvent as E;

        let invalid = DomainError::InvalidTransition {
            entity: "payment",
            from: self.as_str(),
            event: event.as_str(),
        };

        match self {
            Self::Initiated => match event {
                E::Confirmed => Ok(Self::Paid),
                E::Failed => Ok(Self::Failed),
                // Sin cobro realizado no hay nada que retener.
                E::ClientFault(_) => Ok(Self::Initiated),
                E::Refunded { .. } => Err(invalid),
            },
            Self::Paid => match event {
                E::ClientFault(_) => Ok(Self::Forfeited),
                E::Refunded { full: true, .. } => Ok(Self::Refunded),
                E::Refunded { full: false, .. } => Ok(Self::PartiallyRefunded),
                E::Confirmed | E::Failed => Err(invalid),
            },
            Self::PartiallyRefunded => match event {
                E::Refunded { full: true, .. } => Ok(Self::Refunded),
                E::Refunded { full: false, .. } => Ok(Self::PartiallyRefunded),
                E::Confirmed | E::Failed | E::ClientFault(_) => Err(invalid),
            },
            Self::Failed => match event {
                E::ClientFault(_) => Ok(Self::Failed),
                // Un intento rechazado puede reintentarse sobre el mismo pago: manda lo que
                // confirme el proveedor.
                E::Confirmed => Ok(Self::Paid),
                E::Failed | E::Refunded { .. } => Err(invalid),
            },
            Self::Forfeited => match event {
                E::Refunded { .. } => Err(DomainError::ForfeitedPaymentIsFinal),
                E::Confirmed | E::Failed | E::ClientFault(_) => Err(invalid),
            },
            Self::Refunded => Err(invalid),
        }
    }
}
