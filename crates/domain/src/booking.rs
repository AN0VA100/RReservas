use crate::DomainError;

db_enum!(BookingStatus {
    PendingApproval => "pending_approval",
    PendingPayment => "pending_payment",
    Confirmed => "confirmed",
    CheckedIn => "checked_in",
    Completed => "completed",
    NoShow => "no_show",
    CancelledByClient => "cancelled_by_client",
    CancelledByTenant => "cancelled_by_tenant",
    Rejected => "rejected",
    Expired => "expired",
    ExpiredRefundRequired => "expired_refund_required",
});

db_enum!(BookingEvent {
    Approve => "approve",
    Reject => "reject",
    PaymentConfirmed => "payment_confirmed",
    HoldExpired => "hold_expired",
    ClientCancel => "client_cancel",
    TenantCancel => "tenant_cancel",
    CheckIn => "check_in",
    Complete => "complete",
    NoShow => "no_show",
    LatePaymentSlotFree => "late_payment_slot_free",
    LatePaymentSlotTaken => "late_payment_slot_taken",
    RescheduleApproved => "reschedule_approved",
});

impl BookingStatus {
    /// Si la reserva ocupa agenda (`booking_allocations.holds_slot`).
    #[must_use]
    pub const fn holds_slot(self) -> bool {
        match self {
            Self::PendingPayment | Self::Confirmed | Self::CheckedIn | Self::Completed => true,
            Self::PendingApproval
            | Self::NoShow
            | Self::CancelledByClient
            | Self::CancelledByTenant
            | Self::Rejected
            | Self::Expired
            | Self::ExpiredRefundRequired => false,
        }
    }

    /// Estado inicial según `services.requires_approval`.
    #[must_use]
    pub const fn initial(requires_approval: bool) -> Self {
        if requires_approval {
            Self::PendingApproval
        } else {
            Self::PendingPayment
        }
    }

    pub fn apply(self, event: BookingEvent) -> Result<Self, DomainError> {
        use BookingEvent as E;

        let next = match self {
            Self::PendingApproval => match event {
                E::Approve => Some(Self::PendingPayment),
                E::Reject => Some(Self::Rejected),
                E::ClientCancel => Some(Self::CancelledByClient),
                // La hora pedida llegó sin respuesta del local.
                E::HoldExpired => Some(Self::Expired),
                E::PaymentConfirmed
                | E::TenantCancel
                | E::CheckIn
                | E::Complete
                | E::NoShow
                | E::LatePaymentSlotFree
                | E::LatePaymentSlotTaken
                | E::RescheduleApproved => None,
            },
            Self::PendingPayment => match event {
                E::PaymentConfirmed => Some(Self::Confirmed),
                E::HoldExpired => Some(Self::Expired),
                E::ClientCancel => Some(Self::CancelledByClient),
                E::Approve
                | E::Reject
                | E::TenantCancel
                | E::CheckIn
                | E::Complete
                | E::NoShow
                | E::LatePaymentSlotFree
                | E::LatePaymentSlotTaken
                | E::RescheduleApproved => None,
            },
            Self::Confirmed => match event {
                E::CheckIn => Some(Self::CheckedIn),
                E::NoShow => Some(Self::NoShow),
                E::ClientCancel => Some(Self::CancelledByClient),
                E::TenantCancel => Some(Self::CancelledByTenant),
                E::RescheduleApproved => Some(Self::Confirmed),
                E::Approve
                | E::Reject
                | E::PaymentConfirmed
                | E::HoldExpired
                | E::Complete
                | E::LatePaymentSlotFree
                | E::LatePaymentSlotTaken => None,
            },
            Self::CheckedIn => match event {
                E::Complete => Some(Self::Completed),
                E::Approve
                | E::Reject
                | E::PaymentConfirmed
                | E::HoldExpired
                | E::ClientCancel
                | E::TenantCancel
                | E::CheckIn
                | E::NoShow
                | E::LatePaymentSlotFree
                | E::LatePaymentSlotTaken
                | E::RescheduleApproved => None,
            },
            Self::Expired => match event {
                E::LatePaymentSlotFree => Some(Self::Confirmed),
                E::LatePaymentSlotTaken => Some(Self::ExpiredRefundRequired),
                E::Approve
                | E::Reject
                | E::PaymentConfirmed
                | E::HoldExpired
                | E::ClientCancel
                | E::TenantCancel
                | E::CheckIn
                | E::Complete
                | E::NoShow
                | E::RescheduleApproved => None,
            },
            Self::CancelledByTenant => match event {
                E::RescheduleApproved => Some(Self::Confirmed),
                E::Approve
                | E::Reject
                | E::PaymentConfirmed
                | E::HoldExpired
                | E::ClientCancel
                | E::TenantCancel
                | E::CheckIn
                | E::Complete
                | E::NoShow
                | E::LatePaymentSlotFree
                | E::LatePaymentSlotTaken => None,
            },
            Self::Completed
            | Self::NoShow
            | Self::CancelledByClient
            | Self::Rejected
            | Self::ExpiredRefundRequired => None,
        };

        next.ok_or(DomainError::InvalidTransition {
            entity: "booking",
            from: self.as_str(),
            event: event.as_str(),
        })
    }
}
