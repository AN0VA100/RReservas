//! Reagendamiento: solo un integrante autorizado del local lo concreta (SPEC §6.4).

use crate::{
    DomainError,
    rbac::{AccessError, Actor, Permission, Target, authorize},
};

db_enum!(RescheduleRequestStatus {
    Pending => "pending",
    Approved => "approved",
    Rejected => "rejected",
    Withdrawn => "withdrawn",
    Expired => "expired",
});

db_enum!(RescheduleOrigin {
    ClientRequest => "client_request",
    TenantCancelledRecovery => "tenant_cancelled_recovery",
    StaffDirect => "staff_direct",
});

#[derive(Debug, Clone, Copy)]
enum Event {
    Approve,
    Reject,
    Withdraw,
    Expire,
}

impl RescheduleRequestStatus {
    fn apply(self, event: Event) -> Result<Self, DomainError> {
        match self {
            Self::Pending => Ok(match event {
                Event::Approve => Self::Approved,
                Event::Reject => Self::Rejected,
                Event::Withdraw => Self::Withdrawn,
                Event::Expire => Self::Expired,
            }),
            Self::Approved | Self::Rejected | Self::Withdrawn | Self::Expired => {
                Err(DomainError::InvalidTransition {
                    entity: "reschedule_request",
                    from: self.as_str(),
                    event: match event {
                        Event::Approve => "approve",
                        Event::Reject => "reject",
                        Event::Withdraw => "withdraw",
                        Event::Expire => "expire",
                    },
                })
            }
        }
    }

    pub fn approve(self, reviewer: &Actor, target: &Target) -> Result<Self, DomainError> {
        require_member(reviewer, target)?;
        self.apply(Event::Approve)
    }

    pub fn reject(self, reviewer: &Actor, target: &Target) -> Result<Self, DomainError> {
        require_member(reviewer, target)?;
        self.apply(Event::Reject)
    }

    /// Retiro por el propio cliente o invitado.
    pub fn withdraw(self, requester: &Actor, target: &Target) -> Result<Self, DomainError> {
        authorize(requester, Permission::RescheduleWithdraw, target)?;
        self.apply(Event::Withdraw)
    }

    /// Vencimiento automático por el worker.
    pub fn expire(self) -> Result<Self, DomainError> {
        self.apply(Event::Expire)
    }
}

fn require_member(reviewer: &Actor, target: &Target) -> Result<(), DomainError> {
    // Ni siquiera con *break-glass* aprueba alguien ajeno al local.
    if !matches!(reviewer, Actor::Member(_)) {
        return Err(AccessError::Forbidden.into());
    }
    authorize(reviewer, Permission::RescheduleApprove, target)?;
    Ok(())
}

/// Reagendamiento directo (`staff_direct`): exclusivo de owner y admin.
pub fn authorize_staff_direct(actor: &Actor, target: &Target) -> Result<(), DomainError> {
    if !matches!(actor, Actor::Member(_)) {
        return Err(AccessError::Forbidden.into());
    }
    authorize(actor, Permission::BookingManageOverride, target)?;
    Ok(())
}
