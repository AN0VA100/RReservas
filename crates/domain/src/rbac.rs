//! RBAC + ABAC + *Zero Standing Access* (SPEC §5). Funciones puras.

use thiserror::Error;

use crate::{BookingId, CustomerId, MemberId, TenantId};

/// Antigüedad máxima de la autenticación fuerte para Step-Up.
pub const STEP_UP_MAX_AGE_SECS: u64 = 300;

db_enum!(Role { Owner => "owner", Admin => "admin", Staff => "staff" });

db_enum!(Permission {
    DirectoryRead => "directory:read",
    BookingSelfRead => "booking:self_read",
    BookingSelfCancel => "booking:self_cancel",
    RescheduleRequest => "reschedule:request",
    RescheduleWithdraw => "reschedule:withdraw",
    BookingRead => "booking:read",
    BookingSensitiveRead => "booking:sensitive_read",
    BookingAttend => "booking:attend",
    BookingApprove => "booking:approve",
    RescheduleApprove => "reschedule:approve",
    BookingManageOverride => "booking:manage_override",
    PaymentRead => "payment:read",
    RefundMarkProcessed => "refund:mark_processed",
    CatalogWrite => "catalog:write",
    ScheduleWrite => "schedule:write",
    CustomerCrmRead => "customer_crm:read",
    CustomerCrmExport => "customer_crm:export",
    IntegrationsWrite => "integrations:write",
    MembersWrite => "members:write",
    TenantPublish => "tenant:publish",
    DpaAccept => "dpa:accept",
    AuditRead => "audit:read",
    PrivacyArsopManage => "privacy:arsop_manage",
    PlatformCompliance => "platform:compliance",
    BreakGlassManage => "break_glass:manage",
});

/// Alcance con que un rol del local posee un permiso.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    Deny,
    Allow,
    /// Solo citas cuyo recurso está asignado al integrante.
    Assigned,
    /// Citas asignadas y además `can_approve = true`.
    AssignedCanApprove,
    /// Solo bloqueos sobre sus propios recursos.
    OwnBlackouts,
    /// Solo sobre integrantes con rol `staff`.
    StaffTargetsOnly,
}

/// Mapeo exhaustivo `Role -> Permission`. Agregar un permiso obliga a decidirlo aquí.
#[must_use]
pub const fn role_rule(role: Role, permission: Permission) -> Rule {
    use Permission as P;
    match permission {
        P::DirectoryRead => Rule::Allow,
        P::BookingSelfRead
        | P::BookingSelfCancel
        | P::RescheduleRequest
        | P::RescheduleWithdraw
        | P::PlatformCompliance => Rule::Deny,
        P::BookingRead | P::BookingSensitiveRead | P::BookingAttend => match role {
            Role::Owner | Role::Admin => Rule::Allow,
            Role::Staff => Rule::Assigned,
        },
        P::BookingApprove | P::RescheduleApprove => match role {
            Role::Owner | Role::Admin => Rule::Allow,
            Role::Staff => Rule::AssignedCanApprove,
        },
        P::CatalogWrite
        | P::BookingManageOverride
        | P::PaymentRead
        | P::RefundMarkProcessed
        | P::CustomerCrmRead
        | P::CustomerCrmExport
        | P::AuditRead
        | P::PrivacyArsopManage => match role {
            Role::Owner | Role::Admin => Rule::Allow,
            Role::Staff => Rule::Deny,
        },
        P::ScheduleWrite => match role {
            Role::Owner | Role::Admin => Rule::Allow,
            Role::Staff => Rule::OwnBlackouts,
        },
        P::IntegrationsWrite | P::TenantPublish | P::DpaAccept | P::BreakGlassManage => {
            match role {
                Role::Owner => Rule::Allow,
                Role::Admin | Role::Staff => Rule::Deny,
            }
        }
        P::MembersWrite => match role {
            Role::Owner => Rule::Allow,
            Role::Admin => Rule::StaffTargetsOnly,
            Role::Staff => Rule::Deny,
        },
    }
}

/// Permisos que un rol posee, con cualquier alcance.
#[must_use]
pub fn permissions_for(role: Role) -> Vec<Permission> {
    Permission::ALL
        .iter()
        .copied()
        .filter(|&p| role_rule(role, p) != Rule::Deny)
        .collect()
}

#[must_use]
pub const fn requires_step_up(permission: Permission) -> bool {
    use Permission as P;
    match permission {
        P::IntegrationsWrite
        | P::CustomerCrmExport
        | P::MembersWrite
        | P::TenantPublish
        | P::DpaAccept
        | P::BreakGlassManage => true,
        P::DirectoryRead
        | P::BookingSelfRead
        | P::BookingSelfCancel
        | P::RescheduleRequest
        | P::RescheduleWithdraw
        | P::BookingRead
        | P::BookingSensitiveRead
        | P::BookingAttend
        | P::BookingApprove
        | P::RescheduleApprove
        | P::BookingManageOverride
        | P::PaymentRead
        | P::RefundMarkProcessed
        | P::CatalogWrite
        | P::ScheduleWrite
        | P::CustomerCrmRead
        | P::AuditRead
        | P::PrivacyArsopManage
        | P::PlatformCompliance => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthStrength {
    pub mfa_verified: bool,
    pub auth_age_secs: u64,
}

impl AuthStrength {
    const fn require_step_up(self) -> Result<(), AccessError> {
        if !self.mfa_verified {
            Err(AccessError::MfaRequired)
        } else if self.auth_age_secs > STEP_UP_MAX_AGE_SECS {
            Err(AccessError::StepUpRequired)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberActor {
    pub tenant_id: TenantId,
    pub member_id: MemberId,
    pub role: Role,
    pub can_approve: bool,
    pub auth: AuthStrength,
}

/// Concesión *break-glass* ya verificada como vigente (no revocada y dentro de ventana).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassGrant {
    pub tenant_id: TenantId,
    pub scopes: Vec<Permission>,
    pub has_legal_order: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actor {
    /// Portador de un magic link: una sola reserva.
    Guest {
        tenant_id: TenantId,
        booking_id: BookingId,
    },
    Customer {
        customer_id: CustomerId,
    },
    Member(MemberActor),
    PlatformAdmin {
        auth: AuthStrength,
        grant: Option<BreakGlassGrant>,
    },
}

/// Datos del recurso sobre el que se actúa. Lo que no se informa no concede nada.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    pub tenant_id: Option<TenantId>,
    pub booking_id: Option<BookingId>,
    pub customer_id: Option<CustomerId>,
    /// Integrantes asignados a los recursos de la cita.
    pub assigned_members: Vec<MemberId>,
    /// Integrante asignado a cada recurso profesional propuesto en un reagendamiento.
    pub proposed_professionals: Vec<Option<MemberId>>,
    /// Integrante asignado al recurso del bloqueo.
    pub blackout_member: Option<MemberId>,
    /// Rol del integrante gestionado (o rol que se quiere otorgar).
    pub member_role: Option<Role>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AccessError {
    #[error("acceso denegado")]
    Forbidden,
    #[error("se requiere MFA")]
    MfaRequired,
    #[error("se requiere autenticación reciente")]
    StepUpRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    /// La operación debe quedar registrada en `audit_events`.
    pub audit: bool,
}

pub fn authorize(
    actor: &Actor,
    permission: Permission,
    target: &Target,
) -> Result<Grant, AccessError> {
    let sensitive = matches!(
        permission,
        Permission::BookingSensitiveRead | Permission::CustomerCrmExport
    );
    match actor {
        Actor::Guest {
            tenant_id,
            booking_id,
        } => {
            guest(*tenant_id, *booking_id, permission, target)?;
            Ok(Grant { audit: sensitive })
        }
        Actor::Customer { customer_id } => {
            customer(*customer_id, permission, target)?;
            Ok(Grant { audit: sensitive })
        }
        Actor::Member(member_actor) => {
            member(member_actor, permission, target)?;
            Ok(Grant { audit: sensitive })
        }
        Actor::PlatformAdmin { auth, grant } => platform(*auth, grant.as_ref(), permission, target),
    }
}

fn allow_if(condition: bool) -> Result<(), AccessError> {
    if condition {
        Ok(())
    } else {
        Err(AccessError::Forbidden)
    }
}

fn guest(
    tenant: TenantId,
    booking: BookingId,
    permission: Permission,
    target: &Target,
) -> Result<(), AccessError> {
    use Permission as P;
    match permission {
        P::DirectoryRead => Ok(()),
        P::BookingSelfRead
        | P::BookingSelfCancel
        | P::RescheduleRequest
        | P::RescheduleWithdraw => {
            allow_if(target.tenant_id == Some(tenant) && target.booking_id == Some(booking))
        }
        P::BookingRead
        | P::BookingSensitiveRead
        | P::BookingAttend
        | P::BookingApprove
        | P::RescheduleApprove
        | P::BookingManageOverride
        | P::PaymentRead
        | P::RefundMarkProcessed
        | P::CatalogWrite
        | P::ScheduleWrite
        | P::CustomerCrmRead
        | P::CustomerCrmExport
        | P::IntegrationsWrite
        | P::MembersWrite
        | P::TenantPublish
        | P::DpaAccept
        | P::AuditRead
        | P::PrivacyArsopManage
        | P::PlatformCompliance
        | P::BreakGlassManage => Err(AccessError::Forbidden),
    }
}

fn customer(
    customer_id: CustomerId,
    permission: Permission,
    target: &Target,
) -> Result<(), AccessError> {
    use Permission as P;
    match permission {
        P::DirectoryRead => Ok(()),
        P::BookingSelfRead
        | P::BookingSelfCancel
        | P::RescheduleRequest
        | P::RescheduleWithdraw
        | P::BookingSensitiveRead
        | P::PaymentRead
        | P::PrivacyArsopManage => allow_if(target.customer_id == Some(customer_id)),
        P::BookingRead
        | P::BookingAttend
        | P::BookingApprove
        | P::RescheduleApprove
        | P::BookingManageOverride
        | P::RefundMarkProcessed
        | P::CatalogWrite
        | P::ScheduleWrite
        | P::CustomerCrmRead
        | P::CustomerCrmExport
        | P::IntegrationsWrite
        | P::MembersWrite
        | P::TenantPublish
        | P::DpaAccept
        | P::AuditRead
        | P::PlatformCompliance
        | P::BreakGlassManage => Err(AccessError::Forbidden),
    }
}

/// Chequeo previo, sin datos del recurso: local correcto, permiso posible para el rol, MFA y
/// Step-Up. Las reglas ABAC (asignación) las resuelve [`authorize`] con el recurso cargado y,
/// como respaldo, RLS.
pub fn authorize_membership(
    actor: &MemberActor,
    permission: Permission,
    tenant: TenantId,
) -> Result<(), AccessError> {
    allow_if(tenant == actor.tenant_id)?;
    match role_rule(actor.role, permission) {
        Rule::Deny => return Err(AccessError::Forbidden),
        Rule::AssignedCanApprove => allow_if(actor.can_approve)?,
        Rule::Allow | Rule::Assigned | Rule::OwnBlackouts | Rule::StaffTargetsOnly => {}
    }
    member_authentication(actor, permission)
}

fn member_authentication(actor: &MemberActor, permission: Permission) -> Result<(), AccessError> {
    // MFA es obligatorio para operar como owner o admin.
    if mfa_mandatory(actor.role)
        && permission != Permission::DirectoryRead
        && !actor.auth.mfa_verified
    {
        return Err(AccessError::MfaRequired);
    }
    if requires_step_up(permission) {
        actor.auth.require_step_up()?;
    }
    Ok(())
}

#[must_use]
pub const fn mfa_mandatory(role: Role) -> bool {
    match role {
        Role::Owner | Role::Admin => true,
        Role::Staff => false,
    }
}

/// Permisos que un cliente global puede ejercer sobre lo propio.
#[must_use]
pub fn customer_may(permission: Permission) -> bool {
    let own = CustomerId::from_uuid(uuid::Uuid::nil());
    let target = Target {
        customer_id: Some(own),
        ..Target::default()
    };
    customer(own, permission, &target).is_ok()
}

/// Alcances que una concesión *break-glass* puede incluir (SPEC §5.2).
pub fn validate_break_glass_scopes(
    scopes: &[Permission],
    has_legal_order: bool,
) -> Result<(), AccessError> {
    use Permission as P;
    allow_if(!scopes.is_empty())?;
    scopes.iter().try_for_each(|&scope| match scope {
        P::BookingRead | P::AuditRead => Ok(()),
        P::BookingSensitiveRead => allow_if(has_legal_order),
        P::DirectoryRead
        | P::BookingSelfRead
        | P::BookingSelfCancel
        | P::RescheduleRequest
        | P::RescheduleWithdraw
        | P::BookingAttend
        | P::BookingApprove
        | P::RescheduleApprove
        | P::BookingManageOverride
        | P::PaymentRead
        | P::RefundMarkProcessed
        | P::CatalogWrite
        | P::ScheduleWrite
        | P::CustomerCrmRead
        | P::CustomerCrmExport
        | P::IntegrationsWrite
        | P::MembersWrite
        | P::TenantPublish
        | P::DpaAccept
        | P::PrivacyArsopManage
        | P::PlatformCompliance
        | P::BreakGlassManage => Err(AccessError::Forbidden),
    })
}

fn member(actor: &MemberActor, permission: Permission, target: &Target) -> Result<(), AccessError> {
    if permission != Permission::DirectoryRead {
        allow_if(target.tenant_id == Some(actor.tenant_id))?;
    }
    let me = actor.member_id;
    let assigned = target.assigned_members.contains(&me);

    match role_rule(actor.role, permission) {
        Rule::Deny => return Err(AccessError::Forbidden),
        Rule::Allow => {}
        Rule::Assigned => allow_if(assigned)?,
        Rule::AssignedCanApprove => {
            // Un `staff` no puede traspasar la cita a otra persona.
            let keeps_professional = target.proposed_professionals.iter().all(|&m| m == Some(me));
            allow_if(actor.can_approve && assigned && keeps_professional)?;
        }
        Rule::OwnBlackouts => allow_if(target.blackout_member == Some(me))?,
        Rule::StaffTargetsOnly => allow_if(target.member_role == Some(Role::Staff))?,
    }

    member_authentication(actor, permission)
}

fn platform(
    auth: AuthStrength,
    grant: Option<&BreakGlassGrant>,
    permission: Permission,
    target: &Target,
) -> Result<Grant, AccessError> {
    use Permission as P;
    if permission == P::DirectoryRead {
        return Ok(Grant { audit: false });
    }
    if !auth.mfa_verified {
        return Err(AccessError::MfaRequired);
    }
    // Concesión vigente para el local del recurso y con el permiso explícito.
    let covering =
        grant.filter(|g| target.tenant_id == Some(g.tenant_id) && g.scopes.contains(&permission));
    match permission {
        P::DirectoryRead | P::PlatformCompliance | P::BreakGlassManage => {
            if requires_step_up(permission) {
                auth.require_step_up()?;
            }
        }
        // Solo solicitudes de alcance plataforma, sin local.
        P::PrivacyArsopManage => allow_if(target.tenant_id.is_none())?,
        P::BookingRead | P::AuditRead => allow_if(covering.is_some())?,
        P::BookingSensitiveRead => allow_if(covering.is_some_and(|g| g.has_legal_order))?,
        P::BookingSelfRead
        | P::BookingSelfCancel
        | P::RescheduleRequest
        | P::RescheduleWithdraw
        | P::BookingAttend
        | P::BookingApprove
        | P::RescheduleApprove
        | P::BookingManageOverride
        | P::PaymentRead
        | P::RefundMarkProcessed
        | P::CatalogWrite
        | P::ScheduleWrite
        | P::CustomerCrmRead
        | P::CustomerCrmExport
        | P::IntegrationsWrite
        | P::MembersWrite
        | P::TenantPublish
        | P::DpaAccept => return Err(AccessError::Forbidden),
    }
    Ok(Grant { audit: true })
}
