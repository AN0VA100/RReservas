#![allow(clippy::unwrap_used, clippy::expect_used)]

use domain::{
    BookingId, CustomerId, DomainError, MemberId, TenantId,
    rbac::{
        AccessError, Actor, AuthStrength, BreakGlassGrant, MemberActor, Permission as P, Role,
        Rule, Target, authorize, permissions_for, role_rule,
    },
    reschedule::{RescheduleRequestStatus as Status, authorize_staff_direct},
};

const FRESH: AuthStrength = AuthStrength {
    mfa_verified: true,
    auth_age_secs: 10,
};
const STALE: AuthStrength = AuthStrength {
    mfa_verified: true,
    auth_age_secs: 301,
};
const NO_MFA: AuthStrength = AuthStrength {
    mfa_verified: false,
    auth_age_secs: 10,
};

fn member(tenant_id: TenantId, role: Role, can_approve: bool, auth: AuthStrength) -> MemberActor {
    MemberActor {
        tenant_id,
        member_id: MemberId::random(),
        role,
        can_approve,
        auth,
    }
}

fn target(tenant: TenantId, assigned: &[MemberId]) -> Target {
    Target {
        tenant_id: Some(tenant),
        assigned_members: assigned.to_vec(),
        ..Target::default()
    }
}

#[test]
fn role_matrix_matches_spec() {
    use Rule::{Allow as Y, Assigned as A, AssignedCanApprove as C, Deny as N};
    use Rule::{OwnBlackouts as B, StaffTargetsOnly as S};
    // (permiso, staff, admin, owner)
    let matrix = [
        (P::DirectoryRead, Y, Y, Y),
        (P::BookingSelfRead, N, N, N),
        (P::BookingSelfCancel, N, N, N),
        (P::RescheduleRequest, N, N, N),
        (P::RescheduleWithdraw, N, N, N),
        (P::BookingRead, A, Y, Y),
        (P::BookingSensitiveRead, A, Y, Y),
        (P::BookingAttend, A, Y, Y),
        (P::BookingApprove, C, Y, Y),
        (P::RescheduleApprove, C, Y, Y),
        (P::BookingManageOverride, N, Y, Y),
        (P::PaymentRead, N, Y, Y),
        (P::RefundMarkProcessed, N, Y, Y),
        (P::CatalogWrite, N, Y, Y),
        (P::ScheduleWrite, B, Y, Y),
        (P::CustomerCrmRead, N, Y, Y),
        (P::CustomerCrmExport, N, Y, Y),
        (P::IntegrationsWrite, N, N, Y),
        (P::MembersWrite, N, S, Y),
        (P::TenantPublish, N, N, Y),
        (P::DpaAccept, N, N, Y),
        (P::AuditRead, N, Y, Y),
        (P::PrivacyArsopManage, N, Y, Y),
        (P::PlatformCompliance, N, N, N),
        (P::BreakGlassManage, N, N, Y),
    ];
    assert_eq!(matrix.len(), P::ALL.len());
    for (p, staff, admin, owner) in matrix {
        assert_eq!(role_rule(Role::Staff, p), staff, "staff {p:?}");
        assert_eq!(role_rule(Role::Admin, p), admin, "admin {p:?}");
        assert_eq!(role_rule(Role::Owner, p), owner, "owner {p:?}");
    }
    assert!(!permissions_for(Role::Staff).contains(&P::CustomerCrmExport));
}

#[test]
fn staff_abac_and_can_approve() {
    let t = TenantId::random();
    let plain = member(t, Role::Staff, false, NO_MFA);
    let approver = member(t, Role::Staff, true, NO_MFA);
    let mine = |m: &MemberActor| target(t, &[m.member_id]);
    let ask = |m: MemberActor, p, tg: &Target| authorize(&Actor::Member(m), p, tg);

    assert!(ask(plain, P::BookingRead, &mine(&plain)).is_ok());
    assert!(ask(plain, P::BookingRead, &mine(&approver)).is_err());
    assert!(ask(plain, P::BookingApprove, &mine(&plain)).is_err());
    assert!(ask(approver, P::BookingApprove, &mine(&approver)).is_ok());
    assert!(ask(approver, P::BookingApprove, &mine(&plain)).is_err());
    assert!(ask(plain, P::CustomerCrmExport, &mine(&plain)).is_err());

    let mut moved = mine(&approver);
    moved.proposed_professionals = vec![Some(plain.member_id)];
    assert!(ask(approver, P::RescheduleApprove, &moved).is_err());
    moved.proposed_professionals = vec![Some(approver.member_id)];
    assert!(ask(approver, P::RescheduleApprove, &moved).is_ok());

    let own = Target {
        blackout_member: Some(plain.member_id),
        ..target(t, &[])
    };
    assert!(ask(plain, P::ScheduleWrite, &own).is_ok());
    assert!(ask(approver, P::ScheduleWrite, &own).is_err());
}

#[test]
fn tenant_isolation_mfa_and_step_up() {
    let t = TenantId::random();
    let owner = |auth| Actor::Member(member(t, Role::Owner, false, auth));
    let here = target(t, &[]);
    let there = target(TenantId::random(), &[]);

    assert_eq!(
        authorize(&owner(FRESH), P::BookingRead, &there),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        authorize(&owner(NO_MFA), P::BookingRead, &here),
        Err(AccessError::MfaRequired)
    );
    assert_eq!(
        authorize(&owner(STALE), P::IntegrationsWrite, &here),
        Err(AccessError::StepUpRequired)
    );
    assert!(authorize(&owner(FRESH), P::IntegrationsWrite, &here).is_ok());
    assert!(
        authorize(&owner(FRESH), P::BookingSensitiveRead, &here)
            .unwrap()
            .audit
    );

    let admin = Actor::Member(member(t, Role::Admin, false, FRESH));
    let over_owner = Target {
        member_role: Some(Role::Owner),
        ..target(t, &[])
    };
    let over_staff = Target {
        member_role: Some(Role::Staff),
        ..target(t, &[])
    };
    assert!(authorize(&admin, P::MembersWrite, &over_owner).is_err());
    assert!(authorize(&admin, P::MembersWrite, &over_staff).is_ok());
}

#[test]
fn guest_and_customer_only_reach_their_own() {
    let t = TenantId::random();
    let booking_id = BookingId::random();
    let guest = Actor::Guest {
        tenant_id: t,
        booking_id,
    };
    let own = Target {
        booking_id: Some(booking_id),
        ..target(t, &[])
    };
    let other = Target {
        booking_id: Some(BookingId::random()),
        ..target(t, &[])
    };
    assert!(authorize(&guest, P::BookingSelfCancel, &own).is_ok());
    assert!(authorize(&guest, P::BookingSelfCancel, &other).is_err());

    let customer_id = CustomerId::random();
    let customer = Actor::Customer { customer_id };
    let own = Target {
        customer_id: Some(customer_id),
        ..target(t, &[])
    };
    assert!(authorize(&customer, P::BookingSensitiveRead, &own).is_ok());
    assert!(authorize(&customer, P::BookingSensitiveRead, &target(t, &[])).is_err());
}

#[test]
fn platform_admin_has_no_standing_access() {
    let t = TenantId::random();
    let here = target(t, &[]);
    let admin = |grant| Actor::PlatformAdmin { auth: FRESH, grant };
    for p in [
        P::BookingRead,
        P::BookingSensitiveRead,
        P::AuditRead,
        P::IntegrationsWrite,
    ] {
        assert_eq!(
            authorize(&admin(None), p, &here),
            Err(AccessError::Forbidden)
        );
    }
    let grant = |has_legal_order| BreakGlassGrant {
        tenant_id: t,
        scopes: vec![
            P::BookingRead,
            P::BookingSensitiveRead,
            P::IntegrationsWrite,
        ],
        has_legal_order,
    };
    let plain = admin(Some(grant(false)));
    assert!(authorize(&plain, P::BookingRead, &here).unwrap().audit);
    assert!(authorize(&plain, P::BookingSensitiveRead, &here).is_err());
    assert!(authorize(&plain, P::AuditRead, &here).is_err());
    assert!(authorize(&plain, P::BookingRead, &target(TenantId::random(), &[])).is_err());
    let legal = admin(Some(grant(true)));
    assert!(authorize(&legal, P::BookingSensitiveRead, &here).is_ok());
    assert!(authorize(&legal, P::IntegrationsWrite, &here).is_err());
}

#[test]
fn only_an_authorized_member_resolves_a_reschedule() {
    let t = TenantId::random();
    let booking_id = BookingId::random();
    let customer_id = CustomerId::random();
    let approver = member(t, Role::Staff, true, NO_MFA);
    let tg = Target {
        booking_id: Some(booking_id),
        customer_id: Some(customer_id),
        ..target(t, &[approver.member_id])
    };
    let guest = Actor::Guest {
        tenant_id: t,
        booking_id,
    };
    for client in [guest, Actor::Customer { customer_id }] {
        assert_eq!(
            Status::Pending.approve(&client, &tg),
            Err(DomainError::Access(AccessError::Forbidden))
        );
        assert_eq!(
            Status::Pending.withdraw(&client, &tg),
            Ok(Status::Withdrawn)
        );
        assert!(authorize_staff_direct(&client, &tg).is_err());
    }
    let staff = Actor::Member(approver);
    assert_eq!(Status::Pending.approve(&staff, &tg), Ok(Status::Approved));
    assert_eq!(Status::Pending.reject(&staff, &tg), Ok(Status::Rejected));
    assert!(authorize_staff_direct(&staff, &tg).is_err());
    for &s in Status::ALL.iter().filter(|&&s| s != Status::Pending) {
        assert!(s.approve(&staff, &tg).is_err());
        assert!(s.expire().is_err());
    }
}

#[test]
fn break_glass_scopes_are_read_only_and_sensitive_needs_a_legal_order() {
    use domain::rbac::validate_break_glass_scopes as scopes;
    assert!(scopes(&[P::BookingRead, P::AuditRead], false).is_ok());
    assert!(scopes(&[P::BookingSensitiveRead], false).is_err());
    assert!(scopes(&[P::BookingSensitiveRead], true).is_ok());
    assert!(scopes(&[], true).is_err());
    for never in [P::IntegrationsWrite, P::CustomerCrmExport, P::MembersWrite] {
        assert!(scopes(&[P::BookingRead, never], true).is_err(), "{never:?}");
    }
}
