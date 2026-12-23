#![allow(clippy::unwrap_used, clippy::expect_used)]

use domain::{
    Clp, DomainError,
    booking::{BookingEvent, BookingStatus},
    money::DepositRule,
    payment::{ClientFault, PaymentEvent, PaymentStatus},
    types::{ConsentType, RefundReason},
};

fn clp(v: i64) -> Clp {
    Clp::new(v).unwrap()
}

#[test]
fn money_is_checked() {
    assert_eq!(Clp::new(-1), Err(DomainError::NegativeAmount));
    assert_eq!(
        clp(i64::MAX).checked_add(clp(1)),
        Err(DomainError::MoneyOverflow)
    );
    assert_eq!(
        clp(i64::MAX).checked_mul(2),
        Err(DomainError::MoneyOverflow)
    );
    assert_eq!(clp(1).checked_sub(clp(2)), Err(DomainError::NegativeAmount));
    assert_eq!(Clp::checked_sum([clp(10_000), clp(5_000)]), Ok(clp(15_000)));
    assert_eq!(clp(i64::MAX).percentage(100), Ok(clp(i64::MAX)));
}

#[test]
fn deposits_round_up_and_never_exceed_total() {
    assert_eq!(
        DepositRule::Percentage(30).deposit_for(clp(9_999)),
        Ok(clp(3_000))
    );
    assert_eq!(
        DepositRule::Percentage(0).deposit_for(clp(1)),
        Err(DomainError::InvalidPercentage)
    );
    assert_eq!(
        DepositRule::Fixed(clp(2)).deposit_for(clp(1)),
        Err(DomainError::DepositExceedsTotal)
    );
}

#[test]
fn deposits_are_never_zero_or_token() {
    let price = clp(19_999);
    // 20 % redondeado hacia arriba.
    assert_eq!(DepositRule::Fixed(clp(4_000)).check(price), Ok(()));
    assert_eq!(DepositRule::Percentage(20).check(price), Ok(()));
    for rule in [
        DepositRule::Fixed(Clp::ZERO),
        DepositRule::Fixed(clp(3_999)),
        DepositRule::Percentage(19),
    ] {
        assert_eq!(rule.check(price), Err(DomainError::DepositTooLow));
    }
    assert_eq!(
        DepositRule::Percentage(100).check(Clp::ZERO),
        Err(DomainError::DepositTooLow)
    );
    // Los extras suben el total: el abono fijo sube con él.
    assert_eq!(
        DepositRule::Fixed(clp(4_000)).deposit_for(clp(50_000)),
        Ok(clp(10_000))
    );
}

#[test]
fn booking_transition_table_is_exactly_this() {
    use BookingEvent as E;
    use BookingStatus as S;
    let allowed = [
        (S::PendingApproval, E::Approve, S::PendingPayment),
        (S::PendingApproval, E::Reject, S::Rejected),
        (S::PendingApproval, E::ClientCancel, S::CancelledByClient),
        (S::PendingApproval, E::HoldExpired, S::Expired),
        (S::PendingPayment, E::PaymentConfirmed, S::Confirmed),
        (S::PendingPayment, E::HoldExpired, S::Expired),
        (S::PendingPayment, E::ClientCancel, S::CancelledByClient),
        (S::Confirmed, E::CheckIn, S::CheckedIn),
        (S::Confirmed, E::NoShow, S::NoShow),
        (S::Confirmed, E::ClientCancel, S::CancelledByClient),
        (S::Confirmed, E::TenantCancel, S::CancelledByTenant),
        (S::Confirmed, E::RescheduleApproved, S::Confirmed),
        (S::CheckedIn, E::Complete, S::Completed),
        (S::Expired, E::LatePaymentSlotFree, S::Confirmed),
        (
            S::Expired,
            E::LatePaymentSlotTaken,
            S::ExpiredRefundRequired,
        ),
        (S::CancelledByTenant, E::RescheduleApproved, S::Confirmed),
    ];
    for &from in S::ALL {
        for &event in E::ALL {
            let expected = allowed.iter().find(|(f, e, _)| *f == from && *e == event);
            assert_eq!(
                from.apply(event).ok(),
                expected.map(|t| t.2),
                "{from:?} + {event:?}"
            );
        }
    }
}

#[test]
fn client_fault_forfeits_everything_and_is_final() {
    for fault in [ClientFault::CancelledByClient, ClientFault::NoShow] {
        let status = PaymentStatus::Paid
            .apply(PaymentEvent::ClientFault(fault))
            .unwrap();
        assert_eq!(status, PaymentStatus::Forfeited);
        for &reason in RefundReason::ALL {
            for full in [true, false] {
                assert_eq!(
                    status.apply(PaymentEvent::Refunded { reason, full }),
                    Err(DomainError::ForfeitedPaymentIsFinal)
                );
            }
        }
    }
}

#[test]
fn refunds_only_from_collected_money() {
    let refund = PaymentEvent::Refunded {
        reason: RefundReason::TenantCancelled,
        full: true,
    };
    assert_eq!(
        PaymentStatus::Paid.apply(refund),
        Ok(PaymentStatus::Refunded)
    );
    for status in [
        PaymentStatus::Initiated,
        PaymentStatus::Failed,
        PaymentStatus::Refunded,
    ] {
        assert!(status.apply(refund).is_err());
    }
    assert_eq!(RefundReason::ALL.len(), 2);
}

#[test]
fn enum_text_round_trips() {
    for &c in ConsentType::ALL {
        assert_eq!(c.as_str().parse(), Ok(c));
    }
    assert!("manual_adjustment".parse::<RefundReason>().is_err());
}
