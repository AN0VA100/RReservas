use uuid::Uuid;

macro_rules! id {
    ($($name:ident),+ $(,)?) => {$(
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(Uuid);

        impl $name {
            #[must_use]
            pub const fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }

            /// Genera un identificador aleatorio (UUID v4).
            #[must_use]
            pub fn random() -> Self {
                Self(Uuid::new_v4())
            }

            #[must_use]
            pub const fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(f)
            }
        }
    )+};
}

id!(
    AccountId,
    TenantId,
    MemberId,
    BookingId,
    ResourceId,
    CustomerId,
    SessionId,
    EncryptionKeyId,
    BreakGlassGrantId,
    ServiceId,
    AddonId,
    RequirementId,
    RuleId,
    BlackoutId,
    RescheduleRequestId,
    PaymentId,
    RefundId,
);
