db_enum!(PaymentMode { Deposit => "deposit", Full => "full" });

db_enum!(
    /// Únicos motivos de reembolso: el cliente nunca tuvo su hora por causa ajena a él.
    RefundReason {
        TenantCancelled => "tenant_cancelled",
        LatePaymentSlotTaken => "late_payment_slot_taken",
    }
);

db_enum!(TenantCategory {
    HairSalon => "hair_salon",
    BeautySalon => "beauty_salon",
    TattooStudio => "tattoo_studio",
});

db_enum!(Audience {
    Customer => "customer",
    Staff => "staff",
    PlatformAdmin => "platform_admin",
});

db_enum!(ConsentType {
    PaymentNonRefundable => "payment_non_refundable",
    Age18Plus => "age_18_plus",
    TattooTerms => "tattoo_terms",
});

db_enum!(PrivacyPurpose {
    BookingContract => "booking_contract",
    OperationalReminders => "operational_reminders",
    SensitiveDataProcessing => "sensitive_data_processing",
    MarketingCommunications => "marketing_communications",
});

db_enum!(ArsopRequestType {
    Access => "access",
    Rectification => "rectification",
    Suppression => "suppression",
    Opposition => "opposition",
    Portability => "portability",
    Restriction => "restriction",
});

db_enum!(
    /// Métodos de autenticación declarados en el claim `amr`.
    AuthMethod { Pwd => "pwd", Totp => "totp", Passkey => "passkey", Recovery => "recovery" }
);

impl AuthMethod {
    /// Cuenta como segundo factor (una passkey exige verificación de usuario).
    #[must_use]
    pub const fn is_strong(self) -> bool {
        match self {
            Self::Totp | Self::Passkey | Self::Recovery => true,
            Self::Pwd => false,
        }
    }
}

db_enum!(KeyScope {
    TenantIntegration => "tenant_integration",
    PlatformAccount => "platform_account",
    TenantSubject => "tenant_subject",
    GuestBooking => "guest_booking",
});

db_enum!(ActorType {
    Account => "account",
    Guest => "guest",
    System => "system",
    Webhook => "webhook",
    PlatformAdmin => "platform_admin",
});

db_enum!(AllocationMode { Exclusive => "exclusive", Pooled => "pooled" });

db_enum!(ResourceType {
    Space => "space",
    Chair => "chair",
    Box => "box",
    Station => "station",
    Professional => "professional",
});

db_enum!(DurationMode { Fixed => "fixed", Range => "range" });
