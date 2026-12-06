use ferqora_foundation::{all_active_currencies, CurrencyCode, DomainError, Money};
use ferqora_payment::{
    validate_payment_intent_for_provider, PaymentProvider, ProviderAvailabilityStatus,
    ProviderPrecisionRule, STRIPE_V1_CAPABILITIES,
};

#[test]
fn stripe_capabilities_are_strictly_independent_of_iso4217_registry() {
    let caps = PaymentProvider::StripeV1.capabilities();
    assert_eq!(caps, &STRIPE_V1_CAPABILITIES);
    assert!(!caps.supports_all_active_iso_currencies);
    assert_eq!(caps.availability, ProviderAvailabilityStatus::TestOnly);
    assert!(caps.supports_capture);
    assert!(caps.supports_partial_capture);
    assert!(caps.supports_refund);
    assert!(caps.supports_partial_refund);

    // Must NOT auto-enable every active ISO 4217 currency for Stripe
    assert!(caps.currency_capabilities.len() < all_active_currencies().len());

    // Valid active ISO 4217 currencies intentionally NOT enabled in Stripe capability profile
    for unsupported in [
        CurrencyCode::IQD,
        CurrencyCode::LYD,
        CurrencyCode::ZWG,
        CurrencyCode::ISK,
        CurrencyCode::UGX,
        CurrencyCode::MGA,
        CurrencyCode::MRU,
    ] {
        assert!(!caps.supports_currency(unsupported));
        let err = validate_payment_intent_for_provider(
            PaymentProvider::StripeV1,
            Money::new(10_000, unsupported).unwrap(),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                DomainError::Validation {
                    code: "PROVIDER_UNSUPPORTED_CURRENCY",
                    ..
                }
            ),
            "expected PROVIDER_UNSUPPORTED_CURRENCY for {unsupported}, got {err:?}"
        );
    }
}

#[test]
fn stripe_enforces_precision_restrictions_and_min_max_bounds() {
    // 2-decimal USD: min 50 cents, max 99,999,999 cents
    assert!(validate_payment_intent_for_provider(
        PaymentProvider::StripeV1,
        Money::new(50, CurrencyCode::USD).unwrap(),
        Some("US"),
    )
    .is_ok());
    assert!(matches!(
        validate_payment_intent_for_provider(
            PaymentProvider::StripeV1,
            Money::new(49, CurrencyCode::USD).unwrap(),
            None,
        ),
        Err(DomainError::Validation {
            code: "PROVIDER_AMOUNT_BELOW_MINIMUM",
            ..
        })
    ));
    assert!(matches!(
        validate_payment_intent_for_provider(
            PaymentProvider::StripeV1,
            Money::new(100_000_000, CurrencyCode::USD).unwrap(),
            None,
        ),
        Err(DomainError::Validation {
            code: "PROVIDER_AMOUNT_ABOVE_MAXIMUM",
            ..
        })
    ));

    // Zero-decimal JPY & VND
    let jpy_cap = validate_payment_intent_for_provider(
        PaymentProvider::StripeV1,
        Money::new(50, CurrencyCode::JPY).unwrap(),
        Some("JP"),
    )
    .unwrap();
    assert_eq!(
        jpy_cap.precision_rule,
        ProviderPrecisionRule::ZeroDecimalDirect
    );
    assert!(matches!(
        validate_payment_intent_for_provider(
            PaymentProvider::StripeV1,
            Money::new(11_999, CurrencyCode::VND).unwrap(),
            None,
        ),
        Err(DomainError::Validation {
            code: "PROVIDER_AMOUNT_BELOW_MINIMUM",
            ..
        })
    ));
    assert!(validate_payment_intent_for_provider(
        PaymentProvider::StripeV1,
        Money::new(12_000, CurrencyCode::VND).unwrap(),
        None,
    )
    .is_ok());

    // 3-decimal currencies on Stripe require exact multiples of 10 minor units
    for ccy in [
        CurrencyCode::KWD,
        CurrencyCode::BHD,
        CurrencyCode::OMR,
        CurrencyCode::JOD,
        CurrencyCode::TND,
    ] {
        let cap = validate_payment_intent_for_provider(
            PaymentProvider::StripeV1,
            Money::new(1_500, ccy).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(
            cap.precision_rule,
            ProviderPrecisionRule::ThreeDecimalMultipleOfTen
        );

        let err = validate_payment_intent_for_provider(
            PaymentProvider::StripeV1,
            Money::new(1_505, ccy).unwrap(),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                DomainError::Validation {
                    code: "PROVIDER_PRECISION_RESTRICTION",
                    ..
                }
            ),
            "expected PROVIDER_PRECISION_RESTRICTION for 1505 {ccy}, got {err:?}"
        );
    }

    // Country capability check
    assert!(matches!(
        validate_payment_intent_for_provider(
            PaymentProvider::StripeV1,
            Money::new(500, CurrencyCode::USD).unwrap(),
            Some("KP"),
        ),
        Err(DomainError::Validation {
            code: "PROVIDER_UNSUPPORTED_COUNTRY",
            ..
        })
    ));
}

#[test]
fn manual_and_vnpay_capability_boundaries_are_explicit() {
    // Manual provider supports all 155 active ISO 4217 commerce currencies offline
    let manual = PaymentProvider::ManualV1.capabilities();
    assert!(manual.supports_all_active_iso_currencies);
    for meta in all_active_currencies() {
        let ccy: CurrencyCode = meta.code.parse().unwrap();
        assert!(manual.supports_currency(ccy));
        assert!(validate_payment_intent_for_provider(
            PaymentProvider::ManualV1,
            Money::new(1, ccy).unwrap(),
            None,
        )
        .is_ok());
    }

    // VNPay restricted strictly to VND / VN
    let vnpay = PaymentProvider::VnpayV1.capabilities();
    assert_eq!(vnpay.availability, ProviderAvailabilityStatus::Restricted);
    assert!(vnpay.supports_currency(CurrencyCode::VND));
    assert!(!vnpay.supports_currency(CurrencyCode::USD));
    assert!(validate_payment_intent_for_provider(
        PaymentProvider::VnpayV1,
        Money::new(50_000, CurrencyCode::VND).unwrap(),
        Some("VN"),
    )
    .is_ok());
    assert!(matches!(
        validate_payment_intent_for_provider(
            PaymentProvider::VnpayV1,
            Money::new(5_000, CurrencyCode::USD).unwrap(),
            Some("VN"),
        ),
        Err(DomainError::Validation {
            code: "PROVIDER_UNSUPPORTED_CURRENCY",
            ..
        })
    ));
}
