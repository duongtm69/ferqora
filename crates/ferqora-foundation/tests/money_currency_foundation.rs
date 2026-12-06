use std::{collections::HashSet, str::FromStr};

use ferqora_foundation::{
    all_active_currencies, all_iso4217_currencies, is_iso4217_list_one, lookup_iso4217_currency,
    CurrencyCategory, CurrencyCode, CurrencyStatus, DomainError, Money, RoundingMode, SignedMoney,
    ACTIVE_COMMERCE_CURRENCY_COUNT, CURRENCY_DATASET_LIST_ONE_PUBLISHED, CURRENCY_DATASET_SOURCE,
    CURRENCY_DATASET_VERSION, ISO4217_REGISTRY_TOTAL_COUNT,
};

#[test]
fn registry_metadata_is_complete_unique_and_authoritative() {
    let active = all_active_currencies();
    let all = all_iso4217_currencies();

    assert_eq!(active.len(), ACTIVE_COMMERCE_CURRENCY_COUNT);
    assert_eq!(active.len(), 155);
    assert_eq!(all.len(), ISO4217_REGISTRY_TOTAL_COUNT);
    assert_eq!(all.len(), 190);
    assert!(!CURRENCY_DATASET_VERSION.is_empty());
    assert!(!CURRENCY_DATASET_SOURCE.is_empty());
    assert_eq!(CURRENCY_DATASET_LIST_ONE_PUBLISHED, "2026-09-17");

    let mut seen_codes = HashSet::new();
    let mut zero_dp = 0usize;
    let mut two_dp = 0usize;
    let mut three_dp = 0usize;

    for meta in active {
        assert_eq!(meta.code.len(), 3, "code must be 3 chars: {}", meta.code);
        assert!(
            meta.code.bytes().all(|b| b.is_ascii_uppercase()),
            "code must be uppercase ASCII: {}",
            meta.code
        );
        assert!(
            seen_codes.insert(meta.code),
            "duplicate code: {}",
            meta.code
        );
        assert_eq!(meta.status, CurrencyStatus::Active);
        assert_eq!(meta.category, CurrencyCategory::Commerce);
        assert!(!meta.name.is_empty(), "empty name for {}", meta.code);
        assert!(!meta.symbol.is_empty(), "empty symbol for {}", meta.code);

        let num = meta
            .numeric_code
            .expect("active commerce currency must have numeric_code");
        assert_eq!(
            num.len(),
            3,
            "numeric_code must be 3 digits for {}",
            meta.code
        );
        assert!(
            num.bytes().all(|b| b.is_ascii_digit()),
            "numeric_code must be digits for {}",
            meta.code
        );

        let mu = meta
            .minor_units
            .expect("active commerce currency must have minor_units");
        match mu {
            0 => zero_dp += 1,
            2 => two_dp += 1,
            3 => three_dp += 1,
            other => panic!("unexpected commerce minor_units {other} for {}", meta.code),
        }

        // Every active entry must round-trip through CurrencyCode::from_str and JSON serde
        let parsed = CurrencyCode::from_str(meta.code).expect("active currency must parse");
        assert_eq!(parsed.as_str(), meta.code);
        assert_eq!(parsed.minor_units(), mu);
        assert_eq!(parsed.numeric_code(), num);
        assert_eq!(parsed.name(), meta.name);
        assert_eq!(parsed.symbol(), meta.symbol);

        let json = serde_json::to_string(&parsed).unwrap();
        assert_eq!(json, format!("\"{}\"", meta.code));
        let de: CurrencyCode = serde_json::from_str(&json).unwrap();
        assert_eq!(de, parsed);
    }

    assert_eq!(zero_dp, 16);
    assert_eq!(two_dp, 132);
    assert_eq!(three_dp, 7);

    // Explicit ISO 4217 non-decimal sub-unit documentation flags
    assert!(CurrencyCode::MGA.metadata().non_decimal_subunit);
    assert!(CurrencyCode::MRU.metadata().non_decimal_subunit);
    assert!(!CurrencyCode::USD.metadata().non_decimal_subunit);

    // Verify sorted order invariant (required for binary_search)
    for pair in all.windows(2) {
        assert!(
            pair[0].code < pair[1].code,
            "ISO4217_CURRENCIES not strictly sorted"
        );
    }
    for pair in active.windows(2) {
        assert!(
            pair[0].code < pair[1].code,
            "ACTIVE_COMMERCE_CURRENCIES not strictly sorted"
        );
    }
}

#[test]
fn distinguishes_iso_validity_non_commerce_withdrawn_and_unsupported_codes() {
    // Non-commerce ISO 4217 List One entries: valid in ISO 4217, NOT active for commerce
    for (code, expected_cat, expected_minor) in [
        ("XAU", CurrencyCategory::PreciousMetal, None),
        ("XAG", CurrencyCategory::PreciousMetal, None),
        ("XDR", CurrencyCategory::SupranationalUnit, None),
        ("XTS", CurrencyCategory::Testing, None),
        ("XXX", CurrencyCategory::NoCurrency, None),
        ("CLF", CurrencyCategory::Fund, Some(4)),
        ("UYW", CurrencyCategory::Fund, Some(4)),
        ("BOV", CurrencyCategory::Fund, Some(2)),
        ("USN", CurrencyCategory::Fund, Some(2)),
    ] {
        assert!(
            is_iso4217_list_one(code),
            "{code} should be in ISO List One"
        );
        let meta = lookup_iso4217_currency(code).expect("must exist in ISO registry");
        assert_eq!(meta.status, CurrencyStatus::NonCommerce);
        assert_eq!(meta.category, expected_cat);
        assert_eq!(meta.minor_units, expected_minor);
        assert!(!CurrencyCode::is_supported_commerce(code));

        let err = CurrencyCode::from_str(code).unwrap_err();
        assert!(
            matches!(
                err,
                DomainError::Validation {
                    code: "NON_COMMERCE_CURRENCY",
                    ..
                }
            ),
            "expected NON_COMMERCE_CURRENCY for {code}, got {err:?}"
        );
    }

    // Withdrawn ISO 4217 List Three codes
    for code in ["ANG", "BGN", "HRK", "SLL", "ZWL", "VEF", "CUC"] {
        assert!(!is_iso4217_list_one(code));
        let meta = lookup_iso4217_currency(code).expect("tracked withdrawn code");
        assert_eq!(meta.status, CurrencyStatus::Withdrawn);
        assert!(meta.withdrawn_date.is_some());
        let err = CurrencyCode::from_str(code).unwrap_err();
        assert!(
            matches!(
                err,
                DomainError::Validation {
                    code: "WITHDRAWN_CURRENCY",
                    ..
                }
            ),
            "expected WITHDRAWN_CURRENCY for {code}, got {err:?}"
        );
    }

    // Active replacements are supported
    assert_eq!(CurrencyCode::from_str("XCG").unwrap(), CurrencyCode::XCG);
    assert_eq!(CurrencyCode::from_str("ZWG").unwrap(), CurrencyCode::ZWG);
    assert_eq!(CurrencyCode::from_str("SLE").unwrap().minor_units(), 2);

    // Unknown uppercase codes
    for unknown in ["ZZZ", "ABC", "FOO", "BTC", "ETH"] {
        assert!(!is_iso4217_list_one(unknown));
        assert!(lookup_iso4217_currency(unknown).is_none());
        assert!(matches!(
            CurrencyCode::from_str(unknown),
            Err(DomainError::Validation {
                code: "UNSUPPORTED_CURRENCY",
                ..
            })
        ));
    }
}

#[test]
fn canonical_case_and_malformed_input_policy_is_enforced_strictly() {
    // Lowercase and mixed-case rejected with NON_CANONICAL_CURRENCY_CODE
    for non_canonical in [
        "usd", "Usd", "uSd", "usD", "eur", "Vnd", "jPy", "kwd", "xcg",
    ] {
        let err = CurrencyCode::from_str(non_canonical).unwrap_err();
        assert!(
            matches!(
                err,
                DomainError::Validation {
                    code: "NON_CANONICAL_CURRENCY_CODE",
                    ..
                }
            ),
            "expected NON_CANONICAL_CURRENCY_CODE for '{non_canonical}', got {err:?}"
        );
        assert!(serde_json::from_str::<CurrencyCode>(&format!("\"{non_canonical}\"")).is_err());
    }

    // Malformed strings rejected with INVALID_CURRENCY_CODE
    for malformed in [
        "", "U", "US", "USDD", " USD", "USD ", "US1", "123", "U$D", "€UR",
    ] {
        let err = CurrencyCode::from_str(malformed).unwrap_err();
        assert!(
            matches!(
                err,
                DomainError::Validation {
                    code: "INVALID_CURRENCY_CODE",
                    ..
                }
            ),
            "expected INVALID_CURRENCY_CODE for '{malformed}', got {err:?}"
        );
        assert!(serde_json::from_str::<CurrencyCode>(&format!("\"{malformed}\"")).is_err());
    }
}

#[test]
fn legacy_seven_currencies_and_zero_two_three_decimal_precision() {
    // Existing 7 currencies remain 100% compatible
    assert_eq!(CurrencyCode::USD.minor_units(), 2);
    assert_eq!(CurrencyCode::EUR.minor_units(), 2);
    assert_eq!(CurrencyCode::GBP.minor_units(), 2);
    assert_eq!(CurrencyCode::SGD.minor_units(), 2);
    assert_eq!(CurrencyCode::VND.minor_units(), 0);
    assert_eq!(CurrencyCode::JPY.minor_units(), 0);
    assert_eq!(CurrencyCode::KWD.minor_units(), 3);

    // Additional global 0-, 2-, and 3-decimal currencies
    for c in [
        CurrencyCode::CLP,
        CurrencyCode::ISK,
        CurrencyCode::KRW,
        CurrencyCode::PYG,
        CurrencyCode::UGX,
        CurrencyCode::XAF,
        CurrencyCode::XOF,
        CurrencyCode::XPF,
    ] {
        assert_eq!(c.minor_units(), 0);
        assert_eq!(c.minor_unit_factor(), 1);
    }
    for c in [
        CurrencyCode::CAD,
        CurrencyCode::AUD,
        CurrencyCode::CHF,
        CurrencyCode::NZD,
        CurrencyCode::XCG,
        CurrencyCode::ZWG,
    ] {
        assert_eq!(c.minor_units(), 2);
        assert_eq!(c.minor_unit_factor(), 100);
    }
    for c in [
        CurrencyCode::BHD,
        CurrencyCode::IQD,
        CurrencyCode::JOD,
        CurrencyCode::KWD,
        CurrencyCode::LYD,
        CurrencyCode::OMR,
        CurrencyCode::TND,
    ] {
        assert_eq!(c.minor_units(), 3);
        assert_eq!(c.minor_unit_factor(), 1_000);
    }
}

#[test]
fn exact_decimal_parsing_enforces_currency_precision_and_rejects_truncation() {
    // Valid exact parses
    assert_eq!(
        Money::parse_decimal_str("19.99", CurrencyCode::USD)
            .unwrap()
            .amount_minor(),
        1_999
    );
    assert_eq!(
        Money::parse_decimal_str("19.5", CurrencyCode::USD)
            .unwrap()
            .amount_minor(),
        1_950
    );
    assert_eq!(
        Money::parse_decimal_str("19", CurrencyCode::USD)
            .unwrap()
            .amount_minor(),
        1_900
    );
    assert_eq!(
        Money::parse_decimal_str("250000", CurrencyCode::VND)
            .unwrap()
            .amount_minor(),
        250_000
    );
    assert_eq!(
        Money::parse_decimal_str("1.250", CurrencyCode::KWD)
            .unwrap()
            .amount_minor(),
        1_250
    );
    assert_eq!(
        Money::parse_decimal_str("1.5", CurrencyCode::BHD)
            .unwrap()
            .amount_minor(),
        1_500
    );

    // Unsupported precision MUST be rejected (never silently truncated!)
    for (raw, ccy) in [
        ("10.5", CurrencyCode::JPY),
        ("250000.0", CurrencyCode::VND),
        ("100.00", CurrencyCode::CLP),
        ("10.123", CurrencyCode::USD),
        ("0.001", CurrencyCode::EUR),
        ("1.2345", CurrencyCode::KWD),
        ("0.0001", CurrencyCode::BHD),
    ] {
        let err = Money::parse_decimal_str(raw, ccy).unwrap_err();
        assert!(
            matches!(
                err,
                DomainError::Validation {
                    code: "INVALID_MONETARY_PRECISION",
                    ..
                }
            ),
            "expected INVALID_MONETARY_PRECISION for '{raw}' ({ccy}), got {err:?}"
        );
    }

    // Negative rejected on non-negative Money, permitted on SignedMoney
    assert!(matches!(
        Money::parse_decimal_str("-1.00", CurrencyCode::USD),
        Err(DomainError::Validation {
            code: "NEGATIVE_MONETARY_AMOUNT",
            ..
        })
    ));
    let neg = SignedMoney::parse_decimal_str("-35.50", CurrencyCode::USD).unwrap();
    assert_eq!(neg.amount_minor(), -3_550);
    assert_eq!(neg.format_decimal(), "-35.50");
    assert!(neg.to_non_negative_money().is_err());

    // Malformed strings rejected
    for bad in [
        "", " 10.00", "10.00 ", "+10.00", "1e2", "10.", ".50", "1.2.3", "1,000.00",
    ] {
        assert!(
            Money::parse_decimal_str(bad, CurrencyCode::USD).is_err(),
            "expected error for malformed decimal '{bad}'"
        );
    }

    // Extreme i64 boundaries on SignedMoney
    let min_usd =
        SignedMoney::parse_decimal_str("-92233720368547758.08", CurrencyCode::USD).unwrap();
    assert_eq!(min_usd.amount_minor(), i64::MIN);
    assert_eq!(min_usd.format_decimal(), "-92233720368547758.08");
    assert_eq!(
        SignedMoney::parse_decimal_str("-92233720368547758.09", CurrencyCode::USD),
        Err(DomainError::ArithmeticOverflow)
    );
    let max_usd = Money::parse_decimal_str("92233720368547758.07", CurrencyCode::USD).unwrap();
    assert_eq!(max_usd.amount_minor(), i64::MAX);
    assert_eq!(
        Money::parse_decimal_str("92233720368547758.08", CurrencyCode::USD),
        Err(DomainError::ArithmeticOverflow)
    );
}

#[test]
fn rounding_modes_and_exact_half_tie_boundaries() {
    // 50% (5000 bps) produces exact .5 ties on every odd minor unit
    let one = Money::new(1, CurrencyCode::USD).unwrap();
    assert_eq!(
        one.apply_bps(5_000, RoundingMode::Down)
            .unwrap()
            .amount_minor(),
        0
    );
    assert_eq!(
        one.apply_bps(5_000, RoundingMode::Up)
            .unwrap()
            .amount_minor(),
        1
    );
    assert_eq!(
        one.apply_bps(5_000, RoundingMode::HalfUp)
            .unwrap()
            .amount_minor(),
        1
    );
    assert_eq!(
        one.apply_bps(5_000, RoundingMode::HalfEven)
            .unwrap()
            .amount_minor(),
        0
    );

    let three = Money::new(3, CurrencyCode::USD).unwrap();
    assert_eq!(
        three
            .apply_bps(5_000, RoundingMode::Down)
            .unwrap()
            .amount_minor(),
        1
    );
    assert_eq!(
        three
            .apply_bps(5_000, RoundingMode::Up)
            .unwrap()
            .amount_minor(),
        2
    );
    assert_eq!(
        three
            .apply_bps(5_000, RoundingMode::HalfUp)
            .unwrap()
            .amount_minor(),
        2
    );
    assert_eq!(
        three
            .apply_bps(5_000, RoundingMode::HalfEven)
            .unwrap()
            .amount_minor(),
        2
    );

    let five = Money::new(5, CurrencyCode::USD).unwrap();
    assert_eq!(
        five.apply_bps(5_000, RoundingMode::HalfUp)
            .unwrap()
            .amount_minor(),
        3
    );
    assert_eq!(
        five.apply_bps(5_000, RoundingMode::HalfEven)
            .unwrap()
            .amount_minor(),
        2
    );

    // Non-tie boundary: 1 * 4999 / 10000 = 0.4999; 1 * 5001 / 10000 = 0.5001
    assert_eq!(
        one.apply_bps(4_999, RoundingMode::HalfUp)
            .unwrap()
            .amount_minor(),
        0
    );
    assert_eq!(
        one.apply_bps(4_999, RoundingMode::HalfEven)
            .unwrap()
            .amount_minor(),
        0
    );
    assert_eq!(
        one.apply_bps(4_999, RoundingMode::Up)
            .unwrap()
            .amount_minor(),
        1
    );
    assert_eq!(
        one.apply_bps(5_001, RoundingMode::HalfUp)
            .unwrap()
            .amount_minor(),
        1
    );
    assert_eq!(
        one.apply_bps(5_001, RoundingMode::HalfEven)
            .unwrap()
            .amount_minor(),
        1
    );
    assert_eq!(
        one.apply_bps(5_001, RoundingMode::Down)
            .unwrap()
            .amount_minor(),
        0
    );

    // Negative SignedMoney ties (away from zero vs toward zero vs half-even)
    let neg_one = SignedMoney::new(-1, CurrencyCode::EUR);
    assert_eq!(
        neg_one
            .apply_bps(5_000, RoundingMode::Down)
            .unwrap()
            .amount_minor(),
        0
    );
    assert_eq!(
        neg_one
            .apply_bps(5_000, RoundingMode::Up)
            .unwrap()
            .amount_minor(),
        -1
    );
    assert_eq!(
        neg_one
            .apply_bps(5_000, RoundingMode::HalfUp)
            .unwrap()
            .amount_minor(),
        -1
    );
    assert_eq!(
        neg_one
            .apply_bps(5_000, RoundingMode::HalfEven)
            .unwrap()
            .amount_minor(),
        0
    );

    let neg_three = SignedMoney::new(-3, CurrencyCode::EUR);
    assert_eq!(
        neg_three
            .apply_bps(5_000, RoundingMode::Down)
            .unwrap()
            .amount_minor(),
        -1
    );
    assert_eq!(
        neg_three
            .apply_bps(5_000, RoundingMode::Up)
            .unwrap()
            .amount_minor(),
        -2
    );
    assert_eq!(
        neg_three
            .apply_bps(5_000, RoundingMode::HalfUp)
            .unwrap()
            .amount_minor(),
        -2
    );
    assert_eq!(
        neg_three
            .apply_bps(5_000, RoundingMode::HalfEven)
            .unwrap()
            .amount_minor(),
        -2
    );

    // Rational division exactness (1/3 of 100)
    let hundred = Money::new(100, CurrencyCode::KWD).unwrap();
    assert_eq!(
        hundred
            .apply_rational(1, 3, RoundingMode::Down)
            .unwrap()
            .amount_minor(),
        33
    );
    assert_eq!(
        hundred
            .apply_rational(1, 3, RoundingMode::Up)
            .unwrap()
            .amount_minor(),
        34
    );
    assert_eq!(
        hundred
            .apply_rational(1, 3, RoundingMode::HalfUp)
            .unwrap()
            .amount_minor(),
        33
    );
    assert_eq!(
        hundred
            .apply_rational(2, 3, RoundingMode::HalfUp)
            .unwrap()
            .amount_minor(),
        67
    );
    assert_eq!(
        hundred.apply_rational(1, 0, RoundingMode::HalfUp),
        Err(DomainError::ArithmeticOverflow)
    );
}

#[test]
fn overflow_underflow_and_currency_mismatch_protection() {
    let max = Money::new(i64::MAX, CurrencyCode::USD).unwrap();
    let one = Money::new(1, CurrencyCode::USD).unwrap();
    assert_eq!(max.checked_add(one), Err(DomainError::ArithmeticOverflow));
    assert_eq!(max.checked_mul_qty(2), Err(DomainError::ArithmeticOverflow));
    assert_eq!(
        max.apply_bps(20_000, RoundingMode::HalfUp),
        Err(DomainError::ArithmeticOverflow)
    );

    // Underflow on non-negative Money
    let ten = Money::new(10, CurrencyCode::JPY).unwrap();
    let twenty = Money::new(20, CurrencyCode::JPY).unwrap();
    assert_eq!(
        ten.checked_sub(twenty),
        Err(DomainError::ArithmeticOverflow)
    );
    assert_eq!(
        Money::new(-1, CurrencyCode::JPY),
        Err(DomainError::ArithmeticOverflow)
    );

    // Explicit signed difference succeeds without underflow
    let diff = ten.checked_signed_diff(twenty).unwrap();
    assert_eq!(diff.amount_minor(), -10);
    assert!(diff.is_negative());

    // SignedMoney overflow & i64::MIN negation protection
    let min_signed = SignedMoney::new(i64::MIN, CurrencyCode::USD);
    assert_eq!(
        min_signed.checked_neg(),
        Err(DomainError::ArithmeticOverflow)
    );
    assert_eq!(
        min_signed.checked_sub(SignedMoney::new(1, CurrencyCode::USD)),
        Err(DomainError::ArithmeticOverflow)
    );
    assert_eq!(
        min_signed.checked_mul(-1),
        Err(DomainError::ArithmeticOverflow)
    );

    // Cross-currency arithmetic forbidden (zero implicit FX conversion)
    let cad = Money::new(100, CurrencyCode::CAD).unwrap();
    let aud = Money::new(100, CurrencyCode::AUD).unwrap();
    assert_eq!(
        cad.checked_add(aud),
        Err(DomainError::CurrencyMismatch {
            expected: CurrencyCode::CAD,
            actual: CurrencyCode::AUD,
        })
    );
    assert_eq!(
        cad.checked_sub(aud),
        Err(DomainError::CurrencyMismatch {
            expected: CurrencyCode::CAD,
            actual: CurrencyCode::AUD,
        })
    );
    assert_eq!(
        cad.checked_signed_diff(aud),
        Err(DomainError::CurrencyMismatch {
            expected: CurrencyCode::CAD,
            actual: CurrencyCode::AUD,
        })
    );
    assert_eq!(
        SignedMoney::new(50, CurrencyCode::KWD)
            .checked_add(SignedMoney::new(50, CurrencyCode::BHD)),
        Err(DomainError::CurrencyMismatch {
            expected: CurrencyCode::KWD,
            actual: CurrencyCode::BHD,
        })
    );
}

#[test]
fn property_sweep_rounding_monotonicity_conservation_and_decimal_roundtrip() {
    let currencies = [
        CurrencyCode::JPY,
        CurrencyCode::VND,
        CurrencyCode::KRW,
        CurrencyCode::CLP,
        CurrencyCode::USD,
        CurrencyCode::EUR,
        CurrencyCode::CAD,
        CurrencyCode::XCG,
        CurrencyCode::KWD,
        CurrencyCode::BHD,
        CurrencyCode::OMR,
    ];
    let amounts: [i64; 10] = [0, 1, 2, 3, 7, 99, 100, 1_001, 99_999, 12_345_678_901];
    let rates: [u32; 8] = [0, 1, 333, 888, 1_250, 2_500, 5_000, 10_000];
    let weight_sets: [&[u64]; 4] = [&[1, 1, 1], &[1, 2, 3, 4], &[7, 13, 29], &[100, 0, 100]];

    for &ccy in &currencies {
        for &amt in &amounts {
            let m = Money::new(amt, ccy).unwrap();

            // Decimal string round-trip invariant
            let formatted = m.format_decimal();
            let reparsed = Money::parse_decimal_str(&formatted, ccy).unwrap();
            assert_eq!(reparsed, m, "round-trip failed for {amt} {ccy}");

            // Rounding monotonicity invariant: Down <= HalfEven <= Up and Down <= HalfUp <= Up
            for &rate in &rates {
                let d = m
                    .apply_bps(rate, RoundingMode::Down)
                    .unwrap()
                    .amount_minor();
                let he = m
                    .apply_bps(rate, RoundingMode::HalfEven)
                    .unwrap()
                    .amount_minor();
                let hu = m
                    .apply_bps(rate, RoundingMode::HalfUp)
                    .unwrap()
                    .amount_minor();
                let u = m.apply_bps(rate, RoundingMode::Up).unwrap().amount_minor();
                assert!(
                    d <= he && he <= u,
                    "HalfEven out of bounds for {amt}@{rate}"
                );
                assert!(d <= hu && hu <= u, "HalfUp out of bounds for {amt}@{rate}");
                assert!(u - d <= 1, "Up - Down must be <= 1 minor unit");
            }

            // Allocation conservation invariant (zero drift)
            for parts in [1u32, 2, 3, 5, 7] {
                let shares = m.allocate_evenly(parts).unwrap();
                assert_eq!(shares.len(), parts as usize);
                let total: i64 = shares.iter().map(|s| s.amount_minor()).sum();
                assert_eq!(total, amt);
                for s in &shares {
                    assert_eq!(s.currency(), ccy);
                }
            }
            for weights in &weight_sets {
                let shares = m.allocate_pro_rata(weights).unwrap();
                assert_eq!(shares.len(), weights.len());
                let total: i64 = shares.iter().map(|s| s.amount_minor()).sum();
                assert_eq!(total, amt);
            }
        }
    }
}
