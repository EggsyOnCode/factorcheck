//! FR-INV-02 (D-02, D-40, D-48): normalization profiles. Transforms are ordered, ASCII-only for `trim` and
//! `uppercase`, and an invalid profile fails at construction (the loader calls the same constructor).
//!
//! Expected API (frozen): `NormalizationProfile::new(customer, version, transforms) ->
//! Result<_, ReceivablesError>`, `normalize_po`, `normalize_ref`, `patterns()`, `transforms()`,
//! `CompiledPattern::compile`, `ReceivablesError::{InvalidProfile, InvalidNormalizedReference}`.
//!
//! Regex note: patterns here use explicit ASCII classes (`[0-9]`, `[A-Z]`) only, so they hold whether or not the
//! `regex` crate's `unicode` feature stays enabled (the implementer decides that under D-48, see the report).

use factorcheck_domain::receivables::{
    CompiledPattern, NormalizationProfile, ProfileVersion, ReceivablesError, Transform, TransformOp,
};
use factorcheck_domain::shared::{CustomerId, CustomerInvoiceRef, CustomerKind, PoNumber};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn customer() -> CustomerId {
    CustomerId::new(CustomerKind::Ein, "123456789").expect("customer")
}

fn t(op: TransformOp) -> Transform {
    Transform {
        op,
        args: Vec::new(),
    }
}

fn re(pattern: &str, replacement: &str) -> Transform {
    Transform {
        op: TransformOp::RegexReplace,
        args: vec![pattern.to_string(), replacement.to_string()],
    }
}

fn profile(transforms: Vec<Transform>) -> NormalizationProfile {
    NormalizationProfile::new(customer(), ProfileVersion::new(3), transforms)
        .expect("valid profile")
}

fn norm_ref(transforms: Vec<Transform>, raw: &str) -> Result<String, ReceivablesError> {
    profile(transforms)
        .normalize_ref(&CustomerInvoiceRef::new(raw).expect("raw ref"))
        .map(|n| n.as_str().to_string())
}

fn norm_po(transforms: Vec<Transform>, raw: &str) -> Result<String, ReceivablesError> {
    profile(transforms)
        .normalize_po(&PoNumber::new(raw).expect("raw po"))
        .map(|n| n.as_str().to_string())
}

fn deterministic_runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 256,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[7u8; 32]),
    )
}

// ---- per-op semantics ---------------------------------------------------------------------------

#[test]
fn fr_inv_02_trim_removes_surrounding_ascii_spaces_only() {
    let cases = [
        ("  INV-1  ", "INV-1"),
        ("INV-1", "INV-1"),
        (" a b ", "a b"),
        ("   x", "x"),
        ("x   ", "x"),
        // D-48: only ASCII whitespace; U+00A0 (NBSP) and U+3000 are not trimmed
        ("\u{a0}x\u{a0}", "\u{a0}x\u{a0}"),
        ("\u{3000}x", "\u{3000}x"),
    ];
    for (raw, want) in cases {
        assert_eq!(
            norm_ref(vec![t(TransformOp::Trim)], raw).as_deref(),
            Ok(want),
            "{raw:?}"
        );
    }
}

#[test]
fn fr_inv_02_uppercase_is_ascii_only() {
    let cases = [
        ("inv-abc-7", "INV-ABC-7"),
        ("MiXeD123", "MIXED123"),
        // D-48: non-ASCII bytes pass through unchanged
        ("caf\u{e9}", "CAF\u{e9}"),
        ("stra\u{df}e", "STRA\u{df}E"),
        ("\u{3b1}\u{3b2}", "\u{3b1}\u{3b2}"),
    ];
    for (raw, want) in cases {
        assert_eq!(
            norm_ref(vec![t(TransformOp::Uppercase)], raw).as_deref(),
            Ok(want),
            "{raw:?}"
        );
    }
}

#[test]
fn fr_inv_02_strip_leading_zeros_table() {
    let cases = [
        ("0012", "12"),
        ("12", "12"),
        ("1200", "1200"),
        ("a001", "a001"),
        ("0", "0"),
        ("000", "0"),
        ("0000000000", "0"),
        ("00A0", "A0"),
    ];
    for (raw, want) in cases {
        assert_eq!(
            norm_ref(vec![t(TransformOp::StripLeadingZeros)], raw).as_deref(),
            Ok(want),
            "{raw:?}"
        );
    }
}

#[test]
fn fr_inv_02_remove_separators_deletes_dash_underscore_dot_slash_space() {
    let cases = [
        ("A-B_C.D/E F", "ABCDEF"),
        ("---A---", "A"),
        ("INV 2024/0001", "INV20240001"),
        // not separators: backslash, colon, plus, comma, non-ASCII dash
        ("A\\B:C+D,E", "A\\B:C+D,E"),
        ("A\u{2013}B", "A\u{2013}B"),
    ];
    for (raw, want) in cases {
        assert_eq!(
            norm_ref(vec![t(TransformOp::RemoveSeparators)], raw).as_deref(),
            Ok(want),
            "{raw:?}"
        );
    }
}

#[test]
fn fr_inv_02_regex_replace_replaces_every_non_overlapping_match() {
    let cases = [
        ("^INV", "", "INV-INV-1", "-INV-1"),
        ("[0-9]", "#", "A1B22", "A#B##"),
        ("INV", "X", "INV-INV-1", "X-X-1"),
        ("[A-Z]+", "<$0>", "ab12CD", "ab12<CD>"),
    ];
    for (pattern, replacement, raw, want) in cases {
        assert_eq!(
            norm_ref(vec![re(pattern, replacement)], raw).as_deref(),
            Ok(want),
            "{pattern} {replacement} {raw}"
        );
    }
}

#[test]
fn fr_inv_02_regex_replace_expands_numbered_and_named_captures() {
    assert_eq!(
        norm_ref(vec![re("^([A-Z]+)-([0-9]+)$", "$2/$1")], "INV-77").as_deref(),
        Ok("77/INV")
    );
    assert_eq!(
        norm_ref(
            vec![re("^(?P<p>[A-Z]+)-(?P<n>[0-9]+)$", "${n}${p}")],
            "INV-77"
        )
        .as_deref(),
        Ok("77INV")
    );
}

#[test]
fn fr_inv_02_regex_replace_leaves_non_ascii_text_untouched_by_ascii_patterns() {
    assert_eq!(
        norm_ref(vec![re("[0-9]+", "")], "R\u{e9}f-\u{4e2d}-42").as_deref(),
        Ok("R\u{e9}f-\u{4e2d}-")
    );
}

#[test]
fn fr_inv_02_transforms_apply_in_declared_order() {
    let a = vec![
        t(TransformOp::StripLeadingZeros),
        t(TransformOp::RemoveSeparators),
    ];
    let b = vec![
        t(TransformOp::RemoveSeparators),
        t(TransformOp::StripLeadingZeros),
    ];
    assert_eq!(norm_ref(a, "00-05").as_deref(), Ok("05"));
    assert_eq!(norm_ref(b, "00-05").as_deref(), Ok("5"));
}

#[test]
fn fr_inv_02_full_chain_example_from_the_wire_doc() {
    let chain = vec![
        t(TransformOp::Trim),
        t(TransformOp::Uppercase),
        t(TransformOp::StripLeadingZeros),
        t(TransformOp::RemoveSeparators),
        re("^INV", ""),
    ];
    assert_eq!(
        norm_ref(chain, "  inv-2024/0001 ").as_deref(),
        Ok("20240001")
    );
}

#[test]
fn fr_inv_02_empty_transform_list_is_identity() {
    assert_eq!(norm_ref(Vec::new(), " a-b ").as_deref(), Ok(" a-b "));
    assert_eq!(norm_po(Vec::new(), "po 1").as_deref(), Ok("po 1"));
}

#[test]
fn fr_inv_02_same_profile_applies_to_po_and_reference() {
    let chain = vec![t(TransformOp::Uppercase), t(TransformOp::RemoveSeparators)];
    assert_eq!(norm_po(chain.clone(), "po-1/a").as_deref(), Ok("PO1A"));
    assert_eq!(norm_ref(chain, "po-1/a").as_deref(), Ok("PO1A"));
}

// ---- result validation ----------------------------------------------------------------------------

#[test]
fn fr_inv_02_empty_normalized_result_is_invalid_normalized_reference() {
    let cases = [
        (vec![t(TransformOp::RemoveSeparators)], "-_./ "),
        (vec![t(TransformOp::Trim)], "    "),
        (vec![re("[A-Z0-9]+", "")], "ABC123"),
    ];
    for (transforms, raw) in cases {
        let err = norm_ref(transforms.clone(), raw).unwrap_err();
        assert_eq!(err, ReceivablesError::InvalidNormalizedReference, "{raw:?}");
        assert_eq!(err.code(), "receivables.invalid_normalized_reference");
        let err = norm_po(transforms, raw).unwrap_err();
        assert_eq!(err, ReceivablesError::InvalidNormalizedReference, "{raw:?}");
    }
}

#[test]
fn fr_inv_02_normalized_result_over_64_bytes_is_invalid_normalized_reference() {
    let raw = "A".repeat(40);
    let err = norm_ref(vec![re("A", "BB")], &raw).unwrap_err();
    assert_eq!(err, ReceivablesError::InvalidNormalizedReference);
    // exactly 64 bytes is fine
    let raw = "A".repeat(32);
    assert_eq!(norm_ref(vec![re("A", "BB")], &raw).map(|s| s.len()), Ok(64));
}

// ---- profile validation (fail at load) ------------------------------------------------------------

#[test]
fn fr_inv_02_args_on_a_non_regex_op_are_invalid_profile() {
    for op in [
        TransformOp::Trim,
        TransformOp::Uppercase,
        TransformOp::StripLeadingZeros,
        TransformOp::RemoveSeparators,
    ] {
        let bad = Transform {
            op,
            args: vec!["x".to_string()],
        };
        let err =
            NormalizationProfile::new(customer(), ProfileVersion::new(1), vec![bad]).unwrap_err();
        assert_eq!(err, ReceivablesError::InvalidProfile, "{op:?}");
        assert_eq!(err.code(), "receivables.invalid_profile");
    }
}

#[test]
fn fr_inv_02_regex_replace_requires_exactly_two_args() {
    for args in [
        Vec::new(),
        vec!["a".to_string()],
        vec!["a".to_string(), "b".to_string(), "c".to_string()],
    ] {
        let bad = Transform {
            op: TransformOp::RegexReplace,
            args: args.clone(),
        };
        let err =
            NormalizationProfile::new(customer(), ProfileVersion::new(1), vec![bad]).unwrap_err();
        assert_eq!(err, ReceivablesError::InvalidProfile, "{args:?}");
    }
}

#[test]
fn fr_inv_02_invalid_regex_fails_at_construction() {
    for pattern in [
        "(", "[a-", "a{2,1}", "*abc", "(?<=a)b", "(?=a)b", "(?!a)b", "(a)\\1",
    ] {
        let err =
            NormalizationProfile::new(customer(), ProfileVersion::new(1), vec![re(pattern, "")])
                .unwrap_err();
        assert_eq!(err, ReceivablesError::InvalidProfile, "{pattern}");
    }
}

#[test]
fn fr_inv_02_invalid_regex_after_valid_transforms_still_fails() {
    let err = NormalizationProfile::new(
        customer(),
        ProfileVersion::new(1),
        vec![t(TransformOp::Trim), re("(", ""), t(TransformOp::Uppercase)],
    )
    .unwrap_err();
    assert_eq!(err, ReceivablesError::InvalidProfile);
}

#[test]
fn fr_inv_02_compiled_pattern_compile_source_and_equality() {
    let a = CompiledPattern::compile("^INV[0-9]+").expect("compiles");
    assert_eq!(a.source(), "^INV[0-9]+");
    assert!(a.compiled().is_match("INV12"));
    assert!(!a.compiled().is_match("XINV12"));
    let same = CompiledPattern::compile("^INV[0-9]+").expect("compiles");
    let other = CompiledPattern::compile("^INV").expect("compiles");
    assert_eq!(a, same);
    assert_ne!(a, other);
    assert_eq!(
        CompiledPattern::compile("(").unwrap_err(),
        ReceivablesError::InvalidProfile
    );
}

#[test]
fn fr_inv_02_profile_accessors_and_patterns_follow_transform_order() {
    let transforms = vec![
        t(TransformOp::Trim),
        re("^A", "B"),
        t(TransformOp::Uppercase),
        re("[0-9]+", "N"),
    ];
    let p = NormalizationProfile::new(customer(), ProfileVersion::new(9), transforms.clone())
        .expect("profile");
    assert_eq!(p.customer(), &customer());
    assert_eq!(p.version().get(), 9);
    assert_eq!(p.transforms(), transforms.as_slice());
    let sources: Vec<&str> = p.patterns().iter().map(|c| c.source()).collect();
    assert_eq!(sources, vec!["^A", "[0-9]+"]);
}

#[test]
fn fr_inv_02_profile_without_regex_has_no_patterns_and_may_be_empty() {
    let p = profile(Vec::new());
    assert!(p.patterns().is_empty());
    assert!(p.transforms().is_empty());
    let q = profile(vec![t(TransformOp::Trim)]);
    assert!(q.patterns().is_empty());
}

#[test]
fn fr_inv_02_profile_equality_is_by_value() {
    let a = profile(vec![t(TransformOp::Trim), re("A", "B")]);
    let b = profile(vec![t(TransformOp::Trim), re("A", "B")]);
    let c = profile(vec![t(TransformOp::Trim), re("A", "C")]);
    let d = profile(vec![t(TransformOp::Trim)]);
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_ne!(a, d);
    let other_customer = NormalizationProfile::new(
        CustomerId::new(CustomerKind::Duns, "123456789").expect("duns"),
        ProfileVersion::new(3),
        vec![t(TransformOp::Trim), re("A", "B")],
    )
    .expect("profile");
    assert_ne!(a, other_customer);
}

#[test]
fn fr_inv_02_transform_op_strings_are_the_wire_names() {
    let names: Vec<&str> = TransformOp::ALL.iter().map(|o| o.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "trim",
            "uppercase",
            "strip_leading_zeros",
            "remove_separators",
            "regex_replace"
        ]
    );
    assert_eq!(
        TransformOp::parse("regex_replace"),
        Some(TransformOp::RegexReplace)
    );
    assert_eq!(TransformOp::parse("lowercase"), None);
}

#[test]
fn fr_inv_02_receivables_error_codes_are_stable() {
    assert_eq!(
        ReceivablesError::UnknownTransform.code(),
        "receivables.unknown_transform"
    );
    assert_eq!(
        ReceivablesError::InvalidProfile.code(),
        "receivables.invalid_profile"
    );
    assert_eq!(
        ReceivablesError::InvalidNormalizedReference.code(),
        "receivables.invalid_normalized_reference"
    );
}

// ---- properties (fixed seed, NFR-02) ----------------------------------------------------------------

fn printable_ascii() -> impl Strategy<Value = String> {
    proptest::string::string_regex("[ -~]{1,40}").expect("regex")
}

#[test]
fn fr_inv_02_prop_trim_uppercase_strip_remove_are_idempotent_individually() {
    let mut runner = deterministic_runner();
    runner
        .run(&printable_ascii(), |raw| {
            for op in [
                TransformOp::Trim,
                TransformOp::Uppercase,
                TransformOp::StripLeadingZeros,
                TransformOp::RemoveSeparators,
            ] {
                let once = norm_ref(vec![t(op)], &raw);
                if let Ok(first) = once {
                    let twice = norm_ref(vec![t(op)], &first);
                    prop_assert_eq!(twice, Ok(first), "op {:?}", op);
                }
            }
            Ok(())
        })
        .expect("property holds");
}

#[test]
fn fr_inv_02_prop_uppercase_matches_str_to_ascii_uppercase() {
    let mut runner = deterministic_runner();
    runner
        .run(
            &any::<String>().prop_filter("valid ref", |s| {
                !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b >= 0x20)
            }),
            |raw| {
                prop_assert_eq!(
                    norm_ref(vec![t(TransformOp::Uppercase)], &raw),
                    Ok(raw.to_ascii_uppercase())
                );
                Ok(())
            },
        )
        .expect("property holds");
}

#[test]
fn fr_inv_02_prop_normalization_is_deterministic_and_never_exceeds_64_bytes() {
    let mut runner = deterministic_runner();
    let chain = vec![
        t(TransformOp::Trim),
        t(TransformOp::Uppercase),
        t(TransformOp::StripLeadingZeros),
        t(TransformOp::RemoveSeparators),
    ];
    runner
        .run(&printable_ascii(), |raw| {
            let a = norm_ref(chain.clone(), &raw);
            let b = norm_ref(chain.clone(), &raw);
            prop_assert_eq!(&a, &b);
            if let Ok(text) = a {
                prop_assert!(!text.is_empty() && text.len() <= 64);
            }
            Ok(())
        })
        .expect("property holds");
}
