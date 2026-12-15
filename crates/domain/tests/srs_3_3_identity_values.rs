//! SRS 3.3 value objects of lane L1a: CustomerId (D-01, FR-INV-03 preimage form), CustomerInvoiceRef, PoNumber,
//! SourceId, fixed-size byte objects, HexBytes, CustomerPseudonym (D-01, D-41), Debug redaction (NFR-05).
//!
//! Expected API (frozen): constructors return `Result<_, DomainError>`; error codes are `shared.*`.
//! `FixedBytes::{try_from_slice, to_hex, from_hex}` on `ProgramId`, `ParticipantId`, `InvoiceKey`, ... and on
//! `HexBytes::{to_hex, from_hex}`. Wrong length is `InvalidLength`; non-hex characters are `InvalidHex`; hex is
//! lowercase on output and case-insensitive on input.

use factorcheck_domain::shared::{
    CustomerId, CustomerInvoiceRef, CustomerKind, CustomerPseudonym, DomainError, Ed25519Signature,
    EventId, HexBytes, InvoiceKey, KeyEpoch, Nonce, ParticipantId, PoNumber, ProgramId, SourceId,
    Tag, CUSTOMER_PSEUDONYM_DOMAIN, MAX_REFERENCE_BYTES,
};
use hmac::{Hmac, Mac};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde::de::value::{Error as DeError, StrDeserializer};
use serde::de::IntoDeserializer;
use serde::Deserialize;
use sha2::Sha256;

fn runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 256,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[3u8; 32]),
    )
}

fn from_str_de<'a, T: Deserialize<'a>>(text: &'a str) -> Result<T, DeError> {
    let de: StrDeserializer<'a, DeError> = text.into_deserializer();
    T::deserialize(de)
}

// ---- CustomerId -----------------------------------------------------------------------------------

#[test]
fn fr_inv_03_customer_id_accepts_nine_ascii_digits_for_both_kinds() {
    for kind in [CustomerKind::Ein, CustomerKind::Duns] {
        for digits in ["123456789", "000000000", "999999999", "000000001"] {
            let id = CustomerId::new(kind, digits).expect("valid");
            assert_eq!(id.kind(), kind);
            assert_eq!(id.digits(), digits.as_bytes());
        }
    }
}

#[test]
fn fr_inv_03_customer_id_rejects_bad_digit_strings() {
    let bad = [
        "",
        "12345678",
        "1234567890",
        "12345678a",
        "12345 789",
        "-12345678",
        "+12345678",
        " 23456789",
        "12345678\n",
        // nine characters but not ASCII digits (Arabic-Indic digits are 18 bytes)
        "\u{661}\u{662}\u{663}\u{664}\u{665}\u{666}\u{667}\u{668}\u{669}",
        // fullwidth digits
        "\u{ff11}\u{ff12}\u{ff13}\u{ff14}\u{ff15}\u{ff16}\u{ff17}\u{ff18}\u{ff19}",
    ];
    for digits in bad {
        for kind in [CustomerKind::Ein, CustomerKind::Duns] {
            let err = CustomerId::new(kind, digits).unwrap_err();
            assert_eq!(err, DomainError::InvalidCustomerId, "{digits:?}");
            assert_eq!(err.code(), "shared.invalid_customer_id");
        }
    }
}

#[test]
fn fr_inv_03_customer_id_preimage_is_kind_byte_then_nine_digits() {
    let ein = CustomerId::new(CustomerKind::Ein, "123456789").expect("ein");
    assert_eq!(&ein.preimage_bytes(), b"E123456789");
    let duns = CustomerId::new(CustomerKind::Duns, "000000042").expect("duns");
    assert_eq!(&duns.preimage_bytes(), b"D000000042");
}

#[test]
fn fr_inv_03_customer_id_equality_is_on_kind_and_digits() {
    let a = CustomerId::new(CustomerKind::Ein, "123456789").expect("a");
    let b = CustomerId::new(CustomerKind::Ein, "123456789").expect("b");
    let c = CustomerId::new(CustomerKind::Duns, "123456789").expect("c");
    let d = CustomerId::new(CustomerKind::Ein, "123456780").expect("d");
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_ne!(a, d);
}

#[test]
fn fr_inv_03_prop_customer_id_valid_iff_nine_ascii_digits() {
    runner()
        .run(&any::<String>(), |text| {
            let valid = text.len() == 9 && text.bytes().all(|b| b.is_ascii_digit());
            let got = CustomerId::new(CustomerKind::Ein, &text);
            prop_assert_eq!(got.is_ok(), valid);
            if let Ok(id) = got {
                prop_assert_eq!(&id.preimage_bytes()[1..], text.as_bytes());
            }
            Ok(())
        })
        .expect("property holds");
    runner()
        .run(&"[0-9]{9}", |digits| {
            let id = CustomerId::new(CustomerKind::Duns, &digits).expect("valid");
            prop_assert_eq!(id.preimage_bytes()[0], b'D');
            prop_assert_eq!(&id.preimage_bytes()[1..], digits.as_bytes());
            Ok(())
        })
        .expect("property holds");
}

// ---- CustomerInvoiceRef, PoNumber, SourceId -------------------------------------------------------

#[test]
fn srs_3_3_reference_constructors_accept_one_to_sixty_four_bytes() {
    assert_eq!(MAX_REFERENCE_BYTES, 64);
    for raw in ["A", "INV-2024-0001", &"R".repeat(64), &"\u{e9}".repeat(32)] {
        assert_eq!(CustomerInvoiceRef::new(raw).expect("ref").as_str(), raw);
        assert_eq!(PoNumber::new(raw).expect("po").as_str(), raw);
        assert_eq!(SourceId::new(raw).expect("source").as_str(), raw);
    }
}

#[test]
fn srs_3_3_reference_constructors_reject_empty_and_over_long() {
    let too_long = "R".repeat(65);
    let multibyte = "\u{e9}".repeat(33); // 33 chars, 66 bytes: the limit is bytes
    for raw in ["", too_long.as_str(), multibyte.as_str()] {
        assert_eq!(
            CustomerInvoiceRef::new(raw).unwrap_err(),
            DomainError::InvalidReference
        );
        assert_eq!(
            PoNumber::new(raw).unwrap_err(),
            DomainError::InvalidReference
        );
        assert_eq!(
            SourceId::new(raw).unwrap_err(),
            DomainError::InvalidReference
        );
    }
    assert_eq!(
        CustomerInvoiceRef::new("").unwrap_err().code(),
        "shared.invalid_reference"
    );
}

#[test]
fn srs_3_3_references_are_stored_raw_not_normalized() {
    let raw = "  inv-a/b  ";
    assert_eq!(CustomerInvoiceRef::new(raw).expect("ref").as_str(), raw);
    assert_eq!(PoNumber::new(raw).expect("po").as_str(), raw);
}

#[test]
fn fr_inv_03_references_reject_control_characters_below_0x20() {
    // D-48: includes 0x1f (the key separator), NUL, LF, TAB, ESC
    for c in [0x00u8, 0x01, 0x09, 0x0a, 0x0d, 0x1b, 0x1f] {
        let raw = format!("AB{}CD", char::from(c));
        assert_eq!(
            CustomerInvoiceRef::new(&raw).unwrap_err(),
            DomainError::InvalidReference,
            "ref {c:#x}"
        );
        assert_eq!(
            PoNumber::new(&raw).unwrap_err(),
            DomainError::InvalidReference,
            "po {c:#x}"
        );
    }
    // 0x20 (space) and non-ASCII are fine
    assert!(CustomerInvoiceRef::new("A B").is_ok());
    assert!(PoNumber::new("\u{4e2d}\u{6587}").is_ok());
}

#[test]
fn fr_inv_03_prop_reference_valid_iff_length_and_no_control_chars() {
    runner()
        .run(&any::<String>(), |text| {
            let valid = !text.is_empty() && text.len() <= 64 && text.bytes().all(|b| b >= 0x20);
            prop_assert_eq!(CustomerInvoiceRef::new(&text).is_ok(), valid);
            prop_assert_eq!(PoNumber::new(&text).is_ok(), valid);
            Ok(())
        })
        .expect("property holds");
}

#[test]
fn srs_3_3_reference_deserialization_goes_through_the_constructor() {
    let ok: CustomerInvoiceRef = from_str_de("INV-1").expect("valid");
    assert_eq!(ok.as_str(), "INV-1");
    assert!(from_str_de::<CustomerInvoiceRef>("").is_err());
    assert!(from_str_de::<PoNumber>("").is_err());
    assert!(from_str_de::<PoNumber>(&"P".repeat(65)).is_err());
    assert!(from_str_de::<SourceId>("").is_err());
    let src: SourceId = from_str_de("retailer-a-portal").expect("valid");
    assert_eq!(String::from(src), "retailer-a-portal");
    assert_eq!(String::from(ok), "INV-1");
}

// ---- fixed-size bytes -----------------------------------------------------------------------------

#[test]
fn srs_3_3_fixed_bytes_hex_roundtrip_is_lowercase() {
    let mut raw = [0u8; 32];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = u8::try_from(i * 8 + 3).expect("fits");
    }
    let id = ProgramId::from_bytes(raw);
    let hex = id.to_hex();
    assert_eq!(hex.len(), 64);
    assert_eq!(hex, hex.to_ascii_lowercase());
    assert_eq!(&hex[..6], "030b13");
    assert_eq!(ProgramId::from_hex(&hex).expect("parse"), id);
    assert_eq!(
        ProgramId::from_hex(&hex.to_ascii_uppercase()).expect("upper"),
        id
    );
    assert_eq!(id.as_bytes(), &raw);
    assert_eq!(ProgramId::LEN, 32);
}

#[test]
fn srs_3_3_fixed_bytes_try_from_slice_checks_length() {
    assert_eq!(ParticipantId::LEN, 16);
    assert!(ParticipantId::try_from_slice(&[7u8; 16]).is_ok());
    for len in [0usize, 1, 15, 17, 32] {
        let err = ParticipantId::try_from_slice(&vec![0u8; len]).unwrap_err();
        assert_eq!(err, DomainError::InvalidLength, "len {len}");
        assert_eq!(err.code(), "shared.invalid_length");
    }
    assert_eq!(
        ParticipantId::try_from_slice(&[9u8; 16])
            .expect("ok")
            .as_bytes(),
        &[9u8; 16]
    );
}

#[test]
fn srs_3_3_fixed_bytes_from_hex_rejects_wrong_length_and_bad_digits() {
    assert_eq!(Nonce::from_hex("").unwrap_err(), DomainError::InvalidLength);
    assert_eq!(
        Nonce::from_hex(&"a".repeat(30)).unwrap_err(),
        DomainError::InvalidLength
    );
    assert_eq!(
        Nonce::from_hex(&"a".repeat(34)).unwrap_err(),
        DomainError::InvalidLength
    );
    assert!(Nonce::from_hex(&"a".repeat(31)).is_err());
    let bad = format!("{}g", "a".repeat(31));
    let err = Nonce::from_hex(&bad).unwrap_err();
    assert_eq!(err, DomainError::InvalidHex);
    assert_eq!(err.code(), "shared.invalid_hex");
    assert_eq!(
        Nonce::from_hex(&format!("0x{}", "a".repeat(30))).unwrap_err(),
        DomainError::InvalidHex
    );
}

#[test]
fn srs_3_3_fixed_bytes_cover_every_width_used_by_the_wire_format() {
    assert_eq!(Ed25519Signature::LEN, 64);
    let sig = Ed25519Signature::from_hex(&"ab".repeat(64)).expect("sig");
    assert_eq!(sig.to_hex(), "ab".repeat(64));
    assert_eq!(EventId::LEN, 16);
    assert_eq!(InvoiceKey::LEN, 32);
}

#[test]
fn srs_3_3_fixed_bytes_deserialize_from_hex_string() {
    let id: ParticipantId = from_str_de(&"0f".repeat(16)).expect("hex");
    assert_eq!(id.as_bytes(), &[0x0f; 16]);
    assert!(from_str_de::<ParticipantId>("0f").is_err());
    assert!(from_str_de::<ParticipantId>(&"zz".repeat(16)).is_err());
}

#[test]
fn srs_3_3_prop_fixed_bytes_hex_roundtrip() {
    runner()
        .run(&proptest::array::uniform32(any::<u8>()), |raw| {
            let id = ProgramId::from_bytes(raw);
            let hex = id.to_hex();
            prop_assert_eq!(hex.len(), 64);
            prop_assert!(hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            prop_assert_eq!(ProgramId::from_hex(&hex), Ok(id));
            prop_assert_eq!(ProgramId::try_from_slice(&raw), Ok(id));
            Ok(())
        })
        .expect("property holds");
}

// ---- HexBytes -------------------------------------------------------------------------------------

#[test]
fn srs_3_3_hex_bytes_roundtrip_and_cases() {
    let h = HexBytes::new(vec![0x00, 0xff, 0x10, 0xab]);
    assert_eq!(h.to_hex(), "00ff10ab");
    assert_eq!(h.as_slice(), &[0x00, 0xff, 0x10, 0xab]);
    assert_eq!(HexBytes::from_hex("00FF10AB").expect("upper"), h);
    assert_eq!(HexBytes::from_hex("00ff10ab").expect("lower"), h);
    let empty = HexBytes::from_hex("").expect("empty is valid");
    assert!(empty.as_slice().is_empty());
    assert_eq!(empty.to_hex(), "");
}

#[test]
fn srs_3_3_hex_bytes_rejects_odd_length_and_non_hex() {
    assert!(HexBytes::from_hex("abc").is_err());
    assert_eq!(
        HexBytes::from_hex("zz").unwrap_err(),
        DomainError::InvalidHex
    );
    assert_eq!(
        HexBytes::from_hex("0g").unwrap_err(),
        DomainError::InvalidHex
    );
    assert!(from_str_de::<HexBytes>("0").is_err());
    let ok: HexBytes = from_str_de("0a0b").expect("hex");
    assert_eq!(String::from(ok), "0a0b");
}

#[test]
fn srs_3_3_prop_hex_bytes_roundtrip() {
    runner()
        .run(&proptest::collection::vec(any::<u8>(), 0..64), |raw| {
            let h = HexBytes::new(raw.clone());
            let hex = h.to_hex();
            prop_assert_eq!(hex.len(), raw.len() * 2);
            prop_assert_eq!(HexBytes::from_hex(&hex), Ok(h));
            Ok(())
        })
        .expect("property holds");
}

// ---- Debug redaction (NFR-05, SRS 3.3) --------------------------------------------------------------

#[test]
fn srs_3_3_invoice_key_debug_shows_only_first_four_bytes() {
    let mut raw = [0u8; 32];
    raw[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    raw[4..].fill(0x42);
    let shown = format!("{:?}", InvoiceKey::from_bytes(raw));
    assert!(shown.contains("deadbeef"), "{shown}");
    assert!(!shown.contains("4242"), "{shown}");
    let tag = Tag::new(raw, KeyEpoch::new(7));
    let shown = format!("{tag:?}");
    assert!(shown.contains("deadbeef") && shown.contains('7'), "{shown}");
    assert!(!shown.contains("4242"), "{shown}");
}

// ---- CustomerPseudonym (D-01, D-41) -----------------------------------------------------------------

fn reference_pseudonym(secret: &[u8; 32], customer: &CustomerId) -> [u8; 16] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("key");
    mac.update(CUSTOMER_PSEUDONYM_DOMAIN.as_bytes());
    mac.update(&customer.preimage_bytes());
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn secret_0_to_31() -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = u8::try_from(i).expect("fits");
    }
    s
}

#[test]
fn srs_3_3_customer_pseudonym_matches_independently_computed_vectors() {
    // computed with Python hmac/hashlib: HMAC-SHA256(key=bytes(range(32)), "factorcheck/pseudonym/customer/v1" ||
    // preimage)[:16]
    let secret = secret_0_to_31();
    let ein = CustomerId::new(CustomerKind::Ein, "123456789").expect("ein");
    let duns = CustomerId::new(CustomerKind::Duns, "000000001").expect("duns");
    assert_eq!(
        CustomerPseudonym::derive(&secret, &ein).to_hex(),
        "300642f778585b66299681aef328ea04"
    );
    assert_eq!(
        CustomerPseudonym::derive(&secret, &duns).to_hex(),
        "300a47634d70cc3db2e3d39b06151255"
    );
}

#[test]
fn srs_3_3_customer_pseudonym_separates_secrets_and_customers() {
    let s1 = [1u8; 32];
    let s2 = [2u8; 32];
    let a = CustomerId::new(CustomerKind::Ein, "123456789").expect("a");
    let b = CustomerId::new(CustomerKind::Duns, "123456789").expect("b");
    assert_eq!(
        CustomerPseudonym::derive(&s1, &a),
        CustomerPseudonym::derive(&s1, &a)
    );
    assert_ne!(
        CustomerPseudonym::derive(&s1, &a),
        CustomerPseudonym::derive(&s2, &a)
    );
    assert_ne!(
        CustomerPseudonym::derive(&s1, &a),
        CustomerPseudonym::derive(&s1, &b)
    );
}

#[test]
fn srs_3_3_prop_customer_pseudonym_is_truncated_hmac_sha256() {
    let strat = (
        proptest::array::uniform32(any::<u8>()),
        "[0-9]{9}",
        any::<bool>(),
    );
    runner()
        .run(&strat, |(secret, digits, is_ein)| {
            let kind = if is_ein {
                CustomerKind::Ein
            } else {
                CustomerKind::Duns
            };
            let customer = CustomerId::new(kind, &digits).expect("valid");
            let got = CustomerPseudonym::derive(&secret, &customer);
            prop_assert_eq!(got.as_bytes(), &reference_pseudonym(&secret, &customer));
            Ok(())
        })
        .expect("property holds");
}
