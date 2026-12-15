//! FR-INV-03 / FR-INV-04: invoice-key derivation against `testdata/vectors/invoice_key.json` (D-02, D-36, D-48).
//!
//! The vector inputs are already normalized, so the keys are derived through a profile with no transforms
//! (identity normalization). Ruling: an empty normalized field is a DomainError/ReceivablesError, so the
//! `empty_fields` case is checked at the byte level (SHA-256 of the preimage) and through the API rejection.
//!
//! Expected API (all frozen): `CustomerId::new`, `PoNumber::new`, `CustomerInvoiceRef::new`,
//! `NormalizationProfile::new(customer, ProfileVersion, vec![])`, `normalize_po`, `normalize_ref`,
//! `derive_invoice_key`, `InvoiceKey::to_hex`, `CustomerId::preimage_bytes`.

use factorcheck_domain::receivables::{
    derive_invoice_key, NormalizationProfile, ProfileVersion, ReceivablesError, Transform,
    TransformOp,
};
use factorcheck_domain::shared::{
    CustomerId, CustomerInvoiceRef, CustomerKind, DomainError, PoNumber, INVOICE_KEY_DOMAIN,
    KEY_FIELD_SEPARATOR,
};
use sha2::{Digest, Sha256};

// ---- minimal JSON reader (domain dev-deps are limited to proptest, NFR-04) ------------------------

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
    Other,
}

impl Json {
    fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(items) => items
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("missing key {key}")),
            other => panic!("not an object: {other:?}"),
        }
    }
    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }
    fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("not an array: {other:?}"),
        }
    }
}

fn skip_ws(c: &[char], p: &mut usize) {
    while *p < c.len() && c[*p].is_whitespace() {
        *p += 1;
    }
}

fn read_string(c: &[char], p: &mut usize) -> String {
    assert_eq!(c[*p], '"');
    *p += 1;
    let mut out = String::new();
    while c[*p] != '"' {
        if c[*p] == '\\' {
            *p += 1;
            match c[*p] {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                other => out.push(other),
            }
        } else {
            out.push(c[*p]);
        }
        *p += 1;
    }
    *p += 1;
    out
}

fn read_value(c: &[char], p: &mut usize) -> Json {
    skip_ws(c, p);
    match c[*p] {
        '"' => Json::Str(read_string(c, p)),
        '[' => {
            *p += 1;
            let mut items = Vec::new();
            loop {
                skip_ws(c, p);
                if c[*p] == ']' {
                    *p += 1;
                    break;
                }
                items.push(read_value(c, p));
                skip_ws(c, p);
                if c[*p] == ',' {
                    *p += 1;
                }
            }
            Json::Arr(items)
        }
        '{' => {
            *p += 1;
            let mut items = Vec::new();
            loop {
                skip_ws(c, p);
                if c[*p] == '}' {
                    *p += 1;
                    break;
                }
                let k = read_string(c, p);
                skip_ws(c, p);
                assert_eq!(c[*p], ':');
                *p += 1;
                let v = read_value(c, p);
                items.push((k, v));
                skip_ws(c, p);
                if c[*p] == ',' {
                    *p += 1;
                }
            }
            Json::Obj(items)
        }
        _ => {
            while *p < c.len() && !matches!(c[*p], ',' | '}' | ']') && !c[*p].is_whitespace() {
                *p += 1;
            }
            Json::Other
        }
    }
}

fn hex_decode(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "odd hex length");
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex digit"))
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn vector() -> Json {
    let path = format!(
        "{}/../../testdata/vectors/invoice_key.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let chars: Vec<char> = text.chars().collect();
    let mut pos = 0;
    read_value(&chars, &mut pos)
}

fn customer_from(text: &str) -> CustomerId {
    let kind = match &text[..1] {
        "E" => CustomerKind::Ein,
        "D" => CustomerKind::Duns,
        other => panic!("bad kind letter {other}"),
    };
    CustomerId::new(kind, &text[1..]).expect("vector customer id")
}

fn identity_profile(customer: CustomerId) -> NormalizationProfile {
    NormalizationProfile::new(customer, ProfileVersion::new(1), Vec::new()).expect("empty profile")
}

fn utf8(hex: &str) -> String {
    String::from_utf8(hex_decode(hex)).expect("vector fields are UTF-8")
}

// ---- tests --------------------------------------------------------------------------------------

#[test]
fn fr_inv_03_vector_prefix_is_the_invoice_key_domain() {
    let v = vector();
    assert_eq!(
        v.get("prefix_hex").str(),
        hex_encode(INVOICE_KEY_DOMAIN.as_bytes())
    );
    assert_eq!(INVOICE_KEY_DOMAIN, "factorcheck/v1");
    assert_eq!(KEY_FIELD_SEPARATOR, 0x1f);
}

#[test]
fn fr_inv_03_vector_cases_match_independent_sha256_of_preimage() {
    // guards the vector file itself and the byte layout (D-36: no separator after the prefix)
    let v = vector();
    for case in v.get("cases").arr() {
        let name = case.get("name").str();
        let mut pre = Vec::new();
        pre.extend_from_slice(INVOICE_KEY_DOMAIN.as_bytes());
        pre.extend_from_slice(&hex_decode(case.get("customer_id_hex").str()));
        pre.push(KEY_FIELD_SEPARATOR);
        pre.extend_from_slice(&hex_decode(case.get("po_no_hex").str()));
        pre.push(KEY_FIELD_SEPARATOR);
        pre.extend_from_slice(&hex_decode(case.get("customer_invoice_ref_hex").str()));
        assert_eq!(hex_encode(&pre), case.get("preimage_hex").str(), "{name}");
        assert_eq!(
            hex_encode(&Sha256::digest(&pre)),
            case.get("invoice_key").str(),
            "{name}"
        );
    }
}

#[test]
fn fr_inv_03_customer_preimage_bytes_match_vectors() {
    let v = vector();
    for case in v.get("cases").arr() {
        let name = case.get("name").str();
        let customer = customer_from(case.get("customer_id").str());
        assert_eq!(
            hex_encode(&customer.preimage_bytes()),
            case.get("customer_id_hex").str(),
            "{name}"
        );
    }
}

#[test]
fn fr_inv_03_derive_invoice_key_matches_every_nonempty_vector() {
    let v = vector();
    let mut checked = 0;
    for case in v.get("cases").arr() {
        let name = case.get("name").str();
        if name == "empty_fields" {
            continue;
        }
        let customer = customer_from(case.get("customer_id").str());
        let profile = identity_profile(customer);
        let po = PoNumber::new(&utf8(case.get("po_no_hex").str())).expect("po");
        let reference = CustomerInvoiceRef::new(&utf8(case.get("customer_invoice_ref_hex").str()))
            .expect("ref");
        let norm_po = profile.normalize_po(&po).expect("norm po");
        let norm_ref = profile.normalize_ref(&reference).expect("norm ref");
        assert_eq!(norm_po.as_str(), po.as_str(), "{name}: identity profile");
        assert_eq!(
            norm_ref.as_str(),
            reference.as_str(),
            "{name}: identity profile"
        );
        let key = derive_invoice_key(&customer, &norm_po, &norm_ref);
        assert_eq!(key.to_hex(), case.get("invoice_key").str(), "{name}");
        checked += 1;
    }
    assert_eq!(checked, 9, "expected nine non-empty vector cases");
}

#[test]
fn fr_inv_03_uppercased_from_mixed_case_vector_is_reached_by_trim_and_uppercase() {
    // the vector lists already-uppercased inputs; raw mixed-case input through [trim, uppercase] must give the
    // same key (D-48)
    let v = vector();
    let case = v
        .get("cases")
        .arr()
        .iter()
        .find(|c| c.get("name").str() == "uppercased_from_mixed_case")
        .expect("case present");
    let customer = customer_from(case.get("customer_id").str());
    let profile = NormalizationProfile::new(
        customer,
        ProfileVersion::new(1),
        vec![
            Transform {
                op: TransformOp::Trim,
                args: Vec::new(),
            },
            Transform {
                op: TransformOp::Uppercase,
                args: Vec::new(),
            },
        ],
    )
    .expect("profile");
    let raw_po = utf8(case.get("po_no_hex").str()).to_ascii_lowercase();
    let raw_ref = format!(
        "  {}  ",
        utf8(case.get("customer_invoice_ref_hex").str()).to_ascii_lowercase()
    );
    assert_ne!(
        raw_po,
        utf8(case.get("po_no_hex").str()),
        "input really is mixed case"
    );
    let norm_po = profile
        .normalize_po(&PoNumber::new(&raw_po).expect("po"))
        .expect("norm");
    let norm_ref = profile
        .normalize_ref(&CustomerInvoiceRef::new(&raw_ref).expect("ref"))
        .expect("norm");
    let key = derive_invoice_key(&customer, &norm_po, &norm_ref);
    assert_eq!(key.to_hex(), case.get("invoice_key").str());
}

#[test]
fn fr_inv_03_empty_fields_vector_is_a_preimage_vector_and_the_api_rejects_empty_fields() {
    // Orchestrator ruling 1: `NormalizedRef` has no public constructor and PoNumber / CustomerInvoiceRef are
    // non-empty (SRS 3.3), so the empty vector is verified at byte level only; the API rejects emptiness.
    let v = vector();
    let case = v
        .get("cases")
        .arr()
        .iter()
        .find(|c| c.get("name").str() == "empty_fields")
        .expect("case present");
    let mut pre = Vec::new();
    pre.extend_from_slice(INVOICE_KEY_DOMAIN.as_bytes());
    pre.extend_from_slice(&hex_decode(case.get("customer_id_hex").str()));
    pre.extend_from_slice(&[KEY_FIELD_SEPARATOR, KEY_FIELD_SEPARATOR]);
    assert_eq!(hex_encode(&pre), case.get("preimage_hex").str());
    assert_eq!(
        hex_encode(&Sha256::digest(&pre)),
        case.get("invoice_key").str()
    );

    assert_eq!(
        PoNumber::new("").unwrap_err(),
        DomainError::InvalidReference
    );
    assert_eq!(
        CustomerInvoiceRef::new("").unwrap_err(),
        DomainError::InvalidReference
    );
    // a profile that erases everything cannot produce a key input
    let erase = NormalizationProfile::new(
        customer_from("E123456789"),
        ProfileVersion::new(1),
        vec![Transform {
            op: TransformOp::RegexReplace,
            args: vec![".*".to_string(), String::new()],
        }],
    )
    .expect("profile");
    assert_eq!(
        erase
            .normalize_po(&PoNumber::new("PO-1").expect("po"))
            .unwrap_err(),
        ReceivablesError::InvalidNormalizedReference
    );
    assert_eq!(
        erase
            .normalize_ref(&CustomerInvoiceRef::new("INV-1").expect("ref"))
            .unwrap_err(),
        ReceivablesError::InvalidNormalizedReference
    );
}

#[test]
fn fr_inv_03_must_reject_before_derivation_vectors_are_rejected_at_construction() {
    let v = vector();
    let rejects = v.get("must_reject_before_derivation").arr();
    assert_eq!(rejects.len(), 3);
    for item in rejects {
        let field = item.get("field").str();
        let value = String::from_utf8(hex_decode(item.get("value_hex").str())).expect("utf8");
        let err = match field {
            "po_no" => PoNumber::new(&value).unwrap_err(),
            "customer_invoice_ref" => CustomerInvoiceRef::new(&value).unwrap_err(),
            other => panic!("unexpected field {other}"),
        };
        assert_eq!(err, DomainError::InvalidReference, "{field} {value:?}");
        assert_eq!(err.code(), "shared.invalid_reference");
    }
}
