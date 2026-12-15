//! FR-INV-02 (D-02, D-49.18, D-38): the normalization-profile YAML loader adapter. It parses the schema in
//! `docs/wire/normalization-profile.md` and builds the profile through `NormalizationProfile::new`, so every
//! invalid profile fails at load.
//!
//! Expected API of `factorcheck_normalization_yaml` (NOT frozen in Stage 0; provisional D-s1-l1a-2, lane L1a
//! implements it, parser crate `serde-saphyr` per D-38):
//!   pub fn parse_profile(yaml: &str) -> Result<NormalizationProfile, ReceivablesError>
//!   pub fn load_profile(path: &std::path::Path) -> Result<NormalizationProfile, ReceivablesError>
//!   pub fn load_dir(dir: &std::path::Path) -> Result<Vec<NormalizationProfile>, ReceivablesError>
//! Errors: unknown `op` is `UnknownTransform`; every other schema violation (unknown key, missing key, bad
//! argument count, bad regex, malformed YAML, bad customer id, version 0, file-name mismatch, unreadable file) is
//! `InvalidProfile` (or a wrapped `Domain` error where a value object rejects the value; tests below accept either
//! only where the spec leaves it open). `load_dir` reads `*.yaml` files in ascending file-name order and fails on
//! the first invalid file. `load_profile` enforces the file name `<slug>@<version>.yaml` with slug `[a-z0-9-]+`
//! and the version equal to the file's `version`.

use factorcheck_domain::receivables::{ProfileVersion, ReceivablesError, TransformOp};
use factorcheck_domain::shared::{CustomerId, CustomerInvoiceRef, CustomerKind};
use factorcheck_normalization_yaml::{load_dir, load_profile, parse_profile};
use std::path::PathBuf;

fn fixtures(sub: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(sub)
}

const WIRE_DOC_EXAMPLE: &str = r#"
customer_id: "E123456789"
version: 3
transforms:
  - op: trim
  - op: uppercase
  - op: strip_leading_zeros
  - op: remove_separators
  - op: regex_replace
    args: ["^INV", ""]
"#;

fn invalid(yaml: &str) -> ReceivablesError {
    parse_profile(yaml).expect_err(yaml)
}

#[test]
fn fr_inv_02_yaml_parses_the_wire_doc_example() {
    let p = parse_profile(WIRE_DOC_EXAMPLE).expect("valid");
    assert_eq!(
        p.customer(),
        &CustomerId::new(CustomerKind::Ein, "123456789").expect("id")
    );
    assert_eq!(p.version(), ProfileVersion::new(3));
    let ops: Vec<TransformOp> = p.transforms().iter().map(|t| t.op).collect();
    assert_eq!(
        ops,
        vec![
            TransformOp::Trim,
            TransformOp::Uppercase,
            TransformOp::StripLeadingZeros,
            TransformOp::RemoveSeparators,
            TransformOp::RegexReplace
        ]
    );
    assert_eq!(
        p.transforms()[4].args,
        vec!["^INV".to_string(), String::new()]
    );
    assert_eq!(p.patterns().len(), 1);
    assert_eq!(p.patterns()[0].source(), "^INV");
}

#[test]
fn fr_inv_02_yaml_profile_normalizes_like_the_domain_profile() {
    let p = parse_profile(WIRE_DOC_EXAMPLE).expect("valid");
    let n = p
        .normalize_ref(&CustomerInvoiceRef::new("  inv-2024/0001 ").expect("ref"))
        .expect("normalized");
    assert_eq!(n.as_str(), "20240001");
}

#[test]
fn fr_inv_02_yaml_duns_customer_and_empty_transforms() {
    let p =
        parse_profile("customer_id: \"D987654321\"\nversion: 1\ntransforms: []\n").expect("valid");
    assert_eq!(
        p.customer(),
        &CustomerId::new(CustomerKind::Duns, "987654321").expect("id")
    );
    assert!(p.transforms().is_empty());
}

#[test]
fn fr_inv_02_yaml_unknown_op_fails_at_load_with_unknown_transform() {
    let err = invalid("customer_id: \"E123456789\"\nversion: 1\ntransforms:\n  - op: lowercase\n");
    assert_eq!(err, ReceivablesError::UnknownTransform);
    assert_eq!(err.code(), "receivables.unknown_transform");
    let err = invalid("customer_id: \"E123456789\"\nversion: 1\ntransforms:\n  - op: Trim\n");
    assert_eq!(err, ReceivablesError::UnknownTransform);
}

#[test]
fn fr_inv_02_yaml_unknown_keys_fail_at_load_with_invalid_profile() {
    let cases = [
        // unknown top-level key
        "customer_id: \"E123456789\"\nversion: 1\ntransforms: []\nowner: me\n",
        // unknown key inside a transform
        "customer_id: \"E123456789\"\nversion: 1\ntransforms:\n  - op: trim\n    note: x\n",
        // misspelled key
        "customer_id: \"E123456789\"\nversion: 1\ntransform: []\n",
    ];
    for yaml in cases {
        assert_eq!(invalid(yaml), ReceivablesError::InvalidProfile, "{yaml}");
    }
}

#[test]
fn fr_inv_02_yaml_argument_rules_are_enforced_through_the_domain_constructor() {
    let cases = [
        "transforms:\n  - op: trim\n    args: [\"x\"]\n",
        "transforms:\n  - op: regex_replace\n",
        "transforms:\n  - op: regex_replace\n    args: [\"a\"]\n",
        "transforms:\n  - op: regex_replace\n    args: [\"a\", \"b\", \"c\"]\n",
        "transforms:\n  - op: regex_replace\n    args: [\"(\", \"\"]\n",
        "transforms:\n  - op: regex_replace\n    args: [\"(?<=a)b\", \"\"]\n",
    ];
    for tail in cases {
        let yaml = format!("customer_id: \"E123456789\"\nversion: 1\n{tail}");
        assert_eq!(invalid(&yaml), ReceivablesError::InvalidProfile, "{tail}");
    }
}

#[test]
fn fr_inv_02_yaml_trim_with_empty_args_list_is_accepted() {
    let yaml = "customer_id: \"E123456789\"\nversion: 1\ntransforms:\n  - op: trim\n    args: []\n";
    assert!(parse_profile(yaml).is_ok());
}

#[test]
fn fr_inv_02_yaml_missing_required_keys_and_bad_values_fail() {
    let cases = [
        "version: 1\ntransforms: []\n",
        "customer_id: \"E123456789\"\ntransforms: []\n",
        "customer_id: \"X123456789\"\nversion: 1\ntransforms: []\n",
        "customer_id: \"E12345678\"\nversion: 1\ntransforms: []\n",
        "customer_id: \"E1234567890\"\nversion: 1\ntransforms: []\n",
        "customer_id: \"E12345678a\"\nversion: 1\ntransforms: []\n",
        "customer_id: \"e123456789\"\nversion: 1\ntransforms: []\n",
        "customer_id: \"E123456789\"\nversion: 0\ntransforms: []\n",
        "customer_id: \"E123456789\"\nversion: -1\ntransforms: []\n",
        "customer_id: \"E123456789\"\nversion: \"one\"\ntransforms: []\n",
        "customer_id: \"E123456789\"\nversion: 1.5\ntransforms: []\n",
        "customer_id: \"E123456789\"\nversion: 1\ntransforms: nope\n",
        "",
        "- just\n- a\n- list\n",
        "customer_id: [unclosed\n",
    ];
    for yaml in cases {
        assert!(parse_profile(yaml).is_err(), "{yaml:?}");
    }
}

#[test]
fn fr_inv_02_yaml_load_profile_reads_a_file_and_checks_its_name() {
    let p = load_profile(&fixtures("ok/retailer-a@3.yaml")).expect("valid");
    assert_eq!(p.version(), ProfileVersion::new(3));
    assert_eq!(p, parse_profile(WIRE_DOC_EXAMPLE).expect("same content"));
}

#[test]
fn fr_inv_02_yaml_load_profile_rejects_bad_file_names_and_mismatched_versions() {
    for name in [
        "files/mismatch@2.yaml",
        "files/Bad_Name@3.yaml",
        "files/noversion.yaml",
        "files/zero@0.yaml",
    ] {
        let err = load_profile(&fixtures(name)).expect_err(name);
        assert_eq!(err, ReceivablesError::InvalidProfile, "{name}");
    }
    assert!(load_profile(&fixtures("files/does-not-exist@1.yaml")).is_err());
}

#[test]
fn fr_inv_02_yaml_load_dir_returns_profiles_in_file_name_order() {
    let all = load_dir(&fixtures("ok")).expect("valid dir");
    assert_eq!(all.len(), 2);
    // acme-corp@1.yaml sorts before retailer-a@3.yaml
    assert_eq!(all[0].version(), ProfileVersion::new(1));
    assert_eq!(all[1].version(), ProfileVersion::new(3));
}

#[test]
fn fr_inv_02_yaml_load_dir_fails_when_any_file_is_invalid() {
    let err = load_dir(&fixtures("bad_dir")).expect_err("broken profile stops the load");
    assert_eq!(err, ReceivablesError::UnknownTransform);
    assert!(load_dir(&fixtures("no-such-dir")).is_err());
}

#[test]
fn fr_inv_02_repo_config_normalization_directory_loads() {
    // config/normalization/ is owned by lane L1a and holds at least one valid profile; every file name matches
    // its version
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../config/normalization");
    let all = load_dir(&dir).expect("repo profiles load");
    assert!(!all.is_empty(), "config/normalization has no profile");
}
