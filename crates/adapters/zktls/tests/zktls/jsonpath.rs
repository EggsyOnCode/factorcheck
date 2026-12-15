//! FR-ZK-02 (which bytes are disclosed) and FR-SRC-07 (JSONPath subset of docs/wire/adapter-yaml.md): `$`, then
//! `.name` steps and `[n]` indexes only; a path matching zero or several nodes is `ambiguous_field`.

use factorcheck_ports::error::SourceError;
use factorcheck_zktls::jsonpath::JsonPath;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

const DOC: &[u8] = br#"{"invoice":{"number":"INV-1","poNumber":"PO-9","items":[{"id":"x"},{"id":"y"}],"n":12,"ok":true,"neg":-3.5,"nothing":null,"nested":{"a":"deep"}}}"#;

fn located(path: &str) -> Result<Vec<u8>, SourceError> {
    let p = JsonPath::parse(path).expect("path parses");
    p.locate(DOC, "f").map(|r| DOC[r].to_vec())
}

#[test]
fn fr_zk_02_jsonpath_locates_string_values_without_the_quotes() {
    assert_eq!(located("$.invoice.number").unwrap(), b"INV-1");
    assert_eq!(located("$.invoice.poNumber").unwrap(), b"PO-9");
    assert_eq!(located("$.invoice.nested.a").unwrap(), b"deep");
}

#[test]
fn fr_zk_02_jsonpath_locates_numbers_and_booleans_as_literals() {
    assert_eq!(located("$.invoice.n").unwrap(), b"12");
    assert_eq!(located("$.invoice.ok").unwrap(), b"true");
    assert_eq!(located("$.invoice.neg").unwrap(), b"-3.5");
}

#[test]
fn fr_zk_02_jsonpath_array_index_selects_that_element() {
    assert_eq!(located("$.invoice.items[0].id").unwrap(), b"x");
    assert_eq!(located("$.invoice.items[1].id").unwrap(), b"y");
}

#[test]
fn fr_zk_02_jsonpath_missing_member_or_index_is_ambiguous_field_with_the_field_name() {
    for path in [
        "$.invoice.absent",
        "$.invoice.items[2].id",
        "$.other",
        "$.invoice.number.deeper",
    ] {
        let p = JsonPath::parse(path).expect("parses");
        assert_eq!(
            p.locate(DOC, "po_no"),
            Err(SourceError::AmbiguousField {
                field: "po_no".to_string()
            }),
            "{path}"
        );
    }
}

#[test]
fn fr_zk_02_jsonpath_duplicate_member_is_ambiguous_field() {
    let body = br#"{"a":"1","a":"2"}"#;
    let p = JsonPath::parse("$.a").expect("parses");
    assert_eq!(
        p.locate(body, "status"),
        Err(SourceError::AmbiguousField {
            field: "status".to_string()
        })
    );
}

#[test]
fn fr_zk_02_jsonpath_object_array_and_null_targets_are_rejected_fields() {
    for path in [
        "$.invoice",
        "$.invoice.items",
        "$.invoice.items[0]",
        "$.invoice.nothing",
    ] {
        let p = JsonPath::parse(path).expect("parses");
        assert_eq!(
            p.locate(DOC, "amount"),
            Err(SourceError::RejectedField {
                field: "amount".to_string()
            }),
            "{path}"
        );
    }
}

#[test]
fn fr_zk_02_jsonpath_invalid_json_is_malformed() {
    let p = JsonPath::parse("$.a").expect("parses");
    for body in [
        &b""[..],
        b"not json",
        b"{\"a\":",
        b"{\"a\":\"1\"} trailing",
        b"<html></html>",
    ] {
        assert_eq!(p.locate(body, "f"), Err(SourceError::Malformed), "{body:?}");
    }
}

#[test]
fn fr_zk_02_jsonpath_unsupported_syntax_is_config_invalid() {
    for path in [
        "",
        "$",
        "a.b",
        "$.",
        "$..a",
        "$.a..b",
        "$.a[*]",
        "$.*",
        "$.a[?(@.x)]",
        "$.a[-1]",
        "$.a[b]",
        "$.a[]",
        "$['a']",
        "$.a b",
        "$.a[0",
        "$.a]0[",
        "$.a[1:2]",
        "$.a[0][",
        ".a",
    ] {
        assert_eq!(
            JsonPath::parse(path),
            Err(SourceError::ConfigInvalid),
            "{path:?} must be rejected"
        );
    }
}

#[test]
fn fr_zk_02_jsonpath_supported_syntax_parses() {
    for path in [
        "$.a",
        "$.a.b",
        "$.a[0]",
        "$.a[10].b",
        "$.invoice.poNumber",
        "$.a[0][1]",
        "$.snake_case.kebab-case",
    ] {
        assert!(JsonPath::parse(path).is_ok(), "{path:?} must parse");
    }
}

fn runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 96,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[17u8; 32]),
    )
}

#[test]
fn fr_zk_02_property_jsonpath_range_is_exactly_the_value_in_compact_and_pretty_json() {
    let mut runner = runner();
    let value = "[A-Za-z0-9 ._-]{1,24}";
    runner
        .run(&(value, value, value), |(a, b, c)| {
            let compact = format!("{{\"k\":{{\"a\":\"{a}\",\"list\":[\"{b}\",\"{c}\"]}},\"z\":\"zz\"}}");
            let pretty = format!(
                "{{\n  \"k\": {{\n    \"a\" : \"{a}\",\n    \"list\": [ \"{b}\" ,\n \"{c}\" ]\n  }},\n  \"z\": \"zz\"\n}}\n"
            );
            for body in [compact, pretty] {
                for (path, want) in [("$.k.a", &a), ("$.k.list[0]", &b), ("$.k.list[1]", &c)] {
                    let range = JsonPath::parse(path)
                        .map_err(|e| TestCaseError::fail(format!("{e:?}")))?
                        .locate(body.as_bytes(), "f")
                        .map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
                    proptest::prop_assert_eq!(&body.as_bytes()[range], want.as_bytes());
                }
            }
            Ok(())
        })
        .expect("property");
}
