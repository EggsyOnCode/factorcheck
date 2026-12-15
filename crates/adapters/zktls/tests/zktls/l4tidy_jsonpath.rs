//! Lane L4tidy: the strict JSON scanner behind FR-ZK-02 field location (coverage of the escape, number,
//! literal, container and depth rules, and the hostile-input behaviour of FR-ZK-03's inputs).

use factorcheck_ports::error::SourceError;
use factorcheck_zktls::jsonpath::{JsonPath, Step};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn locate(path: &str, body: &[u8]) -> Result<Vec<u8>, SourceError> {
    JsonPath::parse(path)
        .expect("path parses")
        .locate(body, "f")
        .map(|r| body[r].to_vec())
}

fn ambiguous() -> SourceError {
    SourceError::AmbiguousField {
        field: "f".to_string(),
    }
}

#[test]
fn fr_zk_02_jsonpath_string_escapes_are_accepted_and_left_as_written() {
    let body = br#"{"a":"x\ny\u00e9\"q\\ \/ \b\f\r\t\ud800"}"#;
    assert_eq!(
        locate("$.a", body).unwrap(),
        br#"x\ny\u00e9\"q\\ \/ \b\f\r\t\ud800"#
    );
}

#[test]
fn fr_zk_02_jsonpath_bad_strings_are_malformed() {
    for (label, body) in [
        ("unknown escape", &br#"{"a":"\q"}"#[..]),
        ("short unicode escape", br#"{"a":"\u12"}"#),
        ("non-hex unicode escape", br#"{"a":"\uZZZZ"}"#),
        ("truncated unicode escape", br#"{"a":"\u12"#),
        ("backslash at the end", b"{\"a\":\"\\"),
        ("unterminated string", br#"{"a":"abc"#),
        ("raw control character", b"{\"a\":\"x\x01y\"}"),
        ("raw newline", b"{\"a\":\"x\ny\"}"),
        ("unquoted key", br#"{a:"x"}"#),
        ("single quotes", b"{'a':'x'}"),
    ] {
        assert_eq!(locate("$.a", body), Err(SourceError::Malformed), "{label}");
    }
}

#[test]
fn fr_zk_02_jsonpath_literals_and_numbers() {
    for (text, ok) in [
        ("true", true),
        ("false", true),
        ("0", true),
        ("-0", true),
        ("7", true),
        ("-12", true),
        ("1.5", true),
        ("0.25", true),
        ("1e5", true),
        ("1E5", true),
        ("1e+5", true),
        ("1e-5", true),
        ("1.5e-3", true),
        ("-", false),
        ("-a", false),
        ("1.", false),
        ("1.e5", false),
        ("1e", false),
        ("1e+", false),
        ("1e-", false),
        ("+1", false),
        (".5", false),
        ("01", false),
        ("tru", false),
        ("fals", false),
        ("nul", false),
        ("True", false),
        ("NaN", false),
        ("0x10", false),
    ] {
        let body = format!("{{\"a\":{text}}}");
        let got = locate("$.a", body.as_bytes());
        if ok {
            assert_eq!(got.unwrap(), text.as_bytes(), "{text}");
        } else {
            assert_eq!(got, Err(SourceError::Malformed), "{text}");
        }
    }
}

#[test]
fn fr_zk_02_jsonpath_empty_containers() {
    assert_eq!(
        JsonPath::parse("$.a").unwrap().locate(b"{}", "f"),
        Err(ambiguous())
    );
    assert_eq!(
        JsonPath::parse("$.a").unwrap().locate(b" { } ", "f"),
        Err(ambiguous())
    );
    for body in [&br#"{"a":{}}"#[..], br#"{"a":[]}"#, br#"{"a": [ ] }"#] {
        assert_eq!(
            JsonPath::parse("$.a").unwrap().locate(body, "amount"),
            Err(SourceError::RejectedField {
                field: "amount".to_string()
            })
        );
    }
    assert_eq!(
        JsonPath::parse("$[0]").unwrap().locate(b"[]", "f"),
        Err(ambiguous())
    );
}

#[test]
fn fr_zk_02_jsonpath_broken_containers_are_malformed() {
    for body in [
        &br#"{"a" "b"}"#[..],
        br#"{"a":1 "b":2}"#,
        br#"{"a":1,}"#,
        br#"{"a":1,,"b":2}"#,
        br#"{1:2}"#,
        br#"{"a":[1}"#,
        br#"{"a":[1 2]}"#,
        br#"{"a":[1,]}"#,
        b"{",
        b"[",
        b"{\"a\"",
        b"{\"a\":",
        b"{\"a\":1",
        br#"[1,2"#,
        b"}",
        b"]",
        b"{\"a\":1}{\"a\":2}",
    ] {
        assert_eq!(locate("$.a", body), Err(SourceError::Malformed), "{body:?}");
    }
}

#[test]
fn fr_zk_02_jsonpath_non_utf8_body_is_malformed() {
    assert_eq!(
        locate("$.a", b"{\"a\":\"\xff\xfe\"}"),
        Err(SourceError::Malformed)
    );
}

#[test]
fn fr_zk_02_jsonpath_whitespace_around_tokens_is_allowed() {
    let body = b" \t\r\n{ \"a\" \t: \n\"v\" ,\r\n \"b\" : [ 1 , 2 ] } \n";
    assert_eq!(locate("$.a", body).unwrap(), b"v");
    assert_eq!(locate("$.b[1]", body).unwrap(), b"2");
}

#[test]
fn fr_zk_02_jsonpath_nesting_depth_is_bounded() {
    let nested = |n: usize| {
        let mut body = "[".repeat(n);
        body.push_str(r#"{"a":"v"}"#);
        body.push_str(&"]".repeat(n));
        let path = format!("${}.a", "[0]".repeat(n));
        (path, body)
    };
    let (path, body) = nested(40);
    assert_eq!(locate(&path, body.as_bytes()).unwrap(), b"v");
    for n in [65, 200, 5000] {
        let (path, body) = nested(n);
        assert_eq!(
            locate(&path, body.as_bytes()),
            Err(SourceError::Malformed),
            "depth {n}"
        );
    }
}

#[test]
fn fr_zk_02_jsonpath_step_kind_must_match_the_node_kind() {
    assert_eq!(locate("$.a[0]", br#"{"a":{"b":"x"}}"#), Err(ambiguous()));
    assert_eq!(locate("$.a.b", br#"{"a":["x"]}"#), Err(ambiguous()));
    assert_eq!(locate("$[0]", br#"{"a":"x"}"#), Err(ambiguous()));
    assert_eq!(locate("$.a", br#"["x"]"#), Err(ambiguous()));
    assert_eq!(locate("$.a", br#""x""#), Err(ambiguous()));
}

#[test]
fn fr_zk_02_jsonpath_member_span_covers_the_key_and_array_element_span_does_not() {
    let body = br#"{"k": "v", "list":[ "e0", 5 ]}"#;
    let member = JsonPath::parse("$.k")
        .unwrap()
        .locate_member(body, "f")
        .unwrap();
    assert_eq!(&body[member.value.clone()], b"v");
    assert_eq!(&body[member.reveal], br#""k": "v""#);
    let element = JsonPath::parse("$.list[0]")
        .unwrap()
        .locate_member(body, "f")
        .unwrap();
    assert_eq!(&body[element.value.clone()], b"e0");
    assert_eq!(&body[element.reveal], br#""e0""#);
    let number = JsonPath::parse("$.list[1]")
        .unwrap()
        .locate_member(body, "f")
        .unwrap();
    assert_eq!(&body[number.value], b"5");
    assert_eq!(&body[number.reveal], b"5");
}

#[test]
fn fr_zk_02_jsonpath_last_step_and_index_overflow() {
    assert_eq!(
        JsonPath::parse("$.a.b").unwrap().last_step(),
        Some(&Step::Name("b".to_string()))
    );
    assert_eq!(
        JsonPath::parse("$.a[3]").unwrap().last_step(),
        Some(&Step::Index(3))
    );
    assert_eq!(
        JsonPath::parse("$.a[99999999999999999999999999]"),
        Err(SourceError::ConfigInvalid)
    );
}

#[test]
fn fr_zk_02_property_jsonpath_never_panics_on_arbitrary_bytes() {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 256,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[23u8; 32]),
    );
    let paths = ["$.a", "$.a.b", "$[0]", "$.a[1].b"];
    runner
        .run(
            &(
                proptest::collection::vec(proptest::num::u8::ANY, 0..96),
                0..paths.len(),
            ),
            |(bytes, which)| {
                // Any outcome is fine; the point is that hostile bytes never panic or overflow.
                let _ = JsonPath::parse(paths[which])
                    .unwrap()
                    .locate_member(&bytes, "f");
                Ok(())
            },
        )
        .expect("property");
    // And token soup built from JSON punctuation, which reaches the container and number paths.
    runner
        .run(
            &(
                proptest::string::string_regex(r#"[\[\]{}:,"\\ 0-9eE.+\-a-z]{0,48}"#).unwrap(),
                0..paths.len(),
            ),
            |(text, which)| {
                let _ = JsonPath::parse(paths[which])
                    .unwrap()
                    .locate_member(text.as_bytes(), "f");
                Ok(())
            },
        )
        .expect("property");
}
