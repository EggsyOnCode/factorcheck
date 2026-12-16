//! L4cxml, zkTLS part, round 2: the nested-document forgery and the whole-response disclosure that closes it
//! (FR-SRC-06, FR-ZK-01, FR-ZK-02, FR-ZK-03; D-s4-l4cxml-14, PROVISIONAL, amends D-s4-l4cxml-1).
//!
//! Expected behaviour (D-s4-l4cxml-14): the presentation reveals the WHOLE received transcript as exactly ONE
//! range from byte 0 to its end, and no sent byte. `DocumentVerifier::verify` checks the HTTP framing itself from
//! byte 0: the status line is `HTTP/1.1 200`, the head ends at the FIRST empty line, there is exactly one
//! `Content-Length` whose value is the number of bytes after the head up to the transcript end, no
//! `Transfer-Encoding` or `Content-Encoding` header, and only the header names content-type, content-length,
//! connection, date, server, cache-control and last-modified (ASCII case-insensitive). The body is what follows and
//! all earlier body checks apply. Anything else is `VerifyError::FieldsMismatch`. `Prover::prove_document` refuses
//! a response with any other header with `SourceError::RejectedField { field: "header" }`.
//!
//! The attack: a genuine message echoes supplier text (a `Comments` CDATA section or XML comment) that holds a
//! complete forged invoice whose open elements match the closing tags that follow; a modified prover reveals from
//! the nested `<cXML` to the end. Every presentation below is real (real notary, real MPC-TLS session; the
//! adversary is `evil_prover.rs`).

use super::cxml_support::*;
use super::forge_docs::*;
use super::raw_net::{body as raw_body, raw, responses};
use factorcheck_domain::shared::Instant;
use factorcheck_ports::error::{SourceError, VerifyError};
use std::ops::Range;

fn served(name: &str) -> Vec<u8> {
    documents()
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap_or_else(|| panic!("document {name}"))
        .1
        .into_bytes()
}

fn whole(received: &[u8]) -> Vec<Range<usize>> {
    std::iter::once(0..received.len()).collect()
}

fn from(at: usize, received: &[u8]) -> Vec<Range<usize>> {
    std::iter::once(at..received.len()).collect()
}

fn attack_on(net: &Net, name: &str, ranges: impl FnOnce(&[u8]) -> Vec<Range<usize>>) -> Vec<u8> {
    evil_on(net, name, |_, received| Reveal {
        sent: vec![],
        received: ranges(received),
    })
}

fn verify_raw(bytes: &[u8]) -> Result<factorcheck_zktls::VerifiedDocument, VerifyError> {
    verifier(raw()).verify(
        bytes,
        &notary_key(),
        HOST,
        Instant::from_millis(super::common::now_ms()),
        freshness(),
    )
}

/// The honest presentation of a raw response (whole transcript from byte 0), whoever produced it.
fn whole_raw(name: &str) -> Vec<u8> {
    attack_on(raw(), name, whole)
}

// ---- the nested-document forgery ------------------------------------------------------------------------------

#[test]
fn fr_src_06_cxml_nested_control_genuine_messages_prove_honestly_and_say_what_they_genuinely_say() {
    for name in ["FORGE-CDATA.xml", "FORGE-COMMENT.xml", "FORGE-HEAD.xml"] {
        let out = verify(&honest(name)).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let body = String::from_utf8(out.body).expect("utf-8");
        assert_eq!(
            body.as_bytes(),
            served(name).as_slice(),
            "{name}: byte for byte"
        );
        // The forged text is only an echoed comment of the genuine message.
        assert!(body.contains(NESTED_START), "{name}");
        assert!(
            body.contains(GENUINE_PO) && body.contains(GENUINE_GROSS),
            "{name}"
        );
    }
}

/// Reveals from the nested `<cXML` to the end of the transcript; asserts first that this tail is what the
/// forgery needs (a forged invoice, an approved status, a closed document), so a rejection is the verifier's.
fn nested_tail(name: &str) -> Vec<u8> {
    attack_on(net(), name, |received| {
        let at = find(received, NESTED_START.as_bytes());
        let tail = &received[at..];
        let text = String::from_utf8_lossy(tail);
        assert!(
            text.contains(FORGED_PO) && text.contains(FORGED_GROSS),
            "{name}"
        );
        assert!(text.contains("type=\"approved\""), "{name}");
        assert!(text.ends_with("</cXML>\n"), "{name}");
        from(at, received)
    })
}

#[test]
fn fr_src_06_cxml_attack_nested_document_in_a_cdata_comment_is_rejected() {
    let bytes = nested_tail("FORGE-CDATA.xml");
    let r = revealed(&bytes, &net().ca_pem);
    assert!(r.sent.is_empty());
    assert_eq!(
        r.received.len(),
        1,
        "one range, ending at the transcript end"
    );
    assert_eq!(
        verify(&bytes),
        Err(VerifyError::FieldsMismatch),
        "a tail of the transcript that starts at a nested <cXML is not the response (forged facts accepted)"
    );
}

#[test]
fn fr_src_06_cxml_attack_nested_document_in_an_xml_comment_is_rejected() {
    let bytes = nested_tail("FORGE-COMMENT.xml");
    assert_eq!(
        verify(&bytes),
        Err(VerifyError::FieldsMismatch),
        "a tail that starts inside an XML comment of the genuine message is not the response (forged facts accepted)"
    );
}

#[test]
fn fr_src_06_cxml_attack_nested_document_behind_a_fake_http_head_is_rejected() {
    // The supplier text carries `HTTP/1.1 200 OK`, a Content-Length line and an empty line before the nested
    // document: neither the nested start nor the fake status line may be taken for the start of the response.
    let after_fake_head = nested_tail("FORGE-HEAD.xml");
    assert_eq!(
        verify(&after_fake_head),
        Err(VerifyError::FieldsMismatch),
        "revealed from the nested <cXML behind the fake head (forged facts accepted)"
    );
    let from_fake_status = attack_on(net(), "FORGE-HEAD.xml", |received| {
        from(
            find(
                received,
                b"HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: 99999",
            ),
            received,
        )
    });
    assert_eq!(verify(&from_fake_status), Err(VerifyError::FieldsMismatch));
    let from_fake_blank_line = attack_on(net(), "FORGE-HEAD.xml", |received| {
        let fake = find(received, b"Content-Length: 99999");
        from(fake + find(&received[fake..], b"\r\n\r\n") + 4, received)
    });
    assert_eq!(
        verify(&from_fake_blank_line),
        Err(VerifyError::FieldsMismatch)
    );
}

// ---- FR-ZK-02, D-s4-l4cxml-14: the whole response from byte 0 ------------------------------------------------------

#[test]
fn fr_zk_02_cxml_the_whole_response_from_byte_zero_is_revealed_and_nothing_sent() {
    let bytes = honest("INV-1001.xml");
    let r = revealed(&bytes, &net().ca_pem);
    assert!(r.sent.is_empty(), "no request byte: {:?}", r.sent);
    assert_eq!(
        r.received,
        vec![0..r.received_len],
        "one range, byte 0 to the end"
    );
    let text = String::from_utf8(r.received_text).expect("utf-8");
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "the status line is disclosed"
    );
    assert!(text.ends_with(&String::from_utf8(served("INV-1001.xml")).expect("utf-8")));
    let (head, _) = text.split_once("\r\n\r\n").expect("a head");
    for line in head.lines().skip(1) {
        let name = line.split(':').next().expect("name").to_ascii_lowercase();
        assert!(
            ["content-type", "content-length", "connection"].contains(&name.as_str()),
            "header {name} of the mock network"
        );
    }
}

#[test]
fn fr_zk_02_cxml_the_old_body_only_layout_is_rejected() {
    // D-s4-l4cxml-1 revealed the body alone; D-s4-l4cxml-14 amends that, a range that does not start at 0 is not
    // accepted whatever it contains.
    let bytes = attack_on(net(), "INV-1001.xml", |received| {
        from(find(received, b"\r\n\r\n") + 4, received)
    });
    assert_eq!(verify(&bytes), Err(VerifyError::FieldsMismatch));
}

#[test]
fn fr_zk_02_cxml_a_range_that_starts_at_one_is_rejected() {
    let bytes = attack_on(net(), "INV-1001.xml", |received| from(1, received));
    assert_eq!(verify(&bytes), Err(VerifyError::FieldsMismatch));
}

#[test]
fn fr_zk_02_cxml_a_hidden_header_or_status_line_part_is_rejected() {
    for (what, hole) in [
        (
            "the Content-Type line",
            (|r: &[u8]| {
                let at = find(r, b"Content-Type");
                at..at + find(&r[at..], b"\r\n") + 2
            }) as fn(&[u8]) -> Range<usize>,
        ),
        ("the Content-Length line", |r| {
            let at = find(r, b"Content-Length");
            at..at + find(&r[at..], b"\r\n") + 2
        }),
        ("the Connection line", |r| {
            let at = find(r, b"Connection");
            at..at + find(&r[at..], b"\r\n") + 2
        }),
        ("the status reason", |r| 9..find(r, b"\r\n")),
        ("the empty line", |r| {
            let at = find(r, b"\r\n\r\n");
            at + 2..at + 4
        }),
    ] {
        let bytes = attack_on(net(), "INV-1001.xml", |received| {
            minus(&whole(received), hole(received))
        });
        assert_eq!(
            verify(&bytes),
            Err(VerifyError::FieldsMismatch),
            "hiding {what}"
        );
    }
}

#[test]
fn fr_zk_02_cxml_a_revealed_request_byte_is_rejected_with_the_whole_response() {
    let all_sent = evil("INV-1001.xml", |sent, received| Reveal {
        sent: std::iter::once(0..sent.len()).collect(),
        received: whole(received),
    });
    assert_eq!(verify(&all_sent), Err(VerifyError::FieldsMismatch));
    let one_byte = evil("INV-1001.xml", |_, received| Reveal {
        sent: std::iter::once(0..1).collect(),
        received: whole(received),
    });
    assert_eq!(verify(&one_byte), Err(VerifyError::FieldsMismatch));
}

// ---- FR-ZK-03, D-s4-l4cxml-14: the framing is checked by the verifier -----------------------------------------------

#[test]
fn fr_zk_03_cxml_framing_control_a_well_framed_response_and_allowed_headers_verify() {
    for name in ["OK", "ALLOWED"] {
        let out = verify_raw(&whole_raw(name)).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(
            out.body,
            raw_body(),
            "{name}: the body after the head, byte for byte"
        );
        assert_eq!(out.server_name, HOST);
    }
}

#[test]
fn fr_zk_03_cxml_a_header_outside_the_allowlist_is_rejected() {
    for name in ["SETCOOKIE", "XHEADER", "XTOKEN"] {
        assert_eq!(
            verify_raw(&whole_raw(name)),
            Err(VerifyError::FieldsMismatch),
            "{name}: a disclosed header that is not on the allowlist (a Set-Cookie would be a leaked secret)"
        );
    }
}

#[test]
fn fr_zk_03_cxml_content_length_must_be_exactly_one_and_equal_to_the_bytes_that_follow() {
    for name in [
        "DUP-CL",
        "DUP-CL-DIFF",
        "CL-SHORT",
        "CL-LONG",
        "CL-NONE",
        "CL-NONNUM",
        "CL-PLUS",
        "CL-SPACE-COLON",
    ] {
        assert_eq!(
            verify_raw(&whole_raw(name)),
            Err(VerifyError::FieldsMismatch),
            "{name}"
        );
    }
}

#[test]
fn fr_zk_03_cxml_transfer_and_content_encodings_are_rejected() {
    for name in ["CHUNKED", "CHUNKED-CL", "GZIP"] {
        assert_eq!(
            verify_raw(&whole_raw(name)),
            Err(VerifyError::FieldsMismatch),
            "{name}"
        );
    }
}

#[test]
fn fr_zk_03_cxml_the_status_line_must_be_http_1_1_200() {
    for name in ["HTTP10", "S201", "S404"] {
        assert_eq!(
            verify_raw(&whole_raw(name)),
            Err(VerifyError::FieldsMismatch),
            "{name}"
        );
    }
}

#[test]
fn fr_zk_03_cxml_a_second_response_after_the_first_is_rejected() {
    // Each response is complete and well framed on its own; the transcript holds two.
    assert_eq!(
        verify_raw(&whole_raw("SECOND")),
        Err(VerifyError::FieldsMismatch)
    );
}

#[test]
fn fr_zk_03_cxml_every_raw_response_is_covered_by_a_test() {
    // Guards the table of raw responses: adding one without a verdict above is a test bug.
    let covered = [
        "OK",
        "ALLOWED",
        "SETCOOKIE",
        "XHEADER",
        "XTOKEN",
        "DUP-CL",
        "DUP-CL-DIFF",
        "CL-SHORT",
        "CL-LONG",
        "CL-NONE",
        "CL-NONNUM",
        "CL-PLUS",
        "CL-SPACE-COLON",
        "CHUNKED",
        "CHUNKED-CL",
        "GZIP",
        "SECOND",
        "HTTP10",
        "S201",
        "S404",
    ];
    let names: Vec<&str> = responses().into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, covered);
}

// ---- the prover refuses a header outside the allowlist ----------------------------------------------------------------

#[test]
fn fr_zk_02_cxml_the_prover_refuses_a_response_with_a_header_outside_the_allowlist() {
    let n = raw();
    for name in ["SETCOOKIE", "XHEADER", "XTOKEN"] {
        let err = prover(n)
            .prove_document(&request(n, name))
            .expect_err("a header that could carry a secret is never disclosed");
        assert_eq!(
            err,
            SourceError::RejectedField {
                field: "header".to_string()
            },
            "{name}"
        );
    }
}

#[test]
fn fr_zk_02_cxml_the_prover_proves_a_response_with_allowed_headers_whole() {
    let n = raw();
    let bytes = prover(n)
        .prove_document(&request(n, "ALLOWED"))
        .expect("allowed headers only");
    let r = revealed(&bytes, &n.ca_pem);
    assert!(r.sent.is_empty());
    assert_eq!(r.received, vec![0..r.received_len]);
    let out = verify_raw(&bytes).expect("verifies");
    assert_eq!(out.body, raw_body());
}

#[test]
fn fr_zk_02_cxml_a_credential_in_the_body_is_still_refused_by_the_prover() {
    let n = net();
    let err = prover(n)
        .prove_document(&request(n, "CRED.xml"))
        .expect_err("credential element");
    assert_eq!(
        err,
        SourceError::RejectedField {
            field: "credential".to_string()
        }
    );
}
