//! L4cxml, zkTLS part: FR-ZK-01, FR-ZK-02, FR-ZK-03 and FR-SRC-06 for a cXML network (D-s4-l4cxml-1 to -4).
//!
//! Expected API (scaffold committed by the test author): `Prover::prove_document(&DocumentRequest)` and
//! `DocumentVerifier::{new(roots_pem), verify(presentation, &notary_key, host, now, freshness)}` returning
//! `VerifiedDocument { server_name, session_time, body }`. Disclosure (D-s4-l4cxml-1): exactly ONE received
//! range, the response body from its first byte to the last byte of the received transcript, and nothing of the
//! request; the verifier accepts no other layout (`VerifyError::FieldsMismatch`), and neither side lets a body
//! that contains a credential element through. Every presentation below is real: real notary, real MPC-TLS
//! session with the mock cXML network, and for the attacks an adversarial prover signed by the real notary.

use super::common::{env, now_ms, p1, HOST as PORTAL_HOST};
use super::cxml_support::*;
use factorcheck_domain::shared::{Ed25519PublicKey, Instant};
use factorcheck_mock_portal::certs::Ca;
use factorcheck_ports::error::{SourceError, VerifyError};
use factorcheck_zktls::{DocumentVerifier, CREDENTIAL_ELEMENTS};
use std::net::SocketAddr;

const DAY_MS: i64 = 86_400_000;

fn served(name: &str) -> Vec<u8> {
    documents()
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap_or_else(|| panic!("document {name}"))
        .1
        .into_bytes()
}

/// Start of the response body in a received transcript.
fn body_start(received: &[u8]) -> usize {
    find(received, b"\r\n\r\n") + 4
}

// ---- FR-ZK-01 -----------------------------------------------------------------------------------------------

#[test]
fn fr_zk_01_cxml_notarizes_the_authenticated_session_and_proves_the_document() {
    let bytes = honest("INV-1001.xml");
    assert!(!bytes.is_empty());
    let out = verify(&bytes).expect("verifies");
    assert_eq!(out.server_name, HOST);
    assert_eq!(
        out.body,
        served("INV-1001.xml"),
        "the proven body, byte for byte"
    );
    let at = out.session_time.millis();
    assert!(
        (now_ms() - at).abs() < 10 * 60 * 1000,
        "session time {at} is the time of the session"
    );
}

#[test]
fn fr_zk_01_cxml_a_tls13_only_network_is_unsupported_tls() {
    let n = net13();
    let err = prover(n)
        .prove_document(&request(n, "INV-1001.xml"))
        .expect_err("TLS 1.3 only");
    assert_eq!(err, SourceError::UnsupportedTls);
}

#[test]
fn fr_zk_01_cxml_an_unreachable_network_is_unavailable() {
    let n = net();
    let closed: SocketAddr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr")
    };
    let mut req = request(n, "INV-1001.xml");
    req.server_addr = closed;
    assert_eq!(
        prover(n).prove_document(&req).expect_err("nothing listens"),
        SourceError::Unavailable
    );
}

#[test]
fn fr_zk_01_cxml_a_session_the_network_refuses_is_unavailable() {
    let n = net();
    let mut req = request(n, "INV-1001.xml");
    req.credentials = vec![("Authorization".to_string(), "Bearer wrong".to_string())];
    assert_eq!(
        prover(n).prove_document(&req).expect_err("401"),
        SourceError::Unavailable,
        "a 401 page is not evidence"
    );
    let mut missing = request(n, "no-such-document.xml");
    missing.credentials = credentials();
    assert_eq!(
        prover(n).prove_document(&missing).expect_err("404"),
        SourceError::Unavailable
    );
}

#[test]
fn fr_zk_01_cxml_requests_other_than_a_clean_get_are_config_invalid() {
    let n = net();
    for edit in [
        (|r: &mut factorcheck_zktls::DocumentRequest| r.method = "POST".to_string())
            as fn(&mut factorcheck_zktls::DocumentRequest),
        |r| r.path = "documents/INV-1001.xml".to_string(),
        |r| r.path = "/documents/a b".to_string(),
        |r| r.path = "/documents/x\r\nX-Injected: 1".to_string(),
        |r| r.server_name = "cxml.test\r\nX: y".to_string(),
        |r| r.credentials = vec![("Bad:Name".to_string(), "v".to_string())],
        |r| r.credentials = vec![("X".to_string(), "v\r\nInjected: 1".to_string())],
    ] {
        let mut req = request(n, "INV-1001.xml");
        edit(&mut req);
        assert_eq!(
            prover(n).prove_document(&req).expect_err("invalid"),
            SourceError::ConfigInvalid
        );
    }
}

// ---- FR-ZK-02 -------------------------------------------------------------------------------------------------

#[test]
fn fr_zk_02_cxml_the_presentation_never_contains_a_credential() {
    let bytes = honest("INV-1001.xml");
    for secret in [
        NET_TOKEN,
        "Bearer",
        "Authorization",
        "Cookie",
        "session=",
        "GET /documents",
        "Host:",
    ] {
        assert!(
            !contains(&bytes, secret.as_bytes()),
            "presentation contains {secret:?}"
        );
    }
}

#[test]
fn fr_zk_02_cxml_nothing_of_the_request_is_revealed_and_the_body_alone_is_revealed_whole() {
    let bytes = honest("INV-1001.xml");
    let r = revealed(&bytes, &net().ca_pem);
    assert!(
        r.sent.is_empty(),
        "no request byte is disclosed: {:?}",
        r.sent
    );
    // Undisclosed bytes come back as zeros, so the head cannot be searched: the body starts where
    // the single revealed range starts, and everything before it must be hidden (zeros).
    let body = served("INV-1001.xml");
    let start = r.received_len - body.len();
    assert!(start > 0, "the response head precedes the body");
    assert!(
        r.received_text[..start].iter().all(|b| *b == 0),
        "the response head stays hidden"
    );
    assert_eq!(
        r.received,
        vec![start..r.received_len],
        "one range: the response body to the end of the transcript"
    );
    assert_eq!(&r.received_text[start..], body.as_slice());
}

#[test]
fn fr_zk_02_cxml_every_credential_element_in_a_body_is_refused_by_the_prover() {
    let n = net();
    for name in [
        "CRED.xml",
        "CRED-SIG.xml",
        "CRED-MAC.xml",
        "CRED-NS.xml",
        "CRED-CDATA.xml",
    ] {
        let err = prover(n)
            .prove_document(&request(n, name))
            .expect_err("a body with a credential is not proved");
        assert_eq!(
            err,
            SourceError::RejectedField {
                field: "credential".to_string()
            },
            "{name}"
        );
    }
}

#[test]
fn fr_zk_02_cxml_the_credential_element_names_are_the_three_of_the_cxml_credential() {
    assert_eq!(
        CREDENTIAL_ELEMENTS,
        ["SharedSecret", "DigitalSignature", "CredentialMac"]
    );
}

// ---- FR-ZK-03 -------------------------------------------------------------------------------------------------

#[test]
fn fr_zk_03_cxml_a_wrong_notary_key_is_a_bad_signature() {
    let bytes = honest("INV-1001.xml");
    let wrong = Ed25519PublicKey::from_bytes([0x33; 32]);
    assert_eq!(
        verifier(net()).verify(
            &bytes,
            &wrong,
            HOST,
            Instant::from_millis(now_ms()),
            freshness()
        ),
        Err(VerifyError::NotarySignatureInvalid)
    );
}

#[test]
fn fr_zk_03_cxml_a_different_expected_host_is_a_server_name_mismatch() {
    let bytes = honest("INV-1001.xml");
    assert_eq!(
        verifier(net()).verify(
            &bytes,
            &notary_key(),
            "other.test",
            Instant::from_millis(now_ms()),
            freshness()
        ),
        Err(VerifyError::ServerNameMismatch)
    );
}

#[test]
fn fr_zk_03_cxml_the_chain_is_checked_against_the_verifiers_own_roots_only() {
    let bytes = honest("INV-1001.xml");
    let other = Ca::generate().expect("ca").cert_pem();
    let now = Instant::from_millis(now_ms());
    for roots in [other.as_str(), "", "not a pem"] {
        assert_eq!(
            DocumentVerifier::new(roots).verify(&bytes, &notary_key(), HOST, now, freshness()),
            Err(VerifyError::ServerNameMismatch),
            "roots {roots:?}"
        );
    }
    assert!(DocumentVerifier::new(&net().ca_pem)
        .verify(&bytes, &notary_key(), HOST, now, freshness())
        .is_ok());
}

#[test]
fn fr_zk_03_cxml_a_session_older_than_the_limit_is_stale() {
    let bytes = honest("INV-1001.xml");
    assert_eq!(
        verify_at(&bytes, Instant::from_millis(now_ms() + 2 * DAY_MS)),
        Err(VerifyError::SessionStale)
    );
    assert!(verify_at(&bytes, Instant::from_millis(now_ms())).is_ok());
}

#[test]
fn fr_zk_03_cxml_bytes_that_are_not_a_presentation_are_malformed() {
    for bytes in [
        Vec::new(),
        b"FCZKTLS1".to_vec(),
        b"not a presentation".to_vec(),
        honest("INV-1001.xml")[..64].to_vec(),
    ] {
        assert_eq!(verify(&bytes), Err(VerifyError::MalformedProof));
    }
}

#[test]
fn fr_zk_03_cxml_a_portal_presentation_with_field_spans_is_not_a_document() {
    // The JSON route discloses field spans; the document route accepts no spans at all.
    let e = env();
    let out = DocumentVerifier::new(&e.ca_pem).verify(
        &p1().bytes,
        &e.notary_key,
        PORTAL_HOST,
        Instant::from_millis(now_ms()),
        freshness(),
    );
    assert_eq!(out, Err(VerifyError::FieldsMismatch));
}

// ---- FR-SRC-06: what partial disclosure must never be able to do ----------------------------------------------

fn body_range(received: &[u8]) -> std::ops::Range<usize> {
    body_start(received)..received.len()
}

fn attack(name: &str, ranges: impl FnOnce(&[u8]) -> Vec<std::ops::Range<usize>>) -> Vec<u8> {
    evil(name, |_, received| Reveal {
        sent: vec![],
        received: ranges(received),
    })
}

#[test]
fn fr_src_06_cxml_attack_control_the_adversarial_prover_with_the_honest_layout_is_accepted() {
    // Without this control every attack below could be rejected for a reason that is not the attack.
    let bytes = attack("INV-1001.xml", |received| vec![body_range(received)]);
    let out = verify(&bytes).expect("the honest layout verifies, whoever produced it");
    assert_eq!(out.body, served("INV-1001.xml"));
}

#[test]
fn fr_src_06_cxml_attack_a_hidden_second_status_is_rejected() {
    // TWO.xml: approved, then rejected. Hiding the rejection would show the invoice as approved only.
    let bytes = attack("TWO.xml", |received| {
        let body = body_range(received);
        let second = find(received, b"type=\"rejected\"");
        let from = received[..second]
            .windows(b"<StatusUpdateRequest>".len())
            .rposition(|w| w == b"<StatusUpdateRequest>")
            .expect("second request start");
        let to = second
            + find(&received[second..], b"</StatusUpdateRequest>")
            + b"</StatusUpdateRequest>".len();
        minus(&[body], from..to)
    });
    assert_eq!(verify(&bytes), Err(VerifyError::FieldsMismatch));
}

type Hole = (&'static str, Box<dyn Fn(&[u8]) -> std::ops::Range<usize>>);

fn one(r: std::ops::Range<usize>) -> Vec<std::ops::Range<usize>> {
    std::iter::once(r).collect()
}

#[test]
fn fr_src_06_cxml_attack_a_hidden_reference_amount_or_element_inside_the_body_is_rejected() {
    // Every hole is an otherwise innocent part of the genuine message: the order reference, the amount, one
    // closing tag, a single byte. The disclosed rest must never be accepted as the whole message.
    let holes: Vec<Hole> = vec![
        (
            "the order reference",
            Box::new(|r| {
                let at = find(r, b"orderID=\"PO-77\"");
                at..at + b"orderID=\"PO-77\"".len()
            }),
        ),
        (
            "the amount",
            Box::new(|r| {
                let at = find(r, b"1250.50");
                at..at + 7
            }),
        ),
        (
            "the invoice id of the status",
            Box::new(|r| {
                let first = find(r, b"InvoiceIDInfo invoiceID=\"INV-1001\"");
                first..first + 10
            }),
        ),
        (
            "one byte in the middle",
            Box::new(|r| {
                let b = body_range(r);
                let mid = (b.start + b.end) / 2;
                mid..mid + 1
            }),
        ),
        ("the final newline", Box::new(|r| r.len() - 1..r.len())),
        (
            "the first byte of the body",
            Box::new(|r| {
                let b = body_range(r);
                b.start..b.start + 1
            }),
        ),
    ];
    for (what, hole) in holes {
        let bytes = attack("INV-1001.xml", |received| {
            minus(&[body_range(received)], hole(received))
        });
        assert_eq!(
            verify(&bytes),
            Err(VerifyError::FieldsMismatch),
            "a hidden range over {what}"
        );
    }
}

#[test]
fn fr_src_06_cxml_attack_a_hidden_comment_or_cdata_is_rejected() {
    for (what, marker_start, marker_end) in [
        ("a comment", &b"<!--"[..], &b"-->"[..]),
        ("a CDATA section", &b"<![CDATA["[..], &b"]]>"[..]),
    ] {
        let bytes = attack("NOTES.xml", |received| {
            let from = find(received, marker_start);
            let to = from + find(&received[from..], marker_end) + marker_end.len();
            minus(&[body_range(received)], from..to)
        });
        assert_eq!(
            verify(&bytes),
            Err(VerifyError::FieldsMismatch),
            "hiding {what} changes what the rest seems to say"
        );
    }
}

#[test]
fn fr_src_06_cxml_attack_a_prefix_that_hides_the_tail_is_rejected() {
    let bytes = attack("TWO.xml", |received| {
        let cut = find(received, b"<StatusUpdateRequest>");
        one(body_start(received)..cut)
    });
    assert!(verify(&bytes).is_err(), "a body that stops early");
    let bytes = attack("TWO.xml", |received| {
        let cut = received.len() - b"</Request>\n</cXML>\n".len();
        one(body_start(received)..cut)
    });
    assert_eq!(verify(&bytes), Err(VerifyError::FieldsMismatch));
}

#[test]
fn fr_src_06_cxml_attack_a_suffix_that_hides_the_start_is_rejected() {
    // Revealing from the second request on hides the invoice header and the first status.
    let bytes = attack("TWO.xml", |received| {
        let second = find(received, b"type=\"rejected\"");
        let from = received[..second]
            .windows(b"<StatusUpdateRequest>".len())
            .rposition(|w| w == b"<StatusUpdateRequest>")
            .expect("start");
        one(from..received.len())
    });
    assert!(verify(&bytes).is_err());
    let bytes = attack("INV-1001.xml", |received| {
        let from = find(received, b"<Request");
        one(from..received.len())
    });
    assert_eq!(verify(&bytes), Err(VerifyError::FieldsMismatch));
}

#[test]
fn fr_src_06_cxml_attack_revealing_more_than_the_body_is_rejected() {
    // Request bytes (the credentials!), response headers (a cookie could sit there) or the status line.
    let sent_too = evil("INV-1001.xml", |sent, received| Reveal {
        sent: one(0..sent.len()),
        received: vec![body_range(received)],
    });
    assert_eq!(verify(&sent_too), Err(VerifyError::FieldsMismatch));
    let everything = attack("INV-1001.xml", |received| one(0..received.len()));
    assert_eq!(verify(&everything), Err(VerifyError::FieldsMismatch));
    let status_line = attack("INV-1001.xml", |received| {
        let eol = find(received, b"\r\n") + 2;
        vec![0..eol, body_range(received)]
    });
    assert_eq!(verify(&status_line), Err(VerifyError::FieldsMismatch));
    let header_line = attack("INV-1001.xml", |received| {
        let at = find(received, b"Content-Length");
        vec![at..at + 10, body_range(received)]
    });
    assert_eq!(verify(&header_line), Err(VerifyError::FieldsMismatch));
}

#[test]
fn fr_src_06_cxml_attack_a_credential_that_got_disclosed_is_rejected_whatever_the_form() {
    for name in [
        "CRED.xml",
        "CRED-SIG.xml",
        "CRED-MAC.xml",
        "CRED-NS.xml",
        "CRED-CDATA.xml",
    ] {
        let bytes = attack(name, |received| vec![body_range(received)]);
        assert_eq!(
            verify(&bytes),
            Err(VerifyError::FieldsMismatch),
            "{name}: a whole, well-laid-out body that carries a credential element is not accepted"
        );
    }
}

#[test]
fn fr_src_06_cxml_attack_a_valid_presentation_cannot_be_replayed_under_another_host() {
    let bytes = honest("INV-1001.xml");
    let now = Instant::from_millis(now_ms());
    assert_eq!(
        verifier(net()).verify(&bytes, &notary_key(), "cxml2.test", now, freshness()),
        Err(VerifyError::ServerNameMismatch)
    );
}
