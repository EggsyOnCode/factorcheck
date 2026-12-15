//! FR-ZK-02: the presentation discloses only the fields of the adapter's field map; everything else of the
//! request and response stays committed and hidden; credentials and cookies are never disclosed.

use super::common::*;
use factorcheck_domain::shared::{EvidenceMethod, Instant};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::verify::{EvidenceVerifier, ProofBlob};
use factorcheck_zktls::PresentationVerifier;

#[test]
fn fr_zk_02_discloses_exactly_the_mapped_fields() {
    let p = p1();
    let verifier = PresentationVerifier::new(core_mapping());
    let blob = ProofBlob {
        method: EvidenceMethod::ZkTlsPresentation,
        bytes: p.bytes.clone(),
    };
    let out = verifier
        .verify(
            &blob,
            &expectation(Instant::from_millis(now_ms()), &CORE_NAMES),
        )
        .expect("verifies");
    assert_eq!(out.facts, inv_1001_facts());
}

#[test]
fn fr_zk_02_presentation_never_contains_the_credentials() {
    let bytes = &p1().bytes;
    for secret in [
        TOKEN,
        TRACKER,
        "Bearer",
        "Authorization",
        "Cookie",
        "session=",
    ] {
        assert!(
            !contains(bytes, secret.as_bytes()),
            "presentation contains credential material {secret:?}"
        );
    }
}

#[test]
fn fr_zk_02_presentation_hides_page_values_outside_the_field_map() {
    let bytes = &p1().bytes;
    // INV-1001 shows these values, but the field map does not name them.
    for hidden in [
        "ACME PAYMENTS LLC",
        "2026-04-04",
        "currency",
        "due_date",
        "remit_to",
    ] {
        assert!(
            !contains(bytes, hidden.as_bytes()),
            "presentation contains the undisclosed text {hidden:?}"
        );
    }
}

#[test]
fn fr_zk_02_presentation_hides_the_request_line_and_headers() {
    let bytes = &p1().bytes;
    for hidden in [
        "GET /api/invoices",
        "/api/invoices",
        "HTTP/1.1",
        "Connection:",
        "Content-Length",
        "Content-Type",
    ] {
        assert!(
            !contains(bytes, hidden.as_bytes()),
            "presentation contains the undisclosed text {hidden:?}"
        );
    }
}

#[test]
fn fr_zk_02_a_field_path_matching_nothing_gives_no_presentation() {
    let e = env();
    let fields = fields(&[("status", "$.no_such_member")]);
    let err = prover()
        .prove(&request(e.portal12, HOST, "INV-1001", fields, TOKEN))
        .expect_err("path matches nothing");
    assert_eq!(
        err,
        SourceError::AmbiguousField {
            field: "status".to_string()
        }
    );
}

#[test]
fn fr_zk_02_wrong_credentials_give_no_presentation() {
    let e = env();
    let err = prover()
        .prove(&request(
            e.portal12,
            HOST,
            "INV-1001",
            core_fields(),
            "wrong-token",
        ))
        .expect_err("portal answers 401");
    assert_eq!(err, SourceError::Unavailable);
}
