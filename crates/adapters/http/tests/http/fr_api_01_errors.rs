//! FR-API-01 error mapping (D-12, D-14; `docs/api.md` sections 5 and 6): table-driven from the frozen table
//! itself, so a code added to the doc without a mapping (or the reverse) fails here.

use crate::common::*;
use factorcheck_domain::evidence::EvidenceError;
use factorcheck_domain::financing::FinancingError;
use factorcheck_domain::participants::ParticipantsError;
use factorcheck_domain::program::ProgramError;
use factorcheck_domain::receivables::ReceivablesError;
use factorcheck_domain::reconciliation::ReconciliationError;
use factorcheck_domain::registry::RegistryError;
use factorcheck_domain::shared::{DomainError, LeafIndex, MoneyError, TreeSize};
use factorcheck_http::status_for_code;
use factorcheck_ports::{AppError, PortError, SourceError, VerifyError};
use serde_json::json;

const API_DOC: &str = include_str!("../../../../../docs/api.md");

/// `(code, status)` rows of the table in section 6 of `docs/api.md`.
fn doc_table() -> Vec<(String, u16)> {
    let section = API_DOC
        .split("## 6. Transport mapping table")
        .nth(1)
        .expect("section 6")
        .split("## 7.")
        .next()
        .expect("section end");
    section
        .lines()
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            let code = cells.get(1)?.strip_prefix('`')?.strip_suffix('`')?;
            let status = cells.get(2)?.parse::<u16>().ok()?;
            Some((code.to_string(), status))
        })
        .collect()
}

#[test]
fn fr_api_01_mapping_table_parses_with_every_documented_row() {
    let table = doc_table();
    assert!(table.len() >= 80, "parsed only {} rows", table.len());
    assert!(table.contains(&("registry.duplicate_registration".to_string(), 409)));
}

#[test]
fn fr_api_01_status_for_code_matches_every_row_of_the_doc_table() {
    for (code, status) in doc_table() {
        assert_eq!(status_for_code(&code), Some(status), "{code}");
    }
}

#[test]
fn fr_api_01_status_for_code_is_none_outside_the_table() {
    for code in [
        "",
        "nope",
        "financing.unknown",
        "port.internal ",
        "PORT.INTERNAL",
        "app",
    ] {
        assert_eq!(status_for_code(code), None, "{code:?}");
    }
}

#[test]
fn fr_api_01_d12_fixed_statuses() {
    // ErrDuplicate 409, ErrStaleEvidence 422, ErrAmountMismatch 422, ErrUnsupportedTls 422, ErrConflict 409,
    // ErrInvalidTransition 409, authentication 401, authorization 403 (D-12).
    for (code, status) in [
        ("registry.duplicate_registration", 409),
        ("financing.stale_evidence", 422),
        ("financing.amount_mismatch", 422),
        ("source.unsupported_tls", 422),
        ("app.conflict", 409),
        ("financing.invalid_transition", 409),
        ("evidence.invalid_transition", 409),
        ("reconciliation.invalid_transition", 409),
        ("app.unauthenticated", 401),
        ("app.forbidden", 403),
    ] {
        assert_eq!(status_for_code(code), Some(status), "{code}");
    }
}

fn domain_errors() -> Vec<AppError> {
    let mut v: Vec<AppError> = vec![
        ProgramError::DuplicateMember.into(),
        ProgramError::UnknownMember.into(),
        ProgramError::PseudonymRoleMismatch.into(),
        EvidenceError::InvalidTransition.into(),
        ReceivablesError::StatusRegression.into(),
        ReceivablesError::InvoiceRejected.into(),
        ReceivablesError::EvidenceGradeTooLow.into(),
        ReceivablesError::CustomerMismatch.into(),
        ReceivablesError::UnknownTransform.into(),
        ReceivablesError::InvalidProfile.into(),
        ReceivablesError::InvalidNormalizedReference.into(),
        RegistryError::DuplicateRegistration {
            winning_leaf_index: LeafIndex::new(4),
            tree_size: TreeSize::new(9),
        }
        .into(),
        RegistryError::UnknownRegistration.into(),
        RegistryError::AlreadyReleased.into(),
        RegistryError::ReleaseTagMismatch.into(),
        RegistryError::EpochMismatch.into(),
        RegistryError::InvalidProof.into(),
        RegistryError::AnchorNotMonotonic.into(),
        RegistryError::UniquenessViolated.into(),
        ReconciliationError::InvalidTransition.into(),
        ReconciliationError::InvalidInput.into(),
        ReconciliationError::ConsentNotAllowed.into(),
        ParticipantsError::AnchorAddressRoleMismatch.into(),
        FinancingError::AmountMismatch.into(),
        FinancingError::IneligibleStatus.into(),
        FinancingError::StaleEvidence.into(),
        FinancingError::GradeBelowMinimum.into(),
        FinancingError::AdvanceExceedsRate.into(),
        FinancingError::ConcentrationExceeded.into(),
        FinancingError::RegistrationMismatch.into(),
        FinancingError::InvalidTransition.into(),
        FinancingError::NotSettleable.into(),
        DomainError::Money(MoneyError::Negative).into(),
        DomainError::Money(MoneyError::CurrencyMismatch).into(),
        DomainError::Money(MoneyError::Overflow).into(),
        DomainError::Money(MoneyError::DivisionByZero).into(),
    ];
    for d in [
        DomainError::InvalidCustomerId,
        DomainError::InvalidReference,
        DomainError::InvalidBasisPoints,
        DomainError::InvalidDate,
        DomainError::InvalidLength,
        DomainError::InvalidHex,
        DomainError::UnknownVariant,
        DomainError::InvalidValue,
    ] {
        v.push(d.into());
    }
    for p in [
        PortError::NotFound,
        PortError::Conflict,
        PortError::Unavailable,
        PortError::Timeout,
        PortError::Integrity,
        PortError::RateLimited,
        PortError::IntentRejected,
        PortError::UnknownEpoch,
        PortError::InvalidArgument,
        PortError::Internal,
    ] {
        v.push(p.into());
    }
    for s in [
        SourceError::UnsupportedTls,
        SourceError::AmbiguousField { field: "f".into() },
        SourceError::RejectedField { field: "f".into() },
        SourceError::UnmappedStatus,
        SourceError::UnknownPeppolCode,
        SourceError::TooManyDecimals { field: "f".into() },
        SourceError::Malformed,
        SourceError::UnsupportedSchemaVersion,
        SourceError::ConfigInvalid,
        SourceError::Unavailable,
    ] {
        v.push(s.into());
    }
    for e in [
        VerifyError::MalformedProof,
        VerifyError::NotarySignatureInvalid,
        VerifyError::SignatureInvalid,
        VerifyError::ServerNameMismatch,
        VerifyError::SessionStale,
        VerifyError::FieldsMismatch,
        VerifyError::UnsupportedTls,
        VerifyError::AttestationChainInvalid,
        VerifyError::PcrMismatch,
        VerifyError::UserDataBindingMismatch,
        VerifyError::SimulatedNotAccepted,
        VerifyError::OutputSignatureInvalid,
    ] {
        v.push(e.into());
    }
    v.extend([
        AppError::Conflict,
        AppError::Unauthenticated,
        AppError::Forbidden,
        AppError::NotFound,
        AppError::IdempotencyKeyReuse,
        AppError::InvalidRequest,
    ]);
    v
}

#[test]
fn fr_api_01_every_app_error_code_is_in_the_table() {
    let table = doc_table();
    for e in domain_errors() {
        assert!(
            table.iter().any(|(c, _)| c == e.code()),
            "{} not in docs/api.md",
            e.code()
        );
        assert!(status_for_code(e.code()).is_some(), "{} unmapped", e.code());
    }
}

#[test]
fn fr_api_01_every_app_error_renders_its_mapped_status_and_error_body() {
    for e in domain_errors() {
        let w = World::new();
        w.fake.fail_with(e.clone());
        let r = w.get(&w.factor, &format!("/v1/purchases/{}", purchase_hex()));
        let want = status_for_code(e.code()).expect("mapped");
        assert_eq!(r.status, want, "{}", e.code());
        let b = json_body(&r);
        assert_eq!(b["error"]["code"], json!(e.code()), "{}", e.code());
        assert!(
            b["error"]["message"]
                .as_str()
                .is_some_and(|m| !m.is_empty()),
            "{}",
            e.code()
        );
        assert!(b["error"]["details"].is_object(), "{}", e.code());
        assert_eq!(
            b.as_object().expect("object").len(),
            1,
            "only the error member"
        );
    }
}

#[test]
fn fr_api_01_details_are_empty_except_for_duplicate_registration() {
    for e in domain_errors() {
        if matches!(
            e,
            AppError::Registry(RegistryError::DuplicateRegistration { .. })
        ) {
            continue;
        }
        let w = World::new();
        w.fake.fail_with(e.clone());
        let r = w.get(&w.factor, &format!("/v1/purchases/{}", purchase_hex()));
        assert_eq!(json_body(&r)["error"]["details"], json!({}), "{}", e.code());
    }
}

#[test]
fn fr_api_01_duplicate_registration_is_409_with_winning_leaf_and_tree_size() {
    let w = World::new();
    w.fake.fail_with(
        RegistryError::DuplicateRegistration {
            winning_leaf_index: LeafIndex::new(4),
            tree_size: TreeSize::new(9),
        }
        .into(),
    );
    let body = json!({"tag": {"value": hex(&[0x55; 32]), "epoch": 1}});
    let r = w.post(
        &w.factor,
        &format!("/v1/purchases/{}/registrations", purchase_hex()),
        &body,
        "k-dup",
    );
    assert_eq!(r.status, 409);
    let b = json_body(&r);
    assert_eq!(b["error"]["code"], json!("registry.duplicate_registration"));
    assert_eq!(
        b["error"]["details"],
        json!({"winning_leaf_index": 4, "tree_size": 9})
    );
}

#[test]
fn fr_api_01_error_messages_never_carry_request_secrets_or_amounts() {
    // NFR-05: the message is fixed human text, not an echo of the request.
    let w = World::new();
    w.fake.fail_with(FinancingError::AmountMismatch.into());
    let body = json!({
        "factor": w.factor.id_hex(), "invoice_key": hex(&[0x12; 32]), "face": money("123456790"),
        "requested_advance": money("98765432"), "evidence_ids": [evidence_hex()],
    });
    let r = w.post(
        &w.factor,
        &format!("/v1/programs/{}/offers", program_hex()),
        &body,
        "k-off",
    );
    assert_eq!(r.status, 422);
    let text = String::from_utf8(r.body.clone()).expect("utf8");
    for needle in [
        "123456790",
        "98765432",
        &hex(&[0x12; 32]),
        &w.factor.public_hex(),
    ] {
        assert!(!text.contains(needle), "response leaks {needle}");
    }
}

#[test]
fn fr_api_01_tag_log_port_failures_use_the_same_error_body() {
    let w = World::new();
    *w.log.fail.lock().expect("fail") = Some(PortError::Unavailable);
    let r = w.public_get(&format!("/v1/programs/{}/log/head", program_hex()));
    assert_eq!(r.status, 503);
    assert_eq!(error_code(&r), "port.unavailable");
    *w.log.fail.lock().expect("fail") = Some(PortError::NotFound);
    let r = w.public_get(&format!(
        "/v1/programs/{}/log/leaves?from=0&to=1",
        program_hex()
    ));
    assert_eq!(r.status, 404);
    assert_eq!(error_code(&r), "port.not_found");
}

#[test]
fn fr_api_01_rejected_offer_is_the_error_response() {
    // D-06: the purchase exists in state rejected, the response is the error.
    for (e, code) in [
        (FinancingError::AmountMismatch, "financing.amount_mismatch"),
        (
            FinancingError::IneligibleStatus,
            "financing.ineligible_status",
        ),
    ] {
        let w = World::new();
        w.fake.fail_with(e.into());
        let body = json!({
            "factor": w.factor.id_hex(), "invoice_key": hex(&[0x12; 32]), "face": money("1000"),
            "requested_advance": money("800"), "evidence_ids": [evidence_hex()],
        });
        let r = w.post(
            &w.factor,
            &format!("/v1/programs/{}/offers", program_hex()),
            &body,
            "k-off",
        );
        assert_eq!(r.status, 422);
        assert_eq!(error_code(&r), code);
    }
}
