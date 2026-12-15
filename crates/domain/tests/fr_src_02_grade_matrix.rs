//! FR-SRC-02 (D-05): the grade is a pure domain function of (method, source type); adapters never set it.
//! The whole 4 x 5 matrix is checked table-driven.

use factorcheck_domain::evidence::assign_grade;
use factorcheck_domain::shared::{EvidenceGrade, EvidenceMethod, SourceType};

use EvidenceGrade::{A, B, C};
use EvidenceMethod::{EnclaveConnector, SignedMessage, Unverified, ZkTlsPresentation};
use SourceType::{Bank, CustomerNetwork, CustomerPortal, FactorBook, SupplierSystem};

#[test]
fn fr_src_02_full_matrix_table() {
    let table: [(EvidenceMethod, SourceType, EvidenceGrade); 20] = [
        (ZkTlsPresentation, CustomerPortal, A),
        (ZkTlsPresentation, CustomerNetwork, A),
        (ZkTlsPresentation, SupplierSystem, C),
        (ZkTlsPresentation, Bank, C),
        (ZkTlsPresentation, FactorBook, C),
        (EnclaveConnector, CustomerPortal, A),
        (EnclaveConnector, CustomerNetwork, A),
        (EnclaveConnector, SupplierSystem, C),
        (EnclaveConnector, Bank, C),
        (EnclaveConnector, FactorBook, C),
        (SignedMessage, CustomerPortal, A),
        (SignedMessage, CustomerNetwork, A),
        (SignedMessage, SupplierSystem, C),
        (SignedMessage, Bank, C),
        (SignedMessage, FactorBook, C),
        (Unverified, CustomerPortal, B),
        (Unverified, CustomerNetwork, B),
        (Unverified, SupplierSystem, C),
        (Unverified, Bank, C),
        (Unverified, FactorBook, C),
    ];
    for (method, source, expected) in table {
        assert_eq!(
            assign_grade(method, source),
            expected,
            "{method:?} over {source:?}"
        );
    }
}

#[test]
fn fr_src_02_unverified_customer_side_is_b_not_a() {
    assert_eq!(assign_grade(Unverified, CustomerNetwork), B);
    assert_eq!(assign_grade(Unverified, CustomerPortal), B);
}

#[test]
fn fr_src_02_supplier_system_is_always_c() {
    for method in [
        ZkTlsPresentation,
        EnclaveConnector,
        SignedMessage,
        Unverified,
    ] {
        assert_eq!(assign_grade(method, SupplierSystem), C, "{method:?}");
    }
}

#[test]
fn fr_src_02_bank_and_factor_book_are_c() {
    for method in [
        ZkTlsPresentation,
        EnclaveConnector,
        SignedMessage,
        Unverified,
    ] {
        assert_eq!(assign_grade(method, Bank), C, "{method:?}");
        assert_eq!(assign_grade(method, FactorBook), C, "{method:?}");
    }
}

#[test]
fn fr_src_02_grade_is_deterministic() {
    assert_eq!(
        assign_grade(SignedMessage, CustomerNetwork),
        assign_grade(SignedMessage, CustomerNetwork)
    );
}
