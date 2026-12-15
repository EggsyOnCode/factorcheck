//! Error mapping and rendering (`docs/api.md` sections 5 and 6; D-12, D-14).

use crate::HttpResponse;
use factorcheck_domain::registry::RegistryError;
use factorcheck_ports::AppError;
use serde_json::{json, Value};

/// The transport mapping table of `docs/api.md` section 6: HTTP status of an error code, `None` for a code
/// that is not in the table (the adapter then answers 500 `port.internal`).
pub fn status_for_code(code: &str) -> Option<u16> {
    let status = match code {
        "program.duplicate_member" => 409,
        "program.unknown_member" => 403,
        "program.pseudonym_role_mismatch" => 422,
        "evidence.invalid_transition" => 409,
        "receivables.status_regression" => 409,
        "receivables.invoice_rejected" => 409,
        "receivables.evidence_grade_too_low" => 422,
        "receivables.customer_mismatch" => 422,
        "receivables.unknown_transform" => 422,
        "receivables.invalid_profile" => 422,
        "receivables.invalid_normalized_reference" => 422,
        "registry.duplicate_registration" => 409,
        "registry.unknown_registration" => 404,
        "registry.already_released" => 409,
        "registry.release_tag_mismatch" => 422,
        "registry.epoch_mismatch" => 422,
        "registry.invalid_proof" => 422,
        "registry.anchor_not_monotonic" => 409,
        "registry.uniqueness_violated" => 500,
        "reconciliation.invalid_transition" => 409,
        "reconciliation.invalid_input" => 422,
        "reconciliation.consent_not_allowed" => 403,
        "participants.anchor_address_role_mismatch" => 422,
        "financing.amount_mismatch" => 422,
        "financing.ineligible_status" => 422,
        "financing.stale_evidence" => 422,
        "financing.grade_below_minimum" => 422,
        "financing.advance_exceeds_rate" => 422,
        "financing.concentration_exceeded" => 422,
        "financing.registration_mismatch" => 409,
        "financing.invalid_transition" => 409,
        "financing.not_settleable" => 409,
        "shared.money.negative" => 400,
        "shared.money.currency_mismatch" => 422,
        "shared.money.overflow" => 422,
        "shared.money.division_by_zero" => 422,
        "shared.invalid_customer_id" => 400,
        "shared.invalid_reference" => 400,
        "shared.invalid_basis_points" => 400,
        "shared.invalid_date" => 400,
        "shared.invalid_length" => 400,
        "shared.invalid_hex" => 400,
        "shared.unknown_variant" => 400,
        "shared.invalid_value" => 400,
        "port.not_found" => 404,
        "port.conflict" => 409,
        "port.unavailable" => 503,
        "port.timeout" => 504,
        "port.integrity" => 500,
        "port.rate_limited" => 429,
        "port.intent_rejected" => 403,
        "port.unknown_epoch" => 422,
        "port.invalid_argument" => 400,
        "port.internal" => 500,
        "source.unsupported_tls" => 422,
        "source.ambiguous_field" => 422,
        "source.rejected_field" => 422,
        "source.unmapped_status" => 422,
        "source.unknown_peppol_code" => 422,
        "source.too_many_decimals" => 422,
        "source.malformed" => 422,
        "source.unsupported_schema_version" => 422,
        "source.config_invalid" => 500,
        "source.unavailable" => 502,
        "verify.malformed_proof" => 422,
        "verify.notary_signature_invalid" => 422,
        "verify.signature_invalid" => 422,
        "verify.server_name_mismatch" => 422,
        "verify.session_stale" => 422,
        "verify.fields_mismatch" => 422,
        "verify.unsupported_tls" => 422,
        "verify.attestation_chain_invalid" => 422,
        "verify.pcr_mismatch" => 422,
        "verify.user_data_binding_mismatch" => 422,
        "verify.simulated_not_accepted" => 422,
        "verify.output_signature_invalid" => 422,
        "app.conflict" => 409,
        "app.unauthenticated" => 401,
        "app.forbidden" => 403,
        "app.not_found" => 404,
        "app.idempotency_key_reuse" => 422,
        "app.invalid_request" => 400,
        _ => return None,
    };
    Some(status)
}

/// A JSON response with `Content-Type: application/json`.
pub(crate) fn json_response(status: u16, value: &Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: serde_json::to_vec(value).unwrap_or_default(),
    }
}

/// Renders an error as `{"error": {"code", "message", "details"}}` (`docs/api.md` section 5).
///
/// The message is derived from the code alone, so it never echoes request data (NFR-05). A code outside the
/// table is a bug and answers 500 `port.internal`.
pub(crate) fn error_response(err: &AppError) -> HttpResponse {
    let (code, status) = match status_for_code(err.code()) {
        Some(status) => (err.code(), status),
        None => ("port.internal", 500),
    };
    let details = match err {
        AppError::Registry(RegistryError::DuplicateRegistration {
            winning_leaf_index,
            tree_size,
        }) => json!({"winning_leaf_index": winning_leaf_index, "tree_size": tree_size}),
        _ => json!({}),
    };
    let message = code.replace(['.', '_'], " ");
    json_response(
        status,
        &json!({"error": {"code": code, "message": message, "details": details}}),
    )
}
