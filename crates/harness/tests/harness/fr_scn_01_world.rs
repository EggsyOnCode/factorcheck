//! The replay world (FR-SCN-01, D-s4-l4wire-1, D-s4-l4wire-5): inline normalization profiles written to the node's
//! scratch directory, and the customer events that change what the portal shows. Both run on the real recording
//! tool's planner and the real composed node.

use factorcheck_harness::recorder::run;
use factorcheck_harness::run_yaml;

const HEAD: &str = "schema_version: 1\nid: world-1\ncustomers:\n  - { handle: retailer-a, customer_id: E123456789, profile: \"retailer-a@3\" }\n  - { handle: retailer-b, customer_id: E987654321, profile: \"retailer-b@1\" }\n  - { handle: retailer-c, customer_id: D123456789, profile: \"retailer-c@2\" }\n";
const TERMS: &str = "program:\n  key_epoch: 1\n  terms:\n    eligible_statuses: [approved, scheduled]\n    min_grade: A\n    advance_rate_bp: 8000\n    concentration_limit_bp: 10000\n    remittance_window_business_days: 5\n    evidence_freshness_secs: 86400\n    roll_forward_tolerance_minor: \"0\"\nfactors:\n  - { handle: factor-a }\n";

fn invoice(handle: &str, n: u32) -> String {
    format!(
        "  - handle: {handle}\n    customer: retailer-a\n    customer_ref: \"INV-000{n}\"\n    po_no: \"PO-{n}\"\n    supplier_number: \"S-1\"\n    original_minor: \"100000\"\n    approved_minor: \"100000\"\n    status: approved\n    route: portal\n    tls: \"1.2\"\n"
    )
}

#[test]
fn fr_scn_01_world_inline_profiles_and_profiles_without_transforms_are_written_for_the_node() {
    let yaml = format!(
        "{HEAD}normalization_profiles:\n  - customer_id: E987654321\n    version: 1\n    transforms:\n      - op: trim\n      - op: regex_replace\n        args: [\"^INV\\\\\\\\\", \"a\\\"b\"]\n{TERMS}invoices:\n{}supplier_behavior: []\ntimeline:\n  - {{ at: \"2026-03-02T10:00:00Z\", actor: system, action: tick, args: {{}} }}\n",
        invoice("inv-1", 1)
    );
    let report = run_yaml(&yaml)
        .expect("the node starts with an inline profile and a transform-free profile");
    assert!(report.to_json().contains("\"world-1\""));
}

#[test]
fn fr_scn_01_world_every_customer_event_plans_its_presentations() {
    let events = [
        "{ invoice: inv-1, event: approve }",
        "{ invoice: inv-1, event: schedule }",
        "{ invoice: inv-1, event: reject }",
        "{ invoice: inv-1, event: partial_pay, amount_minor: \"40000\", date: \"2026-03-03\" }",
        "{ invoice: inv-1, event: partial_pay }",
        "{ invoice: inv-1, event: pay }",
        "{ invoice: inv-1, event: credit, amount_minor: \"30000\", date: \"2026-03-03\" }",
        "{ invoice: inv-1, event: credit }",
        "{ invoice: inv-1, event: pay, amount_minor: \"100000\", date: \"2026-03-03\" }",
    ];
    for (i, event) in events.iter().enumerate() {
        let yaml = format!(
            "{HEAD}{TERMS}invoices:\n{}supplier_behavior: []\ntimeline:\n  - {{ at: \"2026-03-02T10:00:00Z\", actor: supplier, action: ingest, args: {{ invoice: inv-1, source: portal }} }}\n  - {{ at: \"2026-03-02T11:00:00Z\", actor: retailer-a, action: customer_event, args: {event} }}\n  - {{ at: \"2026-03-02T12:00:00Z\", actor: supplier, action: ingest, args: {{ invoice: inv-1, source: portal }} }}\n  - {{ at: \"2026-03-02T13:00:00Z\", actor: system, action: schedule_run, args: {{ period: {{ start: \"2026-03-01\", end: \"2026-03-05\" }} }} }}\n",
            invoice("inv-1", 1)
        );
        let file =
            std::env::temp_dir().join(format!("fr-scn-01-world-{}-{i}.yaml", std::process::id()));
        std::fs::write(&file, yaml).expect("write");
        let code = run(&["plan".to_string(), file.to_string_lossy().into_owned()]);
        let _ = std::fs::remove_file(&file);
        assert_eq!(code, 0, "{event}");
    }
}
