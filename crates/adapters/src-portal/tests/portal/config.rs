//! FR-SRC-07: the portal adapter is configuration-driven (`docs/wire/adapter-yaml.md`, frozen). Adding a portal is
//! adding a YAML file: no code change. Unknown top-level keys fail at load (amended D-05); every load failure is
//! `SourceError::ConfigInvalid` (provisional D-s3-l3b-5; the schema names no code for load failures).
//!
//! Shipped contract (lane deliverable, `config/adapters/`): `portal-a.yaml` (adapter `portal-a`, host
//! `portal-a.test`, `paid_status_reported: true`, maps `remit_to`) and `portal-b.yaml` (adapter `portal-b`, host
//! `portal-b.test`, `paid_status_reported: false`, maps `paid_amount`), both for the mock portal JSON page of
//! `docs/wire/portal.md`: `customer_invoice_ref $.invoice_id`, `po_no $.customer_reference`, `approved_amount
//! $.amount`, `status $.status`, request path `/api/invoices/{customer_invoice_ref}`, status map
//! `pending Received, approved Approved, paid Paid, rejected Rejected`, and a normalization profile of
//! `config/normalization`.

use super::common::*;
use factorcheck_domain::shared::{Currency, CustomerInvoiceRef, InvoiceStatus};
use factorcheck_ports::error::SourceError;
use factorcheck_src_portal::PortalConfig;
use std::path::PathBuf;

/// The SRS 7.4 example, split in top-level sections so a test can drop or replace one.
fn sections() -> Vec<(&'static str, String)> {
    let s = |k: &'static str, v: &str| (k, v.to_string());
    vec![
        s("adapter", "adapter: retailer-a-portal\n"),
        s("kind", "kind: portal_zktls\n"),
        s("host", "host: supplier.retailer-a.example\n"),
        s("tls", "tls: \"1.2\"\n"),
        s(
            "request",
            "request:\n  method: GET\n  path: /api/supplier/invoices/{customer_invoice_ref}\n",
        ),
        s(
            "fields",
            "fields:\n  customer_invoice_ref: $.invoice.number\n  po_no: $.invoice.poNumber\n  approved_amount: $.invoice.approvedAmount\n  status: $.invoice.status\n  paid_amount: $.invoice.payment.amount\n  paid_date: $.invoice.payment.date\n  remit_to: $.invoice.payment.account\n",
        ),
        s(
            "status_map",
            "status_map: { RCVD: Received, APPRV: Approved, SCHED: Scheduled, PART: PartiallyPaid, PD: Paid, REJ: Rejected }\n",
        ),
        s("paid_status_reported", "paid_status_reported: true\n"),
        s("redact", "redact: [\"*\"]\n"),
        s("normalization_profile", "normalization_profile: retailer-a@3\n"),
    ]
}

fn yaml_with(replace: &[(&str, &str)], drop: &[&str], extra: &str) -> String {
    let mut out = String::new();
    for (key, block) in sections() {
        if drop.contains(&key) {
            continue;
        }
        match replace.iter().find(|(k, _)| *k == key) {
            Some((_, v)) => out.push_str(v),
            None => out.push_str(&block),
        }
    }
    out.push_str(extra);
    out
}

fn valid() -> String {
    yaml_with(&[], &[], "")
}

fn invalid(yaml: &str) {
    assert_eq!(
        PortalConfig::parse(yaml),
        Err(SourceError::ConfigInvalid),
        "must be rejected:\n{yaml}"
    );
}

#[test]
fn fr_src_07_parses_the_srs_example() {
    let c = PortalConfig::parse(&valid()).expect("valid config");
    assert_eq!(c.adapter.as_str(), "retailer-a-portal");
    assert_eq!(c.host, "supplier.retailer-a.example");
    assert_eq!(c.method, "GET");
    assert_eq!(c.path, "/api/supplier/invoices/{customer_invoice_ref}");
    assert_eq!(c.fields.len(), 7);
    assert_eq!(c.fields["approved_amount"], "$.invoice.approvedAmount");
    assert_eq!(c.fields["remit_to"], "$.invoice.payment.account");
    assert_eq!(c.status_map.len(), 6);
    assert_eq!(c.status_map["PD"], InvoiceStatus::Paid);
    assert_eq!(c.status_map["PART"], InvoiceStatus::PartiallyPaid);
    assert!(c.paid_status_reported);
    assert_eq!(c.normalization_profile, "retailer-a@3");
}

#[test]
fn fr_src_07_optional_fields_and_paid_status_reported_default() {
    let fields = "fields:\n  customer_invoice_ref: $.i\n  po_no: $.p\n  approved_amount: $.a\n  status: $.s\n";
    let yaml = yaml_with(&[("fields", fields)], &["paid_status_reported"], "");
    let c = PortalConfig::parse(&yaml).expect("minimal config");
    assert_eq!(c.fields.len(), 4);
    assert!(
        c.paid_status_reported,
        "paid_status_reported defaults to true (D-47)"
    );

    let off = yaml_with(
        &[("paid_status_reported", "paid_status_reported: false\n")],
        &[],
        "",
    );
    assert!(
        !PortalConfig::parse(&off)
            .expect("config")
            .paid_status_reported
    );
}

#[test]
fn fr_src_07_unknown_top_level_key_fails_at_load() {
    invalid(&valid().replace("redact:", "colour: red\nredact:"));
    invalid(&yaml_with(&[], &[], "surprise: 1\n"));
    invalid(&yaml_with(&[], &[], "Adapter: x\n"));
}

#[test]
fn fr_src_07_unknown_key_inside_request_or_fields_fails_at_load() {
    invalid(&valid().replace("  method: GET\n", "  method: GET\n  body: x\n"));
    invalid(&valid().replace(
        "  remit_to: $.invoice.payment.account\n",
        "  remit_to: $.invoice.payment.account\n  currency: $.invoice.currency\n",
    ));
}

#[test]
fn fr_src_07_every_required_key_is_required() {
    for key in [
        "adapter",
        "kind",
        "host",
        "tls",
        "request",
        "fields",
        "status_map",
        "redact",
        "normalization_profile",
    ] {
        invalid(&yaml_with(&[], &[key], ""));
    }
}

#[test]
fn fr_src_07_every_required_field_mapping_is_required() {
    for name in ["customer_invoice_ref", "po_no", "approved_amount", "status"] {
        let mut fields = String::from("fields:\n");
        for (n, p) in [
            ("customer_invoice_ref", "$.i"),
            ("po_no", "$.p"),
            ("approved_amount", "$.a"),
            ("status", "$.s"),
        ] {
            if n != name {
                fields.push_str(&format!("  {n}: {p}\n"));
            }
        }
        invalid(&yaml_with(&[("fields", &fields)], &[], ""));
    }
}

#[test]
fn fr_src_07_only_kind_portal_zktls_and_tls_1_2_are_supported() {
    invalid(&yaml_with(&[("kind", "kind: cxml_network\n")], &[], ""));
    invalid(&yaml_with(&[("kind", "kind: portal\n")], &[], ""));
    invalid(&yaml_with(&[("tls", "tls: \"1.3\"\n")], &[], ""));
    invalid(&yaml_with(&[("tls", "tls: \"1.1\"\n")], &[], ""));
    invalid(&yaml_with(&[("tls", "tls: tls1.2\n")], &[], ""));
}

#[test]
fn fr_src_07_redact_star_is_the_only_supported_value() {
    for bad in [
        "redact: []\n",
        "redact: [\"a\"]\n",
        "redact: [\"*\", \"b\"]\n",
        "redact: \"*\"\n",
        "redact: none\n",
    ] {
        invalid(&yaml_with(&[("redact", bad)], &[], ""));
    }
}

#[test]
fn fr_src_07_status_map_values_are_pascal_case_invoice_statuses() {
    for bad in [
        "status_map: { APPRV: approved }\n",
        "status_map: { APPRV: Bogus }\n",
        "status_map: { APPRV: PARTIALLY_PAID }\n",
        "status_map: { APPRV: 3 }\n",
    ] {
        invalid(&yaml_with(&[("status_map", bad)], &[], ""));
    }
    let all = "status_map: { a: Unknown, b: Received, c: Approved, d: Scheduled, e: PartiallyPaid, f: Paid, g: Rejected, h: Credited }\n";
    let c = PortalConfig::parse(&yaml_with(&[("status_map", all)], &[], "")).expect("all statuses");
    assert_eq!(c.status_map.len(), 8);
    assert_eq!(c.status_map["h"], InvoiceStatus::Credited);
}

#[test]
fn fr_src_07_field_paths_use_the_jsonpath_subset() {
    for bad in ["$.a[*]", "$..a", "a.b", "$.a[?(@.x)]", "$", ""] {
        let fields = format!(
            "fields:\n  customer_invoice_ref: \"{bad}\"\n  po_no: $.p\n  approved_amount: $.a\n  status: $.s\n"
        );
        invalid(&yaml_with(&[("fields", &fields)], &[], ""));
    }
}

#[test]
fn fr_src_07_request_method_and_path_are_validated() {
    invalid(&valid().replace("method: GET", "method: POST"));
    invalid(&valid().replace("method: GET", "method: get"));
    invalid(&valid().replace("path: /api", "path: api"));
    invalid(&valid().replace(
        "  path: /api/supplier/invoices/{customer_invoice_ref}\n",
        "",
    ));
    invalid(&valid().replace("{customer_invoice_ref}", "{other_variable}"));
}

#[test]
fn fr_src_07_adapter_is_a_source_id() {
    invalid(&yaml_with(&[("adapter", "adapter: \"\"\n")], &[], ""));
    invalid(&yaml_with(
        &[("adapter", &format!("adapter: {}\n", "a".repeat(65)))],
        &[],
        "",
    ));
    let ok = yaml_with(
        &[("adapter", &format!("adapter: {}\n", "a".repeat(64)))],
        &[],
        "",
    );
    assert_eq!(
        PortalConfig::parse(&ok)
            .expect("64 bytes is allowed")
            .adapter
            .as_str()
            .len(),
        64
    );
}

#[test]
fn fr_src_07_host_is_a_bare_server_name() {
    for bad in [
        "host: \"\"\n",
        "host: https://x.example\n",
        "host: x.example:8443\n",
        "host: x.example/path\n",
    ] {
        invalid(&yaml_with(&[("host", bad)], &[], ""));
    }
}

#[test]
fn fr_src_07_normalization_profile_is_slug_at_version() {
    for bad in [
        "retailer-a",
        "retailer-a@",
        "@3",
        "retailer-a@x",
        "Retailer-A@3",
        "retailer-a@0",
        "retailer a@3",
    ] {
        let line = format!("normalization_profile: \"{bad}\"\n");
        invalid(&yaml_with(&[("normalization_profile", &line)], &[], ""));
    }
}

#[test]
fn fr_src_07_empty_and_malformed_yaml_fail() {
    for bad in [
        "",
        "   \n",
        "adapter: [unclosed\n",
        "- a\n- b\n",
        "just text",
    ] {
        invalid(bad);
    }
}

#[test]
fn fr_src_07_request_path_fills_the_template_and_percent_encodes_the_reference() {
    let c = PortalConfig::parse(&valid()).expect("config");
    let path = |r: &str| c.request_path(&CustomerInvoiceRef::new(r).expect("ref"));
    assert_eq!(path("INV-1001"), "/api/supplier/invoices/INV-1001");
    assert_eq!(path("a.b_c~d-9"), "/api/supplier/invoices/a.b_c~d-9");
    assert_eq!(path("INV 1/2"), "/api/supplier/invoices/INV%201%2F2");
    assert_eq!(
        path("../x?y=1#z"),
        "/api/supplier/invoices/..%2Fx%3Fy%3D1%23z"
    );
    assert_eq!(path("Zü"), "/api/supplier/invoices/Z%C3%BC");
}

#[test]
fn fr_src_07_request_path_without_the_variable_is_used_as_written() {
    let yaml = valid().replace(
        "/api/supplier/invoices/{customer_invoice_ref}",
        "/api/status",
    );
    let c = PortalConfig::parse(&yaml).expect("config");
    assert_eq!(
        c.request_path(&CustomerInvoiceRef::new("X-1").expect("ref")),
        "/api/status"
    );
}

#[test]
fn fr_src_07_customer_comes_from_the_normalization_profile() {
    let c = PortalConfig::parse(&valid()).expect("config");
    assert_eq!(c.resolve_customer(&profiles_dir()), Ok(customer()));
}

#[test]
fn fr_src_07_missing_normalization_profile_is_config_invalid() {
    let yaml = valid().replace("retailer-a@3", "no-such-retailer@1");
    let c = PortalConfig::parse(&yaml).expect("syntax is valid");
    assert_eq!(
        c.resolve_customer(&profiles_dir()),
        Err(SourceError::ConfigInvalid)
    );
}

#[test]
fn fr_src_07_fact_mapping_carries_the_config_fields_and_status_map() {
    let c = PortalConfig::parse(&valid()).expect("config");
    let m = c.fact_mapping(customer(), Currency::Usd);
    assert_eq!(m.customer, customer());
    assert_eq!(m.currency, Currency::Usd);
    assert_eq!(m.fields, c.fields);
    assert_eq!(m.status_map, c.status_map);
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!("l3b-config-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        TempDir(dir)
    }
    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).expect("write");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn fr_src_07_load_dir_reads_yaml_files_in_file_name_order_and_ignores_other_files() {
    let dir = TempDir::new("order");
    dir.write("b.yaml", &valid().replace("retailer-a-portal", "second"));
    dir.write("a.yaml", &valid().replace("retailer-a-portal", "first"));
    dir.write("README.txt", "not a portal");
    dir.write("c.yaml.bak", "garbage: [");
    let loaded = PortalConfig::load_dir(&dir.0).expect("load");
    let names: Vec<&str> = loaded.iter().map(|c| c.adapter.as_str()).collect();
    assert_eq!(names, ["first", "second"]);
}

#[test]
fn fr_src_07_load_dir_fails_on_the_first_invalid_file_and_on_a_missing_dir() {
    let dir = TempDir::new("invalid");
    dir.write("a.yaml", &valid());
    dir.write(
        "b.yaml",
        &valid().replace("redact:", "colour: red\nredact:"),
    );
    assert_eq!(
        PortalConfig::load_dir(&dir.0),
        Err(SourceError::ConfigInvalid)
    );
    assert_eq!(
        PortalConfig::load_dir(&dir.0.join("missing")),
        Err(SourceError::ConfigInvalid)
    );
}

#[test]
fn fr_src_07_shipped_configs_define_two_portals() {
    let all = PortalConfig::load_dir(&adapters_dir()).expect("config/adapters loads");
    let by_name = |n: &str| {
        all.iter()
            .find(|c| c.adapter.as_str() == n)
            .unwrap_or_else(|| panic!("config/adapters/{n}.yaml missing"))
    };
    let (a, b) = (by_name("portal-a"), by_name("portal-b"));
    assert_eq!(a.host, "portal-a.test");
    assert_eq!(b.host, "portal-b.test");
    assert!(a.paid_status_reported);
    assert!(!b.paid_status_reported);
    assert!(a.fields.contains_key("remit_to"));
    assert!(b.fields.contains_key("paid_amount"));
    for c in [a, b] {
        assert_eq!(c.method, "GET");
        assert_eq!(c.path, "/api/invoices/{customer_invoice_ref}");
        assert_eq!(c.fields["customer_invoice_ref"], "$.invoice_id");
        assert_eq!(c.fields["po_no"], "$.customer_reference");
        assert_eq!(c.fields["approved_amount"], "$.amount");
        assert_eq!(c.fields["status"], "$.status");
        for (text, status) in [
            ("pending", InvoiceStatus::Received),
            ("approved", InvoiceStatus::Approved),
            ("paid", InvoiceStatus::Paid),
            ("rejected", InvoiceStatus::Rejected),
        ] {
            assert_eq!(
                c.status_map.get(text),
                Some(&status),
                "{} maps {text}",
                c.adapter.as_str()
            );
        }
        assert!(
            c.resolve_customer(&profiles_dir()).is_ok(),
            "{} profile resolves",
            c.adapter.as_str()
        );
    }
}

#[test]
fn fr_src_07_adding_a_portal_needs_no_code_the_adapter_source_names_no_portal() {
    let src = repo_root().join("crates/adapters/src-portal/src");
    let mut checked = 0;
    for entry in std::fs::read_dir(&src).expect("src dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read source");
        for forbidden in [
            "portal-a",
            "portal-b",
            "retailer",
            ".test\"",
            "mock-portal",
            "INV-1001",
        ] {
            assert!(
                !text.contains(forbidden),
                "{} hard-codes a portal ({forbidden}); a portal is a config file",
                path.display()
            );
        }
        checked += 1;
    }
    assert!(checked > 0, "no sources found in {}", src.display());
}
