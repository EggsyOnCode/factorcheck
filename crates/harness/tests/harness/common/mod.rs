//! Fixtures: self-test scenario files, a small JSON Schema validator (draft 2020-12 subset used by the frozen
//! schemas; an unknown keyword panics so a schema change cannot pass silently), a canonical JSON writer.

use serde_json::Value;
use std::path::PathBuf;

pub fn tests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests")
}

pub fn scenario_yaml(name: &str) -> String {
    let path = tests_dir().join("scenarios").join(format!("{name}.yaml"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn schema(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/scenarios")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).expect("schema json")
}

pub fn yaml_to_json(yaml: &str) -> Value {
    serde_saphyr::from_str::<Value>(yaml).expect("yaml to json value")
}

pub const SELF_TESTS: [&str; 4] = [
    "st01-happy-path",
    "st02-double-sale",
    "st03-inflated-invoice",
    "st04-lifecycle",
];

/// 2026-03-02T10:00:00Z in epoch milliseconds.
pub const MAR_2_10H_MS: i64 = 1_772_445_600_000;

/// Face amounts (minor units) of invoices INV-0001 / PO-1 for which a presentation recorded at
/// 2026-03-02T10:00:00Z exists under testdata/presentations. A replay on the real components needs a recording
/// that shows the exact amount at the scenario instant (TIME RULING: no replay faketime, no negative age), so
/// generated scenarios that replay draw their face amount from this set only.
pub const RECORDED_FACES: [i128; 6] = [100_000, 250_000, 500_000, 75_000, 333_300, 1_000_000];

// ---- JSON Schema subset ---------------------------------------------------------------------------------

pub fn validate(root: &Value, schema: &Value, value: &Value) -> Result<(), String> {
    check(root, schema, value, "$")
}

fn check(root: &Value, schema: &Value, value: &Value, at: &str) -> Result<(), String> {
    let obj = schema.as_object().expect("schema object");
    for (key, arg) in obj {
        match key.as_str() {
            "$schema" | "$id" | "title" | "default" | "$defs" | "description" => {}
            "$ref" => {
                let target = arg
                    .as_str()
                    .and_then(|r| r.strip_prefix('#'))
                    .expect("local ref");
                let resolved = root
                    .pointer(target)
                    .unwrap_or_else(|| panic!("ref {target}"));
                check(root, resolved, value, at)?;
            }
            "type" => {
                let ok = match arg.as_str().expect("type name") {
                    "object" => value.is_object(),
                    "array" => value.is_array(),
                    "string" => value.is_string(),
                    "boolean" => value.is_boolean(),
                    "integer" => value.is_i64() || value.is_u64(),
                    other => panic!("unsupported type {other}"),
                };
                if !ok {
                    return Err(format!("{at}: expected {arg}, got {value}"));
                }
            }
            "const" => {
                if value != arg {
                    return Err(format!("{at}: expected const {arg}, got {value}"));
                }
            }
            "enum" => {
                if !arg.as_array().expect("enum").contains(value) {
                    return Err(format!("{at}: {value} not in {arg}"));
                }
            }
            "pattern" => {
                let re = regex::Regex::new(arg.as_str().expect("pattern")).expect("regex");
                match value.as_str() {
                    Some(s) if re.is_match(s) => {}
                    _ => return Err(format!("{at}: {value} does not match {arg}")),
                }
            }
            "minLength" | "maxLength" => {
                let n = value
                    .as_str()
                    .map(|s| s.chars().count() as u64)
                    .unwrap_or(0);
                let lim = arg.as_u64().expect("limit");
                if (key == "minLength" && n < lim) || (key == "maxLength" && n > lim) {
                    return Err(format!("{at}: length {n} violates {key} {lim}"));
                }
            }
            "minimum" | "maximum" => {
                let n = value
                    .as_i64()
                    .ok_or_else(|| format!("{at}: not an integer"))?;
                let lim = arg.as_i64().expect("limit");
                if (key == "minimum" && n < lim) || (key == "maximum" && n > lim) {
                    return Err(format!("{at}: {n} violates {key} {lim}"));
                }
            }
            "minItems" => {
                let n = value.as_array().map(Vec::len).unwrap_or(0) as u64;
                if n < arg.as_u64().expect("limit") {
                    return Err(format!("{at}: too few items"));
                }
            }
            "required" => {
                if let Some(map) = value.as_object() {
                    for name in arg.as_array().expect("required") {
                        let name = name.as_str().expect("name");
                        if !map.contains_key(name) {
                            return Err(format!("{at}: missing {name}"));
                        }
                    }
                }
            }
            "properties" | "additionalProperties" => {
                if let Some(map) = value.as_object() {
                    let props = obj.get("properties").and_then(Value::as_object);
                    for (name, member) in map {
                        let sub = format!("{at}.{name}");
                        match props.and_then(|p| p.get(name)) {
                            Some(s) if key == "properties" => check(root, s, member, &sub)?,
                            Some(_) => {}
                            None if key == "additionalProperties" => match arg {
                                Value::Bool(false) => {
                                    return Err(format!("{sub}: unexpected member"))
                                }
                                Value::Bool(true) => {}
                                s => check(root, s, member, &sub)?,
                            },
                            None => {}
                        }
                    }
                }
            }
            "items" => {
                if let Some(items) = value.as_array() {
                    for (i, item) in items.iter().enumerate() {
                        check(root, arg, item, &format!("{at}[{i}]"))?;
                    }
                }
            }
            other => panic!("schema keyword {other} not supported by the test validator"),
        }
    }
    Ok(())
}

// ---- canonical JSON (docs/wire/canonical-json.md) ------------------------------------------------------

pub fn canonical(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => panic!("null is never used in canonical JSON"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            assert!(
                n.is_i64() || n.is_u64(),
                "canonical JSON has integers only, got {n}"
            );
            out.push_str(&n.to_string());
        }
        Value::String(s) => {
            out.push('"');
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                    c => out.push(c),
                }
            }
            out.push('"');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(&Value::String((*k).clone()), out);
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
    }
}

// ---- report access -------------------------------------------------------------------------------------

pub fn report_value(report: &factorcheck_harness::Report) -> Value {
    serde_json::from_str(&report.to_json()).expect("report json parses")
}

pub fn strategy<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["strategies"]
        .as_array()
        .expect("strategies")
        .iter()
        .find(|s| s["strategy"] == name)
        .unwrap_or_else(|| panic!("strategy {name} in report"))
}

/// A parametric single-invoice scenario for property tests; `factors` in 1..=3, the first `sold_to` factors
/// all offer the invoice (so `sold_to >= 2` is a double sale).
pub fn generated_yaml(id: &str, face: i128, sold_to: usize, factors: usize) -> String {
    let advance = face * 8000 / 10_000;
    let mut y = format!(
        "schema_version: 1\nid: {id}\ncustomers:\n  - {{ handle: retailer-a, customer_id: E123456789, profile: \"retailer-a@3\" }}\n\
program:\n  key_epoch: 1\n  terms:\n    eligible_statuses: [approved, scheduled]\n    min_grade: A\n    advance_rate_bp: 8000\n    concentration_limit_bp: 10000\n    remittance_window_business_days: 5\n    evidence_freshness_secs: 86400\n    roll_forward_tolerance_minor: \"0\"\nfactors:\n"
    );
    for f in 0..factors {
        y.push_str(&format!("  - {{ handle: factor-{f} }}\n"));
    }
    y.push_str(&format!(
        "invoices:\n  - handle: inv-1\n    customer: retailer-a\n    customer_ref: \"INV-0001\"\n    po_no: \"PO-1\"\n    supplier_number: \"S-1\"\n    original_minor: \"{face}\"\n    approved_minor: \"{face}\"\n    status: approved\n    route: portal\n    tls: \"1.2\"\nsupplier_behavior: []\ntimeline:\n  - {{ at: \"2026-03-02T10:00:00Z\", actor: supplier, action: ingest, args: {{ invoice: inv-1, source: portal }} }}\n"
    ));
    for f in 0..sold_to.min(factors) {
        y.push_str(&format!(
            "  - {{ at: \"2026-03-02T10:0{}:00Z\", actor: factor-{f}, action: submit_offer, id: offer-{f}, args: {{ invoice: inv-1, factor: factor-{f}, face_minor: \"{face}\", advance_minor: \"{advance}\" }} }}\n",
            f + 1
        ));
    }
    for f in 0..sold_to.min(factors) {
        y.push_str(&format!(
            "  - {{ at: \"2026-03-02T10:1{}:00Z\", actor: factor-{f}, action: register, id: reg-{f}, args: {{ offer: offer-{f} }} }}\n",
            f
        ));
    }
    y
}
