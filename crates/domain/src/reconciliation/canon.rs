//! Canonical JSON of `RunOutput` and its alert bodies (FR-REC-10, FR-REC-06; D-28, `docs/wire/canonical-json.md`).
//!
//! Written by hand: sorted keys, no whitespace, integers only, optional members omitted. The identifiers and
//! hex strings written here never contain characters that need escaping.

use super::{AlertContent, RunOutput, RunPeriod};
use crate::shared::{PurchaseId, RatioBucket, Tag};

/// A JSON object under construction; members are sorted by key when it is rendered.
#[derive(Default)]
struct Object(Vec<(&'static str, String)>);

impl Object {
    fn put(mut self, key: &'static str, rendered: String) -> Object {
        self.0.push((key, rendered));
        self
    }

    fn text(self, key: &'static str, value: &str) -> Object {
        self.put(key, string(value))
    }

    fn render(mut self) -> String {
        self.0.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let members: Vec<String> = self
            .0
            .into_iter()
            .map(|(key, value)| format!("{}:{}", string(key), value))
            .collect();
        format!("{{{}}}", members.join(","))
    }
}

/// A JSON string per rule 4 of D-28: only `"`, `\` and control characters are escaped.
fn string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn array(items: Vec<String>) -> String {
    format!("[{}]", items.join(","))
}

fn purchase_ids(ids: &[PurchaseId]) -> String {
    let mut hex: Vec<String> = ids.iter().map(PurchaseId::to_hex).collect();
    hex.sort();
    array(hex.iter().map(|h| string(h)).collect())
}

fn bucket(bucket: &RatioBucket) -> String {
    let object = Object::default().put("index", bucket.index().to_string());
    match bucket.upper_inclusive_bp() {
        Some(upper) => object.put("upper_inclusive_bp", upper.to_string()),
        None => object,
    }
    .render()
}

fn tag(tag: &Tag) -> String {
    let value: String = tag.value().iter().map(|b| format!("{b:02x}")).collect();
    Object::default()
        .put("epoch", tag.epoch().get().to_string())
        .text("value", &value)
        .render()
}

/// Canonical JSON of one alert body.
pub(super) fn alert_json(alert: &AlertContent) -> String {
    let base = Object::default().text("kind", alert.kind().as_str());
    match alert {
        AlertContent::DuplicateRejected {
            purchase_id,
            tag: t,
            winning_leaf_index,
            inclusion_proof,
            no_release_through,
        } => {
            let proof = Object::default()
                .put("leaf_index", inclusion_proof.leaf_index.get().to_string())
                .put(
                    "path",
                    array(
                        inclusion_proof
                            .path
                            .iter()
                            .map(|n| string(&n.to_hex()))
                            .collect(),
                    ),
                )
                .put("tree_size", inclusion_proof.tree_size.get().to_string())
                .render();
            base.text("variant", "rejected")
                .text("purchase_id", &purchase_id.to_hex())
                .put("tag", tag(t))
                .put("winning_leaf_index", winning_leaf_index.get().to_string())
                .put("inclusion_proof", proof)
                .put("no_release_through", no_release_through.get().to_string())
        }
        AlertContent::DuplicateWinner {
            tag: t,
            leaf_index,
            attempted_at,
        } => base
            .text("variant", "winner")
            .put("tag", tag(t))
            .put("leaf_index", leaf_index.get().to_string())
            .put("attempted_at", attempted_at.millis().to_string()),
        AlertContent::DuplicateSupplier {
            tag: t,
            attempted_at,
        } => base
            .text("variant", "supplier")
            .put("tag", tag(t))
            .put("attempted_at", attempted_at.millis().to_string()),
        AlertContent::OverAdvance {
            customer,
            purchase_ids: ids,
            bucket: b,
        }
        | AlertContent::RemittanceBreak {
            customer,
            purchase_ids: ids,
            bucket: b,
        }
        | AlertContent::ConcentrationBreach {
            customer,
            purchase_ids: ids,
            bucket: b,
        } => base
            .text("customer", &customer.to_hex())
            .put("purchase_ids", purchase_ids(ids))
            .put("bucket", bucket(b)),
        AlertContent::RollForwardBreak {
            customer,
            bucket: b,
        } => base
            .text("customer", &customer.to_hex())
            .put("bucket", bucket(b)),
        AlertContent::EarlyRepayment {
            customer,
            purchase_ids: ids,
        }
        | AlertContent::RemittanceUnknown {
            customer,
            purchase_ids: ids,
        } => base
            .text("customer", &customer.to_hex())
            .put("purchase_ids", purchase_ids(ids)),
        AlertContent::SupplierNotice {
            customer,
            bucket: b,
            ..
        } => {
            let object = base
                .text("variant", "supplier")
                .text("customer", &customer.to_hex());
            match b {
                Some(b) => object.put("bucket", bucket(b)),
                None => object,
            }
        }
        AlertContent::UnmatchedPurchase { purchase_ids: ids } => {
            base.put("purchase_ids", purchase_ids(ids))
        }
        AlertContent::UnmatchedSupplier => base.text("variant", "supplier"),
        AlertContent::RunCompleted => base,
    }
    .render()
}

fn period(period: &RunPeriod) -> String {
    Object::default()
        .text("end", &period.end.to_iso())
        .text("start", &period.start.to_iso())
        .render()
}

/// Canonical JSON of a whole output; the alert array is sorted by the canonical bytes of each element.
pub(super) fn output_json(output: &RunOutput) -> Vec<u8> {
    let mut alerts: Vec<String> = output.alerts.iter().map(alert_json).collect();
    alerts.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Object::default()
        .put("alerts", array(alerts))
        .put("period", period(&output.period))
        .text("program_id", &output.program_id.to_hex())
        .text("recipient", &output.recipient.to_hex())
        .text("run_id", &output.run_id.to_hex())
        .put("simulated", output.simulated.to_string())
        .render()
        .into_bytes()
}
