//! The reconciliation half of a replay: schedule a run over the real node, seal every participant's input to
//! the attested enclave key, let the node compute, then open each participant's own sealed output with its reply
//! key (FR-SCN-01, FR-REC-01, FR-REC-06, D-s4-l4wire-1). F3 and F4 are detected from what these opened outputs
//! contain, never from the harness's own truth.

use crate::runner::{money, Failure, Harness, I8Fact, OpenedAlert, Outcome};
use crate::support::derive;
use factorcheck_app::{ReconciliationService, ScheduleRun, SubmitSealedInput};
use factorcheck_domain::reconciliation::{
    CustomerSection, FactorInput, InvoiceEntry, PseudonymSecret, PurchaseEntry, ReceiptEntry,
    RunPeriod, SupplierInput,
};
use factorcheck_domain::shared::{
    Date, HexBytes, HpkePublicKey, Instant, InvoiceStatus, ParticipantId, RunId,
};
use factorcheck_enclave::{generate_keypair, HpkeOpener, HpkeSealer, Opener, Sealer};
use factorcheck_ports::{AppError, SealedInput, SealedInputKind, Signer};
use serde::Serialize;
use std::collections::BTreeMap;

const INPUT_INFO: &[u8] = b"factorcheck/sealed-input/v1";
const OUTPUT_INFO: &[u8] = b"factorcheck/sealed-output/v1";

fn bad_input() -> Failure {
    Failure::Code("reconciliation.invalid_input")
}

impl Harness {
    /// One `schedule_run` timeline entry: the whole sealed round trip. The node computes in simulated enclave
    /// mode (FR-REC-09), so the report marks the entry `simulated`.
    pub(crate) fn schedule_run(
        &mut self,
        key: String,
        label: &str,
        start: Date,
        end: Date,
    ) -> Outcome {
        let period = RunPeriod { start, end };
        self.call("ReconciliationService::schedule");
        let run = self.remote.schedule(ScheduleRun {
            idempotency_key: key.clone(),
            actor: self.supplier,
            program_id: self.program,
            period,
        })?;
        self.call("ReconciliationService::attestation");
        let attestation = self.remote.attestation()?;
        let hpke = hpke_key(attestation.document.as_slice()).ok_or_else(bad_input)?;

        // The scheduler starts collecting once the period is over (the day after `end`), and the enclave
        // verifies every proof it is sent against the clock at compute time. The scheduled entry may sit
        // earlier, so inputs and tick run at the period's close, and the supplier proves again (from the
        // recording made at that instant) where a portal proof would be stale by then (D-s4-l4wire-6).
        let entry_time = self.clock.instant();
        let closes = Instant::from_millis((i64::from(end.days()) + 1) * 86_400_000);
        if closes.millis() > entry_time.millis() {
            self.clock.set(closes);
            self.refresh_proofs()?;
        }
        let facts = self.i8_rows(label);
        let outcome = self.exchange(&key, run, period, &hpke);
        self.i8.extend(facts);
        self.clock.set(entry_time);
        outcome
    }

    /// The two sides of I8 per customer at this run (FR-REC-05): what the factors still have outstanding on
    /// the registered, open purchases of the customer's invoices, and the approved-unpaid sum of the invoices the
    /// supplier proves (the same invoices `supplier_input` sends).
    fn i8_rows(&self, label: &str) -> Vec<I8Fact> {
        let mut rows: BTreeMap<String, (i128, i128)> = BTreeMap::new();
        for (handle, inv) in &self.invoices {
            let (Some(page), Some(_)) = (self.latest_page.get(handle), self.proofs.get(handle))
            else {
                continue;
            };
            let paid = if page.paid_date.is_some() {
                page.amount_minor
            } else {
                0
            };
            rows.entry(inv.def.customer.clone()).or_default().1 +=
                (page.amount_minor - paid).max(0);
        }
        for offer in self.offers.values() {
            if !offer.registered || offer.closed {
                continue;
            }
            let Some(inv) = self.invoices.get(&offer.invoice) else {
                continue;
            };
            let received: i128 = offer.receipts.iter().map(|(_, amount)| amount).sum();
            rows.entry(inv.def.customer.clone()).or_default().0 +=
                (offer.advance - received).max(0);
        }
        rows.into_iter()
            .map(|(customer, (outstanding, approved))| I8Fact {
                run: label.to_string(),
                customer,
                outstanding_minor: outstanding,
                approved_unpaid_minor: approved,
            })
            .collect()
    }

    /// Seals every participant's input, ticks the node and opens each participant's own output.
    fn exchange(&mut self, key: &str, run: RunId, period: RunPeriod, hpke: &[u8; 32]) -> Outcome {
        let mut participants: Vec<(String, ParticipantId)> =
            vec![("supplier".to_string(), self.supplier)];
        participants.extend(self.factors.iter().map(|(h, p)| (h.clone(), p.id)));
        let mut replies: BTreeMap<ParticipantId, [u8; 32]> = BTreeMap::new();

        for (handle, id) in &participants {
            let (secret, public) = generate_keypair(&mut self.rng);
            replies.insert(*id, secret);
            let (kind, plaintext) = if handle == "supplier" {
                (
                    SealedInputKind::SupplierFacts,
                    json(&self.supplier_input(run, period)?)?,
                )
            } else {
                (
                    SealedInputKind::FactorBook,
                    json(&self.factor_input(handle, run)?)?,
                )
            };
            let mut aad = run.as_bytes().to_vec();
            aad.extend_from_slice(id.as_bytes());
            aad.push(match kind {
                SealedInputKind::FactorBook => 0x01,
                SealedInputKind::SupplierFacts => 0x02,
            });
            let sealed = HpkeSealer::new(SeededSealRng(self.rng.bytes32()))
                .seal(hpke, INPUT_INFO, &aad, &plaintext)
                .map_err(|_| bad_input())?;
            self.call("ReconciliationService::submit_input");
            self.remote.submit_input(SubmitSealedInput {
                idempotency_key: format!("{key}-input-{handle}"),
                actor: *id,
                run_id: run,
                input: SealedInput {
                    run_id: run,
                    from: *id,
                    reply_key: HpkePublicKey::from_bytes(public),
                    kind,
                    enc: HexBytes::new(sealed.enc.to_vec()),
                    ciphertext: HexBytes::new(sealed.ciphertext),
                },
            })?;
        }

        self.call("Scheduler::tick");
        self.node().tick()?;

        let mut published = true;
        for (handle, id) in &participants {
            self.call("ReconciliationService::result");
            let view = self.remote.result(run, *id)?;
            let Some(output) = view.output else {
                published = false;
                continue;
            };
            let mut aad = run.as_bytes().to_vec();
            aad.extend_from_slice(id.as_bytes());
            let secret = replies.get(id).ok_or_else(bad_input)?;
            let plain = HpkeOpener::new(*secret)
                .open(
                    OUTPUT_INFO,
                    &aad,
                    output.sealed.enc.as_slice(),
                    output.sealed.ciphertext.as_slice(),
                )
                .map_err(|_| bad_input())?;
            let parsed: serde_json::Value =
                serde_json::from_slice(&plain).map_err(|_| bad_input())?;
            let alerts = parsed
                .get("alerts")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(bad_input)?;
            for alert in alerts {
                let kind = alert
                    .get("kind")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(bad_input)?;
                let purchases = alert
                    .get("purchase_ids")
                    .and_then(serde_json::Value::as_array)
                    .map(|ids| {
                        ids.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                self.run_alerts.push(OpenedAlert {
                    recipient: handle.clone(),
                    kind: kind.to_string(),
                    purchases,
                });
            }
        }
        self.runs += 1;
        if published {
            Ok(())
        } else {
            Err(bad_input())
        }
    }

    /// The supplier's sealed facts: for each customer the invoices it ingested through the portal, as the
    /// latest recorded page shows them, with every distinct proof attached. The enclave verifies the proofs
    /// itself and uses only what they prove (D-s4-l4enclavefacts-2).
    fn supplier_input(&mut self, run: RunId, period: RunPeriod) -> Result<SupplierInput, Failure> {
        let mut sections: BTreeMap<String, CustomerSection> = BTreeMap::new();
        for (handle, inv) in &self.invoices {
            let (Some(page), Some(items)) = (self.latest_page.get(handle), self.proofs.get(handle))
            else {
                continue;
            };
            let status = InvoiceStatus::parse(&page.status).unwrap_or(InvoiceStatus::Unknown);
            let paid_page = page.paid_date.is_some();
            let approved = page.amount_minor;
            let paid = if paid_page { approved } else { 0 };
            let paid_date = page
                .paid_date
                .as_deref()
                .and_then(|d| Date::parse_iso(d).ok());
            if !sections.contains_key(&inv.def.customer) {
                sections.insert(
                    inv.def.customer.clone(),
                    CustomerSection {
                        customer: inv.customer,
                        opening_receivable: money(0)?,
                        closing_receivable: money(0)?,
                        invoices: Vec::new(),
                    },
                );
            }
            let section = sections.get_mut(&inv.def.customer).ok_or_else(bad_input)?;
            let open = (approved - paid).max(0);
            let closing = section.closing_receivable.minor() + open;
            section.closing_receivable = money(closing)?;
            section.invoices.push(InvoiceEntry {
                invoice_key: inv.key,
                status,
                approved: Some(money(approved)?),
                paid: money(paid)?,
                paid_date,
                credited: money(0)?,
                evidence: items.clone(),
            });
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&derive::<32>(
            "pseudonym-secret",
            &[self.scenario.id.as_bytes(), &self.rng.bytes32()],
        ));
        Ok(SupplierInput {
            run_id: run,
            program_id: self.program,
            participant: self.supplier,
            period,
            pseudonym_secret: PseudonymSecret::from_bytes(secret),
            customers: sections.into_values().collect(),
        })
    }

    /// A factor's sealed book: its registered, not closed purchases with their tag, face, what is still
    /// outstanding and its receipts.
    fn factor_input(&self, handle: &str, run: RunId) -> Result<FactorInput, Failure> {
        let party = self.factors.get(handle).ok_or(AppError::NotFound)?;
        let signer = party.signer.as_ref().ok_or_else(bad_input)?;
        let (pseudonym, _) = signer.identity(&self.program).map_err(|_| bad_input())?;
        let mut purchases = Vec::new();
        for (offer_id, offer) in &self.offers {
            if offer.factor != handle || !offer.registered || offer.closed {
                continue;
            }
            let Some(tag) = self.tag_of(offer_id) else {
                continue;
            };
            let received: i128 = offer.receipts.iter().map(|(_, amount)| amount).sum();
            purchases.push(PurchaseEntry {
                purchase_id: offer.purchase,
                tag,
                face: money(offer.face)?,
                outstanding: money((offer.advance - received).max(0))?,
                receipts: offer
                    .receipts
                    .iter()
                    .map(|(date, amount)| {
                        Ok(ReceiptEntry {
                            date: *date,
                            amount: money(*amount)?,
                        })
                    })
                    .collect::<Result<Vec<_>, AppError>>()?,
            });
        }
        Ok(FactorInput {
            run_id: run,
            program_id: self.program,
            participant: party.id,
            factor: pseudonym,
            purchases,
        })
    }
}

fn json<T: Serialize>(value: &T) -> Result<Vec<u8>, Failure> {
    serde_json::to_vec(value).map_err(|_| bad_input())
}

/// The enclave's HPKE public key from the simulated attestation document (`docs/wire/sealed-input.md`).
fn hpke_key(document: &[u8]) -> Option<[u8; 32]> {
    let value: serde_json::Value = serde_json::from_slice(document).ok()?;
    let hex = value.get("hpke_public_key")?.as_str()?;
    HexBytes::from_hex(hex).ok()?.as_slice().try_into().ok()
}

/// A deterministic randomness source for one seal: the harness seeds every random choice.
struct SeededSealRng([u8; 32]);

impl rand_core::RngCore for SeededSealRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut state = self.0;
        for chunk in dest.chunks_mut(32) {
            state = crate::support::sha256(&state);
            chunk.copy_from_slice(&state[..chunk.len()]);
        }
        self.0 = crate::support::sha256(&state);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for SeededSealRng {}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::RngCore;

    #[test]
    fn fr_scn_04_seal_rng_is_deterministic_per_seed_and_words_are_little_endian() {
        let mut reference = SeededSealRng([7u8; 32]);
        let mut bytes = [0u8; 12];
        reference.fill_bytes(&mut bytes);
        let mut rng = SeededSealRng([7u8; 32]);
        assert_eq!(
            rng.next_u32(),
            u32::from_le_bytes(bytes[..4].try_into().unwrap())
        );
        let mut rng = SeededSealRng([7u8; 32]);
        assert_eq!(
            rng.next_u64(),
            u64::from_le_bytes(bytes[..8].try_into().unwrap())
        );
    }

    #[test]
    fn fr_scn_04_seal_rng_try_fill_matches_fill_and_differs_by_seed() {
        let mut a = SeededSealRng([1u8; 32]);
        let mut b = SeededSealRng([1u8; 32]);
        let mut c = SeededSealRng([2u8; 32]);
        let (mut x, mut y, mut z) = ([0u8; 70], [0u8; 70], [0u8; 70]);
        a.fill_bytes(&mut x);
        b.try_fill_bytes(&mut y).expect("infallible");
        c.fill_bytes(&mut z);
        assert_eq!(x, y);
        assert_ne!(x, z);
    }

    #[test]
    fn fr_scn_04_hpke_key_reads_only_a_well_formed_32_byte_key() {
        let key = "ab".repeat(32);
        let ok = format!("{{\"hpke_public_key\":\"{key}\"}}");
        assert_eq!(hpke_key(ok.as_bytes()), Some([0xab; 32]));
        assert_eq!(hpke_key(b"not json"), None);
        assert_eq!(hpke_key(b"{}"), None);
        assert_eq!(hpke_key(b"{\"hpke_public_key\":7}"), None);
        assert_eq!(hpke_key(b"{\"hpke_public_key\":\"zz\"}"), None);
        assert_eq!(hpke_key(b"{\"hpke_public_key\":\"abcd\"}"), None);
    }
}
