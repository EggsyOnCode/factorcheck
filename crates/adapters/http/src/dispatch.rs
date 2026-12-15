//! Maps one routed request onto its use case and renders the success body (`docs/api.md` section 4).

use crate::auth::{hex, unhex};
use crate::routes::RouteId;
use factorcheck_app::{
    ClosePurchase, ConsentToDisclose, CreateProgram, IngestSourceRecords, OpenRegistrationIntent,
    RecordReceipt, Register, RegisterParticipant, ScheduleRun, SubmitOffer, SubmitSealedInput,
};
use factorcheck_domain::financing::CloseReason;
use factorcheck_domain::reconciliation::RunPeriod;
use factorcheck_domain::shared::{
    AlertId, Date, Ed25519PublicKey, EvidenceId, Instant, InvoiceKey, KeyEpoch, LeafIndex, Money,
    Nonce, ParticipantId, ParticipantRole, ProgramId, ProgramTerms, PurchaseId, RunId, Tag,
    TreeSize,
};
use factorcheck_ports::{AppError, SealedInput, SourceRecord, TagLogStore};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::Services;

/// A successful use case result: status and optional JSON body.
pub(crate) struct Outcome {
    pub status: u16,
    pub body: Option<Value>,
}

/// Why a request produced no outcome.
pub(crate) enum Fail {
    /// The request itself is malformed (400 `app.invalid_request`); nothing ran.
    Invalid,
    /// A use case or port refused.
    App(AppError),
}

impl From<AppError> for Fail {
    fn from(e: AppError) -> Fail {
        Fail::App(e)
    }
}

impl From<factorcheck_ports::PortError> for Fail {
    fn from(e: factorcheck_ports::PortError) -> Fail {
        Fail::App(e.into())
    }
}

fn created(body: Value) -> Result<Outcome, Fail> {
    Ok(Outcome {
        status: 201,
        body: Some(body),
    })
}

fn ok(body: Value) -> Result<Outcome, Fail> {
    Ok(Outcome {
        status: 200,
        body: Some(body),
    })
}

fn no_content() -> Result<Outcome, Fail> {
    Ok(Outcome {
        status: 204,
        body: None,
    })
}

/// Serialises a view; a serialisation failure is a server bug.
fn view<T: serde::Serialize>(value: &T) -> Result<Value, Fail> {
    serde_json::to_value(value)
        .map_err(|_| Fail::App(AppError::Port(factorcheck_ports::PortError::Internal)))
}

fn body<T: DeserializeOwned>(raw: &[u8]) -> Result<T, Fail> {
    serde_json::from_slice(raw).map_err(|_| Fail::Invalid)
}

/// Request-side view of the path identifiers, in template order.
pub(crate) struct Params(pub Vec<(&'static str, String)>);

impl Params {
    fn id<T>(
        &self,
        name: &str,
        parse: fn(&str) -> Result<T, factorcheck_domain::shared::DomainError>,
    ) -> Result<T, Fail> {
        self.0
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| parse(v).ok())
            .ok_or(Fail::Invalid)
    }
    fn program(&self) -> Result<ProgramId, Fail> {
        self.id("program_id", ProgramId::from_hex)
    }
    fn evidence(&self) -> Result<EvidenceId, Fail> {
        self.id("evidence_id", EvidenceId::from_hex)
    }
    fn purchase(&self) -> Result<PurchaseId, Fail> {
        self.id("purchase_id", PurchaseId::from_hex)
    }
    fn run(&self) -> Result<RunId, Fail> {
        self.id("run_id", RunId::from_hex)
    }
    fn alert(&self) -> Result<AlertId, Fail> {
        self.id("alert_id", AlertId::from_hex)
    }
}

/// True when every identifier segment parses (used for a path hit under the wrong method).
pub(crate) fn ids_valid(params: &[(&'static str, String)]) -> bool {
    let p = Params(params.to_vec());
    p.0.iter().all(|(name, _)| match *name {
        "program_id" => p.program().is_ok(),
        "evidence_id" => p.evidence().is_ok(),
        "purchase_id" => p.purchase().is_ok(),
        "run_id" => p.run().is_ok(),
        _ => p.alert().is_ok(),
    })
}

fn query_u64(query: &str, name: &str) -> Result<u64, Fail> {
    let value = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
        .ok_or(Fail::Invalid)?;
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Fail::Invalid);
    }
    value.parse().map_err(|_| Fail::Invalid)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateProgramBody {
    terms: ProgramTerms,
    key_epoch: KeyEpoch,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegisterParticipantBody {
    pub role: ParticipantRole,
    pub label: String,
    pub signing_key: Ed25519PublicKey,
    pub pseudonym_key: Option<Ed25519PublicKey>,
    pub anchor_address: Option<String>,
    pub program_id: Option<ProgramId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IngestBody {
    records: Vec<SourceRecord>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OfferBody {
    factor: ParticipantId,
    invoice_key: InvoiceKey,
    face: Money,
    requested_advance: Money,
    evidence_ids: Vec<EvidenceId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptBody {
    date: Date,
    amount: Money,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CloseBody {
    reason: CloseReason,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentBody {
    expiry: Instant,
    nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterBody {
    tag: Tag,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleBody {
    period: RunPeriod,
}

/// A mutating or authenticated read request ready for its use case.
pub(crate) struct Call<'a> {
    pub services: &'a dyn Services,
    pub actor: ParticipantId,
    /// `Idempotency-Key` of a POST (empty for reads).
    pub key: &'a str,
    pub params: Params,
    pub raw_body: &'a [u8],
}

/// Runs an authenticated route.
pub(crate) fn run_protected(route: RouteId, call: &Call<'_>) -> Result<Outcome, Fail> {
    let s = call.services;
    let actor = call.actor;
    let idempotency_key = call.key.to_string();
    let p = &call.params;
    match route {
        RouteId::CreateProgram => {
            let b: CreateProgramBody = body(call.raw_body)?;
            let id = s.create_program(CreateProgram {
                idempotency_key,
                actor,
                terms: b.terms,
                key_epoch: b.key_epoch,
            })?;
            created(json!({"program_id": id}))
        }
        RouteId::RegisterParticipant => {
            let b: RegisterParticipantBody = body(call.raw_body)?;
            let anchor_address = match b.anchor_address {
                Some(text) => Some(unhex::<20>(&text).ok_or(Fail::Invalid)?),
                None => None,
            };
            let id = s.register_participant(RegisterParticipant {
                idempotency_key,
                actor,
                program_id: b.program_id,
                role: b.role,
                label: b.label,
                signing_key: b.signing_key,
                pseudonym_key: b.pseudonym_key,
                anchor_address,
            })?;
            created(json!({"participant_id": id}))
        }
        RouteId::Ingest => {
            let program_id = p.program()?;
            let b: IngestBody = body(call.raw_body)?;
            let ids = s.ingest(IngestSourceRecords {
                idempotency_key,
                actor,
                program_id,
                records: b.records,
            })?;
            created(json!({"evidence_ids": ids}))
        }
        RouteId::VerifyEvidence => {
            let id = p.evidence()?;
            ok(view(&s.verify(id, actor)?)?)
        }
        RouteId::GetEvidence => {
            let id = p.evidence()?;
            ok(view(&s.evidence(id, actor)?)?)
        }
        RouteId::SubmitOffer => {
            let program_id = p.program()?;
            let b: OfferBody = body(call.raw_body)?;
            let id = s.submit_offer(SubmitOffer {
                idempotency_key,
                actor,
                program_id,
                factor: b.factor,
                invoice_key: b.invoice_key,
                face: b.face,
                requested_advance: b.requested_advance,
                evidence_ids: b.evidence_ids,
            })?;
            created(json!({"purchase_id": id}))
        }
        RouteId::Status => {
            let id = p.purchase()?;
            ok(view(&s.status(id, actor)?)?)
        }
        RouteId::RecordReceipt => {
            let purchase_id = p.purchase()?;
            let b: ReceiptBody = body(call.raw_body)?;
            s.record_receipt(RecordReceipt {
                idempotency_key,
                actor,
                purchase_id,
                date: b.date,
                amount: b.amount,
            })?;
            no_content()
        }
        RouteId::Close => {
            let purchase_id = p.purchase()?;
            let b: CloseBody = body(call.raw_body)?;
            s.close(ClosePurchase {
                idempotency_key,
                actor,
                purchase_id,
                reason: b.reason,
            })?;
            no_content()
        }
        RouteId::OpenIntent => {
            let purchase_id = p.purchase()?;
            let b: IntentBody = body(call.raw_body)?;
            let t = s.open_intent(OpenRegistrationIntent {
                idempotency_key,
                actor,
                purchase_id,
                expiry: b.expiry,
                nonce: b.nonce,
            })?;
            created(json!({
                "factor": t.factor, "purchase_id": t.purchase_id, "expiry": t.expiry,
                "nonce": t.nonce, "signature": t.signature,
            }))
        }
        RouteId::Register => {
            let purchase_id = p.purchase()?;
            let b: RegisterBody = body(call.raw_body)?;
            let receipt = s.register(Register {
                idempotency_key,
                actor,
                purchase_id,
                tag: b.tag,
            })?;
            created(view(&receipt)?)
        }
        RouteId::Schedule => {
            let program_id = p.program()?;
            let b: ScheduleBody = body(call.raw_body)?;
            let id = s.schedule(ScheduleRun {
                idempotency_key,
                actor,
                program_id,
                period: b.period,
            })?;
            created(json!({"run_id": id}))
        }
        RouteId::RunResult => {
            let id = p.run()?;
            ok(view(&s.result(id, actor)?)?)
        }
        RouteId::SubmitInput => {
            let run_id = p.run()?;
            let input: SealedInput = body(call.raw_body)?;
            if input.run_id != run_id {
                return Err(Fail::Invalid);
            }
            s.submit_input(SubmitSealedInput {
                idempotency_key,
                actor,
                run_id,
                input,
            })?;
            no_content()
        }
        RouteId::Alerts => ok(json!({"alerts": view(&s.alerts(actor)?)?})),
        RouteId::Consent => {
            let alert_id = p.alert()?;
            ok(view(&s.consent(ConsentToDisclose {
                idempotency_key,
                actor,
                alert_id,
            })?)?)
        }
        // Public routes never reach this function.
        RouteId::LogHead
        | RouteId::LogLeaves
        | RouteId::LogInclusion
        | RouteId::LogConsistency
        | RouteId::LogAudit
        | RouteId::LatestAnchor
        | RouteId::Attestation
        | RouteId::Health
        | RouteId::Metrics => Err(Fail::Invalid),
    }
}

/// Runs a public route (log reads, anchors, attestation, health).
pub(crate) fn run_public(
    route: RouteId,
    services: &dyn Services,
    tag_log: &(dyn TagLogStore + Send + Sync),
    params: &Params,
    query: &str,
) -> Result<Outcome, Fail> {
    match route {
        RouteId::LogHead => {
            let (size, root) = tag_log.head(&params.program()?)?;
            ok(json!({"tree_size": size, "root": root}))
        }
        RouteId::LogLeaves => {
            let program = params.program()?;
            let from = query_u64(query, "from")?;
            let to = query_u64(query, "to")?;
            let leaves = tag_log.leaves(&program, LeafIndex::new(from), LeafIndex::new(to))?;
            let wire: Vec<String> = leaves.iter().map(|l| hex(&l.to_wire_bytes())).collect();
            ok(json!({"leaves": wire}))
        }
        RouteId::LogInclusion => {
            let program = params.program()?;
            let index = query_u64(query, "index")?;
            let size = query_u64(query, "size")?;
            let proof = services.inclusion(program, LeafIndex::new(index), TreeSize::new(size))?;
            ok(view(&proof)?)
        }
        RouteId::LogConsistency => {
            let program = params.program()?;
            let old = query_u64(query, "old")?;
            let new = query_u64(query, "new")?;
            let proof = services.consistency(program, TreeSize::new(old), TreeSize::new(new))?;
            ok(view(&proof)?)
        }
        RouteId::LogAudit => {
            let program = params.program()?;
            let size = query_u64(query, "size")?;
            ok(view(&services.audit(program, TreeSize::new(size))?)?)
        }
        RouteId::LatestAnchor => match services.latest_anchor(params.program()?)? {
            None => no_content(),
            Some(a) => {
                let signatures: Vec<Value> = a
                    .signatures
                    .iter()
                    .map(|s| json!({"signer": hex(&s.signer), "signature": hex(&s.signature)}))
                    .collect();
                ok(json!({
                    "program_id": a.program_id, "epoch": a.epoch, "size": a.size, "root": a.root,
                    "nonce": a.nonce, "signatures": signatures,
                }))
            }
        },
        RouteId::Attestation => ok(view(&services.attestation()?)?),
        RouteId::Health => ok(json!({"status": "ok"})),
        // Metrics is rendered by the caller; every other route is authenticated.
        _ => Err(Fail::Invalid),
    }
}
