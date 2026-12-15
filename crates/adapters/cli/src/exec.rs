//! Command execution (FR-API-02): dispatch to the driving ports and delegates, and the output contract of
//! D-s4-l4c-2 (compact JSON with sorted keys plus one LF on stdout; error body plus LF on stderr).

use crate::{args, BenchRequest, CliError, Outcome, ProveRequest, Services};
use clap::parser::ArgMatches;
use factorcheck_app::{
    ClosePurchase, ConsentToDisclose, CreateProgram, IngestSourceRecords, OpenRegistrationIntent,
    RecordReceipt, Register, RegisterParticipant, ScheduleRun, SubmitOffer, SubmitSealedInput,
};
use factorcheck_domain::registry::audit;
use factorcheck_domain::shared::{
    DomainError, EvidenceId, HexBytes, Instant, Leaf, LeafIndex, ParticipantId, ProgramId,
    PurchaseId, RunId, TreeSize,
};
use factorcheck_enclave_host::attestation::{
    EnclaveAttestationVerifier, Pcrs, TrustedRoot, VerifierConfig,
};
use factorcheck_ports::{
    AppError, AttestationDoc, AttestationVerifier, IntentToken, SignedAnchor, VerifyError,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// A failed invocation: the error body and the exit code.
struct Fail {
    error: CliError,
    code: u8,
}

impl Fail {
    fn usage(message: &str) -> Fail {
        Fail {
            error: CliError::new("cli.usage", message),
            code: 2,
        }
    }
}

impl From<CliError> for Fail {
    fn from(error: CliError) -> Fail {
        Fail { error, code: 1 }
    }
}

impl From<AppError> for Fail {
    fn from(e: AppError) -> Fail {
        CliError::new(e.code(), &e.to_string()).into()
    }
}

impl From<VerifyError> for Fail {
    fn from(e: VerifyError) -> Fail {
        AppError::from(e).into()
    }
}

/// A finished invocation: stdout text and the exit code.
struct Done {
    stdout: String,
    code: u8,
}

type Exec = Result<Done, Fail>;

fn with_lf(mut text: String) -> String {
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

fn ok_text(text: String) -> Exec {
    Ok(Done {
        stdout: with_lf(text),
        code: 0,
    })
}

fn ok_json(value: Value) -> Exec {
    ok_text(value.to_string())
}

fn to_json<T: Serialize>(value: &T) -> Result<Value, Fail> {
    serde_json::to_value(value)
        .map_err(|_| CliError::new("cli.internal", "cannot render the result").into())
}

fn ok_view<T: Serialize>(value: &T) -> Exec {
    ok_json(to_json(value)?)
}

fn render_error(error: &CliError) -> String {
    let body = json!({
        "error": {
            "code": error.code,
            "details": {},
            "message": error.message,
        }
    });
    with_lf(body.to_string())
}

/// Runs one invocation (see [`crate::run`]).
pub(crate) fn run<S: AsRef<str>>(args: &[S], services: &Services<'_>) -> Outcome {
    let argv = std::iter::once("factorcheck".to_string())
        .chain(args.iter().map(|a| a.as_ref().to_string()));
    let matches = match args::command().try_get_matches_from(argv) {
        Ok(matches) => matches,
        Err(e) => {
            use clap::error::ErrorKind;
            if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                return Outcome {
                    code: 0,
                    stdout: with_lf(e.to_string()),
                    stderr: String::new(),
                };
            }
            return failure(&Fail::usage(e.to_string().trim_end()));
        }
    };
    match dispatch(&matches, services) {
        Ok(done) => Outcome {
            code: done.code,
            stdout: done.stdout,
            stderr: String::new(),
        },
        Err(fail) => failure(&fail),
    }
}

fn failure(fail: &Fail) -> Outcome {
    Outcome {
        code: fail.code,
        stdout: String::new(),
        stderr: render_error(&fail.error),
    }
}

// ---- argument access ---------------------------------------------------------------------------

fn text<'a>(m: &'a ArgMatches, name: &str) -> Result<&'a str, Fail> {
    m.get_one::<String>(name)
        .map(String::as_str)
        .ok_or_else(|| Fail::usage(&format!("missing --{name}")))
}

fn hex_id<T>(
    m: &ArgMatches,
    name: &str,
    parse: fn(&str) -> Result<T, DomainError>,
) -> Result<T, Fail> {
    parse(text(m, name)?).map_err(|_| Fail::usage(&format!("`{name}` is not a valid identifier")))
}

fn number(m: &ArgMatches, name: &str) -> Result<u64, Fail> {
    m.get_one::<u64>(name)
        .copied()
        .ok_or_else(|| Fail::usage(&format!("missing --{name}")))
}

fn read_file(path: &str) -> Result<String, Fail> {
    std::fs::read_to_string(path)
        .map_err(|_| CliError::new("cli.io", &format!("cannot read `{path}`")).into())
}

fn invalid_request(what: &str) -> Fail {
    CliError::new("app.invalid_request", &format!("{what} is not valid")).into()
}

/// Reads `--file` and parses it as the command DTO; unknown fields and bad JSON are `app.invalid_request`.
///
/// The command DTOs ignore unknown fields on their own, so the CLI compares the top-level keys of the input
/// with those of the parsed command serialised back (D-s4-l4c-4).
fn body<T: DeserializeOwned + Serialize>(m: &ArgMatches) -> Result<T, Fail> {
    let contents = read_file(text(m, "file")?)?;
    let bad = || invalid_request("the command body");
    let input: Value = serde_json::from_str(&contents).map_err(|_| bad())?;
    let command: T = serde_json::from_value(input.clone()).map_err(|_| bad())?;
    let known = to_json(&command)?;
    let unknown = match (input.as_object(), known.as_object()) {
        (Some(given), Some(known)) => given.keys().any(|key| !known.contains_key(key)),
        _ => true,
    };
    if unknown {
        return Err(bad());
    }
    Ok(command)
}

// ---- dispatch ----------------------------------------------------------------------------------

fn dispatch(matches: &ArgMatches, s: &Services<'_>) -> Exec {
    let Some((top, top_m)) = matches.subcommand() else {
        return Err(Fail::usage("missing command"));
    };
    let (name, m) = match top_m.subcommand() {
        Some((sub, sub_m)) => (format!("{top} {sub}"), sub_m),
        None => (top.to_string(), top_m),
    };
    match name.as_str() {
        "program create" => {
            let id = s.program.create_program(body::<CreateProgram>(m)?)?;
            ok_json(json!({ "program_id": id.to_hex() }))
        }
        "participant register" => {
            let id = s
                .program
                .register_participant(body::<RegisterParticipant>(m)?)?;
            ok_json(json!({ "participant_id": id.to_hex() }))
        }
        "evidence ingest" => {
            let ids = s.evidence.ingest(body::<IngestSourceRecords>(m)?)?;
            let hexes: Vec<String> = ids.iter().map(EvidenceId::to_hex).collect();
            ok_json(json!({ "evidence_ids": hexes }))
        }
        "evidence get" => {
            let view = s.evidence.evidence(
                hex_id(m, "evidence_id", EvidenceId::from_hex)?,
                hex_id(m, "as", ParticipantId::from_hex)?,
            )?;
            ok_view(&view)
        }
        "evidence verify" => {
            let view = s.evidence.verify(
                hex_id(m, "evidence_id", EvidenceId::from_hex)?,
                hex_id(m, "as", ParticipantId::from_hex)?,
            )?;
            ok_view(&view)
        }
        "offer submit" => {
            let id = s.financing.submit_offer(body::<SubmitOffer>(m)?)?;
            ok_json(json!({ "purchase_id": id.to_hex() }))
        }
        "purchase receipt" => {
            s.financing.record_receipt(body::<RecordReceipt>(m)?)?;
            ok_json(json!({}))
        }
        "purchase close" => {
            s.financing.close(body::<ClosePurchase>(m)?)?;
            ok_json(json!({}))
        }
        "purchase status" => {
            let view = s.financing.status(
                hex_id(m, "purchase_id", PurchaseId::from_hex)?,
                hex_id(m, "as", ParticipantId::from_hex)?,
            )?;
            ok_view(&view)
        }
        "registry intent" => {
            let token = s.registry.open_intent(body::<OpenRegistrationIntent>(m)?)?;
            ok_json(intent_json(&token)?)
        }
        "registry register" => {
            let receipt = s.registry.register(body::<Register>(m)?)?;
            ok_view(&receipt)
        }
        "registry inclusion" => {
            let proof = s.registry.inclusion(
                hex_id(m, "program_id", ProgramId::from_hex)?,
                LeafIndex::new(number(m, "index")?),
                TreeSize::new(number(m, "size")?),
            )?;
            ok_view(&proof)
        }
        "registry consistency" => {
            let proof = s.registry.consistency(
                hex_id(m, "program_id", ProgramId::from_hex)?,
                TreeSize::new(number(m, "old")?),
                TreeSize::new(number(m, "new")?),
            )?;
            ok_view(&proof)
        }
        "registry anchor" => {
            let anchor = s
                .registry
                .latest_anchor(hex_id(m, "program_id", ProgramId::from_hex)?)?;
            match anchor {
                Some(a) => ok_json(anchor_json(&a)?),
                None => ok_json(json!({})),
            }
        }
        "run schedule" => {
            let id = s.reconciliation.schedule(body::<ScheduleRun>(m)?)?;
            ok_json(json!({ "run_id": id.to_hex() }))
        }
        "run result" => {
            let view = s.reconciliation.result(
                hex_id(m, "run_id", RunId::from_hex)?,
                hex_id(m, "as", ParticipantId::from_hex)?,
            )?;
            ok_view(&view)
        }
        "run attestation" => ok_view(&s.reconciliation.attestation()?),
        "run input" => {
            s.reconciliation
                .submit_input(body::<SubmitSealedInput>(m)?)?;
            ok_json(json!({}))
        }
        "alert consent" => {
            let view = s.reconciliation.consent(body::<ConsentToDisclose>(m)?)?;
            ok_view(&view)
        }
        "alert list" => {
            let alerts = s
                .reconciliation
                .alerts(hex_id(m, "as", ParticipantId::from_hex)?)?;
            ok_json(json!({ "alerts": to_json(&alerts)? }))
        }
        "log audit" => log_audit(m, s),
        "enclave verify" => enclave_verify(m, s),
        "scenario run" => scenario_run(m, s),
        "prove" => prove(m, s),
        "bench run" => {
            let request = BenchRequest {
                suite: m.get_one::<String>("suite").cloned(),
            };
            ok_text(s.bench.run(&request)?)
        }
        _ => Err(Fail::usage("unknown command")),
    }
}

// ---- types without serde -----------------------------------------------------------------------

/// `IntentToken` has no serde form; it is rendered with the wire names of `docs/wire/intent.md`.
fn intent_json(token: &IntentToken) -> Result<Value, Fail> {
    Ok(json!({
        "expiry": to_json(&token.expiry)?,
        "factor": to_json(&token.factor)?,
        "nonce": to_json(&token.nonce)?,
        "purchase_id": to_json(&token.purchase_id)?,
        "signature": to_json(&token.signature)?,
    }))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `SignedAnchor` has no serde form (`docs/wire/anchor.md`): signatures are hex, ordered as signed.
fn anchor_json(anchor: &SignedAnchor) -> Result<Value, Fail> {
    let signatures: Vec<Value> = anchor
        .signatures
        .iter()
        .map(|s| json!({ "signature": hex(&s.signature), "signer": hex(&s.signer) }))
        .collect();
    Ok(json!({
        "epoch": to_json(&anchor.epoch)?,
        "nonce": anchor.nonce,
        "program_id": to_json(&anchor.program_id)?,
        "root": to_json(&anchor.root)?,
        "signatures": signatures,
        "size": to_json(&anchor.size)?,
    }))
}

// ---- log audit ---------------------------------------------------------------------------------

fn log_audit(m: &ArgMatches, s: &Services<'_>) -> Exec {
    let leaves = m.get_one::<String>("leaves");
    let program = m.get_one::<String>("program");
    let size = m.get_one::<u64>("size");
    match (leaves, program, size) {
        (Some(path), None, None) => audit_leaves(path),
        (None, Some(_), Some(size)) => {
            let report = s.registry.audit(
                hex_id(m, "program", ProgramId::from_hex)?,
                TreeSize::new(*size),
            )?;
            ok_view(&report)
        }
        _ => Err(Fail::usage(
            "give either --leaves <file> or --program <id> with --size <n>",
        )),
    }
}

/// Recomputes the audit from the public leaf sequence alone (FR-REG-10): no service is consulted.
fn audit_leaves(path: &str) -> Exec {
    let contents = read_file(path)?;
    let hexes: Vec<String> =
        serde_json::from_str(&contents).map_err(|_| invalid_request("the leaf file"))?;
    let mut leaves = Vec::with_capacity(hexes.len());
    for text in &hexes {
        let bytes = HexBytes::from_hex(text).map_err(|_| invalid_request("a leaf"))?;
        leaves
            .push(Leaf::from_wire_bytes(bytes.as_slice()).map_err(|_| invalid_request("a leaf"))?);
    }
    let findings =
        audit(&leaves).map_err(|e| Fail::from(CliError::new(e.code(), &e.to_string())))?;
    let code = if findings.duplicate_active_tags.is_empty() {
        0
    } else {
        3
    };
    Ok(Done {
        stdout: with_lf(to_json(&findings)?.to_string()),
        code,
    })
}

// ---- enclave verify ----------------------------------------------------------------------------

fn enclave_verify(m: &ArgMatches, s: &Services<'_>) -> Exec {
    let doc_text = read_file(text(m, "doc")?)?;
    let doc: AttestationDoc =
        serde_json::from_str(&doc_text).map_err(|_| invalid_request("the attestation document"))?;
    let root_pem = read_file(text(m, "root")?)?;
    let pcrs = Pcrs::from_hex(text(m, "pcr0")?, text(m, "pcr1")?, text(m, "pcr2")?)?;
    let root = TrustedRoot::from_pem(&root_pem)?;
    let now = match m.get_one::<i64>("now") {
        Some(ms) => Instant::from_millis(*ms),
        None => s.clock.now(),
    };
    let verifier = EnclaveAttestationVerifier::new(VerifierConfig {
        root,
        pcrs,
        accept_simulated_enclave: m.get_flag("accept-simulated"),
    });
    let verified = verifier.verify(&doc, now)?;
    ok_json(json!({
        "hpke_key": verified.hpke_key.to_hex(),
        "kind": to_json(&verified.kind)?,
        "signing_key": verified.signing_key.to_hex(),
    }))
}

// ---- delegates ---------------------------------------------------------------------------------

fn scenario_run(m: &ArgMatches, s: &Services<'_>) -> Exec {
    let yaml = read_file(text(m, "file")?)?;
    let report = s.scenario.run(&yaml)?;
    if m.get_flag("markdown") {
        ok_text(report.markdown)
    } else {
        ok_text(report.json)
    }
}

fn prove(m: &ArgMatches, s: &Services<'_>) -> Exec {
    let mut args = BTreeMap::new();
    for pair in m.get_many::<String>("arg").into_iter().flatten() {
        let Some((key, value)) = pair.split_once('=') else {
            return Err(Fail::usage("--arg expects key=value"));
        };
        args.insert(key.to_string(), value.to_string());
    }
    let request = ProveRequest {
        adapter: text(m, "adapter")?.to_string(),
        args,
    };
    ok_text(s.prover.prove(&request)?)
}
