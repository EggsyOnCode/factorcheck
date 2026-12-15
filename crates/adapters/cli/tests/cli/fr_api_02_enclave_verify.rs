//! FR-API-02, FR-REC-02, I11: `factorcheck enclave verify` checks an attestation document offline with the
//! enclave-host verifier. Flags: `--doc <file>` (the `AttestationDoc` JSON: `{"kind","document"}`), `--root
//! <file>` (PEM root), `--pcr0/--pcr1/--pcr2 <hex>`, `--accept-simulated`, `--now <ms>` (default: the
//! injected clock, D-33). Success prints `{"hpke_key","kind","signing_key"}`; a verification failure exits 1
//! with the `verify.*` code of the port error.

use super::common::*;
use factorcheck_domain::shared::{HexBytes, Instant};
use factorcheck_enclave_host::attestation::{
    EnclaveAttestationVerifier, Pcrs, TrustedRoot, VerifierConfig,
};
use factorcheck_ports::{AttestationDoc, AttestationKind, AttestationVerifier};
use factorcheck_testkit::nitro::{
    ed25519_public, simulated_document, FakeNitroPki, NitroDocSpec, PCR_LEN,
};

const PCR0: [u8; PCR_LEN] = [0x10; PCR_LEN];
const PCR1: [u8; PCR_LEN] = [0x20; PCR_LEN];
const PCR2: [u8; PCR_LEN] = [0x30; PCR_LEN];
const HPKE: [u8; 32] = [0xaa; 32];
const SEED: [u8; 32] = [0x55; 32];

struct Fixture {
    doc: String,
    root: String,
    expected_signing: String,
    expected_hpke: String,
}

fn nitro_fixture(name: &str) -> Fixture {
    let pki = FakeNitroPki::new(42);
    let signing = ed25519_public(&SEED);
    let bytes = pki.document(&NitroDocSpec::new([PCR0, PCR1, PCR2], &HPKE, &signing));
    let doc = AttestationDoc {
        kind: AttestationKind::Nitro,
        document: HexBytes::new(bytes),
    };
    Fixture {
        doc: tmp_file(
            &format!("{name}_doc.json"),
            &serde_json::to_string(&doc).expect("json"),
        ),
        root: tmp_file(&format!("{name}_root.pem"), &pki.root_pem()),
        expected_signing: hex_of(signing),
        expected_hpke: hex_of(HPKE),
    }
}

fn simulated_fixture(name: &str) -> Fixture {
    let pki = FakeNitroPki::new(42);
    let doc = AttestationDoc {
        kind: AttestationKind::Simulated,
        document: HexBytes::new(simulated_document(&SEED, &HPKE)),
    };
    Fixture {
        doc: tmp_file(
            &format!("{name}_doc.json"),
            &serde_json::to_string(&doc).expect("json"),
        ),
        root: tmp_file(&format!("{name}_root.pem"), &pki.root_pem()),
        expected_signing: hex_of(ed25519_public(&SEED)),
        expected_hpke: hex_of(HPKE),
    }
}

fn pcr_hex(pcr: [u8; PCR_LEN]) -> String {
    pcr.iter().map(|b| format!("{b:02x}")).collect()
}

fn verify_args<'a>(f: &'a Fixture, pcrs: &'a [String; 3], extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "enclave", "verify", "--doc", &f.doc, "--root", &f.root, "--pcr0", &pcrs[0], "--pcr1",
        &pcrs[1], "--pcr2", &pcrs[2],
    ];
    args.extend_from_slice(extra);
    args
}

fn good_pcrs() -> [String; 3] {
    [pcr_hex(PCR0), pcr_hex(PCR1), pcr_hex(PCR2)]
}

#[test]
fn fr_api_02_enclave_verify_accepts_a_valid_nitro_document() {
    let f = nitro_fixture("ok");
    let pcrs = good_pcrs();
    let stub = Stub::new();
    let out = stub.run(&verify_args(&f, &pcrs, &["--now", &CLOCK_MS.to_string()]));
    assert_eq!(out.code, 0, "{out:?}");
    let json = json_stdout(&out);
    assert_eq!(json["kind"], "nitro");
    assert_eq!(json["signing_key"], f.expected_signing);
    assert_eq!(json["hpke_key"], f.expected_hpke);
    assert_eq!(
        stub.calls(),
        Vec::new(),
        "verification is offline, no use case is called"
    );
}

#[test]
fn fr_api_02_enclave_verify_defaults_now_to_the_injected_clock() {
    let f = nitro_fixture("clock");
    let pcrs = good_pcrs();
    let stub = Stub::new();
    let out = stub.run(&verify_args(&f, &pcrs, &[]));
    assert_eq!(
        out.code, 0,
        "the stub clock is inside the certificate validity: {out:?}"
    );
}

#[test]
fn fr_api_02_enclave_verify_output_is_deterministic() {
    let f = nitro_fixture("det");
    let pcrs = good_pcrs();
    let args = verify_args(&f, &pcrs, &["--now", "1800000000000"]);
    assert_eq!(Stub::new().run(&args), Stub::new().run(&args));
}

#[test]
fn fr_api_02_enclave_verify_rejects_a_pcr_mismatch() {
    let f = nitro_fixture("pcr");
    let mut pcrs = good_pcrs();
    pcrs[1] = pcr_hex([0x99; PCR_LEN]);
    let out = Stub::new().run(&verify_args(&f, &pcrs, &[]));
    assert_eq!(out.code, 1, "{out:?}");
    assert_eq!(out.stdout, "");
    assert_eq!(error_code(&out), "verify.pcr_mismatch");
}

#[test]
fn fr_api_02_enclave_verify_rejects_an_untrusted_root() {
    let f = nitro_fixture("root");
    let other = FakeNitroPki::new(7);
    let root = tmp_file("root_other.pem", &other.root_pem());
    let pcrs = good_pcrs();
    let mut args = verify_args(&f, &pcrs, &[]);
    let at = args.iter().position(|a| *a == "--root").expect("flag") + 1;
    args[at] = &root;
    let out = Stub::new().run(&args);
    assert_eq!(out.code, 1, "{out:?}");
    assert_eq!(error_code(&out), "verify.attestation_chain_invalid");
}

#[test]
fn fr_api_02_enclave_verify_checks_the_certificate_validity_at_now() {
    let f = nitro_fixture("expired");
    let pcrs = good_pcrs();
    let out = Stub::new().run(&verify_args(&f, &pcrs, &["--now", "1000"]));
    assert_eq!(out.code, 1, "{out:?}");
    assert!(error_code(&out).starts_with("verify."), "{out:?}");
}

#[test]
fn fr_api_02_enclave_verify_rejects_simulated_documents_unless_accepted() {
    let f = simulated_fixture("sim");
    let pcrs = good_pcrs();
    let out = Stub::new().run(&verify_args(&f, &pcrs, &[]));
    assert_eq!(out.code, 1, "{out:?}");
    assert_eq!(
        error_code(&out),
        "verify.simulated_not_accepted",
        "I11, FR-REC-09"
    );

    let out = Stub::new().run(&verify_args(&f, &pcrs, &["--accept-simulated"]));
    assert_eq!(out.code, 0, "{out:?}");
    let json = json_stdout(&out);
    assert_eq!(json["kind"], "simulated");
    assert_eq!(json["signing_key"], f.expected_signing);
}

#[test]
fn fr_api_02_enclave_verify_agrees_with_the_library_verifier() {
    let f = nitro_fixture("lib");
    let pki = FakeNitroPki::new(42);
    let verifier = EnclaveAttestationVerifier::new(VerifierConfig {
        root: TrustedRoot::from_der(pki.root_der()).expect("root"),
        pcrs: Pcrs {
            pcr0: PCR0,
            pcr1: PCR1,
            pcr2: PCR2,
        },
        accept_simulated_enclave: false,
    });
    let doc: AttestationDoc =
        serde_json::from_str(&std::fs::read_to_string(&f.doc).expect("doc")).expect("doc json");
    let verified = verifier
        .verify(&doc, Instant::from_millis(CLOCK_MS))
        .expect("library accepts");
    let pcrs = good_pcrs();
    let out = Stub::new().run(&verify_args(&f, &pcrs, &[]));
    let json = json_stdout(&out);
    assert_eq!(json["signing_key"], verified.signing_key.to_hex());
    assert_eq!(json["hpke_key"], verified.hpke_key.to_hex());
}

#[test]
fn fr_api_02_enclave_verify_malformed_inputs() {
    let f = nitro_fixture("bad");
    let pcrs = good_pcrs();
    let garbage = tmp_file("bad_doc_garbage.json", "not json");
    let mut args = verify_args(&f, &pcrs, &[]);
    let at = args.iter().position(|a| *a == "--doc").expect("flag") + 1;
    args[at] = &garbage;
    let out = Stub::new().run(&args);
    assert_eq!(out.code, 1, "{out:?}");
    assert_eq!(error_code(&out), "app.invalid_request");

    let short = [pcr_hex(PCR0), "00".to_string(), pcr_hex(PCR2)];
    let out = Stub::new().run(&verify_args(&f, &short, &[]));
    assert_eq!(out.code, 1, "{out:?}");
    assert_eq!(error_code(&out), "verify.malformed_proof");
}

#[test]
fn fr_api_02_enclave_verify_missing_flags_are_usage_errors() {
    let f = nitro_fixture("usage");
    let pcrs = good_pcrs();
    let full = verify_args(&f, &pcrs, &[]);
    // Drop each flag-value pair in turn.
    for flag in ["--doc", "--root", "--pcr0", "--pcr1", "--pcr2"] {
        let at = full.iter().position(|a| *a == flag).expect("flag");
        let mut args = full.clone();
        args.drain(at..at + 2);
        let out = Stub::new().run(&args);
        assert_eq!(out.code, 2, "without {flag}: {out:?}");
        assert_eq!(error_code(&out), "cli.usage", "without {flag}");
    }
}
