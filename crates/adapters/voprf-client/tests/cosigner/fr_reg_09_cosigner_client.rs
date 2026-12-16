//! FR-REG-09: the co-signer client sends the proposal, returns the operator's signature, and maps every other
//! outcome to a port error without ever fabricating a signature.

use factorcheck_domain::shared::{KeyEpoch, MerkleRoot, ProgramId, TreeSize};
use factorcheck_ports::{AnchorCoSigner, AnchorProposal, PortError};
use factorcheck_voprf_client::HttpCoSigner;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SIGNER: [u8; 20] = [0x11; 20];

#[derive(Clone)]
enum Behaviour {
    Reply(u16, String),
    Hang,
}

struct Seen {
    request_line: String,
    content_type: String,
    body: Vec<u8>,
}

struct FakeOperator {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

fn serve(behaviour: Behaviour) -> FakeOperator {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut stream = stream;
            let mut request_line = String::new();
            let _ = reader.read_line(&mut request_line);
            let (mut length, mut content_type) = (0usize, String::new());
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 {
                    break;
                }
                let header = header.trim();
                if header.is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                    if name.eq_ignore_ascii_case("content-type") {
                        content_type = value.trim().to_string();
                    }
                }
            }
            let mut body = vec![0u8; length];
            let _ = reader.read_exact(&mut body);
            log.lock().expect("lock").push(Seen {
                request_line: request_line.trim().to_string(),
                content_type,
                body,
            });
            match &behaviour {
                Behaviour::Reply(status, text) => {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                        text.len()
                    );
                }
                Behaviour::Hang => std::thread::sleep(Duration::from_secs(5)),
            }
        }
    });
    FakeOperator { addr, seen }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn proposal() -> AnchorProposal {
    AnchorProposal {
        program_id: ProgramId::from_bytes([7; 32]),
        epoch: KeyEpoch::new(3),
        size: TreeSize::new(1000),
        root: MerkleRoot::from_bytes([9; 32]),
        nonce: 5,
    }
}

fn signature(v: u8) -> Vec<u8> {
    let mut s = vec![0x5a; 64];
    s.push(v);
    s
}

fn ok_body(signer: &[u8], signature: &[u8]) -> String {
    json!({"signer": hex(signer), "signature": hex(signature)}).to_string()
}

fn client(op: &FakeOperator) -> HttpCoSigner {
    HttpCoSigner::new(op.addr, SIGNER, Duration::from_secs(2))
}

#[test]
fn fr_reg_09_cosigner_reports_the_operators_address() {
    let op = serve(Behaviour::Reply(200, String::new()));
    assert_eq!(client(&op).signer_address(), SIGNER);
}

#[test]
fn fr_reg_09_cosigner_posts_the_proposal_and_returns_the_signature() {
    let op = serve(Behaviour::Reply(200, ok_body(&SIGNER, &signature(28))));
    let answer = client(&op).cosign(&proposal()).expect("signature");
    assert_eq!(answer.signer, SIGNER);
    assert_eq!(answer.signature.to_vec(), signature(28));
    let seen = op.seen.lock().expect("lock");
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].request_line,
        "POST /v1/operator/anchor-sign HTTP/1.1"
    );
    assert!(seen[0].content_type.starts_with("application/json"));
    let body: Value = serde_json::from_slice(&seen[0].body).expect("json body");
    assert_eq!(body["program_id"], hex(&[7; 32]));
    assert_eq!(body["epoch"], 3);
    assert_eq!(body["size"], 1000);
    assert_eq!(body["root"], hex(&[9; 32]));
    assert_eq!(body["nonce"], 5);
}

#[test]
fn fr_reg_09_cosigner_a_refusal_is_integrity() {
    let refusal = json!({"error": {"code": "port.integrity", "message": "refused", "details": {}}})
        .to_string();
    let op = serve(Behaviour::Reply(409, refusal));
    assert_eq!(
        client(&op).cosign(&proposal()).err(),
        Some(PortError::Integrity)
    );
}

#[test]
fn fr_reg_09_cosigner_an_unavailable_operator_is_unavailable() {
    let busy =
        json!({"error": {"code": "port.unavailable", "message": "x", "details": {}}}).to_string();
    let op = serve(Behaviour::Reply(503, busy));
    assert_eq!(
        client(&op).cosign(&proposal()).err(),
        Some(PortError::Unavailable)
    );
    // nothing listens: connection refused
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr")
    };
    let c = HttpCoSigner::new(dead, SIGNER, Duration::from_secs(2));
    assert_eq!(c.cosign(&proposal()).err(), Some(PortError::Unavailable));
}

#[test]
fn fr_reg_09_cosigner_a_silent_operator_times_out_within_the_bound() {
    let op = serve(Behaviour::Hang);
    let c = HttpCoSigner::new(op.addr, SIGNER, Duration::from_millis(300));
    let started = Instant::now();
    assert_eq!(c.cosign(&proposal()).err(), Some(PortError::Timeout));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "returned promptly"
    );
}

#[test]
fn fr_reg_09_cosigner_never_accepts_a_signature_from_another_signer_or_a_malformed_one() {
    let cases: Vec<String> = vec![
        ok_body(&[0x22; 20], &signature(27)),
        ok_body(&SIGNER, &signature(27)[..64]),
        ok_body(&SIGNER, &signature(29)),
        ok_body(&SIGNER, &signature(0)),
        ok_body(&SIGNER[..19], &signature(27)),
        json!({"signer": "zz", "signature": "zz"}).to_string(),
        json!({"signer": hex(&SIGNER)}).to_string(),
        "not json".to_string(),
        String::new(),
    ];
    for body in cases {
        let op = serve(Behaviour::Reply(200, body.clone()));
        assert_eq!(
            client(&op).cosign(&proposal()).err(),
            Some(PortError::Integrity),
            "{body}"
        );
    }
}
