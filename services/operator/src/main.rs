//! Thin HTTP wrapper around `factorcheck_operator::http::handle` (D-s2-l2c-6). Configuration comes from the
//! environment; the business rules are in the library.
//!
//! FACTORCHECK_OPERATOR_BIND (default 127.0.0.1:8081), _PROGRAM (hex32), _EPOCH (u32), _INDEX (1 to 255),
//! _SHARE (hex32 scalar), _FACTOR_KEYS (comma-separated `factor_hex16:pubkey_hex32` pairs).

use factorcheck_domain::shared::{
    Ed25519PublicKey, FactorPseudonym, HexBytes, Instant, KeyEpoch, ParticipantId, ProgramId,
};
use factorcheck_operator::{http::handle, KeyShare, Operator, OperatorConfig};
use factorcheck_ports::{
    AttestationDoc, AttestationVerifier, Clock, OperatorIndex, ParticipantKeys, PortError,
    VerifiedAttestation, VerifyError,
};
use rand_core::OsRng;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{SystemTime, UNIX_EPOCH};

struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        Instant::from_millis(millis)
    }
}

struct StaticKeys(BTreeMap<[u8; 16], Ed25519PublicKey>);

impl ParticipantKeys for StaticKeys {
    fn signing_key(&self, _: &ParticipantId) -> Result<Option<Ed25519PublicKey>, PortError> {
        Ok(None)
    }

    fn pseudonym_key(
        &self,
        _: &ProgramId,
        factor: &FactorPseudonym,
    ) -> Result<Option<Ed25519PublicKey>, PortError> {
        Ok(self.0.get(factor.as_bytes()).copied())
    }
}

/// Until the enclave attestation verifier (lane L3d) is wired in, run intents are refused.
struct NoEnclave;

impl AttestationVerifier for NoEnclave {
    fn verify(&self, _: &AttestationDoc, _: Instant) -> Result<VerifiedAttestation, VerifyError> {
        Err(VerifyError::AttestationChainInvalid)
    }
}

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn hex_fixed<const N: usize>(text: &str) -> Result<[u8; N], String> {
    HexBytes::from_hex(text)
        .map_err(|e| e.to_string())?
        .as_slice()
        .try_into()
        .map_err(|_| format!("expected {N} bytes"))
}

fn respond(
    mut stream: TcpStream,
    op: &Operator<StaticKeys, SystemClock, NoEnclave, OsRng>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let mut length = 0usize;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header)?;
        let header = header.trim();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap_or(0).min(1 << 20);
            }
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    let response = handle(op, method, path, &body);
    let kind = if path == "/metrics" {
        "text/plain"
    } else {
        "application/json"
    };
    write!(
        stream,
        "HTTP/1.1 {} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        response.status,
        response.body.len(),
        response.body
    )
}

fn run() -> Result<(), String> {
    let program = ProgramId::from_bytes(hex_fixed(&env("FACTORCHECK_OPERATOR_PROGRAM")?)?);
    let epoch: u32 = env("FACTORCHECK_OPERATOR_EPOCH")?
        .parse()
        .map_err(|_| "bad epoch")?;
    let index: u8 = env("FACTORCHECK_OPERATOR_INDEX")?
        .parse()
        .map_err(|_| "bad index")?;
    let share = KeyShare::from_bytes(
        OperatorIndex(index),
        hex_fixed(&env("FACTORCHECK_OPERATOR_SHARE")?)?,
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut factors = BTreeMap::new();
    for pair in env("FACTORCHECK_OPERATOR_FACTOR_KEYS")
        .unwrap_or_default()
        .split(',')
        .filter(|p| !p.is_empty())
    {
        let (factor, key) = pair.split_once(':').ok_or("bad factor key pair")?;
        factors.insert(
            hex_fixed::<16>(factor)?,
            Ed25519PublicKey::from_bytes(hex_fixed(key)?),
        );
    }
    let operator = Operator::new(
        OperatorConfig::new(program),
        KeyEpoch::new(epoch),
        share,
        StaticKeys(factors),
        SystemClock,
        NoEnclave,
        OsRng,
    );
    let bind =
        std::env::var("FACTORCHECK_OPERATOR_BIND").unwrap_or_else(|_| "127.0.0.1:8081".to_string());
    let listener = TcpListener::bind(&bind).map_err(|e| e.to_string())?;
    for stream in listener.incoming().flatten() {
        if let Err(e) = respond(stream, &operator) {
            eprintln!("connection error: {e}");
        }
    }
    Ok(())
}

fn main() {
    if let Err(message) = run() {
        eprintln!("operator: {message}");
        std::process::exit(1);
    }
}
