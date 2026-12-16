//! The operator co-signer client (FR-REG-09, D-09, D-s5-l5b-3): `AnchorCoSigner` over
//! `POST /v1/operator/anchor-sign` on loopback HTTP, with one overall time bound per call. The client never
//! fabricates a signature: an answer from another signer, of the wrong length or with a bad recovery byte is
//! `PortError::Integrity`.

use factorcheck_domain::shared::HexBytes;
use factorcheck_ports::{AnchorCoSigner, AnchorProposal, AnchorSignature, PortError};
use serde_json::{json, Value};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const ROUTE: &str = "/v1/operator/anchor-sign";
const MAX_REPLY: usize = 64 * 1024;

/// An [`AnchorCoSigner`] speaking to one operator service.
#[derive(Debug, Clone)]
pub struct HttpCoSigner {
    addr: SocketAddr,
    signer: [u8; 20],
    timeout: Duration,
}

impl HttpCoSigner {
    /// A client for the operator at `addr` whose anchor address is `signer`; one call takes at most `timeout`.
    pub fn new(addr: SocketAddr, signer: [u8; 20], timeout: Duration) -> HttpCoSigner {
        HttpCoSigner {
            addr,
            signer,
            timeout,
        }
    }

    fn exchange(&self, body: &[u8]) -> Result<(u16, Vec<u8>), PortError> {
        let deadline = Instant::now() + self.timeout;
        let mut stream = TcpStream::connect_timeout(&self.addr, self.timeout).map_err(|e| {
            if is_timeout(&e) {
                PortError::Timeout
            } else {
                PortError::Unavailable
            }
        })?;
        let mut raw = format!(
            "POST {ROUTE} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.addr,
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(body);
        stream
            .set_write_timeout(Some(self.timeout))
            .and_then(|()| stream.write_all(&raw))
            .map_err(|e| io_error(&e))?;
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(PortError::Timeout);
            }
            stream
                .set_read_timeout(Some(left))
                .map_err(|_| PortError::Internal)?;
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    bytes.extend_from_slice(&chunk[..n]);
                    if bytes.len() > MAX_REPLY {
                        return Err(PortError::Integrity);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error(&e)),
            }
        }
        parse(&bytes).ok_or(PortError::Unavailable)
    }
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

fn io_error(e: &std::io::Error) -> PortError {
    if is_timeout(e) {
        PortError::Timeout
    } else {
        PortError::Unavailable
    }
}

fn parse(bytes: &[u8]) -> Option<(u16, Vec<u8>)> {
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&bytes[..split]).ok()?;
    let status = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    Some((status, bytes[split + 4..].to_vec()))
}

fn field<const N: usize>(value: &Value, name: &str) -> Result<[u8; N], PortError> {
    value
        .get(name)
        .and_then(Value::as_str)
        .and_then(|text| HexBytes::from_hex(text).ok())
        .and_then(|bytes| <[u8; N]>::try_from(bytes.as_slice()).ok())
        .ok_or(PortError::Integrity)
}

impl AnchorCoSigner for HttpCoSigner {
    fn signer_address(&self) -> [u8; 20] {
        self.signer
    }

    fn cosign(&self, proposal: &AnchorProposal) -> Result<AnchorSignature, PortError> {
        let body = json!({
            "program_id": proposal.program_id.to_hex(),
            "epoch": proposal.epoch.get(),
            "size": proposal.size.get(),
            "root": proposal.root.to_hex(),
            "nonce": proposal.nonce,
        })
        .to_string();
        let (status, reply) = self.exchange(body.as_bytes())?;
        match status {
            200 => {}
            409 => return Err(PortError::Integrity),
            _ => return Err(PortError::Unavailable),
        }
        let value: Value = serde_json::from_slice(&reply).map_err(|_| PortError::Integrity)?;
        let signer = field::<20>(&value, "signer")?;
        let signature = field::<65>(&value, "signature")?;
        if signer != self.signer || !matches!(signature[64], 27 | 28) {
            return Err(PortError::Integrity);
        }
        Ok(AnchorSignature { signer, signature })
    }
}
