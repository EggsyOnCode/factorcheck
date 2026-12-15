//! Local TLSNotary notary service (lane L3b, FR-ZK-01, FR-ZK-03).
//!
//! The notary runs the MPC-TLS verifier side of the pinned TLSNotary release (D-15, D-s3-l3b-1) and signs an
//! attestation of the session with an ed25519 key derived from `signing_seed`, so the public key fits the frozen
//! `Expectation::notary_key: Ed25519PublicKey` (D-s3-l3b-3). The notary learns neither the plaintext nor the
//! credentials of the session. It does not attest to the server certificate chain: the supplier's presentation
//! opens the certificate and the FactorCheck verifier validates it against its own roots (D-s3-l3b-9).

use ed25519_dalek::{Signer as _, SigningKey};
use futures::io::{AsyncReadExt as _, AsyncWriteExt as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdListener};
use std::thread::JoinHandle;
use std::time::Duration;
use tlsn::attestation::request::Request as AttestationRequest;
use tlsn::attestation::signing::{
    KeyAlgId, Signature, SignatureAlgId, SignatureError, Signer, VerifyingKey,
};
use tlsn::attestation::{Attestation, AttestationConfig, CryptoProvider};
use tlsn::config::verifier::VerifierConfig;
use tlsn::connection::{CertBinding, ConnectionInfo, TranscriptLength};
use tlsn::transcript::ContentType;
use tlsn::verifier::{VerifierCommitStart, VerifierOutput};
use tlsn::webpki::RootCertStore;
use tlsn::Session;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_util::compat::TokioAsyncReadCompatExt as _;

/// Custom TLSNotary signature algorithm id of the ed25519 notary signature (ids 128 and above are free).
const ED25519_SIGNATURE: SignatureAlgId = SignatureAlgId::new(128);
/// Custom TLSNotary key algorithm id of the ed25519 notary key.
const ED25519_KEY: KeyAlgId = KeyAlgId::new(128);
/// Largest attestation request the notary reads from a prover.
const MAX_REQUEST_BYTES: u64 = 4 * 1024 * 1024;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Notary configuration (process configuration, D-49.13).
#[derive(Debug, Clone)]
pub struct Config {
    /// TCP port on 127.0.0.1; 0 picks a free port.
    pub port: u16,
    /// ed25519 seed (RFC 8032 private key bytes) of the attestation signing key.
    pub signing_seed: [u8; 32],
}

/// A running notary. Dropping it without `shutdown` must not leave the process hanging.
pub struct Server {
    addr: SocketAddr,
    public_key: [u8; 32],
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// Binds 127.0.0.1 and serves TLSNotary sessions. `Err` for a taken port.
    pub fn start(config: Config) -> std::io::Result<Server> {
        let listener = StdListener::bind((Ipv4Addr::LOCALHOST, config.port))?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let key = SigningKey::from_bytes(&config.signing_seed);
        let public_key = key.verifying_key().to_bytes();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        let (stop, stopped) = oneshot::channel();
        let thread = std::thread::spawn(move || {
            runtime.block_on(serve(listener, key, stopped));
            runtime.shutdown_timeout(Duration::from_secs(2));
        });
        Ok(Server {
            addr,
            public_key,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// Bound address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// ed25519 public key (32 bytes) matching `Config::signing_seed`.
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Stops the service; returns when the port refuses connections.
    pub fn shutdown(self) {
        drop(self);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn serve(listener: StdListener, key: SigningKey, mut stopped: oneshot::Receiver<()>) {
    let Ok(listener) = TcpListener::from_std(listener) else {
        return;
    };
    loop {
        tokio::select! {
            _ = &mut stopped => return,
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    let key = key.clone();
                    tokio::spawn(async move {
                        // A failed session (hang-up, bad protocol) only ends that session.
                        let _ = notarize(stream, key).await;
                    });
                }
            }
        }
    }
}

struct Ed25519Signer(SigningKey);

impl Signer for Ed25519Signer {
    fn alg_id(&self) -> SignatureAlgId {
        ED25519_SIGNATURE
    }

    fn sign(&self, msg: &[u8]) -> Result<Signature, SignatureError> {
        Ok(Signature {
            alg: ED25519_SIGNATURE,
            data: self.0.sign(msg).to_bytes().to_vec(),
        })
    }

    fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            alg: ED25519_KEY,
            data: self.0.verifying_key().to_bytes().to_vec(),
        }
    }
}

fn application_data_len(records: &[tlsn::transcript::Record]) -> u32 {
    let total: usize = records
        .iter()
        .filter(|r| r.typ == ContentType::ApplicationData)
        .map(|r| r.ciphertext.len())
        .sum();
    u32::try_from(total).unwrap_or(u32::MAX)
}

async fn notarize(stream: TcpStream, key: SigningKey) -> Result<(), BoxError> {
    stream.set_nodelay(true)?;
    let session = Session::new(stream.compat());
    let (driver, mut handle) = session.split();
    let driver_task = tokio::spawn(driver);

    // The notary attests no certificate chain (nothing of the server identity is disclosed to it), so the root
    // store stays empty: no root of the notary can widen or narrow what the FactorCheck verifier trusts.
    let config = VerifierConfig::builder()
        .root_store(RootCertStore { roots: Vec::new() })
        .build()?;
    let verifier = match handle.new_verifier(config)?.commit().await? {
        VerifierCommitStart::Mpc(verifier) => verifier.accept().await?.run().await?,
        VerifierCommitStart::Proxy(verifier) => {
            verifier.reject(Some("expecting to use MPC-TLS")).await?;
            return Err("protocol configuration rejected".into());
        }
    };
    let (
        VerifierOutput {
            transcript_commitments,
            ..
        },
        verifier,
    ) = verifier.verify().await?.accept().await?;
    let tls_transcript = verifier.tls_transcript().clone();
    verifier.close().await?;

    handle.close();
    let mut socket = driver_task.await??;

    let mut request_bytes = Vec::new();
    (&mut socket)
        .take(MAX_REQUEST_BYTES)
        .read_to_end(&mut request_bytes)
        .await?;
    let request: AttestationRequest = bincode::deserialize(&request_bytes)?;

    let mut provider = CryptoProvider::default();
    provider.signer.set_signer(Box::new(Ed25519Signer(key)));
    let mut config = AttestationConfig::builder();
    config.supported_signature_algs(Vec::from_iter(provider.signer.supported_algs()));
    let config = config.build()?;

    let CertBinding::V1_2(binding) = tls_transcript.certificate_binding() else {
        return Err("unsupported certificate binding".into());
    };
    let mut builder = Attestation::builder(&config).accept_request(request)?;
    builder
        .connection_info(ConnectionInfo {
            time: tls_transcript.time(),
            version: tls_transcript.version(),
            transcript_length: TranscriptLength {
                sent: application_data_len(tls_transcript.sent()),
                received: application_data_len(tls_transcript.recv()),
            },
        })
        .server_ephemeral_key(binding.server_ephemeral_key.clone())
        .transcript_commitments(transcript_commitments);
    let attestation = builder.build(&provider)?;

    socket.write_all(&bincode::serialize(&attestation)?).await?;
    socket.close().await?;
    Ok(())
}

fn parse_seed(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(seed)
}

fn parse_args(args: &[String]) -> Option<Config> {
    let mut port = None;
    let mut seed = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next()?;
        match flag.as_str() {
            "--port" => port = Some(value.parse::<u16>().ok()?),
            "--seed-hex" => seed = Some(parse_seed(value)?),
            _ => return None,
        }
    }
    Some(Config {
        port: port?,
        signing_seed: seed?,
    })
}

/// Binary entry: `factorcheck-notary --port <n> --seed-hex <64 hex chars>`. Prints `listening <addr>` then
/// `public_key <hex>` and serves until killed; exit code 2 for bad or missing arguments.
pub fn run(args: &[String]) -> i32 {
    let Some(config) = parse_args(args) else {
        eprintln!("usage: factorcheck-notary --port <n> --seed-hex <64 hex chars>");
        return 2;
    };
    let server = match Server::start(config) {
        Ok(server) => server,
        Err(e) => {
            eprintln!("cannot start the notary: {e}");
            return 1;
        }
    };
    let key: String = server
        .public_key()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("listening {}", server.addr());
    println!("public_key {key}");
    loop {
        std::thread::park();
    }
}
