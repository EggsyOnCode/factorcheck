//! The supplier-side prover: one notarized MPC-TLS session with a portal, selective disclosure of the mapped
//! fields only (FR-ZK-01, FR-ZK-02, FR-ZK-04; error mapping D-s3-l3b-6).

use crate::ed25519::ED25519_SIGNATURE;
use crate::envelope::{encode_inner, Envelope, FieldSpan};
use crate::jsonpath::JsonPath;
use factorcheck_ports::error::SourceError;
use futures::io::{AsyncReadExt as _, AsyncWriteExt as _};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer as PkiCertificateDer;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::net::SocketAddr;
use tlsn::attestation::request::{Request as AttestationRequest, RequestConfig};
use tlsn::config::prove::ProveConfig;
use tlsn::config::prover::ProverConfig as TlsnProverConfig;
use tlsn::config::tls::TlsClientConfig;
use tlsn::config::tls_commit::mpc::MpcTlsConfig;
use tlsn::connection::{DnsName, HandshakeData, ServerName};
use tlsn::prover::ProverOutput;
use tlsn::transcript::TranscriptCommitConfig;
use tlsn::webpki::{CertificateDer, RootCertStore};
use tlsn::Session;
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncReadCompatExt as _;

/// Most request bytes a session may send (MPC preprocessing is sized by this).
const MAX_SENT_DATA: usize = 4096;
/// Most response bytes a session may receive.
const MAX_RECV_DATA: usize = 16384;
/// Largest attestation the prover accepts from the notary.
const MAX_ATTESTATION_BYTES: u64 = 4 * 1024 * 1024;

/// Prover process configuration (the notary endpoint is not part of the adapter YAML, D-49.13).
#[derive(Debug, Clone)]
pub struct ProverConfig {
    /// Notary to run the MPC-TLS session with.
    pub notary_addr: SocketAddr,
    /// PEM of the root certificate(s) the portal's certificate must chain to.
    pub trusted_root_pem: String,
}

/// One notarized request to a portal.
#[derive(Debug, Clone)]
pub struct ProveRequest {
    /// Expected server name (SNI and certificate name).
    pub server_name: String,
    /// Where to connect (a mock portal listens on 127.0.0.1).
    pub server_addr: SocketAddr,
    /// HTTP method, `GET`.
    pub method: String,
    /// Request path, already templated.
    pub path: String,
    /// Credential headers (name, value), for example `Authorization` and `Cookie`; sent but never disclosed.
    pub credentials: Vec<(String, String)>,
    /// Schema field name to JSONPath: the only fields the presentation discloses.
    pub fields: BTreeMap<String, String>,
}

/// The supplier-side prover.
pub struct Prover {
    config: ProverConfig,
}

fn clean(text: &str) -> bool {
    !text.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn unavailable<E: Debug>(_: E) -> SourceError {
    SourceError::Unavailable
}

/// A server that refuses TLS 1.2 answers the TLS 1.2-only ClientHello with a protocol_version alert (FR-ZK-04).
fn classify<E: Debug>(error: &E) -> SourceError {
    let text = format!("{error:?}").to_ascii_lowercase();
    if text.contains("protocolversion") || text.contains("protocol version") {
        SourceError::UnsupportedTls
    } else {
        SourceError::Unavailable
    }
}

pub(crate) fn root_store(pem: &str) -> RootCertStore {
    let roots = PkiCertificateDer::pem_slice_iter(pem.as_bytes())
        .filter_map(Result::ok)
        .map(|der| CertificateDer(der.as_ref().to_vec()))
        .collect();
    RootCertStore { roots }
}

/// The part of a request that does not depend on what the presentation discloses.
pub(crate) struct Target<'a> {
    pub server_name: &'a str,
    pub server_addr: SocketAddr,
    pub method: &'a str,
    pub path: &'a str,
    pub credentials: &'a [(String, String)],
}

/// What a session discloses of the received transcript.
pub(crate) struct Disclosure {
    /// Field spans stored in the envelope (empty for a document).
    pub spans: Vec<FieldSpan>,
    /// Received ranges revealed.
    pub ranges: Vec<std::ops::Range<usize>>,
}

fn http_request(request: &Target<'_>) -> Result<Vec<u8>, SourceError> {
    if request.method != "GET"
        || !request.path.starts_with('/')
        || request.path.contains(' ')
        || !clean(request.path)
        || !clean(request.server_name)
    {
        return Err(SourceError::ConfigInvalid);
    }
    let mut text = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        request.path, request.server_name
    );
    for (name, value) in request.credentials {
        if name.is_empty() || name.contains(':') || !clean(name) || !clean(value) {
            return Err(SourceError::ConfigInvalid);
        }
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str("\r\n");
    Ok(text.into_bytes())
}

/// Offset of the response body and whether the page is a plain 200 answer with a delimited body.
pub(crate) fn response_body(response: &[u8]) -> Result<usize, SourceError> {
    let head_end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(SourceError::Malformed)?;
    let head = String::from_utf8_lossy(&response[..head_end]).to_ascii_lowercase();
    if !head.starts_with("http/1.1 200") {
        return Err(SourceError::Unavailable);
    }
    if head.contains("transfer-encoding") || head.contains("content-encoding") {
        return Err(SourceError::Malformed);
    }
    Ok(head_end + 4)
}

impl Prover {
    /// Builds a prover.
    pub fn new(config: ProverConfig) -> Prover {
        Prover { config }
    }

    /// Notarizes one TLS 1.2 session and returns the serialized presentation. Errors: a server that does not
    /// speak TLS 1.2 is `UnsupportedTls`; a refused connection, unreachable notary, untrusted certificate or
    /// a non-200 response is `Unavailable`; a field path matching nothing is `AmbiguousField`.
    pub fn prove(&self, request: &ProveRequest) -> Result<Vec<u8>, SourceError> {
        let paths = request
            .fields
            .iter()
            .map(|(name, path)| JsonPath::parse(path).map(|p| (name.clone(), p)))
            .collect::<Result<Vec<_>, _>>()?;
        let target = Target {
            server_name: &request.server_name,
            server_addr: request.server_addr,
            method: &request.method,
            path: &request.path,
            credentials: &request.credentials,
        };
        let plan = |received: &[u8]| {
            let body_at = response_body(received)?;
            let body = &received[body_at..];
            let mut spans = Vec::new();
            for (name, path) in &paths {
                let located = path.locate_member(body, name)?;
                let shift = |r: std::ops::Range<usize>| {
                    let start =
                        u32::try_from(r.start + body_at).map_err(|_| SourceError::Malformed)?;
                    let end = u32::try_from(r.end + body_at).map_err(|_| SourceError::Malformed)?;
                    Ok::<_, SourceError>((start, end))
                };
                let (reveal_start, reveal_end) = shift(located.reveal)?;
                let (value_start, value_end) = shift(located.value)?;
                spans.push(FieldSpan {
                    name: name.clone(),
                    reveal_start,
                    reveal_end,
                    value_start,
                    value_end,
                });
            }
            let ranges = spans
                .iter()
                .map(|s| s.reveal_start as usize..s.reveal_end as usize)
                .collect();
            Ok(Disclosure { spans, ranges })
        };
        self.run(&target, plan)
    }

    /// Runs one notarized session and discloses what `plan` selects from the received transcript.
    pub(crate) fn run(
        &self,
        target: &Target<'_>,
        plan: impl FnOnce(&[u8]) -> Result<Disclosure, SourceError>,
    ) -> Result<Vec<u8>, SourceError> {
        let http = http_request(target)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(unavailable)?;
        runtime.block_on(self.session(target, &http, plan))
    }

    async fn session(
        &self,
        request: &Target<'_>,
        http: &[u8],
        plan: impl FnOnce(&[u8]) -> Result<Disclosure, SourceError>,
    ) -> Result<Vec<u8>, SourceError> {
        let server_name = ServerName::Dns(
            DnsName::try_from(request.server_name).map_err(|_| SourceError::ConfigInvalid)?,
        );
        let notary = TcpStream::connect(self.config.notary_addr)
            .await
            .map_err(unavailable)?;
        notary.set_nodelay(true).map_err(unavailable)?;

        let session = Session::new(notary.compat());
        let (driver, mut handle) = session.split();
        let driver_task = tokio::spawn(driver);

        let prover = handle
            .new_prover(TlsnProverConfig::builder().build().map_err(unavailable)?)
            .map_err(unavailable)?
            .commit(
                MpcTlsConfig::builder()
                    .max_sent_data(MAX_SENT_DATA)
                    .max_recv_data(MAX_RECV_DATA)
                    .build()
                    .map_err(unavailable)?,
            )
            .await
            .map_err(unavailable)?;

        // Connect to the portal only now: MPC preprocessing can take longer than a portal waits on an idle socket.
        let server = TcpStream::connect(request.server_addr)
            .await
            .map_err(unavailable)?;
        server.set_nodelay(true).map_err(unavailable)?;
        let tls_config = TlsClientConfig::builder()
            .server_name(server_name.clone())
            .root_store(root_store(&self.config.trusted_root_pem))
            .build()
            .map_err(unavailable)?;
        let (mut tls, prover) = prover
            .connect(tls_config, server.compat())
            .map_err(unavailable)?;
        let prover_task = tokio::spawn(std::future::IntoFuture::into_future(prover));

        let exchange = async {
            tls.write_all(http).await?;
            tls.flush().await?;
            let mut response = Vec::new();
            tls.read_to_end(&mut response).await?;
            tls.close().await?;
            Ok::<_, std::io::Error>(response)
        };
        let (exchange, prover) = futures::join!(exchange, prover_task);
        let mut prover = match prover {
            Ok(Ok(prover)) => prover,
            Ok(Err(e)) => return Err(classify(&e)),
            Err(e) => return Err(unavailable(e)),
        };
        exchange.map_err(|e| classify(&e))?;

        let received = prover.transcript().received().to_vec();
        let Disclosure { spans, ranges } = plan(&received)?;

        let mut commit = TranscriptCommitConfig::builder(prover.transcript());
        for range in &ranges {
            commit.commit_recv(range.clone()).map_err(unavailable)?;
        }
        let commit = commit.build().map_err(unavailable)?;
        let mut request_config = RequestConfig::builder();
        request_config.signature_alg(ED25519_SIGNATURE);
        request_config.transcript_commit(commit.clone());
        let request_config = request_config.build().map_err(unavailable)?;
        let mut prove_config = ProveConfig::builder(prover.transcript());
        prove_config.transcript_commit(commit);
        let prove_config = prove_config.build().map_err(unavailable)?;

        let ProverOutput {
            transcript_commitments,
            transcript_secrets,
            ..
        } = prover.prove(&prove_config).await.map_err(unavailable)?;
        let transcript = prover.transcript().clone();
        let tls_transcript = prover.tls_transcript().clone();
        prover.close().await.map_err(unavailable)?;

        let mut builder = AttestationRequest::builder(&request_config);
        builder
            .server_name(server_name)
            .handshake_data(HandshakeData {
                certs: tls_transcript
                    .server_cert_chain()
                    .ok_or(SourceError::Unavailable)?
                    .to_vec(),
                sig: tls_transcript
                    .server_signature()
                    .ok_or(SourceError::Unavailable)?
                    .clone(),
                binding: tls_transcript.certificate_binding().clone(),
            })
            .transcript(transcript)
            .transcript_commitments(transcript_secrets, transcript_commitments);
        let provider = crate::presentation::base_provider();
        let (attestation_request, secrets) = builder.build(&provider).map_err(unavailable)?;

        handle.close();
        let mut socket = driver_task
            .await
            .map_err(unavailable)?
            .map_err(unavailable)?;
        socket
            .write_all(&encode_inner(&attestation_request).ok_or(SourceError::Unavailable)?)
            .await
            .map_err(unavailable)?;
        socket.close().await.map_err(unavailable)?;
        let mut attestation_bytes = Vec::new();
        (&mut socket)
            .take(MAX_ATTESTATION_BYTES)
            .read_to_end(&mut attestation_bytes)
            .await
            .map_err(unavailable)?;
        let attestation: tlsn::attestation::Attestation =
            crate::envelope::decode_inner(&attestation_bytes).ok_or(SourceError::Unavailable)?;
        attestation_request
            .validate(&attestation, &provider)
            .map_err(unavailable)?;

        let mut proof = secrets.transcript_proof_builder();
        for range in &ranges {
            proof.reveal_recv(range.clone()).map_err(unavailable)?;
        }
        let proof = proof.build().map_err(unavailable)?;
        let mut presentation = attestation.presentation_builder(&provider);
        presentation
            .identity_proof(secrets.identity_proof())
            .transcript_proof(proof);
        let presentation = presentation.build().map_err(unavailable)?;
        let presentation = encode_inner(&presentation).ok_or(SourceError::Unavailable)?;
        Envelope::new(spans, presentation)
            .encode()
            .ok_or(SourceError::Unavailable)
    }
}
