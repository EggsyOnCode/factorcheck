//! Fixtures of the L4cxml zkTLS tests (test author): a TLS 1.2 mock cXML network behind a session token, the
//! real notary of `common`, honest document presentations from the real `Prover::prove_document`, and an
//! ADVERSARIAL prover (`evil`) that notarizes the same session but reveals ranges the test chooses, so the
//! disclosure attacks of D-s4-l4cxml-1 are real presentations signed by the real notary, not hand-edited bytes.
//!
//! The adversary only chooses what to reveal. It copies the session code of the production prover (the part that
//! is not about disclosure) and builds the same envelope (magic `FCZKTLS1`, no field spans, the TLSNotary
//! presentation), so a verifier that ignores the layout of the revealed ranges would accept its output.

use super::common::{env, now_ms, NOTARY_SEED};
use factorcheck_domain::shared::{Ed25519PublicKey, FreshnessLimit, Instant};
use factorcheck_mock_cxml_network::{Config, Document, Server};
use factorcheck_mock_portal::certs::{Ca, DEFAULT_NAMES};
use factorcheck_mock_portal::{Tls, TlsMode};
use factorcheck_ports::error::VerifyError;
use factorcheck_zktls::{
    DocumentRequest, DocumentVerifier, Prover, ProverConfig, VerifiedDocument,
};
use futures::io::{AsyncReadExt as _, AsyncWriteExt as _};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer as PkiCertificateDer;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::{Mutex, OnceLock};
use tlsn::attestation::presentation::Presentation;
use tlsn::attestation::request::{Request as AttestationRequest, RequestConfig};
use tlsn::attestation::signing::{
    KeyAlgId, SignatureAlgId, SignatureError, SignatureVerifier, VerifyingKey,
};
use tlsn::attestation::CryptoProvider;
use tlsn::config::prove::ProveConfig;
use tlsn::config::prover::ProverConfig as TlsnProverConfig;
use tlsn::config::tls::TlsClientConfig;
use tlsn::config::tls_commit::mpc::MpcTlsConfig;
use tlsn::connection::{DnsName, HandshakeData, ServerName};
use tlsn::prover::ProverOutput;
use tlsn::transcript::TranscriptCommitConfig;
use tlsn::verifier::ServerCertVerifier;
use tlsn::webpki::{CertificateDer, RootCertStore};
use tlsn::Session;
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncReadCompatExt as _;

pub const HOST: &str = "cxml.test";
pub const NET_TOKEN: &str = "net-token-4711";
/// A shared secret a careless network might put into a document header.
pub const SHARED_SECRET: &str = "s3cr3t-shared-4242";
pub const FRESH: u64 = 86_400;

pub fn freshness() -> FreshnessLimit {
    FreshnessLimit::from_secs(FRESH).expect("freshness")
}

// ---- documents ----------------------------------------------------------------------------------------------

/// A cXML payload around `requests`; `sender_extra` goes inside the Sender element after its Credential.
pub fn cxml(sender_extra: &str, requests: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<cXML payloadID=\"20260305100000.1@network.example.test\" timestamp=\"2026-03-05T10:00:00-05:00\" version=\"1.2.067\">\n  <Header>\n    <From><Credential domain=\"NetworkID\"><Identity>SUPPLIER-0001</Identity></Credential></From>\n    <To><Credential domain=\"DUNS\"><Identity>123456789</Identity></Credential></To>\n    <Sender><Credential domain=\"NetworkID\"><Identity>NETWORK-HUB</Identity>{sender_extra}</Credential></Sender>\n  </Header>\n  <Request deploymentMode=\"test\">\n{requests}\n  </Request>\n</cXML>\n"
    )
}

pub fn invoice_request(id: &str, po: &str, gross: &str) -> String {
    format!(
        "    <InvoiceDetailRequest>\n      <InvoiceDetailRequestHeader invoiceID=\"{id}\" purpose=\"standard\" operation=\"new\" invoiceDate=\"2026-03-05T10:00:00-05:00\" invoiceOrigin=\"supplier\"/>\n      <InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID=\"{po}\"/></InvoiceDetailOrderInfo></InvoiceDetailOrder>\n      <InvoiceDetailSummary><GrossAmount><Money currency=\"USD\">{gross}</Money></GrossAmount></InvoiceDetailSummary>\n    </InvoiceDetailRequest>"
    )
}

/// A StatusUpdateRequest with one InvoiceStatus of `kind` (approved, paid, rejected).
pub fn status_request(id: &str, kind: &str, paid: Option<(&str, &str)>) -> String {
    let payment = paid
        .map(|(amount, date)| {
            format!(
                "<PartialAmount><Money currency=\"USD\">{amount}</Money></PartialAmount><PaymentInformation paymentDate=\"{date}\"/>"
            )
        })
        .unwrap_or_default();
    format!(
        "    <StatusUpdateRequest>\n      <Status code=\"200\" text=\"OK\"/>\n      <InvoiceStatus type=\"{kind}\"><InvoiceIDInfo invoiceID=\"{id}\" invoiceDate=\"2026-03-05T10:00:00-05:00\"/>{payment}</InvoiceStatus>\n    </StatusUpdateRequest>"
    )
}

/// The network view of INV-1001 the customer approved: invoice and status in one message.
pub fn approved_view() -> String {
    cxml(
        "",
        &format!(
            "{}\n{}",
            invoice_request("INV-1001", "PO-77", "1250.50"),
            status_request("INV-1001", "approved", None)
        ),
    )
}

/// The approved view with `secret` in the sender credential.
fn cred_doc(secret: &str) -> String {
    cxml(
        secret,
        &format!(
            "{}\n{}",
            invoice_request("INV-1001", "PO-77", "1250.50"),
            status_request("INV-1001", "approved", None)
        ),
    )
}

pub fn documents() -> Vec<(&'static str, String)> {
    vec![
        ("INV-1001.xml", approved_view()),
        // The same view with a credential in the sender header.
        (
            "CRED.xml",
            cxml(
                &format!("<SharedSecret>{SHARED_SECRET}</SharedSecret>"),
                &format!(
                    "{}\n{}",
                    invoice_request("INV-1001", "PO-77", "1250.50"),
                    status_request("INV-1001", "approved", None)
                ),
            ),
        ),
        ("CRED-SIG.xml", cred_doc("<DigitalSignature type=\"x509\">c2lnbmF0dXJl</DigitalSignature>")),
        ("CRED-MAC.xml", cred_doc("<CredentialMac type=\"FromSenderCredential\" algorithm=\"HMAC-SHA1-96\" creationDate=\"2026-03-05T10:00:00-05:00\" expirationDate=\"2026-03-06T10:00:00-05:00\">bWFj</CredentialMac>")),
        (
            "CRED-NS.xml",
            cred_doc(&format!(
                "<c:SharedSecret xmlns:c=\"urn:example:credential\">{SHARED_SECRET}</c:SharedSecret>"
            )),
        ),
        (
            "CRED-CDATA.xml",
            cred_doc(&format!(
                "<![CDATA[<SharedSecret>{SHARED_SECRET}</SharedSecret>]]>"
            )),
        ),
        // Approved first, then a later rejection of the same invoice: what the supplier would like to hide.
        (
            "TWO.xml",
            cxml(
                "",
                &format!(
                    "{}\n{}\n{}",
                    invoice_request("INV-1001", "PO-77", "1250.50"),
                    status_request("INV-1001", "approved", None),
                    status_request("INV-1001", "rejected", None)
                ),
            ),
        ),
        // A comment and a CDATA section that change nothing for a parser but could mislead a partial reader.
        (
            "NOTES.xml",
            cxml(
                "",
                &format!(
                    "    <!-- supplier note: status paid -->\n{}\n{}\n    <![CDATA[<InvoiceStatus type=\"paid\"/>]]>",
                    invoice_request("INV-1001", "PO-77", "1250.50"),
                    status_request("INV-1001", "approved", None)
                ),
            ),
        ),
    ]
}

// ---- the network and the notary -------------------------------------------------------------------------

pub struct Net {
    pub addr: SocketAddr,
    pub ca_pem: String,
}

pub fn net() -> &'static Net {
    static NET: OnceLock<Net> = OnceLock::new();
    NET.get_or_init(|| start_net(TlsMode::Tls12Only))
}

pub fn net13() -> &'static Net {
    static NET: OnceLock<Net> = OnceLock::new();
    NET.get_or_init(|| start_net(TlsMode::Tls13Only))
}

fn start_net(mode: TlsMode) -> Net {
    let ca = Ca::generate().expect("ca");
    let leaf = ca.issue_server(DEFAULT_NAMES).expect("leaf");
    let server = Server::start_tls(
        Config {
            port: 0,
            documents: documents()
                .into_iter()
                .map(|(name, body)| Document {
                    name: name.to_string(),
                    body: body.into_bytes(),
                })
                .collect(),
        },
        Tls {
            mode,
            cert_pem: leaf.cert_pem,
            key_pem: leaf.key_pem,
        },
        NET_TOKEN.to_string(),
    )
    .expect("start the mock cXML network");
    let addr = server.addr();
    let _ = Box::leak(Box::new(server));
    Net {
        addr,
        ca_pem: ca.cert_pem(),
    }
}

pub fn credentials() -> Vec<(String, String)> {
    vec![
        ("Authorization".to_string(), format!("Bearer {NET_TOKEN}")),
        ("Cookie".to_string(), format!("session={NET_TOKEN}")),
    ]
}

pub fn request(net: &Net, name: &str) -> DocumentRequest {
    DocumentRequest {
        server_name: HOST.to_string(),
        server_addr: net.addr,
        method: "GET".to_string(),
        path: format!("/documents/{name}"),
        credentials: credentials(),
    }
}

pub fn prover(net: &Net) -> Prover {
    Prover::new(ProverConfig {
        notary_addr: env().notary_addr,
        trusted_root_pem: net.ca_pem.clone(),
    })
}

pub fn notary_key() -> Ed25519PublicKey {
    env().notary_key
}

/// An honest presentation of `/documents/<name>` (one MPC session per name and binary).
pub fn honest(name: &str) -> Vec<u8> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, Vec<u8>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Some(found) = cache.lock().expect("cache").get(name) {
        return found.clone();
    }
    let n = net();
    let bytes = prover(n)
        .prove_document(&request(n, name))
        .unwrap_or_else(|e| panic!("honest prove_document of {name}: {e:?}"));
    cache
        .lock()
        .expect("cache")
        .insert(name.to_string(), bytes.clone());
    bytes
}

pub fn verifier(net: &Net) -> DocumentVerifier {
    DocumentVerifier::new(&net.ca_pem)
}

pub fn verify_at(bytes: &[u8], now: Instant) -> Result<VerifiedDocument, VerifyError> {
    verifier(net()).verify(bytes, &notary_key(), HOST, now, freshness())
}

pub fn verify(bytes: &[u8]) -> Result<VerifiedDocument, VerifyError> {
    verify_at(bytes, Instant::from_millis(now_ms()))
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// ---- reading what a presentation reveals --------------------------------------------------------------------

struct Ed25519Verifier;

impl SignatureVerifier for Ed25519Verifier {
    fn alg_id(&self) -> SignatureAlgId {
        SignatureAlgId::new(128)
    }

    fn verify(&self, key: &VerifyingKey, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        use ed25519_dalek::{Signature, VerifyingKey as Key};
        if key.alg != KeyAlgId::new(128) {
            return Err(SignatureError::from_str("key algorithm"));
        }
        let key: [u8; 32] = key
            .data
            .as_slice()
            .try_into()
            .map_err(|_| SignatureError::from_str("key"))?;
        let key = Key::from_bytes(&key).map_err(|_| SignatureError::from_str("key"))?;
        let sig = Signature::from_slice(sig).map_err(|_| SignatureError::from_str("sig"))?;
        key.verify_strict(msg, &sig)
            .map_err(|_| SignatureError::from_str("signature"))
    }
}

fn root_store(pem: &str) -> RootCertStore {
    RootCertStore {
        roots: PkiCertificateDer::pem_slice_iter(pem.as_bytes())
            .filter_map(Result::ok)
            .map(|der| CertificateDer(der.as_ref().to_vec()))
            .collect(),
    }
}

fn provider(ca_pem: &str) -> CryptoProvider {
    let mut provider = CryptoProvider::default();
    provider.signature.set_verifier(Box::new(Ed25519Verifier));
    provider.cert = ServerCertVerifier::new(&root_store(ca_pem)).expect("roots");
    provider
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, n: usize) -> &'a [u8] {
    let out = &bytes[*at..*at + n];
    *at += n;
    out
}

/// The TLSNotary presentation inside an envelope with no field spans.
fn inner_presentation(envelope: &[u8]) -> Vec<u8> {
    let mut at = 0;
    assert_eq!(take(envelope, &mut at, 8), b"FCZKTLS1");
    let spans = u64::from_le_bytes(take(envelope, &mut at, 8).try_into().expect("8"));
    assert_eq!(spans, 0, "a document presentation carries no field spans");
    let len = usize::try_from(u64::from_le_bytes(
        take(envelope, &mut at, 8).try_into().expect("8"),
    ))
    .expect("len");
    take(envelope, &mut at, len).to_vec()
}

/// What a presentation reveals: (sent ranges, received ranges, received transcript length, received text). Panics on a presentation that does not verify under `ca_pem` (a fixture bug).
pub struct Revealed {
    pub sent: Vec<Range<usize>>,
    pub received: Vec<Range<usize>>,
    pub received_len: usize,
    pub received_text: Vec<u8>,
}

pub fn revealed(envelope: &[u8], ca_pem: &str) -> Revealed {
    let presentation: Presentation =
        bincode::deserialize(&inner_presentation(envelope)).expect("tlsn presentation");
    let output = presentation.verify(&provider(ca_pem)).expect("verifies");
    let transcript = output.transcript.expect("transcript");
    Revealed {
        sent: transcript.sent_authed().iter().collect(),
        received: transcript.received_authed().iter().collect(),
        received_len: transcript.len_received(),
        received_text: transcript
            .received_unsafe(transcript.len_received())
            .expect("received")
            .to_vec(),
    }
}

/// `ranges` with `hole` removed.
pub fn minus(ranges: &[Range<usize>], hole: Range<usize>) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    for r in ranges {
        if hole.end <= r.start || hole.start >= r.end {
            out.push(r.clone());
            continue;
        }
        if r.start < hole.start {
            out.push(r.start..hole.start);
        }
        if hole.end < r.end {
            out.push(hole.end..r.end);
        }
    }
    out
}

/// Position of `needle` in `hay` (first occurrence).
pub fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len())
        .position(|w| w == needle)
        .unwrap_or_else(|| {
            panic!(
                "{:?} not in the transcript",
                String::from_utf8_lossy(needle)
            )
        })
}

// ---- the adversarial prover -----------------------------------------------------------------------------------

/// What the adversary reveals, chosen after it saw both transcripts.
pub struct Reveal {
    pub sent: Vec<Range<usize>>,
    pub received: Vec<Range<usize>>,
}

/// One notarized GET of `/documents/<name>` whose revealed ranges are `choose(sent, received)`.
pub fn evil(name: &str, choose: impl FnOnce(&[u8], &[u8]) -> Reveal) -> Vec<u8> {
    let n = net();
    let e = env();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(evil_session(n, e.notary_addr, name, choose))
}

async fn evil_session(
    net: &Net,
    notary_addr: SocketAddr,
    name: &str,
    choose: impl FnOnce(&[u8], &[u8]) -> Reveal,
) -> Vec<u8> {
    let _ = NOTARY_SEED;
    let http = {
        let mut text = format!(
            "GET /documents/{name} HTTP/1.1\r\nHost: {HOST}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
        );
        for (k, v) in credentials() {
            text.push_str(&format!("{k}: {v}\r\n"));
        }
        text.push_str("\r\n");
        text.into_bytes()
    };
    let server_name = ServerName::Dns(DnsName::try_from(HOST).expect("dns"));
    let notary = TcpStream::connect(notary_addr).await.expect("notary");
    notary.set_nodelay(true).expect("nodelay");
    let session = Session::new(notary.compat());
    let (driver, mut handle) = session.split();
    let driver_task = tokio::spawn(driver);
    let prover = handle
        .new_prover(TlsnProverConfig::builder().build().expect("cfg"))
        .expect("prover")
        .commit(
            MpcTlsConfig::builder()
                .max_sent_data(4096)
                .max_recv_data(16384)
                .build()
                .expect("mpc"),
        )
        .await
        .expect("commit");
    let server = TcpStream::connect(net.addr).await.expect("server");
    server.set_nodelay(true).expect("nodelay");
    let tls_config = TlsClientConfig::builder()
        .server_name(server_name.clone())
        .root_store(root_store(&net.ca_pem))
        .build()
        .expect("tls cfg");
    let (mut tls, prover) = prover
        .connect(tls_config, server.compat())
        .expect("connect");
    let prover_task = tokio::spawn(std::future::IntoFuture::into_future(prover));
    let exchange = async {
        tls.write_all(&http).await?;
        tls.flush().await?;
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await?;
        tls.close().await?;
        Ok::<_, std::io::Error>(response)
    };
    let (exchange, prover) = futures::join!(exchange, prover_task);
    let mut prover = prover.expect("join").expect("prover finished");
    exchange.expect("exchange");

    let sent = prover.transcript().sent().to_vec();
    let received = prover.transcript().received().to_vec();
    let reveal = choose(&sent, &received);

    let mut commit = TranscriptCommitConfig::builder(prover.transcript());
    for r in &reveal.sent {
        commit.commit_sent(r.clone()).expect("commit sent");
    }
    for r in &reveal.received {
        commit.commit_recv(r.clone()).expect("commit recv");
    }
    let commit = commit.build().expect("commit cfg");
    let mut request_config = RequestConfig::builder();
    request_config.signature_alg(SignatureAlgId::new(128));
    request_config.transcript_commit(commit.clone());
    let request_config = request_config.build().expect("request cfg");
    let mut prove_config = ProveConfig::builder(prover.transcript());
    prove_config.transcript_commit(commit);
    let prove_config = prove_config.build().expect("prove cfg");
    let ProverOutput {
        transcript_commitments,
        transcript_secrets,
        ..
    } = prover.prove(&prove_config).await.expect("prove");
    let transcript = prover.transcript().clone();
    let tls_transcript = prover.tls_transcript().clone();
    prover.close().await.expect("close");

    let mut builder = AttestationRequest::builder(&request_config);
    builder
        .server_name(server_name)
        .handshake_data(HandshakeData {
            certs: tls_transcript.server_cert_chain().expect("chain").to_vec(),
            sig: tls_transcript.server_signature().expect("sig").clone(),
            binding: tls_transcript.certificate_binding().clone(),
        })
        .transcript(transcript)
        .transcript_commitments(transcript_secrets, transcript_commitments);
    let mut base = CryptoProvider::default();
    base.signature.set_verifier(Box::new(Ed25519Verifier));
    let (attestation_request, secrets) = builder.build(&base).expect("request");

    handle.close();
    let mut socket = driver_task.await.expect("join").expect("driver");
    socket
        .write_all(&bincode::serialize(&attestation_request).expect("encode"))
        .await
        .expect("send");
    socket.close().await.expect("close socket");
    let mut attestation_bytes = Vec::new();
    (&mut socket)
        .take(4 * 1024 * 1024)
        .read_to_end(&mut attestation_bytes)
        .await
        .expect("attestation");
    let attestation: tlsn::attestation::Attestation =
        bincode::deserialize(&attestation_bytes).expect("attestation");
    attestation_request
        .validate(&attestation, &base)
        .expect("validate");

    let mut proof = secrets.transcript_proof_builder();
    for r in &reveal.sent {
        proof.reveal_sent(r.clone()).expect("reveal sent");
    }
    for r in &reveal.received {
        proof.reveal_recv(r.clone()).expect("reveal recv");
    }
    let proof = proof.build().expect("proof");
    let mut presentation = attestation.presentation_builder(&base);
    presentation
        .identity_proof(secrets.identity_proof())
        .transcript_proof(proof);
    let presentation = presentation.build().expect("presentation");
    let presentation = bincode::serialize(&presentation).expect("encode");

    let mut out = b"FCZKTLS1".to_vec();
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&(presentation.len() as u64).to_le_bytes());
    out.extend_from_slice(&presentation);
    out
}
