//! The ADVERSARIAL prover of the L4cxml tests (test author). It notarizes a real TLS 1.2 session with a real notary
//! and then reveals the ranges the test chooses, so a disclosure attack is a real presentation signed by the real
//! notary, never hand-edited bytes. Self-contained (no `super::` items): the zkTLS tests and the src-cxml tests
//! both include this file.
//!
//! The adversary only chooses what to reveal. It copies the session code of the production prover (the part that
//! is not about disclosure) and builds the same envelope (magic `FCZKTLS1`, no field spans, the TLSNotary
//! presentation), so a verifier that ignores the layout of the revealed ranges would accept its output.

use futures::io::{AsyncReadExt as _, AsyncWriteExt as _};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer as PkiCertificateDer;
use std::net::SocketAddr;
use std::ops::Range;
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
use tlsn::webpki::{CertificateDer, RootCertStore};
use tlsn::Session;
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncReadCompatExt as _;

pub struct Ed25519Verifier;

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

pub fn root_store(pem: &str) -> RootCertStore {
    RootCertStore {
        roots: PkiCertificateDer::pem_slice_iter(pem.as_bytes())
            .filter_map(Result::ok)
            .map(|der| CertificateDer(der.as_ref().to_vec()))
            .collect(),
    }
}

/// What the adversary reveals, chosen after it saw both transcripts.
pub struct Reveal {
    pub sent: Vec<Range<usize>>,
    pub received: Vec<Range<usize>>,
}

/// Where the adversary connects and what it sends.
pub struct Target<'a> {
    pub notary_addr: SocketAddr,
    pub server_addr: SocketAddr,
    pub ca_pem: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub credentials: &'a [(String, String)],
}

/// One notarized GET whose revealed ranges are `choose(sent, received)`.
pub fn evil_against(target: &Target<'_>, choose: impl FnOnce(&[u8], &[u8]) -> Reveal) -> Vec<u8> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(evil_session(target, choose))
}

async fn evil_session(target: &Target<'_>, choose: impl FnOnce(&[u8], &[u8]) -> Reveal) -> Vec<u8> {
    let host = target.host;
    let net_addr = target.server_addr;
    let ca_pem = target.ca_pem;
    let notary_addr = target.notary_addr;
    let http = {
        let mut text = format!(
            "GET {} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
            target.path
        );
        for (k, v) in target.credentials {
            text.push_str(&format!("{k}: {v}\r\n"));
        }
        text.push_str("\r\n");
        text.into_bytes()
    };
    let server_name = ServerName::Dns(DnsName::try_from(host).expect("dns"));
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
    let server = TcpStream::connect(net_addr).await.expect("server");
    server.set_nodelay(true).expect("nodelay");
    let tls_config = TlsClientConfig::builder()
        .server_name(server_name.clone())
        .root_store(root_store(ca_pem))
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
