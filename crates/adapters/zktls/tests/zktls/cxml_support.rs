//! Fixtures of the L4cxml zkTLS tests (test author): a TLS 1.2 mock cXML network behind a session token, the
//! real notary of `common`, honest document presentations from the real `Prover::prove_document`, and an
//! ADVERSARIAL prover (`evil`) that notarizes the same session but reveals ranges the test chooses, so the
//! disclosure attacks of D-s4-l4cxml-1 are real presentations signed by the real notary, not hand-edited bytes.
//!
//! The adversary only chooses what to reveal. It copies the session code of the production prover (the part that
//! is not about disclosure) and builds the same envelope (magic `FCZKTLS1`, no field spans, the TLSNotary
//! presentation), so a verifier that ignores the layout of the revealed ranges would accept its output.

use super::common::{env, now_ms};
use super::evil_prover::{evil_against, root_store, Ed25519Verifier, Target};
use factorcheck_domain::shared::{Ed25519PublicKey, FreshnessLimit, Instant};
use factorcheck_mock_cxml_network::{Config, Document, Server};
use factorcheck_mock_portal::certs::{Ca, DEFAULT_NAMES};
use factorcheck_mock_portal::{Tls, TlsMode};
use factorcheck_ports::error::VerifyError;
use factorcheck_zktls::{
    DocumentRequest, DocumentVerifier, Prover, ProverConfig, VerifiedDocument,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::{Mutex, OnceLock};
use tlsn::attestation::presentation::Presentation;
use tlsn::attestation::CryptoProvider;
use tlsn::verifier::ServerCertVerifier;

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
        // Genuine messages that echo supplier text holding a nested forged document (D-s4-l4cxml-14).
        ("FORGE-CDATA.xml", super::forge_docs::genuine_cdata()),
        ("FORGE-COMMENT.xml", super::forge_docs::genuine_comment()),
        ("FORGE-HEAD.xml", super::forge_docs::genuine_fake_head()),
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

fn provider(ca_pem: &str) -> CryptoProvider {
    let mut provider = CryptoProvider::default();
    provider.signature.set_verifier(Box::new(Ed25519Verifier));
    provider.cert = ServerCertVerifier::new(&root_store(ca_pem)).expect("roots");
    provider
}

// ---- reading what a presentation reveals --------------------------------------------------------------------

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

// ---- the adversarial prover ----------------------------------------------------------------------------------

pub use super::evil_prover::Reveal;

/// One notarized GET of `/documents/<name>` on the mock network whose revealed ranges are
/// `choose(sent, received)`.
pub fn evil(name: &str, choose: impl FnOnce(&[u8], &[u8]) -> Reveal) -> Vec<u8> {
    evil_on(net(), name, choose)
}

/// As `evil`, on any network of this file.
pub fn evil_on(net: &Net, name: &str, choose: impl FnOnce(&[u8], &[u8]) -> Reveal) -> Vec<u8> {
    let credentials = credentials();
    evil_against(
        &Target {
            notary_addr: env().notary_addr,
            server_addr: net.addr,
            ca_pem: &net.ca_pem,
            host: HOST,
            path: &format!("/documents/{name}"),
            credentials: &credentials,
        },
        choose,
    )
}
