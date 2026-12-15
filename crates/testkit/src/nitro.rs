//! Fake AWS Nitro attestation documents and simulated documents (test support; FR-REC-02, FR-ENC-04, I11).
//!
//! `FakeNitroPki` is a local P-384 root, intermediate and leaf; `FakeNitroPki::document` signs a Nitro-shaped
//! COSE_Sign1 (ES384) over a CBOR payload with the leaf key. Everything is deterministic: keys derive from a
//! seed through SHA-384 and ECDSA uses RFC 6979 nonces, so reruns are byte-identical (NFR-02).
//! D-51 approves p384 for this crate and for `crates/adapters/enclave-host` only.

use ciborium::value::Value;
use p384::ecdsa::signature::Signer;
use p384::ecdsa::{DerSignature, Signature, SigningKey};
use sha2::{Digest, Sha384};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::Duration;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::der::pem::LineEnding;
use x509_cert::der::{Encode, EncodePem};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::{Time, Validity};
use x509_cert::Certificate;

/// Length of a SHA-384 PCR value.
pub const PCR_LEN: usize = 48;

/// Domain prefix of the user data (`ATTESTATION_USER_DATA_DOMAIN`, D-49.12).
pub const USER_DATA_DOMAIN: &[u8] = b"factorcheck/attestation/v1";

/// 2026-01-01T00:00:00Z in milliseconds.
pub const DEFAULT_NOT_BEFORE_MS: i64 = 1_767_225_600_000;
/// 2036-01-01T00:00:00Z in milliseconds.
pub const DEFAULT_NOT_AFTER_MS: i64 = 2_082_758_400_000;

/// `"factorcheck/attestation/v1" || hpke_public_key (32) || signing_public_key (32)`, 90 bytes.
pub fn bound_user_data(hpke: &[u8; 32], signing: &[u8; 32]) -> Vec<u8> {
    let mut v = USER_DATA_DOMAIN.to_vec();
    v.extend_from_slice(hpke);
    v.extend_from_slice(signing);
    v
}

/// Which certificates the document's `cabundle` carries (root first, as AWS orders it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaBundle {
    /// `[root, intermediate]`.
    Full,
    /// `[root]` only: the leaf's issuer is missing, so the chain cannot be built.
    RootOnly,
    /// `[]`.
    Empty,
}

/// Content of a fake Nitro document; every field is public so tests can build any variant.
#[derive(Debug, Clone)]
pub struct NitroDocSpec {
    /// `module_id`.
    pub module_id: String,
    /// `timestamp` in milliseconds.
    pub timestamp_ms: i64,
    /// `digest` field; Nitro uses `SHA384`.
    pub digest: String,
    /// PCR index to value.
    pub pcrs: BTreeMap<u8, Vec<u8>>,
    /// `user_data`; `None` omits the field.
    pub user_data: Option<Vec<u8>>,
    /// `public_key`; `None` omits the field.
    pub public_key: Option<Vec<u8>>,
    /// `nonce`; `None` omits the field.
    pub nonce: Option<Vec<u8>>,
    /// Certificates carried in `cabundle`.
    pub cabundle: CaBundle,
    /// Wrap the COSE_Sign1 array in CBOR tag 18. Real documents are untagged; both must parse.
    pub tagged: bool,
    /// COSE `alg` in the protected header; ES384 is -35.
    pub alg: i64,
}

impl NitroDocSpec {
    /// A valid document binding `hpke` and `signing` for the given PCR0 to PCR2.
    pub fn new(pcrs: [[u8; PCR_LEN]; 3], hpke: &[u8; 32], signing: &[u8; 32]) -> NitroDocSpec {
        let mut map = BTreeMap::new();
        for (i, p) in pcrs.iter().enumerate() {
            map.insert(i as u8, p.to_vec());
        }
        NitroDocSpec {
            module_id: "i-0fake0000000000000-enc0fake00000000000".to_string(),
            timestamp_ms: 1_800_000_000_000,
            digest: "SHA384".to_string(),
            pcrs: map,
            user_data: Some(bound_user_data(hpke, signing)),
            public_key: None,
            nonce: None,
            cabundle: CaBundle::Full,
            tagged: false,
            alg: -35,
        }
    }
}

/// A local P-384 PKI: root, intermediate, leaf.
pub struct FakeNitroPki {
    leaf_key: SigningKey,
    root_der: Vec<u8>,
    root_pem: String,
    inter_der: Vec<u8>,
    leaf_der: Vec<u8>,
}

fn key_from(seed: u64, label: &str) -> SigningKey {
    let mut h = Sha384::new();
    h.update(b"factorcheck/testkit/fake-nitro/");
    h.update(label.as_bytes());
    h.update(seed.to_be_bytes());
    let d = h.finalize();
    SigningKey::from_slice(&d)
        .expect("a SHA-384 digest is a valid P-384 scalar with overwhelming probability")
}

fn time_ms(ms: i64) -> Time {
    let secs = u64::try_from(ms / 1000).expect("validity before 1970");
    Time::UtcTime(
        x509_cert::der::asn1::UtcTime::from_unix_duration(Duration::from_secs(secs))
            .expect("validity must fall in 1970..2050"),
    )
}

fn issue(
    profile: Profile,
    serial: u32,
    validity: Validity,
    cn: &str,
    subject_key: &SigningKey,
    signer: &SigningKey,
) -> Certificate {
    let spki = SubjectPublicKeyInfoOwned::from_key(*subject_key.verifying_key())
        .expect("encode public key");
    let builder = CertificateBuilder::new(
        profile,
        SerialNumber::from(serial),
        validity,
        Name::from_str(&format!("CN={cn}")).expect("name"),
        spki,
        signer,
    )
    .expect("certificate builder");
    builder.build::<DerSignature>().expect("sign certificate")
}

impl FakeNitroPki {
    /// PKI valid from 2026-01-01 to 2036-01-01.
    pub fn new(seed: u64) -> FakeNitroPki {
        FakeNitroPki::with_validity(seed, DEFAULT_NOT_BEFORE_MS, DEFAULT_NOT_AFTER_MS)
    }

    /// PKI whose three certificates are valid in `[not_before_ms, not_after_ms]`.
    pub fn with_validity(seed: u64, not_before_ms: i64, not_after_ms: i64) -> FakeNitroPki {
        let validity = || Validity {
            not_before: time_ms(not_before_ms),
            not_after: time_ms(not_after_ms),
        };
        let root_key = key_from(seed, "root");
        let inter_key = key_from(seed, "intermediate");
        let leaf_key = key_from(seed, "leaf");
        let root_name = Name::from_str("CN=fake-nitro-root").expect("name");
        let inter_name = Name::from_str("CN=fake-nitro-intermediate").expect("name");
        let root = issue(
            Profile::Root,
            1,
            validity(),
            "fake-nitro-root",
            &root_key,
            &root_key,
        );
        let inter = issue(
            Profile::SubCA {
                issuer: root_name,
                path_len_constraint: Some(0),
            },
            2,
            validity(),
            "fake-nitro-intermediate",
            &inter_key,
            &root_key,
        );
        let leaf = issue(
            Profile::Leaf {
                issuer: inter_name,
                enable_key_agreement: false,
                enable_key_encipherment: false,
            },
            3,
            validity(),
            "fake-nitro-enclave",
            &leaf_key,
            &inter_key,
        );
        FakeNitroPki {
            leaf_key,
            root_der: root.to_der().expect("der"),
            root_pem: root.to_pem(LineEnding::LF).expect("pem"),
            inter_der: inter.to_der().expect("der"),
            leaf_der: leaf.to_der().expect("der"),
        }
    }

    /// DER of the root certificate (the trust anchor tests configure).
    pub fn root_der(&self) -> Vec<u8> {
        self.root_der.clone()
    }

    /// PEM of the root certificate (as AWS publishes its root).
    pub fn root_pem(&self) -> String {
        self.root_pem.clone()
    }

    /// DER of the intermediate certificate.
    pub fn intermediate_der(&self) -> Vec<u8> {
        self.inter_der.clone()
    }

    /// DER of the leaf certificate.
    pub fn leaf_der(&self) -> Vec<u8> {
        self.leaf_der.clone()
    }

    /// COSE_Sign1 bytes for `spec`, signed with the leaf key (ES384 over the Sig_structure).
    pub fn document(&self, spec: &NitroDocSpec) -> Vec<u8> {
        let bytes = |b: &[u8]| Value::Bytes(b.to_vec());
        let mut cabundle = Vec::new();
        match spec.cabundle {
            CaBundle::Full => {
                cabundle.push(bytes(&self.root_der));
                cabundle.push(bytes(&self.inter_der));
            }
            CaBundle::RootOnly => cabundle.push(bytes(&self.root_der)),
            CaBundle::Empty => {}
        }
        let mut pcrs = Vec::new();
        for (i, v) in &spec.pcrs {
            pcrs.push((Value::Integer((*i).into()), bytes(v)));
        }
        let mut map = vec![
            (
                Value::Text("module_id".into()),
                Value::Text(spec.module_id.clone()),
            ),
            (
                Value::Text("digest".into()),
                Value::Text(spec.digest.clone()),
            ),
            (
                Value::Text("timestamp".into()),
                Value::Integer(spec.timestamp_ms.into()),
            ),
            (Value::Text("pcrs".into()), Value::Map(pcrs)),
            (Value::Text("certificate".into()), bytes(&self.leaf_der)),
            (Value::Text("cabundle".into()), Value::Array(cabundle)),
        ];
        for (name, field) in [
            ("public_key", &spec.public_key),
            ("user_data", &spec.user_data),
            ("nonce", &spec.nonce),
        ] {
            map.push((
                Value::Text(name.into()),
                field.as_deref().map_or(Value::Null, bytes),
            ));
        }
        map.retain(|(k, v)| {
            !(matches!(v, Value::Null)
                && matches!(k, Value::Text(t) if t == "public_key" || t == "user_data" || t == "nonce"))
        });
        let payload = cbor(&Value::Map(map));
        let protected = cbor(&Value::Map(vec![(
            Value::Integer(1.into()),
            Value::Integer(spec.alg.into()),
        )]));
        let sig_structure = cbor(&Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(protected.clone()),
            Value::Bytes(Vec::new()),
            Value::Bytes(payload.clone()),
        ]));
        let sig: Signature = self.leaf_key.sign(&sig_structure);
        let array = Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(Vec::new()),
            Value::Bytes(payload),
            Value::Bytes(sig.to_bytes().to_vec()),
        ]);
        if spec.tagged {
            cbor(&Value::Tag(18, Box::new(array)))
        } else {
            cbor(&array)
        }
    }
}

fn cbor(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).expect("cbor encode");
    out
}

/// Ed25519 public key for a 32-byte seed.
pub fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// The signature a simulated document carries: ed25519 by `seed` over `bound_user_data(hpke, public(seed))`.
pub fn simulated_signature(seed: &[u8; 32], hpke: &[u8; 32]) -> [u8; 64] {
    use ed25519_dalek::Signer as _;
    let sk = ed25519_dalek::SigningKey::from_bytes(seed);
    let msg = bound_user_data(hpke, &sk.verifying_key().to_bytes());
    sk.sign(&msg).to_bytes()
}

/// Canonical JSON of a simulated document from raw parts (`docs/wire/sealed-input.md`).
pub fn simulated_json(hpke: &[u8; 32], signing: &[u8; 32], signature: &[u8; 64]) -> Vec<u8> {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!(
        "{{\"hpke_public_key\":\"{}\",\"kind\":\"simulated\",\"signature\":\"{}\",\"signing_public_key\":\"{}\"}}",
        hex(hpke),
        hex(signature),
        hex(signing)
    )
    .into_bytes()
}

/// A correct simulated document for the signing seed and HPKE key.
pub fn simulated_document(seed: &[u8; 32], hpke: &[u8; 32]) -> Vec<u8> {
    simulated_json(
        hpke,
        &ed25519_public(seed),
        &simulated_signature(seed, hpke),
    )
}
