//! FR-REG-07 (D-07, D-31, D-37): the leaf wire form (109 bytes, big-endian epoch and ref_index, type 0x01
//! register and 0x02 release), the signing message (`factorcheck/leaf/v1` || tag || epoch || type ||
//! ref_index), the RFC 9162 leaf hash, against `testdata/vectors/leaf_signature.json`. ed25519 verification
//! of the vector signatures lives in the taglog adapter tests (the domain has no ed25519, D-42).
//!
//! Expected API (frozen): `Leaf::{register, release, tag, leaf_type, ref_index, signature, to_wire_bytes,
//! from_wire_bytes, signing_message, signing_bytes, leaf_hash}`. Ruling: `from_wire_bytes` returns
//! `DomainError::InvalidLength` for a length other than 109 and `DomainError::InvalidValue` for a type byte
//! other than 0x01 or 0x02.

#[path = "common/json.rs"]
mod json;

use factorcheck_domain::shared::{
    DomainError, Ed25519Signature, KeyEpoch, Leaf, LeafIndex, LeafType, Tag, LEAF_SIGNATURE_DOMAIN,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use sha2::{Digest, Sha256};

const VECTORS: &str = include_str!("../../../testdata/vectors/leaf_signature.json");

fn tag(n: u8, epoch: u32) -> Tag {
    Tag::new([n; 32], KeyEpoch::new(epoch))
}

fn sig(n: u8) -> Ed25519Signature {
    Ed25519Signature::from_bytes([n; 64])
}

#[test]
fn fr_reg_07_register_leaf_wire_layout() {
    let leaf = Leaf::register(tag(0xaa, 0x0102_0304), sig(0xcc));
    let wire = leaf.to_wire_bytes();
    assert_eq!(wire.len(), 109);
    assert_eq!(&wire[0..32], &[0xaa; 32]);
    assert_eq!(
        &wire[32..36],
        &[0x01, 0x02, 0x03, 0x04],
        "epoch is u32 big-endian (D-37)"
    );
    assert_eq!(wire[36], 0x01, "register type byte (D-37)");
    assert_eq!(&wire[37..45], &[0u8; 8], "register ref_index is 0 (D-07)");
    assert_eq!(&wire[45..109], &[0xcc; 64]);
}

#[test]
fn fr_reg_07_release_leaf_wire_layout() {
    let leaf = Leaf::release(
        tag(0x11, 7),
        LeafIndex::new(0x0102_0304_0506_0708),
        sig(0x22),
    );
    let wire = leaf.to_wire_bytes();
    assert_eq!(wire.len(), 109);
    assert_eq!(&wire[32..36], &[0, 0, 0, 7]);
    assert_eq!(wire[36], 0x02, "release type byte (D-37)");
    assert_eq!(
        &wire[37..45],
        &[1, 2, 3, 4, 5, 6, 7, 8],
        "ref_index is u64 big-endian (D-37)"
    );
}

#[test]
fn fr_reg_07_accessors_return_the_constructor_fields() {
    let t = tag(5, 9);
    let reg = Leaf::register(t, sig(1));
    assert_eq!(reg.tag(), &t);
    assert_eq!(reg.leaf_type(), LeafType::Register);
    assert_eq!(reg.ref_index(), LeafIndex::new(0));
    assert_eq!(reg.signature(), &sig(1));
    let rel = Leaf::release(t, LeafIndex::new(42), sig(2));
    assert_eq!(rel.tag(), &t);
    assert_eq!(rel.leaf_type(), LeafType::Release);
    assert_eq!(rel.ref_index(), LeafIndex::new(42));
    assert_eq!(rel.signature(), &sig(2));
}

#[test]
fn fr_reg_07_wire_roundtrip_table() {
    for leaf in [
        Leaf::register(tag(0, 0), sig(0)),
        Leaf::register(tag(0xff, u32::MAX), sig(0xff)),
        Leaf::release(tag(3, 1), LeafIndex::new(0), sig(4)),
        Leaf::release(tag(3, 1), LeafIndex::new(u64::MAX), sig(4)),
    ] {
        assert_eq!(Leaf::from_wire_bytes(&leaf.to_wire_bytes()), Ok(leaf));
    }
}

#[test]
fn fr_reg_07_from_wire_rejects_wrong_length() {
    let wire = Leaf::register(tag(1, 1), sig(1)).to_wire_bytes();
    for len in [0usize, 1, 44, 45, 108] {
        assert_eq!(
            Leaf::from_wire_bytes(&wire[..len]),
            Err(DomainError::InvalidLength),
            "len {len}"
        );
    }
    let mut long = wire.clone();
    long.push(0);
    assert_eq!(
        Leaf::from_wire_bytes(&long),
        Err(DomainError::InvalidLength)
    );
}

#[test]
fn fr_reg_07_from_wire_rejects_unknown_type_byte() {
    let wire = Leaf::register(tag(1, 1), sig(1)).to_wire_bytes();
    for bad in [0x00u8, 0x03, 0x04, 0x80, 0xff] {
        let mut bytes = wire.clone();
        bytes[36] = bad;
        assert_eq!(
            Leaf::from_wire_bytes(&bytes),
            Err(DomainError::InvalidValue),
            "type {bad:#x}"
        );
    }
}

#[test]
fn fr_reg_07_signing_message_layout() {
    let t = tag(0x5a, 0x0a0b_0c0d);
    let msg = Leaf::signing_message(&t, LeafType::Register, LeafIndex::new(0));
    assert_eq!(LEAF_SIGNATURE_DOMAIN, "factorcheck/leaf/v1");
    assert_eq!(msg.len(), 19 + 45);
    assert_eq!(&msg[..19], LEAF_SIGNATURE_DOMAIN.as_bytes());
    assert_eq!(&msg[19..51], &[0x5a; 32]);
    assert_eq!(&msg[51..55], &[0x0a, 0x0b, 0x0c, 0x0d]);
    assert_eq!(msg[55], 0x01);
    assert_eq!(&msg[56..64], &[0u8; 8]);

    let rel = Leaf::signing_message(&t, LeafType::Release, LeafIndex::new(258));
    assert_eq!(rel[55], 0x02);
    assert_eq!(&rel[56..64], &[0, 0, 0, 0, 0, 0, 1, 2]);
}

#[test]
fn fr_reg_07_signing_bytes_are_the_message_of_the_leafs_own_fields_and_exclude_the_signature() {
    let t = tag(9, 3);
    let a = Leaf::release(t, LeafIndex::new(17), sig(1));
    let b = Leaf::release(t, LeafIndex::new(17), sig(2));
    let expected = Leaf::signing_message(&t, LeafType::Release, LeafIndex::new(17));
    assert_eq!(a.signing_bytes(), expected);
    assert_eq!(
        b.signing_bytes(),
        expected,
        "the signature is not part of what is signed"
    );
    let wire = a.to_wire_bytes();
    assert_eq!(
        &expected[19..],
        &wire[..45],
        "domain string followed by the first 45 wire bytes"
    );
}

#[test]
fn fr_reg_07_leaf_hash_is_sha256_of_zero_prefix_and_wire_form() {
    for leaf in [
        Leaf::register(tag(1, 1), sig(1)),
        Leaf::release(tag(2, 2), LeafIndex::new(5), sig(3)),
    ] {
        let mut h = Sha256::new();
        h.update([0x00]);
        h.update(leaf.to_wire_bytes());
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(leaf.leaf_hash().as_bytes(), &expected);
    }
    let a = Leaf::register(tag(1, 1), sig(1));
    let b = Leaf::register(tag(1, 1), sig(2));
    assert_ne!(
        a.leaf_hash(),
        b.leaf_hash(),
        "the signature is inside the hashed leaf"
    );
}

fn vector_leaf(entry: &json::Json) -> Leaf {
    let t = Tag::new(
        json::hex_32(entry.get("tag").str()),
        KeyEpoch::new(u32::try_from(entry.get("epoch").u64()).expect("u32 epoch")),
    );
    let s = Ed25519Signature::from_bytes(
        json::hex_decode(entry.get("signature").str())
            .try_into()
            .expect("64 bytes"),
    );
    match entry.get("type").u64() {
        1 => Leaf::register(t, s),
        2 => Leaf::release(t, LeafIndex::new(entry.get("ref_index").u64()), s),
        other => panic!("vector type {other}"),
    }
}

#[test]
fn fr_reg_07_leaf_signature_vectors_wire_message_and_hash() {
    let doc = json::parse(VECTORS);
    let entries = doc.get("leaves").arr();
    assert_eq!(entries.len(), 6);
    for entry in entries {
        let name = entry.get("name").str();
        let leaf = vector_leaf(entry);
        let wire = leaf.to_wire_bytes();
        assert_eq!(
            wire,
            json::hex_decode(entry.get("leaf").str()),
            "{name} wire"
        );
        assert_eq!(wire.len(), 109, "{name}");
        assert_eq!(
            leaf.signing_bytes(),
            json::hex_decode(entry.get("message").str()),
            "{name} signed message"
        );
        assert_eq!(
            leaf.leaf_hash().as_bytes(),
            &json::hex_32(entry.get("leaf_hash").str()),
            "{name} leaf hash"
        );
        assert_eq!(Leaf::from_wire_bytes(&wire), Ok(leaf), "{name} parse");
        assert_eq!(
            Leaf::signing_message(leaf.tag(), leaf.leaf_type(), leaf.ref_index()),
            json::hex_decode(entry.get("message").str()),
            "{name} signing_message"
        );
    }
}

#[test]
fn fr_reg_07_wire_roundtrip_property() {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 256,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[7; 32]),
    );
    let strategy = (
        proptest::collection::vec(any::<u8>(), 32),
        any::<u32>(),
        any::<bool>(),
        any::<u64>(),
        proptest::collection::vec(any::<u8>(), 64),
    );
    runner
        .run(
            &strategy,
            |(value, epoch, is_release, ref_index, sig_bytes)| {
                let t = Tag::new(value.try_into().expect("32"), KeyEpoch::new(epoch));
                let s = Ed25519Signature::from_bytes(sig_bytes.try_into().expect("64"));
                let leaf = if is_release {
                    Leaf::release(t, LeafIndex::new(ref_index), s)
                } else {
                    Leaf::register(t, s)
                };
                let wire = leaf.to_wire_bytes();
                prop_assert_eq!(wire.len(), 109);
                prop_assert_eq!(Leaf::from_wire_bytes(&wire), Ok(leaf));
                Ok(())
            },
        )
        .expect("property");
}
