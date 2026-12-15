//! FR-REG-07 (D-07, D-42): the vector leaf signatures verify with ed25519 over `Leaf::signing_bytes()` under
//! the signer's public key, and ed25519 over the same bytes reproduces the vector signatures (deterministic).
//! The domain has no ed25519 (D-42); the adapter layer verifies with `ed25519-dalek` (approved crypto, D-41).
//! A tampered leaf or a different key does not verify. Vectors: `testdata/vectors/leaf_signature.json`.
//!
//! Expected API (frozen): `Leaf::signing_bytes`, `Leaf::signing_message`, `Leaf::to_wire_bytes`,
//! `Leaf::from_wire_bytes`.

#[path = "../../../domain/tests/common/json.rs"]
mod json;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use factorcheck_domain::shared::{Ed25519Signature, KeyEpoch, Leaf, LeafIndex, Tag};

const VECTORS: &str = include_str!("../../../../testdata/vectors/leaf_signature.json");

fn vector_leaf(entry: &json::Json) -> Leaf {
    let t = Tag::new(
        json::hex_32(entry.get("tag").str()),
        KeyEpoch::new(u32::try_from(entry.get("epoch").u64()).expect("u32")),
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

fn verifying_key(doc: &json::Json, signer: &str) -> VerifyingKey {
    VerifyingKey::from_bytes(&json::hex_32(
        doc.get("ed25519_public_keys_hex").get(signer).str(),
    ))
    .expect("public key")
}

fn signature_of(leaf: &Leaf) -> Signature {
    Signature::from_bytes(leaf.signature().as_bytes())
}

#[test]
fn fr_reg_07_vector_leaf_signatures_verify_over_the_signing_bytes() {
    let doc = json::parse(VECTORS);
    for entry in doc.get("leaves").arr() {
        let name = entry.get("name").str();
        let leaf = vector_leaf(entry);
        let key = verifying_key(&doc, entry.get("signer").str());
        key.verify_strict(&leaf.signing_bytes(), &signature_of(&leaf))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // verifying through the wire round trip gives the same answer
        let parsed = Leaf::from_wire_bytes(&leaf.to_wire_bytes()).expect("parse");
        key.verify_strict(&parsed.signing_bytes(), &signature_of(&parsed))
            .unwrap_or_else(|e| panic!("{name} after parse: {e}"));
    }
}

#[test]
fn fr_reg_07_signing_with_the_vector_seed_reproduces_the_vector_signature() {
    let doc = json::parse(VECTORS);
    for entry in doc.get("leaves").arr() {
        let name = entry.get("name").str();
        let leaf = vector_leaf(entry);
        let seed = json::hex_32(
            doc.get("ed25519_seeds_hex")
                .get(entry.get("signer").str())
                .str(),
        );
        let key = SigningKey::from_bytes(&seed);
        let produced = key.sign(&Leaf::signing_message(
            leaf.tag(),
            leaf.leaf_type(),
            leaf.ref_index(),
        ));
        assert_eq!(&produced.to_bytes(), leaf.signature().as_bytes(), "{name}");
        assert_eq!(
            key.verifying_key(),
            verifying_key(&doc, entry.get("signer").str()),
            "{name} public key"
        );
    }
}

#[test]
fn fr_reg_07_tampered_leaf_or_wrong_key_does_not_verify() {
    let doc = json::parse(VECTORS);
    let entries = doc.get("leaves").arr();
    let register = vector_leaf(&entries[0]);
    let key_a = verifying_key(&doc, "A");
    let key_b = verifying_key(&doc, "B");
    assert!(key_a
        .verify_strict(&register.signing_bytes(), &signature_of(&register))
        .is_ok());
    assert!(key_b
        .verify_strict(&register.signing_bytes(), &signature_of(&register))
        .is_err());
    // a release leaf with another ref_index, or the same fields under another epoch, carries a signature
    // that no longer matches
    let moved = Leaf::release(*register.tag(), LeafIndex::new(1), *register.signature());
    assert!(key_a
        .verify_strict(&moved.signing_bytes(), &signature_of(&moved))
        .is_err());
    let other_epoch = Leaf::register(
        Tag::new(
            *register.tag().value(),
            KeyEpoch::new(register.tag().epoch().get() + 1),
        ),
        *register.signature(),
    );
    assert!(key_a
        .verify_strict(&other_epoch.signing_bytes(), &signature_of(&other_epoch))
        .is_err());
    let other_tag = Leaf::register(
        Tag::new([0xbb; 32], register.tag().epoch()),
        *register.signature(),
    );
    assert!(key_a
        .verify_strict(&other_tag.signing_bytes(), &signature_of(&other_tag))
        .is_err());
}
