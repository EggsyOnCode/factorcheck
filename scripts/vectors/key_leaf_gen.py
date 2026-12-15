#!/usr/bin/env python3
"""Key-derivation (FR-INV-03, D-36, D-48) and leaf-signature (FR-REG-07, D-37) vectors.

usage: key_leaf_gen.py <invoice_key.json> <leaf_signature.json>
Ed25519 comes from the Python `cryptography` package, checked first against
RFC 8032 section 7.1 tests 1 to 3.
"""
import hashlib, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

KEY_PREFIX = b"factorcheck/v1"
LEAF_PREFIX = b"factorcheck/leaf/v1"

RFC8032 = [  # (seed, pub, msg, sig) from RFC 8032 section 7.1
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


def pub_of(sk):
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def rfc8032_check():
    for seed, pub, msg, sig in RFC8032:
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))
        assert pub_of(sk).hex() == pub
        assert sk.sign(bytes.fromhex(msg)).hex() == sig


def ed_sign(seed_hex, msg):
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    sig = sk.sign(msg)
    sk.public_key().verify(sig, msg)
    return pub_of(sk), sig


def invoice_key(cust, po, ref):
    pre = KEY_PREFIX + cust + b"\x1f" + po + b"\x1f" + ref
    return pre, hashlib.sha256(pre).digest()


def main():
    rfc8032_check()
    cases = [
        ("ein_basic", b"E123456789", b"PO-1001", b"INV-2024-0001", "EIN customer id"),
        ("duns_basic", b"D987654321", b"PO-1001", b"INV-2024-0001", "DUNS customer id"),
        ("ein_leading_zeros", b"E000000001", b"0000123", b"000045", "leading zeros preserved in already-normalized input"),
        ("duns_all_zeros", b"D000000000", b"0", b"0", "minimal fields"),
        ("ref_64_bytes", b"E123456789", b"PO-1", b"R" * 64, "64-byte customer_invoice_ref"),
        ("po_64_bytes", b"D123456789", b"P" * 64, b"INV-9", "64-byte po_no"),
        ("both_64_bytes", b"E999999999", b"P" * 64, b"R" * 64, "both fields 64 bytes"),
        ("uppercased_from_mixed_case", b"E123456789", b"PO-ABC-7", b"INV/ab-12".upper(),
         "raw 'po-abc-7' and 'inv/ab-12' shown already ASCII-uppercased; normalization is not applied by the key function"),
        ("non_ascii_passthrough", b"D123456789", "PO-é".encode(), "Réf-中".encode(),
         "non-ASCII bytes pass through unchanged (D-48); UTF-8 bytes of the inputs"),
        ("empty_fields", b"E123456789", b"", b"", "empty normalized fields (key function is total)"),
    ]
    ik = {
        "source": "scripts/vectors/key_leaf_gen.py; FR-INV-03, D-02, D-36, D-31",
        "formula": "SHA-256(\"factorcheck/v1\" || customer_id || 0x1f || po_no || 0x1f || customer_invoice_ref)",
        "prefix_hex": KEY_PREFIX.hex(),
        "note": "inputs are already normalized (D-48: ASCII trim/uppercase only); the key function applies no normalization",
        "cases": [],
        "must_reject_before_derivation": [
            {"field": "customer_invoice_ref", "value_hex": b"INV\x0a1".hex(), "reason": "control character < 0x20 (LF)"},
            {"field": "po_no", "value_hex": b"PO\x1f1".hex(), "reason": "control character < 0x20 (0x1f is the separator)"},
            {"field": "customer_invoice_ref", "value_hex": b"A\x001".hex(), "reason": "control character < 0x20 (NUL)"},
        ],
    }
    for name, cust, po, ref, note in cases:
        pre, key = invoice_key(cust, po, ref)
        ik["cases"].append({
            "name": name, "note": note,
            "customer_id": cust.decode(), "customer_id_hex": cust.hex(),
            "po_no_hex": po.hex(), "customer_invoice_ref_hex": ref.hex(),
            "preimage_hex": pre.hex(), "invoice_key": key.hex(),
        })
    # independent recompute of one case via a different construction
    c = ik["cases"][0]
    assert c["invoice_key"] == hashlib.sha256(bytes.fromhex("666163746f72636865636b2f7631") + b"E123456789\x1fPO-1001\x1fINV-2024-0001").hexdigest()

    seeds = {
        "A": "01" * 32,
        "B": bytes(range(32)).hex(),
    }
    leaves = [
        ("register_a", "A", 0x01, 1, 0, bytes([0xaa]) * 32),
        ("release_a", "A", 0x02, 1, 0, bytes([0xaa]) * 32),
        ("register_b_epoch_max", "B", 0x01, 0xFFFFFFFF, 0, bytes(range(100, 132))),
        ("release_b_big_ref", "B", 0x02, 7, 0x0102030405060708, bytes(range(100, 132))),
        ("register_zero_epoch", "A", 0x01, 0, 0, bytes(32)),
        ("release_ref_max", "A", 0x02, 0x01020304, 0xFFFFFFFFFFFFFFFF, bytes([0xff]) * 32),
    ]
    ls = {
        "source": "scripts/vectors/key_leaf_gen.py; FR-REG-07, D-07, D-37, D-31",
        "layout": "tag[32] || epoch u32 BE || type u8 (01 register, 02 release) || ref_index u64 BE (0 for register) || sig[64]; 109 bytes",
        "signed_message": "\"factorcheck/leaf/v1\" || tag || epoch_be || type || ref_index_be",
        "message_prefix_hex": LEAF_PREFIX.hex(),
        "leaf_hash": "SHA-256(0x00 || leaf) (RFC 9162)",
        "ed25519_seeds_hex": seeds,
        "ed25519_public_keys_hex": {k: pub_of(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(v))).hex() for k, v in seeds.items()},
        "leaves": [],
    }
    for name, who, typ, epoch, ref, tag in leaves:
        body = tag + epoch.to_bytes(4, "big") + bytes([typ]) + ref.to_bytes(8, "big")
        msg = LEAF_PREFIX + body
        pub, sig = ed_sign(seeds[who], msg)
        leaf = body + sig
        assert len(leaf) == 109 and len(sig) == 64
        ls["leaves"].append({
            "name": name, "signer": who, "tag": tag.hex(), "epoch": epoch, "type": typ,
            "ref_index": ref, "message": msg.hex(), "signature": sig.hex(),
            "leaf": leaf.hex(), "leaf_hash": hashlib.sha256(b"\x00" + leaf).hexdigest(),
        })
    for path, obj in ((sys.argv[1], ik), (sys.argv[2], ls)):
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, indent=2, ensure_ascii=True)
            fh.write("\n")


main()
